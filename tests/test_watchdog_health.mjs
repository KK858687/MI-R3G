// SPDX-License-Identifier: GPL-2.0-only
// Current direct-save contract checks. These are source checks only: no CGI,
// watchdog, recovery process, filesystem mutation, or host /etc is executed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const src = name => fs.readFileSync(path.join(ROOT, 'package/r3g-ui/src', name), 'utf8');
const config = src('config.c');
const main = src('main.c');
const header = src('r3g.h');

function functionBody(source, name) {
  const match = new RegExp(`\\b${name}\\s*\\([^;{}]*\\)\\s*\\{`).exec(source);
  assert(match, `Missing C function ${name}`);
  let depth = 0;
  for (let index = source.indexOf('{', match.index); index < source.length; index++) {
    if (source[index] === '{') depth++;
    else if (source[index] === '}' && --depth === 0) return source.slice(match.index, index + 1);
  }
  assert.fail(`Unclosed C function ${name}`);
}

test('watchdog remains an independent legacy/runtime worker, not a direct-save gate', () => {
  const set = functionBody(config, 'config_set');
  assert.doesNotMatch(set, /\b(?:watchdog_healthy|watchdog_still_healthy|guarded)\b/);
  assert.doesNotMatch(set, /\b(?:create_snapshot|finish_snapshot|save_pending|pending_description)\s*\(/);
  assert.match(set, /apply_is_pending\(\)/);
  assert.match(set, /commit_changes\(ctx,\s*&ch,\s*e\)/);
  assert.match(set, /reload_pending\(action\)/);
  assert.match(set, /add_bool\(out,\s*"applied",\s*true\)/);
});

test('watchdog loop uses the fixed internal entry point and bounded one-second ticks', () => {
  assert.match(header, /#define R3G_WATCHDOG_HEARTBEAT\s+R3G_RUNTIME "\/watchdog\.json"/);
  assert.match(config, /#define WATCHDOG_POLL_MS 1000/);
  const loop = functionBody(main, 'watchdog_loop');
  assert.match(loop, /while \(!stopping\)\s*\{\s*watchdog_cycle\(&reboot_at\);\s*struct timespec wait = \{1, 0\};/);
  assert.match(loop, /nanosleep\(&wait,\s*NULL\)/);
  const cycle = functionBody(main, 'watchdog_cycle');
  assert.equal((cycle.match(/apply_watchdog\(\)/g) || []).length, 3,
    'Recheck watchdog ownership before maintenance, schedule publication, and consuming the reboot marker.');
  assert.match(cycle, /if \(apply_watchdog\(\) != 0\) \{ \*reboot_at = 0; return; \}\s*maintenance_watchdog\(\);/);
  assert.match(cycle, /maintenance_watchdog\(\);\s*if \(apply_watchdog\(\) != 0\) \{ \*reboot_at = 0; return; \}\s*reboot_schedule_tick\(\);/);
  assert.match(cycle, /reboot_schedule_tick\(\);[^]*?if \(apply_watchdog\(\) != 0\) \{ \*reboot_at = 0; return; \}\s*if \(access\(R3G_RUNTIME "\/reboot", F_OK\)/);
  assert.match(cycle, /if \(apply_is_pending\(\) \|\| maintenance_is_pending\(\)\) \{ \*reboot_at = 0; return; \}/);
  assert.match(main, /argc == 2 && !strcmp\(argv\[1\], "--watchdog"\)/);
});

test('watchdog heartbeat publication remains bounded and private', () => {
  const write = functionBody(config, 'watchdog_heartbeat_write');
  const lease = functionBody(config, 'watchdog_lease_acquire');
  assert.match(write, /watchdog_lease_acquire\(\)/);
  assert.match(write, /watchdog_runtime\.sequence == LLONG_MAX/);
  assert.match(write, /save_json\(R3G_WATCHDOG_HEARTBEAT/);
  assert.match(lease, /O_NOFOLLOW/);
  assert.match(lease, /st\.st_uid != geteuid\(\)/);
  assert.match(lease, /\(st\.st_mode & 07777\) != 0600/);
});

test('legacy apply endpoints remain isolated from current configuration dispatch', () => {
  assert.match(main, /apply_status\(&session, &error\)/);
  assert.match(main, /apply_confirm\(body, &session, &error\)/);
  assert.match(main, /apply_revert\(body, &session, &error\)/);
  assert.doesNotMatch(main, /config_set\([^;]*apply\.(?:status|confirm|revert)/);
});
