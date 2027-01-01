// SPDX-License-Identifier: GPL-2.0-only
// Dispatcher/locking source contracts and an extracted, memory-only reboot
// queue test. No production CGI, configuration, service or device is executed.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const src = fileURLToPath(new URL('../package/r3g-ui/src/', import.meta.url));
const read = name => readFileSync(join(src, name), 'utf8').replaceAll('\r\n', '\n');
const main = read('main.c'), config = read('config.c'), auth = read('auth.c'), maintenance = read('maintenance.c');
const upnp = read('upnp.inc'), schedule = read('schedule_tick.inc');
function definition(source, name) {
  const result = source.match(new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{[\\s\\S]*?^\\}`, 'm'));
  assert(result, `missing production function ${name}`);
  return result[0];
}

test('raw maintenance uploads bypass JSON reads, never authentication or CSRF checks', () => {
  const dispatch = definition(main, 'main');
  assert.match(dispatch, /bool upload = post && !strcmp\(action, "maintenance\.upload"\)/);
  assert.match(dispatch, /post && !upload && !\(body = read_body\(action, &error\)\)/);
  const upload = dispatch.indexOf('data = maintenance_upload(');
  for (const gate of ['auth_request_allowed(&error)', 'auth_load(&session, &error)',
    'if (!authenticated)', 'secure_equal(session.csrf, env("HTTP_X_CSRF_TOKEN"))',
    'upload && strcmp(env("HTTP_X_R3G_REQUEST"), "1")']) {
    assert(dispatch.indexOf(gate) >= 0 && dispatch.indexOf(gate) < upload, gate);
  }
  assert.match(dispatch, /!post && !strcmp\(action, "maintenance"\)/);
  assert.match(dispatch, /post && !strcmp\(action, "maintenance\.backup"\)/);
  assert.match(dispatch, /post && !strcmp\(action, "maintenance\.commit"\)/);
  assert.match(dispatch, /post && !strcmp\(action, "maintenance\.cancel"\)/);
  assert.match(dispatch, /post && !strcmp\(action, "vpn\.accounts\.reveal"\)/);
  assert.match(definition(main, 'reply'), /Cache-Control: no-store/);
});

test('configuration, DNS, clock, password and timer writers recheck maintenance after taking their lock', () => {
  for (const [source, name, firstWork] of [
    [config, 'config_set', 'ctx = uci_alloc_context()'],
    [config, 'dns_refresh', 'ctx = uci_alloc_context()'],
    [config, 'ntp_sync', 'ntp_runtime_available('],
    [auth, 'auth_setup', 'store_open(&store)'],
    [auth, 'auth_change_password', 'store_open(&store)'],
    [upnp, 'upnp_tick', 'ctx = uci_alloc_context()'],
    [schedule, 'schedule_tick', 'read_text(SCHEDULE_STATE,'],
  ]) {
    const body = definition(source, name);
    const lock = body.indexOf('lock = global_lock()');
    const guard = body.indexOf('maintenance_is_pending()');
    assert(lock >= 0 && guard > lock && guard < body.indexOf(firstWork), name);
    if (source === config || source === auth)
      assert.match(body.slice(guard, body.indexOf(firstWork)), /"maintenance_pending"/);
  }
});

test('maintenance does not contaminate legacy apply state or block its own stability check', () => {
  assert.doesNotMatch(definition(config, 'apply_is_pending'), /maintenance_is_pending/);
  assert.doesNotMatch(definition(maintenance, 'm_stable'), /maintenance_is_pending/);
  const pending = definition(maintenance, 'maintenance_is_pending');
  assert.doesNotMatch(pending, /global_lock\(/);
  assert.match(pending, /present < 0/);
});

test('only a successful lease-owning watchdog tick can consume the maintenance queue', () => {
  const loop = definition(main, 'watchdog_loop'), cycle = definition(main, 'watchdog_cycle');
  assert.match(loop, /while \(!stopping\) \{\s*watchdog_cycle\(&reboot_at\);/);
  const health = 'if (apply_watchdog() != 0) { *reboot_at = 0; return; }';
  assert.equal(cycle.split(health).length - 1, 3);
  assert.match(cycle, /if \(apply_watchdog\(\) != 0\) \{ \*reboot_at = 0; return; \}\s*maintenance_watchdog\(\);/);
  const checks = [...cycle.matchAll(/if \(apply_watchdog\(\) != 0\)/g)].map(match => match.index);
  assert(checks[0] < cycle.indexOf('maintenance_watchdog()'));
  assert(cycle.indexOf('maintenance_watchdog()') < checks[1]);
  assert(checks[1] < cycle.indexOf('reboot_schedule_tick()'));
  assert(cycle.indexOf('reboot_schedule_tick()') < checks[2]);
  assert(checks[2] < cycle.indexOf('access(R3G_RUNTIME "/reboot", F_OK)'));
  assert.match(cycle, /if \(apply_is_pending\(\) \|\| maintenance_is_pending\(\)\) \{ \*reboot_at = 0; return; \}/);
  assert(cycle.indexOf('maintenance_is_pending()') < cycle.indexOf('run_command(args'));
  assert.match(cycle, /if \(!\*reboot_at\) \*reboot_at = now \+ 3/);
  assert.match(cycle, /unlink\(R3G_RUNTIME "\/reboot"\);\s*\*reboot_at = 0;/);
  assert.equal((main.match(/\bmaintenance_watchdog\(\)/g) || []).length, 1);
  assert.doesNotMatch(definition(main, 'main'), /"\/sbin\/(?:sysupgrade|reboot)"/);
});

test('extracted reboot queue rejects maintenance that appeared while acquiring the lock', t => {
  const win = process.platform === 'win32';
  const base = win ? join(process.env.LOCALAPPDATA || '', 'Temp', 'opencode') : tmpdir();
  const tools = join(base, 'r3g-tools'), prefix = join(tools, 'staging-win');
  const compiler = win ? join(tools, 'zig-x86_64-windows-0.14.1', 'zig.exe') : process.env.CC || 'cc';
  const library = join(prefix, 'lib', 'libjson-c.a');
  const pkg = !win && spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
  if (win ? !existsSync(compiler) || !existsSync(library) : pkg.status !== 0) {
    t.skip('Requires an existing compiler and real json-c; no downloads or replacement libraries.');
    return;
  }
  const cwd = mkdtempSync(join(base, 'r3g-maintenance-dispatch-'));
  const file = join(cwd, 'queue.c'), binary = join(cwd, win ? 'queue.exe' : 'queue');
  try {
    writeFileSync(file, `#include "r3g.h"
#include "maintenance.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
static struct { bool held, fail_lock, maintenance, appear_on_lock, apply, reboot, fail_write; unsigned writes, unlocks; } state;
int global_lock(void) {
  assert(!state.held);
  if (state.fail_lock) return -1;
  state.held = true;
  if (state.appear_on_lock) state.maintenance = true;
  return 17;
}
void global_unlock(int fd) { assert(fd == 17 && state.held); state.held = false; state.unlocks++; }
bool apply_is_pending(void) { assert(state.held); return state.apply; }
bool maintenance_is_pending(void) { assert(state.held); return state.maintenance; }
static int fake_access(const char *name, int mode) {
  assert(state.held && !strcmp(name, R3G_RUNTIME "/reboot") && mode == F_OK);
  return state.reboot ? 0 : -1;
}
bool write_atomic(const char *name, const char *data, size_t length, unsigned mode) {
  assert(state.held && !strcmp(name, R3G_RUNTIME "/reboot"));
  assert(length == 2 && !memcmp(data, "1\\n", 2) && mode == 0600);
  state.writes++; return !state.fail_write;
}
#define access fake_access
${definition(main, 'queue_reboot')}
#undef access
int main(void) {
  struct api_error error = {0}; json_object *out;
  state.appear_on_lock = true;
  assert(!state.maintenance); /* the dispatch preflight would have passed */
  out = queue_reboot(&error);
  assert(!out && error.status == 409 && !state.held && !state.writes && state.unlocks == 1);
  memset(&state, 0, sizeof(state)); memset(&error, 0, sizeof(error)); state.apply = true;
  assert(!queue_reboot(&error) && error.status == 409 && !state.writes && !state.held);
  memset(&state, 0, sizeof(state)); memset(&error, 0, sizeof(error)); state.reboot = true;
  assert(!queue_reboot(&error) && error.status == 409 && !state.writes && !state.held);
  memset(&state, 0, sizeof(state)); memset(&error, 0, sizeof(error)); state.fail_lock = true;
  assert(!queue_reboot(&error) && error.status == 503 && !state.unlocks && !state.writes);
  memset(&state, 0, sizeof(state)); memset(&error, 0, sizeof(error)); state.fail_write = true;
  assert(!queue_reboot(&error) && error.status == 409 && state.writes == 1 && !state.held);
  memset(&state, 0, sizeof(state)); memset(&error, 0, sizeof(error));
  out = queue_reboot(&error);
  assert(out && !error.status && jbool(out, "rebooting", false));
  assert(json_object_get_int(jget(out, "delay")) == 3 && state.writes == 1 && !state.held);
  json_object_put(out); puts("maintenance dispatcher memory-only queue checks passed"); return 0;
}
`);
    const built = spawnSync(compiler, [
      ...(win ? ['cc', '-target', 'x86_64-windows-gnu'] : []),
      '-std=c99', '-Wall', '-Wextra', '-Werror', '-I', src,
      ...(win ? ['-I', join(prefix, 'include')] : []),
      file, join(src, 'json_util.c'), '-o', binary,
      ...(win ? [library] : pkg.stdout.trim().split(/\s+/)),
    ], { cwd, encoding: 'utf8', timeout: 120000 });
    assert.equal(built.status, 0, built.error?.message || built.stderr || built.stdout);
    const ran = spawnSync(binary, [], { cwd, encoding: 'utf8', timeout: 10000 });
    assert.equal(ran.status, 0, ran.error?.message || ran.stderr || ran.stdout);
    assert.match(ran.stdout, /memory-only queue checks passed/);
  } finally {
    for (const name of ['queue.c', 'queue.exe', 'queue.pdb', 'queue']) {
      const output = join(cwd, name);
      if (existsSync(output)) unlinkSync(output);
    }
    if (!readdirSync(cwd).length) rmdirSync(cwd);
  }
});
