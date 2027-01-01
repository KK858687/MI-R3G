// SPDX-License-Identifier: GPL-2.0-only
// Production-entry extraction. All filesystem/command/auth effects are explicit
// in-memory boundaries. NEVER executes the production CGI, watchdog or recovery.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const src = fileURLToPath(new URL('../package/r3g-ui/src/', import.meta.url));
const read = name => readFileSync(join(src, name), 'utf8').replaceAll('\r\n', '\n');
const main = read('main.c'), maintenance = read('maintenance.c'), backend = read('reboot_schedule.c');
const auth = read('auth.c');
function definition(source, name) {
  const mask = source.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\*[\s\S]*?\*\/|\/\/[^\n]*/g,
    text => text.replace(/[^\n]/g, ' '));
  const match = new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{`, 'm').exec(mask);
  assert(match, `missing production ${name}`);
  let depth = 0;
  for (let i = mask.indexOf('{', match.index); i < mask.length; i++) {
    if (mask[i] === '{') depth++;
    if (mask[i] === '}' && --depth === 0) return source.slice(match.index, i + 1);
  }
  assert.fail(`unterminated ${name}`);
}
const definitions = (source, names) => names.split(' ').map(name => definition(source, name)).join('\n');
const constants = source => source.match(/^#define (?:M|RS)_[^\n]+/gm).join('\n');
const table = maintenance.slice(maintenance.indexOf('struct m_file '), maintenance.indexOf('static bool m_fail'));
const parseNames = 'm_fail m_utf8 m_text m_ws m_hex4 m_string m_scalar m_value m_parse m_keys m_equal_string';
const rebootNames = 'm_reboot_path m_reboot_number m_reboot_string m_reboot_digits m_reboot_date m_reboot_time m_reboot_config m_reboot_pair';
const preamble = `#include "r3g.h"
#include "maintenance.h"
#include "reboot_schedule.h"
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
`;
function fixture(name) { return readFileSync(new URL(`./fixtures/reboot_schedule_integration_${name}.c`, import.meta.url), 'utf8'); }
function compileRun(t, name, body) {
  const win = process.platform === 'win32';
  const base = win ? join(process.env.LOCALAPPDATA || '', 'Temp', 'opencode') : tmpdir();
  const tools = join(base, 'r3g-tools'), prefix = join(tools, 'staging-win');
  const compiler = win ? join(tools, 'zig-x86_64-windows-0.14.1', 'zig.exe') : process.env.CC || 'cc';
  const library = join(prefix, 'lib/libjson-c.a');
  const pkg = !win && spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
  if (win ? !existsSync(compiler) || !existsSync(library) : pkg.status !== 0) {
    t.skip('Requires existing compiler/real json-c; no download or substitute library.'); return;
  }
  const cwd = mkdtempSync(join(base, 'r3g-reboot-integration-'));
  const file = join(cwd, 'fixture.c'), binary = join(cwd, win ? 'fixture.exe' : 'fixture');
  try {
    writeFileSync(file, body);
    const built = spawnSync(compiler, [...(win ? ['cc', '-target', 'x86_64-windows-gnu'] : []),
      '-std=c99', '-Wall', '-Wextra', '-Werror', '-Wformat=2', '-Wshadow', '-Wno-unused-function',
      '-I', src, ...(win ? ['-I', join(prefix, 'include')] : []), file,
      join(src, 'json_util.c'), join(src, 'request.c'), '-o', binary,
      ...(win ? [library, '-lm', '-lws2_32'] : pkg.stdout.trim().split(/\s+/))], { cwd, encoding: 'utf8', timeout: 120000 });
    assert.equal(built.status, 0, `${name}: ${built.error?.message || built.stderr || built.stdout}`);
    const ran = spawnSync(binary, [], { cwd, encoding: 'utf8', timeout: 30000 });
    assert.equal(ran.status, 0, `${name}: ${ran.error?.message || ran.stderr || ran.stdout}`);
    assert.match(ran.stdout, /reboot integration .* passed/); t.diagnostic(ran.stdout.trim());
  } finally {
    for (const name of ['fixture.c', 'fixture', 'fixture.exe', 'fixture.pdb']) {
      const path = join(cwd, name); if (existsSync(path)) unlinkSync(path);
    }
    if (!readdirSync(cwd).length) rmdirSync(cwd);
  }
}

test('static routing uses authenticated strict entry and preserves manual reboot queue semantics', () => {
  const entry = definition(main, 'main');
  assert.match(main, /#include "reboot_schedule.h"/);
  assert.match(entry, /bool reboot_schedule = !strcmp\(action, "reboot\.schedule"\)/);
  assert.match(entry, /!maintenance && !reboot_schedule\)/);
  assert.match(entry, /else if \(reboot_schedule\) data = post \? reboot_schedule_set\(body, &error\) : reboot_schedule_get\(&error\)/);
  const invoke = entry.indexOf('reboot_schedule_set(body, &error)');
  for (const gate of ['auth_request_allowed(&error)', 'read_body(action, &error)', 'auth_load(&session, &error)',
    'if (!authenticated)', 'secure_equal(session.csrf, env("HTTP_X_CSRF_TOKEN"))', 'post && maintenance_is_pending()'])
    assert(entry.indexOf(gate) >= 0 && entry.indexOf(gate) < invoke, gate);
  assert.doesNotMatch(definition(main, 'config_action'), /reboot\.schedule/);
  assert.doesNotMatch(entry, /global_lock\(/);
  assert.match(definition(main, 'queue_reboot'), /add_int\(out, "delay", 3\)/);
  assert.doesNotMatch(entry, /--reboot-schedule-tick/);
});

test('real production dispatcher/body parser with memory auth and storage rejects forged/readonly writes', t => {
  const text = fixture('dispatch');
  const structs = backend.slice(backend.indexOf('enum rs_mode '), backend.indexOf('static struct rs_observation rs_watch;'));
  const pure = 'rs_fail rs_keys rs_string rs_number rs_digits rs_month_days rs_date_valid rs_date_parse rs_minute rs_config_parse rs_config_json rs_config_equal rs_civil rs_civil_valid rs_state_parse rs_state_json rs_day_next rs_weekday rs_resolve rs_unused rs_next rs_public';
  compileRun(t, 'dispatch', `${preamble}\n${text.replace('/* PRODUCTION_ENTRY */',
    definitions(main, 'env get_action read_body upnp_mapping_action config_action keys_only queue_reboot') + '\n' +
    definition(auth, 'in_subnet') + '\n' + definition(auth, 'auth_request_allowed') + '\n' +
    definition(main, 'main').replace(/^int main\(/, 'static int fixture_cgi_entry('))
    .replace('/* PRODUCTION_SCHEDULE */', `${constants(backend)}\n${structs}\nstatic bool rs_busy(void);\n${definitions(backend, pure)}`)
    .replace('/* PRODUCTION_SCHEDULE_API */', definitions(backend, 'reboot_schedule_get reboot_schedule_set'))}`);
});

test('production watchdog cycle denies second owner, health loss and stale countdown consumption', t => {
  const text = fixture('watchdog');
  compileRun(t, 'watchdog', `${preamble}\n${text.replace('/* PRODUCTION_CYCLE */', definition(main, 'watchdog_cycle'))}`);
});

test('backup schema matches backend config/state validation and exact old/new whitelist', t => {
  const rsStructs = backend.slice(backend.indexOf('enum rs_mode '), backend.indexOf('static struct rs_observation rs_watch;'));
  const rsPure = 'rs_keys rs_string rs_number rs_digits rs_month_days rs_date_valid rs_date_parse rs_minute rs_config_parse rs_config_equal rs_civil_valid rs_state_parse';
  const text = fixture('backup');
  compileRun(t, 'backup', `${preamble}\n${constants(maintenance)}\n${table}\n${maintenance.match(/^struct m_scan[^\n]+/m)[0]}
${definitions(maintenance, parseNames + ' ' + rebootNames)}
${constants(backend)}\n${rsStructs}\n${definitions(backend, rsPure)}
${text.replace('/* PRODUCTION_VALIDATORS */', definitions(maintenance, 'm_file_valid m_backup_valid'))}`);
});

test('production restore merges consumption, preserves legacy and keeps failed/uncertain rollback blocked', t => {
  const text = fixture('restore');
  compileRun(t, 'restore', `${preamble}\n${constants(maintenance)}\n${table}\n${maintenance.match(/^struct m_scan[^\n]+/m)[0]}
${definitions(maintenance, parseNames + ' ' + rebootNames)}
${text.replace('/* PRODUCTION_VALIDATORS */', definitions(maintenance, 'm_file_valid m_backup_valid'))
    .replace('/* PRODUCTION_RESTORE */', maintenance.match(/^struct m_old[^\n]+/m)[0] + '\n' +
      definitions(maintenance, 'm_old_free m_reboot_restore_plan m_restore_failed_record m_restore'))}`);
});

test('root-only schedule storage and upgrade/install boundaries remain explicit', () => {
  const parent = definition(maintenance, 'm_reboot_parent');
  assert.match(parent, /geteuid\(\) != 0/);
  assert.match(parent, /O_NOFOLLOW/); assert.match(parent, /0700/); assert.doesNotMatch(parent, /chmod/);
  assert.match(definition(maintenance, 'm_open'), /st->st_uid != 0/);
  assert.match(definition(maintenance, 'm_open'), /secret \|\| schedule/);
  assert.match(definition(maintenance, 'm_read'), /m_same\(&st, &named\)/);
  assert.doesNotMatch(definition(maintenance, 'maintenance_backup'), /m_reboot_parent\(true/);
  assert.match(definition(maintenance, 'm_restore'), /restore_blocked/);
  assert.match(definition(maintenance, 'maintenance_watchdog'), /m_restore_failed_record\(&r, "RESTORED_REBOOT_UNCERTAIN"\)/);
  const make = readFileSync(new URL('../package/r3g-ui/Makefile', import.meta.url), 'utf8');
  assert.match(make, /\$\(PKG_BUILD_DIR\)\/\*\.c/);
  assert.match(make, /\.\/files\/www\/assets\/\*/);
});
