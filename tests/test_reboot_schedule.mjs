// SPDX-License-Identifier: GPL-2.0-only
// Production-derived real-json-c memory fixtures. No production executable,
// device operation, real /etc, service, reboot or host syscall writes are run.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const src = fileURLToPath(new URL('../package/r3g-ui/src/', import.meta.url));
const code = readFileSync(join(src, 'reboot_schedule.c'), 'utf8').replaceAll('\r\n', '\n');
const header = readFileSync(join(src, 'reboot_schedule.h'), 'utf8');
const masked = code.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\*[\s\S]*?\*\/|\/\/[^\n]*/g,
  text => text.replace(/[^\n]/g, ' '));
function definition(name) {
  const match = new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{`, 'm').exec(masked);
  assert(match, `missing ${name}`);
  let depth = 0;
  for (let i = masked.indexOf('{', match.index); i < masked.length; i++) {
    if (masked[i] === '{') depth++;
    if (masked[i] === '}' && --depth === 0) return code.slice(match.index, i + 1);
  }
  assert.fail(`unterminated ${name}`);
}
const definitions = names => names.split(' ').map(definition).join('\n');
const constants = code.match(/^#define RS_[^\n]+/gm).join('\n');
const structs = code.slice(code.indexOf('enum rs_mode '), code.indexOf('static struct rs_observation rs_watch;'));
const pureNames = 'rs_fail rs_keys rs_string rs_number rs_digits rs_month_days rs_date_valid rs_date_parse rs_minute rs_config_parse rs_config_json rs_config_equal rs_civil rs_civil_valid rs_state_parse rs_state_json rs_day_next rs_weekday rs_resolve rs_unused rs_next rs_name rs_uint rs_offset rs_rule rs_zone_valid rs_observe rs_public';

test('standalone API owns its locks, has exact state/readonly fields and never executes commands', () => {
  for (const name of ['get', 'set', 'tick']) {
    assert.match(header, new RegExp(`reboot_schedule_${name}\\(`));
    const body = definition(`reboot_schedule_${name}`);
    assert.equal((body.match(/global_lock\(\)/g) || []).length, 1);
    assert.match(body, /global_unlock\(lock\)/);
  }
  assert.doesNotMatch(masked, /\b(?:system|popen|fork|execl|execvp|run_command|queue_reboot|write_atomic)\s*\(/);
  assert.doesNotMatch(definition('reboot_schedule_set'), /rs_queue\(/);
  assert.doesNotMatch(code, /"(?:crontab|\/bin\/sh|\/etc\/crontabs\/root)"/);
  assert.deepEqual([...definition('rs_public').matchAll(/state = "([a-z_]+)"/g)].map(m => m[1]).sort(),
    ['armed', 'busy', 'clock_untrusted', 'disabled', 'expired', 'unavailable', 'unavailable'].sort());
  for (const field of ['available', 'clock_trusted', 'timezone', 'local_time', 'next_at'])
    assert.match(definition('rs_public'), new RegExp(`"${field}"`));
  assert.match(definition('rs_public'), /%Y-%m-%d %H:%M:%S/);
  assert.match(definition('rs_config_parse'), /rs_keys\(o, keys, 5\)/);
});

test('anchored private persistence is strict and GET never creates, chmods, writes or repairs stores', () => {
  assert.match(code, /\{"etc", "r3g-ui", "reboot-schedule"\}/);
  const get = definition('reboot_schedule_get');
  assert.doesNotMatch(get, /rs_write|rs_create|mkdir|chmod|rs_queue/);
  for (const name of ['rs_store_open', 'rs_store_current', 'rs_read_file'])
    assert.doesNotMatch(definition(name), /rs_write|rs_create|mkdir|chmod|O_CREAT/);
  assert.match(definition('rs_store_open'), /geteuid\(\) != 0/);
  assert.match(definition('rs_store_open'), /O_NOFOLLOW/);
  assert.match(definition('rs_regular'), /st_nlink == 1/);
  assert.match(definition('rs_regular'), /0600/);
  assert.match(definition('rs_directory'), /0700/);
  assert.match(definition('rs_read_file'), /parse_json_request\(text, used\)/);
  assert.match(definition('rs_read_file'), /RS_MAX_FILE/);
  assert.match(definition('rs_load'), /config && state && rs_config_parse/);
  assert.match(definition('rs_state_parse'), /rs_config_equal\(config, &binding\)/);
  assert.match(get, /loaded && rs_store_available\(&store\) && rs_execution_available\(\)/);
});

test('consumption is durable before fixed no-replacement marker publication and never retries a slot', () => {
  const tick = definition('reboot_schedule_tick'), write = definition('rs_write_file'), queue = definition('rs_queue');
  assert(tick.indexOf('rs_observe(') < tick.indexOf('rs_busy()'));
  assert(tick.indexOf('state.consumed_at =') < tick.indexOf('rs_write_file('));
  assert(tick.indexOf('rs_write_file(') < tick.indexOf('rs_queue()'));
  assert(tick.indexOf('rs_store_close(&store)') < tick.indexOf('rs_queue()'));
  assert(write.indexOf('fsync(fd)') < write.indexOf('renameat('));
  assert(write.indexOf('renameat(') < write.indexOf('fsync(store->fd[3])'));
  assert.match(queue, /linkat\(directory, temp, directory, "reboot", 0\)/);
  assert.doesNotMatch(queue, /renameat|O_TRUNC/);
  assert.match(definition('rs_observe'), /slot > w->wall/);
  assert.match(definition('rs_observe'), /w->high_utc/);
  assert.match(definition('rs_observe'), /w->high_civil/);
  assert.match(definition('rs_unused'), /s->consumed_at/);
  assert.match(definition('rs_unused'), /s->consumed_civil/);
});

test('clock trust is read-only kernel evidence, separate from execution capability and calendar age', () => {
  const clock = definition('rs_clock_read'), capability = definition('rs_execution_available');
  assert.match(clock, /memset\(&tx, 0, sizeof\(tx\)\)/);
  assert.match(clock, /adjtimex\(&tx\)/);
  assert.match(clock, /STA_UNSYNC/);
  assert.match(clock, /TIME_ERROR/);
  assert.match(clock, /CLOCK_BOOTTIME/);
  assert.doesNotMatch(clock, /tx\.modes\s*=\s*[^0]|tx\.status\s*=/);
  assert.match(capability, /F_GETLK/);
  assert.match(capability, /pid != lease\.l_pid/);
  assert.match(capability, /R3G_WATCHDOG_MAX_AGE_MS/);
  assert.match(definition('rs_timezone'), /uci_load\(ctx, "system", &pkg\)/);
  assert.match(definition('rs_timezone'), /setenv\("TZ", zone, 1\)/);
  assert.doesNotMatch(definition('rs_timezone'), /uci_save|uci_commit|run_command/);
});

function compileRun(t, fixture, body) {
  const win = process.platform === 'win32';
  const base = win ? join(process.env.LOCALAPPDATA || '', 'Temp', 'opencode') : tmpdir();
  const tools = join(base, 'r3g-tools'), prefix = join(tools, 'staging-win');
  const compiler = win ? join(tools, 'zig-x86_64-windows-0.14.1', 'zig.exe') : process.env.CC || 'cc';
  const library = join(prefix, 'lib', 'libjson-c.a');
  const pkg = !win && spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
  if (win ? !existsSync(compiler) || !existsSync(library) : pkg.status !== 0) {
    t.skip('Existing compiler and real json-c required; no downloads or replacement libraries.'); return;
  }
  const cwd = mkdtempSync(join(base, 'r3g-reboot-schedule-'));
  const file = join(cwd, 'fixture.c'), binary = join(cwd, win ? 'fixture.exe' : 'fixture');
  try {
    writeFileSync(file, body.replace('/* FIXTURE */', readFileSync(new URL(`./fixtures/${fixture}`, import.meta.url), 'utf8')));
    const built = spawnSync(compiler, [
      ...(win ? ['cc', '-target', 'x86_64-windows-gnu'] : []), '-std=c99', '-Wall', '-Wextra', '-Werror',
      '-Wno-unused-function', '-I', src, ...(win ? ['-I', join(prefix, 'include')] : []),
      file, join(src, 'json_util.c'), join(src, 'request.c'), '-o', binary,
      ...(win ? [library, '-lm'] : pkg.stdout.trim().split(/\s+/)),
    ], { cwd, encoding: 'utf8', timeout: 120000 });
    assert.equal(built.status, 0, built.error?.message || built.stderr || built.stdout);
    const ran = spawnSync(binary, [], { cwd, encoding: 'utf8', timeout: 20000 });
    assert.equal(ran.status, 0, ran.error?.message || ran.stderr || ran.stdout);
    assert.match(ran.stdout, /reboot schedule .* passed/);
    t.diagnostic(ran.stdout.trim());
  } finally {
    for (const name of ['fixture.c', 'fixture.exe', 'fixture.pdb', 'fixture']) {
      const path = join(cwd, name); if (existsSync(path)) unlinkSync(path);
    }
    if (!readdirSync(cwd).length) rmdirSync(cwd);
  }
}

const preamble = `#include "r3g.h"
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#ifdef _WIN32
#define localtime_r(t, out) (localtime_s(out, t) == 0 ? (out) : NULL)
#endif
${constants}
${structs}
static bool rs_busy(void);
${definitions(pureNames)}
`;

test('real json-c plus real libc calendar, leap/month/year, weekday, POSIX TZ and DST round-trip checks', t => {
  compileRun(t, 'reboot_schedule_calendar.c', `${preamble}\n/* FIXTURE */`);
});

test('serialization preserves parser-valid time/date edges and rejects invalid internal integers', t => {
  compileRun(t, 'reboot_schedule_serialization.c', `${preamble}\n/* FIXTURE */`);
});

test('production APIs/tick with memory storage and syscall boundaries cover locks, drafts and at-most-once failures', t => {
  compileRun(t, 'reboot_schedule_queue.c', `${preamble}
static struct rs_observation rs_watch;
static void rs_store_init(struct rs_store *store);
static bool rs_store_close(struct rs_store *store);
static bool rs_load(struct rs_store *store, struct rs_config *c, struct rs_state *s);
static void rs_clock_read(struct rs_clock *clock);
static bool rs_write_file(struct rs_store *store, unsigned index, json_object *o);
static bool rs_store_current(const struct rs_store *store);
static bool rs_store_available(const struct rs_store *store);
static bool rs_destination(const struct rs_store *store, unsigned index);
static bool rs_execution_available(void);
static bool rs_queue(void);
${definitions('reboot_schedule_get reboot_schedule_set reboot_schedule_tick')}
/* FIXTURE */`);
});

test('production clock reader with adjtimex/BOOTTIME boundaries fails closed without trusted evidence', t => {
  compileRun(t, 'reboot_schedule_clock.c', `#include "r3g.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#ifdef _WIN32
#define localtime_r(t, out) (localtime_s(out, t) == 0 ? (out) : NULL)
#endif
${constants}
${structs}
/* FIXTURE_DECLARATIONS */
${definition('rs_clock_read')}
/* FIXTURE */`.replace('/* FIXTURE_DECLARATIONS */', `
 /* All system headers are already included. Only the extracted reader and
  * fixture below use this private type; no kernel timex ABI is exercised. */
 #define timex fixture_timex
 struct fixture_timex { unsigned modes; int status; };
 #ifndef STA_UNSYNC
 #define STA_UNSYNC 64
 #endif
 #ifndef TIME_ERROR
 #define TIME_ERROR 5
 #endif
#ifndef CLOCK_BOOTTIME
#define CLOCK_BOOTTIME 7001
#endif
static bool rs_timezone(char out[81]);
static int fixture_adjtimex(struct timex *tx);
static int fixture_clock_gettime(int clock_id, struct timespec *out);
#define adjtimex fixture_adjtimex
#define clock_gettime fixture_clock_gettime
`));
});

test('production dirfd reader/writer/marker and health probe reject unsafe files and fail fsync boundaries', t => {
  const fixture = readFileSync(new URL('./fixtures/reboot_schedule_storage.c', import.meta.url), 'utf8');
  const [declarations, cases] = fixture.split('/* PRODUCTION_BOUNDARY */');
  assert(cases);
  compileRun(t, 'reboot_schedule_storage.c', `#include "r3g.h"
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/types.h>
${declarations}
${constants}
${structs}
static const char *const rs_parts[] = {"etc", "r3g-ui", "reboot-schedule"};
static const char *const rs_names[] = {RS_CONFIG, RS_STATE};
${definitions('rs_fail rs_keys rs_string rs_number rs_digits rs_month_days rs_date_valid rs_date_parse rs_minute rs_config_parse rs_config_json rs_config_equal rs_civil rs_civil_valid rs_state_parse rs_state_json rs_inode rs_same rs_directory rs_regular rs_store_init rs_store_close rs_store_current rs_store_open rs_store_available rs_destination rs_read_file rs_load rs_create_dirs rs_suffix rs_write_file rs_execution_available rs_queue')}
${cases}`);
});

test('tick initializes an invalid due sentinel and rejects it before busy or durable consumption', () => {
  const tick = definition('reboot_schedule_tick');
  assert.match(tick, /time_t due = 0;/);
  const observe = 'if (!rs_observe(&rs_watch, &config, &state, &clock, &due, civil)) goto done;';
  const guard = 'if ((int64_t)due < RS_MIN_SLOT || (int64_t)due > RS_MAX_EPOCH) {\n        result = 1; goto done;\n    }';
  assert(tick.includes(observe)); assert(tick.includes(guard));
  assert(tick.indexOf(observe) < tick.indexOf(guard));
  assert(tick.indexOf(guard) < tick.indexOf('rs_busy()'));
  assert(tick.indexOf(guard) < tick.indexOf('state.consumed_at ='));
});

// Separate strict fixture: only transitively used production helpers, no new
// warning suppression. The old fixture compiler and all old assertions remain.
function strictDueRun(t, body, rejection = '') {
  const win = process.platform === 'win32';
  const base = win ? join(process.env.LOCALAPPDATA || '', 'Temp', 'opencode') : tmpdir();
  const tools = join(base, 'r3g-tools'), prefix = join(tools, 'staging-win');
  const compiler = win ? join(tools, 'zig-x86_64-windows-0.14.1', 'zig.exe') : process.env.CC || 'cc';
  const library = join(prefix, 'lib', 'libjson-c.a');
  const pkg = !win && spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
  if (win ? !existsSync(compiler) || !existsSync(library) : pkg.status !== 0) {
    t.skip('Existing compiler and real json-c required; no downloads or replacement libraries.'); return;
  }
  const cwd = mkdtempSync(join(base, 'r3g-reboot-due-'));
  const file = join(cwd, 'fixture.c'), binary = join(cwd, win ? 'fixture.exe' : 'fixture');
  try {
    writeFileSync(file, body);
    const built = spawnSync(compiler, [
      ...(win ? ['cc', '-target', 'x86_64-windows-gnu'] : []),
      '-std=c99', '-O2', '-Wall', '-Wextra', '-Werror', '-I', src,
      ...(win ? ['-I', join(prefix, 'include')] : []),
      file, join(src, 'json_util.c'), join(src, 'request.c'), '-o', binary,
      ...(win ? [library, '-lm'] : pkg.stdout.trim().split(/\s+/)),
    ], { cwd, encoding: 'utf8', timeout: 120000 });
    assert.equal(built.status, 0, built.error?.message || built.stderr || built.stdout);
    const ran = spawnSync(binary, [], { cwd, encoding: 'utf8', timeout: 20000 });
    assert.ifError(ran.error);
    if (rejection) {
      assert.equal(ran.status, 2, ran.stderr || ran.stdout);
      assert.match(ran.stderr, new RegExp(rejection));
      t.diagnostic(`strict due mutation rejected: ${rejection}`);
    } else {
      assert.equal(ran.status, 0, ran.stderr || ran.stdout);
      assert.match(ran.stdout, /reboot schedule strict due passed/);
      t.diagnostic(ran.stdout.trim());
    }
  } finally {
    for (const name of ['fixture.c', 'fixture.exe', 'fixture.pdb', 'fixture']) {
      const path = join(cwd, name); if (existsSync(path)) unlinkSync(path);
    }
    if (!readdirSync(cwd).length) rmdirSync(cwd);
  }
}

function strictDueBody(observer, tick) {
  const helpers = definitions('rs_month_days rs_date_valid rs_civil rs_weekday rs_resolve rs_unused rs_config_json rs_state_json');
  const fixture = readFileSync(new URL('./fixtures/reboot_schedule_due.c', import.meta.url), 'utf8');
  return `#include "r3g.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <sys/stat.h>
#ifdef _WIN32
#define localtime_r(t, out) (localtime_s(out, t) == 0 ? (out) : NULL)
#endif
${constants}
${structs}
static struct rs_observation rs_watch;
${helpers}
${observer}
${fixture.replace('/* PRODUCTION_TICK */', tick)}
`;
}

test('strict optimized memory-only due contract, exact slot, no-due and final durability deadline', t => {
  const observer = definition('rs_observe').replace('static bool rs_observe(', 'static bool rs_observe_real(');
  strictDueRun(t, strictDueBody(observer, definition('reboot_schedule_tick')));
});

test('strict due regression rejects missing guard, missing observation gate, wrong slot and late queue mutations', t => {
  const observer = definition('rs_observe').replace('static bool rs_observe(', 'static bool rs_observe_real(');
  const tick = definition('reboot_schedule_tick');
  const replace = (text, before, after) => {
    assert.equal(text.split(before).length, 2, `mutation anchor must occur once: ${before}`);
    return text.replace(before, after);
  };
  const guard = '    if ((int64_t)due < RS_MIN_SLOT || (int64_t)due > RS_MAX_EPOCH) {\n        result = 1; goto done;\n    }\n';
  const variants = [
    [observer, replace(tick, guard, ''), 'due:true-no-output:'],
    [observer, replace(tick, 'if (!rs_observe(&rs_watch, &config, &state, &clock, &due, civil)) goto done;',
      '(void)rs_observe(&rs_watch, &config, &state, &clock, &due, civil);'), 'due:exact-slot:'],
    [replace(observer, '*due = slot; fire = true;', '*due = clock->now; fire = true;'), tick, 'due:exact-slot:'],
    [observer, replace(tick, '(int64_t)after.now >= (int64_t)due + RS_WINDOW',
      '(int64_t)after.now > (int64_t)due + RS_WINDOW'), 'due:after-due-plus-five:'],
  ];
  for (const [observation, execution, rejection] of variants) {
    strictDueRun(t, strictDueBody(observation, execution), rejection);
  }
});
