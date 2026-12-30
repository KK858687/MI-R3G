// SPDX-License-Identifier: GPL-2.0-only
// Execute only the C maintenance unit. Files, clocks, locks and services are in memory.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../package/r3g-ui/', import.meta.url));
const load = name => fs.readFileSync(path.join(root, name), 'utf8').replaceAll('\r\n', '\n');
const config = load('src/config.c');

test('schedule maintenance has an independent CLI and skips unscheduled rulesets in the timer', () => {
  assert.match(load('src/main.c'), /if \(argc == 2 && !strcmp\(argv\[1\], "--schedule-tick"\)\) return schedule_tick\(\);/);
  assert.match(load('src/r3g.h'), /int schedule_tick\(void\);/);
  assert.match(config, /^#include "schedule_tick.inc"$/m);
  assert.doesNotMatch(load('src/schedule_tick.inc'), /upnp|\/etc\/r3g-ui/i);
  assert.match(load('files/usr/sbin/r3g-upnp-timer'),
    /--upnp-tick\n\s*if \[ -f \/var\/run\/r3g-schedule\.state \]; then\s+\/usr\/sbin\/r3g-api --schedule-tick\s+fi\s+sleep 10/);
});

test('fw4 horizon: boot, daily expiry, clock steps, zone changes, guards and next-day recovery', t => {
  const win = process.platform === 'win32';
  const tools = path.join(process.env.LOCALAPPDATA || '', 'Temp/opencode/r3g-tools');
  const cc = win ? path.join(tools, 'zig-x86_64-windows-0.14.1/zig.exe') : 'cc';
  if (win ? !fs.existsSync(cc) : spawnSync(cc, ['--version']).status !== 0)
    return t.skip('Host C compiler unavailable');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'r3g-schedule-tick-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const harness = String.raw`
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
${load('src/r3g.h').match(/^#define R3G_RUNTIME .+$/m)[0]}
${config.match(/^#define RELOAD_TIMEOUT .+$/m)[0]}
${config.match(/^static bool decimal\([^;{}]*\)\s*\{[\s\S]*?^\}/m)[0]}
static const char *marker, *zone_now = "+0800";
static char saved_attempt[64];
static time_t wall_now, boot_now, zone_at;
static bool busy, locked, maintenance, appear_on_lock, pending, reboot, disabled, fail_write, fail_reload, hotplug, clock_error;
static int locks, probes, writes, reloads, logs;
static int global_lock(void) {
    assert(!locked); locks++; locked = !busy;
    if (locked && appear_on_lock) maintenance = true;
    return busy ? -1 : 7;
}
static void global_unlock(int fd) { assert(locked && fd == 7); locked = false; }
static bool maintenance_is_pending(void) { assert(locked); return maintenance; }
static bool apply_is_pending(void) { assert(locked); return pending; }
static bool path_exists(const char *file) {
    if (!strcmp(file, "/var/run/r3g-schedule.state")) return marker != NULL;
    assert(locked);
    if (!strcmp(file, R3G_RUNTIME "/reboot")) return reboot;
    assert(!strcmp(file, R3G_RUNTIME "/schedule.attempt")); return *saved_attempt != 0;
}
static bool read_text(const char *file, char *out, size_t size) {
    assert(locked);
    if (!path_exists(file)) return false;
    const char *s = !strcmp(file, "/var/run/r3g-schedule.state") ? marker : saved_attempt;
    if (strlen(s) >= size) return false;
    strcpy(out, s); return true;
}
static bool write_atomic(const char *file, const char *s, size_t size, unsigned mode) {
    assert(locked && !strcmp(file, R3G_RUNTIME "/schedule.attempt") && mode == 0600);
    assert(size == strlen(s) && size < sizeof(saved_attempt) && strchr(s, ':') && !strcmp(strchr(s, ':') + 1, marker));
    writes++;
    if (fail_write) return false;
    strcpy(saved_attempt, s); return true;
}
static int run_command(const char *const argv[], char *out, size_t capacity, unsigned timeout) {
    assert(locked && !maintenance && !pending && !reboot && !out && !capacity && !argv[2]);
    if (!strcmp(argv[0], "/etc/init.d/firewall")) {
        assert(!strcmp(argv[1], "enabled") && timeout == 3); probes++;
        if (hotplug) marker = NULL;
        return disabled;
    }
    assert(!strcmp(argv[0], "/sbin/fw4") && !strcmp(argv[1], "reload") && timeout == RELOAD_TIMEOUT);
    assert(!disabled && !fail_write && marker && !strcmp(marker, strchr(saved_attempt, ':') + 1));
    reloads++; return fail_reload;
}
static size_t zone_format(char *out, size_t cap, const char *fmt) {
    assert(!strcmp(fmt, "%z") && cap > strlen(zone_now)); strcpy(out, zone_now); return strlen(out);
}
static struct tm *fixture_localtime(const time_t *epoch, struct tm *dest) {
    zone_at = *epoch; return dest;
}
#define time(unused) wall_now
#define timespec fake_timespec
struct fake_timespec { time_t tv_sec; };
#define clock_gettime(id, dest) ((dest)->tv_sec = boot_now, (int)clock_error)
#define localtime_r fixture_localtime
#define strftime(out, cap, fmt, local) zone_format(out, cap, fmt)
#define syslog(level, message) (++logs)
#include "schedule_tick.inc"
static void tick(int status, int expected) {
    assert(schedule_tick() == status && !locked && reloads == expected);
}
int main(void) {
    tick(0, 0); assert(!locks);
    marker = "0 5 +0800\n";
    wall_now = 10; boot_now = 15; tick(0, 0);
    wall_now = 1704067200; busy = true; tick(1, 0); busy = false;
    pending = true; tick(0, 0); pending = false; reboot = true; tick(0, 0); reboot = false;
    maintenance = true; tick(0, 0); maintenance = false;
    appear_on_lock = true; tick(0, 0); assert(maintenance); appear_on_lock = false; maintenance = false;
    assert(!probes && !writes);
    disabled = true; tick(0, 0); disabled = false; assert(!writes);
    fail_write = true; tick(1, 0); fail_write = false;
    fail_reload = true; tick(1, 1); fail_reload = false;
    int count = probes;
    for (int i = 0; i < 100; i++) { wall_now += 10; boot_now += 10; tick(0, 1); }
    assert(probes == count && logs == 1 && writes == 2);
    marker = "1704068200 1015 +0800\n";
    wall_now += 86399; boot_now += 86399; tick(0, 1); assert(zone_at == 1704068200);
    wall_now++; boot_now++; tick(0, 2); tick(0, 2);
    marker = "1704154600 87415 +0800\n"; tick(0, 2);
    wall_now += 299; tick(0, 2); wall_now++; tick(0, 3);
    marker = "1704154900 87415 +0800\n"; wall_now -= 300; tick(0, 4);
    marker = "1704154600 87416 +0800\n"; boot_now++; wall_now++; tick(0, 4);
    zone_now = "-0330"; tick(0, 5);
    marker = "1704154601 87416 -0330\n"; tick(0, 5);
    count = probes;
    const char *bad[] = {"", "0 5 +2500\n", "0 5 +0160\n", "0 5 +0000\nextra", "0 5 +0800",
        "0  5 +0800\n", "0 5+0800\n", "0 4294967296 +0800\n", "0 999999 +0800\n", NULL};
    for (int i = 0; bad[i]; i++) { marker = bad[i]; tick(0, 5); }
    marker = "1 1 +0800\n"; clock_error = true; tick(0, 5); clock_error = false;
    assert(probes == count);
    hotplug = true; tick(0, 5); assert(!marker && probes == count + 1); tick(0, 5);
    hotplug = false; marker = "1 2 +0800\n"; fail_reload = true; tick(1, 6);
    fail_reload = false; wall_now += 172800; boot_now += 86399; tick(0, 6);
    boot_now++; tick(0, 7); tick(0, 7); assert(logs == 2);
    return 0;
}
`;
  const unit = path.join(dir, 'tick.c');
  const binary = path.join(dir, win ? 'tick.exe' : 'tick');
  fs.writeFileSync(unit, harness);
  const options = { cwd: dir, encoding: 'utf8', timeout: 90000 };
  const args = win ? ['cc', '-target', 'x86_64-windows-gnu'] : [];
  const build = spawnSync(cc, [...args, '-std=c99', '-Wall', '-Wextra', '-Werror', '-Wformat=2', '-Wshadow',
    '-I', path.join(root, 'src'), unit, '-o', binary], options);
  assert.equal(build.status, 0, build.error?.message || build.stderr);
  const run = spawnSync(binary, [], options);
  assert.equal(run.status, 0, run.error?.message || run.stderr);
});
