// SPDX-License-Identifier: GPL-2.0-only
// Host-only C unit: real json-c, request scanner, input validators and setter.
// All filesystem, service and group lookups are confined to memory.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const src = fileURLToPath(new URL('../package/r3g-ui/src/', import.meta.url));
const load = name => fs.readFileSync(path.join(src, name), 'utf8').replaceAll('\r\n', '\n');
function definitions(file, names) {
  const source = load(file);
  return names.split(' ').map(name => {
    const match = source.match(new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{[\\s\\S]*?^\\}`, 'm'));
    assert.ok(match, `Missing C definition: ${name}`);
    return match[0];
  }).join('\n');
}

const row = { name: '晚间', mac: '02:aa:bb:cc:dd:ee', enabled: true, schedule: { mode: 'group', name: '' } };
const weekly = { mode: 'weekly', days: ['6', '0'], start: '22:30', end: '02:30' };
const period = { mode: 'period', start: '2028-02-29T01:00', end: '2028-03-01T12:00' };
const named = { ...row, schedule: { mode: 'group', name: 'night' } };
const array = n => Array.from({ length: n }, (_, i) => ({ ...row, name: `r${i}` }));
const literal = value => JSON.stringify(JSON.stringify(value));
const doc = (...rules) => literal({ rules });
const rejects = [
  doc(row, row), doc(...array(33)), literal({ rules: [], extra: true }), literal({}),
  ...[{ name: '' }, { name: ' name' }, { name: 'x'.repeat(49) }, { terminal: null },
    { terminal: 't\n' }, { terminal: '甲'.repeat(22) }, { enabled: 0 }, { enabled: undefined },
    { mac: '00:00:00:00:00:00' }, { mac: '01:AA:BB:CC:DD:EE' }, { mac: 'AA:BB:CC:DD:EE' },
    { group: 'devices' }, { mac: '', group: '' }, { mac: '', group: 'empty' },
    { mac: '', group: 'missing', enabled: false }, { mac: '', group: null },
    { direction: 'WAN' }, { outlet: 'WAN' }, { outlet: 'wan6' }, { outlet: '' },
    { outlet: 'all ' }, { outlet: null }, { outlet: false }, { outlet: 2 }, { outlet: ['wan'] },
    { enabled: false, outlet: 'lan' },
    { schedule: undefined }, { schedule: { mode: 'group' } },
    { enabled: false, schedule: { mode: 'group', name: 'missing' } },
    { schedule: { ...weekly, days: ['2', '2'] } }, { schedule: { ...weekly, days: [0] } },
    { schedule: { ...weekly, start: '24:00' } }, { schedule: { ...weekly, end: weekly.start } },
    { schedule: { ...period, start: '2027-02-29T00:00' } }, { schedule: { ...period, end: period.start } },
  ].map(change => doc({ ...row, ...change })),
];

test('MAC access validation, time references, staging, successful apply and rollback', t => {
  const win = process.platform === 'win32';
  const tools = path.join(process.env.LOCALAPPDATA || '', 'Temp/opencode/r3g-tools');
  const prefix = path.join(tools, 'staging-win');
  const compiler = win ? path.join(tools, 'zig-x86_64-windows-0.14.1/zig.exe') : 'cc';
  const lib = path.join(prefix, 'lib/libjson-c.a');
  const pkg = !win && spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
  if (win ? !fs.existsSync(compiler) || !fs.existsSync(lib) : pkg.status !== 0 || spawnSync(compiler, ['--version']).status !== 0)
    return t.skip('Requires a host compiler and real json-c development library.');
  const harness = String.raw`
#include "r3g.h"
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#define localtime_r(t, tm) (localtime_s(tm, t) == 0 ? (tm) : NULL)
#endif
${load('config.c').match(/^#define (?:MAX_NAT_POLICY_NAME|RELOAD_TIMEOUT|FW4_RULESET_TEMPLATE) .+$/gm).join('\n')}
${definitions('validate.c', 'v_mac v_clean_string')}
${definitions('config.c', 'fail invalid object_keys string_value string_field nat_policy_array nat_policy_name nat_policy_name_index')}
${definitions('time_groups.inc', 'time_group_minutes time_group_days time_group_keep_reference')}
${definitions('connection_limits.inc', 'cl_local_epoch cl_schedule')}
static struct api_error err;
static char saved[R3G_MAX_BODY + 1], staged[R3G_MAX_BODY + 1], before[R3G_MAX_BODY + 1];
static int checks, writes, reloads, disabled, reject_check, fail_commit, fail_reload, fail_restore;
static json_object *stored_groups, *stored_mac_groups;
static json_object *read_time_groups(struct api_error *e) { (void)e; return json_object_get(stored_groups); }
static json_object *read_mac_groups(struct api_error *e) { (void)e; return json_object_get(stored_mac_groups); }
static bool safe_fixed_directory(const char *s) { return !strcmp(s, "/etc/r3g-ui"); }
static bool private_directory(const char *s, const char *parent) {
    return safe_fixed_directory(s) && !strcmp(parent, "/etc");
}
static bool runtime_directory(void) { return true; }
static bool sync_directory(const char *s) { return safe_fixed_directory(s); }
struct fixture_stat { unsigned st_uid, st_nlink, st_mode; };
static int fixture_lstat(const char *file, struct fixture_stat *s);
static int fixture_unlink(const char *file);
#define stat fixture_stat
#define lstat fixture_lstat
#define geteuid() 0
#define access(file, mode) (0)
#define unlink fixture_unlink
#define S_ISREG(mode) ((mode) == 0600)
#include "mac_access_schedule.inc"
static int fixture_lstat(const char *file, struct fixture_stat *s) {
    assert(!strcmp(file, MAC_ACCESS_FILE));
    if (!*saved) { errno = ENOENT; return -1; }
    *s = (struct fixture_stat){0, 1, 0600}; return 0;
}
static int fixture_unlink(const char *file) {
    if (!strcmp(file, MAC_ACCESS_CANDIDATE)) { assert(*staged); *staged = 0; }
    else { assert(!strcmp(file, MAC_ACCESS_FILE)); *saved = 0; }
    return 0;
}
bool read_text(const char *file, char *buffer, size_t size) {
    if (!strcmp(file, FW4_RULESET_TEMPLATE)) strcpy(buffer, "r3g-schedule.uc r3g-mac-access.uc");
    else { assert(!strcmp(file, MAC_ACCESS_FILE) && strlen(saved) < size); strcpy(buffer, saved); }
    return true;
}
bool write_atomic(const char *file, const char *data, size_t size, unsigned mode) {
    assert(size == strlen(data) && size <= R3G_MAX_BODY && mode == 0600);
    if (!strcmp(file, MAC_ACCESS_CANDIDATE)) {
        assert(!*staged && !checks); strcpy(staged, data); return true;
    }
    assert(!strcmp(file, MAC_ACCESS_FILE) && checks == 1 && !*staged && !reject_check);
    if (++writes == 2 && fail_restore) return false;
    strcpy(saved, data);
    return !(writes == 1 && fail_commit); /* rename succeeded but sync failed */
}
int run_command(const char *const argv[], char *out, size_t capacity, unsigned timeout) {
    assert(!out && !capacity && timeout);
    if (!strcmp(argv[0], "/etc/init.d/firewall")) {
        assert(!strcmp(argv[1], "enabled") && !argv[2]); return disabled;
    }
    if (!strcmp(argv[0], "/bin/sh")) {
        assert(!strcmp(argv[1], "-c") && !strcmp(argv[2], "R3G_MAC_ACCESS_CANDIDATE=1 exec /sbin/fw4 check") && !argv[3]);
        assert(*staged && !strcmp(before, saved) && !writes && !checks); checks++; return reject_check;
    }
    assert(!strcmp(argv[0], "/sbin/fw4") && !strcmp(argv[1], "reload") && !argv[2]);
    assert(!*staged && checks == 1 && writes && reloads < 2);
    if (reloads == 1) assert(!strcmp(before, saved));
    return ++reloads <= fail_reload;
}
static void submit(const char *data, int status, const char *code) {
    json_object *body = parse_json_request(data, strlen(data));
    assert(body && !*staged);
    checks = writes = reloads = 0; memset(&err, 0, sizeof(err)); strcpy(before, saved);
    json_object *result = set_mac_access(body, &err);
    if (err.status != status || strcmp(err.code, code))
        fprintf(stderr, "Expected %d %s, got %d %s: %s for %s\n", status, code, err.status, err.code, err.message, data);
    assert(!*staged && err.status == status && !strcmp(err.code, code));
    if (!status) assert(result && jbool(result, "applied", false) && writes == 1 && reloads == 1);
    else assert(!result);
    if (status == 400 || status == 409) assert(!checks && !writes && !reloads && !strcmp(before, saved));
    json_object_put(result); json_object_put(body);
}
int main(void) {
    const char *with_nul = ${doc({ ...row, outlet: 'wan\u0000' })};
    assert(!parse_json_request(with_nul, strlen(with_nul)));
    stored_groups = json_tokener_parse(${literal({ groups: [{ name: 'night', ...weekly }] })});
    stored_mac_groups = json_tokener_parse(${literal({ groups: [
      { name: 'devices', addresses: ['02:AA:BB:CC:DD:EE'] }, { name: 'empty', addresses: [] }
    ] })});
    assert(stored_groups && stored_mac_groups);
    json_object *out = get_mac_access(&err);
    assert(jbool(out, "available", false) && !*jstr(out, "reason") && !json_object_array_length(jget(out, "rules")));
    json_object_put(out);
    disabled = 1;
    out = get_mac_access(&err); assert(!jbool(out, "available", true) && *jstr(out, "reason")); json_object_put(out);
    submit(${doc(row)}, 409, "mac_access_unavailable"); disabled = 0;
    ${rejects.map(value => `submit(${value}, 400, "invalid_config");`).join('\n    ')}
    fail_reload = 1; submit(${doc(row)}, 500, "mac_access_reload_rolled_back");
    assert(!*saved && reloads == 2); fail_reload = 0;
    submit(${doc(row)}, 0, "");
    out = get_mac_access(&err);
    json_object *rule = json_object_array_get_idx(jget(out, "rules"), 0);
    assert(!strcmp(jstr(rule, "mac"), "02:AA:BB:CC:DD:EE") && has_key(rule, "terminal") && !*jstr(rule, "terminal"));
    assert(!has_key(rule, "outlet")); /* Legacy rules retain the all default without a rewrite. */
    json_object_put(out);
    submit(${doc(...['all', 'wan', 'wan2'].map(outlet => ({ ...row, name: outlet, outlet })))}, 0, "");
    out = get_mac_access(&err);
    const char *scopes[] = {"all", "wan", "wan2"};
    for (size_t i = 0; i < sizeof(scopes) / sizeof(*scopes); i++)
        assert(!strcmp(jstr(json_object_array_get_idx(jget(out, "rules"), i), "outlet"), scopes[i]));
    json_object_put(out);
    submit(${doc(...array(32))}, 0, "");
    out = get_mac_access(&err); assert(json_object_array_length(jget(out, "rules")) == 32); json_object_put(out);
    /* Only unchanged persisted weekly/date schedules retain compatibility. */
    ${[weekly, period].map(schedule => `
    submit(${doc({ ...row, schedule })}, 400, "invalid_config");
    strcpy(saved, ${doc({ ...row, mac: row.mac.toUpperCase(), terminal: '', schedule })});
    out = get_mac_access(&err); assert(out && jbool(out, "available", false)); json_object_put(out);
    submit(${doc({ ...row, schedule, enabled: false, outlet: 'wan2' })}, 0, "");
    submit(${doc({ ...row, schedule: { ...schedule, end: schedule.mode === 'weekly' ? '03:00' : '2028-03-02T12:00' }, enabled: false })}, 400, "invalid_config");`).join('\n    ')}
    submit(${doc({ ...named, enabled: false })}, 0, "");
    json_object *none = json_object_new_array(), *changed = json_tokener_parse(${literal([{ name: 'night', ...weekly, end: '03:00' }])});
    bool reload = false;
    assert(!mac_access_keep_time_refs(none, &reload, &err) && !strcmp(err.code, "time_group_in_use"));
    assert(mac_access_keep_time_refs(changed, &reload, &err) && !reload);
    submit(${doc(named)}, 0, "");
    assert(mac_access_keep_time_refs(jget(stored_groups, "groups"), &reload, &err) && reload);
    json_object *previous = stored_groups; stored_groups = NULL; reload = false;
    assert(mac_access_keep_time_refs(changed, &reload, &err) && reload);
    stored_groups = previous;
    json_object_put(none); json_object_put(changed);
    submit(${doc({ ...named, mac: '', group: 'devices', enabled: false })}, 0, "");
    out = get_mac_access(&err);
    rule = json_object_array_get_idx(jget(out, "rules"), 0);
    assert(out && jbool(out, "available", false) && !*jstr(rule, "mac") && !strcmp(jstr(rule, "group"), "devices"));
    json_object_put(out);
    none = json_object_new_array();
    json_object *empty_group = json_tokener_parse(${literal([{ name: 'devices', addresses: [] }])});
    reload = false; memset(&err, 0, sizeof(err));
    assert(!mac_access_keep_mac_refs(none, &reload, &err) && !strcmp(err.code, "mac_group_in_use") && !reload);
    memset(&err, 0, sizeof(err));
    assert(!mac_access_keep_mac_refs(empty_group, &reload, &err) && !strcmp(err.code, "mac_group_in_use") && !reload);
    memset(&err, 0, sizeof(err));
    assert(mac_access_keep_mac_refs(jget(stored_mac_groups, "groups"), &reload, &err) && !reload);
    submit(${doc({ ...named, mac: '', group: 'devices' })}, 0, "");
    assert(mac_access_keep_mac_refs(jget(stored_mac_groups, "groups"), &reload, &err) && reload);
    json_object_put(none); json_object_put(empty_group);
    submit(${doc(named)}, 0, "");
    strcat(saved, " \n"); /* preserve even nonessential bytes when rolling back */
    reject_check = 1; submit(${doc()}, 500, "mac_access_check_failed");
    assert(!writes && !reloads && !strcmp(before, saved)); reject_check = 0;
    fail_commit = 1; submit(${doc()}, 500, "mac_access_commit_rolled_back");
    assert(writes == 2 && !reloads && !strcmp(before, saved)); fail_commit = 0;
    fail_reload = 1; submit(${doc()}, 500, "mac_access_reload_rolled_back");
    assert(reloads == 2 && !strcmp(before, saved));
    fail_reload = 2; submit(${doc()}, 500, "mac_access_restore_reload_failed");
    assert(reloads == 2 && !strcmp(before, saved));
    fail_restore = 1; submit(${doc()}, 500, "mac_access_rollback_failed");
    assert(reloads == 1 && strcmp(before, saved));
    strcpy(saved, ${doc({ ...row, mac: row.mac.toUpperCase(), terminal: '', outlet: 'wan6' })});
    submit(${doc()}, 500, "mac_access_invalid_file");
    assert(!writes && !checks && !strcmp(before, saved));
    strcpy(saved, "{bad"); submit(${doc()}, 500, "mac_access_invalid_file");
    assert(!writes && !checks && !strcmp(before, saved));
    json_object_put(stored_groups); json_object_put(stored_mac_groups);
    return 0;
}`;
  const cwd = fs.mkdtempSync(path.join(win ? path.dirname(tools) : os.tmpdir(), 'r3g-mac-access-'));
  const file = path.join(cwd, 'unit.c'), exe = path.join(cwd, win ? 'unit.exe' : 'unit');
  const run = (cmd, args) => {
    const result = spawnSync(cmd, args, { cwd, encoding: 'utf8', timeout: 90000, windowsHide: true,
      env: { ...process.env, TZ: 'UTC' } });
    assert.ifError(result.error);
    assert.equal(result.status, 0, `${cmd}: ${result.stdout}\n${result.stderr}`);
  };
  try {
    fs.writeFileSync(file, harness);
    const flags = ['-std=c99', '-Wall', '-Wextra', '-Werror', '-I', src, file,
      path.join(src, 'request.c'), path.join(src, 'json_util.c'), '-o', exe];
    if (win) run(compiler, ['cc', '-target', 'x86_64-windows-gnu', ...flags, '-I', path.join(prefix, 'include'), lib]);
    else run(compiler, [...flags, ...pkg.stdout.trim().split(/\s+/)]);
    run(exe, []);
  } finally {
    for (const output of [file, exe, path.join(cwd, 'unit.pdb')]) if (fs.existsSync(output)) fs.unlinkSync(output);
    if (!fs.readdirSync(cwd).length) fs.rmdirSync(cwd);
  }
});
