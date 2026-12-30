// SPDX-License-Identifier: GPL-2.0-only
// Exercise the production parser, validator and handlers with real json-c.
// The staged file, saved file, group readers and command runner are in memory.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const src = fileURLToPath(new URL('../package/r3g-ui/src/', import.meta.url));
const load = file => readFileSync(join(src, file), 'utf8').replaceAll('\r\n', '\n');
function extract(file, names) {
  const text = load(file);
  return names.split(' ').map(name => {
    const result = text.match(new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{[\\s\\S]*?^\\}`, 'm'));
    assert.ok(result, `missing ${name}`);
    return result[0];
  }).join('\n');
}

const row = { name: 'desktop', enabled: true, source_type: 'ipv4', addresses: ['192.168.1.4'],
  tcp_limit: 7, udp_limit: 9, schedule: { mode: 'group', name: '' } };
const document = (...rules) => JSON.stringify(JSON.stringify({ rules }));
const unrecognized = [null, '', 'WAN', 'wan6', 'lan', 'wwan', 'wan2 ', 'wan2; drop', false, 1, [], {}];
const v4 = Array.from({ length: 17 }, (_, i) => `192.168.1.${i + 1}`);
const mac = Array.from({ length: 17 }, (_, i) => `02:aa:bb:00:00:${(i + 1).toString(16).padStart(2, '0')}`);
const quotaTime = 't'.repeat(48);
const quotaRules = ['ipv4', 'ipv6', 'mac'].flatMap(source_type => Array.from({ length: 20 }, (_, i) => ({
  ...row, name: `${source_type}-${i}-` + 'n'.repeat(40), source_type, enabled: false, outlet: 'wan2',
  group: '', tcp_limit: 4096, udp_limit: 4096,
  addresses: [source_type === 'ipv4' ? '192.168.100.101-192.168.100.200' : source_type === 'ipv6'
    ? '2001:DB8:1111:2222:3333:4444:5555:1000-2001:DB8:1111:2222:3333:4444:5555:FFFF' : mac[0]],
  schedule: { mode: 'group', name: quotaTime },
})));

test('connection-limit saves preserve outlet and unchanged legacy selectors without WAN2', t => {
  const win = process.platform === 'win32';
  const tools = join(process.env.LOCALAPPDATA || '', 'Temp', 'opencode', 'r3g-tools');
  const prefix = join(tools, 'staging-win');
  const compiler = win ? join(tools, 'zig-x86_64-windows-0.14.1', 'zig.exe') : 'cc';
  const library = join(prefix, 'lib', 'libjson-c.a');
  const pkg = !win && spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
  if (win ? !existsSync(compiler) || !existsSync(library) : pkg.status !== 0 || spawnSync(compiler, ['--version']).status !== 0)
    return t.skip('Requires a host compiler and real json-c development library.');
  const config = load('config.c');
  const harness = String.raw`
#include "r3g.h"
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#define localtime_r(t, tm) (localtime_s(tm, t) == 0 ? (tm) : NULL)
#else
#include <arpa/inet.h>
#endif
${config.match(/^#define (?:MAX_NAT_POLICY_NAME|RELOAD_TIMEOUT|MAC_GROUP_FILE|IPV6_GROUP_FILE|FW4_RULESET_TEMPLATE) .+$/gm).join('\n')}
${config.match(/^struct nat_policy_interval .+$/m)[0]}
${config.match(/^enum cl_document .+$/m)[0]}
${extract('validate.c', 'v_mac v_clean_string')}
${extract('config.c', 'fail invalid object_keys string_value string_field bool_field int_field nat_policy_array nat_policy_name nat_policy_name_index nat_policy_parse_cidr nat_policy_cidr nat_policy_group_range ipv6_group_literal ipv6_selector_address')}
${extract('time_groups.inc', 'time_group_minutes time_group_days')}

static struct api_error err;
static char saved[R3G_MAX_CONNECTION_LIMIT_BODY + 1], staged[R3G_MAX_CONNECTION_LIMIT_BODY + 1];
static unsigned checks, commits, reloads;
static bool reject_check;
static json_object *groups;
static json_object *read_time_groups(struct api_error *e) { (void)e; return json_object_get(groups); }
static json_object *read_mac_groups(struct api_error *e) { (void)e; return json_object_get(groups); }
static json_object *read_nat_policies(struct api_error *e) { (void)e; return json_object_get(groups); }
static json_object *read_ipv6_groups(struct api_error *e) { (void)e; assert(!"unexpected IPv6 group read"); return NULL; }
static bool path_exists(const char *path) { assert(!strcmp(path, "/etc/r3g-ui/connection-limits.json")); return *saved; }
static bool safe_fixed_directory(const char *path) { return !strcmp(path, "/etc/r3g-ui"); }
static bool private_directory(const char *path, const char *parent) { return safe_fixed_directory(path) && !strcmp(parent, "/etc"); }
static bool runtime_directory(void) { return true; }
struct fixture_stat { unsigned st_uid, st_nlink, st_mode; };
static int fixture_lstat(const char *file, struct fixture_stat *s);
static int fixture_unlink(const char *file);
#define stat fixture_stat
#define lstat fixture_lstat
#define geteuid() 0
#define unlink fixture_unlink
#define access(file, mode) 0
#define S_ISREG(mode) ((mode) == 0600)
#include "connection_limits.inc"

static int fixture_lstat(const char *file, struct fixture_stat *s) {
    assert(!strcmp(file, CL_FILE));
    if (!*saved) { errno = ENOENT; return -1; }
    *s = (struct fixture_stat){0, 1, 0600}; return 0;
}
static int fixture_unlink(const char *file) {
    assert(!strcmp(file, CL_CANDIDATE) && *staged);
    *staged = 0; return 0;
}
bool read_text(const char *file, char *text, size_t size) {
    if (!strcmp(file, FW4_RULESET_TEMPLATE)) strcpy(text, "r3g-connection-limit.uc");
    else { assert(!strcmp(file, CL_FILE) && strlen(saved) < size); strcpy(text, saved); }
    return true;
}
bool write_atomic(const char *file, const char *text, size_t size, unsigned mode) {
    assert(size == strlen(text) && size <= R3G_MAX_CONNECTION_LIMIT_BODY && mode == 0600);
    if (!strcmp(file, CL_CANDIDATE)) {
        assert(!*staged && checks == 0); strcpy(staged, text);
    } else {
        assert(!strcmp(file, CL_FILE) && !*staged && checks == 1 && !reject_check);
        strcpy(saved, text); commits++;
    }
    return true;
}
int run_command(const char *const argv[], char *out, size_t capacity, unsigned timeout) {
    assert(!out && !capacity && timeout);
    if (!strcmp(argv[0], "/etc/init.d/firewall")) {
        assert(!strcmp(argv[1], "enabled") && !argv[2]);
    } else if (!strcmp(argv[0], "/usr/sbin/nft")) {
        assert(!strcmp(argv[1], "-c") && strstr(argv[2], "ct count") && !argv[3]);
    } else if (!strcmp(argv[0], "/bin/sh")) {
        assert(!strcmp(argv[1], "-c") && !strcmp(argv[2], "R3G_CONNECTION_LIMIT_CANDIDATE=1 exec /sbin/fw4 check") && !argv[3]);
        assert(*staged && checks == 0 && commits == 0 && reloads == 0); checks++;
        return reject_check ? 1 : 0;
    } else {
        assert(!strcmp(argv[0], "/sbin/fw4") && !strcmp(argv[1], "reload") && !argv[2]);
        assert(!*staged && checks == 1 && commits == 1 && reloads == 0); reloads++;
    }
    return 0;
}
static json_object *read_rule(void) {
    json_object *out = get_connection_limits(&err);
    assert(out && jbool(out, "available", false) && json_object_array_length(jget(out, "rules")) == 1);
    return out;
}
static void outlet(json_object *doc, unsigned i, const char *expected) {
    json_object *rule = json_object_array_get_idx(jget(doc, "rules"), i);
    assert(has_key(rule, "outlet") && !strcmp(jstr(rule, "outlet"), expected));
}
static void submit(const char *data, int status, const char *code) {
    char before[R3G_MAX_CONNECTION_LIMIT_BODY + 1];
    strcpy(before, saved);
    checks = commits = reloads = 0; memset(&err, 0, sizeof(err));
    json_object *body = parse_json_request_limit(data, strlen(data), R3G_MAX_CONNECTION_LIMIT_BODY);
    assert(body);
    json_object *out = set_connection_limits(body, &err);
    if (err.status != status || strcmp(err.code, code))
        fprintf(stderr, "Expected %d %s, got %d %s for %s\n", status, code, err.status, err.code, data);
    assert(!*staged && err.status == status && !strcmp(err.code, code));
    if (!status) assert(out && jbool(out, "applied", false) && checks == 1 && commits == 1 && reloads == 1);
    else assert(!out && !strcmp(before, saved) && checks == (!strcmp(code, "connection_limits_check_failed") ? 1u : 0u) &&
                !commits && !reloads);
    json_object_put(out); json_object_put(body);
}

static void roundtrip_legacy_selectors(void) {
    static const struct { const char *legacy, *update; size_t count; } cases[] = {
        ${[...Array(15)].flatMap((_, i) => {
          const n = i + 2;
          return [[undefined, v4.slice(0, n)], ['mac', mac.slice(0, n)]].map(([source_type, addresses]) => {
            const legacyRule = { ...row, source_type, addresses, tcp_limit: undefined, udp_limit: undefined, protocol: 'any', limit: 15,
              schedule: { mode: 'weekly', days: ['1'], start: '08:00', end: '24:00' } };
            const updated = { ...row, source_type, addresses, enabled: false, tcp_limit: 0, udp_limit: 8, outlet: 'wan2',
              schedule: { mode: 'weekly', days: ['1'], start: '08:00', end: '24:00' } };
            return `{${document(legacyRule)}, ${document(updated)}, ${n}}`;
          });
        }).join(',\n        ')}
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        strcpy(saved, cases[i].legacy);
        json_object *before = read_rule();
        json_object *old = json_object_array_get_idx(jget(before, "rules"), 0);
        assert(json_object_array_length(jget(old, "addresses")) == cases[i].count);
        assert(!strcmp(saved, cases[i].legacy));
        submit(cases[i].update, 0, "");
        json_object *after = read_rule();
        json_object *current = json_object_array_get_idx(jget(after, "rules"), 0);
        assert(json_object_equal(jget(old, "addresses"), jget(current, "addresses")));
        assert(!jbool(current, "enabled", true) && json_object_get_int(jget(current, "tcp_limit")) == 0 &&
               json_object_get_int(jget(current, "udp_limit")) == 8 &&
               !strcmp(jstr(jget(current, "schedule"), "mode"), "weekly"));
        outlet(after, 0, "wan2");
        json_object_put(before);
        json_object_put(after);
    }
}

int main(void) {
    const char *legacy = ${document({ ...row, tcp_limit: undefined, udp_limit: undefined, protocol: 'any', limit: 15 })};
    strcpy(saved, legacy);
    json_object *out = read_rule();
    outlet(out, 0, "all");
    json_object *upgraded = json_object_array_get_idx(jget(out, "rules"), 0);
    assert(!has_key(upgraded, "protocol") && json_object_get_int(jget(upgraded, "tcp_limit")) == 15);
    assert(!strcmp(saved, legacy));    /* GET performs no write */
    json_object_put(out);
    submit(legacy, 400, "invalid_config");
    submit(${document(row)}, 0, "");
    assert(strstr(saved, "\"outlet\":\"all\""));
    out = read_rule(); outlet(out, 0, "all"); json_object_put(out);
    submit(${document({ ...row, outlet: 'wan' })}, 0, "");
    out = read_rule(); outlet(out, 0, "wan"); json_object_put(out);
    submit(${document({ ...row, outlet: 'wan2' })}, 0, "");
    out = read_rule(); outlet(out, 0, "wan2"); json_object_put(out);
    submit(${document(row, { ...row, name: 'main', outlet: 'wan' }, { ...row, name: 'secondary', outlet: 'wan2' })}, 0, "");
    out = get_connection_limits(&err);
    assert(json_object_array_length(jget(out, "rules")) == 3);
    outlet(out, 0, "all"); outlet(out, 1, "wan"); outlet(out, 2, "wan2"); json_object_put(out);
    /* Disabled rules count toward each 20-rule page and the 60-rule document. */
    groups = json_tokener_parse(${JSON.stringify(JSON.stringify({ groups: [
      { name: quotaTime, days: ['1'], start: '08:00', end: '24:00' }
    ] }))});
    assert(groups);
    const char *sixty = ${document(...quotaRules)};
    assert(strlen(sixty) > R3G_MAX_BODY && strlen(sixty) < R3G_MAX_CONNECTION_LIMIT_BODY);
    assert(!parse_json_request(sixty, strlen(sixty)));
    submit(sixty, 0, "");
    assert(strlen(saved) > R3G_MAX_BODY);
    out = get_connection_limits(&err);
    assert(out && json_object_array_length(jget(out, "rules")) == 60);
    for (size_t i = 0; i < 60; i++) outlet(out, (unsigned)i, "wan2");
    json_object_put(out);
    ${['ipv4', 'ipv6', 'mac'].map(source_type => `submit(${document(...quotaRules.filter(rule => rule.source_type === source_type), {
      ...quotaRules.find(rule => rule.source_type === source_type), name: 'overflow'
    })}, 400, "invalid_config");`).join('\n    ')}
    submit(${document(...quotaRules, { ...row, name: 'overflow', enabled: false })}, 400, "invalid_config");
    json_object_put(groups); groups = NULL;
    ${unrecognized.map(outlet => `submit(${document({ ...row, outlet, enabled: false, tcp_limit: 0, udp_limit: 0 })}, 400, "invalid_config");`).join('\n    ')}
    const char *contains_nul = ${document({ ...row, outlet: 'wan\0' })};
    assert(!parse_json_request(contains_nul, strlen(contains_nul)));
    out = json_tokener_parse(contains_nul); assert(out);
    memset(&err, 0, sizeof(err));
    assert(!cl_validate(out, false, &err) && !strcmp(err.code, "invalid_config"));
    json_object_put(out);
    reject_check = true;
    submit(${document({ ...row, outlet: 'wan2' })}, 500, "connection_limits_check_failed");
    reject_check = false;
    strcpy(saved, ${document({ ...row, outlet: null })});
    memset(&err, 0, sizeof(err));
    assert(!get_connection_limits(&err) && !strcmp(err.code, "connection_limits_invalid_file"));

    roundtrip_legacy_selectors();
    /* Weekly/date schedules are readable and keepable, not newly editable. */
    ${[
      { mode: 'weekly', days: ['1'], start: '08:00', end: '24:00' },
      { mode: 'period', start: '2028-02-29T01:00', end: '2028-03-01T12:00' }
    ].map(schedule => `
    *saved = 0;
    submit(${document({ ...row, schedule })}, 400, "invalid_config");
    strcpy(saved, ${document({ ...row, schedule })});
    submit(${document({ ...row, schedule, enabled: false, outlet: 'wan2' })}, 0, "");
    submit(${document({ ...row, schedule: { ...schedule, end: schedule.mode === 'weekly' ? '23:00' : '2028-03-02T12:00' }, enabled: false })}, 400, "invalid_config");`).join('\n    ')}
    const char *mac_two = ${document({ ...row, source_type: 'mac', addresses: mac.slice(0, 2), outlet: 'wan2' })};
    *saved = 0;
    submit(mac_two, 400, "invalid_config");
    strcpy(saved, ${document({ ...row, source_type: 'mac', addresses: mac.slice(0, 2).map(s => s.toUpperCase()) })});
    submit(mac_two, 0, ""); /* Accept a case change and preserve an enabled rule for its selected outlet. */
    assert(strstr(saved, "\"addresses\":[\"02:AA:BB:00:00:01\",\"02:AA:BB:00:00:02\"]"));

    const char *legacy_multi = ${document({ ...row, addresses: ['192.168.1.5/24', '192.168.2.4-192.168.2.4'] })};
    const char *same_selector = ${document({ ...row, addresses: ['192.168.1.0/24', '192.168.2.4/32'] })};
    *saved = 0;
    submit(same_selector, 400, "invalid_config");
    strcpy(saved, legacy_multi);
    submit(same_selector, 0, ""); /* Normalize equivalent prefix/literal spellings before comparing. */
    assert(strstr(saved, "\"addresses\":[\"192.168.1.0/24\",\"192.168.2.4\"]"));
    submit(${document({ ...row, addresses: ['192.168.2.4', '192.168.1.0/24'] })}, 400, "invalid_config");
    submit(${document({ ...row, addresses: ['192.168.1.0/24', '192.168.2.5'], enabled: false, tcp_limit: 0, udp_limit: 0 })}, 400, "invalid_config");
    submit(${document({ ...row, addresses: ['192.168.1.0/24', '192.168.2.4', '192.168.2.5'] })}, 400, "invalid_config");
    submit(${document({ ...row, name: 'copied', addresses: ['192.168.1.0/24', '192.168.2.4'] })}, 400, "invalid_config");
    submit(${document({ ...row, source_type: 'mac', addresses: mac.slice(0, 2) })}, 400, "invalid_config");
    submit(${document({ ...row, source_type: 'ipv6', addresses: ['2001:db8::1', '2001:db8::2'] })}, 400, "invalid_config");
    submit(${document({ ...row, addresses: v4 })}, 400, "invalid_config");
    submit(${document({ ...row, source_type: 'mac', addresses: mac })}, 400, "invalid_config");
    submit(${document({ ...row, addresses: ['192.168.1.0/24', '192.168.2.4'] },
      { ...row, name: 'copied', addresses: ['192.168.1.0/24', '192.168.2.4'] })}, 400, "invalid_config");
    submit(${document({ ...row, addresses: ['192.168.1.0/24', '192.168.2.4'] },
      { ...row, addresses: ['192.168.1.0/24', '192.168.2.4'] })}, 400, "invalid_config");
    submit(${document({ ...row, name: 'other' }, { ...row, addresses: ['192.168.1.0/24', '192.168.2.4'] })}, 0, "");
    submit(${document({ ...row, name: 'other' }, { ...row, name: 'desktop-v2' })}, 0, "");
    submit(same_selector, 400, "invalid_config"); /* Once removed, the old list cannot be recreated. */

    strcpy(saved, ${document({ ...row, addresses: v4 })});
    memset(&err, 0, sizeof(err));
    assert(!get_connection_limits(&err) && !strcmp(err.code, "connection_limits_invalid_file"));
    submit(same_selector, 500, "connection_limits_invalid_file");
    submit(${document(row)}, 0, ""); /* A valid replacement needs no legacy baseline. */

    groups = json_tokener_parse("{\"groups\":[{\"name\":\"local\",\"addresses\":[\"192.168.1.7\"]},"
        "{\"name\":\"alt\",\"addresses\":[\"192.168.1.7\"]}]}");
    strcpy(saved, ${document({ ...row, addresses: ['192.168.1.4', '192.168.1.5'], group: 'local' })});
    submit(${document({ ...row, addresses: ['192.168.1.4', '192.168.1.5'], group: 'local', tcp_limit: 20 })}, 0, "");
    submit(${document({ ...row, addresses: ['192.168.1.4', '192.168.1.5'], group: 'alt' })}, 400, "invalid_config");
    submit(${document({ ...row, addresses: ['192.168.1.4', '192.168.1.5'] })}, 400, "invalid_config");
    json_object *empty = json_object_new_array();
    bool reload = false;
    memset(&err, 0, sizeof(err));
    assert(!cl_keep_refs("ipv4", empty, &reload, &err) && !strcmp(err.code, "ip_group_in_use") && !reload);
    json_object *changed = json_tokener_parse("[{\"name\":\"local\",\"addresses\":[\"192.168.1.8\"]}]");
    assert(changed);
    memset(&err, 0, sizeof(err));
    assert(cl_keep_refs("ipv4", changed, &reload, &err) && !err.status && reload);
    reload = false;
    assert(cl_keep_refs("ipv4", jget(groups, "groups"), &reload, &err) && !err.status && reload);
    json_object_put(changed);
    submit(${document({ ...row, addresses: [], group: 'local' })}, 0, "");
    submit(${document({ ...row, addresses: [], outlet: 'wan2', enabled: false, group: 'local' })}, 0, "");
    reload = false;
    assert(!cl_keep_refs("ipv4", empty, &reload, &err) && !strcmp(err.code, "ip_group_in_use") && !reload);
    /* A direct source plus a group is also a legacy selector, never a new one. */
    *saved = 0;
    submit(${document({ ...row, group: 'local' })}, 400, "invalid_config");
    strcpy(saved, ${document({ ...row, group: 'local' })});
    submit(${document({ ...row, group: 'local', enabled: false, outlet: 'wan2', tcp_limit: 20 })}, 0, "");
    submit(${document({ ...row, group: 'alt', enabled: false })}, 400, "invalid_config");
    submit(${document({ ...row, group: 'local', addresses: ['192.168.1.5'], enabled: false })}, 400, "invalid_config");
    json_object_put(empty); json_object_put(groups);
    return 0;
}`;
  const base = win ? join(process.env.LOCALAPPDATA, 'Temp', 'opencode') : tmpdir();
  const cwd = mkdtempSync(join(base, 'r3g-cl-outlet-'));
  const file = join(cwd, 'unit.c'), exe = join(cwd, win ? 'unit.exe' : 'unit');
  const run = (command, args) => {
    const result = spawnSync(command, args, { cwd, encoding: 'utf8', timeout: 90000, windowsHide: true });
    assert.ifError(result.error);
    assert.equal(result.status, 0, `${command}: ${result.stdout}\n${result.stderr}`);
  };
  try {
    writeFileSync(file, harness);
    const flags = ['-std=c99', '-Wall', '-Wextra', '-Werror', '-I', src, file,
      join(src, 'request.c'), join(src, 'json_util.c'), '-o', exe];
    if (win) run(compiler, ['cc', '-target', 'x86_64-windows-gnu', ...flags, '-I', join(prefix, 'include'), library, '-lws2_32']);
    else run(compiler, [...flags, ...pkg.stdout.trim().split(/\s+/)]);
    run(exe, []);
  } finally {
    for (const output of [file, exe, join(cwd, 'unit.pdb')]) if (existsSync(output)) unlinkSync(output);
    if (!readdirSync(cwd).length) rmdirSync(cwd);
  }
});
