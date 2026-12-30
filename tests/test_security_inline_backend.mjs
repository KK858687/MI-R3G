// SPDX-License-Identifier: GPL-2.0-only
// Production C/json-c and ucode source checks only. Filesystem and service
// operations stay in memory; neither CGI nor a router service is executed.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const src = fileURLToPath(new URL('../package/r3g-ui/src/', import.meta.url));
const load = file => readFileSync(join(src, file), 'utf8').replaceAll('\r\n', '\n');
const temp = process.platform === 'win32' ? join(process.env.LOCALAPPDATA || '', 'Temp', 'opencode') : tmpdir();
const tools = join(temp, 'r3g-tools');
const literal = value => JSON.stringify(JSON.stringify(value));
const document = (...rules) => ({ rules });
const schedule = { mode: 'group', name: '' };
const sourceGroup = 's'.repeat(48), timeGroup = 't'.repeat(48);
const weekly = { mode: 'weekly', days: ['1', '5'], start: '23:00', end: '02:00' };
const period = { mode: 'period', start: '2028-02-29T01:00', end: '2028-03-01T01:00' };
const connection = (source_type = 'ipv4', more = {}) => ({ name: 'desktop', enabled: true, source_type,
  addresses: [source_type === 'ipv4' ? '192.168.1.1/24' : source_type === 'ipv6' ? '2001:db8::123/64' : '02:aa:00:00:00:01'],
  group: '', tcp_limit: 12, udp_limit: 8, outlet: 'all', schedule, ...more });
const macRule = (more = {}) => ({ name: 'desktop', terminal: '', mac: '02:AA:00:00:00:01', enabled: true, schedule, ...more });
const sixty = (legacy = false) => ['ipv4', 'ipv6', 'mac'].flatMap(kind => Array.from({ length: 20 }, (_, i) => connection(kind, {
  name: `${kind}-${String(i).padStart(2, '0')}-` + 'n'.repeat(40), outlet: 'wan2',
  group: legacy ? sourceGroup : '', schedule: legacy ? { mode: 'group', name: timeGroup } : schedule,
  addresses: kind === 'ipv4'
    ? Array.from({ length: legacy ? 16 : 1 }, (_, j) => `192.168.${100 + j}.101-192.168.${100 + j}.200`)
    : kind === 'ipv6' ? ['2001:0db8:0001:0002:0003:0004:0005:0001-2001:0db8:0001:0002:0003:0004:0005:ffff']
      : Array.from({ length: legacy ? 16 : 1 }, (_, j) => `02:AA:BB:CC:DD:${j.toString(16).padStart(2, '0').toUpperCase()}`)
})));
const richSixty = () => sixty().map(rule => ({ ...rule, addresses: [], group: sourceGroup,
  schedule: { mode: 'group', name: timeGroup } }));

function definitions(file, names) {
  return names.split(' ').map(name => {
    const match = load(file).match(new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{[\\s\\S]*?^\\}`, 'm'));
    assert.ok(match, `Missing production definition: ${name}`);
    return match[0];
  }).join('\n');
}

test('60-rule storage is bounded separately from the default request limit', () => {
  assert.match(load('r3g.h'), /^#define R3G_MAX_BODY 16384\b/m);
  assert.match(load('r3g.h'), /^#define R3G_MAX_CONNECTION_LIMIT_BODY 65536\b/m);
  assert.match(load('connection_limits.inc'), /char text\[R3G_MAX_CONNECTION_LIMIT_BODY \+ 1\]/);
  assert.match(load('connection_limits.inc'), /document == CL_RULES \? R3G_MAX_CONNECTION_LIMIT_BODY : R3G_MAX_BODY/);
  assert.ok(Buffer.byteLength(JSON.stringify(document(...richSixty()))) > 16384);
  assert.ok(Buffer.byteLength(JSON.stringify(document(...sixty(true)))) > 32768);
  assert.ok(Buffer.byteLength(JSON.stringify(document(...sixty(true)))) < 65536);
});

test('C99: family quotas, normalized inline selectors, legacy protection, MAC groups and 32/64-KiB boundaries', t => {
  const win = process.platform === 'win32', prefix = join(tools, 'staging-win');
  const compiler = win ? join(tools, 'zig-x86_64-windows-0.14.1', 'zig.exe') : 'cc';
  const library = join(prefix, 'lib', 'libjson-c.a');
  const pkg = !win && spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
  if (win ? !existsSync(compiler) || !existsSync(library) : pkg.status !== 0 || spawnSync(compiler, ['--version']).status !== 0)
    return t.skip('Requires an existing host compiler and real json-c development library.');

  const config = load('config.c');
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
#include <winsock2.h>
#include <ws2tcpip.h>
#define localtime_r(t, tm) (localtime_s(tm, t) == 0 ? (tm) : NULL)
#else
#include <arpa/inet.h>
#endif
${config.match(/^#define (?:MAX_NAT_POLICY_NAME|RELOAD_TIMEOUT|MAC_GROUP_FILE|IPV6_GROUP_FILE|FW4_RULESET_TEMPLATE) .+$/gm).join('\n')}
${config.match(/^struct nat_policy_interval .+$/m)[0]}
${config.match(/^enum cl_document .+$/m)[0]}
${definitions('validate.c', 'v_mac v_clean_string')}
${definitions('config.c', 'fail invalid object_keys string_value string_field bool_field int_field nat_policy_array nat_policy_name nat_policy_name_index nat_policy_parse_cidr nat_policy_cidr nat_policy_group_range ipv6_group_literal ipv6_selector_address')}
${definitions('time_groups.inc', 'time_group_minutes time_group_days time_group_keep_reference')}
static char saved_cl[R3G_MAX_CONNECTION_LIMIT_BODY + 2], saved_mac[R3G_MAX_BODY + 2];
static char staged[R3G_MAX_CONNECTION_LIMIT_BODY + 1];
static size_t cl_read_capacity;
static unsigned checks, writes, reloads, probes;
static int reject_check;
static json_object *source_groups, *time_groups;
static bool safe_fixed_directory(const char *path) { return !strcmp(path, "/etc/r3g-ui"); }
static bool private_directory(const char *path, const char *parent) { return safe_fixed_directory(path) && !strcmp(parent, "/etc"); }
static bool runtime_directory(void) { return true; }
static bool sync_directory(const char *path) { return safe_fixed_directory(path); }
static json_object *read_mac_groups(struct api_error *e) { (void)e; return json_object_get(source_groups); }
static json_object *read_ipv6_groups(struct api_error *e) { return read_mac_groups(e); }
static json_object *read_nat_policies(struct api_error *e) { return read_mac_groups(e); }
static json_object *read_time_groups(struct api_error *e) { (void)e; return json_object_get(time_groups); }
struct fixture_stat { unsigned st_uid, st_nlink, st_mode; };
static int fixture_lstat(const char *path, struct fixture_stat *st) {
    const char *text;
    if (!strcmp(path, "/etc/r3g-ui/connection-limits.json")) text = saved_cl;
    else { assert(!strcmp(path, "/etc/r3g-ui/mac-access.json")); text = saved_mac; }
    if (!*text) { errno = ENOENT; return -1; }
    *st = (struct fixture_stat){0, 1, 0600}; return 0;
}
static int fixture_unlink(const char *path) {
    if (strstr(path, ".candidate")) { assert(*staged); *staged = 0; }
    else { assert(!strcmp(path, "/etc/r3g-ui/mac-access.json")); *saved_mac = 0; }
    return 0;
}
#define stat fixture_stat
#define lstat fixture_lstat
#define geteuid() 0
#define access(path, mode) 0
#define S_ISREG(mode) ((mode) == 0600)
#define unlink fixture_unlink
static bool path_exists(const char *path) { struct stat st; return !lstat(path, &st); }
#include "connection_limits.inc"
#include "mac_access_schedule.inc"
bool read_text(const char *path, char *text, size_t capacity) {
    const char *data;
    if (!strcmp(path, CL_FILE)) { data = saved_cl; cl_read_capacity = capacity; }
    else if (!strcmp(path, MAC_ACCESS_FILE)) data = saved_mac;
    else { assert(!strcmp(path, FW4_RULESET_TEMPLATE)); data = "r3g-connection-limit.uc r3g-mac-access.uc"; }
    if (strlen(data) >= capacity) return false;
    strcpy(text, data); return true;
}
bool write_atomic(const char *path, const char *text, size_t size, unsigned mode) {
    assert(mode == 0600 && size == strlen(text));
    size_t limit = !strcmp(path, CL_FILE) || !strcmp(path, CL_CANDIDATE) ? R3G_MAX_CONNECTION_LIMIT_BODY : R3G_MAX_BODY;
    assert(size <= limit);
    if (strstr(path, ".candidate")) { assert(!*staged); strcpy(staged, text); }
    else if (!strcmp(path, CL_FILE)) { assert(checks && !*staged); strcpy(saved_cl, text); writes++; }
    else { assert(!strcmp(path, MAC_ACCESS_FILE) && checks && !*staged); strcpy(saved_mac, text); writes++; }
    return true;
}
int run_command(const char *const argv[], char *out, size_t capacity, unsigned timeout) {
    assert(!out && !capacity && timeout);
    if (!strcmp(argv[0], "/etc/init.d/firewall")) { assert(!strcmp(argv[1], "enabled")); return 0; }
    if (!strcmp(argv[0], "/usr/sbin/nft")) { assert(!strcmp(argv[1], "-c")); probes++; return 0; }
    if (!strcmp(argv[0], "/bin/sh")) {
        assert(*staged && !strcmp(argv[1], "-c") && strstr(argv[2], "exec /sbin/fw4 check"));
        checks++; return reject_check;
    }
    assert(!strcmp(argv[0], "/sbin/fw4") && !strcmp(argv[1], "reload") && !*staged);
    reloads++; return 0;
}
static json_object *parse(const char *text) {
    json_object *doc = parse_json_request_limit(text, strlen(text), R3G_MAX_CONNECTION_LIMIT_BODY);
    assert(doc); return doc;
}
static void reset(void) { checks = writes = reloads = probes = 0; assert(!*staged); }
static void connection_case(const char *text, bool saved, bool expected, const char *normalized) {
    struct api_error e = {0}; json_object *doc = parse(text);
    bool ok = cl_validate(doc, saved, &e);
    if (ok && !saved) ok = cl_keep_legacy_selectors(doc, &e);
    assert(ok == expected);
    assert(expected ? !e.status : e.status == 400 && !strcmp(e.code, "invalid_config"));
    if (ok && normalized) {
        json_object *first = json_object_array_get_idx(jget(doc, "rules"), 0);
        assert(!strcmp(json_object_get_string(json_object_array_get_idx(jget(first, "addresses"), 0)), normalized));
    }
    json_object_put(doc);
}
static void mac_case(const char *text, bool expected) {
    struct api_error e = {0}; json_object *doc = parse(text);
    bool ok = mac_access_validate(doc, true, &e) && mac_access_mac_refs(doc, NULL, NULL, &e);
    assert(ok == expected);
    assert(expected ? !e.status : e.status == 400);
    json_object_put(doc);
}
static void mac_submit(const char *text, bool expected) {
    struct api_error e = {0}; json_object *doc = parse(text);
    reset(); json_object *result = set_mac_access(doc, &e);
    assert((result != NULL) == expected);
    assert(expected ? !e.status && checks == 1 && writes == 1 && reloads == 1 :
           e.status == 400 && !checks && !writes && !reloads);
    json_object_put(doc); json_object_put(result);
}
int main(void) {
    assert(R3G_MAX_BODY == 16384 && R3G_MAX_CONNECTION_LIMIT_BODY == 65536);
    source_groups = json_tokener_parse(${literal({ groups: [{ name: sourceGroup, addresses: ['02:AA:00:00:00:01'] }, { name: 'devices', addresses: ['02:AA:00:00:00:02'] }] })});
    time_groups = json_tokener_parse(${literal({ groups: [{ name: timeGroup }, { name: 'night' }] })});
    connection_case(${literal(document(...richSixty()))}, false, true, NULL);
    assert(!parse_json_request(${literal(document(...richSixty()))}, ${Buffer.byteLength(JSON.stringify(document(...richSixty())))}));
    ${['ipv4', 'ipv6', 'mac'].map(kind => `connection_case(${literal(document(...Array.from({ length: 21 }, (_, i) => connection(kind, { name: 'r' + i, enabled: false }))))}, false, false, NULL);`).join('\n    ')}
    connection_case(${literal(document(...sixty(), connection('ipv4', { name: 'overflow' })))}, false, false, NULL);
    ${[
      ['ipv4', '192.168.1.1/24', '192.168.1.0/24'], ['ipv4', '192.168.1.1/32', '192.168.1.1'],
      ['ipv4', '192.168.1.1/0', '0.0.0.0/0'], ['ipv4', '192.168.1.1-192.168.1.9', '192.168.1.1-192.168.1.9'],
      ['ipv4', '192.168.1.1-192.168.1.1', '192.168.1.1'], ['ipv6', '2001:DB8::123/64', '2001:db8::/64'],
      ['ipv6', '2001:DB8::1-2001:db8::2', '2001:db8::1-2001:db8::2'], ['mac', '02:aa:00:00:00:01', '02:AA:00:00:00:01']
    ].map(([kind, address, expected]) => `connection_case(${literal(document(connection(kind, { addresses: [address] })))}, false, true, ${JSON.stringify(expected)});`).join('\n    ')}
    ${[
      ['ipv4', '192.168.1.1/033'], ['ipv4', '192.168.1.9-192.168.1.1'], ['ipv4', '192.168.1.1/33'],
      ['ipv6', '2001:db8::2-2001:db8::1'], ['ipv6', 'fe80::1%eth0'], ['ipv6', '2001:db8::1/129'],
      ['mac', '02:AA:00:00:00:01-02:AA:00:00:00:02'], ['mac', '01:AA:00:00:00:01']
    ].map(([kind, address]) => `connection_case(${literal(document(connection(kind, { addresses: [address] })))}, false, false, NULL);`).join('\n    ')}
    connection_case(${literal(document(connection('ipv4', { addresses: ['192.0.2.1', '192.0.2.2'] })))}, false, false, NULL);
    ${['ipv4', 'ipv6', 'mac'].map(kind => `
    *saved_cl = 0;
    connection_case(${literal(document(connection(kind, { group: sourceGroup })))}, false, false, NULL);
    connection_case(${literal(document(connection(kind, { group: sourceGroup, addresses: [] })))}, false, true, NULL);
    strcpy(saved_cl, ${literal(document(connection(kind, { group: sourceGroup })))});
    connection_case(${literal(document(connection(kind, { group: sourceGroup, enabled: false, tcp_limit: 20 })))}, false, true, NULL);
    connection_case(${literal(document(connection(kind, { group: sourceGroup, name: 'copied' })))}, false, false, NULL);
    connection_case(${literal(document(connection(kind, { group: sourceGroup, addresses: [kind === 'ipv4' ? '192.0.2.3' : kind === 'ipv6' ? '2001:db8:1::1' : '02:AA:00:00:00:03'] })))}, false, false, NULL);
    connection_case(${literal(document(connection(kind)))}, false, true, NULL);`).join('\n    ')}
    strcpy(saved_cl, ${literal(document(connection('ipv4', { addresses: ['192.0.2.1', '192.0.2.2'] })))});
    connection_case(saved_cl, false, true, NULL);
    connection_case(${literal(document(connection('ipv4', { addresses: ['192.0.2.1', '192.0.2.3'] })))}, false, false, NULL);
    strcpy(saved_cl, ${literal(document(connection('mac', { addresses: ['02:AA:00:00:00:01', '02:AA:00:00:00:02'] })))});
    connection_case(saved_cl, false, true, NULL);
    connection_case(${literal(document(connection('mac', { addresses: ['02:AA:00:00:00:01', '02:AA:00:00:00:03'] })))}, false, false, NULL);
    ${[weekly, period].map(value => `
    *saved_cl = 0;
    connection_case(${literal(document(connection('ipv4', { schedule: value })))}, true, true, NULL);
    connection_case(${literal(document(connection('ipv4', { schedule: value })))}, false, false, NULL);
    strcpy(saved_cl, ${literal(document(connection('ipv4', { schedule: value })))});
    connection_case(${literal(document(connection('ipv4', { schedule: value, enabled: false })))}, false, true, NULL);`).join('\n    ')}
    time_t epoch = 0;
    assert(!cl_local_epoch("2027-02-29T12:00", &epoch));
    assert(!cl_local_epoch("2028-03-01T24:00", &epoch));
    assert(!cl_local_epoch("9999-01-01T00:00", &epoch));
    struct api_error e = {0};
    const char *large = ${literal(document(...sixty(true)))};
    assert(strlen(large) > 32768 && strlen(large) < R3G_MAX_CONNECTION_LIMIT_BODY);
    assert(!parse_json_request(large, strlen(large)));
    strcpy(saved_cl, large);
    json_object *out = cl_read(&e);
    assert(out && !e.status && cl_read_capacity == R3G_MAX_CONNECTION_LIMIT_BODY + 1);
    assert(cl_validate(out, true, &e) && cl_keep_legacy_selectors(out, &e) && cl_check_refs(out, &e));
    reset(); json_object *applied = set_connection_limits(out, &e);
    assert(applied && !e.status && checks == 1 && writes == 1 && reloads == 1 && probes == 1);
    assert(strlen(saved_cl) > 32768); json_object_put(applied); json_object_put(out);
    out = get_connection_limits(&e); assert(out && jbool(out, "available", false)); json_object_put(out);
    bool cl_reload = false;
    assert(cl_keep_refs("mac", jget(source_groups, "groups"), &cl_reload, &e) && cl_reload);
    char *padded = malloc(R3G_MAX_CONNECTION_LIMIT_BODY + 2); assert(padded);
    const size_t sizes[] = {16384, 16385, 32768, 32769, 65536, 65537};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        size_t size = sizes[i]; memset(padded, ' ', size); memcpy(padded, "{\"rules\":[]}", 12); padded[size] = 0;
        out = parse_json_request(padded, size); assert((out != NULL) == (size <= R3G_MAX_BODY)); json_object_put(out);
        out = parse_json_request_limit(padded, size, R3G_MAX_CONNECTION_LIMIT_BODY);
        assert((out != NULL) == (size <= R3G_MAX_CONNECTION_LIMIT_BODY)); json_object_put(out);
        strcpy(saved_cl, padded); memset(&e, 0, sizeof(e)); out = cl_read(&e);
        assert((out != NULL) == (size <= R3G_MAX_CONNECTION_LIMIT_BODY)); json_object_put(out);
    }
    memset(padded, 'x', 20000); padded[20000] = 0;
    out = json_object_new_object(); add_string(out, "extra", padded); reset(); memset(&e, 0, sizeof(e));
    assert(!cl_apply_document(out, CL_MAC_GROUPS, &e) && !strcmp(e.code, "invalid_config") && !checks && !writes);
    json_object_put(out); free(padded); *saved_cl = 0;
    ${[
      [macRule({ mac: '02:aa:00:00:00:01' }), true], [macRule({ mac: '', group: 'devices' }), true],
      [macRule({ group: 'devices' }), false], [macRule({ mac: '', group: '' }), false],
      [macRule({ mac: '', group: 'missing', enabled: false }), false], [macRule({ group: 5 }), false],
      [macRule({ mac: '02:AA:00:00:00:01,02:AA:00:00:00:02' }), false]
    ].map(([rule, expected]) => `mac_case(${literal(document(rule))}, ${expected});`).join('\n    ')}
    mac_submit(${literal(document(macRule({ mac: '', group: 'devices', enabled: false })))}, true);
    json_object *none = json_object_new_array(), *empty = json_tokener_parse("[{\"name\":\"devices\",\"addresses\":[]}]");
    bool reload = false; memset(&e, 0, sizeof(e));
    assert(!mac_access_keep_mac_refs(none, &reload, &e) && !strcmp(e.code, "mac_group_in_use") && !reload);
    memset(&e, 0, sizeof(e)); assert(!mac_access_keep_mac_refs(empty, &reload, &e) && !strcmp(e.code, "mac_group_in_use"));
    memset(&e, 0, sizeof(e)); assert(mac_access_keep_mac_refs(jget(source_groups, "groups"), &reload, &e) && !reload);
    mac_submit(${literal(document(macRule({ mac: '', group: 'devices' })))}, true);
    memset(&e, 0, sizeof(e)); assert(mac_access_keep_mac_refs(jget(source_groups, "groups"), &reload, &e) && reload);
    out = get_mac_access(&e); assert(out && jbool(out, "available", false)); json_object_put(out);
    ${[weekly, period].map(value => `
    *saved_mac = 0; mac_submit(${literal(document(macRule({ schedule: value })))}, false);
    strcpy(saved_mac, ${literal(document(macRule({ schedule: value })))});
    mac_submit(${literal(document(macRule({ schedule: value, enabled: false })))}, true);`).join('\n    ')}
    mac_submit(${literal(document(macRule({ schedule: { mode: 'group', name: 'night' } })))}, true);
    reload = false; memset(&e, 0, sizeof(e)); assert(!mac_access_keep_time_refs(none, &reload, &e));
    memset(&e, 0, sizeof(e)); assert(mac_access_keep_time_refs(jget(time_groups, "groups"), &reload, &e) && reload);
    reject_check = 1; reset(); memset(&e, 0, sizeof(e));
    out = parse(${literal(document(connection()))}); applied = set_connection_limits(out, &e);
    assert(!applied && !strcmp(e.code, "connection_limits_check_failed") && checks == 1 && !writes && !reloads && !*staged);
    json_object_put(out); json_object_put(none); json_object_put(empty);
    json_object_put(source_groups); json_object_put(time_groups);
    return 0;
}`;
  const cwd = mkdtempSync(join(temp, 'r3g-inline-security-'));
  const file = join(cwd, 'unit.c'), exe = join(cwd, win ? 'unit.exe' : 'unit');
  const run = (command, args) => {
    const result = spawnSync(command, args, { cwd, encoding: 'utf8', timeout: 90000, windowsHide: true,
      env: { ...process.env, TZ: 'UTC' } });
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

const wasmPaths = [process.env.R3G_UCODE_WASM, join(temp, 'r3g-fw4-wiring', 'ucode.cjs'),
  join(temp, 'r3g-ucode-wasm-audit', 'ucode.js')].filter(Boolean);
let wasm;
async function renderer(t) {
  if (wasm) return wasm;
  const loader = wasmPaths.find(existsSync);
  if (!loader) { t.skip('Requires an existing ucode WASM loader; no interpreter is downloaded.'); return null; }
  const { default: loadWasm } = await import(pathToFileURL(resolve(loader)).href);
  const w = await loadWasm({ printErr: () => {} }), files = new Set();
  function write(path, value) {
    if (files.delete(path)) w.FS_unlink(path);
    if (value === undefined) return;
    w.FS_createPath('/', dirname(path).slice(1), true, true);
    w.FS_createDataFile(dirname(path), path.split('/').pop(), Buffer.from(typeof value === 'string' || Buffer.isBuffer(value)
      ? value : JSON.stringify(value)), true, true);
    files.add(path);
  }
  for (const name of ['r3g-schedule.uc', 'r3g-mac-access.uc', 'r3g-connection-limit.uc'])
    write(`/fixtures/${name}`, readFileSync(new URL(`../package/r3g-ui/files/usr/share/firewall4/templates/${name}`, import.meta.url)));
  const zone = (name, logical, device) => ({ name, network: logical.map(device => ({ device, invert: false })),
    match_rules: [{ family: 0, devices_pos: [device], devices_neg: [], devices_neg_wildcard: [],
      subnets_pos: [], subnets_neg: [], subnets_masked: [] }] });
  write('/fixtures/driver.uc', `{%
    let fs = require('fs');
    for (let path in fixture.paths) if (fs.lstat(path)) fs.chmod(path, 384);
    let fw4 = { state: { networks: json(${literal({ lan: { up: true, device: 'br-lan' }, wan: { up: true, device: 'pppoe-wan' } })}) },
      zones: () => json(${literal([zone('lan', ['lan'], 'br-lan'), zone('wan', ['wan'], 'pppoe-wan')])}) };
    include('/fixtures/r3g-schedule.uc', { fw4, time: () => 1704067200 });
    if (fixture.kind == 'connection') include('/fixtures/r3g-connection-limit.uc', { fw4 });
    else {
      include('/fixtures/r3g-mac-access.uc', { fw4, mode: 'init' });
      print(fw4.r3g_mac_access_enabled ? 'ON\\n' : 'OFF\\n');
      include('/fixtures/r3g-mac-access.uc', { fw4, mode: 'forward-guard' });
    }
  %}`);
  function render(kind, doc, { env = {}, groups, macCandidate, timeGroups, ipv4Groups, ipv6Groups } = {}) {
    const candidateKey = kind === 'connection' ? 'R3G_CONNECTION_LIMIT_CANDIDATE' : 'R3G_MAC_ACCESS_CANDIDATE';
    const name = kind === 'connection' ? 'connection-limits' : 'mac-access';
    const values = { [`/etc/r3g-ui/${name}.json`]: doc,
      [`/tmp/r3g-ui/${name}.candidate`]: env[candidateKey] === '1' ? doc : undefined,
      '/etc/r3g-ui/mac-groups.json': groups, '/tmp/r3g-ui/mac-groups.candidate': macCandidate,
      '/etc/r3g-ui/time-groups.json': timeGroups, '/etc/r3g-ui/nat-policies.json': ipv4Groups,
      '/etc/r3g-ui/ipv6-groups.json': ipv6Groups };
    for (const [path, value] of Object.entries(values)) write(path, value);
    w._ucode_reset(); w.flushTty(true); w.stderrText = '';
    const code = `global.fixture = json(${literal({ paths: Object.keys(values), kind, env })});
      global.getenv = key => fixture.env[key];
      try { print({ output: render('/fixtures/driver.uc'), error: '' }); }
      catch (e) { print({ output: '', error: e.message }); }`;
    const bytes = Buffer.byteLength(code) + 1, ptr = w._malloc(bytes);
    try {
      w.stringToUTF8(code, ptr, bytes); w._ucode_run(ptr); w.flushTty(false);
      assert.equal(w.UTF8ToString(w._ucode_get_error()), '');
      return { ...JSON.parse(w.UTF8ToString(w._ucode_get_output())), stderr: w.stderrText };
    } finally { w._free(ptr); }
  }
  wasm = render;
  return render;
}

test('ucode: 20 rules in each family, exactly 120 set slots, and identical overflow errors', async t => {
  const render = await renderer(t); if (!render) return;
  const env = { R3G_CONNECTION_LIMIT_CANDIDATE: '1' };
  const result = render('connection', document(...sixty().map(rule => ({ ...rule, outlet: 'all' }))), { env });
  assert.equal(result.error, ''); assert.equal(result.stderr, '');
  assert.equal(result.output.match(/^destroy set inet fw4 r3g_cl_\d+$/gm)?.length, 120);
  assert.equal(result.output.match(/^\tset r3g_cl_\d+ /gm)?.length, 120);
  for (const rows of [...['ipv4', 'ipv6', 'mac'].map(kind => Array.from({ length: 21 }, (_, i) =>
    connection(kind, { name: 'r' + i, enabled: false }))), [...sixty(), connection('ipv4', { name: 'overflow' })]]) {
    assert.match(render('connection', document(...rows), { env }).error,
      /Supply at most 20 connection limit rules per source family \(60 total\), including disabled rules\./);
  }
});

test('ucode: inline CIDR host bits normalize, IPv4/IPv6 ranges match, MAC ranges fail', async t => {
  const render = await renderer(t); if (!render) return;
  const env = { R3G_CONNECTION_LIMIT_CANDIDATE: '1' };
  const ipv4 = render('connection', document(connection()), { env });
  assert.equal(ipv4.error, ''); assert.match(ipv4.output, /ip saddr 192\.168\.1\.0-192\.168\.1\.255/);
  const ipv6 = render('connection', document(connection('ipv6')), { env });
  assert.equal(ipv6.error, ''); assert.match(ipv6.output, /ip6 saddr 2001:db8::\/64/);
  for (const [kind, address] of [['ipv4', '192.0.2.1-192.0.2.9'], ['ipv6', '2001:db8::1-2001:db8::9']]) {
    const result = render('connection', document(connection(kind, { addresses: [address] })), { env });
    assert.equal(result.error, ''); assert.ok(result.output.includes(address));
  }
  assert.match(render('connection', document(connection('mac', { addresses: ['02:AA:00:00:00:01-02:AA:00:00:00:02'] })),
    { env }).error, /invalid source MAC/);
});

test('ucode: connection files accept 32/64 KiB but other group files stay at 16 KiB', async t => {
  const render = await renderer(t); if (!render) return;
  const env = { R3G_CONNECTION_LIMIT_CANDIDATE: '1' }, empty = JSON.stringify(document());
  for (const size of [32768, 32769, 65536]) {
    const result = render('connection', empty.padEnd(size), { env });
    assert.equal(result.error, ''); assert.equal(result.stderr, '');
  }
  assert.match(render('connection', empty.padEnd(65537), { env }).error, /invalid policy file/);
  const group = { groups: [{ name: sourceGroup, addresses: ['02:AA:BB:CC:DD:00'] }] };
  const result = render('connection', document(...sixty(true).map(rule => ({ ...rule, outlet: 'all' }))), { env, groups: group,
    ipv4Groups: { groups: [{ name: sourceGroup, addresses: ['192.0.2.1'] }] },
    ipv6Groups: { groups: [{ name: sourceGroup, addresses: ['2001:db8::1'] }] },
    timeGroups: { groups: [{ name: timeGroup, days: ['1'], start: '01:00', end: '02:00' }] } });
  assert.equal(result.error, ''); assert.equal(result.stderr, '');
  assert.match(render('connection', document(connection('mac', { group: sourceGroup })),
    { env, groups: JSON.stringify(group).padEnd(16385) }).error, /invalid policy file/);
});

test('ucode: MAC access accepts exactly one MAC or group, stages group edits and retains disabled references', async t => {
  const render = await renderer(t); if (!render) return;
  const env = { R3G_MAC_ACCESS_CANDIDATE: '1' };
  const groups = { groups: [{ name: 'devices', addresses: ['02:AA:00:00:00:01', '02:AA:00:00:00:02'] }] };
  const selected = document(macRule({ mac: '', group: 'devices' }));
  const result = render('mac', selected, { env, groups });
  assert.equal(result.error, ''); assert.equal(result.stderr, '');
  assert.equal(result.output.match(/ether saddr \{ 02:AA:00:00:00:01, 02:AA:00:00:00:02 \} counter drop/g)?.length, 2);
  for (const row of [macRule({ group: 'devices' }), macRule({ mac: '', group: '' }),
    macRule({ mac: '', group: 'missing', enabled: false })])
    assert.notEqual(render('mac', document(row), { env, groups }).error, '');
  const edited = render('mac', selected, { env: { R3G_MAC_GROUP_CANDIDATE: '1' }, groups,
    macCandidate: { groups: [{ name: 'devices', addresses: ['02:AA:00:00:00:03'] }] } });
  assert.equal(edited.error, ''); assert.match(edited.output, /ether saddr 02:AA:00:00:00:03 counter drop/);
  assert.doesNotMatch(edited.output, /02:AA:00:00:00:01/);
  assert.match(render('mac', document(macRule({ mac: '', group: 'devices', enabled: false })),
    { env: { R3G_MAC_GROUP_CANDIDATE: '1' }, groups, macCandidate: { groups: [] } }).error, /unknown or empty source MAC group/);
  for (const old of [weekly, period])
    assert.equal(render('mac', document(macRule({ schedule: old }))).error, '');
});
