// SPDX-License-Identifier: GPL-2.0-only
// Exercise the production C IPv6 validation and transactions with real json-c.
// The command runner and filesystem are fixtures; no router commands are executed.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const src = fileURLToPath(new URL('../package/r3g-ui/src/', import.meta.url));
const load = file => readFileSync(join(src, file), 'utf8').replaceAll('\r\n', '\n');
function definitions(file, names) {
  const text = load(file);
  return names.split(' ').map(name => {
    const match = text.match(new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{[\\s\\S]*?^\\}`, 'm'));
    assert.ok(match, `missing ${name}`);
    return match[0];
  }).join('\n');
}

test('IPv6 source validation, group references, and staged firewall transaction', t => {
  const win = process.platform === 'win32';
  const base = win ? join(process.env.LOCALAPPDATA || '', 'Temp', 'opencode') : tmpdir();
  const tools = join(base, 'r3g-tools'), prefix = join(tools, 'staging-win');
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
${config.match(/^#define (?:MAX_NAT_POLICY_NAME|RELOAD_TIMEOUT|MAC_GROUP_FILE|IPV6_GROUP_FILE|MAX_IPV6_GROUP\w*|FW4_RULESET_TEMPLATE) .+$/gm).join('\n')}
${config.match(/^struct nat_policy_interval .+$/m)[0]}
${config.match(/^static const char \*const group_document_keys\[\] .+$/m)[0]}
${config.match(/^enum cl_document .+$/m)[0]}
${definitions('validate.c', 'v_mac v_clean_string')}
${definitions('config.c', 'fail invalid object_keys string_value string_field bool_field int_field nat_policy_array nat_policy_name nat_policy_name_index nat_policy_parse_cidr nat_policy_cidr nat_policy_group_range')}
${definitions('time_groups.inc', 'time_group_minutes time_group_days')}

static const char *rules, *expected_staged;
static char stored[R3G_MAX_BODY + 1], staged[R3G_MAX_CONNECTION_LIMIT_BODY + 1];
static char saved_rules[R3G_MAX_CONNECTION_LIMIT_BODY + 1];
static unsigned probes, checks, commits, reloads;
static bool setting_rules, reject_stage, reject_check, reject_reload, reject_probe;
static bool sync_directory(const char *path) { return !strcmp(path, "/etc/r3g-ui"); }
static bool safe_fixed_directory(const char *path) { return !strcmp(path, "/etc/r3g-ui"); }
static bool private_directory(const char *path, const char *parent) { return safe_fixed_directory(path) && !strcmp(parent, "/etc"); }
static bool runtime_directory(void) { return true; }
static json_object *read_nat_policies(struct api_error *e) {
    (void)e;
    return json_tokener_parse("{\"groups\":[{\"name\":\"local\",\"addresses\":[\"192.0.2.1\"]}]}");
}
static json_object *read_mac_groups(struct api_error *e) { return read_nat_policies(e); }
static json_object *read_time_groups(struct api_error *e) { return read_nat_policies(e); }
struct fixture_stat { unsigned st_uid, st_nlink, st_mode; };
static int fixture_lstat(const char *file, struct fixture_stat *s) {
    assert(!strcmp(file, "/etc/r3g-ui/connection-limits.json") || !strcmp(file, IPV6_GROUP_FILE));
    if (!strcmp(file, IPV6_GROUP_FILE) ? !*stored : !rules) { errno = ENOENT; return -1; }
    *s = (struct fixture_stat){0, 1, 0600}; return 0;
}
static int fixture_unlink(const char *file) {
    assert(!strcmp(file, setting_rules ? R3G_RUNTIME "/connection-limits.candidate" :
                 R3G_RUNTIME "/ipv6-groups.candidate") && checks == 1 && *staged);
    *staged = 0; return 0;
}
#define stat fixture_stat
#define lstat fixture_lstat
#define geteuid() 0
#define unlink fixture_unlink
#define access(file, mode) 0
#define S_ISREG(mode) ((mode) == 0600)
static bool path_exists(const char *path) { struct stat st; return !lstat(path, &st); }
static bool cl_keep_refs(const char *kind, json_object *groups, bool *reload, struct api_error *e);
static json_object *cl_apply_document(json_object *body, enum cl_document document, struct api_error *e);
${definitions('config.c', 'save_json ipv6_group_literal ipv6_selector_address ipv6_groups_validate read_ipv6_groups set_ipv6_groups')}
#include "connection_limits.inc"

bool read_text(const char *file, char *text, size_t size) {
    const char *source;
    if (!strcmp(file, FW4_RULESET_TEMPLATE)) source = "r3g-connection-limit.uc";
    else if (!strcmp(file, IPV6_GROUP_FILE)) source = stored;
    else { assert(!strcmp(file, CL_FILE)); source = rules; }
    assert(source && strlen(source) < size);
    strcpy(text, source);
    return true;
}
bool write_atomic(const char *file, const char *text, size_t size, unsigned mode) {
    assert(size == strlen(text) && size <= (setting_rules ? R3G_MAX_CONNECTION_LIMIT_BODY : R3G_MAX_BODY) && mode == 0600);
    if (!strcmp(file, setting_rules ? CL_CANDIDATE : CL_IPV6_CANDIDATE)) {
        assert(probes == 1 && !*staged && !checks && !commits && !reloads);
        if (reject_stage) return false;
        strcpy(staged, text);
    } else {
        assert(!strcmp(file, setting_rules ? CL_FILE : IPV6_GROUP_FILE) && !*staged && !commits && !reloads);
        assert(checks == (expected_staged ? 1u : 0u) && !reject_stage && !reject_check && !reject_probe);
        if (setting_rules) {
            strcpy(saved_rules, text);
            rules = saved_rules;
        } else {
            strcpy(stored, text);
        }
        commits++;
    }
    return true;
}
int run_command(const char *const argv[], char *out, size_t capacity, unsigned timeout) {
    assert(!out && !capacity && timeout);
    if (!strcmp(argv[0], "/etc/init.d/firewall")) {
        assert(!strcmp(argv[1], "enabled") && !argv[2]);
    } else if (!strcmp(argv[0], "/usr/sbin/nft")) {
        assert(!strcmp(argv[1], "-c") && !argv[3] && !*staged && !checks && !commits && !reloads);
        assert(strstr(argv[2], "type ipv6_addr; flags dynamic") && strstr(argv[2], "ip6 saddr ct count 1"));
        assert(strstr(argv[2], "ip saddr ct count 1") && strstr(argv[2], "ether saddr ct count 1"));
        probes++;
        return reject_probe ? 1 : 0;
    } else if (!strcmp(argv[0], "/bin/sh")) {
        const char *command = setting_rules ? "R3G_CONNECTION_LIMIT_CANDIDATE=1 exec /sbin/fw4 check" :
            "R3G_IPV6_GROUP_CANDIDATE=1 exec /sbin/fw4 check";
        assert(!strcmp(argv[1], "-c") && !strcmp(argv[2], command) && !argv[3]);
        assert(expected_staged && strstr(staged, expected_staged));
        if (setting_rules) assert(!strstr(rules, expected_staged));
        else if (strstr(stored, expected_staged)) assert(!strcmp(staged, stored));
        assert(!checks && !commits && !reloads); checks++;
        return reject_check ? 1 : 0;
    } else {
        assert(!strcmp(argv[0], "/sbin/fw4") && !strcmp(argv[1], "reload") && !argv[2]);
        assert(!*staged && strstr(setting_rules ? rules : stored, expected_staged) && checks == 1 && commits == 1 && !reloads);
        reloads++;
        return reject_reload ? 1 : 0;
    }
    return 0;
}

#define RULE(kind, values, group, enabled, tcp, udp) "{\"rules\":[{\"name\":\"desktop\",\"enabled\":" enabled \
    ",\"source_type\":\"" kind "\",\"addresses\":[" values "],\"group\":\"" group "\",\"tcp_limit\":" tcp \
    ",\"udp_limit\":" udp ",\"outlet\":\"wan2\",\"schedule\":{\"mode\":\"group\",\"name\":\"\"}}]}"
#define IPV6(values, group) RULE("ipv6", values, group, "true", "0", "9")
#define GROUPS(values) "{\"groups\":[{\"name\":\"local\",\"addresses\":[" values "]}]}"

static json_object *parse(const char *text) {
    json_object *doc = parse_json_request(text, strlen(text));
    assert(doc);
    return doc;
}
/* Exercise the same selectors/references accepted by POST, without staging. */
static void validate(const char *text, const char *normalized, const char *code) {
    struct api_error err = {0};
    json_object *doc = json_tokener_parse(text);
    assert(doc);
    bool ok = cl_validate(doc, false, &err) && cl_keep_legacy_selectors(doc, &err) && cl_check_refs(doc, &err);
    if (ok != !*code || strcmp(err.code, code))
        fprintf(stderr, "Expected %s, got %s: %s for %s\n", code, err.code, err.message, text);
    assert(ok == !*code && !strcmp(err.code, code));
    if (ok && normalized) {
        json_object *rule = json_object_array_get_idx(jget(doc, "rules"), 0);
        assert(!strcmp(json_object_get_string(json_object_array_get_idx(jget(rule, "addresses"), 0)), normalized));
    }
    json_object_put(doc);
}
static void edit(const char *text, const char *candidate, int status, const char *code, unsigned nprobe,
                 unsigned ncheck, unsigned ncommit, unsigned nreload) {
    char before[R3G_MAX_BODY + 1];
    strcpy(before, stored);
    expected_staged = candidate;
    probes = checks = commits = reloads = 0;
    struct api_error err = {0};
    json_object *doc = parse(text), *out = set_ipv6_groups(doc, &err);
    assert(err.status == status && !strcmp(err.code, code));
    assert(status ? !out : jbool(out, "applied", false));
    assert(probes == nprobe && checks == ncheck && commits == ncommit && reloads == nreload && !*staged);
    if (!ncommit) assert(!strcmp(before, stored));
    json_object_put(out);
    json_object_put(doc);
}

static void round_trip(const char *outlet, bool grouped) {
    struct api_error err = {0};
    json_object *doc = parse(grouped ? IPV6("", "local") : IPV6("\"2001:0DB8:1::123/64\"", ""));
    json_object *rule = json_object_array_get_idx(jget(doc, "rules"), 0);
    add_string(rule, "outlet", outlet);
    char expected[25];
    snprintf(expected, sizeof(expected), "\"outlet\":\"%s\"", outlet);
    expected_staged = expected;
    probes = checks = commits = reloads = 0;
    setting_rules = true;
    json_object *applied = set_connection_limits(doc, &err);
    assert(applied && jbool(applied, "applied", false) && !err.status);
    assert(probes == 1 && checks == 1 && commits == 1 && reloads == 1 && !*staged);
    json_object_put(applied);
    probes = checks = commits = reloads = 0;
    json_object *result = get_connection_limits(&err);
    assert(result && jbool(result, "available", false) && probes == 1 && !err.status);
    rule = json_object_array_get_idx(jget(result, "rules"), 0);
    assert(!strcmp(jstr(rule, "outlet"), outlet) && !strcmp(jstr(rule, "source_type"), "ipv6"));
    assert(!strcmp(jstr(rule, "group"), grouped ? "local" : "") && json_object_equal(jget(result, "rules"), jget(doc, "rules")));
    if (grouped) assert(!json_object_array_length(jget(rule, "addresses")));
    else assert(!strcmp(json_object_get_string(json_object_array_get_idx(jget(rule, "addresses"), 0)), "2001:db8:1::/64"));
    json_object_put(result);
    json_object_put(doc);
    expected_staged = NULL;
    setting_rules = false;
}

int main(void) {
    validate(IPV6("\"2001:0DB8:0010::00aB/64\"", ""), "2001:db8:10::/64", "");
    validate(IPV6("\"2001:DB8:0:0:ffff::1/65\"", ""), "2001:db8:0:0:8000::/65", "");
    validate(IPV6("\"2001:DB8::AB/128\"", ""), "2001:db8::ab", "");
    validate(IPV6("\"2001:db8::1/0\"", ""), "::/0", "");
    validate(IPV6("\"::FFFF:192.0.2.1\"", ""), NULL, "");
    validate(IPV6("\"2001:db8::1\",\"2001:db8::2\"", ""), NULL, "invalid_config");
    validate(IPV6("\"2001:0DB8::1-2001:db8::2\"", ""), "2001:db8::1-2001:db8::2", "");
    validate(IPV6("\"2001:db8::2-2001:db8::1\"", ""), NULL, "invalid_config");
    validate(IPV6("\"2001:DB8::1-2001:db8::1\"", ""), "2001:db8::1", "");
    validate(IPV6("\"fe80::1%eth0\"", ""), NULL, "invalid_config");
    validate(IPV6("\"2001:db8:::1\"", ""), NULL, "invalid_config");
    validate(IPV6("\"2001:db8::1/064\"", ""), NULL, "invalid_config");
    validate(IPV6("\"2001:db8::1/129\"", ""), NULL, "invalid_config");
    validate(IPV6("\"2001:db8::1/\"", ""), NULL, "invalid_config");
    validate(IPV6("\"2001:db8::1\\u0000\"", ""), NULL, "invalid_config");
    validate(IPV6("\"192.0.2.1\"", ""), NULL, "invalid_config");
    validate(IPV6("", ""), NULL, "invalid_config");
    validate(IPV6("", "local"), NULL, "invalid_config"); /* Same name exists in another family. */
    validate(RULE("ipv4", "\"192.0.2.4\"", "", "true", "1", "1"), "192.0.2.4", "");
    validate(RULE("mac", "\"02:aa:00:00:00:01\"", "", "true", "1", "1"), "02:AA:00:00:00:01", "");
    validate(RULE("ipv4", "\"192.0.2.4\",\"192.0.2.5\"", "", "true", "1", "1"), NULL, "invalid_config");
    validate(RULE("mac", "\"02:aa:00:00:00:01\",\"02:aa:00:00:00:02\"", "", "true", "1", "1"), NULL, "invalid_config");

    edit(GROUPS("\"2001:DB8::A-2001:db8::D\",\"2001:db8::1/128\""), NULL, 0, "", 0, 0, 1, 0);
    assert(strstr(stored, "2001:db8::a-2001:db8::d") && strstr(stored, "\"2001:db8::1\""));
    validate(IPV6("", "local"), NULL, "");

    rules = RULE("ipv6", "", "local", "false", "8", "9");
    edit("{\"groups\":[]}", NULL, 409, "ipv6_group_in_use", 0, 0, 0, 0);
    edit(GROUPS(""), NULL, 409, "ipv6_group_in_use", 0, 0, 0, 0);
    rules = RULE("ipv6", "", "local", "true", "0", "0");
    edit("{\"groups\":[]}", NULL, 409, "ipv6_group_in_use", 0, 0, 0, 0);
    edit(GROUPS("\"2001:db8::2\""), NULL, 0, "", 0, 0, 1, 0);

    rules = IPV6("", "local");
    edit(GROUPS("\"2001:0DB8::2/128\""), "2001:db8::2", 0, "", 1, 1, 1, 1);
    edit(GROUPS("\"2001:db8::8-2001:db8::6\""), NULL, 400, "invalid_config", 0, 0, 0, 0);
    reject_probe = true;
    edit(GROUPS("\"2001:db8::3\""), NULL, 409, "connection_limits_unavailable", 1, 0, 0, 0);
    reject_probe = false;
    reject_stage = true;
    edit(GROUPS("\"2001:db8::3\""), NULL, 500, "connection_limits_stage_failed", 1, 0, 0, 0);
    reject_stage = false;
    reject_check = true;
    edit(GROUPS("\"2001:db8::3\""), "2001:db8::3", 500, "connection_limits_check_failed", 1, 1, 0, 0);
    reject_check = false;
    edit(GROUPS("\"2001:DB8::3\""), "2001:db8::3", 0, "", 1, 1, 1, 1);
    reject_reload = true;
    edit(GROUPS("\"2001:db8::4\""), "2001:db8::4", 500, "reload_failed_committed", 1, 1, 1, 1);
    assert(strstr(stored, "2001:db8::4"));
    reject_reload = false;
    /* Explicitly resaving the committed document must run the reload again. */
    edit(GROUPS("\"2001:db8::4\""), "2001:db8::4", 0, "", 1, 1, 1, 1);

    struct api_error err = {0};
    probes = checks = commits = reloads = 0;
    json_object *out = get_connection_limits(&err);
    assert(out && jbool(out, "available", false) && probes == 1);
    json_object_put(out);
    reject_probe = true;
    json_object *doc = parse(rules);
    assert(!set_connection_limits(doc, &err) && !strcmp(err.code, "connection_limits_unavailable"));
    assert(probes == 2 && !checks && !commits && !reloads);
    json_object_put(doc);
    reject_probe = false;
    for (unsigned grouped = 0; grouped < 2; grouped++) {
        round_trip("all", grouped != 0);
        round_trip("wan", grouped != 0);
        round_trip("wan2", grouped != 0);
    }
    return 0;
}`;

  const cwd = mkdtempSync(join(base, 'r3g-cl-ipv6-'));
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
