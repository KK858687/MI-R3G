// SPDX-License-Identifier: GPL-2.0-only
// Production-derived C99 DNS prepare/get with real json-c and pinned libuci's
// in-memory importer/updater/exporter. Fixed-path runtime checks are explicit
// memory boundaries; no CGI, host /etc, DNS helper or service is executed.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const src = path.join(root, 'package/r3g-ui/src');
const win = process.platform === 'win32';
const tools = path.join(process.env.LOCALAPPDATA || '', 'Temp/opencode/r3g-tools');
const stage = win ? path.join(tools, 'staging-win') : path.join(root, 'build/host-tests/stage');
const uci = win ? path.join(tools, 'uci-66127cd76c5d0bd46d5a90302cc6110f53a4e2f8') : path.join(stage, 'include');
const cc = win ? path.join(tools, 'zig-x86_64-windows-0.14.1/zig.exe') : process.env.CC || 'cc';
const read = file => fs.readFileSync(file, 'utf8').replaceAll('\r\n', '\n');
const config = read(path.join(src, 'config.c'));

function definition(name, source = config) {
  const match = source.match(new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{[\\s\\S]*?^\\}`, 'm'));
  assert(match, `Missing production definition: ${name}`);
  return match[0];
}
const definitions = names => names.split(/\s+/).filter(Boolean).map(name => definition(name)).join('\n');

// Same pinned-source memory build as test_table_names_backend. This is real
// libuci, not a mock implementation. POSIX file backend hooks remain unset;
// accidental string-path lookups abort instead of consulting the filesystem.
function windowsUci() {
  function part(file, begin, end) {
    const source = read(path.join(uci, file));
    const start = source.indexOf(begin), stop = source.indexOf(end, start);
    assert(start >= 0 && stop > start, file);
    return source.slice(start, stop);
  }
  return `
    #define _GNU_SOURCE
    #include <errno.h>
    #include <stdlib.h>
    #include <string.h>
    #include <ctype.h>
    #include <uci.h>
    #include <uci_internal.h>
    struct uci_backend uci_file_backend;
    int uci_parse_ptr(struct uci_context *ctx, struct uci_ptr *ptr, char *str) {
        (void)ctx; (void)ptr; (void)str; abort();
    }
    ${part('libuci.c', 'static const char *uci_errstr', 'int uci_list_configs')}
    ${definition('uci_load', read(path.join(uci, 'libuci.c')))}
    ${part('util.c', '__private void *uci_malloc', 'int uci_parse_ptr')}
    ${definition('uci_parse_error', read(path.join(uci, 'util.c')))}
    ${part('delta.c', '/* record a change', 'static void uci_delta_save')}
    ${definition('uci_add_delta_path', read(path.join(uci, 'delta.c')))}
    ${part('file.c', '#define LINEBUF', 'static char *uci_config_path')}
  `;
}

function harness() {
  const begin = config.indexOf('static bool dns_rule_domain(');
  const end = config.indexOf('static bool dns_domains_overlap(', begin);
  assert(begin >= 0 && end > begin);
  const filters = config.slice(begin, end).replace(definition('dns_subscriptions_status'), '')
    .replace(definition('dns_subscription_category'), '');
  return `
    #define _GNU_SOURCE
    #include "r3g.h"
    #undef NDEBUG
    #include <assert.h>
    #include <uci.h>
    #include <arpa/inet.h>
    #include <ctype.h>
    #include <limits.h>
    #include <stdio.h>
    #include <stdlib.h>
    #include <string.h>
    #include <strings.h>
    #ifdef _WIN32
    #undef interface
    #endif
    #define X_OK 1
    ${config.match(/^#define (?:MAX_DNS_\w+|DNS_\w+) .+$/gm).join('\n')}
    ${config.match(/^struct changes \{[\s\S]*?^\};/m)[0]}
    ${config.match(/^struct dns_override_value \{[\s\S]*?^\};/m)[0]}
    static const char *rule_file;
    static bool smart_config, installed = true, filter_cache;
    static struct uci_package *load_package(struct uci_context *ctx, const char *name, struct api_error *e) {
        (void)e;
        struct uci_package *p = uci_lookup_package(ctx, name);
        assert(p); /* no host configuration fallback */
        return p;
    }
    static struct uci_package *load_optional_package(struct uci_context *ctx, const char *name) {
        assert(!strcmp(name, "smartdns"));
        return uci_lookup_package(ctx, name);
    }
    static const char *wan2_port(struct uci_context *ctx, struct uci_package *p) {
        (void)ctx; (void)p; return ""; /* no multi-WAN policy changes in this task */
    }
    static bool smartdns_installed(bool require_mark) { (void)require_mark; return installed; }
    static bool path_exists(const char *name) {
        if (!strcmp(name, R3G_SMARTDNS_RULES)) return rule_file != NULL;
        if (!strcmp(name, R3G_SMARTDNS_CONFIG)) return smart_config;
        assert(!strcmp(name, DNS_FILTER_CONF)); return filter_cache;
    }
    static bool regular_config(const char *name) {
        if (!strcmp(name, R3G_SMARTDNS_CONFIG) || !strcmp(name, R3G_SMARTDNS_RULES)) return path_exists(name);
        assert(!strncmp(name, "/etc/smartdns/", 14)); return true;
    }
    static bool safe_fixed_directory(const char *name) {
        assert(!strcmp(name, "/etc/smartdns/conf.d")); return true;
    }
    bool read_text(const char *name, char *out, size_t capacity) {
        assert(!strncmp(name, "/etc/smartdns/", 14));
        const char *text = !strcmp(name, R3G_SMARTDNS_RULES) ? rule_file : "# memory-only native file\\n";
        if (!text || strlen(text) >= capacity) return false;
        memcpy(out, text, strlen(text) + 1); return true;
    }
    static int fixture_access(const char *name, int mode) {
        assert(mode == X_OK && (!strcmp(name, DNS_FILTER_SCRIPT) || !strcmp(name, DNS_INTERCEPT_SCRIPT)));
        return 0;
    }
    #define access fixture_access
    ${definitions(`fail invalid object_keys string_value string_field bool_field int_field
      first_section named_section option option_bool decimal option_integer option_ptr set_option delete_option add_list delete_section
      lan_address dhcp_route_label_valid dhcp_route_label_field dhcp_route_label_get ipv6_unicast ipv4_unicast dns_unicast`)}
    ${filters}
    ${definitions(`dns_unavailable dns_https_endpoint dns_upstream_equal dns_option_bool dns_option_string
      smartdns_main_section dnsmasq_main_section dns_endpoint_value dnsmasq_server_values dns_domains_overlap
      dns_override_address_valid dns_overrides_get dns_overrides_prepare dns_overrides_replace dns_rules_get
      dns_rule_find dns_rule_names_get dns_rule_names_prepare dns_rule_values_equal get_dns
      smartdns_conf_files_managed smartdns_comment_file smartdns_managed_contract smartdns_add_server dns_smartdns_require prepare_dns`)}
    static unsigned delta_count(struct uci_context *ctx) {
        struct uci_element *el, *change;
        unsigned count = 0;
        uci_foreach_element(&ctx->root, el) {
            struct uci_package *p = uci_to_package(el);
            uci_foreach_element(&p->delta, change) count++;
        }
        return count;
    }
    int main(int argc, char **argv) {
        assert(argc == 2);
        const char *invalid_utf8[] = { "\\x80", "\\xc0\\xaf", "\\xc2", "\\xe0\\x80\\xaf", "\\xed\\xa0\\x80",
                                      "\\xf0\\x80\\x80\\xaf", "\\xf4\\x90\\x80\\x80", "\\xf5\\x80\\x80\\x80" };
        for (size_t i = 0; i < sizeof(invalid_utf8) / sizeof(invalid_utf8[0]); i++) {
            char text[256];
            assert(!dhcp_route_label_valid(invalid_utf8[i]));
            snprintf(text, sizeof(text), "{\\\"rules\\\":[{\\\"name\\\":\\\"%s\\\"}]}", invalid_utf8[i]);
            assert(!parse_json_request_limit(text, strlen(text), R3G_MAX_DNS_BODY));
        }
        json_object *envelope = parse_json_request_limit(argv[1], strlen(argv[1]), 2097152U);
        assert(envelope);
        rule_file = json_object_is_type(jget(envelope, "rules_text"), json_type_string)
            ? jstr(envelope, "rules_text") : NULL;
        installed = jbool(envelope, "installed", true);
        filter_cache = jbool(envelope, "filter_cache", false);
        struct uci_context *ctx = uci_alloc_context();
        assert(ctx && uci_import(ctx, stdin, NULL, NULL, false) == UCI_OK);
        smart_config = uci_lookup_package(ctx, "smartdns") != NULL;
        struct uci_element *el;
        uci_foreach_element(&ctx->root, el) uci_to_package(el)->has_delta = true;
        assert(delta_count(ctx) == 0);
        struct api_error e = {0};
        struct changes ch = {0};
        bool ok = true;
        json_object *body = NULL;
        if (has_key(envelope, "request")) {
            const char *request = jstr(envelope, "request");
            body = parse_json_request_limit(request, strlen(request), R3G_MAX_DNS_BODY);
            if (!body) { set_error(&e, 400, "invalid_json", "Strict request parsing rejected the input."); ok = false; }
            else ok = prepare_dns(ctx, body, &ch, &e);
            if (ok && ch.dns_rules_set) rule_file = ch.dns_rules;
        }
        json_object *data = ok ? get_dns(ctx, &e) : NULL;
        ok = ok && data;
        assert(ok ? !e.status : e.status != 0);
        json_object *out = json_object_new_object();
        add_bool(out, "ok", ok); add_int(out, "status", e.status); add_string(out, "code", e.code);
        add_string(out, "message", e.message); json_object_object_add(out, "data", data);
        add_bool(out, "rules_set", ch.dns_rules_set); add_string(out, "rules_text", rule_file);
        add_int(out, "uci_changes", delta_count(ctx));
        puts(json_object_to_json_string_ext(out, JSON_C_TO_STRING_PLAIN));
        assert(uci_export(ctx, stdout, NULL, true) == UCI_OK);
        json_object_put(out); json_object_put(body); json_object_put(envelope); uci_free_context(ctx); return 0;
    }
  `;
}

const fixture = `package network
config interface 'lan'
 option proto 'static'
 option ipaddr '192.168.8.1'
 option netmask '255.255.255.0'
package dhcp
config dnsmasq 'main'
 list server '127.0.0.1#6053'
 option r3g_dns_enabled '1'
config domain 'override_old'
 option r3g_managed '1'
 option name 'Printer.Home.Example'
 option ip '192.168.8.22'
config domain 'external'
 option name 'external.example'
 option ip '192.168.8.9'
package smartdns
config smartdns 'main'
 option enabled '1'
 option port '6053'
 list conf_files '/etc/smartdns/conf.d/r3g-ui.conf'
 option proxy_server 'socks5://127.0.0.1:1080'
config server 'upstream_one'
 option enabled '1'
 option r3g_managed '1'
 option ip '1.1.1.1'
 option type 'udp'
 option server_group 'primary'
config server 'upstream_two'
 option enabled '1'
 option r3g_managed '1'
 option ip '8.8.8.8'
 option type 'udp'
 option server_group 'secondary'
`;
const override = { domain: 'Printer.Home.Example', ip: '192.168.8.22' };
const rule = { domain: 'News.Example.org', mode: 'forward', target: 'primary' };
const secondRule = { domain: 'Video.Example.org', mode: 'forward', target: 'secondary' };
const ruleText = rows => 'serve-expired no\ndualstack-ip-selection no\n' + rows.map(item =>
  `domain-rules /${item.domain}/ -nameserver ${item.target}${item.mode === 'proxy' ? ' # r3g-ui-proxy' : ''}\n`).join('');
const quote = text => "'" + text.replaceAll("'", "'\\''") + "'";
const withMap = (text, map, type = 'option') => text.replace("config smartdns 'main'",
  `config smartdns 'main'\n ${type} r3g_rule_names ${quote(typeof map === 'string' ? map : JSON.stringify(map))}`);

test('DNS label source contracts separate native/runtime values and recheck maintenance under the lock', () => {
  assert.match(config, /^#include "maintenance.h"$/m);
  assert.match(config, /struct dns_override_value \{[^}]*char name\[65\]/);
  assert.match(definition('dns_overrides_get'), /"r3g_name"/);
  assert.match(definition('dns_overrides_replace'), /set_option\(ctx, section, "name", values\[i\]\.domain/);
  assert.match(definition('dns_overrides_replace'), /set_option\(ctx, section, "r3g_name", values\[i\]\.name/);
  assert.match(definition('dns_rule_names_get'), /parse_json_request_limit/);
  assert.match(definition('dns_rule_names_prepare'), /"r3g_rule_names"/);
  assert.doesNotMatch(definition('dns_rules_get'), /r3g_rule_names|jstr\([^,]+, "name"/);
  assert.match(definition('prepare_dns'), /!dns_rule_values_equal\(rules, jget\(current, "rules"\)\)/);
  assert.doesNotMatch(definition('apply_is_pending'), /maintenance_is_pending/);
  for (const name of ['config_set', 'dns_refresh', 'ntp_sync']) {
    const body = definition(name), lock = body.indexOf('global_lock()'), gate = body.indexOf('maintenance_is_pending()');
    const alloc = body.indexOf('uci_alloc_context()');
    assert(lock >= 0 && lock < gate && gate < alloc, name);
    assert.match(body.slice(gate, alloc), /409, "maintenance_pending"/);
  }
});

test('C99 / real UCI-memory DNS Chinese names, compatibility, strict metadata and stopped rules', async t => {
  if (!fs.existsSync(path.join(uci, 'uci.h')) ||
      (win && (!fs.existsSync(cc) || !fs.existsSync(path.join(stage, 'lib/libjson-c.a')))))
    return t.skip('Requires staged real libuci or existing Windows Zig, pinned UCI sources and real json-c.');
  const dir = fs.mkdtempSync(path.join(win ? path.dirname(tools) : os.tmpdir(), 'r3g-dns-names-'));
  t.after(() => {
    for (const name of ['names.c', 'uci-memory.c', 'names', 'names.exe', 'names.pdb']) fs.rmSync(path.join(dir, name), { force: true });
    fs.rmdirSync(dir);
  });
  fs.writeFileSync(path.join(dir, 'names.c'), harness());
  if (win) fs.writeFileSync(path.join(dir, 'uci-memory.c'), windowsUci());
  const exe = path.join(dir, win ? 'names.exe' : 'names');
  function run(command, args, input) {
    const result = spawnSync(command, args, { cwd: dir, encoding: 'utf8', input, timeout: input === undefined ? 120000 : 5000 });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    return result.stdout.replaceAll('\r\n', '\n');
  }
  run(cc, [...(win ? ['cc'] : []), '-std=c99', '-O1', '-Wall', '-Wextra', '-Werror',
    '-I', src, '-I', uci, '-I', path.join(stage, 'include'), 'names.c', path.join(src, 'validate.c'),
    path.join(src, 'request.c'), path.join(src, 'json_util.c'), '-o', exe,
    ...(win ? ['-I', path.join(tools, 'windows-compat'), 'uci-memory.c', path.join(stage, 'lib/libjson-c.a'), '-lws2_32'] :
      ['-L', path.join(stage, 'lib'), `-Wl,-rpath,${stage}/lib`, '-luci', '-ljson-c'])]);
  function query(input = fixture, body, { rows = [rule, secondRule], text = ruleText(rows), status = 0, code, ...extra } = {}) {
    const envelope = { rules_text: text, ...extra, ...(body === undefined ? {} : { request: typeof body === 'string' ? body : JSON.stringify(body) }) };
    // Windows narrow argv uses its local code page. json-c decodes the ASCII
    // Unicode escapes; actual UCI stdin/import/export remains UTF-8 bytes.
    const arg = JSON.stringify(envelope).replace(/[^\x20-\x7e]/g,
      ch => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`);
    const output = run(exe, [arg], input), newline = output.indexOf('\n');
    const result = JSON.parse(output.slice(0, newline));
    assert.equal(result.status, status, `${result.code}: ${result.message}`);
    if (code) assert.equal(result.code, code);
    return { ...result, text: output.slice(newline + 1) };
  }
  const rejected = (body, status = 400, code = 'invalid_config') => query(fixture, body, { status, code });
  const saved = () => query(fixture, { rules: [{ ...rule, name: '新闻转发' }, { ...secondRule, name: '视频转发' }],
    overrides: [{ ...override, name: '书房打印机' }] });
  const metadata = text => {
    const line = text.split('\n').find(value => /^\s*option r3g_rule_names /.test(value));
    return line ? JSON.parse(line.slice(line.indexOf("'") + 1, line.lastIndexOf("'"))) : {};
  };

  await t.test('old GET returns empty independent names without a UCI migration', () => {
    const result = query();
    assert.equal(result.uci_changes, 0);
    assert.deepEqual(result.data.rules.map(row => row.name), ['', '']);
    assert.equal(result.data.overrides[0].name, '');
    assert.equal(result.data.overrides[0].domain, override.domain);
    assert(!result.text.includes('r3g_name'));
    assert(!result.text.includes('r3g_rule_names'));
  });
  await t.test('Chinese labels survive UCI export/import without changing directives, native domains or upstream targets', () => {
    const result = saved();
    assert.deepEqual(result.data.rules.map(row => row.name), ['新闻转发', '视频转发']);
    assert.equal(result.data.overrides[0].name, '书房打印机');
    assert.match(result.text, /option name 'Printer\.Home\.Example'/);
    assert.match(result.text, /option r3g_name '书房打印机'/);
    assert.deepEqual(metadata(result.text), { 'news.example.org': '新闻转发', 'video.example.org': '视频转发' });
    assert.equal(result.rules_text, ruleText([rule, secondRule]));
    const again = query(result.text, undefined, { text: result.rules_text });
    assert.equal(again.uci_changes, 0);
    assert.deepEqual(again.data.rules, result.data.rules);
    assert.deepEqual(again.data.overrides, result.data.overrides);
    assert.match(result.text, /config domain 'external'\n\s*option name 'external\.example'\n\s*option ip '192\.168\.8\.9'/);
  });
  await t.test('legacy omissions inherit names by canonical domain after reorder and real UCI deletion/reallocation', () => {
    const initial = saved();
    const lower = { ...override, domain: override.domain.toLowerCase(), ip: '192.168.8.23' };
    const result = query(initial.text, { overrides: [lower], rules: [secondRule, { ...rule, domain: rule.domain.toLowerCase() }] });
    assert.deepEqual(result.data.rules.map(row => row.name), ['视频转发', '新闻转发']);
    assert.equal(result.data.overrides[0].name, '书房打印机');
    assert.equal(result.data.overrides[0].ip, lower.ip);
    assert.equal(result.data.overrides[0].domain, lower.domain);
    const moved = query(initial.text, { overrides: [{ ...override, domain: 'new.home.example' }],
      rules: [{ ...rule, domain: 'new.example.org' }, secondRule] });
    assert.deepEqual(moved.data.rules.map(row => row.name), ['', '视频转发']);
    assert.equal(moved.data.overrides[0].name, '');
    assert.deepEqual(metadata(moved.text), { 'video.example.org': '视频转发' });
  });
  await t.test('explicit empty names clear only that label; omitted arrays and unrelated subscription/override edits preserve names', () => {
    const initial = saved();
    const cleared = query(initial.text, { rules: [{ ...rule, name: '' }, secondRule], overrides: [{ ...override, name: '' }] });
    assert.deepEqual(cleared.data.rules.map(row => row.name), ['', '视频转发']);
    assert.equal(cleared.data.overrides[0].name, '');
    assert.deepEqual(metadata(cleared.text), { 'video.example.org': '视频转发' });
    for (const body of [{ cache_size: 1777 }, { overrides: [] }, { blacklist_subscriptions: [
      { name: '订阅名称', url: 'https://lists.example.org/list', enabled: false }] }, { blacklist_subscriptions: [] }]) {
      const result = query(initial.text, body);
      assert.deepEqual(result.data.rules.map(row => row.name), ['新闻转发', '视频转发']);
      assert.deepEqual(metadata(result.text), metadata(initial.text));
      if (!('overrides' in body)) assert.equal(result.data.overrides[0].name, '书房打印机');
    }
    let subscribed = initial;
    for (const subscriptions of [[{ name: '原订阅', url: 'https://lists.example.org/list', enabled: false }],
      [{ name: '订阅新名称', url: 'https://lists.example.org/list', enabled: false }], []]) {
      subscribed = query(subscribed.text, { blacklist_subscriptions: subscriptions });
      assert.deepEqual(subscribed.data.rules.map(row => row.name), ['新闻转发', '视频转发']);
      assert.equal(subscribed.data.overrides[0].name, '书房打印机');
      assert.equal(subscribed.data.blacklist_subscriptions.length, subscriptions.length);
      if (subscriptions.length) assert.equal(subscribed.data.blacklist_subscriptions[0].name, subscriptions[0].name);
    }
    const deleted = query(initial.text, { rules: [secondRule] });
    assert.deepEqual(metadata(deleted.text), { 'video.example.org': '视频转发' });
    assert(!query(initial.text, { rules: [] }).text.includes('r3g_rule_names'));
  });
  await t.test('new rows and valid 0..64 UTF-8 byte labels remain presentation-only, including directive-looking text', () => {
    const good = ['', '中'.repeat(21) + 'a', 'x'.repeat(64), '😀中文标签', '   ', '# / -nameserver default', 'quote" and \\ slash /', "中文'名称"];
    for (const name of good) {
      const result = query(fixture, { rules: [{ ...rule, name }], overrides: [{ ...override, domain: 'new.example', ip: 'fd00::22', name }] });
      assert.equal(result.data.rules[0].name, name);
      assert.equal(result.data.overrides[0].name, name);
      assert.equal(result.rules_text, ruleText([rule]));
      assert.equal(query(result.text, undefined, { text: result.rules_text }).data.rules[0].name, name);
    }
  });
  await t.test('invalid types, long byte lengths, C0/C1, unknown fields and duplicate domains still fail', () => {
    const bad = ['中'.repeat(22), 'x'.repeat(65), 'a\nb', 'a\tb', 'a\rb', 'a\x1fb', 'a\x7fb', 'a\u0085b', 'a\u009fb', null, 3, [], {}];
    for (const name of bad) {
      rejected({ rules: [{ ...rule, name }] });
      rejected({ overrides: [{ ...override, name }] });
    }
    rejected({ rules: [{ ...rule, name: 'a\0b' }] }, 400, 'invalid_json');
    rejected({ overrides: [{ ...override, name: 'a\0b' }] }, 400, 'invalid_json');
    rejected({ rules: [{ ...rule, name: '安全', extra: true }] });
    rejected({ overrides: [{ ...override, name: '安全', extra: true }] });
    rejected({ name: 'top-level is not writable' });
    rejected({ rules: [rule, { ...rule, domain: rule.domain.toLowerCase() }] });
    rejected({ overrides: [override, { ...override, domain: override.domain.toLowerCase() }] });
    rejected('{"rules":[{"domain":"a.example","name":"one","\\u006eame":"two"}]}', 400, 'invalid_json');
  });
  await t.test('persisted map types, JSON grammar, canonical duplicates, Unicode, key/value types and size/count corruption fail closed', () => {
    const bad = ['[]', 'null', '"not a map"', '{', '{"bad/domain":"x"}', '{"trailing.example.":"x"}',
      '{"-bad.example":"x"}', '{"news.example.org":null}', '{"news.example.org":{}}', '{"news.example.org":[]}',
      '{"news.example.org":true}', '{"news.example.org":"a\\u0000b"}', '{"news.example.org":"a\\u0085b"}',
      '{"news.example.org":"a\\nb"}', '{"news.example.org":"\\ud800"}', '{"news.example.org":"a",}',
      '{"news.example.org":"a"} junk', '{"news.example.org":"a","news.example.org":"b"}',
      '{"news.example.org":"a","\\u006eews.example.org":"b"}',
      '{"News.Example.org":"a","news.example.org":"b"}',
      JSON.stringify({ 'news.example.org': '中'.repeat(22) }), JSON.stringify({ 'news.example.org': 'x'.repeat(65) }),
      JSON.stringify(Object.fromEntries(Array.from({ length: 33 }, (_, i) => [`h${i}.example`, 'x']))),
      '{}' + ' '.repeat(61123)];
    for (const map of bad) {
      const input = withMap(fixture, map);
      for (const body of [undefined, { overrides: [] }, { rules: [] }, { blacklist_subscriptions: [] }]) {
        const result = query(input, body, { status: 409, code: 'unsupported_dns_rule_names' });
        assert.equal(result.uci_changes, 0, 'Corrupt saved metadata must fail before any staged UCI mutation');
      }
    }
    query(withMap(fixture, {}, 'list'), undefined, { status: 409, code: 'unsupported_dns_rule_names' });
    const invalidBytes = Buffer.from(withMap(fixture, '{"news.example.org":"BADBYTE"}').replace('BADBYTE', '\x80'), 'latin1');
    query(invalidBytes, undefined, { status: 409, code: 'unsupported_dns_rule_names' });
    query(invalidBytes, { overrides: [] }, { status: 409, code: 'unsupported_dns_rule_names' });
    query(withMap(fixture, '{"news.example.org":"a","NEWS.EXAMPLE.ORG":"b"}'), { rules: [] },
      { text: null, status: 409, code: 'unsupported_dns_rule_names' });
  });
  await t.test('valid case-insensitive and orphan metadata joins only actual rules and prunes orphans only on explicit rules replacement', () => {
    const input = withMap(fixture, { 'NEWS.EXAMPLE.ORG': '新闻', 'ghost.example': '不存在的规则' });
    const result = query(input);
    assert.equal(result.uci_changes, 0);
    assert.deepEqual(result.data.rules.map(row => row.name), ['新闻', '']);
    assert.equal(result.data.rules.length, 2);
    assert(query(input, { overrides: [] }).text.includes('ghost.example'));
    assert.deepEqual(metadata(query(input, { rules: [rule, secondRule] }).text), { 'news.example.org': '新闻' });
    assert.deepEqual(query(input, undefined, { text: '' }).data.rules, []);
    assert.deepEqual(query(input, undefined, { text: null }).data.rules, []);
  });
  await t.test('32 maximum-length fully escaped map entries are bounded but accepted', () => {
    const domains = Array.from({ length: 32 }, (_, i) => `${String(i).padStart(2, '0')}${'a'.repeat(61)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(61)}`);
    assert(domains.every(domain => Buffer.byteLength(domain) === 253));
    const escaped = value => '"' + [...value].map(ch => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0')).join('') + '"';
    const map = '{' + domains.map(domain => escaped(domain) + ':' + escaped('x'.repeat(64))).join(',') + '}';
    assert(Buffer.byteLength(map) > 60000 && Buffer.byteLength(map) <= 61122);
    const result = query(withMap(fixture, map), undefined, { rows: [{ ...rule, domain: domains[0] }] });
    assert.equal(result.data.rules[0].name, 'x'.repeat(64));
    assert.equal(result.uci_changes, 0);
  });
  await t.test('malformed persisted override names and unknown native options fail closed without overwriting domain names', () => {
    for (const line of ["list r3g_name 'wrong type'", "option r3g_name 'bad\tlabel'", `option r3g_name ${quote('中'.repeat(22))}`]) {
      const input = fixture.replace("config domain 'override_old'", `config domain 'override_old'\n ${line}`);
      for (const body of [undefined, { overrides: [] }])
        assert.equal(query(input, body, { status: 409, code: 'table_name_invalid' }).uci_changes, 0);
    }
    const invalid = Buffer.from(fixture.replace("config domain 'override_old'", "config domain 'override_old'\n option r3g_name 'bad\x80label'"), 'latin1');
    query(invalid, { overrides: [] }, { status: 409, code: 'table_name_invalid' });
    query(fixture.replace("config domain 'override_old'", "config domain 'override_old'\n option unexpected '1'"),
      { overrides: [] }, { status: 409, code: 'unsupported_dns_overrides' });
  });
  await t.test('disabled/UDP omission and name-only edits preserve runtime text; deletion prunes metadata with existing behavior', () => {
    const initial = saved();
    const stopped = query(initial.text, { enabled: false });
    assert.equal(stopped.rules_set, false);
    assert.deepEqual(stopped.data.rules.map(row => row.name), ['新闻转发', '视频转发']);
    const unchanged = query(stopped.text, { rules: [rule, secondRule] }, { text: stopped.rules_text });
    assert.equal(unchanged.rules_set, false, 'An old client missing name does not force stopped directives to be rewritten');
    const renamed = query(stopped.text, { rules: [{ ...rule, name: '改名但不改运行规则' }, secondRule] }, { text: stopped.rules_text });
    assert.equal(renamed.rules_set, false);
    assert.equal(renamed.rules_text, stopped.rules_text);
    assert.equal(renamed.data.rules[0].name, '改名但不改运行规则');
    const deleted = query(stopped.text, { rules: [secondRule] }, { text: stopped.rules_text });
    assert.equal(deleted.rules_set, true);
    assert.deepEqual(deleted.data.rules.map(row => row.name), ['视频转发']);
    assert.deepEqual(metadata(deleted.text), { 'video.example.org': '视频转发' });
    const udp = query(initial.text, { mode: 'udp', upstreams: ['1.1.1.1', '8.8.8.8'] });
    assert.equal(udp.rules_set, false);
    assert.deepEqual(udp.data.rules.map(row => row.name), ['新闻转发', '视频转发']);
    query(udp.text, { rules: [rule, secondRule] }, { status: 409, code: 'dns_acceleration_unavailable', text: udp.rules_text });
    assert.equal(query(udp.text, { rules: [] }, { text: udp.rules_text }).data.rules.length, 0);
  });
  await t.test('proxy rule labels stay outside the proxy marker; missing executable still exposes saved labels without migration', () => {
    const proxy = { ...rule, mode: 'proxy', name: '代理规则' };
    const result = query(fixture, { mode: 'proxy', force_proxy: true, rules: [proxy] });
    assert.equal(result.rules_text, ruleText([proxy]));
    assert.equal(result.data.rules[0].mode, 'proxy');
    assert.equal(result.data.rules[0].name, '代理规则');
    const stopped = query(result.text, { enabled: false }, { text: result.rules_text });
    const absent = query(stopped.text, undefined, { text: stopped.rules_text, installed: false });
    assert.equal(absent.uci_changes, 0);
    assert.equal(absent.data.mode, 'udp');
    assert.equal(absent.data.rules[0].name, '代理规则');
  });
});
