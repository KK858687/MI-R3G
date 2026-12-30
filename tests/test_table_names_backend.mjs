// SPDX-License-Identifier: GPL-2.0-only
// Source-derived C99 with real json-c and pinned libuci's memory importer,
// lists, updates and exporter. No CGI, service or host configuration is run.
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
const wol = read(path.join(src, 'wol.c'));

function definition(name, source = config) {
  const match = source.match(new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{[\\s\\S]*?^\\}`, 'm'));
  assert(match, `Missing production definition: ${name}`);
  return match[0];
}
const definitions = names => names.split(/\s+/).filter(Boolean).map(name => definition(name)).join('\n');

// Windows has no POSIX libuci file backend. This is the actual pinned library
// implementation, not replacement/mock UCI. Backend hooks remain unset and
// unused string-path parsing traps; the tests only import/export standard I/O.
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
  const maskBegin = config.indexOf('static bool dhcp_option_is_mask(');
  const maskEnd = config.indexOf('static bool mac_array_validate(', maskBegin);
  assert(maskBegin >= 0 && maskEnd > maskBegin);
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
    #define strtok_r strtok_s
    #endif
    #ifndef IFNAMSIZ
    #define IFNAMSIZ 16
    #endif
    ${config.match(/^#define (?:MAX_LEASES|MAX_DHCP_SERVERS|MAX_ROUTES|MAX_NAT_POLICY_NAME|DHCP_\w+) .+$/gm).join('\n')}
    struct changes { struct uci_package *packages[4]; size_t count; char lan_ip[INET_ADDRSTRLEN]; };
    ${config.match(/^struct dhcp_dns_addresses \{[\s\S]*?^\};/m)[0]}
    ${config.match(/^struct route_vlan_state \{[\s\S]*?^\};/m)[0]}
    static struct uci_package *load_package(struct uci_context *ctx, const char *name, struct api_error *e) {
        (void)e;
        struct uci_package *p = uci_lookup_package(ctx, name);
        assert(p); /* no host filesystem fallback */
        return p;
    }
    bool random_hex(char *out, size_t bytes) {
        static unsigned next;
        assert(bytes == 8);
        snprintf(out, bytes * 2 + 1, "%016x", ++next);
        return true;
    }
    static const char *wan2_port(struct uci_context *ctx, struct uci_package *p) {
        (void)ctx; (void)p; return "";
    }
    json_object *route_table_get(struct api_error *e) {
        (void)e;
        return json_tokener_parse("{\\"ipv4\\":[{\\"protocol\\":\\"kernel\\",\\"target\\":\\"192.168.8.0\\"}],\\"ipv6\\":[]}");
    }
    static json_object *read_time_groups(struct api_error *e) {
        (void)e; return json_tokener_parse("{\\"groups\\":[{\\"name\\":\\"night\\"}]}");
    }
    ${definitions(`fail invalid object_keys string_value string_field bool_field int_field
      option option_bool decimal option_integer named_section option_ptr set_option delete_option add_list delete_section
      ipv4_number ipv4_mask_prefix lan_address pool_valid host_ip_valid ipv4_subnets_overlap lan_binding host_visible
      list_has switch_port_has physical_name physical_switch_port device_name device_mac vlan_for_port vlan_layout_unique get_vlan
      dhcp_route_label_valid dhcp_route_label_field dhcp_route_label_get nat_policy_name nat_policy_name_index
      blacklist_find blacklist_add_time_group blacklist_append read_blacklist_kind
      ipv6_unicast ipv4_unicast dns_unicast json_dns_valid json_ipv4_dns_valid
      dhcp_dns_address_add dhcp_dns_option_parse dhcp_dns_option_format dhcp_pool_dns_get dhcp_pool_name
      replace_list replace_exact_option dhcp_option_is_dns dhcp_options_have_dns dhcp_option_value_safe dhcp_options_safe`)}
    ${definition('time_group_ref_valid', read(path.join(src, 'time_groups.inc')))}
    static bool dhcp_stable_section(struct uci_context *, struct uci_section *, const char *, struct api_error *);
    ${config.slice(maskBegin, maskEnd).replace(definition('dhcp_option_is_dns'), '').replace(definition('dhcp_options_have_dns'), '')}
    ${definitions(`lease_time_valid route_mask_valid route_ipv4_target_valid route_ipv6_target_valid route_target_equal route_mask_equal
      route_vlan_state_get route_interface_active firewall_zones_for_binding firewall_zones_for_servers
      mac_array_validate blacklist_inherit_time_groups blacklist_rule_id update_blacklist_kind prepare_routes dhcp_servers_topology`)}

    /* These runtime/subnet-migration branches are outside this test. Trap any
     * accidental invocation, rather than consult /etc, ubus or a service. */
    static bool nat_runtime_wan_safe(const char *ip, const char *mask, bool second, bool down, struct api_error *e) {
        (void)ip; (void)mask; (void)second; (void)down; (void)e; abort();
    }
    static bool check_second_subnet(struct uci_context *ctx, struct uci_package *p,
                                    const char *ip, const char *mask, struct api_error *e) {
        (void)ctx; (void)p; (void)ip; (void)mask; (void)e; abort();
    }
    static bool lan_arp_valid(struct uci_context *ctx, struct uci_package *p,
                              const char *binding, const char *ip, const char *mask, struct api_error *e) {
        (void)ctx; (void)p; (void)binding; (void)ip; (void)mask; (void)e; abort();
    }
    static bool check_lan_pool(struct uci_context *ctx, const char *ip, const char *mask,
                               const char *old_ip, const char *old_mask, const char *gateway,
                               struct changes *ch, struct api_error *e) {
        (void)ctx; (void)ip; (void)mask; (void)old_ip; (void)old_mask; (void)gateway; (void)ch; (void)e; abort();
    }
    ${definitions('get_dhcp get_routes prepare_dhcp')}
    ${wol.slice(wol.indexOf('enum {'), wol.indexOf('static bool wol_copy('))}
    ${`wol_copy wol_hex wol_mac_bytes wol_mac_text wol_mac_canonical wol_uci_string wol_uci_bool wol_lan_binding
       wol_ip_in_lan wol_device_add wol_devices_add wol_lease_tag wol_host_tags wol_host_simple wol_host_add`
      .split(/\s+/).map(name => definition(name, wol)).join('\n')}
    #define fmemopen(text, size, mode) ((void)(text), (void)(size), (void)(mode), stdin)
    ${definition('wol_static_hosts', wol)}
    static json_object *wol_fixture(void) {
        struct wol_network network = {0};
        struct wol_devices devices = {0};
        network.address_number = 0xc0a80801U;
        network.mask = 0xffffff00U; network.network = 0xc0a80800U; network.broadcast_number = 0xc0a808ffU;
        assert(wol_static_hosts("stdin", &devices, &network));
        json_object *rows = json_object_new_array();
        for (size_t i = 0; i < devices.count; i++) {
            json_object *row = json_object_new_object();
            add_string(row, "id", devices.items[i].id); add_string(row, "name", devices.items[i].name);
            add_string(row, "mac", devices.items[i].mac); json_object_array_add(rows, row);
        }
        return rows;
    }
    int main(int argc, char **argv) {
        if (argc < 2 || argc > 3) return 2;
        const char *invalid_utf8[] = { "\\x80", "\\xc0\\xaf", "\\xc2", "\\xe0\\x80\\xaf", "\\xed\\xa0\\x80",
                                       "\\xf0\\x80\\x80\\xaf", "\\xf4\\x90\\x80\\x80", "\\xf5\\x80\\x80\\x80" };
        for (size_t i = 0; i < sizeof(invalid_utf8) / sizeof(invalid_utf8[0]); i++)
            assert(!dhcp_route_label_valid(invalid_utf8[i]));
        if (!strcmp(argv[1], "wol")) {
            json_object *rows = wol_fixture(); puts(json_object_to_json_string_ext(rows, JSON_C_TO_STRING_PLAIN));
            json_object_put(rows); return 0;
        }
        struct uci_context *ctx = uci_alloc_context();
        assert(ctx && uci_import(ctx, stdin, NULL, NULL, false) == UCI_OK);
        struct api_error e = {0};
        struct changes ch = {0};
        bool ok = true;
        json_object *body = argc == 3 ? json_tokener_parse(argv[2]) : NULL;
        if (argc == 3) {
            assert(body);
            ok = !strcmp(argv[1], "dhcp") ? prepare_dhcp(ctx, body, &ch, &e) : prepare_routes(ctx, body, &ch, &e);
        }
        json_object *out = json_object_new_object(), *data = NULL;
        if (ok) data = !strcmp(argv[1], "dhcp") ? get_dhcp(ctx, &e) : get_routes(ctx, &e);
        ok = ok && data;
        assert(ok ? !e.status : e.status != 0);
        add_bool(out, "ok", ok); add_int(out, "status", e.status); add_string(out, "code", e.code);
        add_string(out, "message", e.message); json_object_object_add(out, "data", data);
        puts(json_object_to_json_string_ext(out, JSON_C_TO_STRING_PLAIN));
        assert(uci_export(ctx, stdout, NULL, true) == UCI_OK);
        json_object_put(out); json_object_put(body); uci_free_context(ctx); return 0;
    }
  `;
}

const mac = '02:00:00:00:00:AB';
const fixture = `package network
config interface 'lan'
 option proto 'static'
 option device 'br-lan'
 option ipaddr '192.168.8.1'
 option netmask '255.255.255.0'
config interface 'r3g_lan2'
 option proto 'static'
 option device 'eth0.4'
 option ipaddr '192.168.9.1'
 option netmask '255.255.255.0'
config interface 'wan'
 option device 'eth0.2'
 option proto 'dhcp'
config switch_vlan
 option device 'switch0'
 option vlan '1'
 option ports '3 6t'
config switch_vlan
 option device 'switch0'
 option vlan '4'
 option ports '2 6t'
config switch_vlan
 option device 'switch0'
 option vlan '2'
 option ports '1 6t'
config route 'route_old'
 option r3g_managed '1'
 option interface 'lan'
 option target '198.51.100.0'
 option netmask '255.255.255.0'
package dhcp
config dhcp 'lan'
 option interface 'lan'
 option start '100'
 option limit '100'
config dhcp 'guest'
 option interface 'r3g_lan2'
 option r3g_managed '1'
config host 'desk'
 option name 'desktop-ascii'
 option mac '${mac}'
 option ip '192.168.8.22'
 option r3g_managed '1'
package firewall
config zone 'main'
 option name 'lan'
 list network 'lan'
config zone 'guest'
 option name 'guest'
 list network 'r3g_lan2'
`;
const lease = { id: 'desk', name: 'desktop-ascii', mac, ip: '192.168.8.22', disabled: false };
const route = { id: 'route_old', family: 'ipv4', target: '198.51.100.0', mask: '255.255.255.0',
  gateway: '', metric: 0, interface: 'lan', enabled: true };
const blacklist = (name, more = {}) => ({ blacklist: { ipv4: [{ mac, disabled: false,
  ...(name === undefined ? {} : { name }), ...more }], ipv6: [{ mac, disabled: false,
  ...(name === undefined ? {} : { name }), ...more }] } });

test('table label production contracts keep metadata separate from native names and live routes', () => {
  assert.match(definition('get_dhcp'), /add_string\(h, "display_name", display_name\)/);
  assert.match(definition('prepare_dhcp'), /"display_name"/);
  assert.match(definition('get_routes'), /add_string\(route, "name", name\)/);
  assert.match(definition('update_blacklist_kind'), /set_option\(ctx, rule, "name", id, e\)/);
  assert.match(definition('update_blacklist_kind'), /set_option\(ctx, rule, "r3g_name", name, e\)/);
  assert.match(definition('wol_host_simple', wol), /"r3g_name"/);
  assert.doesNotMatch(definition('wol_host_add', wol), /"r3g_name"/);
});

test('C99 / real UCI-memory: Chinese labels, old clients, controls, zone copies and WOL discovery', async t => {
  if (!fs.existsSync(path.join(uci, 'uci.h')) ||
      (win && (!fs.existsSync(cc) || !fs.existsSync(path.join(stage, 'lib/libjson-c.a')))))
    return t.skip('Requires staged host libuci or existing Windows Zig, pinned UCI sources and real json-c.');
  const dir = fs.mkdtempSync(path.join(win ? path.dirname(tools) : os.tmpdir(), 'r3g-table-names-'));
  t.after(() => {
    for (const file of ['names.c', 'uci-memory.c', 'names', 'names.exe', 'names.pdb'])
      fs.rmSync(path.join(dir, file), { force: true });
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
    path.join(src, 'json_util.c'), '-o', exe, ...(win ? ['-I', path.join(tools, 'windows-compat'),
      'uci-memory.c', path.join(stage, 'lib/libjson-c.a'), '-lws2_32'] :
      ['-L', path.join(stage, 'lib'), `-Wl,-rpath,${stage}/lib`, '-luci', '-ljson-c'])]);
  function query(input, action, body, status = 0, code) {
    // The Windows C runtime's narrow argv uses its local code page. Keep argv
    // ASCII and let real json-c decode Unicode; UCI stdin stays UTF-8 bytes.
    const json = body === undefined ? null : JSON.stringify(body).replace(/[^\x20-\x7e]/g,
      ch => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`);
    const output = run(exe, [action, ...(json === null ? [] : [json])], input);
    const newline = output.indexOf('\n');
    const result = JSON.parse(output.slice(0, newline));
    assert.equal(result.status, status, `${result.code}: ${result.message}`);
    if (code) assert.equal(result.code, code);
    return { ...result, text: output.slice(newline + 1) };
  }
  const dhcp = (input = fixture, body, status, code) => query(input, 'dhcp', body, status, code);
  const routes = (input = fixture, body, status, code) => query(input, 'routes', body, status, code);

  await t.test('old files expose empty labels and dynamic routes receive no name field', () => {
    assert.equal(dhcp().data.leases[0].display_name, '');
    const state = routes().data;
    assert.equal(state.routes[0].name, '');
    assert.deepEqual(state.ipv4, [{ protocol: 'kernel', target: '192.168.8.0' }]);
  });
  await t.test('Chinese DHCP display names survive export/re-import without changing ASCII hostname', () => {
    const saved = dhcp(fixture, { leases: [{ ...lease, display_name: '书房电脑·一号' }] });
    assert.equal(saved.data.leases[0].display_name, '书房电脑·一号');
    assert.equal(saved.data.leases[0].name, lease.name);
    assert.match(saved.text, /option r3g_name '书房电脑·一号'/);
    assert.equal(dhcp(saved.text).data.leases[0].display_name, '书房电脑·一号');
    for (const update of [lease, { ...lease, id: '' }, { ...lease, mac: mac.toLowerCase() }]) {
      const next = dhcp(saved.text, { leases: [update] });
      assert.equal(next.data.leases[0].display_name, '书房电脑·一号');
      assert.equal(next.data.leases[0].id, 'desk');
    }
    const renamed = dhcp(saved.text, { leases: [{ ...lease, ip: '192.168.8.23', name: 'new-host' }] });
    assert.equal(renamed.data.leases[0].display_name, '书房电脑·一号');
    assert.equal(renamed.data.leases[0].name, 'new-host');
    assert.equal(dhcp(saved.text, { disabled: true }).data.leases[0].display_name, '书房电脑·一号');
    const replaced = dhcp(saved.text, { leases: [{ ...lease, id: '', ip: '192.168.8.23' }] });
    assert.equal(replaced.data.leases[0].display_name, '', 'Do not transfer a label to a different legacy MAC/IP identity.');
    assert.equal(dhcp(saved.text, { leases: [{ ...lease, display_name: '' }] }).data.leases[0].display_name, '');
    dhcp(fixture, { leases: [{ ...lease, name: '中文不是主机名', display_name: '中文显示名' }] }, 400, 'invalid_config');
  });
  await t.test('new reservations and IPv4/IPv6 static routes persist Chinese names; omissions preserve IDs', () => {
    const created = dhcp(fixture, { leases: [{ ...lease, id: '', mac: '02:00:00:00:00:AC', ip: '192.168.8.23', display_name: '客厅新设备' }] });
    assert.equal(dhcp(created.text).data.leases[0].display_name, '客厅新设备');
    const v6 = { ...route, id: '', family: 'ipv6', target: '2001:db8::', mask: '64', name: 'IPv6 内网' };
    const saved = routes(fixture, { routes: [{ ...route, name: '中文静态路由' }, v6] });
    assert.deepEqual(saved.data.routes.map(row => row.name), ['中文静态路由', 'IPv6 内网']);
    const oldClient = saved.data.routes.map(({ id, family, target, mask, gateway, metric, interface: iface, enabled }) =>
      ({ id, family, target, mask, gateway, metric: metric + 1, interface: iface, enabled }));
    const kept = routes(saved.text, { routes: oldClient });
    assert.deepEqual(kept.data.routes.map(row => row.name), ['中文静态路由', 'IPv6 内网']);
    assert.deepEqual(routes(kept.text).data.routes.map(row => row.name), ['中文静态路由', 'IPv6 内网']);
    assert.equal(routes(saved.text, { routes: [{ ...route, name: '' }] }).data.routes[0].name, '');
  });
  await t.test('byte limits, JSON types, embedded NUL and C0/C1 controls are rejected for each table', () => {
    const good = ['中'.repeat(21) + 'a', 'x'.repeat(64), '', '😀中文标签'];
    const bad = ['中'.repeat(22), 'x'.repeat(65), 'a\nb', 'a\tb', 'a\rb', 'a\x00b', 'a\x1fb', 'a\x7fb', 'a\u0085b', 'a\u009fb', null, 3, [], {}];
    for (const label of good) {
      assert.equal(dhcp(fixture, { leases: [{ ...lease, display_name: label }] }).data.leases[0].display_name, label);
      assert.equal(routes(fixture, { routes: [{ ...route, name: label }] }).data.routes[0].name, label);
      assert.equal(dhcp(fixture, blacklist(label)).data.blacklist.ipv4[0].name, label);
    }
    for (const label of bad) {
      dhcp(fixture, { leases: [{ ...lease, display_name: label }] }, 400, 'invalid_config');
      routes(fixture, { routes: [{ ...route, name: label }] }, 400, 'invalid_config');
      dhcp(fixture, blacklist(label), 400, 'invalid_config');
    }
  });
  await t.test('blacklist labels are copied to both zones without overwriting native rule-name IDs', () => {
    const saved = dhcp(fixture, blacklist('禁止设备甲', { time_group: 'night' }));
    assert.equal((saved.text.match(/option r3g_name '禁止设备甲'/g) || []).length, 4);
    for (const family of ['ipv4', 'ipv6']) assert.equal(saved.data.blacklist[family][0].name, '禁止设备甲');
    assert.equal((saved.text.match(/option name 'r3g[46]_0200000000ab_[01]'/g) || []).length, 4);
    const omitted = dhcp(saved.text, blacklist(undefined));
    for (const family of ['ipv4', 'ipv6']) {
      assert.equal(omitted.data.blacklist[family][0].name, '禁止设备甲');
      assert.equal(omitted.data.blacklist[family][0].time_group, 'night');
    }
    const explicitGroup = dhcp(saved.text, blacklist(undefined, { time_group: '' }));
    assert.equal(explicitGroup.data.blacklist.ipv4[0].name, '禁止设备甲');
    const explicitName = dhcp(saved.text, blacklist('改名设备'));
    assert.equal(explicitName.data.blacklist.ipv4[0].time_group, 'night');
    const separateFamilies = blacklist('IPv4 名称');
    separateFamilies.blacklist.ipv6[0].name = 'IPv6 名称';
    const separate = dhcp(saved.text, separateFamilies);
    assert.equal(separate.data.blacklist.ipv4[0].name, 'IPv4 名称');
    assert.equal(separate.data.blacklist.ipv6[0].name, 'IPv6 名称');
    assert.equal(dhcp(saved.text, blacklist('')).data.blacklist.ipv4[0].name, '');
    const oldFile = saved.text.replace(/^\s*option r3g_name .*\n/gm, '');
    assert.equal(dhcp(oldFile).data.blacklist.ipv4[0].name, '');
    assert.equal(dhcp(oldFile, blacklist(undefined)).data.blacklist.ipv6[0].name, '');
  });
  await t.test('implicit pool reactivation rebuilds zone copies while retaining their names and groups', () => {
    const saved = dhcp(fixture, blacklist('池变更保留', { time_group: 'night' }));
    const changed = saved.text.replace("option name 'guest'", "option name 'guest_new'")
      .replace("option ignore '0'", "option ignore '1'");
    assert.equal(dhcp(changed).data.disabled, true);
    const rebuilt = dhcp(changed, { disabled: false });
    assert.match(rebuilt.text, /option r3g_zone 'guest_new'/);
    assert.equal((rebuilt.text.match(/option r3g_name '池变更保留'/g) || []).length, 4);
    assert.equal(rebuilt.data.blacklist.ipv4[0].time_group, 'night');
  });
  await t.test('cross-zone differences and malformed persisted names fail closed on reads and updates', () => {
    const saved = dhcp(fixture, blacklist('分区一致'));
    const conflicting = saved.text.replace("option r3g_name '分区一致'", "option r3g_name '不同名字'");
    dhcp(conflicting, undefined, 409, 'blacklist_state_conflict');
    dhcp(conflicting, blacklist('修复也须先检查'), 409, 'blacklist_state_conflict');
    const badList = saved.text.replace("option r3g_name '分区一致'", "list r3g_name '分区一致'");
    dhcp(badList, undefined, 409, 'table_name_invalid');
    const badHost = fixture.replace("option name 'desktop-ascii'", "option r3g_name 'bad\tlabel'\n option name 'desktop-ascii'");
    dhcp(badHost, undefined, 409, 'table_name_invalid');
    const badRoute = fixture.replace("config route 'route_old'", "config route 'route_old'\n list r3g_name 'wrong-type'");
    routes(badRoute, undefined, 409, 'table_name_invalid');
  });
  await t.test('WOL accepts r3g_name as metadata but keeps its native hostname and other allowlist exclusions', () => {
    const saved = dhcp(fixture, { leases: [{ ...lease, display_name: '可唤醒的中文设备' }] });
    const onlyDhcp = saved.text.slice(saved.text.indexOf("package dhcp"), saved.text.indexOf("package firewall"));
    const devices = JSON.parse(run(exe, ['wol'], onlyDhcp));
    assert.deepEqual(devices, [{ id: 'desk', name: 'desktop-ascii', mac }]);
    const withUnknown = onlyDhcp.replace("option name 'desktop-ascii'", "option unknown '1'\n option name 'desktop-ascii'");
    assert.deepEqual(JSON.parse(run(exe, ['wol'], withUnknown)), []);
  });
});
