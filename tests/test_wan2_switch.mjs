// SPDX-License-Identifier: GPL-2.0-only
// Feed UCI packages to the isolated switch helper via stdin. Never load host
// configuration or build/run a CGI. Linux uses the staged tests/host.sh libuci.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const root = fileURLToPath(new URL('../', import.meta.url));
const src = path.join(root, 'package/r3g-ui/src');
const windows = process.platform === 'win32';
const tools = path.join(process.env.LOCALAPPDATA || '', 'Temp/opencode/r3g-tools');
const stage = path.join(root, 'build/host-tests/stage');
const uci = windows ? path.join(tools, 'uci-66127cd76c5d0bd46d5a90302cc6110f53a4e2f8') : path.join(stage, 'include');
const cc = windows ? path.join(tools, 'zig-x86_64-windows-0.14.1/zig.exe') : process.env.CC || 'cc';
const read = file => fs.readFileSync(file, 'utf8').replaceAll('\r\n', '\n');
const config = read(path.join(src, 'config.c'));

function definition(name, file = config) {
  const fn = file.match(new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{[\\s\\S]*?^\\}`, 'm'));
  assert(fn, `missing ${name}`);
  return fn[0];
}

// Windows has no POSIX file backend. Compile the pinned library's actual
// list, import/export, allocation and delta functions; leave backend hooks
// unset and trap unused string-path parsing. This is a source-derived unit
// test only. Production target link checks use the complete static archives.
function windowsUci() {
  function part(file, begin, end) {
    const code = read(path.join(uci, file));
    const start = code.indexOf(begin), stop = code.indexOf(end, start);
    assert(start >= 0 && stop > start, file);
    return code.slice(start, stop);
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

function compile(dir) {
  const exe = path.join(dir, windows ? 'switch.exe' : 'switch');
  const code = `
    #include "r3g.h"
    #include <uci.h>
    #include <arpa/inet.h>
    #include <ctype.h>
    #include <limits.h>
    #include <stdlib.h>
    #include <string.h>
    #define DHCP_DNS_OPTION_SIZE 192
    struct changes { struct uci_package *packages[4]; size_t count; char lan_ip[INET_ADDRSTRLEN]; };
    static struct uci_package *load_package(struct uci_context *ctx, const char *name, struct api_error *e) {
        (void)e;
        struct uci_package *p = uci_lookup_package(ctx, name);
        if (!p) abort(); /* no host filesystem fallback */
        return p;
    }
    ${definition('set_error', read(path.join(src, 'json_util.c')))}
    ${['fail', 'invalid', 'option', 'option_ptr', 'set_option', 'add_list', 'delete_option',
       'delete_section', 'firewall_mac_zone_options_safe', 'object_keys', 'string_value', 'string_field',
        'bool_field', 'int_field', 'option_bool', 'decimal', 'option_integer', 'named_section', 'lan_address', 'ipv6_unicast',
       'device_section', 'device_name', 'set_device_mac', 'ipv4_number', 'pool_valid', 'host_ip_valid',
       'lan_binding', 'host_visible', 'list_has', 'switch_port_has', 'physical_name',
       'physical_switch_port', 'vlan_for_port', 'vlan_layout_unique', 'wan6_sync', 'wan_mtu_sync',
       'switch_port_collect', 'switch_ports_supported', 'device_ports_replace', 'replace_exact_option',
       'ipv4_mask_prefix', 'ipv4_subnets_overlap', 'nat_managed_rule', 'nat_managed_dmz',
       'lan_arp_valid', 'lan_destinations_valid', 'dhcp_option_is_dns', 'dhcp_options_have_dns',
       'dhcp_option_value_safe', 'dhcp_options_safe', 'sync_lan_options'].map(name => definition(name)).join('\n')}
    ${config.slice(config.indexOf('static bool dhcp_option_is_mask('), config.indexOf('static bool dhcp_host_mask_set(', config.indexOf('static bool dhcp_option_is_mask(')))}
    ${['dhcp_host_mask_validate', 'check_lan_pool', 'vlan_firewall_binding', 'vlan_dhcp_binding_safe', 'prepare_vlan'].map(name => definition(name)).join('\n')}
    #include "wan2_switch.inc"
    int main(int argc, char **argv) {
        struct uci_context *ctx = uci_alloc_context();
        struct api_error e = {0};
        if (!ctx || uci_import(ctx, stdin, NULL, NULL, false) != UCI_OK) return 2;
        struct uci_package *network = uci_lookup_package(ctx, "network");
        struct uci_package *firewall = uci_lookup_package(ctx, "firewall");
        struct uci_package *dhcp = uci_lookup_package(ctx, "dhcp");
        if (argc == 2 && argv[1][0] == '{') {
            struct changes ch = {0};
            json_object *body = json_tokener_parse(argv[1]);
            if (!body) return 5;
            bool ok = prepare_vlan(ctx, body, &ch, &e);
            if (ok != !e.status) return 6;
            json_object_put(body);
        } else if (argc == 2 && !strncmp(argv[1], "ipv6:", 5)) {
            const char *mode = argv[1] + 5;
            bool enabled = strcmp(mode, "off");
            if (!w2_ipv6_prepare(ctx, network, firewall, enabled, enabled ? mode : "dhcpv6", "auto", &e) && !e.status) return 7;
        } else if (argc == 2 && !wan2_switch(ctx, network, firewall, dhcp, argv[1], &e) && !e.status) return 3;
        fprintf(stderr, "%d:%s\\n%s\\n%s", e.status, wan2_port(ctx, network), e.code, e.message);
        if (uci_export(ctx, stdout, NULL, true) != UCI_OK) return 4;
        uci_free_context(ctx);
        return 0;
    }`;
  fs.writeFileSync(path.join(dir, 'switch.c'), code);
  if (windows) fs.writeFileSync(path.join(dir, 'uci-memory.c'), windowsUci());
  const args = [...(windows ? ['cc'] : []), '-std=c99', '-O1', '-Wall', '-Wextra', '-Werror',
    '-I', src, '-I', uci, 'switch.c', path.join(src, 'validate.c'), '-o', exe,
    ...(windows ? ['-I', path.join(tools, 'windows-compat'), '-I', path.join(tools, 'staging-win/include'),
      'uci-memory.c', path.join(tools, 'staging-win/lib/libjson-c.a'), '-lws2_32'] :
      ['-L', path.join(stage, 'lib'), `-Wl,-rpath,${stage}/lib`, '-luci', '-ljson-c'])];
  const r = spawnSync(cc, args, { cwd: dir, encoding: 'utf8', timeout: 120000 });
  assert.ifError(r.error);
  assert.equal(r.status, 0, r.stderr);
  return (input, port, expected, expectedError) => {
    const run = spawnSync(exe, port === undefined ? [] : [port], { cwd: dir, input, encoding: 'utf8', timeout: 5000 });
    assert.ifError(run.error);
    assert.equal(run.status, 0, run.stderr);
    const [status, code, message] = run.stderr.replaceAll('\r\n', '\n').split('\n');
    assert.equal(status, expected, `port=${port}: ${code} ${message}\n${input}`);
    if (expectedError) {
      assert.equal(code, expectedError.code);
      if (expectedError.message) assert.match(message, expectedError.message);
    }
    return run.stdout.replaceAll('\r\n', '\n');
  };
}

const fixture = `package network
config interface 'loopback'
 option device 'lo'
config interface 'lan'
 option device 'br-lan'
 option proto 'static'
 option ipaddr '192.168.8.1'
 option netmask '255.255.255.0'
config device
 option name 'br-lan'
 option type 'bridge'
 list ports 'eth0.1'
config interface 'wan'
 option device 'eth0.2'
 option proto 'pppoe'
 option username 'unchanged'
 option metric '10'
config interface 'wan6'
 option device '@wan'
 option proto 'dhcpv6'
config switch
 option name 'switch0'
 option reset '1'
 option enable_vlan '1'
config switch_vlan
 option device 'switch0'
 option vlan '1'
 option ports '3 2 6t'
config switch_vlan
 option device 'switch0'
 option vlan '2'
 option ports '1 6t'
package firewall
config zone
 option name 'lan'
 option input 'ACCEPT'
 list network 'lan'
config zone
 option name 'wan'
 option input 'DROP'
 option forward 'REJECT'
 option masq '1'
 list network 'wan'
 list network 'wan6'
 option output 'ACCEPT'
package dhcp
config dhcp 'lan'
 option interface 'lan'
 option start '100'
config dhcp 'wan'
 option interface 'wan'
 option ignore '1'
`;

test('R3G v1 scalar switch VLAN saves, reversible WAN2 conversion and conflict preflight', t => {
  if (!fs.existsSync(path.join(uci, 'uci.h')) ||
      (windows && (!fs.existsSync(cc) || !fs.existsSync(path.join(tools, 'staging-win/lib/libjson-c.a')))))
    return t.skip('requires staged tests/host.sh libuci or Windows Zig, json-c and pinned UCI sources');
  const dir = fs.mkdtempSync(path.join(windows ? path.dirname(tools) : os.tmpdir(), 'r3g-wan2-'));
  t.after(() => {
    for (const file of ['switch', 'switch.exe', 'switch.pdb', 'switch.c', 'uci-memory.c'])
      fs.rmSync(path.join(dir, file), { force: true });
    fs.rmdirSync(dir);
  });
  const run = compile(dir);
  const base = run(fixture, undefined, '0:');
  const shared = JSON.stringify({ ports: [
    { id: 'lan1', vid: 1, ipaddr: '192.168.8.1', netmask: '255.255.255.0' },
    { id: 'lan2', vid: 1 }, { id: 'wan', vid: 2 }
  ] });
  const split = JSON.stringify({ ports: [
    { id: 'lan1', vid: 10, ipaddr: '192.168.8.1', netmask: '255.255.255.0' },
    { id: 'lan2', vid: 11, ipaddr: '192.168.9.1', netmask: '255.255.255.0' },
    { id: 'wan', vid: 12 }
  ] });
  function memberships(text) {
    return text.split('\n\n').filter(s => s.startsWith('config switch_vlan')).map(s => {
      assert.doesNotMatch(s, /list ports/);
      return [s.match(/option vlan '(\d+)'/)[1], s.match(/option ports '([^']+)'/)[1]];
    });
  }
  const saved = run(base, shared, '0:');
  assert.deepEqual(memberships(saved), [['1', '6t 3 2'], ['2', '6t 1']]);
  assert.match(saved, /list ports 'eth0\.1'/);
  assert.equal(run(saved, shared, '0:'), saved);
  const single = JSON.parse(shared);
  single.ports[1].enabled = false;
  const oneLan = run(saved, JSON.stringify(single), '0:');
  assert.deepEqual(memberships(oneLan), [['1', '6t 3'], ['2', '6t 1']]);
  assert.equal(run(oneLan, shared, '0:'), saved);
  for (const port of ['lan1', 'lan2']) {
    const active = run(saved, port, `0:${port}`);
    assert.equal(run(active, shared, `409:${port}`), active);
    assert.equal(run(active, '', '0:'), saved);
  }
  const legacy = base.replace("option ports '3 2 6t'", "list ports '6t'\n list ports '3'\n list ports '2'")
    .replace("option ports '1 6t'", "list ports '6t'\n list ports '1'");
  assert.equal(run(legacy, shared, '0:'), saved);
  const routed = run(saved, split, '0:');
  assert.deepEqual(memberships(routed), [['1', '6t'], ['2', '6t'], ['10', '6t 3'], ['11', '6t 2'], ['12', '6t 1']]);
  assert.match(routed, /list ports 'eth0\.10'/);
  assert.match(routed, /config interface 'r3g_lan2'\s+option device 'eth0\.11'/);
  assert.match(routed, /list network 'lan'\s+list network 'r3g_lan2'/);
  assert.equal(run(routed, split, '0:'), routed);
  const withArp = routed.replace('package network', `package network
config r3g_arp 'kept'
 option r3g_managed '1'
 option interface 'r3g_lan2'
 option ipaddr '192.168.9.37'`);
  run(withArp, shared, '400:', { code: 'invalid_config', message: /ARP/ });
  run(withArp, split.replace('192.168.9.1', '192.168.10.1'), '400:', { code: 'invalid_config', message: /ARP/ });
  run(withArp, split, '0:');
  const staticWan = fixture.replace("option proto 'pppoe'", "option proto 'static'\n option ipaddr '192.168.9.22'\n option netmask '255.255.255.0'");
  run(staticWan, split, '400:', { code: 'invalid_config', message: /retained static WAN/ });
  const merged = run(routed, shared, '0:');
  assert.deepEqual(memberships(merged), [['1', '6t 3 2'], ['2', '6t 1'], ['10', '6t'], ['11', '6t'], ['12', '6t']]);
  assert.doesNotMatch(merged, /list network 'r3g_lan2'/);
  const inactiveSections = text => text.split('\n\n').filter(s =>
    /^config interface 'r3g_lan2'/.test(s) || (/^config switch_vlan/.test(s) && /option ports '6t'/.test(s)));
  const inactive = inactiveSections(merged);
  const lan2 = inactive.find(s => s.startsWith("config interface 'r3g_lan2'"));
  assert.equal(inactive.length, 4);
  assert.match(lan2, /option disabled '1'/);
  for (const port of ['lan1', 'lan2']) {
    const active = run(merged, port, `0:${port}`);
    assert.deepEqual(inactiveSections(active), inactive);
    assert.equal(run(active, port, `0:${port}`), active);
    assert.equal(run(active, '', '0:'), merged);
  }
  assert.equal(run(merged, split, '0:'), routed);
  for (const bad of ['3 2 6t 4', '3 2t 6t', '3 2 6', '3 2 6t 6t', '3 2 2 6t']) {
    const malformed = base.replace('3 2 6t', bad);
    assert.equal(run(malformed, shared, '409:'), malformed);
  }
  for (const malformed of [base.replace("vlan '2'", "vlan '02'"),
    base.replace("vlan '2'", "vlan '2'\n\toption vid '3'"),
    legacy.replace("list ports '1'", "list ports '1 2'")]) {
    const snapshot = run(malformed, undefined, '0:');
    assert.equal(run(snapshot, shared, '409:'), snapshot);
  }
  assert.equal(run(base, '', '0:'), base);
  assert.equal(run(base, 'wan', '400:'), base);
  const enabled = run(base, 'lan1', '0:lan1');
  assert.match(enabled, /option vlan '1'\n\s*option ports '2 6t'/);
  assert.match(enabled, /config switch_vlan 'r3g_wan2_vlan'[^]*?option vlan '3'[^]*?option ports '3 6t'/);
  assert.match(enabled, /config interface 'wan2'\s+option r3g_wan2 '1'\s+option device 'eth0\.3'/);
  assert.match(enabled, /list network 'wan6'\s+list network 'wan2'/);
  assert.match(enabled, /config dhcp 'wan2'\s+option r3g_wan2 '1'\s+option interface 'wan2'\s+option ignore '1'/);
  assert.equal(run(enabled, 'lan1', '0:lan1'), enabled);
  for (const [proto, mode, device, parent6, carrier6] of [
    ['dhcp', 'dhcpv6', 'eth0.3', 'auto', '1'], ['pppoe', 'dhcpv6', '@wan2', '1', '0'],
    ['static', 'static', 'eth0.3', 'auto', '1'], ['dhcp', 'relay', 'eth0.3', 'auto', '1']
  ]) {
    const input = enabled.replace(/(config interface 'wan2'[^]*?option proto )'dhcp'/, `$1'${proto}'`);
    const active = run(input, `ipv6:${mode}`, '0:lan1');
    assert.match(active, new RegExp(`config interface 'wan2v6'[^]*?option device '${device.replace('.', '\\.')}'[^]*?option peerdns '0'`));
    assert.match(active, new RegExp(`config interface 'wan2'[^]*?option ipv6 '${parent6}'`));
    assert.match(active, new RegExp(`config device 'r3g_wan2_device'[^]*?option ipv6 '${carrier6}'`));
    assert.match(active, /list network 'wan2'\s+list network 'wan2v6'/);
    assert.equal(run(active, 'lan1', '0:lan1'), active);
    assert.equal(run(active, '', '409:lan1', { code: 'wan2_ipv6', message: /Bind LAN to WAN1/ }), active);
    const off = run(active, 'ipv6:off', '0:lan1');
    const stillBound = run(off.replace("option device 'br-lan'", "option device 'br-lan'\n option r3g_ipv6_uplink 'wan2'"), undefined, '0:lan1');
    assert.equal(run(stillBound, '', '409:lan1', { code: 'wan2_ipv6' }), stillBound);
    assert.equal(run(off, '', '0:'), base);
  }
  const pppv6 = run(enabled.replace(/(config interface 'wan2'[^]*?option proto )'dhcp'/, "$1'pppoe'"), 'ipv6:dhcpv6', '0:lan1');
  const mismatched = run(pppv6.replace("option device '@wan2'", "option device 'eth0.3'"), undefined, '0:');
  assert.equal(run(mismatched, 'lan1', '409:', { code: 'unsupported_wan2' }), mismatched);
  assert.equal(run(enabled, 'lan2', '409:lan1'), enabled);
  const moved = run(run(enabled, '', '0:'), 'lan2', '0:lan2');
  assert.match(moved, /option vlan '1'\n\s*option ports '3 6t'/);
  assert.match(moved, /option vlan '3'[^]*?option ports '2 6t'/);
  for (const state of [enabled, moved]) {
    for (const id of ['lan', 'wan', 'wan6']) {
      const re = new RegExp(`config interface '${id}'[^]*?(?=\\n\\n)`);
      assert.equal(state.match(re)[0], base.match(re)[0]);
    }
    assert.equal(run(state, '', '0:'), base);
  }
  const alt = run(fixture.replace('3 2 6t', '6t 2 3')
    .replace("list network 'wan'\n list network 'wan6'", "option network 'wan wan6'"), undefined, '0:');
  assert.equal(run(run(alt, 'lan2', '0:lan2'), '', '0:'), alt);

  function reject(input, port = 'lan2', current = '', error) {
    const snapshot = run(input, undefined, `0:${current}`);
    assert.equal(run(snapshot, port, `409:${current}`, error), snapshot, 'preflight changed UCI before failing');
  }
  const inNetwork = (text, entry) => text.replace('package firewall', `${entry}\npackage firewall`);
  const stub = (vid, name = 'retired') => `config switch_vlan '${name}'\n option device 'switch0'\n option vlan '${vid}'\n option ports '6t'`;
  const matchingVid = run(inNetwork(inNetwork(merged, stub(4, 'retired_low')), `${stub(4094)}\n option vid '4094'`), undefined, '0:');
  assert.equal(run(run(matchingVid, 'lan2', '0:lan2'), '', '0:'), matchingVid);
  for (const vid of ['1', '2', '11', '0', '011', '0xb', '4095']) reject(inNetwork(merged, stub(vid)));
  reject(inNetwork(merged, stub(3)), 'lan2', '', { code: 'unsupported_wan2', message: /'retired' occupies VLAN 3/ });
  for (const length of [100, 101]) {
    reject(inNetwork(merged, stub(3, 'x'.repeat(length))), 'lan2', '', {
      code: 'unsupported_wan2',
      message: /^Switch VLAN section 'x{100}' occupies VLAN 3, which WAN2 requires\.$/
    });
  }
  for (const entry of [stub(4).replace("option ports '6t'", "list ports '6t'"),
    stub(4).replace("ports '6t'", "ports '6t 2'"), stub(4).replace("ports '6t'", "ports '6'"),
    stub(4).replace("'switch0'", "'switch1'"), `${stub(4)}\n option vid '3'`,
    `${stub(4)}\n list vid '4'`, `${stub(4)}\n option extra '1'`]) reject(inNetwork(merged, entry));

  for (const [from, to] of [["disabled '1'", "disabled '0'"], ["disabled '1'", "disabled 'true'"],
    ["option disabled '1'", "list disabled '1'"], ["proto 'static'", "proto 'none'"],
    ["netmask '255.255.255.0'", "netmask '0.0.0.0'"], ["device 'eth0.11'", "device 'eth0.3'"],
    ["device 'eth0.11'", "device 'eth0.011'"], ["device 'eth0.11'", "device 'eth0.4'"],
    ["device 'eth0.11'", "device '@lan'"], ["device 'eth0.11'", "device 'eth0.3.11'"]])
    reject(merged.replace(lan2, lan2.replace(from, to)));
  reject(merged.replace(lan2, `${lan2}\n option gateway '192.168.9.2'`));
  reject(merged.replace(lan2, `${lan2}\n option ifname 'eth0.3'`));
  reject(inNetwork(merged, "config route\n option interface 'r3g_lan2'\n option disabled '1'"));
  reject(inNetwork(merged, "config device\n option name 'eth0.3'\n option macaddr '02:11:22:33:44:52'"));
  reject(merged.replace("list network 'lan'", "list network 'lan'\n list network 'r3g_lan2'"));
  reject(merged + "config dhcp 'old_lan2'\n option interface 'r3g_lan2'\n option ignore '1'\n");
  reject(merged + "package wireless\n config wifi-iface\n list network 'r3g_lan2'\n");

  const splitOnThree = JSON.parse(split);
  splitOnThree.ports[1].vid = 3;
  const mergedFromThree = run(run(saved, JSON.stringify(splitOnThree), '0:'), shared, '0:');
  assert.deepEqual(memberships(mergedFromThree).find(([vid]) => vid === '3'), ['3', '6t']);
  assert.equal(run(mergedFromThree, shared, '0:'), mergedFromThree);
  reject(mergedFromThree, 'lan2', '', { code: 'unsupported_wan2', message: /occupies VLAN 3/ });
  reject(fixture.replace("option ports '3 2 6t'", "list ports '6t'\n list ports '3'\n list ports '2'"));
  reject(fixture.replace("option ports '1 6t'", "list ports '6t'\n list ports '1'"));
  const route = "config route 'via_second'\n option interface 'wan2'\n option target '203.0.113.0/24'\n";
  const inlet = "config redirect 'mapping'\n option r3g_inlet 'wan2'\n option src 'wan'\n";
  const withRoute = text => text.replace('package firewall', route + 'package firewall');
  const withInlet = text => text.replace('package dhcp', inlet + 'package dhcp');
  reject(withRoute(base));
  reject(withInlet(base));
  const ppp = enabled.replace("option proto 'dhcp'", "option proto 'pppoe'\n option username 'second'\n option metric '20'\n option ipv6 '0'\n option peerdns '0'");
  for (const input of [withRoute(ppp), withInlet(ppp), withInlet(withRoute(ppp))]) {
    const snapshot = run(input, undefined, '0:lan1');
    assert.equal(run(snapshot, 'lan1', '0:lan1'), snapshot);
    reject(snapshot, '', 'lan1');
  }
  reject(withRoute(enabled).replace('config route ', 'config route6 '), 'lan1');
  reject(withRoute(enabled).replace("option interface 'wan2'", "list interface 'wan2'"), 'lan1');
  reject(withInlet(enabled).replace('config redirect ', 'config rule '), 'lan1', 'lan1');
  reject(withInlet(enabled).replace("option src 'wan'", "option src 'wan2'"), 'lan1', 'lan1');
  reject(enabled.replace("option name 'wan'", "option name 'wan'\n option r3g_inlet 'wan2'"), 'lan1', 'lan1');
  const labels = fixture.replace('package dhcp', "config rule\n option name 'wan2'\n option comment 'lan2 wan2 eth0.3'\npackage dhcp") +
    "config host\n option name 'lan2'\npackage wireless\nconfig wifi-iface\n option ssid 'wan2'\n option network 'lan'\n";
  assert.equal(run(run(labels, 'lan1', '0:lan1'), '', '0:'), run(labels, undefined, '0:'));
  reject(labels + " list network 'wan2'\n");
  reject(labels + " list network 'r3g_lan2'\n");
  for (const ports of ['2 6t', '3 2 6', '2t 3 6t', '2 3* 6t', '2 3 6t 3', '2 3 6t 1'])
    reject(fixture.replace('3 2 6t', ports));
  for (const section of ["interface 'wan2'", "interface 'r3g_lan2'\n option disabled '1'",
    "interface 'extra'\n option device '@wan2'", "interface 'extra'\n option device 'eth0.3'",
    "route\n option interface 'r3g_lan2'", "device\n option name 'eth0.3'",
    "device\n option name 'custom'\n option type '8021q'\n option ifname 'eth0'\n option vid '3'",
    "device\n option name 'br-lan'\n option type 'bridge'\n list ports 'eth0.1'",
    "switch_vlan\n option device 'switch0'\n option vlan '3'\n option ports '6t'",
    "switch_port\n option device 'switch0'\n option port '2'", "alias\n option interface 'wan'"])
    reject(fixture.replace('package firewall', `config ${section}\npackage firewall`));
  for (const [from, to] of [["enable_vlan '1'", "enable_vlan '0'"], ["name 'switch0'", "name 'switch1'"],
    ["vlan '1'", "vlan '1'\n option vid '3'"], ["ports 'eth0.1'", "ports 'eth0.1'\n list ports 'eth0.3'"],
    ["input 'DROP'", "input 'ACCEPT'"], ["forward 'REJECT'", "forward 'ACCEPT'"],
    ["network 'wan'", "network 'wan2'"], ["network 'lan'", "network 'lan'\n list network 'r3g_lan2'"],
    ["name 'wan'", "name 'wan'\n list device 'eth0.+'"], ["name 'wan'", "name 'wan'\n option enabled '0'"]])
    reject(fixture.replace(from, to));
  reject(fixture + "config dhcp 'extra'\n option interface 'r3g_lan2'\n");
  reject(fixture + "config dhcp 'extra'\n option interface 'wan2'\n");
  reject(enabled.replace("option r3g_wan2 '1'", "option r3g_wan2 '0'"), '');
  reject(enabled.replace("option ports '2 6t'", "option ports '3 6t'"), '');
  reject(enabled.replace("option proto 'dhcp'", "option proto 'dhcp'\n option foreign '1'"), '');
  reject(enabled.replace("option interface 'wan2'", "option interface 'wan2'\n option ra 'server'"), '', 'lan1');
  reject(enabled.replace("list network 'wan2'", "list network 'wan2'\n list network 'wan2'"), '', 'lan1');
  const activeMerged = run(merged, 'lan1', '0:lan1');
  reject(inNetwork(activeMerged, stub(3)), '', '', { code: 'unsupported_wan2', message: /occupies VLAN 3/ });
  reject(activeMerged + "package wireless\n config wifi-iface\n option network 'r3g_lan2'\n", '', 'lan1');
});
