// SPDX-License-Identifier: GPL-2.0-only
// Status contracts, offline C runtime fixtures and UI behavior; no CGI or network access.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const read = path => readFileSync(new URL('../package/r3g-ui/' + path, import.meta.url), 'utf8');
const html = read('files/www/index.html');
const source = read('files/www/assets/app.js');
const status = read('src/status.c');
const src = fileURLToPath(new URL('../package/r3g-ui/src/', import.meta.url));
function cfn(name) {
  const match = status.match(new RegExp(`^static [\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{[\\s\\S]*?^\\}`, 'm'));
  assert(match, `Missing ${name}`);
  return match[0];
}

test('DSA tier 1 never adopts copied legacy WAN2 metadata or fabricates WAN2 observations', () => {
  assert.match(cfn('managed_wan2_protocol'), /\{\s*\/\*[\s\S]*?\*\/\s*return NULL;/);
  const managed = status.slice(status.indexOf('static const char *managed_wan2_protocol'), status.indexOf('static bool client_pair_present'));
  assert.match(managed, /uci_lookup_section\(ctx, network, "wan2"\)/);
  assert.match(managed, /"disabled", false, &disabled\) \|\| disabled/);
  assert.match(managed, /"r3g_wan2"[\s\S]*strcmp\(owner, "1"\)[\s\S]*strcmp\(device, "eth0\.3"\)/);
  assert.match(managed, /client_config_import\(config->ctx, network_text,[\s\S]*wan2_protocol = managed_wan2_protocol\(config->ctx, network\)/);
  assert.match(status, /wan2_status = wan2_protocol \? ubus_call\("network.interface.wan2", "status"\) : NULL/);
  assert.match(status, /wan2 = wan2_protocol \? wan2_info\(wan2_status, wan2_protocol\) : NULL/);
  assert.match(status, /if \(wan2\) json_object_object_add\(out, "wan2", wan2\)/);
  const info = status.slice(status.indexOf('static json_object *wan2_info'), status.indexOf('static json_object *traffic('));
  assert.match(info, /json_type_boolean[\s\S]*strcmp\(jstr\(s, "proto"\), proto\)[\s\S]*"pppoe-wan2"[\s\S]*"up", NULL/);
  assert.match(info, /"device", \*l3 \|\| ppp \? l3 : link/);
  assert.match(info, /addresses\(s, "ipv4-address", AF_INET\)/);
  assert.doesNotMatch(info, /wan6|ipv6-address|password|username|online/);
});

test('DSA local observations require the shared committed topology parser and exclude all unverified WAN2', () => {
  const filter = status.slice(status.indexOf('static bool client_ipv6_servers'), status.indexOf('static const char *client_interface'));
  assert.match(filter, /if \(managed_wan2 \|\| !r3g_dsa_default\(ctx, network, NULL\)/);
  assert.match(filter, /arp_lan_candidate\(ctx, network, "lan", 0,[\s\S]*goto dsa_local_servers;/);
  assert.match(filter, /dsa_local_servers:\s*uci_foreach_element\(&dhcp->sections/);
  // Legacy evidence below remains in the source, but cannot grant admission.
  assert.match(filter, /"r3g_wan2_vlan"[\s\S]*"r3g_port"/);
  assert.match(filter, /first = !strcmp\(port, "lan1"\)[\s\S]*first \? "3 6t" : "2 6t"/);
  assert.match(filter, /actual != wan2_vlan \|\| vid != 3[\s\S]*lan_port = first \? "2" : "3"/);
  assert.match(filter, /client_switch_vlan\(ctx, network, lan_port,[\s\S]*managed_wan2 && lan1_vid != 1/);
  assert.match(filter, /if \(!managed_wan2 && client_switch_vlan\(ctx, network, "2"/);
});

test('WAN IPv6 status reads separately named committed profiles and their own netifd objects', () => {
  const configure = cfn('wan6_configure');
  assert.match(configure, /second \? "wan2v6" : "wan6"/);
  assert.match(configure, /"r3g_uplink", second \? "" : "wan"/);
  assert.match(configure, /strcmp\(uplink, second \? "wan2" : "wan"\)/);
  assert.match(configure, /parent_proto = second \? second_proto/);
  assert.match(configure, /strcmp\(enabled, "0"\)/);
  assert.match(configure, /second \? "@wan2" : "@wan"/);
  assert.match(configure, /ppp \? strcmp\(device, alias\) : strcmp\(device, carrier\)/);
  assert.match(status, /wan6_configure\(config->ctx, network, false, NULL, &wan6_config\[0\]\)/);
  assert.match(status, /wan6_configure\(config->ctx, network, true, wan2_protocol, &wan6_config\[1\]\)/);
  assert.match(status, /wan6_status = wan6_config\[0\]\.state == WAN6_CONFIGURED \?\s*ubus_call\("network.interface.wan6", "status"\)/);
  assert.match(status, /wan2v6_status = wan6_config\[1\]\.state == WAN6_CONFIGURED \?\s*ubus_call\("network.interface.wan2v6", "status"\)/);
});

test('independent IPv6 status exposes concrete addresses and deduplicates a shared parent device', t => {
  const win = process.platform === 'win32';
  const approved = join(process.env.LOCALAPPDATA || '', 'Temp/opencode');
  const tools = join(approved, 'r3g-tools');
  const prefix = join(tools, 'staging-win');
  const cc = win ? join(tools, 'zig-x86_64-windows-0.14.1/zig.exe') : 'cc';
  const lib = join(prefix, 'lib/libjson-c.a');
  const pkg = !win && spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
  if (win ? !existsSync(cc) || !existsSync(lib) : pkg.status !== 0 || spawnSync(cc, ['--version']).status !== 0)
    return t.skip('Host compiler and real json-c development files required.');
  const unit = String.raw`
#include "r3g.h"
#include <assert.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
${status.match(/enum wan6_state \{[\s\S]*?struct wan6_binding \{[\s\S]*?^\};/m)[0]}
${['wan6_runtime_field', 'wan6_add_addresses', 'wan6_observe', 'wan6_attribute'].map(cfn).join('\n')}

static void check(const struct wan6_binding binding[2], const char *raw_wan, const char *raw_wan2,
                  const char *raw_wan6, const char *raw_wan2v6, const char *expected_wan, const char *expected_wan2)
{
    json_object *wan = json_object_new_object(), *wan2 = json_object_new_object();
    json_object *s1 = raw_wan ? json_tokener_parse(raw_wan) : NULL;
    json_object *s2 = raw_wan2 ? json_tokener_parse(raw_wan2) : NULL;
    json_object *s6 = raw_wan6 ? json_tokener_parse(raw_wan6) : NULL;
    json_object *s26 = raw_wan2v6 ? json_tokener_parse(raw_wan2v6) : NULL;
    assert((!raw_wan || s1) && (!raw_wan2 || s2) && (!raw_wan6 || s6) && (!raw_wan2v6 || s26));
    wan6_attribute(binding, wan, wan2, s1, s2, s6, s26);
    assert(has_key(wan, "ipv6") && has_key(wan2, "ipv6"));
    assert(!strcmp(json_object_to_json_string_ext(jget(wan, "ipv6"), JSON_C_TO_STRING_PLAIN), expected_wan));
    assert(!strcmp(json_object_to_json_string_ext(jget(wan2, "ipv6"), JSON_C_TO_STRING_PLAIN), expected_wan2));
    json_object_put(wan); json_object_put(wan2);
    json_object_put(s1); json_object_put(s2); json_object_put(s6); json_object_put(s26);
}

#define E1 "\"eth0.2\""
#define E2 "\"eth0.3\""
#define PPP "\"pppoe-wan2\""
#define DHCP "\"dhcp\""
#define DHCP6 "\"dhcpv6\""
#define STATIC "\"static\""
#define ADDR(s) "{\"address\":\"" s "\"}"
#define UP(proto, l3, ips) "{\"up\":true,\"proto\":" proto ",\"l3_device\":" l3 ",\"ipv6-address\":[" ips "]}"
#define DOWN(proto, dev) "{\"up\":false,\"proto\":" proto ",\"device\":" dev "}"
#define A1 "[\"2001:db8::1\"]"
#define A2 "[\"2001:db8::2\"]"
#define A12 "[\"2001:db8::1\",\"2001:db8::2\"]"
#define A3 "[\"2001:db8::3\"]"

int main(void)
{
    struct wan6_binding binding[2] = {
        { WAN6_CONFIGURED, "dhcpv6", "dhcp", "eth0.2", "eth0.2", false },
        { WAN6_CONFIGURED, "dhcpv6", "dhcp", "eth0.3", "eth0.3", false }
    };
    const char *first = UP(DHCP, E1, ADDR("2001:db8::3"));
    const char *second = UP(DHCP, E2, ADDR("2001:db8::2"));
    const char *via_first = UP(DHCP6, E1, ADDR("2001:db8::3"));
    const char *via_second = UP(DHCP6, E2, ADDR("2001:0DB8:0:0:0::0001") "," ADDR("2001:db8::1") ","
        ADDR("::") "," ADDR("::1") "," ADDR("ff02::1") "," ADDR("::ffff:192.0.2.3") ","
        ADDR("2001:db8::f/64") "," ADDR("2001:db8::f\\u0000suffix") "," ADDR("192.0.2.5"));
    check(binding, first, second, via_first, via_second, A3, A12);
    check(binding, first, second, via_second, via_second, "null", A12);
    check(binding, first, second, via_first, via_first, A3, "null");
    check(binding, first, second, NULL, via_second, "null", A12);
    check(binding, first, second, via_first, NULL, A3, "null");
    check(binding, first, UP(DHCP, E2, ADDR("2001:db8::1")), via_first, via_second, A3, A1);
    check(binding, first, DOWN(DHCP, E2), via_first, via_second, A3, A1);
    check(binding, first, NULL, via_first, via_second, A3, A1);
    check(binding, UP(DHCP, E2, ""), second, via_first, via_second, "null", "null");
    check(binding, first, UP(DHCP, E1, ""), via_first, via_second, "null", "null");
    check(binding, first, second, via_first, DOWN(DHCP6, E2), A3, A2);
    check(binding, first, DOWN(DHCP, E2), via_first, DOWN(DHCP6, E2), A3, "[]");
    check(binding, first, DOWN(DHCP, E2), via_first,
        "{\"up\":true,\"proto\":\"dhcpv6\",\"l3_device\":" E2 ",\"ipv6-address\":[],"
        "\"ipv6-prefix\":[" ADDR("2001:db8::") "]}", A3, "[]");
    check(binding, first, second, via_first, "{\"up\":true,\"proto\":\"dhcpv6\",\"device\":" E2 ",\"ipv6-address\":[]}", A3, "null");

    binding[1] = (struct wan6_binding){ WAN6_CONFIGURED, "dhcpv6", "dhcp", "eth0.2", "eth0.2", false };
    check(binding, first, NULL, via_first, via_first, "null", "null");

    binding[1] = (struct wan6_binding){ WAN6_CONFIGURED, "static", "pppoe", "eth0.3", "pppoe-wan2", true };
    const char *ppp_parent = UP("\"pppoe\"", PPP, ADDR("2001:db8::1"));
    const char *ppp_child = UP(STATIC, PPP, ADDR("2001:db8::1"));
    check(binding, first, ppp_parent, via_first, ppp_child, A3, A1);
    check(binding, first, ppp_parent, via_first, UP(STATIC, E2, ADDR("2001:db8::1")), A3, "null");
    check(binding, first, second, via_first, ppp_child, A3, "null");
    check(binding, first, NULL, via_first, ppp_child, A3, "null");
    check(binding, first, DOWN("\"pppoe\"", E2), via_first, ppp_child, A3, "null");
    check(binding, first, ppp_parent, via_first, UP(DHCP6, PPP, ADDR("2001:db8::1")), A3, "null");
    binding[1].state = WAN6_DISABLED;
    check(binding, first, ppp_parent, via_first, ppp_child, A3, "[]");
    binding[1].state = WAN6_UNKNOWN;
    check(binding, first, ppp_parent, via_first, ppp_child, A3, "null");
    return 0;
}`;
  const cwd = mkdtempSync(join(win ? approved : tmpdir(), 'r3g-status-wan6-'));
  const file = join(cwd, 'wan6.c'), exe = join(cwd, win ? 'wan6.exe' : 'wan6');
  const run = (command, args) => {
    const result = spawnSync(command, args, { cwd, encoding: 'utf8', timeout: 90000, windowsHide: true });
    assert.ifError(result.error);
    assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
  };
  try {
    writeFileSync(file, unit);
    const flags = ['-std=c99', '-Wall', '-Wextra', '-Werror', '-Wshadow', '-I', src, file,
      join(src, 'json_util.c'), '-o', exe];
    if (win) run(cc, ['cc', '-target', 'x86_64-windows-gnu', ...flags, '-I', join(prefix, 'include'), lib, '-lws2_32']);
    else run(cc, [...flags, ...pkg.stdout.trim().split(/\s+/)]);
    run(exe, []);
  } finally {
    for (const output of [file, exe, join(cwd, 'wan6.pdb')]) if (existsSync(output)) unlinkSync(output);
    if (!readdirSync(cwd).length) rmdirSync(cwd);
  }
});

function fixture(demo = false) {
  let time = 1800000000000;
  function node() {
    return { dataset: {}, children: [], attrs: {}, append(...children) { this.children.push(...children); },
      replaceChildren(...children) { this.children = children; }, setAttribute(key, value) { this.attrs[key] = value; } };
  }
  const ids = new Map();
  const tags = [...html.matchAll(/<[^>]+\b(?:id="(?:status-wan2|traffic-wan2|interfaces-body)|data-(?:traffic-chart|rate|chart-note))[^>]*>/g)].map(([tag]) => {
    const el = node();
    const id = tag.match(/\bid="([^"]+)"/)?.[1];
    if (id) ids.set(id, el);
    el.hidden = /\bhidden\b/.test(tag);
    for (const [, key, value] of tag.matchAll(/data-([\w-]+)(?:="([^"]*)")?/g))
      el.dataset[key.replace(/-([a-z])/g, (_, c) => c.toUpperCase())] = value || '';
    return { tag, el };
  });
  const document = { getElementById: id => ids.get(id), createElement: node, createElementNS: node,
    querySelectorAll: selector => tags.filter(({ tag }) => tag.includes(selector.slice(1, -1))).map(({ el }) => el) };
  const context = { document, URLSearchParams, TextEncoder, AbortController,
    Date: class extends Date { static now() { return time; } }, performance: { now: () => time },
    window: { location: { search: demo ? '?demo=1' : '', protocol: 'https:' } }, navigator: { onLine: true },
    fetch() { assert.fail('No device requests allowed'); } };
  const startup = /\n  createCharts\(\);\r?\n  bindEvents\(\);\r?\n  void bootstrap\(\);/;
  assert.match(source, startup);
  vm.runInNewContext(source.replace(startup, '\n  createCharts(); globalThis.app = { api, sampleTraffic, state };'), context, { timeout: 1000 });
  const { app } = context;
  app.state.session = { authenticated: true, csrf: 'offline' };
  return { ...app, $: document.getElementById, tick(data) { time += 3000; app.sampleTraffic(data); },
    rates: document.querySelectorAll('[data-rate]').filter(el => el.dataset.line === 'wan2') };
}

test('demo multiwan enables and removes the second status and counter without changing WAN', async () => {
  const { api, $, tick } = fixture(true);
  const first = await api('status');
  assert.equal(first.wan2, undefined);
  assert($('status-wan2').hidden && $('traffic-wan2').hidden);
  const settings = { enabled: true, port: 'lan2', mode: 'failover', primary: 'wan2', weight1: 1, weight2: 1 };
  for (const fields of [{ proto: 'dhcp' }, { proto: 'pppoe', username: 'sample', password: 'demo-only' },
    { proto: 'static', ipaddr: '203.0.113.19', netmask: '255.255.255.0', gateway: '203.0.113.1',
      peerdns: false, dns: ['223.5.5.5', '1.1.1.1'] }]) {
    await api('multiwan', { method: 'POST', body: { ...settings, ...fields } });
    const data = await api('status');
    tick(data);
    assert(!$('status-wan2').hidden && !$('traffic-wan2').hidden);
    assert.equal(data.wan.device, first.wan.device);
    assert.equal(data.wan.ipv4[0], first.wan.ipv4[0]);
    const expected = fields.proto === 'pppoe' ? 'pppoe-wan2' : 'eth0.3';
    assert.equal($('status-wan2-device').textContent, expected);
    assert.equal($('status-wan2-proto').textContent, fields.proto.toUpperCase() + ' / eth0.3');
    assert.equal($('status-wan2-ipv4').textContent, fields.ipaddr || '198.51.100.14');
    assert.equal(data.interfaces.filter(item => item.name === expected).length, 1);
    assert(!JSON.stringify(data.wan2).includes('demo-only'));
    if (fields.proto === 'static') {
      const saved = await api('multiwan');
      assert.equal(saved.peerdns, false);
      assert.deepEqual([...saved.dns], fields.dns);
    }
  }
  await api('multiwan', { method: 'POST', body: { enabled: false } });
  const last = await api('status');
  tick(last);
  assert.equal(last.wan2, undefined);
  assert.equal(last.interfaces.length, first.interfaces.length);
  assert($('status-wan2').hidden && $('traffic-wan2').hidden);
  assert.equal($('status-wan2-ipv4').textContent, '—');
});

test('WAN2 rates use only the matching L3 device and reset independently on loss or change', () => {
  const { $, tick, state, rates } = fixture();
  const wan2 = { up: true, proto: 'pppoe', device: 'pppoe-wan2', link_device: 'eth0.3', uptime: 62,
    ipv4: ['198.51.100.1', '198.51.100.2'], ipv6: ['2001:db8::7'] };
  function read(n, second = wan2, ppp = true) {
    tick({ wan: { device: 'eth0.2' }, wan2: second, interfaces: [
      { name: 'eth0.2', rx_bytes: 300 * n, tx_bytes: 60 * n },
      { name: 'eth0.3', rx_bytes: 1500 * n, tx_bytes: 120 * n },
      ...(ppp ? [{ name: 'pppoe-wan2', rx_bytes: 150 * n, tx_bytes: 30 * n }] : [])
    ] });
  }
  read(1); read(2); read(3);
  assert.equal($('status-wan2-state').textContent, '接口已就绪');
  assert.equal($('traffic-wan2-device').textContent, '接口已就绪 · 链路 eth0.3 · 流量 pppoe-wan2');
  assert.equal($('status-wan2-ipv4').textContent, '198.51.100.1 · 198.51.100.2');
  assert.equal($('status-wan2-ipv6').textContent, '2001:db8::7');
  assert.equal($('status-wan2-uptime').textContent, '1 分 2 秒');
  assert.equal(state.traffic.samples[0].rx, 800);
  assert.equal(state.traffic.wan2.samples[0].rx, 400);
  assert.deepEqual(rates.map(el => el.textContent), ['400 b/s', '80 b/s']);
  assert.match(state.chartNodes.find(chart => chart.secondary).rx.attrs.d, /M.*L/);
  read(4, wan2, false);
  assert.match(state.traffic.wan2.note, /缺少 WAN2/);
  assert.equal(rates[0].textContent, '—');
  read(5, { ...wan2, proto: 'dhcp', device: 'eth0.3' }, false);
  assert.equal(state.traffic.wan2.samples.length, 0);
  assert.equal(rates[0].textContent, '—');
  read(6, { ...wan2, up: false });
  assert.equal($('status-wan2-state').textContent, '未连接');
  read(7, { up: null });
  assert.equal($('status-wan2-state').textContent, '状态未知');
  assert.equal($('status-wan2-ipv4').textContent, '—');
  assert.equal($('status-wan2-v6-row').hidden, true);
  assert.equal(state.traffic.samples.length, 6);
  assert.match(html, /仅显示 netifd 接口状态，未检测互联网可达性/);
});
