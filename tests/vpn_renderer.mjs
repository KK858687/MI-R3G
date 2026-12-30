// SPDX-License-Identifier: GPL-2.0-only
// node tests/vpn_renderer.mjs /path/to/ucode.cjs /path/to/900+901-patched/root
// All UCI, ubus, application profiles and renders are confined to WASM memory.
// The hotplug fixture uses relocated paths and shell functions, never host fw4.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

assert.equal(process.argv.length, 4, 'Supply the local WASM loader and patched firewall4 root');
const { default: load } = await import(pathToFileURL(resolve(process.argv[2])).href);
const root = resolve(process.argv[3]);
const w = await load({ printErr: () => {} });
const templates = '/usr/share/firewall4/templates/';
function write(path, data) {
  w.FS_createPath('/', dirname(path).slice(1), true, true);
  w.FS_createDataFile(dirname(path), path.split('/').pop(), Buffer.from(data), true, true);
}
for (const name of readdirSync(join(root, templates)))
  if (name.endsWith('.uc') && !name.startsWith('r3g-'))
    write(templates + name, readFileSync(join(root, templates, name)));
for (const name of ['schedule', 'nat', 'mac-access', 'connection-limit', 'vpn']) {
  const path = `${templates}r3g-${name}.uc`;
  write(path, readFileSync(new URL(`../package/r3g-ui/files${path}`, import.meta.url)));
}
write('/usr/share/ucode/fw4.uc', readFileSync(join(root, 'usr/share/ucode/fw4.uc')));
const secret = 'FixtureSecret0123456789';
const server = { enabled: true, allow_wan: true, secret };
const ppp = { ...server, local_ip: '10.9.0.1', peer_ip: '10.9.0.2' };
const wg = { ...ppp, port: 51820, peer_key: 'B'.repeat(40) + '+/g=', secret: 'A'.repeat(40) + '/+Q=' };
const frp = { ...server, port: 7000, remote_port: 6000 };
const site = { enabled: true, secret, local_id: 'a.example.org', remote_id: 'b.example.org',
  local_subnet: '192.168.1.0/24', remote_subnet: '172.16.0.0/12' };
const live = [
  { interface: 'lan', up: true, device: 'br-lan', 'ipv4-address': [{ address: '192.168.1.1', mask: 24 }] },
  { interface: 'wan', up: true, device: 'eth0.2', l3_device: 'pppoe-wan',
    'ipv4-address': [{ address: '203.0.113.12', mask: 32 }] },
  { interface: 'wan6', up: true, device: 'pppoe-wan', l3_device: 'pppoe-wan', proto:'dhcpv6' }
];
const ordinary = { name: 'ordinary NAT',
  enabled: true, action: 'filter', ingress: 'lan', egress: 'wan', source: [], source_group: '',
  source_invert: false, destination: [], destination_group: '', destination_invert: false, translation: '' };
w.FS_createPath('/', 'etc/r3g-ui', true, true);
write('/fixtures/driver.uc', `{%
  global.modules.uci = {};
  global.modules.ubus = { connect: () => ({call: () => ({interface: fixture.interfaces}), disconnect: () => null}) };
  global.system = () => die('unexpected system command');
  unshift(REQUIRE_SEARCH_PATH, '/usr/share/ucode/*.uc');
  let fw4 = require('fw4');
  fw4.state = fw4.read_ubus();
  fw4.cursor = { get_all: (pkg, name) => pkg == 'network' ?
    ({ wan: fixture.wanConfig, wan6: fixture.wan6Config, wan2: fixture.config,
       wan2v6: fixture.config6, lan: fixture.lanConfig })[name] :
    pkg == 'dhcp' && name == 'lan' ? fixture.dhcpLan : null,
    foreach: (pkg, type, cb) => {
      if (pkg !== 'dhcp') return null;
      let rows = filter([fixture.dhcpLan, ...fixture.dhcpSections], r => r && (type == null || r['.type'] === type));
      for (let row in rows) cb(row);
      return length(rows) > 0;
    }
  };
  fw4.kernel = 0x060c0000;
  fw4.parse_defaults({ forward:'REJECT', input:'REJECT', output:'ACCEPT', synflood_protect:'1' });
  fw4.parse_zone({ name:'lan', network:fixture.config ? ['lan'] : ['lan', 'r3g_lan2'], input:'ACCEPT', output:'ACCEPT', forward:'ACCEPT' });
  fw4.parse_zone({ name:'wan', network:fixture.networks, input:'REJECT', output:'ACCEPT', forward:'REJECT', masq:'1' });
  if (fixture.zone) fw4.parse_zone(fixture.zone);
  fw4.parse_rule({ name:'input-deny', src:'wan', proto:'tcp', dest_port:'12345', target:'DROP' });
  fw4.parse_rule({ name:'forward-deny', src:'wan', dest:'lan', proto:'tcp', dest_port:'12345', target:'DROP' });
  fw4.parse_rule({ name:'Allow-DHCPv6', src:'wan', family:'ipv6', proto:'udp', dest_port:'546', target:'ACCEPT' });
  fw4.parse_rule({ name:'Allow-ICMPv6-Input', src:'wan', family:'ipv6', proto:'icmp',
    icmp_type:['router-advertisement', 'neighbour-solicitation', 'neighbour-advertisement'], target:'ACCEPT' });
  fw4.parse_rule({ name:'Allow-ICMPv6-Forward', src:'wan', dest:'*', family:'ipv6', proto:'icmp',
    icmp_type:['packet-too-big'], target:'ACCEPT' });
  fw4.parse_forwarding({ src:'lan', dest:'wan' });
  for (let row in fixture.redirects) fw4.parse_redirect(row);
  if (fixture.config) {
    fw4.state.includes = map(['dstnat', 'srcnat', 'forward'], chain => ({ type:'nftables',
      position:'chain-prepend', chain, path:'/fixtures/upnp-' + chain + '.nft' }));
  }
  fw4.check_flowtable = () => true;
  fw4.resolve_offload_devices = () => ['eth0.2', 'br-lan'];
  include('${templates}ruleset.uc', { fw4, type, exists, length, include });
  if (index(sprintf('%J', fw4.state), '${secret}') >= 0 || index(sprintf('%J', fw4.r3g_vpn), '${secret}') >= 0)
    die('profile escaped into firewall state');
%}`);

function render(profiles, { interfaces = live, mode = 384, dirMode = 448, zone, mac = false,
  networks = ['wan', 'wan6'], config, config6, wanConfig, wan6Config, lanConfig, dhcpLan,
  dhcpSections = [], redirects = [], limits = [], policies = [ordinary] } = {}) {
  const files = Object.fromEntries(Object.entries(profiles).map(([id, profile]) =>
    [id, typeof profile === 'string' ? profile : JSON.stringify(profile)]));
  w._ucode_reset();
  w.flushTty(true);
  w.stderrText = '';
  const source = `let fs = require('fs');
    global.fixture = json(${JSON.stringify(JSON.stringify({ files, interfaces, zone, networks, config, config6,
      wanConfig, wan6Config, lanConfig, dhcpLan, dhcpSections, redirects, limits, policies, mac }))});
    global.getenv = () => null;
    fs.chmod('/etc/r3g-ui', ${dirMode});
    fs.writefile('/etc/r3g-ui/nat-policies.json', sprintf('%J', {groups:[], rules:fixture.policies}));
    fs.writefile('/etc/r3g-ui/connection-limits.json', sprintf('%J', {rules:fixture.limits}));
    for (let name in fs.glob('/etc/r3g-ui/vpn-*.json')) fs.unlink(name);
    for (let id, text in fixture.files) {
      let path = '/etc/r3g-ui/vpn-' + id + '.json';
      fs.writefile(path, text);
      fs.chmod(path, ${mode});
    }
    let mac = '/etc/r3g-ui/mac-access.json';
    fs.unlink(mac);
    if (fixture.mac) {
      let rule = { name:'guard', terminal:'', mac:'02:00:00:00:00:02', enabled:true, schedule:{mode:'group', name:''} };
      fs.writefile(mac, sprintf('%J', { rules: type(fixture.mac) === 'array' ? fixture.mac : [rule] }));
      fs.chmod(mac, 384);
    }
    print(render('/fixtures/driver.uc'));`;
  const size = Buffer.byteLength(source) + 1, ptr = w._malloc(size);
  try {
    w.stringToUTF8(source, ptr, size);
    w._ucode_run(ptr);
    w.flushTty(false);
    const output = w.UTF8ToString(w._ucode_get_output());
    assert.equal(w.UTF8ToString(w._ucode_get_error()), '');
    for (const token of [secret, wg.secret, wg.peer_key])
      assert.ok(!output.includes(token) && !w.stderrText.includes(token));
    return output.replaceAll('\r\n', '\n');
  } finally { w._free(ptr); }
}

function chain(text, name) {
  const body = text.match(new RegExp(`\\n\\tchain ${name} \\{\\n([\\s\\S]*?)\\n\\t\\}`));
  assert.ok(body, `missing chain ${name}`);
  return body[1];
}
const openings = text => chain(text, 'input_wan').split('\n').map(s => s.trim())
  .filter(s => s.includes('ct state new accept'));
const permit = expr => `iifname "pppoe-wan" meta nfproto ipv4 fib daddr . iif type local ${expr} ct state new accept`;

test('WAN server opt-in uses exact live L3 device after zone rules; no extra inputs', () => {
  const rules = render({ 'frp-server': frp, 'pptp-server': ppp, 'l2tp-server': ppp, 'wireguard-server': wg,
    'ikev2-server': { ...site, allow_wan: true } });
  assert.deepEqual(openings(rules), ['tcp dport { 7000, 6000 }', 'tcp dport 1723', 'ip protocol gre',
    'udp dport 1701', 'udp dport 51820', 'udp dport { 500, 4500 }', 'ip protocol esp'].map(permit));
  assert.match(chain(rules, 'input_wan'), /input-deny[\s\S]*dport 1723[\s\S]*jump reject_from_wan/);
  for (const name of ['input', 'input_lan', 'output', 'output_wan'])
    assert.doesNotMatch(chain(rules, name), /reqid \d+ accept|ct state new accept/);
});

test('disabled, implicit or false WAN permission, clients and conflicting roles stay closed', () => {
  for (const profiles of [{}, { 'frp-server': { ...frp, enabled: false } },
    { 'pptp-server': { ...ppp, allow_wan: undefined }, 'l2tp-server': { ...ppp, allow_wan: false } },
    { 'frp-client': frp, 'pptp-client': server, 'l2tp-client': server },
    { 'frp-server': frp, 'frp-client': { enabled: true } }]) {
    const rules = render(profiles);
    assert.deepEqual(openings(rules), []);
    assert.match(rules, /flow offload @ft/);
    assert.doesNotMatch(rules, /reqid 73|r3g_vpn_guard/);
  }
});

test('reject unsafe or ambiguous files, bad booleans, and invalid FRP operands', () => {
  assert.deepEqual(openings(render({ 'frp-server': frp }, { mode: 420 })), []);
  assert.deepEqual(openings(render({ 'frp-server': frp }, { dirMode: 511 })), []);
  for (const bad of [{ ...frp, enabled: 1 }, { ...frp, allow_wan: 'true' }, { ...frp, port: 1023 },
    { ...frp, remote_port: 65536 }, { ...frp, port: 6000 }, { ...frp, remote_port: '7002' },
    { ...frp, remote_port: 6000.5 }, { ...frp, port: '7000; accept' },
    `{"enabled":false,${JSON.stringify(frp).slice(1)}`, JSON.stringify(frp) + ' garbage',
    JSON.stringify(frp) + '\0', '{', ' '.repeat(16385) + JSON.stringify(frp)])
    assert.deepEqual(openings(render({ 'frp-server': bad })), []);
  assert.deepEqual(openings(render({ 'frp-server': { ...frp, port: 1024, remote_port: 65535 } })),
    [permit('tcp dport { 1024, 65535 }')]);
});

for (const role of ['server', 'client']) test(`IKEv2 ${role}: enforce selectors before established and NAT`, () => {
  const rules = render({ [`ikev2-${role}`]: site }, { mac: true });
  assert.deepEqual(openings(rules), []);
  assert.doesNotMatch(rules, /flowtable ft \{|flow offload @ft/);
  assert.match(rules, /delete flowtable inet fw4 ft/);
  const outbound = 'ip saddr 192.168.1.0/24 ip daddr 172.16.0.0/12';
  const inbound = 'ip saddr 172.16.0.0/12 ip daddr 192.168.1.0/24';
  const out = `iifname "br-lan" oifname "pppoe-wan" ${outbound} ipsec out reqid 73`;
  const into = `iifname "pppoe-wan" oifname "br-lan" ${inbound} ipsec in reqid 73`;
  assert.deepEqual(chain(rules, 'r3g_vpn_guard').trim().split('\n').map(s => s.trim()).filter(Boolean), [
    `${out} return`, `${into} return`, `${outbound} drop`, `${inbound} drop`,
    'meta nfproto ipv4 ipsec in reqid 73 drop', 'meta nfproto ipv4 ipsec out reqid 73 drop']);
  assert.match(chain(rules, 'forward'), /ether saddr[\s\S]*jump r3g_dnat_guard[\s\S]*jump r3g_vpn_guard[\s\S]*established : accept/);
  assert.ok(chain(rules, 'forward_lan').includes(`${out} ct state new accept`));
  assert.ok(chain(rules, 'forward_wan').includes(`${into} ct state new accept`));
  assert.match(chain(rules, 'forward_wan'), /forward-deny[\s\S]*reqid 73[\s\S]*jump reject_to_wan/);
  const srcnat = chain(rules, 'srcnat');
  assert.ok(srcnat.includes(`oifname "pppoe-wan" ${outbound} ipsec out reqid 73 accept`));
  assert.match(srcnat, /reqid 73 accept[\s\S]*iifname "br-lan"[\s\S]*jump srcnat_wan/);
});

test('IKEv2 alone disables offload; host selectors and secondary LAN are supported', () => {
  const rules = render({ 'ikev2-client': { ...site, remote_subnet: '10.9.8.7/32' } },
    { interfaces: [...live, { interface: 'r3g_lan2', up: true, device: 'eth0.3' }] });
  assert.doesNotMatch(rules, /flow offload @ft/);
  assert.match(chain(rules, 'forward_lan'), /iifname \{ "br-lan", "eth0.3" \} oifname "pppoe-wan" .*10\.9\.8\.7\/32 ipsec out reqid 73/);
});

test('IKEv2 rejects overlapping, non-private and non-canonical subnet values', () => {
  for (const remote_subnet of ['0.0.0.0/0', '10.0.0.0/7', '172.16.0.0/11', '172.32.0.0/12',
    '192.168.0.0/16', '192.168.1.128/25', '10.0.0.5/24', '10.0.0.0/08', '10.0.0.0/33',
    '10.0.0.0/8; accept', '10.0.0.0', '10.00.0.0/8', '::1/128', 24]) {
    const rules = render({ 'ikev2-server': { ...site, allow_wan: true, remote_subnet } });
    assert.deepEqual(openings(rules), []);
    assert.doesNotMatch(rules, /reqid 73 (?:return|accept|ct state new accept)/);
  }
});

test('down, aliased, unsafe or ambiguous WAN leaves selector drops and no WAN permits', () => {
  for (const opts of [{ interfaces: [live[0], live[2]] }, { interfaces: [live[0], { ...live[1], up: false }] },
    { interfaces: [...live, { interface: 'guest', up: true, device: 'pppoe-wan' }] },
    { interfaces: [live[0], { ...live[1], l3_device: 'wan" bad' }] },
    { zone: { name: 'guest', device: ['pppoe-+'], input: 'REJECT', output: 'REJECT', forward: 'REJECT' } }]) {
    const rules = render({ 'frp-server': frp, 'ikev2-server': { ...site, allow_wan: true } }, opts);
    assert.deepEqual(openings(rules), []);
    assert.doesNotMatch(rules, /reqid 73 (?:return|accept|ct state new accept)|flow offload @ft/);
    assert.match(chain(rules, 'r3g_vpn_guard'), /ip saddr 192\.168\.1\.0\/24 ip daddr 172\.16\.0\.0\/12 drop/);
  }
});

test('PPP servers and both WireGuard roles only exchange echo between exact endpoints', () => {
  for (const [id, dev, profile] of [['pptp-server', 'r3g-pptp-s', ppp], ['l2tp-server', 'r3g-l2tp-s', ppp],
    ['wireguard-server', 'r3gwg0', wg], ['wireguard-client', 'r3gwg0', { ...wg, allow_wan: undefined, host: 'wg.example.org' }]]) {
    const rules = render({ [id]: profile });
    const input = chain(rules, 'input'), output = chain(rules, 'r3g_vpn_output'), forward = chain(rules, 'forward');
    const echo = 'icmp type { echo-request, echo-reply } accept';
    assert.ok(input.includes(`iifname "${dev}" ip saddr 10.9.0.2 ip daddr 10.9.0.1 ${echo}`));
    assert.ok(output.includes(`oifname "${dev}" ip saddr 10.9.0.1 ip daddr 10.9.0.2 ${echo}`));
    assert.match(input, /echo-reply \} accept[\s\S]*iifname \{ .*"r3gwg0" \} drop[\s\S]*established : accept/);
    assert.match(output, /echo-reply \} accept[\s\S]*oifname \{ .*"r3gwg0" \} drop/);
    assert.match(chain(rules, 'output'), /jump r3g_vpn_output[\s\S]*established : accept/);
    assert.match(forward, /iifname \{ .*"r3gwg0" \} drop[\s\S]*oifname \{ .*"r3gwg0" \} drop[\s\S]*flow offload @ft/);
    assert.doesNotMatch(forward, /echo-request/);
    if (id.endsWith('client')) assert.deepEqual(openings(rules), []);
  }
});

test('PPP clients check negotiated address and return route; no WAN ports', () => {
  for (const proto of ['pptp', 'l2tp']) {
    const rules = render({ [`${proto}-client`]: { enabled: true, host: 'ppp.example.org', secret } });
    const dev = `r3g-${proto}-c`;
    assert.ok(chain(rules, 'input').includes(`iifname "${dev}" meta nfproto ipv4 fib daddr . iif type local fib saddr . iif oifname "${dev}" icmp type { echo-request, echo-reply } accept`));
    assert.ok(chain(rules, 'r3g_vpn_output').includes(`oifname "${dev}" meta nfproto ipv4 fib saddr . oif type local icmp type { echo-request, echo-reply } accept`));
    assert.deepEqual(openings(rules), []);
  }
});

test('WireGuard validates UDP port, endpoint addresses and WAN opt-in', () => {
  for (const bad of [{ port: 1023 }, { port: 65536 }, { port: '51820' }, { peer_ip: wg.local_ip },
    { local_ip: '0.0.0.0' }, { peer_ip: '10.9.0.0/24' }]) {
    const rules = render({ 'wireguard-server': { ...wg, ...bad } });
    assert.deepEqual(openings(rules), []);
    assert.doesNotMatch(chain(rules, 'input'), /echo-request/);
  }
  assert.deepEqual(openings(render({ 'wireguard-server': { ...wg, allow_wan: false } })), []);
  for (const port of [1024, 65535])
    assert.deepEqual(openings(render({ 'wireguard-server': { ...wg, port } })), [permit(`udp dport ${port}`)]);
});

const access = { ...server, local_subnet: '192.168.1.0/24', peer_ip: '10.11.12.13' };
const client = { enabled: true, secret, host: 'gw.example.org', remote_subnet: '10.50.60.0/24' };
test('remote server only permits the private VIP /32 and LAN pair under reqid 74', () => {
  const rules = render({ 'ipsec-server': access });
  assert.deepEqual(openings(rules), [permit('udp dport { 500, 4500 }'), permit('ip protocol esp')]);
  assert.doesNotMatch(rules, /reqid 73|flow offload @ft/);
  assert.match(chain(rules, 'forward_wan'), /ip saddr 10\.11\.12\.13\/32 ip daddr 192\.168\.1\.0\/24 ipsec in reqid 74 ct state new accept/);
  assert.match(chain(rules, 'srcnat'), /ip saddr 192\.168\.1\.0\/24 ip daddr 10\.11\.12\.13\/32 ipsec out reqid 74 accept/);
  assert.match(chain(rules, 'input'), /ipsec in reqid 74 drop[\s\S]*established : accept/);
  for (const peer_ip of ['192.168.1.20', '10.1.2.3/32', '203.0.113.1', '10.0.0.256']) {
    const bad = render({ 'ipsec-server': { ...access, peer_ip } });
    assert.deepEqual(openings(bad), []);
    assert.doesNotMatch(bad, /reqid 74 (?:return|accept|ct state new accept)/);
  }
});

test('remote client limits reqid 74 to router-initiated traffic and blocks plaintext fallback', () => {
  const rules = render({ 'ipsec-client': client });
  assert.deepEqual(openings(rules), []);
  assert.doesNotMatch(rules, /reqid 73|flow offload @ft/);
  assert.match(chain(rules, 'input'), /iifname "pppoe-wan" ip saddr 10\.50\.60\.0\/24 ipsec in reqid 74 ct direction reply ct state established accept[\s\S]*ipsec in reqid 74 drop/);
  assert.match(chain(rules, 'input'), /ip saddr 10\.50\.60\.0\/24 ct direction reply drop/);
  assert.match(chain(rules, 'r3g_vpn_output'), /ip daddr 10\.50\.60\.0\/24 ipsec out reqid 74 ct direction original return[\s\S]*ip daddr 10\.50\.60\.0\/24 drop/);
  assert.match(chain(rules, 'srcnat'), /oifname "pppoe-wan" ip daddr 10\.50\.60\.0\/24 ipsec out reqid 74 accept/);
  assert.match(chain(rules, 'r3g_vpn_guard'), /ip daddr 10\.50\.60\.0\/24 drop[\s\S]*ip saddr 10\.50\.60\.0\/24 drop/);
  for (const name of ['forward_lan', 'forward_wan', 'r3g_vpn_guard'])
    assert.doesNotMatch(chain(rules, name), /reqid 74 (?:ct|return|accept)/);
  for (const host of ['name', 'bad.example-', '127.0.0.1', '0.0.0.0', '10.2.3.4/32'])
    assert.doesNotMatch(render({ 'ipsec-client': { ...client, host } }), /reqid 74 (?:ct|return|accept)/);
});

test('overlapping IKEv2 / IPsec roles never gain a permit or NAT exemption', () => {
  for (const a of ['server', 'client']) for (const b of ['server', 'client']) {
    const rules = render({ [`ikev2-${a}`]: a === 'server' ? { ...site, allow_wan: true } : site,
      [`ipsec-${b}`]: b === 'server' ? access : client });
    assert.deepEqual(openings(rules), []);
    assert.doesNotMatch(rules, /reqid 7[34] (?:ct|return|accept)|flow offload @ft/);
    assert.match(chain(rules, 'r3g_vpn_guard'), /ipsec in reqid 73 drop[\s\S]*ipsec in reqid 74 drop/);
  }
});

const secondary = { interface: 'wan2', up: true, device: 'eth0.3', l3_device: 'pppoe-wan2',
  'ipv4-address': [{ address: '198.51.100.9', mask: 32 }] };
const dual = { networks: ['wan', 'wan6', 'wan2'], interfaces: [...live, secondary],
  config: { '.type': 'interface', r3g_wan2: '1', device: 'eth0.3', proto: 'pppoe' } };
const mapping = { name: 'secondary-map', target: 'DNAT', family: 'ipv4', src: 'wan', dest: 'lan',
  src_dport: '8080', dest_ip: '192.168.1.25', dest_port: '80', proto: ['tcp', 'udp'], enabled: '1',
  r3g_managed: '1', r3g_kind: 'nat', r3g_inlet: 'wan2', reflection: '0' };
const dmz2 = { ...mapping, name: 'secondary-dmz', r3g_kind: 'dmz', dest_ip: '192.168.1.27',
  src_dport: '1-65535', dest_port: '1-65535' };
const via2 = profile => ({ ...profile, inlet: 'wan2' });

const prefixes = ['2001:db8:10:1::', '2001:db8:20:1::'];
function pd(name, i) {
  const address = prefixes[i];
  const assignment = { address, mask:64 };
  return [{ ...assignment, class:name, assigned:{ lan:assignment } }];
}
const lanClass = (uplink = 'wan2') => ({ r3g_ipv6_uplink:uplink, ip6class:[uplink === 'wan2' ? 'wan2v6' : 'wan6'] });
function dual6(parent = 'pppoe', proto = 'dhcpv6') {
  const dev = parent === 'pppoe' ? 'pppoe-wan2' : 'eth0.3';
  const config = { ...dual.config, proto: parent, ipv6: parent === 'pppoe' ? '1' : 'auto' };
  const config6 = { '.type': 'interface', r3g_uplink: 'wan2', disabled: '0', proto,
    device: parent === 'pppoe' ? '@wan2' : dev };
  const wan2v6 = { interface: 'wan2v6', up: true, proto, device: dev, l3_device: dev,
    'ipv6-address': [{ address: '2001:db8::2', mask: 64 }], 'ipv6-prefix': pd('wan2v6', 1) };
  const lan = { ...live[0], 'ipv6-prefix-assignment': prefixes.map(address => ({ address, mask:64,
    'local-address': { address:`${address}1`, mask:64 } })) };
  const interfaces = [lan, live[1], { ...live[2], 'ipv6-prefix':pd('wan6', 0) },
    { ...secondary, proto: parent, l3_device: dev }, wan2v6];
  return { ...dual, networks:[...dual.networks, 'wan2v6'], config, config6, interfaces, dev, lanConfig:lanClass() };
}

const v6Lines = (rules, name, direction) => chain(rules, name).split('\n').map(s => s.trim())
  .filter(s => s.startsWith(`${direction}ifname `) && s.includes('meta nfproto ipv6'));
const lan6Guard = rules => chain(rules, 'r3g_lan_ipv6').split('\n').map(s => s.trim()).filter(Boolean);

test('both verified IPv6 uplinks use stock input policy independently of the LAN selection', () => {
  for (const parent of ['dhcp', 'static', 'pppoe']) for (const proto of ['dhcpv6', 'static']) {
    const opts = dual6(parent, proto);
    const rules = render({}, opts);
    for (const [name, direction] of [['input', 'i'], ['output', 'o'], ['forward', 'i'], ['forward', 'o']]) {
      const [drop] = v6Lines(rules, name, direction);
      assert.match(drop, /meta nfproto ipv6 drop$/);
      assert.ok(!drop.includes('"eth0.2"') && !drop.includes('"pppoe-wan"'), drop);
      assert.ok(!drop.includes(`"${opts.dev}"`), drop);
      assert.ok(drop.includes(`"${parent === 'pppoe' ? 'eth0.3' : 'pppoe-wan2'}"`), drop);
      assert.ok(chain(rules, name).indexOf(drop) < chain(rules, name).indexOf('established : accept'));
    }
    assert.match(chain(rules, 'input_wan'), /Allow-DHCPv6[\s\S]*Allow-ICMPv6-Input/);
    assert.match(chain(rules, 'forward_wan'), /Allow-ICMPv6-Forward/);
    for (const dev of [opts.dev, 'pppoe-wan'])
      assert.ok(chain(rules, 'input').split('\n').some(s => s.includes(`"${dev}"`) && s.includes('jump input_wan')));
    assert.doesNotMatch(chain(rules, 'forward'), /oifname "br-lan".*jump r3g_lan_ipv6/);
    assert.doesNotMatch(rules, /chain r3g_wan2_ip6_|flow offload @ft/);
  }
});

test('main LAN egress rejects the wrong IPv6 outlet and stale sources before conntrack shortcuts', () => {
  const opts = dual6();
  for (const [lanConfig, id] of [[lanClass(), 1], [lanClass('wan'), 0], [undefined, 0]]) {
    const rules = render({}, { ...opts, lanConfig });
    const dev = id ? opts.dev : 'pppoe-wan';
    const guard = lan6Guard(rules);
    assert.deepEqual(guard, [`oifname "${dev}" ip6 saddr ${prefixes[id]}/64 return`, 'drop']);
    assert.match(chain(rules, 'forward'), /meta nfproto ipv6 iifname "br-lan" oifname \{ "eth0\.2", "pppoe-wan", "eth0\.3", "pppoe-wan2" \} jump r3g_lan_ipv6[\s\S]*established : accept/);
    assert.doesNotMatch(rules, /flow offload @ft/);
  }
  const source = opts.interfaces[4]['ipv6-prefix'][0];
  for (const prefix of [[], [{ ...source, preferred:0 }], [{ ...source, valid:0 }],
    [{ ...source, class:'wan6' }], [{ ...source, assigned:{} }],
    [{ ...source, assigned:{ lan:{ address:prefixes[0], mask:64 } } }]]) {
    const rules = render({}, { ...opts, interfaces:[...opts.interfaces.slice(0, 4),
      { ...opts.interfaces[4], 'ipv6-prefix':prefix }] });
    assert.equal(chain(rules, 'r3g_lan_ipv6').trim(), 'drop');
  }
  const overlapping = { ...opts.interfaces[2], 'ipv6-prefix':[{ ...source, class:'wan6' }] };
  for (const interfaces of [
    [opts.interfaces[0], opts.interfaces[1], overlapping, ...opts.interfaces.slice(3)],
    [{ ...opts.interfaces[0], 'ipv6-prefix-assignment':opts.interfaces[0]['ipv6-prefix-assignment'].slice(0, 1) },
      ...opts.interfaces.slice(1)],
  ]) assert.equal(chain(render({}, { ...opts, interfaces }), 'r3g_lan_ipv6').trim(), 'drop');
  for (const lanConfig of [{ ...lanClass(), ip6class:undefined }, { ...lanClass(), ip6class:['wan6'] }, { ...lanClass(), ip6class:['wan6', 'wan2v6'] },
    { r3g_ipv6_uplink:'invalid' }, { ...lanClass(), r3g_ipv6_lan_disabled:'1' }])
    assert.equal(chain(render({}, { ...opts, lanConfig }), 'r3g_lan_ipv6').trim(), 'drop');
  const noSecondary = render({}, { interfaces:opts.interfaces.slice(0, 3), lanConfig:lanClass('wan') });
  assert.match(chain(noSecondary, 'r3g_lan_ipv6'), /oifname "pppoe-wan" ip6 saddr 2001:db8:10:1::\/64 return/);
});

test('static LAN on either outlet needs the exact active address and excludes foreign PD', () => {
  const opts = dual6('dhcp', 'static'), addr = { address:'2001:db8:99:1::1', mask:64 };
  for (const [uplink, dev, foreign] of [['wan', 'pppoe-wan', 1], ['wan2', 'eth0.3', 0]]) {
    const lanConfig = { r3g_ipv6_uplink:uplink, ip6addr:`${addr.address}/64` };
    const lan = { ...opts.interfaces[0], 'ipv6-address':[addr] };
    const interfaces = [lan, ...opts.interfaces.slice(1)];
    const rules = render({}, { ...opts, lanConfig, interfaces });
    assert.deepEqual(lan6Guard(rules), [`oifname "${dev}" ip6 saddr 2001:db8:99:1::/64 return`, 'drop']);
    assert.deepEqual(lan6Guard(render({}, { ...opts, lanConfig:{ ...lanClass(uplink), ip6addr:lanConfig.ip6addr },
      interfaces })), ['drop']);
    for (const mask of [60, 62, 48]) {
      const output = render({}, { ...opts, lanConfig:{ ...lanConfig, ip6addr:`${addr.address}/${mask}` },
        interfaces:[{ ...lan, 'ipv6-address':[{ ...addr, mask }] }, ...interfaces.slice(1)] });
      assert.deepEqual(lan6Guard(output), mask === 48 ? ['drop'] :
        [`oifname "${dev}" ip6 saddr 2001:db8:99::/${mask} return`, 'drop']);
    }
    const stale = [[], [{ ...addr, mask:60 }], [{ ...addr, preferred:0 }], [{ ...addr, valid:0 }],
      [{ ...addr, address:'2001:db8:99:1::2' }]];
    for (const addrs of stale) assert.deepEqual(lan6Guard(render({}, { ...opts, lanConfig,
      interfaces:[{ ...lan, 'ipv6-address':addrs }, ...interfaces.slice(1)] })), ['drop']);
    const overlap = { ...lanConfig, ip6addr:`${prefixes[foreign]}1/64` };
    const matching = { ...lan, 'ipv6-address':[{ ...addr, address:`${prefixes[foreign]}1` }] };
    assert.deepEqual(lan6Guard(render({}, { ...opts, lanConfig:overlap,
      interfaces:[matching, ...interfaces.slice(1)] })), ['drop']);
    const assignmentOnly = { ...lan, 'ipv6-address':[], 'ipv6-prefix-assignment':[{ address:'2001:db8:99:1::',
      mask:64, 'local-address':addr }] };
    assert.deepEqual(lan6Guard(render({}, { ...opts, lanConfig,
      interfaces:[assignmentOnly, ...interfaces.slice(1)] })), ['drop']);
  }
});

const relayModes = { ra:'relay', ndp:'relay', dhcpv6:'relay' };
const relaySlave = { '.name':'lan', '.type':'dhcp', interface:'lan', ...relayModes };
const master = iface => ({ '.type':'dhcp', '.name':'cfg02', '.anonymous':true, '.index':2, interface:iface,
  master:'1', r3g_ipv6_relay:'1', ...relayModes });
function relay6(uplink = 'wan2', parent = 'pppoe') {
  const opts = dual6(parent), selected = uplink === 'wan2' ? 'wan2v6' : 'wan6';
  return { ...opts, config6:{ ...opts.config6, r3g_ipv6_saved_mode:uplink === 'wan2' ? 'relay' : 'dhcpv6',
      reqprefix:uplink === 'wan2' ? 'no' : 'auto' },
    wan6Config:{ '.type':'interface', device:'@wan', disabled:'0', proto:'dhcpv6', reqprefix:uplink === 'wan' ? 'no' : 'auto' },
    wanConfig:{ '.type':'interface', device:'eth0.2', proto:'pppoe', ipv6:'1' },
    lanConfig:{ r3g_ipv6_uplink:uplink }, dhcpLan:relaySlave, dhcpSections:[master(selected)] };
}

test('relay on either outlet requires its sole managed master and keeps stock inbound forwarding policy', () => {
  for (const [uplink, parent] of [['wan', 'dhcp'], ['wan2', 'dhcp'], ['wan2', 'pppoe']]) {
    const opts = relay6(uplink, parent), dev = uplink === 'wan' ? 'pppoe-wan' : opts.dev;
    const rules = render({}, opts);
    assert.deepEqual(lan6Guard(rules), [`oifname "${dev}" return`, 'drop']);
    assert.ok(chain(rules, 'input_wan').includes(`iifname "${dev}" fib daddr . iif type local udp sport 547 udp dport 547 @th,64,8 13 accept`));
    assert.equal((rules.match(/Allow DHCPv6 Relay-reply/g) || []).length, 1);
    assert.match(chain(rules, 'forward_wan'), /Allow-ICMPv6-Forward/);
    assert.doesNotMatch(chain(rules, 'forward'), /oifname "br-lan".*jump r3g_lan_ipv6/);
  }
  const legacy = relay6('wan');
  const wired = { ...legacy, wanConfig:{ ...legacy.wanConfig, proto:'dhcp', ipv6:'auto' },
    wan6Config:{ ...legacy.wan6Config, device:'eth0.2', r3g_ipv6_saved_mode:'relay' },
    interfaces:[live[0], { interface:'wan', up:false, proto:'dhcp' },
      { ...live[2], device:'eth0.2', l3_device:'eth0.2' }, ...legacy.interfaces.slice(3)] };
  assert.deepEqual(lan6Guard(render({}, wired)), ['oifname "eth0.2" return', 'drop']);
  const withOldAssignment = { ...legacy, lanConfig:{ ip6assign:'64' } };
  assert.deepEqual(lan6Guard(render({}, withOldAssignment)), ['oifname "pppoe-wan" return', 'drop']);
  const { config, config6, ...wan1 } = legacy;
  const rules = render({}, { ...wan1, lanConfig:undefined, networks:['wan', 'wan6'], interfaces:live });
  assert.doesNotMatch(rules, /chain r3g_lan_ipv6/);
  assert.match(chain(rules, 'input_wan'), /iifname "pppoe-wan" .*Allow DHCPv6 Relay-reply/);
});

test('relay guard stays closed with mismatched mode, binding, LAN classes or ambiguous odhcpd masters', () => {
  const opts = relay6(), wan2Master = opts.dhcpSections[0];
  for (const delta of [
    { dhcpSections:[] }, { dhcpSections:[master('wan6')] },
    { dhcpSections:[wan2Master, { ...master('wan6'), '.name':'cfg03' }] },
    { dhcpSections:[wan2Master, { '.type':'dhcp', '.name':'wan6', master:'yes', ndp:'hybrid' }] },
    { dhcpSections:[wan2Master, { '.type':'dhcp', '.name':'guest', master:'yes' }] },
    { dhcpSections:[wan2Master, { '.type':'dhcp', '.name':'guest', ndp:'hybrid' }] },
    { dhcpSections:[wan2Master, { '.type':'dhcp', '.name':'wan2v6' }] },
    { dhcpSections:[wan2Master, { '.type':'host', '.name':'wan2v6' }] },
    { dhcpSections:[{ ...wan2Master, r3g_ipv6_relay:undefined }] },
    { dhcpSections:[{ ...wan2Master, ifname:'eth0.2' }] },
    { dhcpLan:{ ...relaySlave, dhcpv6:'disabled' } }, { dhcpLan:{ ...relaySlave, master:'1' } },
    { dhcpLan:{ ...relaySlave, r3g_ipv6_relay:'1' } },
    { lanConfig:{ r3g_ipv6_uplink:'wan2', ip6addr:'2001:db8:20:1::1/64' } },
    { lanConfig:{ r3g_ipv6_uplink:'wan2', ip6assign:'64' } },
    { dhcpLan:undefined, lanConfig:lanClass() },
    { lanConfig:lanClass() }, { config6:{ ...opts.config6, reqprefix:'auto' } },
    { config6:{ ...opts.config6, r3g_ipv6_saved_mode:'dhcpv6' } },
    { config6:{ ...opts.config6, device:'eth0.3' } },
    { interfaces:[...opts.interfaces.slice(0, 3), { ...opts.interfaces[3], up:false }, opts.interfaces[4]] },
    { interfaces:[...opts.interfaces.slice(0, 4), { ...opts.interfaces[4], up:false, l3_device:undefined }] },
  ]) {
    const rules = render({}, { ...opts, ...delta });
    assert.deepEqual(lan6Guard(rules), ['drop']);
    assert.doesNotMatch(rules, /Allow DHCPv6 Relay-reply/);
  }
  const first = relay6('wan');
  for (const delta of [
    { wan6Config:{ ...first.wan6Config, device:'eth0.2' } },
    { wan6Config:{ ...first.wan6Config, proto:'static' } },
    { interfaces:[live[0], { ...live[1], proto:'dhcp' }, ...first.interfaces.slice(2)] },
    { zone:{ name:'guest', device:['pppoe-wan+'] } },
    { interfaces:[...first.interfaces, { interface:'extra', device:'pppoe-wan', up:true }] },
  ]) {
    const rules = render({}, { ...first, ...delta });
    assert.deepEqual(lan6Guard(rules), ['drop']);
    assert.doesNotMatch(rules, /Allow DHCPv6 Relay-reply/);
  }
});

test('WAN2 IPv6 only permits control traffic while its exact alias is down', () => {
  for (const parent of ['dhcp', 'pppoe']) for (const proto of ['dhcpv6', 'static']) {
    const opts = dual6(parent, proto);
    const alias = { ...opts.interfaces[4], up: false, l3_device: undefined, 'ipv6-address': [] };
    const upstream = parent === 'dhcp' ? { ...opts.interfaces[3], up: false,
      l3_device: undefined, 'ipv4-address': [] } : opts.interfaces[3];
    const rules = render({}, { ...opts, interfaces: [...opts.interfaces.slice(0, 3), upstream, alias] });
    for (const name of ['input', 'output']) {
      const direction = name === 'input' ? 'i' : 'o';
      const [jump] = v6Lines(rules, name, direction), bootstrap = chain(rules, `r3g_wan2_ip6_${name}`);
      assert.match(jump, new RegExp(`meta nfproto ipv6 jump r3g_wan2_ip6_${name}$`));
      assert.match(bootstrap, /nd-neighbor-solicit, nd-neighbor-advert/);
      assert.match(bootstrap, /return\s+drop\s*$/);
      assert.doesNotMatch(bootstrap, /\baccept\b/);
      const active = bootstrap.split('\n').filter(s => s.includes('return'));
      assert.ok(active.every(s => s.trim().startsWith(`${direction}ifname "${opts.dev}" `)));
      if (proto === 'dhcpv6') {
        assert.match(bootstrap, name === 'input' ? /sport 547 udp dport 546/ : /sport 546 udp dport 547/);
        assert.match(bootstrap, name === 'input' ? /nd-router-advert/ : /nd-router-solicit/);
      } else assert.doesNotMatch(bootstrap, /\budp\b|nd-router/);
    }
    for (const direction of ['i', 'o'])
      assert.match(v6Lines(rules, 'forward', direction)[0], /meta nfproto ipv6 drop$/);
  }
});

test('a wired WAN2 delegates IPv6 before its IPv4 parent gets a lease', () => {
  const opts = dual6('dhcp');
  const parent = { ...opts.interfaces[3], up:false, l3_device:undefined, 'ipv4-address':[] };
  const rules = render({ 'wireguard-server':via2(wg) }, { ...opts, redirects:[mapping],
    interfaces:[...opts.interfaces.slice(0, 3), parent, opts.interfaces[4]] });
  assert.deepEqual(lan6Guard(rules), ['oifname "eth0.3" ip6 saddr 2001:db8:20:1::/64 return', 'drop']);
  assert.match(chain(rules, 'input'), /iifname \{ "pppoe-wan2" \} meta nfproto ipv6 drop/);
  assert.doesNotMatch(rules, /chain r3g_wan2_ip6_|udp dport 51820|192\.168\.1\.25/);
});

test('pinned fw4 classifies a direct WAN2 child as IPv6 only when the IPv4 parent has no device', () => {
  for (const parentProto of ['dhcp', 'static']) for (const native of ['dhcpv6', 'static', 'relay']) {
    const opts = native === 'relay' ? relay6('wan2', parentProto) : dual6(parentProto, native);
    const own = { ...opts.interfaces[4] };
    let lan = opts.interfaces[0], lanConfig = opts.lanConfig;
    if (native === 'static') {
      lanConfig = { r3g_ipv6_uplink:'wan2', ip6addr:'2001:db8:20:1::1/64' };
      lan = { ...lan, 'ipv6-prefix-assignment':[], 'ipv6-address':[{ address:'2001:db8:20:1::1', mask:64 }] };
      delete own['ipv6-prefix'];
    }
    for (const ipv4 of [[], [{ interface:'wan2', up:false, proto:parentProto }]]) {
      const child = ipv4.length ? { ...own, device:undefined } : own;
      const rules = render({ 'wireguard-server':via2(wg) }, { ...opts, lanConfig, redirects:[mapping],
        interfaces:[lan, ...opts.interfaces.slice(1, 3), ...ipv4, child] });
      assert.deepEqual(lan6Guard(rules), [native === 'relay' ? 'oifname "eth0.3" return' :
        'oifname "eth0.3" ip6 saddr 2001:db8:20:1::/64 return', 'drop']);
      assert.match(chain(rules, 'input'), /meta nfproto ipv6 iifname "eth0\.3" jump input_wan/);
      assert.match(chain(rules, 'output'), /meta nfproto ipv6 oifname "eth0\.3" jump output_wan/);
      assert.match(chain(rules, 'accept_to_wan'), /meta nfproto ipv6 oifname "eth0\.3" .*accept/);
      assert.doesNotMatch(chain(rules, 'accept_to_wan'), /^\s+oifname .*eth0\.3/m);
      assert.doesNotMatch(rules, /chain r3g_wan2_ip6_|udp dport 51820|192\.168\.1\.25/);
    }
  }
});

test('WAN2 relay retains stock IPv6 zone paths with no WAN1 or IPv4 device online', () => {
  const opts = relay6('wan2', 'dhcp');
  const lan = { ...opts.interfaces[0], 'ipv6-prefix-assignment':[] };
  const child = { ...opts.interfaces[4], 'ipv6-prefix':[] };
  const rules = render({}, { ...opts, interfaces:[lan, child] });
  assert.deepEqual(lan6Guard(rules), ['oifname "eth0.3" return', 'drop']);
  assert.match(chain(rules, 'input'), /meta nfproto ipv6 iifname "eth0\.3" jump input_wan/);
  assert.match(chain(rules, 'input_wan'), /iifname "eth0\.3" .*Allow DHCPv6 Relay-reply/);
  assert.match(chain(rules, 'forward'), /meta nfproto ipv6 iifname "eth0\.3" jump forward_wan/);
  assert.match(chain(rules, 'accept_to_wan'), /meta nfproto ipv6 oifname "eth0\.3" .*accept/);
  assert.doesNotMatch(rules, /meta nfproto ipv6 .*meta nfproto ipv4|meta nfproto ipv4 .*meta nfproto ipv6/);
});

test('a wired pending WAN2 child bootstraps without an IPv4 device; conflicting bindings stay closed', () => {
  const opts = dual6('dhcp');
  const others = opts.interfaces.slice(0, 3);
  const pending = { ...opts.interfaces[4], up:false, l3_device:undefined, 'ipv6-address':[], 'ipv6-prefix':[] };
  const rules = render({}, { ...opts, interfaces:[...others, pending] });
  assert.match(chain(rules, 'r3g_wan2_ip6_input'), /iifname "eth0\.3" .*sport 547 udp dport 546 return/);
  assert.deepEqual(lan6Guard(rules), ['drop']);
  for (const delta of [
    { interfaces:[...others, opts.interfaces[4], { interface:'wan2', up:false, device:'other0', proto:'dhcp' }] },
    { interfaces:[...others, { ...opts.interfaces[4], device:'eth0.2' }] },
    { interfaces:[...others, { ...opts.interfaces[4], l3_device:undefined }] },
    { interfaces:[...others, opts.interfaces[4]], zone:{ name:'guest', device:['eth0.+'] } },
  ]) {
    const rules = render({}, { ...opts, ...delta });
    assert.deepEqual(lan6Guard(rules), ['drop']);
    assert.match(chain(rules, 'input'), /iifname \{ "eth0\.3", "pppoe-wan2"[^}]* \} meta nfproto ipv6 drop/);
  }
});

test('cold boot on Ethernet limits startup traffic until netifd publishes the exact live binding', () => {
  const opts = dual6('dhcp');
  for (const interfaces of [[], live.slice(0, 2)]) {
    const rules = render({}, { ...opts, interfaces });
    const input = chain(rules, 'r3g_wan2_ip6_input'), output = chain(rules, 'r3g_wan2_ip6_output');
    assert.match(input, /iifname "eth0\.3" .*udp sport 547 udp dport 546 jump input_wan/);
    assert.match(input, /nd-router-advert jump input_wan\s+drop\s*$/);
    assert.match(output, /oifname "eth0\.3" .*udp sport 546 udp dport 547 return/);
    assert.match(chain(rules, 'input_wan'), /Allow-DHCPv6[\s\S]*Allow-ICMPv6-Input/);
    assert.match(chain(rules, 'forward'), /iifname \{ "eth0\.3", "pppoe-wan2" \} meta nfproto ipv6 drop/);
    const ppp = render({}, { ...dual6(), interfaces });
    assert.doesNotMatch(ppp, /chain r3g_wan2_ip6_/);
  }
});

test('WAN2 guards fail closed on disabled, stale, missing and ambiguous IPv6 bindings without blocking WAN1 input', () => {
  const opts = dual6(), current = opts.interfaces[4];
  for (const delta of [
    { config: { ...opts.config, r3g_wan2: '0' } }, { config: { ...opts.config, ipv6: '0' } },
    ...[{ disabled: '1' }, { disabled: undefined }, { r3g_uplink: undefined }, { device: 'eth0.3' }, { proto: '6rd' },
      { ifname: 'eth0.3' }, { ipaddr: '198.51.100.2' }].map(o => ({ config6: { ...opts.config6, ...o } })),
    ...[{ proto: 'static' }, { device: 'eth0.3' }, { l3_device: 'eth0.3' }, { l3_device: undefined },
      { 'ipv4-address': [{ address:'198.51.100.2', mask:32 }] }]
      .map(o => ({ interfaces: [...opts.interfaces.slice(0, 4), { ...current, ...o }] })),
    { interfaces: [...opts.interfaces, { interface:'guest', up:true, device:opts.dev }] },
    { zone: { name:'guest', device: ['pppoe-+'] } },
    { zone: { name:'guest', network: ['wan2v6'] } },
    { networks: ['wan', 'wan2'] }, { networks: [...opts.networks, '!wan2v6'] },
  ]) {
    const rules = render({}, { ...opts, ...delta });
    for (const [name, direction] of [['input', 'i'], ['output', 'o'], ['forward', 'i'], ['forward', 'o']]) {
      const [drop] = v6Lines(rules, name, direction);
      assert.match(drop, /"eth0\.3", "pppoe-wan2" \} meta nfproto ipv6 drop$/);
    }
    assert.equal(chain(rules, 'r3g_lan_ipv6').trim(), 'drop');
    assert.doesNotMatch(rules, /chain r3g_wan2_ip6_|flow offload @ft/);
  }
  const primary = render({}, dual);
  assert.match(v6Lines(primary, 'forward', 'o')[0], /^oifname \{ "eth0\.3", "pppoe-wan2" \} meta nfproto ipv6 drop$/);
});

test('both IPv6 uplinks carry outlet-scoped MAC controls and retain managed IPv4 NAT and VPN', () => {
  for (const parent of ['dhcp', 'static', 'pppoe']) {
    const opts = dual6(parent);
    const mac = ['wan', 'wan2', 'all'].map((outlet, i) => ({ outlet, name:outlet, enabled:true,
      terminal:'', mac:`02:00:00:00:00:0${i+1}`, schedule:{ mode:'group', name:'' } }));
    const limits = mac.map(({outlet, name, mac, schedule, enabled}) => ({outlet, name, enabled,
      schedule, source_type:'mac', addresses:[mac], group:'', tcp_limit:5, udp_limit:0}));
    const nat2 = { ...ordinary, name:'WAN2 NAT', ingress:'wan2', egress:'', action:'dnat',
      destination:['198.51.100.9'], translation:'192.168.1.90' };
    const profiles = { 'wireguard-server': via2(wg), 'frp-server':frp };
    const rules = render(profiles, { ...opts, limits, mac, redirects:[mapping], policies:[ordinary, nat2] });
    assert.match(chain(rules, 'dstnat'), /192\.168\.1\.90[\s\S]*192\.168\.1\.25/);
    assert.deepEqual(openings(rules), [permit('tcp dport { 7000, 6000 }'),
      permit('ip daddr 198.51.100.9 udp dport 51820').replace('pppoe-wan', opts.dev)]);
    const mac6 = chain(rules, 'forward').split('\n').filter(s => s.includes('meta nfproto ipv6') && s.includes('ether saddr'));
    const ct6 = chain(rules, 'r3g_cl_rules').split('\n').filter(s => s.includes('meta nfproto ipv6'));
    for (const lines of [mac6, ct6]) {
      assert.equal(lines.length, 3);
      assert.ok(lines[0].includes('oifname "pppoe-wan"') && lines[0].includes('02:00:00:00:00:01'));
      assert.ok(lines[1].includes(`oifname "${opts.dev}"`) && lines[1].includes('02:00:00:00:00:02'));
      assert.ok(lines[2].includes(`oifname { "pppoe-wan", "${opts.dev}" }`) && lines[2].includes('02:00:00:00:00:03'));
    }
    const rejected = render(profiles, { ...opts, redirects:[mapping], policies:[ordinary, nat2],
      interfaces:[...opts.interfaces.slice(0, 4), { ...opts.interfaces[4],
        'ipv4-address':[{address:'198.51.100.10', mask:32}] }] });
    assert.doesNotMatch(rejected, /192\.168\.1\.90|192\.168\.1\.25/);
    assert.deepEqual(openings(rejected), [permit('tcp dport { 7000, 6000 }')]);
  }
});

test('an independent wan2v6 leaves WAN1 IPv4 DNAT and both IPsec tuple guards bound to WAN1', () => {
  const opts = dual6();
  const p1 = { ...ordinary, name:'WAN1 DNAT', ingress:'wan', egress:'', action:'dnat',
    destination:['203.0.113.12'], translation:'192.168.1.91' };
  const send = 'iifname "br-lan" oifname "pppoe-wan" ip saddr 192.168.1.0/24 ip daddr 172.16.0.0/12 ipsec out reqid 73';
  const receive = 'iifname "pppoe-wan" oifname "br-lan" ip saddr 172.16.0.0/12 ip daddr 192.168.1.0/24 ipsec in reqid 73';
  for (const config6 of [opts.config6, { ...opts.config6, disabled:'1' }]) {
    const rules = render({ 'ikev2-client':site }, { ...opts, config6, policies:[p1] });
    const remote = render({ 'ipsec-client':client }, { ...opts, config6 });
    const guard = chain(rules, 'r3g_vpn_guard');
    assert.ok(guard.includes(`${send} return`) && guard.includes(`${receive} return`));
    assert.match(guard, /ipsec in reqid 73 drop[\s\S]*ipsec out reqid 73 drop/);
    assert.doesNotMatch(guard, /pppoe-wan2|eth0\.3/);
    assert.match(chain(remote, 'input'), /iifname "pppoe-wan" .*ipsec in reqid 74 ct direction reply ct state established accept[\s\S]*ipsec in reqid 74 drop/);
    assert.match(chain(remote, 'r3g_vpn_output'), /oifname "pppoe-wan" .*ipsec out reqid 74 ct direction original return[\s\S]*10\.50\.60\.0\/24 drop/);
    assert.match(chain(rules, 'dstnat'), /iifname "pppoe-wan" .*dnat ip to 192\.168\.1\.91/);
    assert.match(chain(rules, 'forward'), /meta nfproto ipv6 drop[\s\S]*meta nfproto ipv4 jump r3g_vpn_guard[\s\S]*established : accept/);
  }
});

test('WAN2 opt-in follows the selected L3 device; IPsec and defaults stay on logical wan', () => {
  for (const proto of ['pppoe', 'static', 'dhcp']) {
    const dev = proto === 'pppoe' ? 'pppoe-wan2' : 'eth0.3';
    const rules = render({ 'frp-server': via2(frp), 'pptp-server': via2(ppp), 'l2tp-server': via2(ppp),
      'wireguard-server': via2(wg), 'ikev2-server': { ...site, allow_wan: true } }, { ...dual,
      config: { ...dual.config, proto }, interfaces: [...live, { ...secondary, l3_device: dev }] });
    const expected = ['tcp dport { 7000, 6000 }', 'tcp dport 1723', 'ip protocol gre', 'udp dport 1701', 'udp dport 51820'];
    assert.deepEqual(openings(rules), [...expected.map(s => permit('ip daddr 198.51.100.9 ' + s).replace('pppoe-wan', dev)),
      permit('udp dport { 500, 4500 }'), permit('ip protocol esp')]);
    for (const expr of expected) assert.ok(chain(rules, 'r3g_wan2_input').includes(`${expr} ct direction original return`));
    assert.match(chain(rules, 'r3g_wan2_input'), /ct status dnat drop[\s\S]*\bdrop\s*$/);
    assert.doesNotMatch(chain(rules, 'r3g_wan2_input'), /4500|protocol esp|accept/);
    assert.match(chain(rules, 'r3g_vpn_output'), /udp sport \{ 500, 4500 \} drop/);
    assert.doesNotMatch(chain(rules, 'r3g_vpn_guard'), /pppoe-wan2|eth0\.3/);
  }
  assert.deepEqual(openings(render({ 'frp-server': frp, 'wireguard-server': { ...wg, inlet: 'wan' } }, dual)),
    [permit('tcp dport { 7000, 6000 }'), permit('udp dport 51820')]);
  const remote = render({ 'ipsec-client': client }, dual);
  assert.match(chain(remote, 'input'), /pppoe-wan2.*ip saddr 10\.50\.60\.0\/24 ct direction reply drop[\s\S]*established : accept/);
  assert.doesNotMatch(chain(remote, 'srcnat'), /pppoe-wan2.*reqid 74/);
  for (const profile of [via2({ ...frp, allow_wan: false }), { ...frp, inlet: 'wan3' }, { ...frp, inlet: true }])
    assert.deepEqual(openings(render({ 'frp-server': profile }, dual)), []);
  for (const [id, profile] of [['ikev2-server', { ...site, allow_wan: true }], ['ipsec-server', access]]) {
    const rules = render({ [id]: via2(profile) }, dual);
    assert.deepEqual(openings(rules), []);
    assert.doesNotMatch(rules, /reqid 7[34] (?:return|accept|ct)/);
    assert.match(chain(rules, 'r3g_vpn_guard'), /ip saddr 192\.168\.1\.0\/24 .* drop/);
  }
});

test('WAN2 mapping uses local address, both transport tuples, current LAN and separate reflection', () => {
  const main = { ...mapping, name: 'main-map', dest_ip: '192.168.1.28', r3g_inlet: undefined, reflection: '1' };
  const dmz = { ...main, name: 'main-dmz', r3g_kind: 'dmz', src_dport: '1-65535', dest_port: '1-65535', reflection: '0' };
  const rules = render({}, { ...dual, redirects: [main, dmz, { ...mapping, reflection: '1' }] });
  const dst = chain(rules, 'dstnat'), src = chain(rules, 'srcnat');
  for (const proto of ['tcp', 'udp']) {
    assert.ok(dst.includes(`iifname "pppoe-wan2" meta nfproto ipv4 fib daddr . iif type local ip daddr 198.51.100.9 ${proto} dport 8080 ct mark set ct mark | 0x40000000 dnat ip to 192.168.1.25:80`), dst);
    assert.ok(dst.includes(`iifname "br-lan" ip saddr 192.168.1.0/24 ip daddr 198.51.100.9 ${proto} dport 8080`));
    assert.ok(src.includes(`ct original proto-dst 8080 ip daddr 192.168.1.25 ${proto} dport 80 snat ip to 192.168.1.1`));
  }
  assert.match(chain(rules, 'dstnat_wan'), /main-map[\s\S]*main-dmz/);
  assert.doesNotMatch(chain(rules, 'dstnat_wan'), /192\.168\.1\.25|secondary-map/);
  assert.match(chain(rules, 'dstnat_lan'), /203\.0\.113\.12 .*main-map/);
  assert.doesNotMatch(chain(rules, 'dstnat_lan'), /198\.51\.100\.9/);
  assert.match(chain(rules, 'r3g_dstnat_pre'), /iifname .*pppoe-wan2.* return\s+include .*upnp-dstnat/);
  assert.match(chain(rules, 'r3g_srcnat_pre'), /oifname .*pppoe-wan2.* return\s+include .*upnp-srcnat/);
  assert.match(dst, /jump r3g_dstnat_pre[\s\S]*0x40000000 dnat[\s\S]*iifname .*pppoe-wan2.* ipv4 accept[\s\S]*jump dstnat_wan/);
  assert.match(src, /jump r3g_srcnat_pre[\s\S]*oifname "pppoe-wan2" .*masquerade[\s\S]*oifname .*pppoe-wan2.* ipv4 accept[\s\S]*jump srcnat_wan/);
  assert.match(chain(rules, 'forward'), /jump r3g_dnat_guard[\s\S]*jump r3g_wan2_mapping[\s\S]*jump r3g_wan2_forward[\s\S]*upnp-forward[\s\S]*established : accept/);
  assert.match(chain(rules, 'r3g_wan2_forward'), /0xa0000000 == 0xa0000000 ct status dnat return[\s\S]*0x40000000 != 0 ct status dnat return\s+ct status dnat drop/);
  assert.match(chain(rules, 'r3g_wan2_mapping'), /ct original ip daddr 198\.51\.100\.9 ct original proto-dst 8080 ct direction original .*oifname "br-lan" ip daddr 192\.168\.1\.25 tcp dport 80 return[\s\S]*ct direction reply iifname "br-lan" .*udp sport 80 return\s+drop/);
  assert.match(chain(rules, 'forward_wan'), /forward-deny[\s\S]*0x40000000 != 0 ct direction original ct state new accept/);
  assert.doesNotMatch(rules, /(?:flush|table) inet mwan3|meta mark set|ct mark set (?!ct mark \| 0x[48]0000000)/);
});

test('WAN2 DMZ follows explicit mappings and stays separate from WAN1 and reflection', () => {
  const main = { ...dmz2, name: 'main-dmz', dest_ip: '192.168.1.28', r3g_inlet: undefined };
  const tcp = { ...dmz2, name: 'secondary-dmz-tcp', proto: ['tcp'] };
  const udp = { ...dmz2, name: 'secondary-dmz-udp', proto: ['udp'] };
  const manual = { ...mapping, reflection: '1', r3g_kind: 'nat-rule', name: 'secondary-manual',
    src_dport: '8081', dest_ip: '192.168.1.26' };
  for (const proto of ['pppoe', 'dhcp', 'static']) {
    const dev = proto === 'pppoe' ? 'pppoe-wan2' : 'eth0.3';
    const address = proto === 'pppoe' ? '198.51.100.9' : '198.51.100.47';
    const rules = render({}, { ...dual, config: { ...dual.config, proto },
      interfaces: [...live, { ...secondary, l3_device: dev, 'ipv4-address': [{ address, mask: 32 }] }],
      redirects: [main, tcp, mapping, udp, manual] });
    const dstnat = chain(rules, 'dstnat');
    const wan2Rules = dstnat.split('\n').map(s => s.trim()).filter(s => s.includes('0x40000000 dnat'));
    const incoming = `iifname "${dev}" meta nfproto ipv4 fib daddr . iif type local ip daddr ${address}`;
    const dnat = (p, ports, host, to) =>
      `${p} dport ${ports} ct mark set ct mark | 0x40000000 dnat ip to ${host}:${to}`;
    const both = expr => ['tcp', 'udp'].map(expr);
    assert.deepEqual(wan2Rules, [
      ...both(p => `${incoming} ${dnat(p, '8080', mapping.dest_ip, '80')}`),
      ...both(p => dnat(p, '8081', manual.dest_ip, '80')).flatMap(rule => [
        `${incoming} ${rule}`, `iifname "br-lan" ip saddr 192.168.1.0/24 ip daddr ${address} ${rule}`]),
      ...both(p => `${incoming} ${dnat(p, '1-65535', dmz2.dest_ip, '1-65535')}`),
    ]);
    const renew = `${incoming} udp sport 67 udp dport 68 accept`;
    if (proto === 'dhcp') {
      assert.ok(dstnat.indexOf(renew) > dstnat.indexOf(wan2Rules.at(-3)));
      assert.ok(dstnat.indexOf(renew) < dstnat.indexOf(wan2Rules.at(-2)));
      assert.match(chain(rules, 'r3g_wan2_input'), /udp sport 67 udp dport 68 return/);
    } else assert.ok(!dstnat.includes(renew));
    assert.match(dstnat, /192\.168\.1\.27:1-65535[\s\S]*ipv4 accept[\s\S]*jump dstnat_wan/);
    assert.match(chain(rules, 'dstnat_wan'), /192\.168\.1\.28.*main-dmz/);
    assert.doesNotMatch(chain(rules, 'dstnat_wan'), /192\.168\.1\.27|secondary-dmz/);
    assert.doesNotMatch(chain(rules, 'srcnat'), /192\.168\.1\.27|1-65535/);
    assert.doesNotMatch(rules, /chain (?:dstnat|srcnat)_lan\b/);
    assert.deepEqual(openings(rules), []);
    const guard = chain(rules, 'r3g_wan2_mapping').split('\n').map(s => s.trim()).filter(Boolean);
    assert.equal(guard[0], 'ct status ! dnat drop');
    assert.deepEqual(guard.slice(-5), both(p => {
      const tuple = `meta l4proto ${p} ct original ip daddr ${address} ct original proto-dst 1-65535`;
      return [
        `${tuple} ct direction original iifname "${dev}" oifname "br-lan" ip daddr ${dmz2.dest_ip} ${p} dport 1-65535 return`,
        `${tuple} ct direction reply iifname "br-lan" oifname "${dev}" ip saddr ${dmz2.dest_ip} ${p} sport 1-65535 return`,
      ];
    }).flat().concat('drop'));
    assert.match(chain(rules, 'forward'), /jump r3g_wan2_mapping[\s\S]*jump r3g_wan2_forward[\s\S]*established : accept/);
  }
});

test('WAN2 DMZ is independently disabled or omitted for invalid pairs, ranges, or reflection', () => {
  const tcp = { ...dmz2, proto: 'tcp' }, udp = { ...dmz2, proto: 'udp' };
  const invalid = [[tcp], [tcp, { ...udp, dest_ip: '192.168.1.29' }], [tcp, { ...udp, enabled: '0' }],
    [tcp, tcp, udp], [tcp, { ...udp, r3g_managed: '0' }], [dmz2, udp],
    ...[{ reflection: '1' }, { enabled: '0' }, { proto: 'all' }, { src_dport: '0-65535' },
      { dest_port: '1-65534' }, { family: 'ipv6' }, { side_effect: 'x' }, { src_ip: '10.0.0.1' },
      { dest_ip: '192.168.1.0' }, { dest_ip: '192.168.1.1' }, { dest_ip: '192.168.1.255' },
      { dest_ip: '192.168.2.27' }, { r3g_managed: '0' }].map(o => [{ ...dmz2, ...o }])];
  for (const rows of invalid) {
    const rules = render({}, { ...dual, redirects: [...rows, mapping] });
    assert.doesNotMatch(rules, /192\.168\.1\.27|192\.168\.1\.29|1-65535|secondary-dmz/);
    assert.match(chain(rules, 'dstnat'), /8080 .*dnat ip to 192\.168\.1\.25:80/);
  }
  const combined = render({}, { ...dual, redirects: [dmz2] });
  assert.match(chain(combined, 'dstnat'), /tcp dport 1-65535 .*192\.168\.1\.27[\s\S]*udp dport 1-65535 .*192\.168\.1\.27/);
});

test('overlapping custom DNAT, port mappings and VPN preserve mwan3 marks and first-match order', () => {
  const policies = ['wan', 'wan2'].map((ingress, i) => ({ ...ordinary, ingress, name: 'custom' + i,
    action: 'dnat', egress: '', source: ['198.18.1.7'], destination: [i ? '198.51.100.9' : '203.0.113.12'],
    translation: `192.168.1.${90 + i}` }));
  const rules = render({ 'wireguard-server': via2(wg), 'ikev2-server': { ...site, allow_wan: true } },
    { ...dual, policies, redirects: [dmz2, { ...mapping, src_dport: '51820' }] });
  const dst = chain(rules, 'dstnat');
  assert.match(dst, /iifname "pppoe-wan" .*0x5fffffff \| 0x80000000 dnat ip to 192\.168\.1\.90/);
  assert.match(dst, /iifname "pppoe-wan2" .*0x5fffffff \| 0xa0000000 dnat ip to 192\.168\.1\.91[\s\S]*udp dport 51820 ct mark set ct mark \| 0x40000000 dnat ip to 192\.168\.1\.25:80[\s\S]*udp dport 1-65535 .*dnat ip to 192\.168\.1\.27:1-65535/);
  assert.match(chain(rules, 'r3g_dnat_guard'), /0xa0000000 == 0xa0000000 .*iifname "pppoe-wan2" oifname "br-lan" ip daddr 192\.168\.1\.91 return/);
  assert.match(chain(rules, 'forward'), /jump r3g_dnat_guard[\s\S]*jump r3g_wan2_mapping[\s\S]*jump r3g_wan2_forward[\s\S]*jump r3g_vpn_guard[\s\S]*established : accept/);
  assert.match(chain(rules, 'forward_wan'), /forward-deny[\s\S]*0xa0000000 == 0xa0000000 .*pppoe-wan2.*192\.168\.1\.91 accept[\s\S]*0x40000000 != 0 ct direction original ct state new accept/);
  assert.match(chain(rules, 'input_wan'), /pppoe-wan2.*udp dport 51820 ct state new accept/);
  assert.doesNotMatch(rules, /(?:flush|table) inet mwan3|meta mark set|ct mark set (?!ct mark (?:& 0x5fffffff \| 0x[8a]|\| 0x4)0000000)/);
  for (const id of [0x0100, 0x0200, 0x3f00]) {
    for (const result of [(id & 0x5fffffff) | 0xa0000000, (id & 0x5fffffff) | 0x80000000, id | 0x40000000])
      assert.equal(result & 0x3f00, id);
  }
});

test('WAN2 rejects missing, disabled, misbound, ambiguous and stale interfaces without falling back to wan', () => {
  const main = { ...dmz2, name: 'main-dmz', dest_ip: '192.168.1.28', r3g_inlet: undefined };
  for (const opts of [{ networks: ['wan', 'wan6'], interfaces: live, config: undefined }, { interfaces: live },
    { networks: ['wan', 'wan6'] }, { config: { ...dual.config, disabled: '1' } },
    { config: { ...dual.config, r3g_wan2: '0' } }, { zone: { name: 'guest', device: ['pppoe-+'] } },
    ...[{ up: false }, { l3_device: 'eth0.3' }, { l3_device: 'pppoe-wan' }, { 'ipv4-address': [] },
      { 'ipv4-address': live[1]['ipv4-address'] }].map(o => ({ interfaces: [...live, { ...secondary, ...o }] }))]) {
    const rules = render({ 'frp-server': via2(frp) }, { ...dual, ...opts, redirects: [mapping, main, dmz2] });
    assert.deepEqual(openings(rules), []);
    assert.doesNotMatch(rules, /192\.168\.1\.2[57]|secondary-(?:map|dmz)/);
    assert.match(chain(rules, 'dstnat_wan'), /192\.168\.1\.28.*main-dmz/);
  }
  const rules = render({ 'wireguard-server': via2(wg) }, { ...dual, interfaces: [live[0], secondary], redirects: [mapping, dmz2] });
  assert.match(openings(rules)[0], /pppoe-wan2.*51820/);
  assert.match(chain(rules, 'dstnat'), /pppoe-wan2.*192\.168\.1\.25[\s\S]*pppoe-wan2.*192\.168\.1\.27/);
});

test('WAN2 ignores unmanaged, malformed and non-LAN port mappings, including reflection', () => {
  const invalid = [{ r3g_managed: '0' }, { proto: 'all' }, { enabled: '0' },
    { dest_ip: '192.168.1.1' }, { dest_ip: '192.168.1.255' }, { dest_ip: '10.0.0.1' }, { src: 'lan' },
    { dest: 'wan' }, { target: 'SNAT' }, { r3g_inlet: 'wan3' }, { r3g_inlet: ['wan2'] },
    { family: 'ipv6' }, { src_dport: '0' }, { dest_port: '65536' }, { src_ip: '10.0.0.1' }];
  const rules = render({}, { ...dual, redirects: invalid.map(o => ({ ...mapping, reflection: '1', ...o })) });
  assert.doesNotMatch(rules, /0x40000000 dnat|secondary-map|snat ip to 192\.168\.1\.1/);
  const normal = render({}, { ...dual, redirects: [{ ...mapping, src_dport: '8080-8090' }] });
  assert.match(chain(normal, 'dstnat'), /tcp dport 8080-8090 .*dnat ip to/);
  assert.doesNotMatch(chain(normal, 'dstnat'), /br-lan.*dnat ip to/);
});

test('managed WAN2 suppresses offload and shares MAC and per-protocol limits across paths', () => {
  assert.match(render({}), /flow offload @ft/);
  assert.doesNotMatch(render({}, dual), /flowtable ft \{|flow offload @ft/);
  assert.doesNotMatch(render({}, { ...dual, interfaces: live }), /flowtable ft \{|flow offload @ft/);
  const disabled = render({}, { ...dual, interfaces: live, config: { ...dual.config, disabled: '1' } });
  assert.match(disabled, /flow offload @ft/);
  const limits = [{ name: 'cap', enabled: true, addresses: ['192.168.1.7'], group: '', tcp_limit: 5,
    udp_limit: 9, schedule: { mode: 'group', name: '' } }];
  const rules = render({}, { ...dual, mac: true, limits });
  assert.match(chain(rules, 'forward'), /meta nfproto ipv4 iifname "br-lan" oifname \{ "pppoe-wan", "pppoe-wan2" \} meta iiftype ether ether saddr .*counter drop/);
  assert.doesNotMatch(chain(rules, 'forward'), /meta nfproto ipv6 .*pppoe-wan2.*ether saddr/);
  assert.match(chain(rules, 'r3g_cl_forward'), /ct direction original ct state new iifname "br-lan" oifname \{ "pppoe-wan", "pppoe-wan2" \} jump r3g_cl_rules/);
  assert.match(chain(rules, 'r3g_cl_rules'), /tcp .*jump r3g_cl_check_0[\s\S]*udp .*jump r3g_cl_check_1/);
  assert.match(chain(rules, 'r3g_cl_check_0'), /ct count 5/);
  assert.match(chain(rules, 'r3g_cl_check_1'), /ct count 9/);
  const fallback = render({}, { ...dual, interfaces: [live[0], secondary], mac: true, limits });
  assert.match(chain(fallback, 'forward'), /meta nfproto ipv4 iifname "br-lan" oifname "pppoe-wan2" .*ether saddr .*counter drop/);
  assert.match(chain(fallback, 'r3g_cl_forward'), /iifname "br-lan" oifname "pppoe-wan2" jump r3g_cl_rules/);
});

test('hotplug refreshes on VPN network changes with no zone fallback or unrelated reloads', t => {
  const shell = process.platform === 'win32' ? join(process.env.LOCALAPPDATA,
    'Temp/opencode/r3g-tools/git/usr/bin/sh.exe') : '/bin/sh';
  const dir = mkdtempSync(join(tmpdir(), 'r3g-vpn-hotplug-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const hook = readFileSync(join(root, 'etc/hotplug.d/iface/20-firewall'), 'utf8')
    .replaceAll('/etc/r3g-ui/', './').replaceAll('/etc/init.d/firewall', 'enabled_fixture')
    .replaceAll('/var/run/fw4.state', './fixture.state');
  assert.doesNotMatch(hook, /\/etc\/|\/var\/run/);
  const script = `fw4() { [ "$*" = '-q reload' ] && echo reload; }
    ubus() { :; }
     uci() { case "$*" in
       '-q get network.wan2.r3g_wan2') echo "$MANAGED" ;;
       '-q get network.lan.r3g_ipv6_uplink') echo "$OUTLET" ;;
       '-q get dhcp.lan.ra') echo "$DHCP_RA" ;;
     esac; }
    jsonfilter() { [ "$1" = '-i' ] && echo eth0.2; }
    enabled_fixture() { [ "$DISABLED" != 1 ]; }
    logger() { :; }
    ${hook}`;
  for (const [action, iface, dev, expected] of [['ifdown', 'wan2', '', true], ['ifup', 'wan2', 'eth0.3', true],
    ['ifupdate', 'wan2', 'pppoe-wan2', true], ['ifupdate', 'wan2', 'eth0.2', false], ['ifdown', 'wan', '', true]]) {
    const result = spawnSync(shell, ['-s'], { cwd: dir, input: script, encoding: 'utf8',
      env: { ...process.env, INTERFACE: iface, ACTION: action, DEVICE: dev, MANAGED: '1',
        IFUPDATE_ADDRESSES: '', IFUPDATE_DATA: '' } });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout.trim(), expected ? 'reload' : '');
  }
  for (const iface of ['lan', 'wan6', 'wan2v6']) for (const [action, flags, expected] of [['ifup', {}, true], ['ifdown', {}, true],
    ['ifupdate', { IFUPDATE_PREFIXES:'1' }, true], ['ifupdate', { IFUPDATE_ROUTES:'1' }, true],
    ['ifupdate', { IFUPDATE_ADDRESSES:'1' }, true], ['ifupdate', { IFUPDATE_DATA:'1' }, true],
    ['ifupdate', {}, false]]) {
    const result = spawnSync(shell, ['-s'], { cwd: dir, input: script, encoding: 'utf8',
      env: { ...process.env, INTERFACE:iface, ACTION:action, DEVICE:'eth0.2', MANAGED:'', OUTLET:'wan2',
        IFUPDATE_ADDRESSES:'', IFUPDATE_DATA:'', IFUPDATE_PREFIXES:'', IFUPDATE_ROUTES:'', ...flags } });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout.trim(), expected ? 'reload' : '');
  }
  for (const iface of ['lan', 'wan', 'wan6']) for (const ra of ['relay', 'server']) {
    const result = spawnSync(shell, ['-s'], { cwd: dir, input: script, encoding: 'utf8',
      env: { ...process.env, INTERFACE:iface, ACTION:'ifdown', DEVICE:'', MANAGED:'', OUTLET:'', DHCP_RA:ra } });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout.trim(), ra === 'relay' ? 'reload' : '');
  }
  for (const id of ['ikev2-client', 'ikev2-server', 'ipsec-client', 'ipsec-server',
    'wireguard-server', 'frp-server', 'pptp-server', 'l2tp-server']) {
    const file = join(dir, `vpn-${id}.json`);
    writeFileSync(file, '{}');
    for (const [action, iface, dev, disabled, expected] of [['ifdown', 'wan', '', 0, true],
      ['ifupdate', 'wan', 'pppoe-wan', 0, true], ['ifupdate', 'wan', 'eth0.2', 0, false],
      ['ifdown', 'lan', '', 1, false], ['ifdown', 'guest', '', 0, false]]) {
      const result = spawnSync(shell, ['-s'], { cwd: dir, input: script, encoding: 'utf8',
        env: { ...process.env, INTERFACE: iface, ACTION: action, DEVICE: dev, DISABLED: String(disabled),
          IFUPDATE_ADDRESSES: '', IFUPDATE_DATA: '' } });
      assert.equal(result.status, 0, result.error?.message || result.stderr);
      assert.equal(result.stdout.trim(), expected ? 'reload' : '');
    }
    rmSync(file);
  }
});
