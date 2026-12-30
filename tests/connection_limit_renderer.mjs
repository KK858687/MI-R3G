// SPDX-License-Identifier: GPL-2.0-only
// node tests/connection_limit_renderer.mjs /path/to/ucode.cjs /path/to/900+901-patched/root
// The renderer, UCI and ubus fixtures run only in the WASM filesystem.
// R3G_CL_NATIVE_NFT=1 runs native nftables checks in fresh Linux network namespaces.
// Requires unshare and nft, with CAP_SYS_ADMIN to create the namespace and CAP_NET_ADMIN inside it.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

assert.equal(process.argv.length, 4, 'Supply the local WASM loader and patched firewall4 root');
const { default: load } = await import(pathToFileURL(resolve(process.argv[2])).href);
const root = resolve(process.argv[3]), w = await load({ printErr: () => {} });
process.env.TZ = 'UTC';
const templates = '/usr/share/firewall4/templates/', saved = '/etc/r3g-ui/connection-limits.json';
const staged = '/tmp/r3g-ui/connection-limits.candidate';
function write(path, data) {
  w.FS_createPath('/', dirname(path).slice(1), true, true);
  w.FS_createDataFile(dirname(path), path.split('/').pop(), Buffer.from(data), true, true);
}
write('/usr/share/ucode/fw4.uc', readFileSync(join(root, 'usr/share/ucode/fw4.uc')));
write(`${templates}wan-inlets.uc`, readFileSync(join(root, templates, 'wan-inlets.uc')));
for (const name of ['r3g-schedule.uc', 'r3g-connection-limit.uc'])
  write(templates + name, readFileSync(new URL(`../package/r3g-ui/files${templates}${name}`, import.meta.url)));
for (const dir of ['etc/r3g-ui', 'tmp/r3g-ui']) w.FS_createPath('/', dir, true, true);
write('/fixtures/driver.uc', `{%
  global.modules.uci = {};
  global.modules.ubus = { connect: () => ({call: (object) =>
    object == 'network.interface' ? {interface:fixture.interfaces} : null, disconnect: () => null}) };
  global.system = () => die('unexpected system invocation');
  unshift(REQUIRE_SEARCH_PATH, '/usr/share/ucode/*.uc');
  let fw4 = require('fw4');
  fw4.state = fw4.read_ubus();
  fw4.cursor = { get_all: (pkg, name) => pkg == 'network' ?
    ({ wan2: fixture.config, wan2v6: fixture.config6 })[name] : null };
  fw4.parse_defaults({ forward:'REJECT', input:'REJECT', output:'ACCEPT' });
  let lan = { name:'lan', network:fixture.lanZone, input:'ACCEPT', output:'ACCEPT', forward:'ACCEPT' };
  let wan = { name:'wan', network:fixture.wanZone, input:'REJECT', output:'ACCEPT', forward:'REJECT' };
  fw4.parse_zone({ ...lan, ...fixture.lanOptions });
  fw4.parse_zone({ ...wan, ...fixture.wanOptions });
  if (fixture.extraZone) fw4.parse_zone(fixture.extraZone);
  include('${templates}wan-inlets.uc', { fw4 });
  include('${templates}r3g-schedule.uc', { fw4, time: () => 1704067200 });
  include('${templates}r3g-connection-limit.uc', { fw4 });
%}`);

const row = { name: 'desktop', enabled: true, source_type: 'mac', addresses: ['02:AA:BB:CC:DD:EE'],
  tcp_limit: 12, udp_limit: 8, schedule: { mode: 'group', name: '' } };
const lan = { interface: 'lan', up: true, device: 'br-lan' };
const wan = { interface: 'wan', up: true, device: 'eth0.2', l3_device: 'pppoe-wan' };
const wan6 = { interface: 'wan6', up: true, device: 'wan6.2' };
const wan2 = { interface: 'wan2', up: true, device: 'eth0.3', l3_device: 'pppoe-wan2',
  'ipv4-address': [{ address: '198.51.100.9', mask: 32 }] };
const config2 = { '.type': 'interface', device: 'eth0.3', proto: 'pppoe', r3g_wan2: '1' };
const full = [lan, wan, wan6, wan2];
const guest = { name: 'guest', input: 'REJECT', output: 'ACCEPT', forward: 'REJECT' };

function render(rules, { candidate = false, ipv6Candidate = false, files = {}, interfaces = full, config = config2,
  config6, lanZone = ['lan', 'r3g_lan2'], wanZone = ['wan', 'wan6', 'wan2'], lanOptions = {}, wanOptions = {}, extraZone } = {}) {
  w._ucode_reset();
  w.flushTty(true);
  w.stderrText = '';
  const fixture = { rules, config, config6, interfaces, lanZone, wanZone, lanOptions, wanOptions, extraZone, files,
    env: { R3G_CONNECTION_LIMIT_CANDIDATE: candidate ? '1' : null,
      R3G_IPV6_GROUP_CANDIDATE: ipv6Candidate ? '1' : null } };
  const source = `let fs = require('fs');
    global.fixture = json(${JSON.stringify(JSON.stringify(fixture))});
    global.getenv = key => fixture.env[key];
    for (let path in ${JSON.stringify(['/etc/r3g-ui/ipv6-groups.json', '/tmp/r3g-ui/ipv6-groups.candidate',
      '/etc/r3g-ui/nat-policies.json', '/etc/r3g-ui/mac-groups.json'])}) fs.unlink(path);
    for (let path, contents in fixture.files) fs.writefile(path, sprintf('%J', contents));
    fs.writefile(${JSON.stringify(candidate ? staged : saved)}, sprintf('%J', {rules:fixture.rules}));
    try { print({ output:render('/fixtures/driver.uc'), error:'' }); }
    catch (e) { print({ output:'', error:e.message }); }`;
  const size = Buffer.byteLength(source) + 1, ptr = w._malloc(size);
  try {
    w.stringToUTF8(source, ptr, size);
    w._ucode_run(ptr);
    w.flushTty(false);
    assert.equal(w.UTF8ToString(w._ucode_get_error()), '');
    return { ...JSON.parse(w.UTF8ToString(w._ucode_get_output())), stderr: w.stderrText };
  } finally { w._free(ptr); }
}

function chain(text, name) {
  const body = text.match(new RegExp(String.raw`\n\tchain ${name} \{\n([\s\S]*?)\n\t\}`));
  assert.ok(body, `missing chain ${name}`);
  return body[1].split('\n').map(row => row.trim());
}
const device = name => `"${name}"`;
const operand = (...names) => names.length === 1 ? device(names[0]) : `{ ${names.map(device).join(', ')} }`;
const rule = (family, names, proto, id, selector = `meta iiftype ether ether saddr ${row.addresses[0]}`, window = '') =>
  `meta nfproto ipv${family} oifname ${operand(...names)} meta l4proto ${proto} ${selector} ${window}jump r3g_cl_check_${id}`;
const guard = (family, lanNames, wanNames) =>
  `meta nfproto ipv${family} ct direction original ct state new iifname ${operand(...lanNames)} oifname ${operand(...wanNames)} jump r3g_cl_rules`;
const cleanupOnly = result => {
  assert.equal(result.error, '');
  assert.match(result.stderr, /no confirmed LAN-to-WAN path/);
  assert.deepEqual(result.output.trim().split('\n'),
    Array.from({ length: 16 }, (_, i) => `destroy set inet fw4 r3g_cl_${i}`));
};

test('legacy absent scope and explicit all share a counter across WAN1, WAN2 and applicable families', () => {
  const result = render([row]);
  assert.equal(result.error, '');
  assert.equal(result.stderr, '');
  assert.deepEqual(render([{ ...row, outlet: 'all' }], { candidate: true }), result);
  assert.deepEqual(chain(result.output, 'r3g_cl_rules'), [
    rule(4, ['pppoe-wan', 'pppoe-wan2'], 'tcp', 0), rule(6, ['pppoe-wan', 'wan6.2'], 'tcp', 0),
    rule(4, ['pppoe-wan', 'pppoe-wan2'], 'udp', 1), rule(6, ['pppoe-wan', 'wan6.2'], 'udp', 1),
  ]);
  assert.deepEqual(chain(result.output, 'r3g_cl_check_0'), ['add @r3g_cl_0 { ether saddr ct count 12 } return', 'counter drop']);
  assert.deepEqual(chain(result.output, 'r3g_cl_check_1'), ['add @r3g_cl_1 { ether saddr ct count 8 } return', 'counter drop']);
  assert.equal(result.output.match(/\bset r3g_cl_\d+ \{/g)?.length, 2);
  assert.deepEqual(chain(result.output, 'r3g_cl_forward').slice(1), [
    guard(4, ['br-lan'], ['pppoe-wan', 'pppoe-wan2']), guard(6, ['br-lan'], ['pppoe-wan', 'wan6.2']),
  ]);
});

test('WAN1 and WAN2 may have independent quotas for the same source; order and protocol slots remain stable', () => {
  const result = render([
    { ...row, outlet:'wan', udp_limit: 0 },
    { ...row, name:'secondary', outlet:'wan2', tcp_limit: 0 },
    { ...row, name:'ip', source_type:'ipv4', addresses:['192.168.1.7'], outlet:'wan2', udp_limit: 0 },
  ]);
  assert.equal(result.error, '');
  assert.deepEqual(chain(result.output, 'r3g_cl_rules'), [
    rule(4, ['pppoe-wan'], 'tcp', 0), rule(6, ['pppoe-wan', 'wan6.2'], 'tcp', 0),
    rule(4, ['pppoe-wan2'], 'udp', 3), rule(4, ['pppoe-wan2'], 'tcp', 4, 'ip saddr 192.168.1.7'),
  ]);
  assert.match(result.output, /set r3g_cl_4 \{ type ipv4_addr;/);
  assert.deepEqual(chain(result.output, 'r3g_cl_check_4'), ['add @r3g_cl_4 { ip saddr ct count 12 } return', 'counter drop']);
  assert.doesNotMatch(result.output, /\bset r3g_cl_[125] \{/);
  const only2 = render([{ ...row, outlet: 'wan2', udp_limit: 0 }]);
  assert.deepEqual(chain(only2.output, 'r3g_cl_forward').slice(1), [guard(4, ['br-lan'], ['pppoe-wan2'])]);
});

test('only WAN1 uses wan6, including shared L3 devices and a live IPv6-only fallback', () => {
  const rules = [{ ...row, outlet: 'wan', udp_limit: 0 }];
  const shared = render(rules, { interfaces: [lan, wan, { ...wan6, device: 'pppoe-wan' }, wan2] });
  assert.deepEqual(chain(shared.output, 'r3g_cl_rules'), [rule(4, ['pppoe-wan'], 'tcp', 0), rule(6, ['pppoe-wan'], 'tcp', 0)]);
  const only6 = render(rules, { interfaces: [lan, wan6, wan2] });
  assert.deepEqual(chain(only6.output, 'r3g_cl_rules'), [rule(6, ['wan6.2'], 'tcp', 0)]);
  cleanupOnly(render([{ ...rules[0], source_type: 'ipv4', addresses: ['192.168.1.7'] }], { interfaces: [lan, wan6, wan2] }));
  cleanupOnly(render(rules, { interfaces: [lan, wan2] }));
});

test('overlapping all and WAN2 quotas each apply to an original new WAN2 connection', () => {
  const result = render([{ ...row, outlet: 'all', udp_limit: 0 },
    { ...row, name: 'additional WAN2 cap', outlet: 'wan2', tcp_limit: 5, udp_limit: 0 }]);
  assert.equal(result.error, '');
  assert.deepEqual(chain(result.output, 'r3g_cl_rules'), [
    rule(4, ['pppoe-wan', 'pppoe-wan2'], 'tcp', 0), rule(6, ['pppoe-wan', 'wan6.2'], 'tcp', 0),
    rule(4, ['pppoe-wan2'], 'tcp', 2),
  ]);
  assert.deepEqual(chain(result.output, 'r3g_cl_check_0'), ['add @r3g_cl_0 { ether saddr ct count 12 } return', 'counter drop']);
  assert.deepEqual(chain(result.output, 'r3g_cl_check_2'), ['add @r3g_cl_2 { ether saddr ct count 5 } return', 'counter drop']);
});

test('managed DHCP and static WAN2 use the current wired path; a former dedicated LAN stays LAN', () => {
  for (const proto of ['dhcp', 'static']) {
    const second = { ...wan2, l3_device: undefined };
    const result = render([{ ...row, outlet: 'wan2', udp_limit: 0 }],
      { interfaces: [lan, second], config: { ...config2, proto } });
    assert.deepEqual(chain(result.output, 'r3g_cl_rules'), [rule(4, ['eth0.3'], 'tcp', 0)]);
  }
  const secondaryLan = { interface: 'r3g_lan2', up: true, device: 'eth0.3' };
  const off = { interfaces: [lan, secondaryLan, wan, wan6], config: null, wanZone: ['wan', 'wan6'] };
  cleanupOnly(render([{ ...row, outlet: 'wan2' }], off));
  const primary = render([{ ...row, outlet: 'wan', udp_limit: 0 }], off);
  assert.deepEqual(chain(primary.output, 'r3g_cl_forward').slice(1), [
    guard(4, ['br-lan', 'eth0.3'], ['pppoe-wan']), guard(6, ['br-lan', 'eth0.3'], ['pppoe-wan', 'wan6.2']),
  ]);
});

for (const [name, opts] of Object.entries({
  'WAN2 detached with stale netifd state': { config: null },
  'WAN2 disabled': { config: { ...config2, disabled: '1' } },
  'WAN2 is down': { interfaces: [lan, wan, wan6, { ...wan2, up: false }] },
  'WAN2 missing from wan zone': { wanZone: ['wan', 'wan6'] },
  'WAN2 has no IPv4 address': { interfaces: [lan, wan, wan6, { ...wan2, 'ipv4-address': [] }] },
  'WAN2 uses the wrong L3 interface': { interfaces: [lan, wan, wan6, { ...wan2, l3_device: 'wrong' }] },
  'WAN2 aliases WAN1': { interfaces: [lan, wan, wan6, { ...wan2, l3_device: 'pppoe-wan' }] },
  'WAN2 overlaps a wildcard zone': { extraZone: { ...guest, device: ['pppoe-wan2+'] } },
  'LAN has no confirmed zone': { lanZone: [], lanOptions: { device:['br-lan'] } },
  'LAN is assigned to another logical interface': { interfaces: [...full, { ...lan, interface: 'guest' }] },
  'LAN overlaps a competing zone': { extraZone: { ...guest, device: ['br-+'] } },
  'LAN requires a subnet condition': { lanOptions: { subnet: ['192.168.1.0/24'] } },
})) test(`WAN2-only scope stays dormant: ${name}`, () => {
  const scheduled = { ...row, outlet: 'wan2', schedule: { mode: 'period', start: '2024-01-01T01:00', end: '2024-01-01T02:00' } };
  cleanupOnly(render([scheduled], opts));
  cleanupOnly(render([scheduled], { ...opts, candidate: true }));
});

test('competing IPv6 zone excludes only that family, verified WAN2 remains IPv4', () => {
  const result = render([{ ...row, outlet: 'all', udp_limit: 0 }],
    { extraZone: { ...guest, family:'ipv6', device: ['br-+'] } });
  assert.deepEqual(chain(result.output, 'r3g_cl_rules'), [rule(4, ['pppoe-wan', 'pppoe-wan2'], 'tcp', 0)]);
  assert.deepEqual(chain(result.output, 'r3g_cl_forward').slice(1), [guard(4, ['br-lan'], ['pppoe-wan', 'pppoe-wan2'])]);
});

test('all retains verified WAN2 when WAN1 is unconfirmed; an IPv4 wildcard selector stays IPv4', () => {
  const ipv4 = { ...row, source_type:'ipv4', addresses:['0.0.0.0/0'], outlet:'all', udp_limit: 0 };
  const result = render([ipv4], { interfaces:[lan, wan6, wan2] });
  assert.equal(result.error, '');
  assert.deepEqual(chain(result.output, 'r3g_cl_rules'), [
    'meta nfproto ipv4 oifname "pppoe-wan2" meta l4proto tcp jump r3g_cl_check_0',
  ]);
  assert.deepEqual(chain(result.output, 'r3g_cl_forward').slice(1), [guard(4, ['br-lan'], ['pppoe-wan2'])]);
  const mac = render([{ ...row, outlet:'all', udp_limit: 0 }],
    { extraZone: { ...guest, device:['pppoe-wan'] } });
  assert.deepEqual(chain(mac.output, 'r3g_cl_rules'), [
    rule(4, ['pppoe-wan2'], 'tcp', 0), rule(6, ['wan6.2'], 'tcp', 0),
  ]);
});

test('malformed selectors are rejected even if the rule is disabled or has zero limits', () => {
  for (const outlet of ['', 'WAN', 'wan6', 'other', null, false, 1, [], {}, 'wan2\0', 'wan2" drop']) {
    const rules = [{ ...row, outlet, enabled: false, tcp_limit: 0, udp_limit: 0 }];
    const before = render(rules);
    assert.equal(before.error, '');
    assert.match(before.stderr, /ignoring invalid persistent rule 1: invalid outlet/);
    assert.doesNotMatch(before.output, /\bchain r3g_cl_/);
    assert.match(render(rules, { candidate: true }).error, /candidate validation failed: invalid outlet/);
  }
});

test('one invalid persistent limit leaves unrelated IPv4, IPv6 and MAC quotas active', () => {
  const rules = [row, { ...row, name: 'invalid', outlet: 'unknown' },
    { ...row, name: 'ip', source_type: 'ipv4', addresses: ['192.168.1.7'] },
    { ...row, name: 'ip6', source_type: 'ipv6', addresses: ['2001:db8::1'] }];
  const live = render(rules);
  assert.equal(live.error, '');
  assert.match(live.stderr, /ignoring invalid persistent rule 2: invalid outlet/);
  assert.match(live.output, /set r3g_cl_0 \{ type ether_addr;/);
  assert.doesNotMatch(live.output, /set r3g_cl_[23] \{/);
  assert.match(live.output, /set r3g_cl_4 \{ type ipv4_addr;/);
  assert.match(live.output, /set r3g_cl_6 \{ type ipv6_addr;/);
  for (const flags of [{ candidate: true }, { ipv6Candidate: true }]) {
    const staged = render(rules, flags);
    assert.match(staged.error, /candidate validation failed: invalid outlet/);
    assert.equal(staged.output, '');
  }
});

test('IPv6 selectors with an embedded IPv4 address accept dotted and hexadecimal forms', () => {
  const base = { ...row, source_type: 'ipv6', udp_limit: 0 };
  for (const candidate of [false, true]) {
    const dotted = render([{ ...base, addresses: ['::ffff:192.0.2.1'] }], { candidate });
    const hex = render([{ ...base, addresses: ['::ffff:c000:201'] }], { candidate });
    assert.equal(dotted.error, '');
    assert.equal(dotted.stderr, '');
    assert.match(dotted.output, /ip6 saddr ::ffff:(?:192\.0\.2\.1|c000:201) jump/);
    assert.deepEqual(dotted, hex);
  }
});

test('WAN2 quotas resume on a verified reconnection without a policy rewrite', () => {
  const rules = [{ ...row, outlet: 'wan2' }];
  const online = render(rules);
  assert.match(online.output, /pppoe-wan2.*jump r3g_cl_check_0/);
  cleanupOnly(render(rules, { interfaces: [lan, wan, wan6] }));
  assert.deepEqual(render(rules), online);
});

test('a verified outlet keeps time conditions and persisted legacy protocol limits', () => {
  const legacy = { ...row, outlet:'wan2', tcp_limit: undefined, udp_limit: undefined, protocol: 'tcp', limit: 10,
    schedule: { mode: 'period', start: '2024-01-01T01:00', end: '2024-01-01T02:00' } };
  const result = render([legacy]);
  assert.deepEqual(chain(result.output, 'r3g_cl_rules'), [
    rule(4, ['pppoe-wan2'], 'tcp', 0, undefined, 'meta time >= 1704070800 meta time < 1704074400 '),
  ]);
  assert.match(result.output, /ct count 10/);
  assert.match(render([legacy], { candidate: true }).error, /invalid legacy connection limit/);
});

const ipv6 = { ...row, source_type: 'ipv6', addresses: ['2001:0DB8:0001::ABCD/64'], outlet: 'wan', udp_limit: 0 };
const ipv6Groups = '/etc/r3g-ui/ipv6-groups.json', stagedGroups = '/tmp/r3g-ui/ipv6-groups.candidate';
const groups = (...addresses) => ({ groups: [{ name: 'local', addresses }] });

test('IPv6 formats and masks a direct CIDR and emits a counter keyed by the source address', () => {
  const result = render([ipv6], { candidate: true });
  assert.equal(result.error, '');
  assert.deepEqual(chain(result.output, 'r3g_cl_rules'), [
    rule(6, ['pppoe-wan', 'wan6.2'], 'tcp', 0, 'ip6 saddr 2001:db8:1::/64'),
  ]);
  assert.deepEqual(chain(result.output, 'r3g_cl_forward').slice(1), [guard(6, ['br-lan'], ['pppoe-wan', 'wan6.2'])]);
  assert.match(result.output, /set r3g_cl_0 \{ type ipv6_addr; flags dynamic; size 1024; \}/);
  assert.deepEqual(chain(result.output, 'r3g_cl_check_0'), ['add @r3g_cl_0 { ip6 saddr ct count 12 } return', 'counter drop']);
});

test('IPv6 direct and group terms produce one jump, with overlapping and adjacent intervals merged', () => {
  const result = render([{ ...ipv6, addresses: ['2001:db8::107/124'], group: 'local', tcp_limit: 0, udp_limit: 8 }], {
    files: { [ipv6Groups]: groups('2001:db8::ff-2001:db8::103', '2001:db8::110', '2001:db8::100',
      '2001:db8:2::/127', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff') },
  });
  assert.equal(result.error, '');
  assert.deepEqual(chain(result.output, 'r3g_cl_rules'), [rule(6, ['pppoe-wan', 'wan6.2'], 'udp', 1,
    'ip6 saddr { 2001:db8::ff-2001:db8::110, 2001:db8:2::/127, ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff }')]);
});

test('IPv6 group candidate takes precedence; IPv4 and MAC groups cannot satisfy an IPv6 reference', () => {
  const rules = [{ ...ipv6, addresses: [], group: 'local' }];
  const files = { [ipv6Groups]: groups('2001:db8::1'), [stagedGroups]: groups('2001:db8::2/128'),
    '/etc/r3g-ui/nat-policies.json': groups('192.168.1.1'), '/etc/r3g-ui/mac-groups.json': groups('02:00:00:00:00:01') };
  for (const [ipv6Candidate, host] of [[false, '2001:db8::1'], [true, '2001:db8::2']]) {
    const result = render(rules, { ipv6Candidate, files });
    assert.equal(result.error, '');
    assert.deepEqual(chain(result.output, 'r3g_cl_rules'), [rule(6, ['pppoe-wan', 'wan6.2'], 'tcp', 0, `ip6 saddr ${host}`)]);
  }
  const { [ipv6Groups]: ignored, ...otherFiles } = files;
  assert.match(render(rules, { candidate: true, files: otherFiles }).error, /candidate validation failed: invalid policy file/);
  assert.match(render(rules, { ipv6Candidate: true, files: { ...files, [stagedGroups]: groups() } }).error,
    /candidate validation failed: unknown or empty source group/);
  assert.match(render(rules, { ipv6Candidate: true, files: { ...files, [stagedGroups]: groups('2001:db8::2-2001:db8::1') } }).error,
    /candidate validation failed: reversed IPv6 range/);
});

test('IPv6 wildcard retains a family guard; IPv4 and MAC lists retain multiple addresses', () => {
  const result = render([{ ...ipv6, addresses: ['2001:db8::1/0'] },
    { ...row, name: 'multi IPv4', source_type: 'ipv4', addresses: ['192.168.1.1', '192.168.1.3'], udp_limit: 0 },
    { ...row, name: 'multi MAC', addresses: [row.addresses[0], '02:00:00:00:00:02'], udp_limit: 0 }]);
  assert.equal(result.error, '');
  assert.match(result.output, /meta nfproto ipv6 oifname \{ "pppoe-wan", "wan6.2" \} meta l4proto tcp jump r3g_cl_check_0/);
  assert.match(result.output, /ip saddr \{ 192\.168\.1\.1, 192\.168\.1\.3 \} jump r3g_cl_check_2/);
  assert.match(result.output, /ether saddr \{ 02:AA:BB:CC:DD:EE, 02:00:00:00:00:02 \} jump r3g_cl_check_4/);
});

test('IPv6 candidate rejects malformed or multiple direct selectors even when inactive', () => {
  for (const addresses of [[], ['2001:db8::1', '2001:db8::2'], ['2001:db8::1-2001:db8::2'],
    ['2001:::1'], ['fe80::1%br-lan'], ['192.0.2.1'], ['2001:db8::1/129'], ['2001:db8::1/064'],
    ['2001:db8::1\0'], ['2001:db8::1\n'], ['2001:db8::1/64/'], [5], [null]])
    assert.match(render([{ ...ipv6, addresses, enabled: false, tcp_limit: 0 }], { candidate: true }).error,
      /candidate validation failed: (?:invalid|missing source)/, JSON.stringify(addresses));
});

test('IPv6 WAN2 uses only the verified live IPv6 binding, including Ethernet before IPv4 is up', () => {
  for (const [proto, dev, parentDevice] of [['pppoe', 'pppoe-wan2', '@wan2'], ['dhcp', 'eth0.3', 'eth0.3']]) {
    const config = { ...config2, proto, ipv6: '1' };
    const config6 = { '.type': 'interface', device: parentDevice, proto: 'dhcpv6', r3g_uplink: 'wan2', disabled: '0' };
    const child = { interface: 'wan2v6', up: true, device: dev, l3_device: dev, proto: 'dhcpv6' };
    const carrier = proto === 'pppoe' ? [{ ...wan2, proto }] : [];
    const opts = { config, config6, interfaces: [lan, wan6, ...carrier, child], wanZone: ['wan', 'wan6', 'wan2', 'wan2v6'] };
    const result = render([{ ...ipv6, outlet: 'wan2' }], opts);
    assert.equal(result.error, '');
    assert.deepEqual(chain(result.output, 'r3g_cl_rules'), [rule(6, [dev], 'tcp', 0, 'ip6 saddr 2001:db8:1::/64')]);
    assert.deepEqual(chain(result.output, 'r3g_cl_forward').slice(1), [guard(6, ['br-lan'], [dev])]);
    const all = render([{ ...ipv6, outlet: 'all' }], opts);
    assert.deepEqual(chain(all.output, 'r3g_cl_rules'), [rule(6, ['wan6.2', dev], 'tcp', 0, 'ip6 saddr 2001:db8:1::/64')]);
    cleanupOnly(render([{ ...ipv6, outlet: 'wan2' }], { ...opts, config6: { ...config6, disabled: '1' } }));
    cleanupOnly(render([{ ...ipv6, outlet: 'wan2' }], { ...opts, extraZone: { ...guest, family: 'ipv6', device: [dev] } }));
  }
});

const nativeOnly = { skip: process.platform !== 'linux' || process.env.R3G_CL_NATIVE_NFT !== '1' };
function checkNativeNft(args, options = {}) {
  const checked = spawnSync('unshare', ['-n', '--', 'nft', '-c', ...args], {
    ...options, encoding: 'utf8', timeout: 15000,
  });
  assert.ifError(checked.error);
  assert.equal(checked.status, 0, checked.stderr);
}

test('native nftables accepts the production IPv4, IPv6 and MAC capability probe', nativeOnly, () => {
  const source = readFileSync(new URL('../package/r3g-ui/src/connection_limits.inc', import.meta.url), 'utf8');
  const probe = source.match(/probe\[\] = \{"\/usr\/sbin\/nft", "-c",\s*((?:"(?:[^"\\]|\\.)*"\s*)+), NULL\}/)?.[1];
  assert.ok(probe, 'missing the capability probe command');
  const command = Array.from(probe.matchAll(/"(?:[^"\\]|\\.)*"/g), ([literal]) => JSON.parse(literal)).join('');
  assert.match(command, /ip6 saddr ct count 1/);
  checkNativeNft([command]);
});

test('native nftables accepts rendered IPv6 ct count and interval operands', nativeOnly, () => {
  const result = render([{ ...ipv6, addresses: ['2001:db8::107/124'], group: 'local', udp_limit: 8 }], {
    candidate: true,
    files: { [ipv6Groups]: groups('2001:db8::ff-2001:db8::103', '2001:db8::110', '2001:db8:2::/127', '2001:db8:3::1') },
  });
  assert.equal(result.error, '');
  assert.match(result.output, /ip6 saddr \{ 2001:db8::ff-2001:db8::110, 2001:db8:2::\/127, 2001:db8:3::1 \}/);
  assert.match(result.output, /add @r3g_cl_0 \{ ip6 saddr ct count 12 \}/);
  assert.match(result.output, /add @r3g_cl_1 \{ ip6 saddr ct count 8 \}/);
  checkNativeNft(['-f', '-'], { input: `table inet fw4\nflush table inet fw4\n${result.output}` });
});
