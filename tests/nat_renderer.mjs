// SPDX-License-Identifier: GPL-2.0-only
// Run with Node and a local upstream ucode WASM loader (with ucode.wasm beside it):
// node tests/nat_renderer.mjs /path/to/ucode.js
// Fixtures and renderer I/O stay in the interpreter's in-memory filesystem.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { test } from 'node:test';

assert.equal(process.argv.length, 3, 'Usage: node tests/nat_renderer.mjs /path/to/ucode.js');
const { default: loadUcode } = await import(pathToFileURL(resolve(process.argv[2])).href);
const w = await loadUcode({ printErr: () => {} });
console.log(`ucode WASM: ${w.UTF8ToString(w._ucode_version())}`);
const fixtureDir = '/fixtures';
const candidate = '/tmp/r3g-ui/nat-policies.candidate';
const persistent = '/etc/r3g-ui/nat-policies.json';
for (const dir of ['fixtures', 'tmp/r3g-ui', 'etc/r3g-ui'])
  w.FS_createPath('/', dir, true, true);

const files = new Set();
function remove(path) {
  if (files.delete(path)) w.FS_unlink(path);
}

function write(path, data) {
  remove(path);
  const i = path.lastIndexOf('/');
  w.FS_createDataFile(path.slice(0, i), path.slice(i + 1), Buffer.from(data), true, true);
  files.add(path);
}

write(`${fixtureDir}/r3g-nat.uc`, readFileSync(new URL(
  '../package/r3g-ui/files/usr/share/firewall4/templates/r3g-nat.uc', import.meta.url)));
const patch = readFileSync(new URL('../patches/firewall4/900-r3g-nat.patch', import.meta.url), 'utf8');
const inlets = patch.match(/^\+\+\+ b\/root\/usr\/share\/firewall4\/templates\/wan-inlets\.uc\r?\n@@[^\n]*\n((?:\+[^\n]*\n?)+)/m);
assert.ok(inlets, 'The firewall patch must supply the WAN2 device checks.');
write(`${fixtureDir}/wan-inlets.uc`, inlets[1].replace(/^\+/gm, ''));

const ip = (addr, bits = 24) => ({ family: 4, addr, bits });
const net = (device, ...ipaddrs) => ({ up: true, device, ipaddrs });
const networks = { lan: net('br-lan', ip('192.168.1.1')), wan: net('pppoe-wan'), r3g_lan2: net('br-lan2') };
const zone = (name, logical, ...devices_pos) => ({
  name, network: logical.map(device => ({ device, invert: false })),
  match_rules: [{ family: 0, devices_pos, devices_neg: null, devices_neg_wildcard: null,
    subnets_pos: [], subnets_neg: [], subnets_masked: [] }],
});
const zones = [zone('lan', ['lan'], 'br-lan'), zone('wan', ['wan'], 'pppoe-wan')];
const document = (...rules) => ({ groups: [], rules });
const dnat = {
  name: 'forward', enabled: true, action: 'dnat', ingress: 'wan', egress: '', source: [],
  destination: ['203.0.113.9/32'], source_group: '', destination_group: '',
  source_invert: false, destination_invert: false, translation: '192.168.1.100',
};
const filter = { ...dnat, name: 'exempt', action: 'filter', ingress: '', egress: 'wan', destination: [], translation: '' };
const snat = { ...filter, name: 'translate', action: 'snat', ingress: 'r3g_lan2', translation: '198.51.100.10' };
const dnat2 = { ...dnat, name: 'forward2', ingress: 'wan2', translation: '192.168.1.101' };
const dual = {
  live: { lan: networks.lan, wan: networks.wan, wan2: net('eth0.3', ip('198.51.100.9')) },
  firewallZones: [zones[0], zone('wan', ['wan', 'wan2'], 'pppoe-wan', 'eth0.3')],
  // wan-inlets.uc publishes the verified live device only when it is usable.
  secondary: { managed: true, device: 'eth0.3', address: '198.51.100.9' },
};
const noRules = /\b(?:dnat|snat) ip to|Admit managed DNAT|meta nfproto ipv4 .* accept/;

function render({ saved, staged, useCandidate = false, live = networks, firewallZones = zones,
  removeAfterTable = false, secondary = null, wan2Config = null } = {}) {
  for (const [path, value] of [[persistent, saved], [candidate, staged]]) {
    remove(path);
    if (value !== undefined)
      write(path, typeof value === 'string' || Buffer.isBuffer(value) ? value : JSON.stringify(value));
  }
  write(`${fixtureDir}/driver.uc`, `{%
    let networks = json(${JSON.stringify(JSON.stringify(live))});
    let zones = json(${JSON.stringify(JSON.stringify(firewallZones))});
    let fw4 = { state: { networks }, zones: () => zones, r3g_wan2: json(${JSON.stringify(JSON.stringify(secondary))}) };
    let cfg = json(${JSON.stringify(JSON.stringify(wan2Config))});
    if (cfg) {
      fw4.cursor = { get_all: (pkg, name) => pkg == 'network' && name == 'wan2' ? cfg : null };
      fw4.set = items => join(', ', items);
      fw4.r3g_wan2_maps = [];
      include('${fixtureDir}/wan-inlets.uc', { fw4 });
    }
    let path = '${fixtureDir}/r3g-nat.uc';
    include(path, { fw4, mode: 'cleanup' });
    include(path, { fw4, mode: 'table' });
    ${removeAfterTable ? `require('fs').unlink('${candidate}');` : ''}
    include(path, { fw4, mode: 'input' });
    include(path, { fw4, mode: 'forward-guard' });
    for (let zone in zones)
      include(path, { fw4, mode: 'forward', zone });
    include(path, { fw4, mode: 'dstnat' });
    include(path, { fw4, mode: 'srcnat' });
  %}`);
  w._ucode_reset();
  w.flushTty(true);
  w.stderrText = '';
  const src = `global.getenv = key => key == 'R3G_NAT_CANDIDATE' && ${useCandidate} ? '1' : null;
    try { print({ output: render('${fixtureDir}/driver.uc'), error: '' }); }
    catch (e) { print({ output: '', error: e.message }); }`;
  const size = Buffer.byteLength(src) + 1;
  const ptr = w._malloc(size);
  try {
    w.stringToUTF8(src, ptr, size);
    w._ucode_run(ptr);
    w.flushTty(false);
    assert.equal(w.UTF8ToString(w._ucode_get_error()), '');
    return { ...JSON.parse(w.UTF8ToString(w._ucode_get_output())), stderr: w.stderrText };
  } finally {
    w._free(ptr);
    if (removeAfterTable) files.delete(candidate);
  }
}

test('ordered NAT actions and the first matching DNAT scope', () => {
  const first = { ...dnat, source: ['10.0.0.2', '10.0.0.1'], source_invert: true };
  const second = { ...dnat, name: 'second', translation: '192.168.1.101' };
  const { error, output, stderr } = render({ saved: document(first, filter, second, snat) });
  assert.equal(error, '');
  assert.equal(stderr, '');
  assert.match(output, /set r3g_nat_0_src \{\s+type ipv4_addr\s+flags interval\s+elements = \{ 10\.0\.0\.1, 10\.0\.0\.2 \}/);
  assert.match(output, /ct status ! dnat drop/);
  assert.match(output, /ct original ip saddr != @r3g_nat_0_src ct original ip daddr 203\.0\.113\.9 ct direction original ct state \{ new, established \} iifname "pppoe-wan" oifname "br-lan" ip daddr 192\.168\.1\.100 return/);
  assert.match(output, /ct direction reply ct state established iifname "br-lan" oifname "pppoe-wan" ip saddr 192\.168\.1\.100 return/);
  assert.match(output, /ct original ip saddr != @r3g_nat_0_src ct original ip daddr 203\.0\.113\.9 drop\s+ct mark & 0xa0000000 == 0x80000000 ct original ip daddr 203\.0\.113\.9 .*192\.168\.1\.101 return/);
  assert.match(output, /ct mark & 0x80000000 != 0 drop comment "!r3g: Block managed DNAT to the router"/);
  assert.match(output, /ct mark & 0x80000000 != 0 jump r3g_dnat_guard/);
  assert.equal((output.match(/ct direction original ct state new .* accept comment "!r3g: Admit managed DNAT"/g) || []).length, 2);
  assert.match(output, /ct mark set ct mark & 0x5fffffff \| 0x80000000 dnat ip to 192\.168\.1\.100\s+.*dnat ip to 192\.168\.1\.101/);
  assert.match(output, /meta nfproto ipv4 oifname "pppoe-wan" accept\s+meta nfproto ipv4 iifname "br-lan2" oifname "pppoe-wan" snat ip to 198\.51\.100\.10/);
});

test('reload removes all interval sets before replacing shortened, reordered or absent policies', () => {
  assert.match(patch, / flush table inet fw4\r?\n[^@]*include\(r3g_template, \{ fw4, mode: 'cleanup' \}\)[^@]*\n table inet fw4 \{/);
  const cleanup = Array.from({ length: 16 }, (_, i) => ['src', 'dst'].map(side =>
    `destroy set inet fw4 r3g_nat_${i}_${side}`)).flat();
  const first = { ...dnat, source: ['10.0.0.1', '10.0.0.3', '10.0.0.5'], destination: ['203.0.113.9', '203.0.113.11'] };
  const second = { ...snat, source: ['192.0.2.1', '192.0.2.3'] };
  const shorter = { ...first, source: first.source.slice(0, 2), destination: first.destination.slice(0, 1) };
  for (const [saved, expected] of [
    [document(first, second), [['0_src', first.source], ['0_dst', first.destination], ['1_src', second.source]]],
    [document(shorter, second), [['0_src', shorter.source], ['1_src', second.source]]],
    [document(second, shorter), [['0_src', second.source], ['1_src', shorter.source]]],
    [document(second), [['0_src', second.source]]],
    [document(), []], [undefined, []],
  ]) {
    const { error, output, stderr } = render({ saved });
    assert.equal(error, '');
    assert.equal(stderr, '');
    assert.deepEqual(output.trim().split('\n').slice(0, cleanup.length), cleanup);
    const sets = [...output.matchAll(/set r3g_nat_(\d+_(?:src|dst)) \{\s+type ipv4_addr\s+flags interval\s+elements = \{ ([^}]+) \}/g)];
    assert.deepEqual(sets.map(([, slot, members]) => [slot, members.split(', ')]), expected);
    assert.deepEqual(new Set(output.match(/@r3g_nat_\w+/g)), new Set(expected.map(([slot]) => `@r3g_nat_${slot}`)));
  }
});

test('overlapping DNAT scopes bind the original uplink to both directions, including the first-match drop', () => {
  for (const rules of [[dnat, dnat2], [dnat2, dnat]]) {
    const { error, stderr, output } = render({ ...dual, saved: document(...rules) });
    assert.equal(error, '');
    assert.equal(stderr, '');
    for (const [device, mark, host] of [['pppoe-wan', '0x80000000', dnat.translation], ['eth0.3', '0xa0000000', dnat2.translation]]) {
      const scope = `ct mark & 0xa0000000 == ${mark} ct original ip daddr 203.0.113.9`;
      assert.ok(output.includes(`iifname "${device}" ip daddr 203.0.113.9 ct mark set ct mark & 0x5fffffff | ${mark} dnat ip to ${host}`));
      assert.ok(output.includes(`${scope} ct direction original ct state { new, established } iifname "${device}" oifname "br-lan" ip daddr ${host} return`));
      assert.ok(output.includes(`${scope} ct direction reply ct state established iifname "br-lan" oifname "${device}" ip saddr ${host} return`));
      assert.ok(output.includes(`${scope} drop`));
      assert.ok(output.includes(`${scope} ct direction original ct state new iifname "${device}" oifname "br-lan" ip daddr ${host} accept`));
    }
    assert.equal(output.match(/Admit managed DNAT/g).length, 2);
  }
});

test('WAN2 remains usable with primary down and exact SNAT and exemption devices', () => {
  const saved = document(dnat, dnat2, { ...snat, ingress: 'lan', egress: 'wan2' }, { ...filter, ingress: 'wan2', egress: 'lan' });
  const { error, stderr, output } = render({ ...dual, live: { ...dual.live, wan: null }, saved });
  assert.equal(error, '');
  assert.match(stderr, /rule 1 is inactive: .*ingress wan\n/);
  assert.doesNotMatch(output, /pppoe-wan|192\.168\.1\.100/);
  assert.match(output, /iifname "eth0\.3" .*dnat ip to 192\.168\.1\.101/);
  assert.match(output, /iifname "br-lan" oifname "eth0\.3" snat ip to 198\.51\.100\.10/);
  assert.match(output, /iifname "eth0\.3" oifname "br-lan" accept/);
});

test('the patched WAN inlet check publishes the device for custom NAT only on a managed, live line', () => {
  for (const proto of ['dhcp', 'static', 'pppoe']) {
    const device = proto === 'pppoe' ? 'pppoe-wan2' : 'eth0.3';
    const live = { ...dual.live, wan2: { ...dual.live.wan2, device, physdev: 'eth0.3' } };
    const firewallZones = [zones[0], zone('wan', ['wan', 'wan2'], 'pppoe-wan', device)];
    for (const managed of ['1', '0']) {
      const wan2Config = { '.type': 'interface', r3g_wan2: managed, proto, device: 'eth0.3' };
      const { error, stderr, output } = render({ live, firewallZones, wan2Config, saved: document(dnat2) });
      assert.equal(error, '');
      if (managed === '1') {
        assert.equal(stderr, '');
        assert.ok(output.includes(`iifname "${device}" ip daddr 203.0.113.9 ct mark set`));
      } else {
        assert.match(stderr, /inactive: .*ingress wan2/);
        assert.doesNotMatch(output, noRules);
      }
    }
  }
});

test('missing, stale, unsafe or shared WAN2 never widens ingress or egress to a wildcard', () => {
  const saved = document(dnat2, { ...snat, ingress: 'wan2' }, { ...filter, ingress: 'lan', egress: 'wan2' });
  for (const options of [
    { secondary: null }, { secondary: { managed: true } }, { secondary: { device: 'pppoe-wan2' } },
    { live: { ...dual.live, wan2: null } }, { live: { ...dual.live, wan2: { ...dual.live.wan2, up: false } } },
    { live: { ...dual.live, wan: net('eth0.3') } }, { live: { ...dual.live, wan2: net('eth*') }, secondary: { device: 'eth*' } },
  ]) {
    const { error, stderr, output } = render({ ...dual, ...options, saved });
    assert.equal(error, '');
    assert.equal(stderr.match(/is inactive/g).length, 3);
    assert.doesNotMatch(output, noRules);
    assert.match(output, /ct status ! dnat drop\s+drop\s+\}/);
  }
});

test('empty and absent policies retain the marked-connection guard', () => {
  for (const saved of [undefined, document()]) {
    const { error, output, stderr } = render({ saved });
    assert.equal(error, '');
    assert.equal(stderr, '');
    assert.match(output, /chain r3g_dnat_guard \{\s+meta nfproto != ipv4 drop\s+ct status ! dnat drop\s+drop\s+\}/);
    assert.doesNotMatch(output, noRules);
  }
});

test('the selected candidate is required and all hooks use a single snapshot', () => {
  assert.match(render({ saved: document(dnat), useCandidate: true }).error, /candidate validation failed/);
  const result = render({ saved: 'invalid', staged: document(dnat), useCandidate: true, removeAfterTable: true });
  assert.equal(result.error, '');
  assert.equal(result.stderr, '');
  assert.match(result.output, /dnat ip to 192\.168\.1\.100/);
  assert.match(render({ saved: document(dnat), staged: 'invalid' }).output, /dnat ip to 192\.168\.1\.100/);
});

for (const [label, malformed] of Object.entries({
  'empty file': '',
  'oversize file': JSON.stringify(document()) + ' '.repeat(16384),
  'missing field': '{"rules":[]}',
  'extra field': '{"groups":[],"rules":[],"extra":false}',
  'trailing comma': '{"groups":[],"rules":[],}',
  'comment': '{"groups":/* comment */[],"rules":[]}',
  'single quotes': "{'groups':[],'rules':[]}",
  'trailing document': '{"groups":[],"rules":[]}{}',
  'trailing non-JSON whitespace': '{"groups":[],"rules":[]}\v',
  'duplicate key': '{"groups":[],"rules":[],"rules":[]}',
  'escaped duplicate key': String.raw`{"groups":[{"name":"a","addresses":[],"addr\u0065sses":[]}],"rules":[]}`,
  'escaped NUL': String.raw`{"groups":[{"name":"\u0000","addresses":[]}],"rules":[]}`,
  'raw NUL': '{"groups":[{"name":"\0","addresses":[]}],"rules":[]}',
  'unpaired surrogate': String.raw`{"groups":[{"name":"\ud83d\u0041","addresses":[]}],"rules":[]}`,
  'malformed UTF-8': Buffer.concat([Buffer.from('{"groups":[{"name":"'), Buffer.from([0xed, 0xa0, 0x80]), Buffer.from('","addresses":[]}],"rules":[]}')]),
  'missing group': document({ ...dnat, source_group: 'missing' }),
  'DNAT wildcard ingress': document({ ...dnat2, ingress: '' }),
  'DNAT on LAN': document({ ...dnat2, ingress: 'lan' }),
  'DNAT with explicit egress': document({ ...dnat2, egress: 'wan' }),
  'unknown external interface': document({ ...snat, ingress: 'wan3' }),
  'empty inverted selector': document({ ...dnat, source_invert: true }),
  'inverted DNAT destination': document({ ...dnat, destination_invert: true }),
  'DNAT destination covers all IPv4': { groups: [{ name: 'rest', addresses: ['128.0.0.0/1'] }], rules: [
    { ...dnat, destination: ['0.0.0.0/1'], destination_group: 'rest' },
  ] },
  'DNAT destination combines a range and CIDR to cover all IPv4': {
    groups: [{ name: 'rest', addresses: ['128.0.0.0-255.255.255.255'] }],
    rules: [{ ...dnat, destination: ['0.0.0.0/1'], destination_group: 'rest' }],
  },
  'reversed group range': { groups: [{ name: 'group', addresses: ['192.0.2.99-192.0.2.9'] }], rules: [] },
  'range in a rule address list': document({ ...dnat, source: ['192.0.2.9-192.0.2.99'] }),
  'DNAT explicit /0': document({ ...dnat, destination: ['192.0.2.1/0'] }),
  'noncanonical prefix': document({ ...dnat, destination: ['192.0.2.1/08'] }),
  'wrong enabled type': document({ ...dnat, enabled: 'true' }),
  'invalid disabled row': document({ ...dnat, enabled: false, translation: '127.0.0.1' }),
})) test(`reject ${label} in candidate and omit the invalid persistent policy`, () => {
  const invalidCandidate = render({ saved: document(dnat), staged: malformed, useCandidate: true });
  assert.match(invalidCandidate.error, /^r3g-nat: candidate validation failed:/);
  assert.equal(invalidCandidate.output, '');
  const invalidSaved = render({ saved: malformed });
  assert.equal(invalidSaved.error, '');
  assert.match(invalidSaved.stderr, /ignoring invalid persistent policy/);
  assert.match(invalidSaved.output, /jump r3g_dnat_guard/);
  assert.doesNotMatch(invalidSaved.output, noRules);
});

for (const rule of [filter, snat, dnat]) for (const side of ['source', 'destination'])
  test(`${rule.action}: an empty ${side} group alone never becomes a wildcard`, () => {
    const groups = [{ name: 'empty', addresses: [] }];
    const row = { ...rule, [side]: [], [`${side}_group`]: 'empty' };
    const saved = { groups, rules: [row, { ...filter, name: 'intentional wildcard' }] };
    const result = render({ saved });
    assert.equal(result.error, '');
    assert.match(result.stderr, /enabled rule 1 is inactive: empty address group/);
    assert.equal(result.output, render({ saved: document(filter) }).output);
    for (const enabled of [true, false]) {
      const staged = { groups, rules: [{ ...row, enabled }] };
      const rejected = render({ staged, useCandidate: true });
      assert.match(rejected.error, /candidate validation failed: empty address group/);
      assert.equal(rejected.output, '');
    }
    const direct = { ...rule, [side]: ['192.0.2.7'] };
    const staged = { groups, rules: [{ ...row, [side]: direct[side] }] };
    const accepted = render({ staged, useCandidate: true });
    assert.equal(accepted.error, '');
    assert.equal(accepted.stderr, '');
    assert.equal(accepted.output, render({ saved: document(direct) }).output);
    assert.ok(accepted.output.includes(`ip ${side === 'source' ? 'saddr' : 'daddr'} 192.0.2.7`));
  });

test('canonicalize CIDRs and invert the union of the list and its Unicode-named group', () => {
  const group = '组😀';
  const saved = JSON.stringify({ groups: [{ name: group, addresses: ['192.0.2.1/25', '198.51.100.8'] }],
    rules: [{ ...filter, source: ['192.0.2.19/24', '198.51.100.9'], source_group: group, source_invert: true }],
  }).replace('"groups"', String.raw`"gr\u006fups"`).replace('😀', String.raw`\ud83d\ude00`);
  const result = render({ saved });
  assert.equal(result.error, '');
  assert.equal(result.stderr, '');
  assert.match(result.output, /elements = \{ 192\.0\.2\.0\/24, 198\.51\.100\.8, 198\.51\.100\.9 \}/);
  assert.match(result.output, /ip saddr != @r3g_nat_0_src accept/);
});

test('merge overlapping IPv4 ranges and CIDRs before emitting interval sets', () => {
  const saved = {
    groups: [{ name: 'range', addresses: ['192.0.2.9-192.0.2.99', '198.51.100.8-198.51.100.8'] }],
    rules: [{ ...dnat, source_group: 'range', source: ['192.0.2.64/26'] }],
  };
  const result = render({ saved });
  assert.equal(result.error, '');
  assert.equal(result.stderr, '');
  assert.match(result.output, /elements = \{ 192\.0\.2\.9-192\.0\.2\.127, 198\.51\.100\.8 \}/);
  assert.match(result.output, /ct original ip saddr @r3g_nat_0_src .*ct direction original/);
  assert.match(result.output, /ip saddr @r3g_nat_0_src .*dnat ip to 192\.168\.1\.100/);
});

for (const [label, options, reason] of [
  ['LAN down', { live: { ...networks, lan: { ...networks.lan, up: false } } }, /egress lan/],
  ['WAN shared', { live: { ...networks, r3g_lan2: net('pppoe-wan') } }, /ingress wan/],
  ['WAN2 without its own zone membership', { ...dual, staged: document(dnat2), firewallZones: zones }, /distinct, unambiguous IPv4 firewall zones/],
  ['unsafe device', { live: { ...networks, wan: net('ppp*') } }, /ingress wan/],
  ['ambiguous LAN subnet', { live: { ...networks, lan: net('br-lan', ip('192.168.1.1'), ip('192.168.2.1')) } }, /primary LAN IPv4 subnet/],
  ['wildcard zone also claims WAN', { firewallZones: [...zones, zone('other', [], 'ppp*')] }, /distinct, unambiguous IPv4 firewall zones/],
  ['shared WAN and LAN zone', { firewallZones: [zone('lan', ['lan', 'wan'], 'br-lan', 'pppoe-wan')] }, /distinct, unambiguous IPv4 firewall zones/],
  ['router owns the address', { live: { ...networks, other: net('eth1', ip('192.168.1.100')) } }, /router IPv4 address/],
  ['outside the live LAN', { staged: document({ ...dnat, translation: '192.168.1.255' }) }, /usable live primary LAN host range/],
  ['inverted selector covers IPv4', { staged: document({ ...dnat, source: ['255.255.255.255/0'], source_invert: true }) }, /excludes all IPv4 addresses/],
  ['SNAT ingress down', { staged: document(snat), live: { ...networks, r3g_lan2: null } }, /ingress r3g_lan2/],
  ['exemption egress down', { staged: document(filter), live: { ...networks, wan: null } }, /egress wan/],
]) test(`report an inactive enabled row: ${label}`, () => {
  const result = render({ staged: document(dnat), useCandidate: true, ...options });
  assert.equal(result.error, '');
  assert.match(result.stderr, /r3g-nat: enabled rule 1 is inactive:/);
  assert.match(result.stderr, reason);
  assert.equal(result.stderr.trim().split('\n').length, 1);
  assert.doesNotMatch(result.output, noRules);
});

test('disabled rows are silent and warnings use the row position in the saved policy', () => {
  const result = render({ saved: document({ ...dnat, enabled: false },
    { ...filter, source: ['0.0.0.0/1', '128.0.0.0/1'], source_invert: true },
    { ...snat, source: ['255.255.255.255/0'] }) });
  assert.equal(result.error, '');
  assert.equal(result.stderr.trim(), 'r3g-nat: enabled rule 2 is inactive: an inverted selector excludes all IPv4 addresses');
  assert.doesNotMatch(result.output, /dnat ip to|Admit managed DNAT|ip saddr/);
  assert.match(result.output, /oifname "pppoe-wan" snat ip to 198\.51\.100\.10/);
});
