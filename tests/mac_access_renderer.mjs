// SPDX-License-Identifier: GPL-2.0-only
// node tests/mac_access_renderer.mjs /path/to/ucode.js (with ucode.wasm beside it)
// Both production templates run in the interpreter's in-memory filesystem.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

assert.equal(process.argv.length, 3, 'Supply the local ucode WASM loader path');
const { default: load } = await import(pathToFileURL(resolve(process.argv[2])).href);
process.env.TZ = 'UTC';
const w = await load({ printErr: () => {} });
console.log(`ucode WASM: ${w.UTF8ToString(w._ucode_version())}`);
for (const dir of ['fixtures', 'tmp/r3g-ui', 'etc/r3g-ui']) w.FS_createPath('/', dir, true, true);
const files = new Set();
function write(path, value) {
  if (files.delete(path)) w.FS_unlink(path);
  if (value === undefined) return;
  const bytes = typeof value === 'string' || Buffer.isBuffer(value) ? value : JSON.stringify(value);
  const slash = path.lastIndexOf('/');
  w.FS_createDataFile(path.slice(0, slash), path.slice(slash + 1), Buffer.from(bytes), true, true);
  files.add(path);
}
for (const template of ['r3g-mac-access.uc', 'r3g-schedule.uc'])
  write(`/fixtures/${template}`, readFileSync(new URL(
    `../package/r3g-ui/files/usr/share/firewall4/templates/${template}`, import.meta.url)));

const candidate = '/tmp/r3g-ui/mac-access.candidate';
const file = '/etc/r3g-ui/mac-access.json';
const net = device => ({ up: true, device });
const live = { lan: net('br-lan'), wan: net('pppoe-wan'), wan6: net('pppoe-wan') };
const zone = (name, logical, ...devices_pos) => ({ name,
  network: logical.map(device => ({ device, invert: false })),
  match_rules: [{ family: 0, devices_pos, devices_neg: [], devices_neg_wildcard: [],
    subnets_pos: [], subnets_neg: [], subnets_masked: [] }] });
const zones = [zone('lan', ['lan', 'r3g_lan2'], 'br-lan', 'br-lan2'),
  zone('wan', ['wan', 'wan6'], 'pppoe-wan', 'wan6.2')];
const dual = { ...live, wan6: net('wan6.2'), wan2: net('pppoe-wan2') };
const dualZones = [zones[0], zone('wan', ['wan', 'wan6', 'wan2'], 'pppoe-wan', 'wan6.2', 'pppoe-wan2')];
const row = { name: '工作日', terminal: 'Laptop', mac: '02:AA:BB:CC:DD:EE', enabled: true,
  schedule: { mode: 'group', name: '' } };
const doc = (...rules) => ({ rules });
const encode = o => `json(${JSON.stringify(JSON.stringify(o))})`;

function render({ saved, staged, useCandidate = false, networks = live, firewall = zones, groups,
  verifiedWAN2, managedWAN2 = true, unsafe = false, remove = false } = {}) {
  write(file, saved);
  write(candidate, staged);
  write('/etc/r3g-ui/time-groups.json', groups);
  write('/fixtures/driver.uc', `{%
    let networks = ${encode(networks)}, zones = ${encode(firewall)}, fs = require('fs');
    let fw4 = { state: { networks }, zones: () => zones,
      r3g_wan2: ${encode(verifiedWAN2 ? { device: verifiedWAN2, managed: managedWAN2 } : null)} };
    for (let f in ['${file}', '${candidate}'])
      if (fs.lstat(f)) fs.chmod(f, ${unsafe ? 420 : 384});
    include('/fixtures/r3g-schedule.uc', { fw4, time: () => 1704067200 });
    include('/fixtures/r3g-mac-access.uc', { fw4, mode: 'init' });
    print(fw4.r3g_mac_access_enabled ? 'ON\\n' : 'OFF\\n');
    ${remove ? `fs.unlink('${candidate}'); networks.wan.device = 'changed'; zones = [];` : ''}
    include('/fixtures/r3g-mac-access.uc', { fw4, mode: 'forward-guard' });
  %}`);
  w._ucode_reset();
  w.flushTty(true);
  w.stderrText = '';
  const src = `global.getenv = key => key == 'R3G_MAC_ACCESS_CANDIDATE' && ${useCandidate} ? '1' : null;
    try { print({ output: render('/fixtures/driver.uc'), error: '' }); }
    catch (e) { print({ output: '', error: e.message }); }`;
  const size = Buffer.byteLength(src) + 1, ptr = w._malloc(size);
  try {
    w.stringToUTF8(src, ptr, size);
    w._ucode_run(ptr);
    w.flushTty(false);
    assert.equal(w.UTF8ToString(w._ucode_get_error()), '');
    const result = JSON.parse(w.UTF8ToString(w._ucode_get_output()));
    return { ...result, output: result.output.trim(), stderr: w.stderrText };
  } finally {
    w._free(ptr);
    if (remove) files.delete(candidate);
  }
}
const drop = family => `meta nfproto ipv${family} iifname "br-lan" oifname "pppoe-wan" ` +
  `meta iiftype ether ether saddr ${row.mac} counter drop`;
const allDay = `ON\n\t\t${drop(4)}\n\t\t${drop(6)}`;

test('one snapshot across init and forward-guard, dual stack with shared WAN and no metadata emitted', () => {
  const staged = doc({ ...row, name: '甲😀', terminal: '" } accept; #' });
  const result = render({ saved: 'malformed', staged, useCandidate: true, remove: true });
  assert.deepEqual(result, { error: '', stderr: '', output: allDay });
  assert.equal(render({ saved: doc(row), staged: 'bad' }).output, allDay);
});

test('absent, empty, or disabled rules leave flow offload available', () => {
  for (const saved of [undefined, doc(), doc({ ...row, enabled: false }), doc({ ...row, outlet: 'wan2', enabled: false })])
    assert.deepEqual(render({ saved }), { error: '', stderr: '', output: 'OFF' });
});

test('enabled rule with no current conditions still requests offload suppression', () => {
  const saved = doc({ ...row, schedule: { mode: 'group', name: 'missing' } });
  assert.equal(render({ saved }).output, 'ON');
});

test('weekly overnight and named schedules expand to the same bounded drops on both families', () => {
  const hours = { days: ['1', '5'], start: '23:15', end: '02:30' };
  const weekly = render({ saved: doc({ ...row, schedule: { mode: 'weekly', ...hours } }) });
  const group = render({ saved: doc({ ...row, schedule: { mode: 'group', name: 'night' } }),
    groups: { groups: [{ name: 'night', ...hours }] } });
  assert.equal(weekly.error, '');
  assert.equal(weekly.stderr, '');
  assert.deepEqual(weekly, group);
  // The rolling horizon ends at Tuesday 00:00 UTC, clipping the last overnight window.
  const windows = [['01T23:15', '02T02:30'], ['05T23:15', '06T02:30'], ['08T23:15', '09T00:00']];
  const stamp = date => Date.parse(`2024-01-${date}Z`) / 1000;
  const expected = [4, 6].flatMap(family => windows.map(([a, b]) =>
    drop(family).replace('counter', `meta time >= ${stamp(a)} meta time < ${stamp(b)} counter`)));
  assert.deepEqual(weekly.output.split('\n').slice(1).map(s => s.trim()), expected);
});

test('period and all-day rules can independently match one MAC', () => {
  const result = render({ saved: doc(row, { ...row, name: 'holiday',
    schedule: { mode: 'period', start: '2026-04-02T01:00', end: '2026-04-02T01:05' } }) });
  assert.equal(result.error, '');
  assert.equal(result.stderr, '');
  assert.equal(result.output.match(/counter drop/g)?.length, 4);
  const ranges = [...result.output.matchAll(/meta time >= (\d+) meta time < (\d+)/g)];
  assert.equal(ranges.length, 2);
  for (const [, a, b] of ranges) assert.equal(Number(b) - Number(a), 300);
});

test('secondary LAN and distinct WAN6 are included only for verified families', () => {
  const networks = { ...live, r3g_lan2: net('br-lan2'), wan6: net('wan6.2') };
  const result = render({ saved: doc(row), networks });
  assert.match(result.output, /ipv4 iifname \{ "br-lan", "br-lan2" \} oifname "pppoe-wan" meta/);
  assert.match(result.output, /ipv6 iifname \{ "br-lan", "br-lan2" \} oifname \{ "pppoe-wan", "wan6.2" \}/);
  const only6 = render({ saved: doc(row), networks: { ...networks, wan: null } });
  assert.doesNotMatch(only6.output, /ipv4/);
  assert.match(only6.output, /ipv6 .* oifname "wan6.2"/);
  const overlap = zone('guest', [], 'br-*');
  overlap.match_rules[0].family = 6;
  assert.equal(render({ saved: doc(row), firewall: [...zones, overlap] }).output, `ON\n\t\t${drop(4)}`);
});

test('mixed scopes select exact egresses with IPv6 confined to the original WAN pair', () => {
  const rows = ['all', 'wan', 'wan2'].map((outlet, i) => ({ ...row, name: outlet, outlet,
    mac: `02:AA:BB:CC:DD:0${i}` }));
  const scope = { networks: dual, firewall: dualZones, verifiedWAN2: 'pppoe-wan2' };
  const result = render({ ...scope, saved: doc(...rows) });
  const expected = (family, outlets, id) => `meta nfproto ipv${family} iifname "br-lan" oifname ${outlets} ` +
    `meta iiftype ether ether saddr ${rows[id].mac} counter drop`;
  assert.equal(result.error, '');
  assert.equal(result.stderr, '');
  assert.deepEqual(result.output.split('\n').slice(1).map(s => s.trim()), [
    expected(4, '{ "pppoe-wan", "pppoe-wan2" }', 0),
    expected(4, '"pppoe-wan"', 1),
    expected(4, '"pppoe-wan2"', 2),
    expected(6, '{ "pppoe-wan", "wan6.2" }', 0),
    expected(6, '{ "pppoe-wan", "wan6.2" }', 1),
  ]);
  const { outlet, ...legacy } = rows[0];
  const legacyResult = render({ ...scope, saved: doc(legacy) });
  assert.deepEqual(legacyResult, render({ ...scope, saved: doc(rows[0]) }));
  for (const rule of [legacy, rows[0]])
    assert.deepEqual(render({ ...scope, saved: doc(rule), verifiedWAN2: undefined }), legacyResult);
});

test('a WAN1-only rule can use WAN6 alone and cannot fail over to WAN2', () => {
  const saved = doc({ ...row, outlet: 'wan' });
  const scope = { saved, networks: { ...dual, wan: null }, firewall: dualZones, verifiedWAN2: 'pppoe-wan2' };
  const result = render(scope);
  assert.deepEqual(result, { error: '', stderr: '', output: `ON\n\t\t${drop(6).replace('"pppoe-wan"', '"wan6.2"')}` });
  assert.equal(render({ ...scope, networks: { ...scope.networks, wan6: null } }).output, 'ON');
});

test('a WAN2-only rule remains enabled for offload suppression while its path is unavailable', () => {
  const saved = doc({ ...row, outlet: 'wan2' });
  const scope = { saved, networks: dual, firewall: dualZones, verifiedWAN2: 'pppoe-wan2' };
  const variants = [
    { verifiedWAN2: undefined },
    { verifiedWAN2: 'eth0.3' },
    { managedWAN2: false },
    { networks: { ...dual, wan2: { ...dual.wan2, up: false } } },
    { networks: { ...dual, alias: dual.wan2 } },
    { networks: { ...dual, wan2: dual.wan }, verifiedWAN2: dual.wan.device },
    { firewall: zones },
    { firewall: [...dualZones, zone('other', [], 'pppoe-wan2')] },
  ];
  for (const change of variants) {
    const result = render({ ...scope, ...change });
    assert.equal(result.error, '');
    assert.equal(result.output, 'ON');
    assert.match(result.stderr, /no confirmed LAN-to-WAN path for outlet wan2; rules inactive/);
  }
  assert.equal(render({ ...scope, networks: { ...dual, wan: null, wan6: null } }).output,
    `ON\n\t\t${drop(4).replace('"pppoe-wan"', '"pppoe-wan2"')}`);
});

for (const [label, options] of Object.entries({
  'LAN down': { networks: { ...live, lan: { ...live.lan, up: false } } },
  'WAN unconfirmed': { networks: { lan: live.lan } },
  'unsafe device': { networks: { ...live, lan: net('br-lan*') } },
  'ambiguous shared LAN': { networks: { ...live, guest: net('br-lan') } },
  'LAN and WAN share device': { networks: { ...live, wan: net('br-lan') } },
  'overlapping wildcard zone': { firewall: [...zones, zone('other', [], 'ppp*')] },
  'wildcard only': { firewall: [zones[0], zone('wan', ['wan', 'wan6'], 'ppp*')] },
  'wrong zone name': { firewall: [zones[0], { ...zones[1], name: 'guest' }] },
  'missing logical membership': { firewall: [{ ...zones[0], network: [] }, zones[1]] },
  'conditional subnet': { firewall: [{ ...zones[0], match_rules: [{ ...zones[0].match_rules[0], subnets_pos: ['a'] }] }, zones[1]] },
})) test(`no wildcard fallback, offload remains suppressed: ${label}`, () => {
  const result = render({ saved: doc(row), ...options });
  assert.equal(result.error, '');
  assert.equal(result.output, 'ON');
  assert.match(result.stderr, /no confirmed LAN-to-WAN path/);
});

for (const [label, bad] of Object.entries({
  'empty': '', 'oversize': ' '.repeat(16385), 'bad syntax': '{"rules":[],}',
  'escaped duplicate key': String.raw`{"rules":[],"rul\u0065s":[]}`,
  'invalid Unicode': String.raw`{"rules":["\ud800"]}`,
  'unrecognized field': doc({ ...row, accept: true }), 'duplicate name': doc(row, row),
  'unrecognized field with an outlet': doc({ ...row, terminal: undefined, outlet: 'wan2', accept: true }),
  'unknown outlet': doc({ ...row, outlet: 'wan6' }), 'empty outlet': doc({ ...row, outlet: '' }),
  'wrong outlet type': doc({ ...row, outlet: true }), 'null outlet': doc({ ...row, outlet: null }),
  'wrong case outlet': doc({ ...row, outlet: 'WAN' }),
  'oversized terminal': doc({ ...row, terminal: '甲'.repeat(22) }),
  'control character': doc({ ...row, name: 'bad\r' }), 'wrong flag': doc({ ...row, enabled: 'yes' }),
  'oversized array': doc(...Array.from({ length: 33 }, (_, i) => ({ ...row, name: `rule${i}` }))),
  'zero MAC': doc({ ...row, mac: '00:00:00:00:00:00' }),
  'multicast MAC': doc({ ...row, mac: '01:AA:BB:CC:DD:EE' }),
  'malformed disabled rule': doc(row, { ...row, name: 'two', enabled: false, mac: 'x' }),
  'unrecognized mode': doc({ ...row, schedule: { mode: 'invalid' } }),
})) test(`candidate rejected and corrupt persistent document omitted: ${label}`, () => {
  const result = render({ saved: doc(row), staged: bad, useCandidate: true });
  assert.match(result.error, /^r3g-mac-access: candidate validation failed:/);
  const saved = render({ saved: bad });
  assert.equal(saved.output, 'OFF');
  assert.match(saved.stderr, /ignoring invalid persistent rules/);
});

test('candidate cannot fall back to stored rules or use a world-readable file', () => {
  assert.match(render({ saved: doc(row), useCandidate: true }).error, /candidate validation failed/);
  assert.match(render({ staged: doc(row), useCandidate: true, unsafe: true }).error, /candidate validation failed/);
});
