// SPDX-License-Identifier: GPL-2.0-only
// node tests/dhcp_renderer.mjs /path/to/ucode.cjs /path/to/patched-firewall4/root
// Uses the actual schedule helper and upstream ucode WASM loader with a fixed
// clock and UCI/ubus fixtures. No host configuration files or nft commands.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

assert.equal(process.argv.length, 4, 'Supply a ucode WASM loader and the patched firewall4 root.');
process.env.TZ = 'UTC';
const { default: loadUcode } = await import(pathToFileURL(resolve(process.argv[2])).href);
const w = await loadUcode({ printErr: () => {} });
const root = resolve(process.argv[3]);
const templates = '/usr/share/firewall4/templates/';
const write = (path, data) => {
  const i = path.lastIndexOf('/');
  w.FS_createPath('/', path.slice(1, i), true, true);
  w.FS_createDataFile(path.slice(0, i), path.slice(i + 1), Buffer.from(data), true, true);
};
for (const name of readdirSync(join(root, templates))) {
  if (name.endsWith('.uc') && !name.startsWith('r3g-'))
    write(templates + name, readFileSync(join(root, templates, name)));
}
write('/usr/share/ucode/fw4.uc', readFileSync(join(root, '/usr/share/ucode/fw4.uc')));
write(templates + 'r3g-schedule.uc', readFileSync(new URL(
  '../package/r3g-ui/files/usr/share/firewall4/templates/r3g-schedule.uc', import.meta.url)));
write('/etc/r3g-ui/time-groups.json', JSON.stringify({ groups: [
  { name: 'overnight', days: ['6'], start: '22:00', end: '06:00' },
  { name: '0', days: ['5'], start: '19:00', end: '24:00' },
  { name: 'always', days: ['0', '1', '2', '3', '4', '5', '6'], start: '00:00', end: '24:00' },
]}));
const epoch = value => Date.parse(value + 'Z') / 1000;
const span = (first, last) => `meta time >= ${epoch(first)} meta time < ${epoch(last)}`;

const v4 = { src: 'lan', family: 'ipv4', proto: 'udp', dest_port: '67', target: 'REJECT',
  src_mac: ['02:00:00:00:00:31'], r3g_managed: '1', r3g_kind: 'dhcp4-blacklist', r3g_zone: 'lan' };
const v6 = { ...v4, family: 'ipv6', dest_port: '547', src_mac: '02:00:00:00:00:32', r3g_kind: 'dhcp6-blacklist' };
const rules = [
  { ...v4, name: 'timed-four', r3g_time_group: 'overnight', src_port: '68' },
  { ...v6, name: 'timed-six', r3g_time_group: '0', src: 'guest', r3g_zone: 'guest' },
  { ...v6, name: 'never', r3g_time_group: 'never' },
  { ...v4, name: 'raw-name', r3g_time_group: '"; accept; #' },
  { ...v4, name: 'always', r3g_time_group: 'always' },
  { ...v4, name: 'disabled', r3g_time_group: 'always', enabled: '0' },
  { ...v4, name: 'untimed' },
  { ...v6, name: 'empty', r3g_time_group: '' },
  { ...v6, name: 'unmanaged', r3g_managed: '0', r3g_time_group: 'never' },
  { ...v4, name: 'other-kind', r3g_kind: 'other', r3g_time_group: 'never' },
  { ...v6, name: 'malformed', r3g_time_group: ['always'] },
  { ...v6, name: 'wrong-port', dest_port: '67', r3g_time_group: 'always' },
  { ...v4, name: 'logged', r3g_time_group: 'overnight', log: '1', log_limit: '1/second' },
];
write('/fixtures/driver.uc', `{%
  global.modules.uci = {};
  global.modules.ubus = { connect: () => ({ call: () => ({interface: []}), disconnect: () => null }) };
  global.system = () => die('unexpected system command');
  unshift(REQUIRE_SEARCH_PATH, '/usr/share/ucode/*.uc');
  let fw4 = require('fw4');
  fw4.state = fw4.read_ubus();
  fw4.cursor = { get_all: () => null };
  fw4.kernel = 0x060c0000;
  fw4.parse_defaults({forward:'REJECT', input:'REJECT', output:'ACCEPT'});
  for (let name in ['lan', 'guest'])
    fw4.parse_zone({name, device: ['br-' + name], input:'ACCEPT', output:'ACCEPT', forward:'REJECT'});
  for (let rule in json(${JSON.stringify(JSON.stringify(rules))}))
    fw4.parse_rule(rule);
  fw4.check_flowtable = () => false;
  fw4.resolve_offload_devices = () => [];
  include('${templates}ruleset.uc', {fw4, type, exists, length, include});
%}`);
const source = `print(render('/fixtures/driver.uc'));`;
const size = Buffer.byteLength(source) + 1;
const ptr = w._malloc(size);
const originalNow = Date.now;
try {
  // Emscripten obtains the clock from the host, including in nested templates.
  Date.now = () => epoch('2026-01-10T00:00:00') * 1000;
  w.stringToUTF8(source, ptr, size);
  w._ucode_run(ptr);
  w.flushTty(false);
  assert.equal(w.UTF8ToString(w._ucode_get_error()), '');
} finally {
  Date.now = originalNow;
  w._free(ptr);
}
const output = w.UTF8ToString(w._ucode_get_output());
const lines = name => output.split('\n').filter(line => line.includes(`!fw4: ${name}"`)).map(s => s.trim());
const four = 'meta nfproto ipv4 udp dport 67 ether saddr 02:00:00:00:00:31 counter jump handle_reject';
const six = 'meta nfproto ipv6 udp dport 547 ether saddr 02:00:00:00:00:32 counter jump handle_reject';
const windows = [span('2026-01-10T22:00', '2026-01-11T06:00'), span('2026-01-17T22:00', '2026-01-18T00:00')];
assert.deepEqual(lines('timed-four'), windows.map(condition =>
  `${condition} ${four.replace('udp dport', 'udp sport 68 udp dport')} comment "!fw4: timed-four"`));
assert.deepEqual(lines('timed-six'), [span('2026-01-09T19:00', '2026-01-10T00:00'),
  span('2026-01-16T19:00', '2026-01-17T00:00')].map(condition => `${condition} ${six} comment "!fw4: timed-six"`));
assert.match(output, /chain input_guest \{[^}]*!fw4: timed-six"/);
assert.doesNotMatch(output, /chain input_lan \{[^}]*!fw4: timed-six"/);
for (const name of ['never', 'raw-name', 'disabled', 'malformed', 'wrong-port'])
  assert.deepEqual(lines(name), []);
for (const name of ['always', 'untimed', 'other-kind', 'empty', 'unmanaged'])
  assert.deepEqual(lines(name), [`${['empty', 'unmanaged'].includes(name) ? six : four} comment "!fw4: ${name}"`]);
assert.deepEqual(lines('logged'), windows.map(condition => `${condition} ${four} comment "!fw4: logged"`));
assert.equal(output.split('\n').filter(line => line.includes('log prefix "logged: "')).length, 2);
assert.doesNotMatch(output, /"; accept; #|r3g_time_group|overnight/);
console.log(`PASS: ${rules.length} DHCP rule fixtures through patched firewall4 (ucode ${w.UTF8ToString(w._ucode_version())}).`);
