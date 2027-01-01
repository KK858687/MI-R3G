// SPDX-License-Identifier: GPL-2.0-only
// Static keep-list and pure memory selection only. This does NOT run sysupgrade,
// collect host /etc, create an archive, restore permissions or prove persistence.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8').replaceAll('\r\n', '\n');
const keep = read('package/r3g-ui/files/lib/upgrade/keep.d/r3g-ui');
const entries = keep.trimEnd().split('\n');
const currentBase = [
  ...['nat-policies', 'mac-groups', 'ipv6-groups', 'time-groups', 'connection-limits', 'mac-access']
    .map(name => `/etc/r3g-ui/${name}.json`),
  '/etc/smartdns/conf.d/r3g-ui.conf',
  '/etc/smartdns/r3g-filter.conf',
  '/etc/r3g-dns-resolv.conf',
  '/etc/resolv.conf',
  ...['frp', 'pptp', 'l2tp', 'ikev2', 'wireguard', 'ipsec'].flatMap(protocol =>
    ['server', 'client'].map(role => `/etc/r3g-ui/vpn-${protocol}-${role}.json`)),
  '/etc/r3g-ui/vpn-accounts.json',
];
const pair = ['/etc/r3g-ui/reboot-schedule/config.json', '/etc/r3g-ui/reboot-schedule/state.json'];

test('static keep list preserves the current fixed-53 DNS paths and exact config/state pair', () => {
  assert.equal(currentBase.length, 23);
  assert.deepEqual(entries, [...currentBase, ...pair]);
  assert.equal(new Set(entries).size, 25);
  assert(keep.endsWith('\n'));
  assert(entries.every(path => path.startsWith('/etc/') && !/[\s*?\[\]{}!]/.test(path) && !path.endsWith('/')));
  assert(!entries.includes('/etc/r3g-ui') && !entries.includes('/etc/r3g-ui/reboot-schedule'));
  assert.match(read('package/r3g-ui/src/config.c'), /^#define DNS_FILTER_CONF "\/etc\/smartdns\/r3g-filter\.conf"$/m);
  const bootstrap = read('package/r3g-ui/files/etc/uci-defaults/96-r3g-dns');
  assert.match(bootstrap, /^local_resolv=\/etc\/r3g-dns-resolv\.conf$/m);
  assert.match(bootstrap, /ln -sf "\$local_resolv" \/etc\/resolv\.conf/);
});

test('static keep paths agree with the actual production path macro chain and backup pair', () => {
  const header = read('package/r3g-ui/src/r3g.h');
  const directory = /^#define R3G_REBOOT_SCHEDULE_DIR "([^"\n]+)"$/m.exec(header)?.[1];
  assert(directory);
  const actual = ['CONFIG', 'STATE'].map(name => {
    const suffix = new RegExp(`^#define R3G_REBOOT_SCHEDULE_${name} R3G_REBOOT_SCHEDULE_DIR "([^"\\n]+)"$`, 'm').exec(header)?.[1];
    assert(suffix); return directory + suffix;
  });
  assert.deepEqual(actual, pair);
  const maintenance = read('package/r3g-ui/src/maintenance.c');
  for (const name of ['CONFIG', 'STATE'])
    assert.match(maintenance, new RegExp(`\\{R3G_REBOOT_SCHEDULE_${name}, NULL, false\\}`));
  assert(entries.includes(actual[0]) && entries.includes(actual[1]), 'configuration without the consumption ledger is forbidden');
});

test('memory-only exact-path selection keeps the ledger bytes, not the enclosing directory', () => {
  const document = { enabled: true, mode: 'daily', time: '03:00', date: '', weekdays: [] };
  const config = Buffer.from(JSON.stringify(document) + '\n');
  const record = { version: 1, generation: 9, config: document, saved_at: 1798675300,
    consumed_at: 1798675200, consumed_civil: '2026-12-31T00:00' };
  const ledger = Buffer.from(JSON.stringify(record) + '\n');
  const files = new Map([[pair[0], config], [pair[1], ledger],
    ['/etc/r3g-ui/reboot-schedule/.state.json.pending.tmp', Buffer.from('not selected')],
    ['/etc/r3g-ui/reboot-schedule/unapproved.json', Buffer.from('not selected')],
    ['/etc/r3g-ui/reboot-schedule-extra/state.json', Buffer.from('not selected')]]);
  const select = lines => new Map([...files].filter(([path]) => lines.includes(path)).map(([path, bytes]) => [path, Buffer.from(bytes)]));
  const selected = select(entries);
  assert.deepEqual([...selected.keys()], pair);
  assert.deepEqual(selected.get(pair[0]), config);
  assert.deepEqual(selected.get(pair[1]), ledger);
  assert.deepEqual(JSON.parse(selected.get(pair[1]).toString('utf8')), record);
  assert(!select(entries.filter(path => path !== pair[1])).has(pair[1]), 'negative control must detect a lost ledger');
  assert.equal(select(['/etc/r3g-ui/reboot-schedule']).size, 0, 'this is exact memory selection, not sysupgrade directory traversal');
});
