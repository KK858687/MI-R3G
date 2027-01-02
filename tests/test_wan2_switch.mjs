// SPDX-License-Identifier: GPL-2.0-only
// Tier-1 migration: every former switch mutation must now fail before writes.
// Original full swconfig success/rollback material is preserved in the review
// before-image, not re-enabled with test-only conditionals in production.
import assert from 'node:assert/strict';
import test from 'node:test';
import { dsaFixture, dsaUnit } from './test_dsa_topology.mjs';

test('DSA WAN2 and VLAN admission reject both ports, reassignments and foreign ownership without changing UCI', t => {
  const run = dsaUnit(t); if (!run) return;
  const legacy = `package network
config interface 'lan'
 option device 'br-lan'
 option proto 'static'
config device
 option name 'br-lan'
 option type 'bridge'
 list ports 'eth0.1'
config interface 'wan'
 option device 'eth0.2'
 option proto 'dhcp'
config switch_vlan
 option device 'switch0'
 option vlan '1'
 option ports '3 2 6t'
config switch_vlan
 option device 'switch0'
 option vlan '2'
 option ports '1 6t'
`;
  const conflicts = [
    '', "config interface 'wan2'\n option device 'lan1'\n option r3g_wan2 '1'\n",
    "config interface 'wan2'\n option device 'lan2'\n option r3g_wan2 '1'\n",
    "config interface 'r3g_lan2'\n option device 'lan2'\n option disabled '1'\n",
    "config route\n option interface 'wan2'\n option disabled '1'\n",
    "config device\n option name 'lan2.3'\n",
    "package firewall\nconfig redirect\n option r3g_inlet 'wan2'\n",
    "package dhcp\nconfig dhcp 'old_lan2'\n option interface 'r3g_lan2'\n option ignore '0'\n",
    "package wireless\nconfig wifi-iface\n list network 'r3g_lan2'\n"
  ];
  for (const input of [legacy, ...conflicts.map(extra => dsaFixture + extra)]) {
    const before = run(input).exported;
    for (const [action, code] of [['vlan', 'dsa_vlan_read_only'], ['multiwan', 'dsa_wan2_unverified']]) {
      const result = run(before, action);
      assert.equal(result.status, 409); assert.equal(result.code, code);
      assert.equal(result.exported, before, 'Rejected topology must retain every package, binding and list type');
      assert.equal(run(result.exported, action).exported, before, 'Repeated denied requests must remain non-mutating');
    }
  }
});

test('DSA physical roles do not borrow switch VID numbers and a legacy scalar/list port layout cannot be adopted', t => {
  const run = dsaUnit(t); if (!run) return;
  const view = run(dsaFixture, 'view').view;
  assert.deepEqual(view.ports.map(p => p.vid), [null, null, null]);
  assert.equal(view.editable, false);
  for (const members of ['3 2 6t', '6t 3 2', '3 2t 6t', '3 2 6', '3 2 6t 6t', '3 2 2 6t']) {
    const input = dsaFixture + `config switch_vlan\n option device 'switch0'\n option vlan '1'\n option ports '${members}'\n`;
    assert.equal(run(input).valid, false);
    assert.equal(run(input, 'vlan').status, 409);
  }
});
