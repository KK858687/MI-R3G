// SPDX-License-Identifier: GPL-2.0-only
// DSA tier 1 does not generate policies or create a second uplink. Preserve
// existing routing algorithms; test the stronger no-admission/no-mutation rule.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { dsaFixture, dsaUnit } from './test_dsa_topology.mjs';
const read = file => fs.readFileSync(new URL('../package/r3g-ui/src/' + file, import.meta.url), 'utf8');

test('DSA profile admission cannot change networks, firewall, DHCP, policy, credentials or DNS', t => {
  const run = dsaUnit(t); if (!run) return;
  for (const port of ['lan1', 'lan2']) for (const proto of ['dhcp', 'static', 'pppoe']) {
    const input = dsaFixture + `config interface 'wan2'
 option device '${port}'
 option proto '${proto}'
 option r3g_wan2 '1'
 option username 'test-account'
 option password 'private-password'
 option peerdns '0'
 list r3g_dns '1.1.1.1'
 list dns '1.1.1.1'
package firewall
config zone 'wan'
 list network 'wan'
 list network 'wan6'
package dhcp
config dhcp 'wan2'
 option interface 'wan2'
 option ignore '1'
package mwan3
config globals 'globals'
 option enabled '0'
 option r3g_mode 'failover'
`;
    const before = run(input).exported, result = run(before, 'multiwan');
    assert.equal(result.status, 409); assert.equal(result.code, 'dsa_wan2_unverified');
    assert.equal(result.exported, before);
    assert.equal(result.valid, false, 'Copied ownership marker is not proof of bridge isolation');
    assert(!result.code.includes('private-password'));
  }
});

test('DSA unavailable GET and setter guards precede policy mutation and all service readback', () => {
  const policy = read('multiwan.inc'), apply = read('multiwan_apply.inc'), switcher = read('wan2_switch.inc');
  assert.match(policy, /if \(network\) reason = R3G_DSA_WAN2_REASON;/);
  assert.match(policy, /static bool prepare_multiwan[^]*?\{\s*return fail\(e, 409, "dsa_wan2_unverified"/);
  assert.match(apply, /static json_object \*set_multiwan[^]*?\{\s*fail\(e, 409, "dsa_wan2_unverified"[^]*?return NULL;/);
  assert.match(switcher, /static bool wan2_switch[^]*?\{\s*\/\*[^]*?\*\/\s*return fail\(e, 409, "dsa_wan2_unverified"/);
  // The real policy, original metric, clear-vs-omit DNS and ownership material
  // remains intact below the gate; tier 1 must not silently rewrite it.
  assert.match(policy, /r3g_smartdns/);
  assert.match(policy, /if \(m->dns\)[^]*?"r3g_dns"[^]*?"dns"/);
  assert.match(policy, /else if \(m->peerdns_provided\)/);
  assert.match(policy, /original_metric/);
  assert.match(apply, /commit error may follow any of the four durable package writes/);
});
