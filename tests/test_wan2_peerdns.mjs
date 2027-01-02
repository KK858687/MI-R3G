// SPDX-License-Identifier: GPL-2.0-only
// Preserve exact ordered DNS ownership even though DSA WAN2 admission is closed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { dsaFixture, dsaUnit } from './test_dsa_topology.mjs';

test('WAN2 peer/manual DNS ownership remains independent of DSA port names and cannot grant write admission', t => {
  const run = dsaUnit(t); if (!run) return;
  const section = (port, proto, peer, metadata, native) => dsaFixture + `config interface 'wan2'
 option device '${port}'
 option proto '${proto}'
 option peerdns '${peer}'
${metadata.map(ip => ` list r3g_dns '${ip}'`).join('\n')}
${native.map(ip => ` list dns '${ip}'`).join('\n')}
`;
  for (const port of ['lan1', 'lan2', 'eth0.3']) for (const proto of ['dhcp', 'pppoe', 'static']) {
    for (const [peer, metadata, native, owned] of [
      ['0', ['1.1.1.1', '10.0.0.53'], ['1.1.1.1', '10.0.0.53'], true],
      ['0', ['1.1.1.1', '10.0.0.53'], ['10.0.0.53', '1.1.1.1'], false],
      ['0', [], ['1.1.1.1'], false], ['0', ['1.1.1.1'], [], true],
      ['0', ['1.1.1.1'], ['8.8.8.8'], false],
      ['0', ['1.1.1.1', '1.1.1.1'], ['1.1.1.1', '1.1.1.1'], false],
      ['1', [], [], proto !== 'static'],
      ['1', ['1.1.1.1'], ['1.1.1.1'], proto !== 'static']
    ]) {
      const input = section(port, proto, peer, metadata, native), before = run(input);
      assert.equal(before.dnsOwned, owned, input);
      const result = run(before.exported, 'multiwan');
      assert.equal(result.status, 409); assert.equal(result.exported, before.exported);
    }
  }
});

test('WAN2 DNS still belongs to the existing four-package undo record and fixed53 is not resumed as outlet engine', () => {
  const read = name => fs.readFileSync(new URL('../package/r3g-ui/src/' + name, import.meta.url), 'utf8');
  const config = read('config.c'), apply = read('multiwan_apply.inc'), policy = read('multiwan.inc');
  assert.match(config, /!strcmp\(kind, "multiwan"\)[^]*?index == 0 \|\| index == 3 \|\| index == 4 \|\| index == 7/);
  assert.match(apply, /dns_prepare_multiwan\(ctx, &ch, e\)/);
  assert.match(apply, /mw_backup\(&snap\)[^]*?commit_changes\(ctx, &ch, e\)/);
  assert.match(policy, /"r3g_dns"[^]*?"dns"/);
  assert.match(policy, /"peerdns", m->peerdns \? "1" : "0"/);
  assert.match(policy, /Policy-only saves must not activate old metadata-only DNS entries/);
});
