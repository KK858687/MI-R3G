// SPDX-License-Identifier: GPL-2.0-only
// Fixed53 saved-data/DOM contracts only: no bootstrap, CGI, DNS or device traffic.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { createUi, copy, APP, HTML } from '../package/r3g-ui/tests/test_table_names_ui.mjs';
import { dnsUpstream, fixed53Dns, DNS_LIST_WRITE_FIELDS, DNS_SETTINGS_WRITE_FIELDS } from './dns_fixed53_fixture.mjs';

const read = name => fs.readFileSync(new URL('../package/r3g-ui/src/' + name, import.meta.url), 'utf8');
const page = read('dns_page.inc'), lists = read('dns_fixed_lists.inc'), config = read('config.c');
const upstreamIds = ['dns-primary', 'dns-secondary', 'dns-upstream-3', 'dns-upstream-4'];

function jsFunction(name) {
  const start = APP.search(new RegExp(`^  (?:async )?function ${name}\\(`, 'm'));
  assert(start >= 0, `Missing frontend function ${name}`);
  const next = APP.slice(start + 1).search(/^  (?:async )?function \w+\(/m);
  return APP.slice(start, next < 0 ? APP.length : start + 1 + next);
}
function cFunction(name) {
  const start = page.search(new RegExp(`^static\\s+[\\w\\s*]+\\b${name}\\s*\\(`, 'm'));
  assert(start >= 0, `Missing fixed53 backend function ${name}`);
  const next = page.slice(start + 1).search(/^static\s+/m);
  return page.slice(start, next < 0 ? page.length : start + 1 + next);
}
function harness(patch = {}) {
  const h = createUi({ demo: false }), data = fixed53Dns(patch);
  assert.equal(h.ui.validConfig('dns', data), true, 'Positive fixture must satisfy the entire current response contract.');
  h.ui.state.view = 'dns'; h.ui.state.ready.add('dns'); h.ui.state.config.dns = data;
  h.ui.renderDns(data);
  return { ...h, data, collect: () => copy(h.ui.collectDns(true)) };
}

test('fixed53 GET requires the versioned full response, fixed numeric port and explicit runtime evidence boundary', () => {
  const h = harness(), accepts = patch => h.ui.validConfig('dns', { ...h.data, ...patch });
  for (const patch of [{ contract: undefined }, { contract: 'legacy' }, { fixed_service: false },
    { runtime_verified: true }, { service_enabled: 1 }, { service_configured: 1 }, { filter_linked: undefined },
    ...[undefined, '53', 6053, -1, 65536].map(listen_port => ({ listen_port }))])
    assert.equal(accepts(patch), false, JSON.stringify(patch));
  assert.equal(accepts({ service_configured: false, service_enabled: false, listen_port: null }), true);
  for (const key of ['block_aaaa', 'dualstack', 'dualstack_effective', 'intercept', 'force_proxy', 'serve_expired']) {
    assert.equal(accepts({ [key]: null }), true, key + ': unset/mixed must remain representable');
    for (const value of [undefined, 1, '0']) assert.equal(accepts({ [key]: value }), false, key);
  }
  assert.equal(accepts({ writable_fields: h.data.writable_fields.slice(1) }), false);
  assert.equal(accepts({ writable_fields: [...h.data.writable_fields.slice(1), h.data.writable_fields[1]] }), false);
  assert.equal(accepts({ writable_fields: [...h.data.writable_fields, 'enabled'] }), false);
  for (const groups of [[], ['default', 'default'], ['default', 'bad-group'], ['other']])
    assert.equal(accepts({ groups }), false, JSON.stringify(groups));
  assert.deepEqual([...h.data.writable_fields].sort(), [...DNS_SETTINGS_WRITE_FIELDS, ...DNS_LIST_WRITE_FIELDS].sort());
  assert.match(config, /o = dns_page_get\(ctx, e\)/);
  assert.match(cFunction('dns_page_get'), /"listen_port"[\s\S]*?"service_configured"[\s\S]*?"53"/);
});

test('fixed53 GET validates bounded typed upstream metadata, preserves opaque saved transports, and rejects old string arrays', () => {
  const h = harness(), accepts = upstreams => h.ui.validConfig('dns', { ...h.data, upstreams });
  const rows = Array.from({ length: 64 }, (_, i) => dnsUpstream('192.0.2.53', { id: 'saved_' + i }));
  assert.equal(accepts(rows), true);
  assert.equal(accepts([...rows, dnsUpstream('198.51.100.53', { id: 'overflow' })]), false);
  assert.equal(accepts(['192.0.2.53']), false);
  assert.equal(accepts([dnsUpstream('saved.example', { type: 'tls', editable: false, port: '853', saved_outlet: 'wan2' })]), true,
    'GET displays retained native data; it must not reclassify a saved TLS row as editable UDP.');
  for (const [key, bad] of [['address', 'x'.repeat(513)], ['type', 'x'.repeat(33)], ['port', 'x'.repeat(17)],
    ['group', 'x'.repeat(1024)], ['saved_outlet', 'x'.repeat(17)], ['id', 'bad-id'],
    ['enabled', 1], ['use_proxy', null], ['excluded', '0'], ['editable', undefined]])
    assert.equal(accepts([dnsUpstream('192.0.2.53', { [key]: bad })]), false, key);
  for (const key of ['address', 'type', 'port', 'group', 'saved_outlet', 'id'])
    assert.equal(accepts([dnsUpstream('192.0.2.53', { [key]: '\u0000' })]), false, key);
});

test('manual lists retain independent 64-domain limits and subscription lists retain 15 identities including disabled rows', () => {
  const h = harness();
  for (const list of ['blacklist', 'whitelist']) {
    const key = list + '_domains';
    const domains = Array.from({ length: 64 }, (_, i) => `host${i}.example.org`);
    assert.equal(h.ui.validConfig('dns', { ...h.data, [key]: domains }), true);
    for (const bad of [undefined, domains[0], ['*.example.org'], [...domains, 'extra.example.org']])
      assert.equal(h.ui.validConfig('dns', { ...h.data, [key]: bad }), false, key);
    const field = list + '_subscriptions';
    const entries = Array.from({ length: 15 }, (_, i) => ({ name: `List ${i}`,
      url: `https://lists.example.org/${i}.txt`, enabled: i !== 14, count: i, updated_at: 1800000000 }));
    const accepts = items => h.ui.validConfig('dns', { ...h.data, [field]: items });
    assert.equal(accepts(entries), true); assert.equal(accepts(entries.map(row => ({ ...row, enabled: false }))), true);
    assert.equal(accepts([...entries, { ...entries[14], url: 'https://lists.example.org/overflow.txt' }]), false);
    assert.equal(accepts([entries[0], { ...entries[1], url: entries[0].url }]), false);
    for (const patch of [{ name: 1 }, { url: 'http://lists.example.org/0.txt' }, { enabled: 1 },
      { count: '1' }, { count: -1 }, { updated_at: '1800000000' }])
      assert.equal(accepts([{ ...entries[0], ...patch }]), false, JSON.stringify(patch));
  }
});

test('four visible input slots render typed rows independently of legacy mode without fabricating writes', () => {
  const upstreams = [dnsUpstream('192.0.2.53'),
    dnsUpstream('https://resolver.example/dns-query', { id: 'https_b', type: 'https', group: 'secure', excluded: true }),
    dnsUpstream('2001:db8::53', { id: 'udp_c', enabled: false }),
    dnsUpstream('tls.example', { id: 'tls_d', type: 'tls', port: '853', editable: false })];
  const h = harness({ upstreams, groups: ['default', 'secure'], transport: 'mixed' });
  assert.deepEqual(upstreamIds.map(id => h.$(id).value), upstreams.map(row => row.address));
  assert.deepEqual(upstreamIds.map(id => h.$(id + '-row').hidden), [false, false, false, false]);
  assert.equal(h.$('dns-mode').selectedIndex, -1); assert.equal(h.$('dns-mode').disabled, true);
  assert.equal(h.$('dns-upstream-4').readOnly, true); assert.equal(h.$('dns-upstream-4-outlet').disabled, true);
  assert.match(h.$('dns-secondary-outlet-status').textContent, /secure.*不加入默认组/);
  assert.match(h.$('dns-secondary-outlet').getAttribute('aria-label'), /非DNS提供者或WAN绑定/);
  assert.deepEqual(h.collect(), {});
});

test('manual domain saves normalize case, reject duplicates and remain separate from settings deltas', () => {
  const h = harness();
  h.$('dns-blacklist-domains').value = ' Ads.Example.org\n\n tracker.example.org ';
  h.$('dns-whitelist-domains').value = 'News.Example.org';
  assert.deepEqual(copy(h.ui.collectDnsDomains()), { blacklist_domains: ['ads.example.org', 'tracker.example.org'],
    whitelist_domains: ['news.example.org'] });
  assert.deepEqual(h.collect(), {}, 'Unsaved manual domains must not leak into a settings-only save.');
  h.$('dns-whitelist-domains').value += '\nnews.example.org';
  assert.throws(() => h.ui.collectDnsDomains(), /重复/);
  h.$('dns-whitelist-domains').value = '';
  assert.deepEqual(copy(h.ui.collectDnsDomains()).whitelist_domains, []);
  h.$('dns-blacklist-domains').value = Array.from({ length: 65 }, (_, i) => `h${i}.example.org`).join('\n');
  assert.throws(() => h.ui.collectDnsDomains(), /64/);
});

test('one changed UDP or DoH row sends a stable-ID delta and preserves omitted groups and native metadata', () => {
  const h = harness({ upstreams: [dnsUpstream('192.0.2.53', { group: 'secure', excluded: true, port: '54', saved_outlet: 'wan2' }),
    dnsUpstream('https://old.example/dns-query', { id: 'https_b', type: 'https' })], groups: ['default', 'secure'], transport: 'mixed' });
  const before = copy(h.data);
  h.$('dns-primary').value = '198.51.100.53';
  assert.deepEqual(h.collect(), { upstreams: [{ id: 'resolver_a', address: '198.51.100.53', type: 'udp' }] });
  h.$('dns-secondary').value = 'https://new.example/dns-query';
  assert.deepEqual(h.collect().upstreams[1], { id: 'https_b', address: 'https://new.example/dns-query', type: 'https' });
  assert.deepEqual(h.data, before, 'Collecting a delta must not mutate the loaded baseline.');
});

test('four explicit changes are supported; untouched fifth-and-later saved rows are never truncated or posted', () => {
  const upstreams = Array.from({ length: 6 }, (_, i) => dnsUpstream(`192.0.2.${i + 1}`, { id: 'saved_' + i }));
  const h = harness({ upstreams });
  upstreamIds.forEach((id, i) => { h.$(id).value = `198.51.100.${i + 1}`; });
  assert.deepEqual(h.collect(), { upstreams: upstreamIds.map((_, i) => ({ id: 'saved_' + i,
    address: `198.51.100.${i + 1}`, type: 'udp' })) });
  assert.deepEqual(h.data.upstreams, upstreams); assert.equal(h.data.upstreams.length, 6);
});

test('blank optional slots remain omitted and explicitly clearing an editable saved row means removal by ID', () => {
  const h = harness();
  h.$('dns-upstream-4').value = 'https://fourth.example/dns-query'; h.$('dns-upstream-4-outlet').value = 'https';
  assert.deepEqual(h.collect(), { upstreams: [{ id: '', address: 'https://fourth.example/dns-query', type: 'https' }] });
  h.$('dns-upstream-4').value = ''; h.$('dns-primary').value = '';
  assert.deepEqual(h.collect(), { upstreams: [{ id: 'resolver_a', remove: true }] });
});

test('read-only TCP/TLS rows cannot be silently edited or removed by stale input values', () => {
  const h = harness({ upstreams: [dnsUpstream('tls.example', { type: 'tls', editable: false, port: '853' })], transport: 'tls' });
  for (const address of ['', '198.51.100.53']) {
    h.$('dns-primary').value = address; h.$('dns-primary-outlet').value = 'udp';
    assert.deepEqual(h.collect(), {});
  }
});

test('explicit protocol/group edits are not WAN bindings and invalid UDP/DoH endpoint changes are rejected', () => {
  const h = harness({ groups: ['default', 'secure'] });
  h.$('dns-primary-outlet').value = 'https|secure'; h.$('dns-primary').value = 'https://resolver.example/dns-query';
  assert.deepEqual(h.collect(), { upstreams: [{ id: 'resolver_a', address: 'https://resolver.example/dns-query', type: 'https', group: 'secure' }] });
  for (const [type, address] of [['udp', '224.0.0.1'], ['udp', 'https://resolver.example/dns-query'],
    ['https', 'http://resolver.example/dns-query'], ['https', '192.0.2.53'], ['wan2', '192.0.2.53']]) {
    h.$('dns-primary-outlet').value = type; h.$('dns-primary').value = address;
    assert.throws(h.collect, /有效UDP地址或HTTPS DoH URL/, type + ':' + address);
  }
});

test('nullable preferences preserve unset values; changed preferences omit all fixed-service and list fields', () => {
  const h = harness({ block_aaaa: null, dualstack: null, dualstack_effective: null, serve_expired: null,
    cache_size: null, intercept: null, force_proxy: null });
  assert.deepEqual(h.collect(), {});
  h.$('dns-block-aaaa').indeterminate = false; h.$('dns-block-aaaa').checked = true;
  h.$('dns-cache-size').value = '0';
  assert.deepEqual(h.collect(), { block_aaaa: true, cache_size: 0 });
  for (const raw of ['-1', '65536', '1.5', 'NaN', '']) {
    if (raw === '') h.data.cache_size = 1500;
    h.$('dns-cache-size').value = raw; assert.throws(h.collect, /0–65535/, raw);
  }
});

test('independent readback compares stable upstream changes, removals, groups and named records', () => {
  const h = harness();
  const payload = { upstreams: [{ id: 'resolver_a', address: '198.51.100.53', type: 'udp', group: 'secure' }] };
  const readback = fixed53Dns({ groups: ['default', 'secure'], upstreams: [dnsUpstream('198.51.100.53', { group: 'secure' })] });
  assert.equal(h.ui.dnsSettingsMatch(payload, readback), true);
  for (const patch of [{ id: 'another' }, { address: '192.0.2.53' }, { type: 'https' }, { group: '' }])
    assert.equal(h.ui.dnsSettingsMatch(payload, { ...readback, upstreams: [{ ...readback.upstreams[0], ...patch }] }), false);
  assert.equal(h.ui.dnsSettingsMatch({ upstreams: [{ id: 'resolver_a', remove: true }] }, readback), false);
  assert.equal(h.ui.dnsSettingsMatch({ upstreams: [{ id: 'resolver_a', remove: true }] }, { ...readback, upstreams: [] }), true);
  const row = { name: '内网服务', domain: 'home.example.org', ip: '192.168.8.20' };
  assert.equal(h.ui.dnsSettingsMatch({ overrides: [row] }, { ...readback, overrides: [row] }), true);
  assert.equal(h.ui.dnsSettingsMatch({ overrides: [row] }, { ...readback, overrides: [{ ...row, name: '' }] }), false);
  assert.equal(h.ui.dnsSettingsMatch({ overrides: [row] }, { ...readback, overrides: [row], overrides_status: 'stored-dhcp-records-not-migrated' }), false);
});

test('DNS save remains one direct POST with independent GET verification and no pending/revert flow', () => {
  assert.match(jsFunction('saveConfiguration'), /key === 'dns'[\s\S]*?return saveDnsSection\('settings'\)/);
  const section = jsFunction('saveDnsSection'), commit = jsFunction('commitDns');
  assert.match(section, /collectDns\(true\)/); assert.match(section, /await commitDns\(payload,/);
  assert.equal(((section + commit).match(/method:\s*'POST'/g) || []).length, 1);
  assert.match(commit, /requireApplied\(await api\('dns',\s*\{\s*method:\s*'POST',\s*body:\s*payload\s*\}\)\)/);
  assert.match(commit, /await readDnsAfterWrite\(\)/); assert.match(commit, /!validConfig\('dns', data\) \|\| !matchesWrite\(data\)/);
  assert.doesNotMatch(section + commit, /apply\.(?:confirm|revert)|api\(['"]apply['"]/i);
});

test('active backend preserves omitted upstream rows/options and validates stable IDs, TLS and fixed53 invariants', () => {
  const servers = cFunction('dns_page_servers'), get = cFunction('dns_page_get');
  assert.match(config, /out = set_dns_lists\(ctx, body, e\)/);
  assert.match(lists, /dns_page_full_prepare\(ctx, smartdns, main, body, ch, e\)/);
  assert.match(servers, /json_object_array_length\(array\) > 4/);
  assert.match(servers, /Duplicate upstream row ID/); assert.match(servers, /dns_upstream_changed/);
  assert.match(servers, /dns_upstream_transport_preserved/); assert.match(servers, /dns_upstream_port_preserved/);
  assert.match(servers, /no_check_certificate/); assert.match(servers, /dns_page_no_loop\(ctx, address, e\)/);
  assert.match(servers, /Removal requires only an existing id and remove=true/);
  assert.match(servers, /if \(json_object_object_get_ex\(row, "group", &v\)\)/);
  assert.doesNotMatch(servers, /delete_sections\(/, 'Row edits must not replace every native server.');
  assert.match(get, /\+\+total > 64/); assert.match(get, /"saved_outlet"/); assert.match(get, /"editable"/);
  assert.match(cFunction('dns_page_full_prepare'), /dns_page_dhcp_ready\(ctx, dm\)/);
  assert.match(lists, /strcmp\(port->v\.string, "53"\)/);
});

test('HTML keeps four typed upstream inputs on one DNS form with one save and no per-upstream submits', () => {
  const form = /<form id="dns-form"[\s\S]*?<\/form>/.exec(HTML)?.[0];
  assert(form);
  for (const id of upstreamIds) { assert.match(form, new RegExp(`id="${id}"`)); assert.match(form, new RegExp(`id="${id}-outlet"`)); }
  assert.equal((form.match(/type="submit"/g) || []).length, 1);
  assert.match(form, /id="dns-mode"/);
});
