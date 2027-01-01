// SPDX-License-Identifier: GPL-2.0-only
// DNS page behavior and UCI source contracts; no CGI, DNS or network traffic.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { createUi } from '../package/r3g-ui/tests/test_table_names_ui.mjs';
import { dnsUpstream, fixed53Dns } from './dns_fixed53_fixture.mjs';

const read = name => readFileSync(new URL('../package/r3g-ui/' + name, import.meta.url), 'utf8');
const config = read('src/config.c');
const html = read('files/www/index.html');

function harness(patch = {}) {
  const h = createUi({ demo: false });
  const data = fixed53Dns(patch);
  h.ui.state.view = 'dns'; h.ui.state.ready.add('dns'); h.ui.state.config.dns = data;
  assert.equal(h.ui.validConfig('dns', data), true, 'Use the complete current saved-data contract.');
  h.ui.renderDns(data);
  return { ...h, data };
}

test('fixed53 DNS describes existing multi-WAN policy without claiming line health or successful failover', () => {
  const { $ } = harness();
  assert.match($('dns-routing').textContent, /SmartDNS 固定 53.*未验证进程或实际监听/);
  assert.match($('dns-routing-help').textContent, /现有多 WAN 策略.*允许短暂超时.*不证明联网或故障切换/);
  assert.doesNotMatch($('dns-routing').textContent, /WAN2? 在线|仅可选|当前出口/);
  assert.equal($('dns-routing-warning').hidden, true);
  assert.equal($('dns-panel-logs').getAttribute('aria-busy'), 'false');
});

test('unconfigured fixed service is read-only, and linking a missing include is not advertised as runtime success', () => {
  const h = harness({ service_enabled: false, service_configured: false, listen_port: null, filter_linked: false });
  for (const id of ['dns-primary', 'dns-cache-size', 'dns-save-settings', 'dns-save-domains', 'dns-add-rule'])
    assert.equal(h.$(id).disabled, true, id);
  assert.match(h.$('dns-routing-warning').textContent, /尚未接入.*写入已禁用/);
  Object.assign(h.data, { service_enabled: true, service_configured: true, listen_port: 53 });
  h.ui.syncDnsControls();
  assert.equal(h.$('dns-save-settings').disabled, false);
  assert.match(h.$('dns-routing-warning').textContent, /受管规则\/名单include.*不删除其它用户配置/);
  h.ui.state.ready.delete('dns'); h.ui.syncDnsControls();
  assert.equal(h.$('dns-save-settings').disabled, true);
});

test('system resolver and mixed saved transports stay distinct without inventing WAN2 resolver bindings', () => {
  const auto = harness({ upstreams: [], upstream_source: 'system-resolver', transport: 'system-resolver' });
  assert.match(auto.$('dns-primary-help').textContent, /系统\/WAN自动 DNS 来源.*不填入公共 DNS/);
  assert.equal(auto.$('dns-primary').value, '');
  const mixed = harness({ transport: 'mixed', upstreams: [dnsUpstream('2001:db8::53'),
    dnsUpstream('https://resolver.example/dns-query', { id: 'resolver_b', type: 'https', group: 'secure', use_proxy: true })],
    groups: ['default', 'secure'], force_proxy: null, proxy_configured: true });
  assert.match(mixed.$('dns-mode-help').textContent, /mixed.*udp.*https.*经代理.*secure/);
  assert.equal(mixed.$('dns-force-proxy').indeterminate, true);
  assert.match(mixed.$('dns-outlets-help').textContent, /不是WAN出口.*不新增WAN2专用解析器/);
});

test('fixed service architecture and saved outlet metadata stay out of DNS preference writes', () => {
  const h = harness({ upstreams: [dnsUpstream('192.0.2.53', { saved_outlet: 'wan2' })] });
  assert.equal(h.$('dns-enabled').disabled, true); assert.equal(h.$('dns-mode').disabled, true);
  assert.equal(h.$('dns-mode').closest('.form-row').hidden, true);
  assert.equal(h.$('dns-force-proxy').disabled, true);
  h.$('dns-block-aaaa').checked = true;
  assert.deepEqual(JSON.parse(JSON.stringify(h.ui.collectDns(true))), { block_aaaa: true });
  h.$('dns-primary').value = '198.51.100.53';
  assert.deepEqual(JSON.parse(JSON.stringify(h.ui.collectDns(true))), { block_aaaa: true,
    upstreams: [{ id: 'resolver_a', address: '198.51.100.53', type: 'udp' }] });
  assert.match(html, /id="dns-routing"/);
  assert.doesNotMatch(html, /<(input|select)\b[^>]*id="dns-(wan|line|interface|routing)/);
});

test('Managed SmartDNS sockets have a distinct decimal mark and no physical uplink binding', () => {
  const mark = Number(config.match(/#define DNS_UPSTREAM_MARK "(\d+)"/)?.[1]);
  assert.equal(mark, 0x10000000);
  assert.equal(mark & (0xe0000000 | 0x3f00), 0);
  const installed = config.match(/static bool smartdns_installed\([\s\S]*?\n\}/)?.[0];
  assert.match(installed, /config_get set_mark[\s\S]*?-set-mark \$set_mark/);
  const server = config.match(/static bool smartdns_add_server\([\s\S]*?\n\}/)?.[0];
  assert.match(server, /"set_mark", DNS_UPSTREAM_MARK/);
  assert.doesNotMatch(server, /"interface"|"bind_device"|"wan2?"/);
  const prepare = config.match(/static bool prepare_dns\([\s\S]*?\n\}/)?.[0];
  assert.match(prepare, /"127\.0\.0\.1#%d"[\s\S]*?"noresolv", "1"[\s\S]*?"bind_device_name", "lo"/);
  assert.match(prepare, /"noresolv", enabled && \*wan2_port\(ctx, network\) \? "1" : "0"/);
  assert.doesNotMatch(prepare, /"routing"/);
  assert(!/\bdns_routing_snapshot\b/.test(config), 'The retired DNS snapshot must have no definition or caller.');
  const dispatches = [...config.matchAll(/else if \(action && !strcmp\(action, "dns"\)\) \{([\s\S]*?)\n        \}/g)];
  assert.equal(dispatches.length, 1, 'Exactly one active DNS GET branch is required.');
  const dispatch = dispatches[0][1].replace(/\/\*[\s\S]*?\*\//g, '').trim();
  assert.equal(dispatch, 'o = dns_page_get(ctx, e);', 'DNS GET must only use the fixed53 saved-data getter.');
  const page = read('src/dns_page.inc');
  const getters = [...page.matchAll(/static json_object \*dns_page_get\([^]*?\n\}/g)];
  assert.equal(getters.length, 1, 'Exactly one complete current DNS getter is required.');
  const get = getters[0][0];
  assert.doesNotMatch(get, /\b(?:dns_routing_snapshot|get_dns|get_multiwan|smartdns_installed)\s*\(|"(?:routing|username|password|password_set|reason)"/);
  assert.match(get, /add_string\(out, "contract", "fixed53-page-v2"\)/);
  assert.match(get, /add_bool\(out, "runtime_verified", false\)/);
  assert.equal([...get.matchAll(/"runtime_verified"/g)].length, 1);
  assert.match(get, /dns_page_integer\(ctx, main, "port", out, "listen_port", 65535, e\)/);
  assert.match(get, /add_bool\(out, "service_configured", !strcmp\(option\(ctx, main, "enabled", ""\), "1"\) &&\s*!strcmp\(option\(ctx, main, "port", ""\), "53"\) &&\s*!strcmp\(option\(ctx, main, "auto_set_dnsmasq", ""\), "0"\) &&\s*dns_page_dhcp_ready\(ctx, dnsmasq\)\)/);
});

test('mwan3 classifies SmartDNS by its socket mark on IPv4 regardless of proxy or DoH port', () => {
  const engine = read('src/multiwan.inc');
  const mark = Number(config.match(/#define DNS_UPSTREAM_MARK "(\d+)"/)?.[1]);
  assert.match(engine, /#define MW_RULE\(id, policy, \.\.\.\)[\s\S]*?"family",\s*"ipv4",\s*"use_policy",\s*policy/);
  const rules = [...engine.matchAll(/MW_RULE\(("[^"]+"|mw_smartdns_rule),\s*"r3g_both",([^)]+)\)/g)];
  const matching = rules.filter(([, , fields]) => fields.includes('"fwmark"') && fields.includes('"fwmask"'));
  assert.equal(matching.length, 1, 'Expected one IPv4 socket-mark rule in r3g_both.');
  const [, name, fields] = matching[0];
  assert.equal(name, 'mw_smartdns_rule');
  assert.match(engine, /static const char mw_smartdns_rule\[\] = "r3g_smartdns";/);
  const args = fields.split(',').map(value => value.trim().replaceAll('"', ''));
  const value = key => args[args.indexOf(key) + 1];
  for (const key of ['fwmark', 'fwmask']) {
    const configured = value(key);
    assert.equal(configured === 'DNS_UPSTREAM_MARK' ? mark : Number(configured), mark, key);
  }
  assert(!args.includes('proto') || value('proto') === 'all');
  assert(!args.includes('src_iface') && !args.includes('dest_port'));
  for (const proto of ['tcp', 'udp']) assert(rules.some(([, , fields]) =>
    fields.includes(`"${proto}"`) && /"dest_port",\s*"53(?:,|")/.test(fields)));
});

test('multi-WAN checks fixed53 first and retains the separate legacy forwarding guards without rewriting them', () => {
  const sync = config.match(/static bool dns_prepare_multiwan\([\s\S]*?\n\}/)?.[0];
  assert.match(sync, /!multiwan \|\| !network \|\| !dhcp/);
  const fixed = sync.slice(sync.indexOf('if (!strcmp(option(ctx, dnsmasq, "port", ""), "0"))'), sync.indexOf('bool managed ='));
  assert.match(fixed, /"enabled", ""\), "1"/);
  assert.match(fixed, /"port", ""\), "53"/);
  assert.match(fixed, /"auto_set_dnsmasq", ""\), "0"/);
  assert.match(fixed, /dns_fixed_service_invariant/);
  assert.doesNotMatch(fixed, /set_option\(|dns_smartdns_require\(/);
  assert.match(sync, /"r3g_dns_enabled", false\)[\s\S]*?"127\.0\.0\.1#6053"\)\) \{[\s\S]*?if \(!\*wan2_port\(ctx, network\)\) return true/);
  assert.match(sync, /!dns_smartdns_require\(ctx, network, e\)[\s\S]*?"set_mark", ""\), DNS_UPSTREAM_MARK/);
  assert.match(sync, /"noresolv", false[\s\S]*forward->v\.list\.next != forward->v\.list\.prev/);
  assert.match(sync, /if \(!managed\) \{[\s\S]*return !\*wan2_port\(ctx, network\) \|\| dns_unavailable/);
  assert.doesNotMatch(sync, /get_dns\(/);
  assert.match(sync, /"noresolv", \*wan2_port\(ctx, network\) \? "1" : "0"/);
  const save = read('src/multiwan_apply.inc');
  assert.match(save, /dns_prepare_multiwan\(ctx, &ch, e\)[\s\S]*?mw_backup\(&snap\)[\s\S]*?commit_changes\(ctx, &ch, e\)/);
});
