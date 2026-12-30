// SPDX-License-Identifier: GPL-2.0-only
// DNS page behavior and UCI source contracts; no CGI, DNS or network traffic.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const read = name => readFileSync(new URL('../package/r3g-ui/' + name, import.meta.url), 'utf8');
const source = read('files/www/assets/app.js');
const config = read('src/config.c');
const html = read('files/www/index.html');
const routing = {
  available: true, enabled: true, mode: 'failover', primary: 'wan2', weight1: 2, weight2: 1,
  failover_wan: true, failover_wan2: true,
  status: { wan: 'online', wan2: 'offline' }, smartdns_available: true, smartdns_marked: true,
  smartdns_policy: true, wan2_peer_dns: true, proxy_configured: true
};

function harness() {
  const startup = /\n  createCharts\(\);\n  bindEvents\(\);\n  void bootstrap\(\);\n\}\)\(\);\s*$/;
  assert.match(source, startup);
  const nodes = new Map();
  function node(id) {
    if (!nodes.has(id)) nodes.set(id, { value: '', checked: false, textContent: '', disabled: false });
    return nodes.get(id);
  }
  const context = vm.createContext({ URLSearchParams, TextEncoder, AbortController,
    window: { location: { search: '', protocol: 'https:' } }, navigator: { onLine: true },
    document: { getElementById: node, querySelector: s => node(s.match(/\[id="([^"]+)"\]/)?.[1]), querySelectorAll: () => [] } });
  vm.runInContext(source.replace(startup, `
    globalThis.app = { state, syncDnsControls, collectDns, dnsPayloadFromBaseline };
  })();`), context, { timeout: 1000 });
  const { app } = context;
  app.state.ready.add('dns');
  app.state.session = { authenticated: true };
  app.state.config.dns = { routing: structuredClone(routing), blacklist_domains: [], whitelist_domains: [],
    blacklist_urls: [], whitelist_urls: [], rules: [], overrides: [] };
  node('dns-enabled').checked = true;
  node('dns-mode').value = 'multi';
  node('dns-mode').options = ['udp', 'multi', 'doh', 'proxy'].map(value => ({ value }));
  node('dns-cache-size').value = '1500';
  node('dns-primary').value = '192.0.2.53';
  return { app, node, route: app.state.config.dns.routing, sync: app.syncDnsControls };
}

test('DNS shows the saved policy and health snapshot without guessing the active path', () => {
  const { node, sync, route, app } = harness();
  const status = node('dns-routing'), help = node('dns-routing-help'), warning = node('dns-routing-warning');
  sync();
  assert.match(status.textContent, /故障切换（优先 WAN2）.*读取时：WAN 在线，WAN2 离线/);
  assert.match(help.textContent, /新连接仅可选 WAN。.*IPv6 上游由路由器本机路由决定/);
  assert.equal(warning.hidden, true);
  route.mode = 'balance'; route.status.wan = 'offline';
  sync();
  assert.match(status.textContent, /负载均衡.*WAN : WAN2 = 2 : 1/);
  assert.match(warning.textContent, /两条线路均离线/);
  route.status.wan = 'unknown'; sync();
  assert.match(warning.textContent, /无法确认可用出口/);
  route.enabled = false; sync();
  assert.match(status.textContent, /多WAN 已停用.*原 WAN/);
  assert.equal(warning.hidden, true);
  route.available = false; sync();
  assert.match(status.textContent, /策略暂不可用/);
  route.available = true; route.enabled = true; route.status.wan = ['online']; sync();
  assert.match(status.textContent, /策略暂不可用/);
  app.state.ready.delete('dns'); sync();
  assert.match(status.textContent, /尚未读取/);
});

test('DNS respects the primary line failover switch and does not infer it from a missing field', () => {
  const { node, sync, route } = harness();
  const help = node('dns-routing-help'), warning = node('dns-routing-warning');
  for (const primary of ['wan', 'wan2']) {
    const secondary = primary === 'wan' ? 'wan2' : 'wan';
    route.mode = 'failover'; route.primary = primary;
    route.status = { [primary]: 'offline', [secondary]: 'online' };
    route[`failover_${secondary}`] = true;
    route[`failover_${primary}`] = false;
    sync();
    assert.match(warning.textContent, new RegExp(`${primary.toUpperCase()} 已离线且未开启自动切换.*没有可用出口`));
    assert.doesNotMatch(help.textContent, /仅可选/);
    delete route[`failover_${primary}`]; sync();
    assert.match(warning.textContent, /未读取到自动切换设置/);
    assert.doesNotMatch(help.textContent, /仅可选/);
    route[`failover_${primary}`] = true; route[`failover_${secondary}`] = false; sync();
    assert.match(help.textContent, new RegExp(`仅可选 ${secondary.toUpperCase()}。`));
    assert.equal(warning.hidden, true);
    route.mode = 'balance'; route[`failover_${primary}`] = false; sync();
    assert.match(help.textContent, new RegExp(`仅可选 ${secondary.toUpperCase()}。`));
  }
});

test('Automatic DNS, UDP, IPv6-only, encrypted and proxied upstreams have distinct fallback advice', () => {
  const { node, sync, route } = harness();
  const help = node('dns-routing-help'), warning = node('dns-routing-warning');
  node('dns-enabled').checked = false; sync();
  assert.match(warning.textContent, /WAN2 对端 DNS 未绑定线路/);
  route.wan2_peer_dns = false; sync();
  assert.match(warning.textContent, /WAN2 未自动获取 DNS/);
  node('dns-enabled').checked = true;
  node('dns-primary').value = '2001:db8::53';
  node('dns-upstream-3').value = '192.0.2.53'; sync();
  assert.equal(warning.hidden, true);
  node('dns-mode').value = 'udp'; sync();
  assert.match(warning.textContent, /尚无 IPv4 上游/, 'Hidden slots cannot provide fallback.');
  node('dns-mode').value = 'doh'; node('dns-primary').value = 'https://[2001:db8::53]/dns-query'; sync();
  assert.match(warning.textContent, /IPv4 自动切换无法接替 DoH/);
  node('dns-primary').value = 'https://resolver.example/dns-query'; sync();
  assert.match(help.textContent, /需要先解析/);
  node('dns-force-proxy').checked = true; sync();
  assert.match(help.textContent, /后续出口由代理决定/);
  route.smartdns_marked = false; route.smartdns_policy = false; sync();
  assert.match(warning.textContent, /未检测到 SmartDNS 多WAN 策略.*重新保存 DNS 设置/);
});

test('Missing capabilities disable unsupported controls; policy metadata stays out of writes', () => {
  const { node, sync, route, app } = harness();
  const choices = node('dns-mode').options;
  route.proxy_configured = false; node('dns-mode').value = 'doh'; sync();
  assert.doesNotMatch(node('dns-routing-warning').textContent, /尚未配置 SmartDNS 上游代理/);
  assert.deepEqual(choices.map(c => c.disabled), [false, false, false, true]);
  assert.equal(node('dns-force-proxy').disabled, true);
  route.smartdns_available = false; node('dns-mode').value = 'udp'; sync();
  assert.deepEqual(choices.map(c => c.disabled), [false, true, true, true]);
  assert.equal(node('dns-add-rule').disabled, true);
  const fields = app.collectDns(true);
  assert.equal('routing' in fields, false);
  assert.equal('routing' in app.dnsPayloadFromBaseline(app.state.config.dns), false);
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
  const snapshot = config.match(/static void dns_routing_snapshot\([\s\S]*?\n\}/)?.[0];
  assert.match(snapshot, /get_multiwan\(ctx, &ignored\)/);
  assert.match(snapshot, /"failover_wan", "failover_wan2"/);
  assert.doesNotMatch(snapshot, /"username"|"password"|"password_set"|"reason"/);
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

test('Changing multi-WAN after native DNS stages noresolv in the same transaction and preserves loopback', () => {
  const sync = config.match(/static bool dns_prepare_multiwan\([\s\S]*?\n\}/)?.[0];
  assert.match(sync, /!multiwan \|\| !network \|\| !dhcp/);
  assert.match(sync, /"r3g_dns_enabled", false\)[\s\S]*?"127\.0\.0\.1#6053"\)\) \{[\s\S]*?if \(!\*wan2_port\(ctx, network\)\) return true/);
  assert.match(sync, /!dns_smartdns_require\(ctx, network, e\)[\s\S]*?"set_mark", ""\), DNS_UPSTREAM_MARK/);
  assert.match(sync, /"noresolv", false[\s\S]*forward->v\.list\.next != forward->v\.list\.prev/);
  assert.match(sync, /if \(!managed\) \{[\s\S]*return !\*wan2_port\(ctx, network\) \|\| dns_unavailable/);
  assert.doesNotMatch(sync, /get_dns\(/);
  assert.match(sync, /"noresolv", \*wan2_port\(ctx, network\) \? "1" : "0"/);
  const save = read('src/multiwan_apply.inc');
  assert.match(save, /dns_prepare_multiwan\(ctx, &ch, e\)[\s\S]*?mw_backup\(&snap\)[\s\S]*?commit_changes\(ctx, &ch, e\)/);
});
