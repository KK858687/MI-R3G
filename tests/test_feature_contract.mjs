// SPDX-License-Identifier: GPL-2.0-only
// Static API/source contract checks for the next R3G v1 network feature set.
// These do not execute CGI, UCI, swconfig, procd, Linux, or target hardware.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const design = fs.readFileSync(path.join(ROOT, 'docs/DESIGN.md'), 'utf8');
const main = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/src/main.c'), 'utf8');
const config = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/src/config.c'), 'utf8');
const app = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/files/www/assets/app.js'), 'utf8');
const css = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/files/www/assets/app.css'), 'utf8');
const html = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/files/www/index.html'), 'utf8');
const FEATURE_ACTIONS = ['vlan', 'ipv6', 'routes'];
const CORE_CONFIG_ACTIONS = ['network', 'wifi', 'dhcp', ...FEATURE_ACTIONS];
const LEGACY_ACTIONS = [...CORE_CONFIG_ACTIONS, 'dns', 'nat'];
const ORDINARY_ACTIONS = ['firewall', 'system'];
const UI_CONFIG_ACTIONS = [...CORE_CONFIG_ACTIONS, 'dns', 'ddns', ...ORDINARY_ACTIONS];
const EXPECTED_BACKEND_ACTIONS = [...LEGACY_ACTIONS, 'ddns', ...ORDINARY_ACTIONS];
const DDNS_PROVIDERS = [
  ['cloudflare', 'Cloudflare'], ['3322', '3322'], ['oray', '花生壳'],
  ['dnspod', 'DNSPod'], ['aliyun', '阿里云'], ['custom', '自定义']
];
// NAT has real GET/POST handlers, but no implemented configuration view
// yet. Keep that explicit gap exact; never hide newly dispatched actions with a
// subset comparison or turn this backend-only boundary into a working menu.
const BACKEND_ONLY_ACTIONS = ['nat'];
const DHCP_SERVER_FIELDS = ['id', 'interface', 'ipaddr', 'netmask', 'gateway', 'dns',
  'start', 'limit', 'leasetime', 'disabled'];
const DHCP_BLACKLIST_FIELDS = ['mac', 'disabled'];
const ROUTE_GET_FIELDS = ['protocol', 'target', 'mask', 'distance', 'metric', 'gateway', 'interface'];
const ROUTE_POST_FIELDS = ['family', 'target', 'mask', 'gateway', 'metric', 'interface', 'enabled'];

function cFunction(source, name) {
  const declaration = new RegExp(`\\bfunction\\s+${name}\\s*\\(`).exec(source) ||
    new RegExp(`\\b${name}\\s*\\([^;{}]*\\)\\s*\\{`).exec(source);
  assert(declaration, `Missing function ${name}`);
  const declarationName = declaration[0].startsWith('function')
    ? declaration.index + declaration[0].indexOf(name) : declaration.index;
  const openingParen = source.indexOf('(', declaration.index);
  const skipQuoted = index => {
    const quote = source[index++];
    while (index < source.length) {
      if (source[index] === '\\') { index += 2; continue; }
      if (source[index++] === quote) break;
    }
    return index;
  };
  let cursor = openingParen + 1;
  let parens = 1;
  while (cursor < source.length && parens) {
    if (source[cursor] === '"' || source[cursor] === "'" || source[cursor] === '`') {
      cursor = skipQuoted(cursor);
      continue;
    }
    if (source.startsWith('//', cursor)) {
      cursor = source.indexOf('\n', cursor + 2);
      if (cursor < 0) cursor = source.length;
      continue;
    }
    if (source.startsWith('/*', cursor)) {
      const end = source.indexOf('*/', cursor + 2);
      cursor = end < 0 ? source.length : end + 2;
      continue;
    }
    if (source[cursor] === '(') parens++;
    else if (source[cursor] === ')') parens--;
    cursor++;
  }
  while (/\s/.test(source[cursor] || '')) cursor++;
  assert.equal(source[cursor], '{', `Missing body for function ${name}`);
  const bodyStart = cursor;
  let depth = 0;
  cursor = bodyStart;
  while (cursor < source.length) {
    if (source[cursor] === '"' || source[cursor] === "'" || source[cursor] === '`') {
      cursor = skipQuoted(cursor);
      continue;
    }
    if (source.startsWith('//', cursor)) {
      cursor = source.indexOf('\n', cursor + 2);
      if (cursor < 0) cursor = source.length;
      continue;
    }
    if (source.startsWith('/*', cursor)) {
      const end = source.indexOf('*/', cursor + 2);
      cursor = end < 0 ? source.length : end + 2;
      continue;
    }
    if (source[cursor] === '{') depth++;
    else if (source[cursor] === '}' && --depth === 0) return source.slice(declarationName, cursor + 1);
    cursor++;
  }
  assert.fail(`Unclosed function ${name}`);
}

function viewInventory(name) {
  const match = new RegExp(`^  const ${name} = \\[([^\\]]*)\\];`, 'm').exec(app);
  assert(match, `Missing ${name} inventory`);
  const views = [...match[1].matchAll(/'([^']+)'/g)].map(item => item[1]);
  assert.equal(views.length, new Set(views).size, `${name} must not repeat views.`);
  return views;
}

// cFunction returns the declaration from its name (not the `function` token).
// Add that token before evaluating the real production helper; do not invent a
// second mapping in the test.
const configAction = vm.runInNewContext(`(function ${cFunction(app, 'configAction')})`, {}, { timeout: 1000 });
const sortedUnique = values => [...new Set(values)].sort();
const actionNames = source => [...source.matchAll(/!strcmp\(\s*action,\s*"([^"]+)"\s*\)/g)].map(match => match[1]);
test('design documents the exact new network, route and DHCP API field names', () => {
  assert.match(design, /network\.wan\.macaddr/);
  assert.match(design, /network\.lan\.macaddr/);
  assert.match(design, /vlan[\s\S]*?ipv6[\s\S]*?routes/);
  assert.match(design, /R3G v1[\s\S]*?swconfig[\s\S]*?lan1[\s\S]*?lan2[\s\S]*?wan/);
  assert.match(design, /ipv4[\s\S]*?ipv6[\s\S]*?protocol[\s\S]*?distance/);
  assert.match(design, /servers:\s*\[\{[^}]*id[^}]*interface[^}]*ipaddr[^}]*netmask[^}]*gateway[^}]*dns[^}]*start[^}]*limit[^}]*leasetime[^}]*disabled/);
  assert.match(design, /blacklist:\s*\{[^}]*ipv4:\s*\[\{mac,disabled\}\][^}]*ipv6:\s*\[\{mac,disabled\}\]/);
  assert.match(design, /IPv6[\s\S]*?DHCPv6[\s\S]*?UDP[\s\S]*?源 MAC/);
  assert.match(design, /不提供 DUID denylist/);
});

test('configuration UI inventory maps to direct commits while legacy recovery remains separate', () => {
  assert.doesNotMatch(app, /\bREVERSIBLE_VIEWS\b/,
    'Configuration pages must not retain a separate guarded/reversible-save inventory.');
  assert.doesNotMatch(app, /\bapi\('apply\.(?:status|confirm|revert)'/,
    'Only backend recovery tests may operate on pre-existing legacy transactions.');
  assert.deepEqual(sortedUnique(viewInventory('CONFIG_VIEWS').map(view => configAction(view))),
    UI_CONFIG_ACTIONS.sort());
  const set = cFunction(config, 'config_set').replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, '');
  assert.doesNotMatch(set, /\bguarded\b\s*=/, 'config_set must not classify actions into a pending/guarded save path.');
  for (const symbol of ['save_pending', 'pending_description', 'random_hex',
    'watchdog_healthy', 'watchdog_still_healthy', 'R3G_APPLY_SECONDS']) {
    assert.doesNotMatch(set, new RegExp(`\\b${symbol}\\b`),
      `Direct configuration saves must not call ${symbol}.`);
  }
  assert.match(set, /commit_changes\(ctx,\s*&?ch,\s*e\)/,
    'Direct configuration saves must commit the prepared changes.');
   assert.doesNotMatch(set, /create_snapshot\(/, 'Direct configuration saves must not create a rollback snapshot.');
   assert.match(set, /reload_pending\(action\)/, 'Direct saves must synchronously attempt the required bounded service reload.');
   assert.doesNotMatch(set, /finish_snapshot\(/, 'Direct configuration saves must not retire a snapshot.');
  assert(set.indexOf('apply_is_pending()') >= 0 &&
    set.indexOf('apply_is_pending()') < set.indexOf('prepare_network('),
  'A stale pre-existing legacy transaction must still block new writes before preparation.');
  assert.match(set, /add_bool\(out,\s*"applied",\s*true\)/,
    'Direct configuration saves must return applied=true rather than a pending envelope.');
  for (const action of BACKEND_ONLY_ACTIONS) {
    assert(!html.includes(`data-view="${action}"`) && !html.includes(`data-config="${action}"`),
      `${action} must not be advertised as a working configuration view before its UI exists.`);
  }
});

test('route and DHCP submenu aliases keep the dhcp, routes and ipv6 API action names', () => {
  const views = viewInventory('CONFIG_VIEWS');
  const actions = new Set(views.map(view => configAction(view)));
  for (const action of ['dhcp', 'routes', 'ipv6']) {
    assert(actions.has(action), `The UI must retain the ${action} configuration/API action.`);
  }
  assert(views.includes('static-routes') && views.includes('dhcp-static') && views.includes('dhcp-blacklist') && views.includes('dhcp-clients'),
    'Static routes, DHCP static leases, DHCP blacklist and DHCP clients remain separate views.');
  for (const alias of ['static-routes', 'dhcp-static', 'dhcp-blacklist', 'dhcp-clients']) {
    assert(html.includes(`data-view="${alias}"`), `Missing ${alias} submenu navigation.`);
    assert.equal(configAction(alias), alias === 'static-routes' ? 'routes' : 'dhcp',
      `${alias} must reuse its real configuration action, not an invented API endpoint.`);
  }
  for (const id of ['routes-tab-ipv4', 'routes-tab-ipv6', 'routes-ipv4-panel', 'routes-ipv6-panel',
    'vlan-port-tabs',
    'ipv6-wan-enabled', 'ipv6-lan-enabled',
    'dhcp-server-tabs', 'dhcp-static-form', 'dhcp-blacklist-form', 'dhcp-clients-form', 'dhcp-clients-body', 'dhcp-blacklist-tab-ipv4',
    'dhcp-blacklist-tab-ipv6', 'dhcp-blacklist-ipv4-panel', 'dhcp-blacklist-ipv6-panel'])
    assert(html.includes(`id="${id}"`), `Missing UI restructure ID: ${id}`);
  assert.match(html, /<th\b[^>]*>优先级<\/th>/, 'Route metric must be displayed as 优先级.');
  assert.match(html, /id="view-dhcp-blacklist"[^>]*aria-label="DHCP黑名单"/,
    'The exact DHCP blacklist page title is DHCP黑名单, without an internal space.');
  assert.match(html, /<div class="panel-heading"><h2>DHCP黑名单<\/h2>/);
  assert.match(html, /<form\b(?=[^>]*id="dhcp-static-form")(?=[^>]*data-config="dhcp")[^>]*>/);
  assert.match(html, /<form\b(?=[^>]*id="dhcp-blacklist-form")(?=[^>]*data-config="dhcp")[^>]*>/);
  assert.match(html, /<form\b(?=[^>]*id="dhcp-clients-form")(?=[^>]*data-config="dhcp")[^>]*>/);
  for (const family of ['IPv4', 'IPv6']) {
    const table = html.match(new RegExp(`<table\\b[^>]*aria-label="${family} DHCP(?:v6)? ?黑名单"[^>]*>[\\s\\S]*?<\\/table>`))?.[0];
    assert(table, `Missing ${family} DHCP blacklist table.`);
    assert.deepEqual([...table.matchAll(/<th\b[^>]*>([^<]*)<\/th>/g)].map(match => match[1]),
      ['状态', '客户端 MAC 地址', '设备名称', '操作'],
      `${family} blacklist must keep the MAC/name swap in four real cells.`);
  }
  assert.match(html, /<form\b(?=[^>]*id="routes-form")(?=[^>]*data-config="routes")[^>]*>/);
  for (const [family, third] of [['IPv4', '子网掩码'], ['IPv6', '前缀长度']]) {
    const table = html.match(new RegExp(`<table\\b[^>]*route-status-table[^>]*>[\\s\\S]*?<\\/table>`))?.[0];
    assert(table, `Missing ${family} route status table.`);
    const panel = family === 'IPv4' ? html.match(/id="routes-ipv4-panel"[\s\S]*?<\/section>/)?.[0] :
      html.match(/id="routes-ipv6-panel"[\s\S]*?<\/section>/)?.[0];
    assert(panel, `Missing ${family} route panel.`);
    assert.equal((panel.match(/<th\b/g) || []).length, 7, `${family} route table must have seven real columns.`);
    assert.deepEqual([...panel.matchAll(/<th\b[^>]*>([^<]*)<\/th>/g)].map(match => match[1]),
      ['协议', '目标地址', third, '距离', '优先级', '网关', '接口']);
  }
  assert.match(html, /id="ipv6-wan-enabled"[^>]*type="checkbox"/);
  assert.match(html, /id="ipv6-lan-enabled"[^>]*type="checkbox"/);
  assert.match(html, /<label[^>]*for="ipv6-wan-enabled"[^>]*>WAN IPv6<\/label>/);
  assert.match(html, /<label[^>]*for="ipv6-lan-enabled"[^>]*>LAN IPv6<\/label>/);
  assert.match(html, /<form\b(?=[^>]*id="ipv6-form")(?=[^>]*data-config="ipv6")[^>]*>[\s\S]*?ipv6-wan-enabled[\s\S]*?ipv6-lan-enabled/);
  assert.match(app, /api\('vlan', \{ signal: controller\.signal \}\)/,
    'DHCP server interface choices must be derived from the VLAN API response.');
  assert.match(app, /\['lan1', 'lan', 'LAN 1/);
  assert.match(app, /\['lan2', 'r3g_lan2', 'LAN 2/);
  assert.match(app, /\['wan', 'lan1', 'lan2'\]/,
    'VLAN port tabs must be ordered WAN, LAN 1, LAN 2.');
  assert.match(app, /routeInterfaces\s*=\s*\[/,
    'Static route interface selector choices must be derived while reading VLAN configuration.');
  assert.match(app, /return port\.enabled && \(id !== 'lan2' \|\| Number\(lan2\.vid\) !== Number\(lan1\.vid\)\)/,
    'Shared VLAN IDs must not expose a distinct LAN2 interface endpoint.');
  assert.match(design, /共享 VID 不创建独立 `r3g_lan2` 服务端点/);
  assert.match(design, /活动 DHCP 服务.*调整或停用 DHCP/);
  assert.match(app, /const iface = element\('select'\); iface\.id = 'route-' \+ index \+ '-interface'/,
    'Static route interface is a selector, not arbitrary free text.');
  assert.match(app, /routeInterfaces\.forEach\(\(\[value,\s*label\]\)\s*=>\s*option\(iface,\s*value,\s*label\)\)/);
  assert.match(config, /Enabled static routes and new routes must use an enabled R3G v1 WAN, LAN1 or separate LAN2 VLAN/);
  assert.match(config, /LAN1 and LAN2 sharing one VLAN must use the same router IPv4 address and mask/);
  assert.match(config, /A separate enabled LAN2 VLAN requires its own IPv4 address and subnet mask/);
  assert.match(config, /Disable or remove the active LAN2 DHCP server before sharing or disabling its VLAN/);
  assert.match(config, /Disable or update the active LAN2 DHCP server before changing its VLAN subnet/);
  assert.match(config, /Only LAN1 and LAN2 may share a VLAN; WAN and routed VLANs must remain distinct/);
  assert.match(config, /if \(separate_lan2 && !lan_zone\)[\s\S]*existing LAN firewall zone is required/);
  assert.match(app, /function configAction\(key\)[\s\S]*?return key;/,
    'Route interface selection must not rename the routes API action.');
  const validateBlacklist = cFunction(config, 'mac_array_validate');
  const updateBlacklist = cFunction(config, 'update_blacklist_kind');
  for (const field of DHCP_BLACKLIST_FIELDS) {
    assert(validateBlacklist.includes(`"${field}"`), `DHCP blacklist entry field is missing: ${field}`);
  }
  assert.match(validateBlacklist, /bool_field\(item,\s*"disabled"/,
    'Each blacklist rule must carry a boolean disabled state.');
  assert.match(updateBlacklist, /set_option\(ctx,\s*rule,\s*"enabled",\s*disabled\s*\?\s*"0"\s*:\s*"1"/,
    'A disabled blacklist item must remain a configured firewall rule with enforcement disabled.');
  assert.match(updateBlacklist, /rule\s*=\s*named_section\(ctx,\s*firewall,\s*id,\s*"rule"\)/,
    'Blacklist toggles update the retained managed rule rather than replacing it with a different section.');
  assert.match(app, /typeof item\.disabled === 'boolean'/,
    'Frontend DHCP responses must validate the blacklist rule state.');
  const appendBlacklist = cFunction(app, 'appendBlacklistRow');
  assert.match(appendBlacklist, /makeStatusToggle\(entry\.disabled !== true,/);
  assert.doesNotMatch(appendBlacklist, /option\(enabled,/,
    'Blacklist status must be an immediately actionable text button, never an enabled/disabled select.');
  assert.match(appendBlacklist, /黑名单规则状态/);
  assert.match(appendBlacklist, /设备名称|blacklistDeviceName|blacklist-device-name/i,
    'Blacklist rows need a derived device-name cell, not a new API field.');
  assert.match(appendBlacklist, /blacklist-device-name[\s\S]*?tr\.append|tr\.append[\s\S]*?blacklist-device-name/i,
    'Blacklist rendering must keep four real cells including the derived name.');
  const emptyBlacklist = cFunction(app, 'updateEmptyBlacklist');
  assert.match(emptyBlacklist, /colSpan\s*=\s*4/,
    'Blacklist empty states must span status, name, MAC and action columns.');
  const collectBlacklist = cFunction(app, 'collectDhcpBlacklist');
  assert.match(collectBlacklist, /return\s*\{\s*mac,\s*disabled:\s*row\.enabled\.value\s*===\s*'disabled'\s*\}/);
  assert.doesNotMatch(collectBlacklist, /return\s*\{[^}]*\bname\b/,
    'Derived blacklist names must never be serialized into the {mac,disabled} API.');
  assert.match(app, /(?:status|clients)[\s\S]{0,240}(?:name|设备名称)[\s\S]{0,240}(?:blacklist|黑名单)/i,
    'Blacklist device names must be derived from available status/lease data.');
  assert.match(app, /(?:blacklistButton|data-dhcp-client-action)[\s\S]{0,500}(?:移除黑名单|remove-blacklist)/,
    'Client blacklist quick actions must have a real removal state.');
  assert.match(app, /(?:remove-blacklist|移除黑名单)[\s\S]{0,900}(?:confirmDynamicDelete|askConfirm)/,
    'Removing a client blacklist rule must require the existing confirmation dialog.');
  assert.doesNotMatch(app, /if\s*\(assignment\.static\)\s+controls\.append\(/,
    'Static and blacklist quick actions must retain one stable DOM order.');
  const dhcpConfig = JSON.parse(fs.readFileSync(path.join(ROOT, 'config/sources.lock.json'), 'utf8'));
  assert(dhcpConfig.feeds.some(feed => typeof feed.reason === 'string' && feed.reason.includes('dnsmasq')),
    'Pinned source inventory must explicitly account for dnsmasq.');
  const designContract = design.match(/固定 LEDE commit[\s\S]*?不是目标 dnsmasq 运行\/实际客户端验收/);
  assert(designContract, 'Design must distinguish pinned dnsmasq source inspection from runtime/client evidence.');
  assert.match(design, /leases\[\].*?\{id,name,mac,ip,disabled,dns\}/);
  assert.match(design, /dhcp_option` 6/);
  assert.match(design, /dnsmasq 2\.93 源归档 SHA-256 `0c00d4e5c97c8306e5fb932b348b34269c9c29a0e7df0e8e82958b407092bc19`/);
  assert.match(design, /src\/dhcp-common\.c` 的 `option_filter\(\)`/);
  assert.match(design, /不是目标 dnsmasq 运行\/实际客户端验收/);
  const leaseDnsSet = cFunction(config, 'lease_dns_set');
  const leaseDnsClear = cFunction(config, 'lease_dns_clear');
  const prepareDhcp = cFunction(config, 'prepare_dhcp');
  assert.match(leaseDnsSet, /if \(!json_object_array_length\(dns\)\) return lease_dns_clear\(ctx, dhcp, host, e\)/,
    'An empty per-host DNS list must restore service-DNS inheritance.');
  assert.match(leaseDnsSet, /snprintf\(option_value, sizeof\(option_value\), "6"\)/,
    'Per-host DNS overrides must be encoded as dnsmasq DHCP option 6.');
  assert.match(leaseDnsSet, /set_option\(ctx, tag, "r3g_lease_dns", "1"/);
  assert.match(leaseDnsSet, /set_option\(ctx, tag, "r3g_host", host->e\.name/);
  assert.match(leaseDnsSet, /delete_option\(ctx, tag, "dhcp_option", e\)/);
  assert.match(leaseDnsSet, /add_list\(ctx, tag, "dhcp_option", option_value, e\)/);
  assert.match(leaseDnsSet, /set_option\(ctx, host, "r3g_dns_tag", tag->e\.name, e\)/);
  assert.match(leaseDnsClear, /replace_exact_option\(ctx, host, "tag", tag_id, NULL/);
  assert.match(leaseDnsClear, /delete_option\(ctx, host, "r3g_dns_tag", e\)/);
  assert.match(leaseDnsClear, /delete_section\(ctx, tag, e\)/);
  assert.match(prepareDhcp, /r->dns_present = json_object_object_get_ex\(h, "dns", &r->dns\)/);
  assert.match(prepareDhcp, /if \(r->dns_present && !lease_dns_set\(ctx, p, r->section, r->dns, e\)\) return false/);
  const routeTableFunction = cFunction(app, 'routeTable');
  assert.match(routeTableFunction, /tr\.append\([^;]*cell\(route\.interface/,
    'Read-only route rows must retain all seven API columns.');
  assert.match(routeTableFunction, /emptyRow\(body,\s*7,/,
    'Empty IPv4 and IPv6 route states must span all seven columns.');
});

test('feature implementation keeps its complete dispatched API inventories and C field contracts synchronized', () => {
  const actionBlock = cFunction(main, 'config_action');
  const advertised = [...actionBlock.matchAll(/!strcmp\(\s*s,\s*"([^"]+)"\s*\)/g)].map(match => match[1]);
  const get = cFunction(config, 'config_get');
  const set = cFunction(config, 'config_set');
  const expected = EXPECTED_BACKEND_ACTIONS.sort();
  assert.deepEqual(advertised.sort(), expected, 'main.c must advertise the exact implemented configuration action set.');
  const getters = [...get.matchAll(/!strcmp\(\s*action,\s*"([^"]+)"\s*\)\)\s*o\s*=\s*get_(\w+)\(ctx,\s*e\)/g)];
  assert.deepEqual(getters.map(match => match[1]).sort(), expected, 'Every advertised action needs a real GET dispatch.');
  for (const [, action, handler] of getters) assert.equal(handler, action, `GET ${action} handler mismatch.`);
  const preparers = [...set.matchAll(/!strcmp\(\s*action,\s*"([^"]+)"\s*\)\)\s*prepared\s*=\s*prepare_(\w+)\(ctx,\s*body,\s*&ch,\s*e\)/g)];
  assert.deepEqual(sortedUnique(preparers.map(match => match[1])), expected,
    'Every advertised action needs a real POST dispatch.');
  for (const [, action, handler] of preparers) assert.equal(handler, action, `POST ${action} preparer mismatch.`);
  for (const action of expected)
    assert.equal(preparers.filter(match => match[1] === action).length, 1,
      `${action} must be prepared exactly once for a direct configuration commit.`);

  const getNetwork = cFunction(config, 'get_network');
  const prepareNetwork = cFunction(config, 'prepare_network');
  assert.match(getNetwork, /"macaddr"/, 'Network GET must return both clone fields.');
  assert.match(prepareNetwork, /"macaddr"/, 'Network POST must accept the clone fields.');
  assert.match(prepareNetwork, /v_mac/, 'Network clone values must use the existing MAC validator.');

  for (const field of DHCP_SERVER_FIELDS) assert(config.includes(`"${field}"`), `DHCP server field missing: ${field}`);
  for (const field of ['servers', 'blacklist', 'ipv4', 'ipv6', 'mac'])
    assert(config.includes(`"${field}"`), `DHCP blacklist/server contract missing: ${field}`);
  for (const field of ['ipv4', 'ipv6', ...ROUTE_GET_FIELDS, ...ROUTE_POST_FIELDS])
    assert(config.includes(`"${field}"`), `Route contract field missing: ${field}`);
  for (const port of ['lan1', 'lan2', 'wan'])
    assert(config.includes(`"${port}"`), `R3G v1 swconfig port missing: ${port}`);
});

test('DDNS uses the exact six-provider, write-only bounded contract and honest table controls', () => {
  const providerInventory = app.match(/const DDNS_PROVIDERS = \[([\s\S]*?)\];/)?.[1];
  assert(providerInventory, 'Missing DDNS provider inventory.');
  const providers = [...providerInventory.matchAll(/\[\s*'([^']+)'\s*,\s*'([^']+)'\s*\]/g)]
    .map(match => [match[1], match[2]]);
  assert.deepEqual(providers, DDNS_PROVIDERS, 'DDNS provider inventory must be exactly the six supported labels.');
  assert.match(app, /const MAX_DDNS_SERVICES = 8\b/);

  const validConfig = cFunction(app, 'validConfig');
  assert.match(validConfig, /key === 'ddns'/);
  assert.match(validConfig, /typeof data\.available === 'boolean'/);
  assert.match(validConfig, /data\.max_services === MAX_DDNS_SERVICES/);
  assert.match(validConfig, /Array\.isArray\(data\.interfaces\)/);
  assert.match(validConfig, /Array\.isArray\(data\.services\) && data\.services\.length <= MAX_DDNS_SERVICES/);
  assert.match(validConfig, /item\.ip_source === 'network'/);
  assert.match(validConfig, /\['wan', 'wan6'\]\.includes\(item\.interface\)/);
  assert.match(validConfig, /item\.ip_network === item\.interface/);
  assert.match(validConfig, /credentials_set.*username_set.*password_set.*token_set.*update_url_set/);
  assert.match(validConfig, /noSecrets/);

  const ddnsView = html.match(/<section id="view-ddns"[\s\S]*?<\/section>/)?.[0];
  assert(ddnsView, 'Missing Dynamic DNS view.');
  assert.match(ddnsView, /<form\b(?=[^>]*id="ddns-form")(?=[^>]*data-config="ddns")[^>]*>/);
  assert.deepEqual(
    [...ddnsView.matchAll(/<th[^>]*>([^<]*)<\/th>/g)].map(match => match[1]),
    ['选择', '序号', '名称', '服务商', '域名', '解析设置', '解析网卡', 'MAC', '更新结果', '操作']
  );
  assert.match(ddnsView, /id="ddns-unavailable"/);
  for (const id of ['ddns-import', 'ddns-export'])
    assert.doesNotMatch(ddnsView, new RegExp(`\\bid="${id}"\\b`),
      `${id} must not be advertised without an import/export contract.`);
  assert.doesNotMatch(ddnsView, /data-(?:import|export)|onclick=/i);

  const append = cFunction(app, 'appendDdnsRow');
  assert.match(append, /service\.interface/);
  assert.match(append, /未知（未提供运行证据）/);
  assert.match(append, /makeStatusToggle\(service\.enabled/);
  assert.match(append, /confirmDynamicDelete/);
  const editor = cFunction(app, 'renderDdnsEditor');
  assert.match(editor, /\['username', '账户', 'username_set'\]/);
  assert.match(editor, /\['token', 'Cloudflare API Token', 'token_set'\]/);
  assert.match(editor, /makeInput\('ddns-' \+ key,\s*'password'\)/,
    'Credential editor IDs are generated from the canonical credential key list.');
  assert.match(editor, /不会读取或回填/);
  const collect = cFunction(app, 'collectDdns');
  assert.match(collect, /ddnsPayload/);
  assert.doesNotMatch(collect, /return\s*\{[^}]*\b(?:password|token|update_url)\b/);
});

test('static CSS keeps real DHCP header cells, suppresses synthetic cells and centers all header families', () => {
  // Source contracts only: no browser geometry/computed style is claimed.
  const rules = [...css.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/([^{}]+)\{([^{}]*)\}/g)].map(match => ({
    selectors: match[1].trim().split(',').map(selector => selector.trim()),
    declarations: match[2], index: match.index
  }));
  const hasDeclaration = (rule, property, value) =>
    new RegExp(`(?:^|;)\\s*${property}\\s*:\\s*${value}\\s*(?:;|$)`).test(rule.declarations);
  const tableSelectors = /(?:data-table|route-editor-table|lease-table|blacklist-section|leases-body|blacklist-ipv[46]-body)/;
  const pseudoCellRules = rules.filter(rule => rule.selectors.some(selector =>
    tableSelectors.test(selector) && /::(?:before|after)/.test(selector)));
  assert(!pseudoCellRules.some(rule => /(?:^|;)\s*content\s*:\s*(?!none\b)/.test(rule.declarations) ||
    /(?:^|;)\s*display\s*:\s*(?:block|table-cell|grid|flex)\b/.test(rule.declarations)),
    'Column-header tables must not create synthetic cells with generated content or visible pseudo display.');
  assert(!rules.some(rule => rule.selectors.some(selector =>
    tableSelectors.test(selector) && /(?:thead|tbody|leases-body|blacklist-ipv[46]-body).*tr/.test(selector)) &&
      /(?:^|;)\s*display\s*:\s*(?:grid|flex)\b/.test(rule.declarations)),
    'Column-header table rows must remain real table-row/table-cell layout, never flex/grid rows.');
  assert(rules.some(rule => rule.selectors.includes('.data-table') &&
    hasDeclaration(rule, 'width', '100%') && hasDeclaration(rule, 'table-layout', 'fixed')),
    'Column-header tables must span the panel and distribute columns.');
  assert(rules.some(rule => rule.selectors.includes('.table-scroll') &&
    /(?:^|;)\s*overflow-x\s*:\s*auto/.test(rule.declarations)),
    'Narrow screens must scroll the table rather than replace cells with synthetic layout.');
  const headerSelectors = ['.data-table thead th', '.route-editor-table>thead>tr>th',
    '#view-dhcp-static .lease-table>thead>tr>th', '.blacklist-section .lease-table>thead>tr>th'];
  for (const selector of headerSelectors) {
    const alignment = rules.filter(rule => rule.selectors.includes(selector) && /(?:^|;)\s*text-align\s*:/.test(rule.declarations)).at(-1);
    assert(alignment && hasDeclaration(alignment, 'text-align', 'center(?:\\s*!important)?'),
      `${selector} must explicitly center header text.`);
  }
  const bodyAlignment = rules.find(rule => rule.selectors.includes('.data-table thead th') &&
    rule.selectors.includes('.data-table tbody td'));
  assert(bodyAlignment && hasDeclaration(bodyAlignment, 'text-align', 'center\\s*!important'),
    'All column-header table body cells, including routes and actions, must be centered.');
  assert.doesNotMatch(css, /\.detail-table\s+th[^{]*\{[^}]*text-align\s*:\s*center/,
    'Settings key/value detail rows do not need to be changed by table-column alignment.');
  const clientActions = rules.filter(rule => rule.selectors.some(selector =>
    selector.includes('.client-quick-actions') || selector.includes('.client-static-button') ||
    selector.includes('.client-blacklist-button')));
  assert(clientActions.some(rule => /(?:^|;)\s*(?:width|min-width|flex(?:-basis)?|grid-template-columns)\s*:/.test(rule.declarations)),
    'Client quick-action buttons need fixed slots/widths so their positions do not jump.');
  assert(rules.some(rule => rule.selectors.some(selector => selector.includes('.client-actions')) &&
    /(?:^|;)\s*(?:width|min-width)\s*:/.test(rule.declarations)),
    'The client action column needs a fixed width.');
  assert.doesNotMatch(app, /createElement\(['"]style['"]\)|insertRule\(/,
    'Header repair belongs in static CSS, not injected synthetic styles.');
});
