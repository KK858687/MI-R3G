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
const upnpSource = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/src/upnp.inc'), 'utf8');
const timeSource = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/src/time_groups.inc'), 'utf8');
const limitSource = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/src/connection_limits.inc'), 'utf8');
const macSource = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/src/mac_access_schedule.inc'), 'utf8');
const app = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/files/www/assets/app.js'), 'utf8');
const css = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/files/www/assets/app.css'), 'utf8');
const html = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/files/www/index.html'), 'utf8');
const FEATURE_ACTIONS = ['vlan', 'ipv6', 'routes'];
const CORE_CONFIG_ACTIONS = ['network', 'wifi', 'dhcp', ...FEATURE_ACTIONS];
const GROUP_ACTIONS = { 'ip-groups': 'ip.groups', 'ipv6-groups': 'ipv6.groups', 'mac-groups': 'mac.groups', 'time-groups': 'time.groups' };
const SECURITY_ACTIONS = { 'connection-limits': 'connection.limits', 'mac-access': 'mac.access' };
const UI_CONFIG_ACTIONS = [...CORE_CONFIG_ACTIONS, 'dns', 'nat', 'nat.policies', 'ddns', 'firewall', 'system', 'arp',
  'upnp', ...Object.values(GROUP_ACTIONS), ...Object.values(SECURITY_ACTIONS)];
// NTP is an independent action/form within system settings, not a CONFIG_VIEWS
// entry. WOL is a special GET/POST operation, never a UCI configuration action.
const SYSTEM_SETTINGS_ACTIONS = ['ntp'];
const READ_ONLY_ACTIONS = ['upnp.status'];
const MAPPING_ACTIONS = ['upnp.delete', 'upnp.cleanup'];
const CONFIG_READ_WRITE_ACTIONS = [...UI_CONFIG_ACTIONS, ...SYSTEM_SETTINGS_ACTIONS, 'multiwan'];
const VPN_ACTIONS = ['frp', 'pptp', 'l2tp', 'ikev2', 'wireguard', 'ipsec'].map(name => 'vpn.' + name);
const EXPECTED_BACKEND_ACTIONS = [...CONFIG_READ_WRITE_ACTIONS, ...READ_ONLY_ACTIONS, ...MAPPING_ACTIONS, ...VPN_ACTIONS];
const DDNS_PROVIDERS = [
  ['cloudflare', 'Cloudflare'], ['3322', '3322'], ['oray', '花生壳'],
  ['dnspod', 'DNSPod'], ['aliyun', '阿里云'], ['custom', '自定义']
];
const DHCP_SERVER_FIELDS = ['id', 'interface', 'ipaddr', 'netmask', 'gateway', 'dns',
  'start', 'limit', 'leasetime', 'disabled'];
const DHCP_LEASE_FIELDS = ['id', 'name', 'mac', 'ip', 'netmask', 'dns', 'disabled', 'display_name'];
const DHCP_BLACKLIST_FIELDS = ['mac', 'disabled', 'time_group', 'name'];
const ROUTE_GET_FIELDS = ['protocol', 'target', 'mask', 'distance', 'metric', 'gateway', 'interface'];
const ROUTE_POST_FIELDS = ['family', 'target', 'mask', 'gateway', 'metric', 'interface', 'enabled'];
const NTP_POST_FIELDS = ['enabled', 'use_dhcp', 'servers', 'enable_server', 'interface', 'dhcp_interface'];
const ARP_GET_FIELDS = ['id', 'name', 'ip', 'mac', 'interface', 'mode', 'enabled'];
const ARP_POST_FIELDS = ['id', 'name', 'ip', 'ipaddr', 'mac', 'interface', 'mode', 'enabled'];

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
  const views = match[1].split(',').flatMap(item => {
    const entry = item.trim();
    if (name === 'CONFIG_VIEWS' && entry === '...GROUP_CONFIGS') return viewInventory('GROUP_CONFIGS');
    const literal = /^'([^']+)'$/.exec(entry);
    assert(literal, `Unexpected ${name} entry: ${entry}`);
    return [literal[1]];
  });
  assert.equal(views.length, new Set(views).size, `${name} must not repeat views.`);
  return views;
}

function navigationGroupEntries(labelId) {
  const labelIndex = html.indexOf(`aria-labelledby="${labelId}"`);
  assert(labelIndex >= 0, `Missing navigation group label ${labelId}`);
  const groupStart = html.lastIndexOf('<div', labelIndex);
  assert(groupStart >= 0, `Missing navigation group for ${labelId}`);
  let depth = 0;
  let groupEnd = -1;
  for (const match of html.slice(groupStart).matchAll(/<\/?div\b[^>]*>/g)) {
    if (match[0].startsWith('</')) depth--;
    else depth++;
    if (depth === 0) { groupEnd = groupStart + match.index + match[0].length; break; }
  }
  assert(groupEnd > groupStart, `Unclosed navigation group ${labelId}`);
  const group = html.slice(groupStart, groupEnd);
  return [...group.matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/g)].map(match => {
    const view = /\bdata-view="([^"]+)"/.exec(match[1])?.[1];
    const subview = /\bdata-nat-subview="([^"]+)"/.exec(match[1])?.[1];
    if (!view) return null;
    const spans = [...match[2].matchAll(/<span\b[^>]*>([\s\S]*?)<\/span>/g)]
      .map(span => span[1].replace(/<[^>]*>/g, '').trim());
    return { view, subview, label: spans.at(-2) || match[2].replace(/<[^>]*>/g, '').trim() };
  }).filter(Boolean);
}

// Source-only CSS capacity checks, not browser/computed-layout evidence. Apply
// the explicit selectors used by these tables at a chosen media-query width.
function cssRulesAt(viewport, source = css.replace(/\/\*[\s\S]*?\*\//g, '')) {
  const rules = [];
  let cursor = 0;
  while (cursor < source.length) {
    const opening = source.indexOf('{', cursor);
    if (opening < 0) break;
    const selector = source.slice(cursor, opening).trim();
    let depth = 1, end = opening + 1;
    for (; end < source.length && depth; end++) {
      if (source[end] === '{') depth++;
      else if (source[end] === '}') depth--;
    }
    assert.equal(depth, 0, 'Unclosed CSS source rule.');
    const body = source.slice(opening + 1, end - 1);
    if (selector.startsWith('@media')) {
      const maximum = /max-width\s*:\s*([\d.]+)px/.exec(selector);
      const minimum = /min-width\s*:\s*([\d.]+)px/.exec(selector);
      const range = /([\d.]+)px\s*<=\s*width\s*<=\s*([\d.]+)px/.exec(selector);
      if ((!maximum || viewport <= Number(maximum[1])) && (!minimum || viewport >= Number(minimum[1])) &&
          (!range || (viewport >= Number(range[1]) && viewport <= Number(range[2]))))
        rules.push(...cssRulesAt(viewport, body));
    } else if (!selector.startsWith('@')) {
      // Expand simple class groups used for the shared row-action styles.
      const selectors = selector.split(/,(?![^()]*\))/).flatMap(value => {
        const group = /:is\((\.[\w-]+(?:,\s*\.[\w-]+)+)\)/.exec(value);
        return group ? group[1].split(',').map(item => value.replace(group[0], item.trim()).trim()) : [value.trim()];
      });
      rules.push({ selectors, declarations: body });
    }
    cursor = end;
  }
  return rules;
}

function cssSourceStyle(selectors, viewport) {
  const properties = new Map();
  for (const rule of cssRulesAt(viewport)) {
    for (const selector of rule.selectors.filter(value => selectors.includes(value))) {
      const specificity = (selector.match(/#[\w-]+/g) || []).length * 100 +
        (selector.match(/\.[\w-]+|\[[^\]]+\]|:(?!:)[\w-]+/g) || []).length * 10 +
        (selector.match(/(?:^|[\s>+~])(?:th|td|table|button)\b/g) || []).length;
      const put = (property, value, important) => {
        const weight = specificity + (important ? 10000 : 0);
        if (!properties.has(property) || properties.get(property).weight <= weight)
          properties.set(property, { value, weight });
      };
      for (const declaration of rule.declarations.split(';')) {
        const split = declaration.indexOf(':');
        if (split < 0) continue;
        const property = declaration.slice(0, split).trim();
        const important = /!important\s*$/.test(declaration);
        const value = declaration.slice(split + 1).replace(/!important\s*$/, '').trim();
        put(property, value, important);
        if (property === 'padding') {
          const parts = value.split(/\s+/);
          put('padding-left', parts[3] || parts[1] || parts[0], important);
          put('padding-right', parts[1] || parts[0], important);
        } else if (property === 'padding-inline') {
          const parts = value.split(/\s+/);
          put('padding-left', parts[0], important);
          put('padding-right', parts[1] || parts[0], important);
        }
      }
    }
  }
  return Object.fromEntries([...properties].map(([key, value]) => [key, value.value]));
}

function sourceActionCapacity(tableClass, column, viewport, count = 1, actionClass = '', icon = false) {
  const table = cssSourceStyle(['.data-table', tableClass], viewport);
  const tableWidth = parseFloat(table['min-width']);
  const selectors = tag => ['*', '.action-column', `.data-table ${tag}`, `.data-table thead ${tag}`,
    `.data-table tbody ${tag}`, `${tableClass} ${tag}`, `${tableClass} ${tag}:nth-child(${column})`,
    `${tableClass} ${tag}:last-child`, `${tableClass} .action-column`, '.data-table .col-actions', `${tableClass} .col-actions`];
  const header = cssSourceStyle(selectors('th'), viewport);
  const body = cssSourceStyle(selectors('td'), viewport);
  const resolve = value => String(value || '0').replace(/var\((--[\w-]+)(?:,\s*([^()]+))?\)/g,
    (_, name, fallback) => table[name] || cssSourceStyle([':root'], viewport)[name] || fallback || '0');
  const length = value => {
    value = resolve(value);
    return value.endsWith('%') ? tableWidth * parseFloat(value) / 100 : parseFloat(value || '0');
  };
  const columnWidth = Math.max(length(header.width), length(body.width),
    length(header['min-width']), length(body['min-width']));
  const button = cssSourceStyle(['.table-action-button', '.table-delete-toggle',
    `${tableClass} .table-action-button`, `${tableClass} .table-delete-toggle`,
    ...(icon ? ['.data-table button.table-action-button[data-row-icon]'] : [])], viewport);
  const buttonWidth = Math.max(length(button.width), length(button['min-width']));
  const group = cssSourceStyle(actionClass ? [actionClass, `.data-table ${actionClass}`] : [], viewport);
  const gap = length(group['column-gap'] || group.gap);
  const contentWidth = columnWidth - length(body['padding-left']) - length(body['padding-right']);
  const required = count * buttonWidth + Math.max(0, count - 1) * gap;
  assert(Number.isFinite(contentWidth) && buttonWidth > 0,
    `${tableClass} needs explicit source-verifiable action-column and button widths.`);
  assert(contentWidth + 0.01 >= required,
    `${tableClass} at ${viewport}px leaves ${contentWidth.toFixed(1)}px for ${count} action button(s) ` +
     `requiring ${required.toFixed(1)}px including gaps.`);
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
  const poolFields = design.match(/`servers\[\]`\s*项为\s*`\{([^}]+)\}`/)?.[1];
  assert(poolFields, 'Design must document the DHCP pool object fields.');
  assert.deepEqual(poolFields.split(',').map(field => field.trim()).sort(),
    ['disabled', 'dns', 'gateway', 'id', 'interface', 'ipaddr', 'leasetime', 'limit', 'name', 'netmask', 'start']);
  // The original two-field entry remains valid when the optional schedule is omitted.
  const blacklist = design.match(/blacklist:\s*\{\s*ipv4:\s*\[\{([^}]+)\}\],\s*ipv6:\s*\[\{([^}]+)\}\]\s*\}/);
  assert(blacklist, 'Design must document both DHCP blacklist families.');
  assert.equal(blacklist[1], blacklist[2]);
  assert.match(blacklist[1], /^mac,disabled,name\?,time_group\?$/);
  assert.match(design, /IPv6 使用 firewall4 的 DHCPv6 UDP 源 MAC 规则/);
  assert.match(design, /不提供 DUID (?:黑名单|denylist)/);
});

test('configuration UI inventory maps to direct commits while legacy recovery remains separate', () => {
  assert.doesNotMatch(app, /\bREVERSIBLE_VIEWS\b/,
    'Configuration pages must not retain a separate guarded/reversible-save inventory.');
  assert.doesNotMatch(app, /\bapi\('apply\.(?:status|confirm|revert)'/,
    'Only backend recovery tests may operate on pre-existing legacy transactions.');
  assert.deepEqual(sortedUnique(viewInventory('CONFIG_VIEWS').map(view => configAction(view))),
    [...UI_CONFIG_ACTIONS].sort());
  assert.deepEqual(viewInventory('GROUP_CONFIGS').sort(), Object.keys(GROUP_ACTIONS).sort());
  for (const [view, action] of Object.entries({ ...GROUP_ACTIONS, ...SECURITY_ACTIONS })) assert.equal(configAction(view), action);
  for (const action of ['ntp', 'wol', 'upnp-status', ...READ_ONLY_ACTIONS, ...MAPPING_ACTIONS])
    assert(!viewInventory('CONFIG_VIEWS').includes(action), `${action} must stay outside the configuration form inventory.`);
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
});

test('NAT subviews load policies, port mapping, DMZ, UPnP status and UPnP settings', () => {
  const entries = navigationGroupEntries('nat-nav-label');
  const expected = {
    rules: ['NAT规则', 'nat.policies', 'nat.policies'],
    ports: ['端口映射', 'nat', 'nat'],
    dmz: ['DMZ主机', 'nat', 'nat'],
    upnp: ['UPNP状态', 'upnp-status', null],
    'upnp-settings': ['UPNP设置', 'upnp-settings', 'upnp']
  };
  assert.match(html, /id="nat-nav-label"[^>]*>NAT设置</);
  assert.match(app, /nat:\s*\['NAT设置'/, 'The NAT page title must remain NAT设置.');
  assert.match(html, /<button\b(?=[^>]*id="nat-nav-toggle")(?=[^>]*aria-expanded="false")(?=[^>]*aria-controls="nat-nav-items")[^>]*>/);
  assert.match(html, /<div\b(?=[^>]*id="nat-nav-items")(?=[^>]*\bhidden(?:\s|>))[^>]*>/,
    'The NAT children must remain collapsed until explicitly expanded.');
  assert.deepEqual([...new Set(entries.map(entry => entry.view))], ['nat'],
    'NAT submenus must remain in one page view.');
  assert.deepEqual(entries.map(entry => entry.subview).sort(), Object.keys(expected).sort(),
    'Each NAT submenu must have a distinct in-page subview key.');
  const views = viewInventory('CONFIG_VIEWS');
  assert(html.includes('id="view-nat"'));
  const keySource = `function ${cFunction(app, 'natConfigKey')}`;
  for (const entry of entries) {
    const [label, expectedKey, action] = expected[entry.subview];
    assert.equal(entry.label, label);
    const key = vm.runInNewContext(`(${keySource})()`, { state: { natSubview: entry.subview } });
    assert.equal(key, expectedKey);
    assert.equal(views.includes(key), action !== null);
    if (action !== null) assert.equal(configAction(key), action);
  }
  assert.match(cFunction(app, 'bindEvents'),
    /button\.dataset\.view\s*===\s*'nat'\s*&&\s*button\.dataset\.natSubview[\s\S]*?navigate\('nat',\s*\{\s*natSubview:\s*button\.dataset\.natSubview\s*\}\)/,
    'NAT child clicks must select a subview on the existing NAT page.');
  assert.match(cFunction(app, 'navigate'),
    /view\s*===\s*state\.view[\s\S]*?view\s*===\s*'nat'[\s\S]*?setNatSubview\(next\)[\s\S]*?if \(nextKey === 'upnp-status'\) \{[\s\S]*?await refreshUpnpStatus\(\);[\s\S]*?\} else if[^\n]*\s*await loadConfiguration\(nextKey\);\s*return/,
    'The status subview must use its dedicated reader inside the NAT page.');
  assert.match(cFunction(app, 'setNatSubview'), /\[data-nat-panel\]/);
  assert.match(cFunction(app, 'setNatSubview'), /\[data-nat-subview\]/);
  assert.match(cFunction(app, 'loadConfiguration'), /api\(configAction\(key\),\s*\{\s*signal:\s*controller\.signal\s*\}\)/,
    'Editable subviews must load through their configuration action mapping.');
  assert.match(cFunction(app, 'saveConfiguration'), /api\(configAction\(key\),\s*\{\s*method:\s*'POST'/,
    'NAT submenu saves must post through their respective configuration action.');
  assert([...html.matchAll(/<form\b[^>]*data-config="nat"[^>]*>/g)].length > 0,
    'The NAT pages must provide real forms bound to the nat action.');

  const getNat = cFunction(config, 'get_nat');
  const natRule = cFunction(config, 'nat_add_rule_json');
  const fields = source => [...source.matchAll(/add_(?:string|bool)\(\w+,\s*"([^"]+)"/g)].map(match => match[1]);
  assert.deepEqual(fields(natRule),
    ['id', 'name', 'enabled', 'protocol', 'src_zone', 'inlet', 'src_port', 'dest_zone', 'dest_ip', 'dest_port', 'reflection']);
  assert.match(getNat, /add_bool\(root, "wan2_available", wan2_enabled\)/);
  assert.match(getNat, /add_bool\(value,\s*"enabled"/);
  assert.match(getNat, /add_string\(value,\s*"host"/);
  assert.match(getNat, /json_object_object_add\(root, i \? "dmz_wan2" : "dmz", value\)/);
  assert.match(getNat, /upnp = get_upnp_capability\(\);[\s\S]*?json_object_object_add\(root, "upnp", upnp\)/);
  const capability = cFunction(upnpSource, 'get_upnp_capability');
  assert.match(capability, /bool installed = upnp_installed\(\)/);
  assert.match(capability, /add_bool\(out,\s*"supported",\s*installed\)/);
  assert.match(capability, /add_bool\(out,\s*"installed",\s*installed\)/);
  assert.match(capability, /add_string\(out,\s*"status",\s*installed \? "installed" : "unsupported"\)/);

  const prepareNat = cFunction(config, 'prepare_nat');
  assert.match(prepareNat, /topkeys\[\]\s*=\s*\{\s*"rules",\s*"dmz",\s*"dmz_wan2",\s*"upnp"/);
  const rejectUpnp = prepareNat.indexOf('json_object_object_get_ex(body, "upnp", &upnp)');
  assert(rejectUpnp >= 0 && rejectUpnp < prepareNat.indexOf('get_nat(ctx, e)'),
    'A NAT payload containing UPnP settings must fail before reading or mutating NAT rules.');
  assert.match(prepareNat, /fail\(e,\s*409,\s*"upnp_separate_action"/);

  const statusPanel = html.match(/<article\b(?=[^>]*id="nat-upnp-panel")(?=[^>]*data-nat-panel="upnp")[^>]*>[\s\S]*?<\/article>/)?.[0];
  assert(statusPanel, 'Missing UPnP status panel.');
  assert.match(statusPanel, /id="nat-upnp-status-notice"/);
  assert.match(statusPanel, /<button\b(?=[^>]*id="nat-upnp-cleanup")(?=[^>]*type="button")(?=[^>]*\bdisabled\b)[^>]*>/);
  assert.match(html, /<form\b(?=[^>]*id="upnp-settings-form")(?=[^>]*data-config="upnp")(?=[^>]*data-nat-panel="upnp-settings")[^>]*>/);
  assert.match(cFunction(app, 'refreshUpnpStatus'), /api\('upnp\.status',\s*\{\s*signal:\s*controller\.signal\s*\}\)/);
  assert.match(cFunction(app, 'renderUpnpStatus'), /changeUpnpStatus\('delete',\s*mapping\)/);
  assert.match(cFunction(app, 'bindEvents'), /optionalId\('nat-upnp-cleanup'\)[\s\S]*?changeUpnpStatus\('cleanup'\)/);
  assert.match(cFunction(app, 'changeUpnpStatus'), /api\('upnp\.' \+ action,\s*\{\s*method:\s*'POST',\s*body\s*\}\)/);
  const validConfig = cFunction(app, 'validConfig');
  assert.match(validConfig, /key === 'nat'/);
  assert.match(validConfig, /data\.upnp\.supported === data\.upnp\.installed/);
  assert.match(validConfig, /data\.upnp\.status === \(data\.upnp\.installed \? 'installed' : 'unsupported'\)/);
});

test('Port mapping and DMZ keep separate managed IPv4 inlets', () => {
  const get = cFunction(config, 'get_nat');
  const read = cFunction(config, 'nat_add_rule_json');
  const spec = cFunction(config, 'nat_read_rule_spec');
  const prepare = cFunction(config, 'prepare_nat');
  assert.match(get, /wan2_enabled = \*wan2_port\(ctx, network\)/);
  assert.match(cFunction(config, 'nat_managed_options_safe'), /"r3g_inlet"/);
  assert.match(cFunction(config, 'nat_read_dmz'), /nat_inlet_valid\(inlet, wan2_enabled\)/);
  assert.match(cFunction(config, 'nat_inlet_valid'), /!strcmp\(inlet, "wan"\) \|\| \(wan2_enabled && !strcmp\(inlet, "wan2"\)\)/);
  assert.match(read, /nat_optional_string\(ctx, section, "r3g_inlet", "wan", &inlet\)/);
  assert.match(read, /!nat_inlet_valid\(inlet, wan2_enabled\)/);
  assert.match(spec, /string_field\(item, "inlet", option\(ctx, spec->section, "r3g_inlet", "wan"\)/);
  assert.match(spec, /!nat_inlet_valid\(spec->inlet, wan2_enabled\)/);
  assert.match(prepare, /dmzkeys\[\] = \{ "enabled", "host", NULL \}/);
  assert.match(prepare, /!strcmp\(specs\[i\]\.inlet, specs\[j\]\.inlet\) &&/);
  assert.match(prepare, /set_option\(ctx, specs\[i\]\.section, "r3g_inlet", "wan2", e\)/);
  assert.match(prepare, /delete_option\(ctx, specs\[i\]\.section, "r3g_inlet", e\)/);
  const redirect = cFunction(config, 'nat_set_redirect');
  assert.match(redirect, /set_option\(ctx, section, "src", "wan", e\)/);
  assert.doesNotMatch(redirect + prepare, /"src_dip"/);
});

test('NAT规则 provides a separate policy form while 端口映射 retains its redirect editor', () => {
  const inventory = /const NAT_SUBVIEWS\s*=\s*(\{[\s\S]*?\n  \});/.exec(app)?.[1];
  assert(inventory, 'Missing the real NAT subview inventory.');
  const subviews = vm.runInNewContext(`(${inventory})`, {}, { timeout: 1000 });
  assert(subviews.rules && subviews.ports, 'Both generic NAT rules and port mapping must remain real entries.');
  assert.notEqual(subviews.rules[1], subviews.ports[1]);
  const form = id => html.match(new RegExp(`<form\\b(?=[^>]*id="${id}")[^>]*>[\\s\\S]*?<\\/form>`))?.[0];
  const policyPanel = form('nat-policy-form');
  const mappingPanel = form('nat-form');
  assert(policyPanel && mappingPanel && policyPanel !== mappingPanel,
    'NAT rules and port mapping need distinct in-page forms.');
  assert.match(policyPanel, /data-config="nat\.policies"/);
  assert.match(policyPanel, /data-nat-panel="rules"/);
  for (const control of ['rule-name', 'rule-action', 'rule-ingress', 'rule-egress', 'rule-translation',
    'rule-source', 'rule-destination', 'rule-source-group', 'rule-destination-group',
    'rule-source-invert', 'rule-destination-invert', 'rule-time-group', 'save']) {
    assert(policyPanel.includes(`id="nat-policy-${control}"`), `Missing policy control ${control}.`);
  }
  assert.match(policyPanel, /<button\b(?=[^>]*data-go="ip-groups")(?=[^>]*type="button")[^>]*>/,
    'The NAT policy editor must link to the separate IP group editor.');
  assert.doesNotMatch(policyPanel, /id="nat-policy-group-addresses"/);
  for (const [view, action] of Object.entries(GROUP_ACTIONS)) {
    const groupForm = form(`${view}-form`);
    assert(groupForm, `Missing ${view} form.`);
    assert(groupForm.includes(`data-config="${action}"`));
    const fields = view === 'time-groups' ? ['days', 'start', 'end', 'end-midnight'] : ['addresses'];
    for (const field of ['name', ...fields, 'add', 'stage', 'cancel', 'save'])
      assert(groupForm.includes(`id="${view}-${field}"`), `Missing ${view} ${field} control.`);
  }
  assert.match(mappingPanel, /data-config="nat"/);
  assert.match(mappingPanel, /data-nat-panel="ports"/);
  assert.match(mappingPanel, /nat-rule-table|nat-rules-body/,
    'The existing DNAT nat.rules[] editor must stay under the port-mapping subview.');
  assert.match(mappingPanel, /端口映射/);
  assert.match(cFunction(app, 'renderNat'),
    /data\.rules[\s\S]{0,240}appendNatRule/,
    'NAT GET rules[] must continue to populate the existing port-mapping editor.');
});

test('NAT reflection checkbox stays compact and all three actions fit in the final column', () => {
  const rules = [...css.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/([^{}]+)\{([^{}]*)\}/g)].map(match => ({
    selectors: match[1].trim().split(',').map(selector => selector.trim()),
    declarations: match[2]
  }));
  const ruleFor = selector => rules.filter(rule => rule.selectors.includes(selector)).at(-1);
  const hasDeclaration = (rule, property, value) =>
    rule && new RegExp(`(?:^|;)\\s*${property}\\s*:\\s*${value}\\s*(?:;|$)`).test(rule.declarations);

  const textInputs = rules.filter(rule => rule.selectors.includes('.nat-rule-table input:not([type=checkbox])'));
  assert(textInputs.length > 0,
    'NAT text inputs must exclude checkboxes from their full-width input rule.');
  assert(textInputs.every(rule => hasDeclaration(rule, 'width', '100%')));
  assert(!rules.some(rule => rule.selectors.includes('.nat-rule-table input')),
    'NAT must not have a generic input selector that also expands reflection checkboxes.');
  assert.match(cssSourceStyle(['.nat-rule-table'], 1440)['--col-name'], /^\d+(?:\.\d+)?%$/,
    'Name sizing must target its semantic column, not the new sequence column.');
  assert.match(cssSourceStyle(['.nat-rule-table'], 1440)['--col-address'], /^\d+(?:\.\d+)?%$/);

  const checkboxes = ruleFor('.nat-rule-table input[type=checkbox]');
  assert(hasDeclaration(checkboxes, 'width', '15px'));
  assert(hasDeclaration(checkboxes, 'min-width', '15px'));
  assert(!hasDeclaration(checkboxes, 'width', '100%'));

  assert(hasDeclaration(checkboxes, 'display', 'inline-block'));
  assert(hasDeclaration(checkboxes, 'height', '15px'));

  const table = html.match(/<table\b(?=[^>]*class="[^"]*\bnat-rule-table\b[^"]*")[^>]*>[\s\S]*?<\/table>/)?.[0];
  assert(table, 'Missing NAT rules table.');
  const headers = [...table.matchAll(/<th\b([^>]*)>([^<]*)<\/th>/g)];
  assert.deepEqual(headers.map(match => match[2]), ['序号', '名称', '协议', 'WAN 端口', 'LAN IPv4 地址', 'LAN 端口', '回环', '操作']);
  assert.match(table, /colspan="8"/);
  assert.match(headers.at(-1)[1], /\bclass="[^"]*\baction-column\b/,
    'The NAT config toggle and delete control must share a distinct final operation column.');
  assert.match(cFunction(app, 'renderNat'), /emptyRow\(\$\('nat-rules-body'\),\s*state.natWan2 \? 8 : 7,/,
    'The empty state includes the inlet column only when WAN2 is available.');
  for (const viewport of [1440, 320]) {
    const reflectionCell = cssSourceStyle(['.data-table tbody td', '.nat-rule-table td', '.data-table .col-reflection'], viewport);
    assert.equal(reflectionCell['text-align'], 'center');
    sourceActionCapacity('.nat-rule-table', 8, viewport, 3, '.nat-row-actions', true);
  }

  const appendNatRule = cFunction(app, 'appendNatRule');
  assert.match(appendNatRule, /element\('button',\s*'table-action-button table-delete-toggle',\s*'删除'\)/);
  assert.match(appendNatRule,
    /actions\.append\(\s*status,\s*edit,\s*remove\s*\)/,
    'Port-mapping status, edit and delete must share the operation cell.');
  assert.match(appendNatRule,
    /controls\s*=\s*\[\s*name,\s*protocol,\s*sourcePort,\s*host,\s*destPort,\s*reflection\s*\]/,
    'The single-WAN editor must place the bare reflection checkbox in its sixth cell.');
  assert.doesNotMatch(appendNatRule, /\[\s*status\s*,/,
    'Port-mapping enabled state must not render in a separate status cell.');
  assert.match(appendNatRule, /rowRule\.enabled\s*=\s*!rowRule\.enabled/);
});

test('DNS delete-action columns retain enough content width at desktop and narrow widths', () => {
  for (const viewport of [1440, 320]) {
    sourceActionCapacity('.dns-rule-table', 6, viewport);
    sourceActionCapacity('.dns-override-table', 5, viewport);
    assert.equal(cssSourceStyle(['.table-scroll'], viewport)['overflow-x'], 'auto',
      'DNS tables must scroll horizontally rather than clip the Delete control.');
  }
});

test('dual-band enable scopes claimed paired AP IDs before selecting interfaces', () => {
  const combined = cFunction(app, 'renderWifiCombined');
  const handlerStart = combined.indexOf("enabled.input.addEventListener('change'");
  const handlerEnd = combined.indexOf("add.addEventListener('click'", handlerStart);
  assert(handlerStart >= 0 && handlerEnd > handlerStart, 'Missing dual-band enable handler.');
  const enableHandler = combined.slice(handlerStart, handlerEnd);
  assert.match(enableHandler, /addWifiCombinedPair\(\)/,
    'The enable handler must call the common local AP-pair helper.');
  const addPair = cFunction(app, 'addWifiCombinedPair');
  assert.match(addPair, /\bconst claimed\s*=\s*new Set\(/);
  assert.match(addPair, /interface_2g[\s\S]*interface_5g/,
    'Claimed IDs must include both interfaces from each existing pair.');
  assert.match(addPair, /!claimed\.has\(iface\.original\.id\)/,
    'Candidate AP selection must exclude already-paired IDs using the helper-local set.');
});

test('combined Wi-Fi mode hides and disables standalone SSID editors, shows at most four pairs, and restores bands', () => {
  const combined = cFunction(app, 'renderWifiCombined');
  const controls = cFunction(app, 'updateWifiControls');
  const addPair = cFunction(app, 'addWifiCombinedPair');
  const render = cFunction(app, 'renderWifi');
  const visibility = combined + '\n' + controls;
  assert.match(html, /<div\b[^>]*id="wifi-combined-slot"/);
  assert.match(html, /<div\b[^>]*id="wifi-radios"/);
  assert.match(combined, /element\('section',\s*'wifi-combined-entry'\)/);
  assert.match(combined, /panel\.append\(box\)/,
    'Enabled combined pairs must render their own editable SSID controls.');
  assert.match(combined, /state\.wifiCombinedRows\.length\s*>=\s*4/);
  assert.match(addPair, /state\.wifiCombinedRows\.length\s*>=\s*4/,
    'The add helper must independently enforce the four-pair cap.');
  assert.match(render, /state\.wifiCombinedActive\s*=\s*state\.wifiCombinedRows\.length\s*>\s*0/);
  assert.match(visibility,
    /radios\.hidden\s*=\s*state\.wifiCombinedActive/,
    'Combined mode must hide the independent 2.4 GHz/5 GHz tabs and editors.');
  assert.match(controls, /radioUnavailable\s*=\s*blocked\s*\|\|\s*state\.wifiCombinedActive/,
    'Radio-level controls must become unavailable while combined mode is enabled.');
  for (const field of ['active', 'ssid', 'encryption', 'key', 'macfilter', 'maclist'])
    assert.match(controls, new RegExp(`iface\\.${field}\\.disabled\\s*=\\s*[^;]*unavailable`),
      `Standalone ${field} control must be disabled while combined mode is enabled.`);
  assert.match(controls, /const unavailable\s*=\s*radioUnavailable\s*\|\|\s*iface\.paired/);
  assert.match(controls, /const unavailable\s*=\s*blocked\s*\|\|\s*!state\.wifiCombinedActive/,
    'Combined pair controls must be editable only in combined mode.');
  assert.match(combined, /box\.hidden\s*=\s*!state\.wifiCombinedActive/);

  const change = combined.slice(combined.indexOf("enabled.input.addEventListener('change'"));
  assert.match(change,
    /if\s*\(!enabled\.input\.checked\)[\s\S]*?state\.wifiCombinedActive\s*=\s*false[\s\S]*?renderWifiCombined\(\)[\s\S]*?updateWifiControls\(\)/,
    'Unchecking combined mode must restore the separate-band editors.');
  assert.match(change, /addWifiCombinedPair\(\)/,
    'Checking combined mode must create a real pair rather than leave an empty editor.');
});

test('mobile dual-band panel heading wraps and stacks its controls', () => {
  const selectors = ['.panel-heading', '.wifi-combined-panel .panel-heading'];
  const desktop = cssSourceStyle(selectors, 1440);
  const mobile = cssSourceStyle(selectors, 320);
  assert.equal(desktop['flex-wrap'], 'wrap',
    'The dual-band heading must wrap when its controls need room.');
  assert(['column', 'column-reverse'].includes(mobile['flex-direction']),
    'The dual-band heading must stack controls on mobile.');
});

test('configuration enable toggles occupy operation cells; observed statuses remain read-only', () => {
  const page = (view, id) => {
    assert.match(html, new RegExp(`<section\\b(?=[^>]*id="view-${view}")`), `Missing ${view} view.`);
    const table = [...html.matchAll(/<table\b[^>]*>[\s\S]*?<\/table>/g)]
      .map(match => match[0]).find(candidate => {
        const tag = candidate.slice(0, candidate.indexOf('>') + 1);
        const tableId = /\bid="([^"]+)"/.exec(tag)?.[1];
        const classes = /\bclass="([^"]+)"/.exec(tag)?.[1]?.split(/\s+/) || [];
        return tableId === id || candidate.includes(`id="${id}"`) || classes.includes(id);
      });
    assert(table, `Missing config-toggle table ${id}.`);
    return table;
  };
  const headers = table => [...table.matchAll(/<th\b[^>]*>([^<]*)<\/th>/g)].map(match => match[1]);
  const leases = page('dhcp-static', 'leases-body');
  assert.deepEqual(headers(leases), ['序号', '名称', '主机名', 'MAC 地址', 'IPv4 地址', '子网掩码', '首选 DNS', '备选 DNS', '操作']);
  assert.match(leases, /colspan="9"/);
  for (const family of ['IPv4', 'IPv6']) {
    const blacklist = page('dhcp-blacklist', `blacklist-${family.toLowerCase()}-body`);
    assert.deepEqual(headers(blacklist), ['序号', '名称', 'MAC 地址', '时间分组', '操作']);
    assert.match(blacklist, /colspan="5"/);
  }
  const routeRenderer = cFunction(app, 'renderStaticRoutes');
  assert.match(routeRenderer, /'地址族',\s*'目标地址',\s*'子网掩码 \/ 前缀长度',\s*'网关',\s*'优先级',\s*'接口',\s*'操作'/);
  assert.match(cFunction(app, 'updateEmptyRoutes'), /colSpan\s*=\s*9/);
  for (const [name, source, toggle] of [
    ['static lease', cFunction(app, 'appendLease'), 'enabled'],
    ['IPv4/IPv6 blacklist', cFunction(app, 'appendBlacklistRow'), 'enabled'],
    ['scheduled security rules', cFunction(app, 'renderSecurityRows'), 'toggle'],
    ['static route', cFunction(app, 'appendRoute'), 'active'],
    ['port mapping', cFunction(app, 'appendNatRule'), 'status']
  ]) {
    assert.match(source, /makeStatusToggle\(/, `${name} retains an actual configuration enabled/disabled toggle.`);
    assert.match(source, new RegExp(`(?:actions?|actionGroup|rowActions|operation)\\.append\\([^)]*\\b${toggle}\\b`),
      `${name} configuration toggle must be in its operation cell.`);
    assert.match(source, /(?:actions?|actionGroup)\.append\([^)]*\bremove\b/,
      `${name} delete control must remain with its configuration toggle in the operation cell.`);
    assert.doesNotMatch(source, new RegExp(`\\[\\s*${toggle}\\s*,|\\b(?:status|enabled|active|toggle)Cell\\b`),
      `${name} data row must have no standalone status cell.`);
  }
  assert.match(cFunction(app, 'updateEmptyLeases'), /colSpan\s*=\s*9/);
  assert.match(cFunction(app, 'updateEmptyBlacklist'), /colSpan\s*=\s*5/);

  const clients = page('dhcp-clients', 'dhcp-clients-body');
  assert.deepEqual(headers(clients), ['序号', '分配类型', '设备名称', 'IPv4 地址', 'MAC 地址', '剩余租期', '接口', '操作']);
  assert.match(cFunction(app, 'renderDhcpClients'), /status-tag/);
  assert.doesNotMatch(cFunction(app, 'renderDhcpClients'), /makeStatusToggle/,
    'DHCP client classification is not a configuration enable/disable control.');
  const overview = page('overview', 'overview-clients-table');
  assert.deepEqual(headers(overview), ['序号', '设备名称', 'IPv4 地址', 'MAC 地址', '剩余租期'],
    'Overview lease/status columns are read-only and must not become configuration toggles.');
  const traffic = page('traffic', 'traffic-ipv4-table');
  assert.deepEqual(headers(traffic),
    ['序号', '设备名称', 'IPv4 地址', 'MAC 地址', '上行速率', '下行速率', 'TCP/UDP 连接数', '今日流量', '在线时长'],
    'Observed traffic columns and online duration remain read-only and unchanged.');
  assert.doesNotMatch(cFunction(app, 'renderTrafficFamily'), /makeStatusToggle/,
    'Online traffic is observed runtime status, never a configuration toggle.');
  const wol = page('wol', 'wol-devices-table');
  assert(headers(wol).includes('在线状态'), 'Observed WOL online tri-state remains read-only.');
  const ddns = page('ddns', 'ddns-body');
  assert(headers(ddns).some(label => /更新结果/.test(label)), 'DDNS update telemetry is not a config state toggle.');
  assert.match(cFunction(app, 'appendDdnsRow'), /actions\.append\(edit,\s*toggle,\s*remove\)/);
});

test('saved per-row toggles commit one matching baseline entry immediately and fail closed', () => {
  const section = (source, start, end) => {
    const from = source.indexOf(start);
    assert(from >= 0, `Missing toggle handler marker: ${start}`);
    const to = end ? source.indexOf(end, from) : source.length;
    assert(to > from, `Missing end of toggle handler: ${start}`);
    return source.slice(from, to);
  };
  const handlers = [
    ['ARP binding', section(cFunction(app, 'updateArpRow'), "toggle.addEventListener('click'", 'row.toggle = toggle;')],
    ['static route', cFunction(app, 'toggleStaticRouteStatus')],
    ['DHCP static lease', section(cFunction(app, 'appendLease'), "enabled.addEventListener('click'", "remove.addEventListener('click'")],
    ['DHCP blacklist', section(cFunction(app, 'appendBlacklistRow'), "enabled.addEventListener('click'", "remove.addEventListener('click'")],
    ['NAT port mapping', section(cFunction(app, 'appendNatRule'), "status.addEventListener('click'", '[name, protocol')],
    ['DDNS entry', cFunction(app, 'toggleDdnsStatus')]
  ];
  for (const [name, handler] of handlers) {
    assert.match(handler, /state\.config/,
      `${name} must build its write from the last-read baseline, not current dirty editor controls.`);
    assert.match(handler, /(?:matches|matching)\.length\s*!==\s*1/,
      `${name} must reject a missing or ambiguous saved target.`);
    assert.match(handler, /commitImmediate(?:Toggle|Row|Config)/,
      `${name} must send the row state without waiting for the bottom Save button.`);
    if (name === 'ARP binding') {
      const draftToggleMatch = /if\s*\(!row\.persisted\)\s*\{([\s\S]*?)\n\s*\}/.exec(handler);
      const draftToggle = draftToggleMatch?.[1] || '';
      assert(draftToggleMatch, 'ARP draft toggles need a distinct !row.persisted branch.');
      assert.match(draftToggle, /entry\.enabled\s*=\s*!entry\.enabled/);
      assert.match(draftToggle, /markDirty\('arp'\)/);
      assert.match(draftToggle, /\breturn;/,
        'Only an unsaved/locally staged ARP row may toggle as a dirty draft.');
      assert.doesNotMatch(handler.slice(draftToggleMatch.index + draftToggleMatch[0].length),
        /entry\.enabled\s*=\s*!entry\.enabled|markDirty\('arp'\)/,
        'Persisted ARP rows must not toggle as local dirty drafts.');
      assert.match(handler,
        /baseline\.entries\.filter\(item\s*=>\s*item\.id\s*===\s*entry\.id\s*&&\s*item\.ip\s*===\s*entry\.ip\s*&&\s*item\.mac\.toUpperCase\(\)\s*===\s*entry\.mac\.toUpperCase\(\)\s*&&\s*item\.interface\s*===\s*entry\.interface\)/,
        'Persisted ARP toggles must match the full saved row identity, not its generated ID alone.');
      const rejected = /if\s*\(matches\.length\s*!==\s*1\)\s*\{([\s\S]*?)\n\s*\}/.exec(handler)?.[1] || '';
      assert.match(rejected, /\breturn;/);
      assert.doesNotMatch(rejected, /commitImmediateToggle/,
        'A persisted ARP row with zero or ambiguous baseline matches must be rejected.');
      assert.match(handler, /if\s*\(matches\.length\s*!==\s*1\)[\s\S]*?return;[\s\S]*?commitImmediateToggle\('arp'/,
        'Only a uniquely matched persisted ARP row may take the immediate-write path.');
    } else if (name === 'NAT port mapping') {
      assert.match(handler, /if\s*\(!rowRule\.id\)[\s\S]*?markDirty\('nat'\)/,
        'Only an unsaved NAT row may fall back to a dirty draft.');
      assert.match(handler, /if\s*\(matches\.length\s*!==\s*1\s*\|\|\s*!matchesOriginal\(matches\[0\]\)\)\s*\{[^}]*return;\s*\}[\s\S]*?commitImmediateToggle\('nat'/,
        'A saved NAT toggle must reject an ambiguous ID or changed baseline before writing.');
    } else {
      assert.doesNotMatch(handler, /markDirty\(/,
        `${name} persisted row toggle is an immediate write, not a local-only dirty-state change.`);
    }
  }

  const commit = cFunction(app, 'commitImmediateToggle');
  const guard = cFunction(app, 'immediateDraftClear');
  assert.match(guard, /!canOpenInlineEditor\(view\)\) return false/);
  assert.match(guard, /!state\.dirty\.has\(view\) \|\| view === 'dhcp-static' \|\| view === 'dhcp-blacklist'\) return true;[\s\S]*return false;/,
    'Only the DHCP row views with a merge path can proceed with staged changes.');
  assert.match(commit, /if \(!immediateDraftClear\(view\)\) return false;[\s\S]*requestStarted = true/,
    'An immediate write must protect staged edits before starting a request.');
  const writePayload = cFunction(app, 'configWritePayload');
  assert.match(writePayload, /if \(configAction\(view\) !== 'dhcp'\) return data;\s*const payload = clone\(data\);\s*delete payload\.time_group_names;[^\n]*\s*const saved = state\.config\[view\];/);
  for (const [row, key] of [['lease', 'id'], ['server', 'interface']]) {
    assert(writePayload.includes(`saved?.${row}s.find(item => item.${key} === ${row}.${key})`));
    assert(writePayload.includes(`if (old && JSON.stringify(old.dns) === JSON.stringify(${row}.dns)) delete ${row}.dns;`),
      'Only unchanged legacy DNS values on a saved DHCP entry may be omitted.');
  }
  assert.doesNotMatch(commit + writePayload,
    /\bcollect[A-Z]\w*\s*\(|\b(?:form|controls)\.(?:elements|querySelector(?:All)?)\b|document\.(?:querySelector|getElementById)/,
    'The helper must post its caller-provided baseline payload without inspecting or collecting form drafts.');
  assert.match(commit, /api\(configAction\(view\),\s*\{\s*method:\s*'POST',\s*body:\s*configWritePayload\(view, payload\)\s*\}\)/);
  assert.match(commit, /requestStarted\s*=\s*true;\s*const result\s*=\s*await api\(configAction\(view\)/,
    'A POST attempt must be recorded before awaiting the write so its outcome can be re-read.');
  assert.equal((commit.match(/api\(configAction\(view\),\s*\{\s*method:\s*'POST'/g) || []).length, 1,
    'The helper must issue at most one POST and never automatically resubmit it.');
  assert.match(commit, /requireApplied\(result\)/,
    'Success requires an applied:true result, not a successful transport alone.');
  assert.match(commit, /const preserveDraft = \(view === 'dhcp-static' \|\| view === 'dhcp-blacklist'\) && state\.dirty\.has\(view\)/);
  assert.match(commit, /requireApplied\(result\)[\s\S]*?if \(preserveDraft\) \{\s*const fresh = await readAfterWrite\('dhcp'\);[\s\S]*?mergeDhcpRowChange\(view, payload, fresh\);\s*\}\s*else state\.dirty\.delete\(view\)/);
  const merge = cFunction(app, 'mergeDhcpRowChange');
  assert.match(merge, /if \(!previous\.has\(key\)\) continue;/, 'The saved row merge must skip staged additions.');
  assert.match(merge, /else if \(previous\.get\(key\)\.disabled !== saved\.disabled\)\s*\{\s*setStatusToggle\(row\.enabled, !saved\.disabled\)/,
    'The saved row merge must avoid replacing edited row controls.');
  assert.match(merge, /row\.id = ids\.get\(row\.id\)[\s\S]*state\.config\[view\] = fresh/);
  const finalize = commit.slice(commit.indexOf('finally'));
  assert.match(finalize,
    /if\s*\(!preserveDraft\s*&&\s*\(saved\s*\|\|\s*requestStarted\)\s*&&\s*reload\s*&&\s*state\.view\s*===\s*reload\s*&&\s*viewEpoch\s*===\s*state\.viewEpoch\)\s*await loadConfiguration\(reload\)/,
    'After an attempted POST the clean view must reread the saved configuration; reload must not destroy drafts.');
  assert.match(commit, /state\.ready\.delete\(view\)/,
    'An uncertain write must invalidate stale state so the UI cannot claim success.');
  assert.match(commit, /状态写入结果未核实，不会自动重发/);
  assert.match(commit, /return false/);
  assert.doesNotMatch(commit, /catch[\s\S]*?flash\([^)]*(?:success|成功)/i,
    'A failed or unverified toggle must not show a success message.');

  const api = cFunction(app, 'api');
  assert.match(api, /if\s*\(method\s*===\s*'GET' && retryableStatus\.has/);
  assert.match(api, /else if\s*\(method\s*===\s*'GET'\)\s*retry\s*=\s*true/);
  assert.doesNotMatch(api, /method\s*===\s*'POST'[\s\S]{0,160}retry\s*=\s*true/,
    'Configuration writes must never be retried automatically.');
});

test('persisted row deletion confirms before one immediate baseline commit; unsaved rows stay local', () => {
  const deleteSources = [
    ['ARP binding', cFunction(app, 'removeArpRow')],
    ['static route', cFunction(app, 'appendRoute')],
    ['DHCP static lease', cFunction(app, 'appendLease')],
    ['DHCP blacklist', cFunction(app, 'appendBlacklistRow')],
    ['port mapping', cFunction(app, 'appendNatRule')],
    ['DDNS entry', cFunction(app, 'appendDdnsRow')]
  ];
  for (const [name, source] of deleteSources) {
    assert.match(source, /confirmImmediateDelete/,
      `${name} persisted deletion must pass through the immediate-delete confirmation gate.`);
    assert.match(source, /state\.config/,
      `${name} deletion must derive its payload from the last-read baseline.`);
    assert.match(source, /matches\.length\s*!==\s*1/,
      `${name} deletion must reject a missing or ambiguous saved target.`);
    assert.match(source, /payload/,
      `${name} deletion must construct a complete baseline-derived payload.`);
    assert.match(source, /current:\s*\(\)\s*=>/,
      `${name} deletion must revalidate the row and baseline after confirmation.`);
    assert.doesNotMatch(source, /confirmImmediateDelete[\s\S]{0,500}markDirty\(/,
      `${name} persisted deletion must commit immediately rather than only mark the bottom-save form dirty.`);
  }
  const helper = cFunction(app, 'confirmImmediateDelete');
  assert.match(helper, /if \(!immediateDraftClear\(view\)\) return false;[\s\S]*await askConfirm\(/,
    'Check for conflicting edits before opening the deletion dialog.');
  assert(helper.indexOf('await askConfirm(') < helper.indexOf('commitImmediateToggle('),
    'Deletion must ask for confirmation before issuing the write.');
  assert.match(helper, /!confirmed[\s\S]*?return false/);
  assert.match(helper, /!current\(\)[\s\S]*?return false/);
  assert.match(helper, /commitImmediateToggle\(view,\s*payload,\s*successMessage\)/);
  assert.doesNotMatch(helper, /markDirty\(/);

  const localOnly = [
    ['ARP binding', cFunction(app, 'removeArpRow'), /if\s*\(!row\.persisted\)/],
    ['static route', cFunction(app, 'appendRoute'), /if\s*\(!entry\.id\)/],
    ['DHCP static lease', cFunction(app, 'appendLease'), /if\s*\(!entry\.id\)/],
    ['DHCP blacklist', cFunction(app, 'appendBlacklistRow'), /if\s*\(!row\.originalMac\)/],
    ['port mapping', cFunction(app, 'appendNatRule'), /if\s*\(!rowRule\.id\)/],
    ['DDNS entry', cFunction(app, 'appendDdnsRow'), /if\s*\(!service\.id\)/]
  ];
  for (const [name, source, marker] of localOnly) {
    assert.match(source, marker, `${name} unsaved rows need a local-only deletion branch.`);
    assert.doesNotMatch(source, new RegExp(`${marker.source}[\\s\\S]{0,350}confirmImmediateDelete`),
      `${name} unsaved deletion must not send a device request.`);
  }
});

test('saved Wi-Fi removal uses removable capabilities and isolated exact deletion operations', () => {
  const getWifi = cFunction(config, 'get_wifi');
  const combinedGet = cFunction(config, 'wifi_combined_get');
  const capability = cFunction(config, 'wifi_ap_removable_get');
  const deletionFields = cFunction(config, 'wifi_ap_delete_fields_valid');
  const prepareWifi = cFunction(config, 'prepare_wifi');
  const removeInterfaces = cFunction(config, 'wifi_remove_interfaces');
  const removeCombined = cFunction(config, 'wifi_remove_combined');
  const combinedSections = cFunction(config, 'wifi_combined_sections');

  assert.match(getWifi, /wifi_ap_removable_get\([\s\S]*?add_bool\(i,\s*"removable",\s*removable\)/,
    'Each saved AP GET row exposes a boolean removability capability.');
  assert.match(combinedGet, /add_bool\(item,\s*"removable",\s*removable_2g\s*&&\s*removable_5g\)/,
    'A combined SSID is removable only when both returned AP sections are removable.');
  assert.match(capability, /managed->type\s*!=\s*UCI_TYPE_STRING/);
  assert.match(capability, /pair->type\s*!=\s*UCI_TYPE_STRING/);
  assert.match(capability, /wifi_ap_delete_fields_valid\(ctx,\s*iface/);
  assert.match(deletionFields, /managed->type\s*!=\s*UCI_TYPE_STRING\s*\|\|\s*strcmp\(managed->v\.string,\s*"1"\)/);
  assert.match(deletionFields, /if\s*\(!known\s*\|\|\s*o->type\s*!=\s*UCI_TYPE_STRING\)/,
    'Unknown options and malformed native scalar types must fail closed.');
  assert.match(deletionFields, /"network"[\s\S]*?UCI_TYPE_STRING[\s\S]*?UCI_TYPE_LIST/);
  assert.match(deletionFields, /"maclist"[\s\S]*?UCI_TYPE_LIST/);
  assert.match(deletionFields, /wireless AP contains an unmanaged or malformed option/i);

  const validWifi = cFunction(app, 'validWifiConfig');
  assert.match(validWifi, /typeof item\.removable\s*===\s*'boolean'/);
  assert.equal((validWifi.match(/typeof item\.removable\s*===\s*'boolean'/g) || []).length, 2,
    'Both individual and combined GET capability fields must be present and strictly boolean.');
  assert.doesNotMatch(validWifi, /Boolean\(item\.removable\)|item\.removable\s*!==\s*false/,
    'Truthiness or a permissive missing-field default must not turn unknown capability into removable.');

  assert.match(prepareWifi,
    /topkeys\[\]\s*=\s*\{\s*"radios",\s*"combined",\s*"remove_interfaces",\s*"remove_combined",\s*NULL\s*\}/);
  const removalDispatch = prepareWifi.slice(prepareWifi.indexOf('bool has_interfaces'),
    prepareWifi.indexOf('if (!json_object_object_get_ex(body, "radios"'));
  assert.match(removalDispatch, /if\s*\(has_interfaces\s*\|\|\s*has_combined\)/);
  assert.match(removalDispatch, /json_object_object_length\(body\)\s*!=\s*1\s*\|\|\s*\(has_interfaces\s*&&\s*has_combined\)/,
    'A POST may carry exactly one removal key and no normal radio/pair edits.');
  assert.match(removalDispatch, /return has_interfaces\s*\?\s*wifi_remove_interfaces[\s\S]*?wifi_remove_combined/);
  assert.match(prepareWifi, /radiokeys\[\]\s*=\s*\{[^}]*"interfaces",\s*NULL\s*\}/);
  assert.match(prepareWifi, /ifacekeys\[\]\s*=\s*\{[^}]*"maclist",\s*NULL\s*\}/);
  assert.doesNotMatch(prepareWifi.match(/radiokeys\[\]\s*=\s*\{([^}]*)\}/)?.[1] || '', /remove_/);
  assert.doesNotMatch(prepareWifi.match(/ifacekeys\[\]\s*=\s*\{([^}]*)\}/)?.[1] || '', /remove_/);

  assert.match(removeInterfaces, /json_type_array/);
  assert.match(removeInterfaces, /string_value\(item,\s*&id,\s*e\)[\s\S]*?v_identifier\(id\)/,
    'Individual removal uses a stable interface ID and rejects malformed IDs.');
  assert.match(removeInterfaces, /A requested Wi-Fi interface no longer exists/,
    'Stale interface IDs are rejected rather than deleting a substitute.');
  assert.match(removeInterfaces, /wifi_pair_requires_combined_delete/);
  assert.match(removeInterfaces, /wifi_ap_removable_get\(ctx,\s*iface,\s*&removable,\s*e\)/);
  assert.match(removeInterfaces, /!removable\s*\|\|\s*!wifi_ap_delete_fields_valid/);
  assert.match(removeInterfaces, /delete_section\(ctx,\s*targets\[i\],\s*e\)/);
  assert(removeInterfaces.indexOf('targets[i] = iface') <
    removeInterfaces.indexOf('delete_section(ctx, targets[i], e)'),
  'All individual targets must be validated and collected before any sibling is deleted.');
  assert.doesNotMatch(removeInterfaces, /delete_option\s*\(/,
    'A pair member cannot be silently unpaired through the individual-removal route.');

  assert.match(combinedSections, /strcmp\(option\(ctx,\s*iface,\s*"r3g_combined_id",\s*""\),\s*combined_id\)/);
  assert.match(combinedSections, /multiple 2\.4 GHz APs/);
  assert.match(combinedSections, /multiple 5 GHz APs/);
  assert.match(combinedSections, /combined wireless pair must contain exactly one existing AP on each band/);
  assert.match(removeCombined, /strncmp\(ids\[i\],\s*"r3g_pair_",\s*9\)/);
  assert.match(removeCombined, /wifi_combined_sections\(ctx,\s*p,\s*ids\[i\],\s*&ap_2g\[i\],\s*&ap_5g\[i\],\s*e\)/);
  assert.match(removeCombined,
    /!removable_2g\s*\|\|\s*!removable_5g[\s\S]*?wifi_ap_delete_fields_valid\(ctx,\s*ap_2g\[i\],\s*e\)[\s\S]*?wifi_ap_delete_fields_valid\(ctx,\s*ap_5g\[i\],\s*e\)/);
  assert.equal((removeCombined.match(/delete_section\(ctx,/g) || []).length, 2,
    'Combined deletion removes exactly the verified 2.4 GHz and 5 GHz AP sections, not just their pair marker.');
  assert.match(removeCombined, /delete_section\(ctx,\s*ap_2g\[i\],\s*e\)[\s\S]*?delete_section\(ctx,\s*ap_5g\[i\],\s*e\)/);
  assert(removeCombined.indexOf('if (ap_2g[i] == ap_2g[j]') <
    removeCombined.indexOf('delete_section(ctx, ap_2g[i], e)'),
  'All pair targets and overlap checks must complete before either AP member is deleted.');
  assert.match(removeCombined, /ownership overlaps another removal target/,
    'Overlapping pair targets must be rejected before deleting either pair.');
  assert.doesNotMatch(removeCombined, /delete_option\s*\(/,
    'Combined removal is not an unpair operation.');
});

test('saved and unsaved Wi-Fi removals stay separate; unsaved removal preserves surviving drafts', () => {
  const render = cFunction(app, 'renderWifi');
  const add = cFunction(app, 'appendWifiApEditor');
  const rowSource = render + '\n' + add;
  const combined = cFunction(app, 'renderWifiCombined');
  const renumber = cFunction(app, 'renumberWifiSsidSlots');

  assert.match(rowSource, /无线网络\s*['"]?\s*\+\s*\(?\s*(?:ii|index)\s*\+\s*1/,
    'SSID display ordinals must be regenerated from the remaining row positions.');
  assert.match(render, /subheading\.append\([\s\S]{0,500}(?:remove|delete)/i);
  assert.match(add, /heading\.append\([\s\S]{0,500}(?:remove|delete)/i);
  assert.match(add, /isNew:\s*true/,
    'New AP rows remain distinguishable from persisted interfaces in the draft.');
  assert.match(render, /removable/,
    'Saved AP removal controls must follow each GET capability rather than assume all APs are removable.');
  assert.match(combined, /removable/,
    'Saved combined-pair removal controls must follow the combined GET capability.');
  assert.match(render, /remove_interfaces/);
  assert.match(combined,
    /payload:\s*\{\s*remove_combined:\s*\[\s*id\s*\]\s*\}/,
    'A saved combined SSID must delete by its one stable pair ID through the removal-only API.');
  assert.match(combined, /confirmImmediateDelete/,
    'Saved combined-pair deletion must confirm before its immediate isolated commit.');

  const pairDraftStart = combined.indexOf('if (row.isNew) {');
  const pairSavedStart = combined.indexOf('const stable = row.saved;', pairDraftStart);
  assert(pairDraftStart >= 0 && pairSavedStart > pairDraftStart,
    'Combined deletion must distinguish a newly staged pair from a saved pair.');
  const pairDraftRemoval = combined.slice(pairDraftStart, pairSavedStart);
  assert.match(pairDraftRemoval, /state\.wifiCombinedRows\s*=\s*state\.wifiCombinedRows\.filter\(item\s*=>\s*item\s*!==\s*row\)/,
    'Removing an unsaved combined pair must update only the local pair draft list.');
  assert.match(pairDraftRemoval, /state\.wifiCombinedActive\s*=\s*state\.wifiCombinedRows\.length\s*>\s*0/);
  assert.match(pairDraftRemoval, /renderWifiCombined\(\)[\s\S]*?updateWifiControls\(\)/);
  assert.match(pairDraftRemoval, /confirmDynamicDelete/,
    'Unsaved combined-pair deletion may confirm locally before changing the draft.');
  assert.doesNotMatch(pairDraftRemoval, /markDirty\(|\b(?:confirmImmediateDelete|api|fetch)\s*\(/,
    'Removing a pair that exists only in the draft must leave the device baseline clean and issue no write.');
  assert.match(combined, /'双频网络 '\s*\+\s*\(index\s*\+\s*1\)/,
    'Combined-pair ordinal labels must be regenerated from current list positions after local removal.');

  assert.match(add, /remove\.addEventListener\('click',\s*(?:async\s*)?\(\)\s*=>\s*\{[\s\S]*?confirmDynamicDelete/,
    'Removing an unsaved SSID must use the existing local-draft confirmation.');
  assert.doesNotMatch(add, /\b(?:api|fetch)\s*\(/,
    'Removing a new AP is local-only, not a saved-device deletion request.');
  assert.match(add, /current:\s*\(\)\s*=>\s*state\.wifiRows\.includes\(radio\)\s*&&\s*radio\.interfaces\.includes\(model\)/);
  assert.match(add, /radio\.interfaces\s*=\s*radio\.interfaces\.filter\(item\s*=>\s*item\s*!==\s*model\)/);
  assert.match(add, /domNodes\.forEach\(node\s*=>\s*node\.remove\(\)\)/);
  assert.match(add, /renumberWifiSsidSlots\(radio\)/);
  assert.match(renumber, /radio\.interfaces\.forEach\(\(iface,\s*index\)/);
  assert.match(renumber, /iface\.ordinal\.textContent\s*=\s*['"]无线网络 ['"]\s*\+\s*\(index\s*\+\s*1\)/);
  assert.match(renumber, /iface\.remove\.setAttribute\('aria-label'/);
  for (const field of ['active', 'ssid', 'encryption', 'key', 'macfilter', 'maclist'])
    assert.match(rowSource, new RegExp(`\\b${field}\\b`),
      `Surviving AP draft models must retain their ${field} controls/value.`);
  assert.doesNotMatch(add, /radio\.interfaces\.forEach\([^)]*=>\s*[^;]*\.(?:active|ssid|encryption|key|macfilter|maclist)\.(?:value|checked)\s*=/,
    'Removing one unsaved AP must not overwrite surviving enabled, SSID, security, password or MAC-filter drafts.');
});

test('ARP device names use the shared narrow, wrapping display', () => {
  const editor = html.match(/<section\b(?=[^>]*id="view-arp")[\s\S]*?<\/section>/)?.[0];
  assert(editor);
  assert.match(editor, /id="arp-entry-name"[^>]*maxlength="64"/i);
  assert.match(cFunction(app, 'validArpName'), /bytesOf\(value\)\s*<=\s*64/);
  const update = cFunction(app, 'updateArpRow');
  assert.match(update, /deviceNameCell\(entry\.name,\s*'arp-device-name'\)/);
  assert.match(cFunction(app, 'deviceNameCell'), /displayDeviceName\(element\('span', 'table-device-name'\),\s*value\)/);
  const nameCell = cssSourceStyle(['.arp-table'], 320);
  assert.match(nameCell['--col-name'], /^\d+(?:\.\d+)?%$/);
  assert(parseFloat(nameCell['--col-name']) <= 25, 'The editable name remains bounded after the sequence column is added.');
  const nameLabel = cssSourceStyle(['.table-device-name'], 320);
  assert.equal(nameLabel['white-space'], 'normal');
  assert.equal(nameLabel['overflow-wrap'], 'anywhere');
});

test('unsupported IPv6 static-PD remains visible without write controls; firewall stays separate from per-source limits', () => {
  const ipv6Start = html.indexOf('<section id="view-ipv6"');
  const ipv6End = html.indexOf('<section id="view-routes"', ipv6Start);
  const ipv6 = ipv6Start >= 0 && ipv6End > ipv6Start ? html.slice(ipv6Start, ipv6End) : '';
  assert(ipv6, 'Missing IPv6 settings page.');
  const pdNotice = ipv6.match(/<div\b(?=[^>]*id="ipv6-static-pd-unavailable")[^>]*>[\s\S]*?<\/div>/)?.[0];
  assert(pdNotice, 'Missing the dedicated IPv6 static-PD availability notice.');
  assert.match(pdNotice, /客户端[^<]*DHCPv6 委派前缀/);
  assert.match(pdNotice, /不可用|未实现|不支持|未提供/);
  assert.equal((ipv6.match(/<form\b/g) || []).length, 1,
    'The existing WAN/LAN form remains, but no separate fictional static-PD editor may appear.');
  assert.doesNotMatch(ipv6, /<button\b[^>]*>[^<]*(?:添加|应用|分配)[^<]*静态前缀/i);
  assert.doesNotMatch(ipv6, /<(?:input|select|button)\b[^>]*(?:id|name)=["'][^"']*(?:ipv6[-_])?(?:pd|delegation|static-prefix)/i);

  const firewall = html.match(/<section\b(?=[^>]*id="view-firewall")[\s\S]*?<\/section>/)?.[0];
  assert(firewall, 'Missing firewall/connection page.');
  assert.doesNotMatch(html, /id="connection-limit-unavailable"/);
  assert.match(firewall, /data-config="firewall"/);
  assert.doesNotMatch(firewall, /<(?:input|select|button)\b[^>]*(?:id|name)=["'][^"']*(?:conntrack|max-connection|connection-limit)/i);
});

test('blue header and active navigation share a theme; desktop navigation stays sticky and scrollable', () => {
  for (const viewport of [390, 900, 1440]) {
    const root = cssSourceStyle([':root'], viewport);
    assert.equal(root['--banner-color'].toLowerCase(), '#4794eb');
    const topbar = cssSourceStyle(['.topbar'], viewport);
    assert.equal(topbar.position, 'sticky');
    assert.equal(topbar.background, 'var(--banner-color)');
    const active = cssSourceStyle(['.nav-item.is-active'], viewport);
    assert.match(active.background, /var\(--banner-color\)/);
    const sidebar = cssSourceStyle(['.sidebar'], viewport);
    assert.equal(sidebar.position, 'sticky');
    assert.equal(sidebar.top, 'var(--topbar-height)');
    assert.equal(sidebar['overflow-y'], 'auto');
    assert.match(sidebar['max-height'], /calc\(100d?vh - var\(--topbar-height\)\)/);
    assert.equal(sidebar.contain, viewport <= 700 ? 'none' : 'size');
    if (viewport > 700) {
      const shell = cssSourceStyle(['.app-shell'], viewport);
      assert.match(shell['grid-template-columns'], /^var\(--sidebar-width\) /);
    }
  }
  assert(parseFloat(cssSourceStyle([':root'], 900)['--sidebar-width']) <
    parseFloat(cssSourceStyle([':root'], 1440)['--sidebar-width']));
});

test('IPv4 online-duration column has room in the scrollable table and wraps long labels', () => {
  for (const viewport of [1440, 320]) {
    const table = cssSourceStyle(['.data-table', '.traffic-family-table',
      '#traffic-ipv4-table', '[data-traffic-table="ipv4"]'], viewport);
    assert(parseFloat(table['min-width']) >= 1120,
      `The IPv4 table must retain a ${viewport}px-scrollable minimum width for its duration column.`);
    const cell = cssSourceStyle(['.traffic-family-table td', '.data-table .col-duration', '.traffic-family-table .col-duration'], viewport);
    assert.match(table['--col-duration'], /^\d+(?:\.\d+)?%$/);
    assert(parseFloat(table['min-width']) * parseFloat(table['--col-duration']) / 100 >= 100,
      'The semantic duration column retains room after the sequence column is added.');
    assert.equal(cell['white-space'], 'normal',
      'Long online-duration labels must wrap rather than be ellipsized in the fixed table cell.');
    assert.equal(cell['overflow-wrap'], 'anywhere');
  }
});

test('traffic navigation keeps its page label separate from family tabs and address headers', () => {
  const nav = html.match(/<button\b(?=[^>]*data-view="traffic")[^>]*>[\s\S]*?<\/button>/)?.[0];
  assert(nav, 'Missing traffic sidebar navigation entry.');
  assert.match(nav, />\s*实时流量\s*</, 'The sidebar label must remain exactly 实时流量.');
  const tablist = html.match(/<div\b(?=[^>]*id="traffic-tabs")[^>]*>[\s\S]*?<\/div>/)?.[0];
  assert(tablist && /role="tablist"/.test(tablist) && /aria-orientation="horizontal"/.test(tablist),
    'Traffic categories must remain horizontal tabs.');
  for (const [id, label] of [
    ['traffic-tab-ipv4', 'IPV4流量'],
    ['traffic-tab-ipv6', 'IPV6流量'],
    ['traffic-tab-interfaces', '接口流量']
  ]) {
    const tab = html.match(new RegExp(`<button\\b(?=[^>]*id="${id}")[^>]*>[\\s\\S]*?<\\/button>`))?.[0];
    assert(tab, `Missing traffic tab ${id}.`);
    const actualLabel = tab.replace(/<[^>]*>/g, '').trim();
    assert(id === 'traffic-tab-interfaces'
      ? ['接口流量', '接口流量 / 曲线'].includes(actualLabel)
      : actualLabel === label, `Unexpected traffic tab label for ${id}.`);
  }
  for (const [family, address] of [['ipv4', 'IPv4 地址'], ['ipv6', 'IPv6 地址']]) {
    const table = html.match(new RegExp(`<table\\b(?=[^>]*data-traffic-table="${family}")[\\s\\S]*?<\\/table>`))?.[0];
    assert(table, `Missing ${family} traffic table.`);
    const headers = [...table.matchAll(/<th\b[^>]*>([^<]*)<\/th>/g)].map(match => match[1]);
    assert.equal(headers.length, 9, `${family} traffic table has one sequence and eight observed-data columns.`);
    assert.equal(headers[0], '序号');
    assert.equal(headers[2], address,
      `${family} traffic address header must identify its address family.`);
  }
});

test('ARP reserves its hidden add row and edits existing bindings in their own rows', () => {
  assert.match(html, /<tr\b(?=[^>]*id="arp-entry-editor")(?=[^>]*\bhidden(?:\s|>))[^>]*>/,
    'The inline ARP editor row must be hidden by default.');
  assert.match(html, /<button\b(?=[^>]*id="arp-add-binding")(?=[^>]*data-arp-action="add")[^>]*>[^<]*添加条目/,
    'A visible, explicit add trigger must open the ARP editor.');
  assert.match(app, /function bindArpControls\(\)[\s\S]*?clearArpEditor\(true\)/);
  const edit = cFunction(app, 'editArpRow');
  assert.match(edit, /row\.tr\.replaceChildren\(\.\.\.editor\.children\)/,
    'The selected binding row receives the controls.');
  assert.doesNotMatch(edit, /editor\.hidden\s*=\s*false/);
  assert.match(cFunction(app, 'updateArpRow'), /data-arp-action',\s*'edit'/,
    'Every rendered row exposes a real edit trigger.');
  const clear = cFunction(app, 'clearArpEditor');
  assert.match(clear, /editor\.replaceChildren\(\.\.\.previous\.tr\.children\)[\s\S]*?updateArpRow\(previous\)/);
  assert.match(clear, /editor\.hidden\s*=\s*!show/,
    'The editor is hidden again when a user cancels or finishes staging an entry.');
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
      ['序号', '名称', 'MAC 地址', '时间分组', '操作'],
      `${family} blacklist has a separate editable name and keeps its controls after the schedule.`);
  }
  assert.match(html, /<form\b(?=[^>]*id="routes-form")(?=[^>]*data-config="routes")[^>]*>/);
  for (const [family, third] of [['IPv4', '子网掩码'], ['IPv6', '前缀长度']]) {
    const table = html.match(new RegExp(`<table\\b[^>]*route-status-table[^>]*>[\\s\\S]*?<\\/table>`))?.[0];
    assert(table, `Missing ${family} route status table.`);
    const panel = family === 'IPv4' ? html.match(/id="routes-ipv4-panel"[\s\S]*?<\/section>/)?.[0] :
      html.match(/id="routes-ipv6-panel"[\s\S]*?<\/section>/)?.[0];
    assert(panel, `Missing ${family} route panel.`);
    assert.equal((panel.match(/<th\b/g) || []).length, 8, `${family} route table has a sequence and seven read-only route columns.`);
    assert.deepEqual([...panel.matchAll(/<th\b[^>]*>([^<]*)<\/th>/g)].map(match => match[1]),
      ['序号', '协议', '目标地址', third, '距离', '优先级', '网关', '接口']);
  }
  assert.match(html, /id="ipv6-wan-enabled"[^>]*type="checkbox"/);
  assert.match(html, /id="ipv6-lan-enabled"[^>]*type="checkbox"/);
  assert.match(html, /<label[^>]*for="ipv6-wan-enabled"[^>]*>WAN IPv6<\/label>/);
  assert.match(html, /<label[^>]*for="ipv6-lan-enabled"[^>]*>LAN IPv6<\/label>/);
  assert.match(html, /<form\b(?=[^>]*id="ipv6-form")(?=[^>]*data-config="ipv6")[^>]*>[\s\S]*?ipv6-wan-enabled[\s\S]*?ipv6-lan-enabled/);
  assert.match(app, /api\('vlan', \{ signal: controller\.signal \}\)/,
    'DHCP server interface choices must be derived from the VLAN API response.');
  assert.match(app, /\['lan1', 'lan', '主 LAN（lan）'/);
  assert.match(app, /\['lan2', 'r3g_lan2', '独立 LAN 2（r3g_lan2）'/);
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
  assert.match(appendBlacklist, /recordNameInput\(entry\.name/);
  assert.match(appendBlacklist, /deviceNameCell\(name\.value\)/);
  assert.match(appendBlacklist, /const field = cell\(address,\s*'mono'\)/);
  for (const [cell, content] of [['action', 'actions']]) {
    assert.match(appendBlacklist, new RegExp(`const ${cell} = element\\('td'\\);\\s*${cell}\\.append\\(${content}\\)`));
  }
  assert.match(appendBlacklist, /tr\.replaceChildren\(device,\s*field,\s*schedule,\s*action\)/,
    'Blacklist rendering must keep four real cells including the derived name, schedule and operation controls.');
  assert.match(appendBlacklist, /timeGroupChoices\(timeGroup, entry\.time_group\)/);
  assert.match(appendBlacklist, /!unchanged\(saved\) \|\| !validGroup\(\)/);
  const emptyBlacklist = cFunction(app, 'updateEmptyBlacklist');
  assert.match(emptyBlacklist, /colSpan\s*=\s*5/,
    'Blacklist empty states span sequence, editable name, MAC, schedule and operations.');
  const collectBlacklist = cFunction(app, 'collectDhcpBlacklist');
  assert.match(collectBlacklist, /const entry = \{ name, mac, disabled: row\.enabled\.value === 'disabled' \};/);
  assert.match(collectBlacklist, /if \(group \|\| scheduled\.has\(mac\)\) entry\.time_group = group;\s*return entry;/,
    'An explicit empty time_group must clear an existing schedule instead of inheriting it.');
  assert.match(collectBlacklist, /validRecordName\(name\)/, 'Only validated editable blacklist names may be serialized.');
  assert.match(cFunction(app, 'blacklistDeviceName'), /state\.dhcpClientNames\.get\(str\(mac\)\.trim\(\)\.toUpperCase\(\)\)/,
    'Blacklist device names must come from the DHCP client name map via normalized MAC.');
  assert.match(app, /(?:blacklistButton|data-dhcp-client-action)[\s\S]{0,500}(?:移除黑名单|remove-blacklist)/,
    'Client blacklist quick actions must have a real removal state.');
   assert.match(app, /(?:remove-blacklist|移除黑名单)[\s\S]{0,900}(?:confirmDynamicDelete|confirmImmediateDelete|askConfirm)/,
    'Removing a client blacklist rule must require the existing confirmation dialog.');
  assert.doesNotMatch(app, /if\s*\(assignment\.static\)\s+controls\.append\(/,
    'Static and blacklist quick actions must retain one stable DOM order.');
  const dhcpConfig = JSON.parse(fs.readFileSync(path.join(ROOT, 'config/sources.lock.json'), 'utf8'));
  assert(dhcpConfig.feeds.some(feed => typeof feed.reason === 'string' && feed.reason.includes('dnsmasq')),
    'Pinned source inventory must explicitly account for dnsmasq.');
  assert.match(design, /leases\[\].*?\{id\?,name,display_name\?,mac,ip,netmask,disabled,dns\}/);
  assert.match(design, /(?:DHCP option 6|option 6)/);
  const dnsmasqEvidence = design.split(/\r?\n/).find(line => line.includes('固定 LEDE 快照中的 dnsmasq 2.93'));
  assert(dnsmasqEvidence, 'Design must identify the pinned dnsmasq source.');
  assert.match(dnsmasqEvidence, /源码归档 SHA-256 `0c00d4e5c97c8306e5fb932b348b34269c9c29a0e7df0e8e82958b407092bc19`/);
  assert.match(dnsmasqEvidence, /src\/dhcp-common\.c` 的 `option_filter\(\)`.*客户端标签/);
  assert.match(dnsmasqEvidence, /独立网络命名空间.*两个网段.*6\s*次 DHCP ACK/);
  assert.match(dnsmasqEvidence, /不是本轮整合或小米 R3G v1 硬件验收结果/);
  const leaseDnsSet = cFunction(config, 'lease_dns_set');
  const leaseDnsClear = cFunction(config, 'lease_dns_clear');
  const prepareDhcp = cFunction(config, 'prepare_dhcp');
  assert.match(config, /#define DHCP_DNS_TO_ROUTER "6,0\.0\.0\.0"/);
  assert.match(leaseDnsSet, /if \(tag && !dns\) return true;/,
    'Omitting DNS must preserve an existing legacy override.');
  assert.match(leaseDnsSet, /if \(addresses\.count\) dhcp_dns_option_format\(&addresses, option_value\);\s*else snprintf\(option_value, sizeof\(option_value\), "%s", DHCP_DNS_TO_ROUTER\)/,
    'An explicit empty DNS list uses the router even when pool DNS is configured.');
  assert.match(cFunction(config, 'dhcp_dns_option_format'), /out\[0\] = '6';/,
    'Per-host DNS overrides must be encoded as dnsmasq DHCP option 6.');
  assert.match(leaseDnsSet, /set_option\(ctx, tag, "r3g_lease_dns", "1"/);
  assert.match(leaseDnsSet, /set_option\(ctx, tag, "r3g_host", host->e\.name/);
  assert.match(leaseDnsSet, /delete_option\(ctx, tag, "dhcp_option", e\)/);
  assert.match(leaseDnsSet, /add_list\(ctx, tag, "dhcp_option", option_value, e\)/);
  assert.match(leaseDnsSet, /set_option\(ctx, host, "r3g_dns_tag", tag->e\.name, e\)/);
  assert.match(leaseDnsClear, /lease_dns_read\(ctx, dhcp, host, &tag, &addresses, e\)[\s\S]*replace_exact_option\(ctx, host, "tag", tag->e\.name, NULL/);
  assert.match(leaseDnsClear, /delete_option\(ctx, host, "r3g_dns_tag", e\)/);
  assert.match(leaseDnsClear, /delete_section\(ctx, tag, e\)/);
  assert.match(prepareDhcp, /r->dns_present = json_object_object_get_ex\(h, "dns", &r->dns\)/);
  assert.match(prepareDhcp, /if \(r->dns_present && !json_ipv4_dns_valid\(r->dns, DHCP_LEASE_DNS_MAX, e\)\) return false/);
  assert.match(prepareDhcp, /if \(!lease_dns_set\(ctx, p, r->section, r->dns, e\)\) return false/);
  const routeTableFunction = cFunction(app, 'routeTable');
  assert.match(routeTableFunction, /tr\.append\([^;]*cell\(route\.interface/,
    'Read-only route rows must retain all seven API columns.');
  assert.match(routeTableFunction, /emptyRow\(body,\s*7,/,
    'Empty IPv4 and IPv6 route states must span all seven columns.');
  assert.doesNotMatch(routeTableFunction, /makeStatusToggle/,
    'Read-only route status must not gain a configuration enable/disable action.');
});

test('DHCP lease netmask option-1 ownership and validation (static source only; no dnsmasq runtime claim)', () => {
  const getDhcp = cFunction(config, 'get_dhcp');
  const prepareDhcp = cFunction(config, 'prepare_dhcp');
  const cDefinition = name => {
    const prefix = name === 'lease_mask_tag'
      ? 'static struct uci_section *' + name
      : 'static bool ' + name;
    const start = config.lastIndexOf(prefix);
    assert(start >= 0, `Missing C definition ${name}.`);
    const opening = config.indexOf('{', start);
    let depth = 0;
    for (let i = opening; i < config.length; i++) {
      if (config[i] === '{') depth++;
      else if (config[i] === '}' && --depth === 0) return config.slice(start, i + 1);
    }
    assert.fail(`Unclosed C definition ${name}.`);
  };
  const getMask = cDefinition('dhcp_host_mask_get');
  const setMask = cDefinition('dhcp_host_mask_set');
  const clearMask = cDefinition('dhcp_host_mask_clear');
  const validateMask = cDefinition('dhcp_host_mask_validate');
  const externalSafe = cDefinition('dhcp_host_mask_external_safe');
  const externalTag = cDefinition('dhcp_host_mask_external_tag');
  const sharedMask = cDefinition('dhcp_host_mask_shared');
  const hostTagReferences = cDefinition('dhcp_host_tag_references');
  const tagMaskOption = cDefinition('dhcp_tag_has_mask_option');
  const maskTag = cDefinition('lease_mask_tag');
  const maskValue = cDefinition('dhcp_mask_tag_value_get');
  const maskValueAdd = cDefinition('dhcp_mask_tag_value_add');

  const hostAllowlist = /static const char \*const hostkeys\[\]\s*=\s*\{([\s\S]*?)NULL\s*\}/.exec(prepareDhcp)?.[1];
  assert(hostAllowlist, 'DHCP POST must expose an explicit static-lease field allowlist.');
  assert.deepEqual([...hostAllowlist.matchAll(/"([^"]+)"/g)].map(match => match[1]), DHCP_LEASE_FIELDS,
    'leases[] retains netmask/DNS/disabled and adds display_name without replacing the ASCII hostname.');
  assert.match(getDhcp, /char host_mask\[INET_ADDRSTRLEN\]/);
  assert.match(getDhcp, /if\s*\(!dhcp_host_mask_get\(ctx,\s*p,\s*host,\s*host_mask,\s*sizeof\(host_mask\),\s*e\)\)/,
    'DHCP GET must fail closed through the managed host-mask provenance reader.');
  assert.match(getDhcp, /add_string\(h,\s*"netmask",\s*host_mask\)/,
    'DHCP GET must return the inherited empty string or the verified explicit lease netmask.');

  assert.match(prepareDhcp, /bool dns_present,\s*netmask_present/);
  assert.match(prepareDhcp, /char netmask\[INET_ADDRSTRLEN\]/);
  assert.match(prepareDhcp, /json_object_object_get_ex\(h,\s*"netmask",\s*&netmask_value\)/);
  assert.match(prepareDhcp, /string_value\(netmask_value,\s*&requested_mask,\s*e\)/);
  const existingMaskRead = prepareDhcp.indexOf('dhcp_host_mask_get(ctx, p, r->section, r->netmask');
  const netmaskInput = prepareDhcp.indexOf('json_object_object_get_ex(h, "netmask", &netmask_value)');
  const maskValidation = prepareDhcp.indexOf('dhcp_host_mask_validate(r->ip, r->netmask, reservation_lan_ip');
  const maskMutation = prepareDhcp.indexOf('if (r->netmask_present &&');
  assert(existingMaskRead >= 0 && netmaskInput > existingMaskRead && maskValidation > netmaskInput &&
    maskMutation > maskValidation,
  'An omitted field keeps the existing managed value; explicit strings override it, validate, then mutate only when present.');
  assert.match(prepareDhcp, /if\s*\(r->section\s*&&\s*!dhcp_host_mask_get\(ctx,\s*p,\s*r->section,\s*r->netmask/);
  assert.match(prepareDhcp, /if\s*\(json_object_object_get_ex\(h,\s*"netmask",\s*&netmask_value\)\)\s*\{[\s\S]*?r->netmask_present\s*=\s*true/);
  assert.match(prepareDhcp, /if\s*\(r->netmask_present\s*&&\s*\(\*r->netmask\s*\?\s*!dhcp_host_mask_set\(ctx,\s*p,\s*r->section,\s*r->netmask,\s*e\)\s*:\s*!dhcp_host_mask_clear\(ctx,\s*p,\s*r->section,\s*e\)\)\)\s*return false/,
    'An explicit empty string clears only the managed lease mask; omitted netmask leaves the existing value untouched.');
  assert.match(prepareDhcp, /if\s*\(!dhcp_host_mask_validate\(r->ip,\s*r->netmask,\s*reservation_lan_ip,\s*reservation_lan_mask,\s*reservation_gateway,\s*e\)\)\s*return false/,
    'The per-reservation path must validate every submitted/inherited mask before apply.');
  assert.match(prepareDhcp, /lease_dns_set\(/,
    'Mask handling must not replace the existing per-lease DNS option-6 handling.');
  assert.match(prepareDhcp, /lease_dns_clear\(/,
    'Removing a lease must preserve the DNS-tag cleanup path.');

  assert.match(setMask, /set_option\(ctx,\s*tag,\s*"r3g_lease_mask",\s*"1"/);
  assert.match(setMask, /set_option\(ctx,\s*tag,\s*"r3g_host",\s*host->e\.name/);
  assert.match(setMask, /set_option\(ctx,\s*tag,\s*"force",\s*"1"/,
    'Managed option 1 must use force=1 so it is delivered even when a client omits it from its PRL.');
  assert.match(setMask, /snprintf\(option_value,\s*sizeof\(option_value\),\s*"1,%s",\s*mask\)/,
    'Explicit masks must be emitted as DHCP option 1 on a separate managed host tag.');
  assert.match(setMask, /set_option\(ctx,\s*host,\s*"r3g_mask_tag"/);
  assert.match(setMask, /old_id\s*=\s*option\(ctx,\s*host,\s*"r3g_mask_tag",\s*""\)/);
  assert.match(clearMask, /tag_id\s*=\s*option\(ctx,\s*host,\s*"r3g_mask_tag",\s*""\)/);
  assert.match(getMask, /option\(ctx,\s*host,\s*"r3g_mask_tag",\s*""\)/);
  assert.match(maskTag, /option\(ctx,\s*host,\s*"r3g_mask_tag",\s*""\)/,
    'All mask helpers must follow the host-owned r3g_mask_tag reference.');
  assert.match(setMask, /replace_exact_option\(ctx,\s*host,\s*"tag",\s*old_id,\s*NULL,\s*tag->e\.name/);
  assert.doesNotMatch(setMask + clearMask, /r3g_dns_tag|r3g_lease_dns/,
    'The mask tag must remain distinct from the existing DNS option-6 tag.');
  const clearRef = clearMask.indexOf('replace_exact_option(ctx, host, "tag", tag_id, NULL, NULL, NULL, e)');
  const clearMarker = clearMask.indexOf('delete_option(ctx, host, "r3g_mask_tag", e)');
  const clearSection = clearMask.indexOf('delete_section(ctx, tag, e)');
  assert(clearRef >= 0 && clearMarker > clearRef && clearSection > clearMarker,
    'Clear removes only this owned host tag reference, then its marker, then its managed tag section.');
  assert.match(clearMask, /lease_mask_tag\(ctx,\s*dhcp,\s*host,\s*&tag_id,\s*e\)/);
  assert.doesNotMatch(clearMask, /uci_foreach_element[\s\S]*?set_option|replace_exact_option\(ctx,\s*[^,]+,\s*"dhcp_option"/,
    'Clearing must not rewrite external tag sections or their options.');
  const leaseDnsSet = cDefinition('lease_dns_set');
  const leaseDnsClear = cDefinition('lease_dns_clear');
  assert.match(leaseDnsSet, /r3g_dns_tag/);
  assert.match(leaseDnsSet, /r3g_lease_dns/);
  assert.match(leaseDnsSet, /dhcp_dns_option_format\(&addresses, option_value\)/);
  assert.match(leaseDnsClear, /r3g_dns_tag/);
  assert.match(leaseDnsSet, /dhcp_stabilize_tag\(ctx, host, mask_tag, "r3g_mask_tag", "r3g_mask_", e\)/);
  assert.doesNotMatch(leaseDnsSet + leaseDnsClear, /r3g_lease_mask|(?:delete|set)_option\(ctx, host, "r3g_mask_tag"|(?:delete_option|add_list|delete_section)\(ctx, mask_tag/,
    'The existing DNS option-6 tag path remains separately owned.');

  assert.match(maskTag, /r3g_mask_tag/);
  assert.match(maskTag, /r3g_lease_mask/);
  assert.match(maskTag, /r3g_host/);
  assert.match(maskTag, /strcmp\(option\(ctx,\s*tag,\s*"force",\s*""\),\s*"1"\)/,
    'GET requires force=1 as part of option-1 tag provenance.');
  assert.match(maskValueAdd, /strncmp\(value,\s*"1,",\s*2\)/);
  assert.match(maskValueAdd, /v_netmask\(value\)/);
  assert.match(maskValueAdd, /ipv4_mask_prefix\(value\)\s*<\s*1/);
  assert.match(maskValueAdd, /ipv4_mask_prefix\(value\)\s*>\s*30/);
  assert.match(maskValue, /dhcp_mask_tag_value_add\(/);
  assert.match(maskValue, /return found == 1 \|\| fail/,
    'GET must reject missing, duplicate or malformed managed option-1 values.');
  assert.match(getMask, /if\s*\(!\*tag_id\)\s*return dhcp_host_mask_external_safe/,
    'An empty netmask must mean LAN1-server inheritance, after external option-1 safety checks.');
  assert.match(getMask, /dhcp_host_mask_external_safe\(ctx,\s*dhcp,\s*host,\s*tag_id,\s*e\)/);
  assert.match(getMask, /dhcp_host_tag_references\(ctx,\s*host,\s*tag_id,\s*&references,\s*e\)\s*\|\|\s*references\s*!=\s*1/);
  assert.match(getMask, /dhcp_host_mask_shared\(ctx,\s*dhcp,\s*host,\s*tag_id,\s*e\)/,
    'A managed option-1 tag shared by another host must fail closed.');
  assert.match(hostTagReferences, /unsupported_dhcp_host_mask/);
  assert.match(maskTag, /r3g_lease_mask/);
  assert.match(maskTag, /r3g_host/);
  assert.match(maskTag, /strcmp\(option\(ctx,\s*tag,\s*"force",\s*""\),\s*"1"\)/,
    'A tagged mask is trusted only with the expected type, ownership marker, host ID and force=1.');
  assert.match(externalSafe, /dhcp_option_collection_has_mask\(ctx,\s*direct,\s*e\)/,
    'Direct host dhcp_option collections must be scanned for option 1 collisions.');
  assert.match(externalSafe, /dhcp_host_mask_external_tag\(ctx,\s*dhcp,\s*id,\s*owned_id,\s*e\)/);
  assert.match(externalSafe, /uci_foreach_element\(&dhcp->sections,\s*el\)/,
    'Collision validation must inspect all dhcp package sections, not only host-referenced tags.');
  assert.match(externalSafe, /strcmp\(tag->type,\s*"tag"\)/);
  assert.match(externalSafe, /owned_id\s*&&\s*\*owned_id\s*&&\s*!strcmp\(tag->e\.name,\s*owned_id\)/,
    'Only the exact currently-owned mask tag is excluded from the global external scan.');
  assert.match(externalSafe, /dhcp_mask_tag_owned_safe\(ctx,\s*dhcp,\s*tag,\s*e\)/,
    'Other managed mask tags must pass their strict ownership/provenance audit.');
  assert.match(externalSafe, /dhcp_tag_has_mask_option\(ctx,\s*tag,\s*e\)/);
  assert.match(externalSafe, /An external dnsmasq tag has a subnet mask option/);
  assert.match(externalTag, /dhcp_tag_has_mask_option\(ctx,\s*tag,\s*e\)/);
  assert.match(tagMaskOption, /dhcp_option_collection_has_mask/);
  assert.match(externalTag, /dhcp_host_mask_conflict/,
    'External host/tag option-1 conflicts must remain a hard rejection.');
  assert.match(sharedMask, /dhcp_host_tag_references\(ctx,\s*other,\s*tag_id,\s*&matches,\s*e\)/);
  assert.match(sharedMask, /dhcp_host_mask_conflict/,
    'A managed mask tag referenced by another host must not be changed or deleted.');

  assert.match(validateMask, /if\s*\(!\*mask\)\s*return true/,
    'An empty mask means inheritance from the LAN1 server.');
  assert.match(validateMask, /ipv4_mask_prefix\(mask\)/);
  assert.match(validateMask, /ipv4_mask_prefix\(server_mask\)/);
  assert.match(validateMask, /explicit_prefix\s*<\s*1\s*\|\|\s*explicit_prefix\s*>\s*30/);
  assert.match(validateMask, /explicit_prefix\s*<\s*server_prefix/);
  assert.match(validateMask, /host_ip_valid\(host_ip,\s*server_ip,\s*server_mask\)/);
  assert.match(validateMask, /\(host_number\s*&\s*explicit_mask\)\s*!=\s*\(server_number\s*&\s*explicit_mask\)/);
  assert.match(validateMask, /\(gateway_number\s*&\s*explicit_mask\)\s*!=\s*\(server_number\s*&\s*explicit_mask\)/);
  assert.match(validateMask, /host_ip_valid\(host_ip,\s*server_ip,\s*mask\)/);
  assert.match(validateMask, /!v_ipv4\(server_ip\)\s*\|\|\s*!v_ipv4\(server_gateway\)/,
    'Invalid LAN1 server or gateway IPv4 values must be rejected.');
  assert.match(validateMask, /subnet mask must not be wider/);
  assert.match(validateMask, /remain in the LAN1 DHCP server subnet/);

  const deleteHostStart = prepareDhcp.indexOf('struct uci_section *host = whitelist[i];');
  const deleteHostEnd = prepareDhcp.indexOf('for (size_t i = 0; i < nr; i++)', deleteHostStart);
  assert(deleteHostStart >= 0 && deleteHostEnd > deleteHostStart);
  const removedHosts = prepareDhcp.slice(deleteHostStart, deleteHostEnd);
  assert.match(removedHosts, /if \(reservations\[j\]\.section == host\) keep = true;\s*if \(!keep &&\s*\(!lease_dns_clear/,
    'Only previously visible hosts omitted from the reservation list may be removed.');
  assert.match(removedHosts, /lease_dns_clear\(ctx,\s*p,\s*host,\s*e\)/);
  assert.match(removedHosts, /dhcp_host_mask_clear\(ctx,\s*p,\s*host,\s*e\)/);
  assert(removedHosts.indexOf('dhcp_host_mask_clear(') < removedHosts.indexOf('delete_section(ctx, host, e)'),
    'A removed managed host clears its mask tag before deleting the host.');
  assert.match(prepareDhcp, /if\s*\(r->netmask_present\s*&&\s*\(\*r->netmask/);
  assert.doesNotMatch(prepareDhcp, /if\s*\(!r->netmask_present\)[\s\S]{0,160}dhcp_host_mask_clear/,
    'Omitting netmask must not clear the stored mask.');
});

test('feature implementation keeps its complete dispatched API inventories and C field contracts synchronized', () => {
  const actionBlock = cFunction(main, 'config_action');
  const comparisons = source => [...source.matchAll(/!strcmp\(\s*s,\s*"([^"]+)"\s*\)/g)].map(match => match[1]);
  const mappingActions = comparisons(cFunction(main, 'upnp_mapping_action'));
  assert.deepEqual(mappingActions.sort(), [...MAPPING_ACTIONS].sort());
  assert.match(actionBlock, /\|\|\s*upnp_mapping_action\(s\)\s*\|\|/);
  const advertised = [...comparisons(actionBlock), ...mappingActions];
  const get = cFunction(config, 'config_get');
  const set = cFunction(config, 'config_set');
  assert.deepEqual(advertised.sort(), [...EXPECTED_BACKEND_ACTIONS].sort(), 'main.c must advertise the exact configuration action set.');
  const vpn = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/src/vpn.inc'), 'utf8');
  assert.deepEqual([...vpn.matchAll(/VPN_PROTOCOL\("(\w+)"/g)].map(m => 'vpn.' + m[1]).sort(), [...VPN_ACTIONS].sort());
  assert.match(get, /!strncmp\(action, "vpn\.", 4\)\) o = get_vpn\(action, e\);/);
  assert.match(set, /!strncmp\(action, "vpn\.", 4\)\) \{\s*out = set_vpn\(action, body, e\);\s*goto done;/);
});

// Keep the complete advertised/VPN contract above intact, while allowing this
// source-only dispatch/field contract to run without executing the VPN case.
test('non-VPN configuration dispatch inventories and C field contracts stay synchronized', () => {
  const actionBlock = cFunction(main, 'config_action');
  const comparisons = source => [...source.matchAll(/!strcmp\(\s*s,\s*"([^"]+)"\s*\)/g)].map(match => match[1]);
  const mappingActions = comparisons(cFunction(main, 'upnp_mapping_action'));
  assert.deepEqual(mappingActions.sort(), [...MAPPING_ACTIONS].sort());
  assert.match(actionBlock, /\|\|\s*upnp_mapping_action\(s\)\s*\|\|/);
  const get = cFunction(config, 'config_get');
  const set = cFunction(config, 'config_set');
  const dispatch = cFunction(main, 'main');
  assert.match(dispatch, /else if \(config_action\(action\)\)\s*\{\s*bool upnp_status = !strcmp\(action, "upnp\.status"\);\s*bool upnp_mapping = upnp_mapping_action\(action\);\s*if \(\(post && upnp_status\) \|\| \(!post && upnp_mapping\)\)\s*\{\s*set_error\(&error, 405, "METHOD", [^;]+;\s*goto done;\s*\}[\s\S]*?data = post \? config_set\(action, body, &session, &error\) : config_get\(action, &error\);/,
    'Reject POST status and GET mapping mutations before calling the configuration handlers.');
  const getters = [...get.matchAll(/!strcmp\(\s*action,\s*"([^"]+)"\s*\)\)\s*\{?\s*(?:\/\*[\s\S]*?\*\/\s*)?o\s*=\s*(\w+)\((?:ctx,\s*)?e\)/g)];
  assert.deepEqual(getters.map(match => match[1]).sort(), [...CONFIG_READ_WRITE_ACTIONS, ...READ_ONLY_ACTIONS].sort(),
    'GET dispatch must cover the editable actions and UPnP status.');
  const groupGetters = { dns: 'dns_page_get', 'ipv6.groups': 'read_ipv6_groups', 'mac.groups': 'read_mac_groups', 'time.groups': 'read_time_groups' };
  for (const [, action, handler] of getters) assert.equal(handler, groupGetters[action] ?? `get_${action.replace('.', '_')}`,
    `GET ${action} handler mismatch.`);
  const preparers = [...set.matchAll(/!strcmp\(\s*action,\s*"([^"]+)"\s*\)\)\s*prepared\s*=\s*prepare_(\w+)\(ctx,\s*body,\s*&ch,\s*e\)/g)];
  const independent = [...set.matchAll(/!strcmp\(action, "([^"]+)"\)\)\s*\{\s*out = (set_\w+)\((?:ctx, )?body, e\);\s*goto done;/g)];
  const independentActions = ['dns', 'multiwan', 'nat.policies', ...Object.values(GROUP_ACTIONS), ...Object.values(SECURITY_ACTIONS), 'upnp'];
  assert.deepEqual(independent.map(match => match[1]).sort(), [...independentActions].sort());
  for (const [, action, handler] of independent) assert.equal(handler, action === 'dns' ? 'set_dns_lists' : `set_${action.replace('.', '_')}`,
    `POST ${action} writer mismatch.`);
  const mapping = /if \(!strcmp\(action, "([^"]+)"\) \|\| !strcmp\(action, "([^"]+)"\)\)\s*\{\s*out = change_upnp_mapping\(action, body, e\);\s*goto done;/.exec(set);
  assert(mapping, 'Mapping mutations must delegate to their dedicated writer.');
  assert.deepEqual(mapping.slice(1).sort(), [...MAPPING_ACTIONS].sort());
  // The source retains one legacy prepare_dns branch, but fixed53 DNS must
  // exit through its dedicated writer before entering the generic chain.
  const dnsDispatch = [...set.matchAll(/if \(!strcmp\(action, "dns"\)\) \{\s*out = set_dns_lists\(ctx, body, e\);\s*goto done;\s*\}/g)];
  assert.equal(dnsDispatch.length, 1, 'DNS must have exactly one dedicated writer followed immediately by goto done.');
  assert(preparers.length > 0 && dnsDispatch[0].index < preparers[0].index,
    'DNS must exit through its dedicated writer before the first generic preparer.');
  assert.deepEqual(preparers.map(match => match[1]).sort(), [...CONFIG_READ_WRITE_ACTIONS.filter(action => !independentActions.includes(action)), 'dns'].sort(),
    'Each remaining POST action and the one shadowed legacy DNS branch must appear exactly once in the preparer text.');
  for (const [, action, handler] of preparers) assert.equal(handler, action, `POST ${action} preparer mismatch.`);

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

function keys(source, name) {
  const array = new RegExp(`\\b${name}\\[\\]\\s*=\\s*\\{([\\s\\S]*?)\\};`).exec(source);
  assert(array, `Missing ${name} field allowlist.`);
  return [...array[1].matchAll(/"([^"]+)"/g)].map(match => match[1]);
}

test('weekly time groups validate bounds, protect saved references and keep choices out of writes', () => {
  assert.match(timeSource, /^#define MAX_TIME_GROUPS 8$/m);
  const validate = cFunction(timeSource, 'time_groups_validate');
  assert.deepEqual(keys(validate, 'keys'), ['name', 'days', 'start', 'end']);
  assert.match(validate, /nat_policy_array\(groups, MAX_TIME_GROUPS\)/);
  assert.match(validate, /time_group_minutes\(start, false\)[\s\S]*time_group_minutes\(end, true\)[\s\S]*begin == finish/);
  assert.match(cFunction(timeSource, 'time_group_days'), /if \(mask & bit\) return 0;/);
  const active = cFunction(timeSource, 'time_group_active');
  assert.match(active, /yesterday = 1U << \(\(local->tm_wday \+ 6\) % 7\)/);
  assert.match(active, /minute >= start && minute < end/);
  assert.match(active, /\(days & today\) && minute >= start\) \|\| \(\(days & yesterday\) && minute < end/);
  const refs = cFunction(timeSource, 'time_groups_keep_refs');
  for (const check of ['time_group_keep_json_refs(groups, jget(nat, "rules")', 'cl_keep_refs("time", groups',
    'time_group_keep_json_refs(groups, jget(upnp, "policies")', 'mac_access_keep_time_refs(groups',
    'time_group_keep_dhcp_refs(ctx, groups']) assert(refs.includes(check), `Missing reference check: ${check}`);
  assert.match(cFunction(timeSource, 'time_group_keep_reference'), /fail\(e, 409, "time_group_in_use"/);
  assert.match(cFunction(timeSource, 'set_time_groups'), /!time_groups_validate\([\s\S]*!time_groups_keep_refs\([\s\S]*return NULL;[\s\S]*if \(reload && !time_groups_precheck\(body, e\)\) return NULL;[\s\S]*save_json\(TIME_GROUP_FILE[\s\S]*reload && run_command\(fw4_reload/);
  assert.match(cFunction(config, 'config_get'), /!strcmp\(action, "nat\.policies"\) \|\| !strcmp\(action, "upnp"\) \|\| !strcmp\(action, "dhcp"\)[\s\S]*json_object_object_add\(o, "time_group_names", names\)[\s\S]*global_unlock/);
  const load = cFunction(app, 'loadConfiguration');
  assert.match(load, /\['nat\.policies', 'upnp-settings', 'dhcp-blacklist'\]\.includes\(key\)[\s\S]*new Set\(names\)\.size !== names\.length[\s\S]*delete data\.time_group_names;[\s\S]*!validConfig\(key, data\)/);
  const stage = cFunction(app, 'readGroupEditor');
  assert.match(stage, /control\('end-midnight'\)\.checked \? '24:00' : control\('end'\)\.value/);
  assert.match(stage, /validWeeklyGroup\(next\)[\s\S]*return next;/);
  assert.match(cFunction(app, 'stageGroup'), /const next = readGroupEditor\(key\)[\s\S]*state\.groupDraft\[index\] = next/);
  assert.match(cFunction(app, 'saveGroupDialog'), /readGroupEditor\(target, true\)[\s\S]*await api\(action, \{ method: 'POST', body: \{ groups \} \}\)/);
  for (const [open, save] of [['openNatPolicyEditor', 'stageNatPolicyEntry'], ['openUpnpPolicy', 'stageUpnpPolicy']]) {
    assert.match(cFunction(app, open), /timeGroupChoices\([^;]+\.time_group\)/);
    assert.match(cFunction(app, save), /setTimeReference\(next, control\('time-group'\)\)/);
  }
  assert.deepEqual(keys(cFunction(config, 'mac_array_validate'), 'mac_keys'), DHCP_BLACKLIST_FIELDS);
  assert.match(cFunction(config, 'blacklist_inherit_time_groups'), /if \(!has_key\(item, "time_group"\) && \*time_group\)[\s\S]*time_group_ref_valid\(item, e\)/);
  assert.match(cFunction(config, 'blacklist_inherit_time_groups'), /!has_key\(item, "name"\) && \*name/,
    'Unrelated legacy writes must retain both omitted schedule and editable name.');
  assert.match(cFunction(config, 'nat_policy_validate'), /!time_group_ref_valid\(rule, e\)/);
  assert.match(cFunction(app, 'collectNatPolicies'), /return \{ rules: clone\(payload\.rules\) \}/);
});

test('time group precheck stages the saved representation and requires successful check and cleanup', () => {
  assert.match(timeSource, /^#define TIME_GROUP_CANDIDATE R3G_RUNTIME "\/time-groups\.candidate"$/m);
  const check = cFunction(timeSource, 'time_groups_precheck');
  assert.match(check, /"R3G_TIME_GROUP_CANDIDATE=1 exec \/sbin\/fw4 check"/);
  assert.match(check, /json_object_to_json_string_ext\(body, JSON_C_TO_STRING_PLAIN\)/);
  assert.match(cFunction(config, 'save_json'), /JSON_C_TO_STRING_PLAIN/);
  assert.match(check, /if \(!text \|\| !runtime_directory\(\)\)\s+return fail\(/);
  assert.match(check, /if \(!write_atomic\(TIME_GROUP_CANDIDATE, text, strlen\(text\), 0600\)\) \{[\s\S]*?if \(!unlink_known\(TIME_GROUP_CANDIDATE\)\)[\s\S]*?return fail\(e, 500, "time_groups_cleanup_failed"[\s\S]*?return fail\(e, 500, "time_groups_stage_failed"/);
  assert.match(check, /checked = run_command\(check, NULL, 0, RELOAD_TIMEOUT\);\s+removed = unlink\(TIME_GROUP_CANDIDATE\);\s+if \(removed != 0\)\s+return fail\([\s\S]*?if \(checked != 0\)\s+return fail\(e, 500, "time_groups_check_failed"[\s\S]*?return true;/);
});

test('UPnP settings use the current write schema, router-local restart days and expiring scheduled grants', () => {
  const fields = ['enabled', 'excluded_ports', 'allowed_start', 'allowed_end', 'default_line',
    'line_detection', 'scheduled_restart', 'restart_day', 'restart_time', 'policies'];
  assert.deepEqual(keys(upnpSource, 'upnp_keys'), fields);
  const validate = cFunction(upnpSource, 'upnp_validate');
  assert.deepEqual(keys(validate, 'policy_keys'), ['name', 'addresses', 'group', 'line', 'remark', 'time_group']);
  assert.match(validate, /nat_policy_array\(addresses, stored \? MAX_NAT_POLICY_ADDRESSES : 1\)/);
  assert.match(cFunction(upnpSource, 'upnp_read_settings'), /json_object_object_del\(out, "line_interval"\)[\s\S]*upnp_validate\(out, true,/);
  const save = cFunction(upnpSource, 'set_upnp');
  assert.match(save, /stop_only = upnp_stop_only\(body, current\);\s*if \(!stop_only && \(!upnp_validate\(body, false, e\) \|\|\s*!upnp_check_time_refs\(jget\(body, "policies"\), e\)/);
  assert.match(save, /jbool\(current, "enabled", false\) \|\| path_exists\(UPNP_GRANTS\)[\s\S]*?!upnp_clear_orphans\(\)/);
  const collect = cFunction(app, 'collectUpnpSettings');
  assert.match(cFunction(app, 'upnpEditable'), /state\.config\['upnp-settings'\]\?\.available === true && !writeBlocked\(\)/);
  const sync = cFunction(app, 'syncUpnpSettings');
  assert.match(sync, /restartDisabled = blocked \|\| !upnpControl\('scheduled-restart'\)\.checked/);
  assert.match(sync, /upnpControl\('restart-time'\)\.disabled = restartDisabled;\s*for \(const day of upnpWeekdays\(\)\) day\.disabled = restartDisabled/);
  assert.doesNotMatch(collect, /line_interval|time_group_names/);
  assert.match(collect, /upnpWeekdays\(\)\.filter\(node => node\.checked\)\.map\(node => node\.value\)\.join\(''\)/);
  assert.match(collect, /policy\.addresses\.length > 1[\s\S]*fail\(false,[\s\S]*validUpnpSettings\(next\)/);
  const tick = cFunction(upnpSource, 'upnp_tick');
  assert.match(tick, /localtime_r\(&now, &local\)[\s\S]*strchr\(jstr\(settings, "restart_day"\), '0' \+ local\.tm_wday\)[\s\S]*upnp_worker_due\("schedule", slot, &fresh\)/);
  assert.match(tick, /span = 5 \* 60000LL/);
  assert.match(tick, /if \(timed\) upnp_refresh_acl\(ctx, settings\)/);
  assert.match(cFunction(upnpSource, 'upnp_active_policies'), /document && local && time_group_active\(document, name, local\)/);
  assert.match(cFunction(upnpSource, 'upnp_acl_snapshot'), /deadline = \(int64_t\)now \+ UPNP_ACL_TTL[\s\S]*deadline = \(int64_t\)boundary/);
});

test('UPnP deletion rechecks mapping identity after confirmation and cleanup preserves unknown hosts', () => {
  assert.match(cFunction(app, 'upnpStatusCan'), /!document\.hidden && !writeBlocked\(\) && status\?\.available === true &&\s*status\.running === true && status\['can_' \+ action\] === true/);
  assert.match(cFunction(app, 'renderUpnpStatus'), /mapping\.created === null \? '未知' : formatLocalTime\(mapping\.created\)/);
  const change = cFunction(app, 'changeUpnpStatus');
  assert.match(change, /await askConfirm\([\s\S]*!confirmed[\s\S]*!upnpStatusCan\(action\)[\s\S]*upnpMappingKey\(row\) === key[\s\S]*mapping\.created !== current\.created[\s\S]*Object\.fromEntries\(UPNP_MAPPING_KEY\.map[\s\S]*await api\('upnp\.' \+ action/);
  assert.equal((change.match(/await api\(/g) || []).length, 1);
  const writer = cFunction(upnpSource, 'change_upnp_mapping');
  assert.deepEqual(keys(writer, 'delete_keys').sort(), ['external_port', 'internal_address', 'internal_port', 'line', 'protocol', 'remote_address']);
  assert.deepEqual(keys(writer, 'cleanup_keys'), []);
  assert.match(cFunction(upnpSource, 'upnp_neighbors'), /ndm_state == NUD_FAILED \? 1 : neighbor->ndm_state == NUD_REACHABLE \? 0 : -1/);
  assert.match(writer, /capped \|\|[\s\S]*!upnp_neighbors\([\s\S]*"upnp_offline_unknown"[\s\S]*goto done;[\s\S]*if \(states\[i\] == 1\)[\s\S]*upnp_remove_mapping\(/);
  assert.match(writer, /fail\(e, 409, "upnp_mapping_changed"/);
});

test('security pages gate editing on capability and submit only validated rules from their own page', () => {
  for (const [view, action] of Object.entries(SECURITY_ACTIONS)) {
    const form = html.match(new RegExp(`<form\\b[^>]*id="${view}-form"[\\s\\S]*?</form>`))?.[0];
    assert(form?.includes(`data-config="${action}"`));
    for (const field of ['add', 'save']) assert.match(form, new RegExp(`<button\\b[^>]*id="${view}-${field}"[^>]*\\bdisabled\\b`));
    for (const field of ['notice', 'editor', 'enabled', 'name', 'time-group', 'stage', 'cancel'])
      assert(form.includes(`id="${view}-${field}"`));
    assert.match(form, new RegExp(`<tr\\b(?=[^>]*id="${view}-editor")(?=[^>]*class="[^"]*security-row-editor)[^>]*>`),
      'The rule editor must be a real table row, not a modal form.');
    assert.doesNotMatch(form, /<dialog\b/);
  }
  const load = cFunction(app, 'loadConfiguration');
  assert.match(load, /data\.available \? await readSecurityGroups\(key, data\.rules, controller\.signal\) : null/);
  assert.match(load, /if \(\(isSecurityPage\(key\)[^\n]*!data\.available\) \{[^}]*return;\s*\}\s*state\.ready\.add\(key\)/);
  assert.match(cFunction(app, 'securityEditable'), /state\.config\[key\]\?\.available && state\.ready\.has\(key\) && !writeBlocked\(\)/);
  assert.match(cFunction(app, 'collectSecurityRules'), /securityEditable\(key\) && !state\.security\.editor && state\.dirty\.has\(key\)[\s\S]*readConnectionLimits\(limitInputs\.get\(rule\)\)[\s\S]*validateSecurityDraft\(key, draft\);\s*return \{ rules: clone\(draft\) \}/);
  const change = cFunction(app, 'changeSecurityRule');
  assert.match(change, /if \(state\.dirty\.has\(key\)\) return;\s*const payload = \{ rules: clone\(state\.config\[key\]\.rules\) \};\s*if \(payload\.rules\[index\]\?\.name !== rule\.name\) return;/);
  assert.match(change, /payload\.rules\.splice\(index, 1\);\s*return confirmImmediateDelete\(/);
  assert.match(change, /payload\.rules\[index\]\.enabled = !rule\.enabled;\s*return commitSecurityRules\(key, payload,/);
  const commit = cFunction(app, 'commitSecurityRules');
  assert.match(commit, /requireApplied\(result\)[\s\S]*readAfterWrite\(configAction\(key\)\)[\s\S]*securityReadbackMatches\(key, payload, fresh\)[\s\S]*readSecurityGroups\(key, fresh\.rules, controller\.signal\)/);
  assert.equal((commit.match(/api\(configAction\(key\),\s*\{\s*method:\s*'POST'/g) || []).length, 1,
    'A security write has one POST, then independent bounded readback, never write replay.');
  assert.match(commit, /state\.ready\.delete\(key\)/, 'Unknown outcomes disable further writes.');
  const schedule = cFunction(limitSource, 'cl_schedule');
  assert.deepEqual(keys(schedule, 'group'), ['mode', 'name']);
  assert.deepEqual(keys(schedule, 'weekly'), ['mode', 'days', 'start', 'end']);
  assert.deepEqual(keys(schedule, 'period'), ['mode', 'start', 'end']);
  const mac = cFunction(macSource, 'mac_access_validate');
  assert.deepEqual(keys(mac, 'root_keys'), ['rules']);
  assert.deepEqual(keys(mac, 'rule_keys').sort(), ['enabled', 'group', 'mac', 'name', 'outlet', 'schedule', 'terminal']);
  assert.match(mac, /\(\*mac && \*group\) \|\| \(!\*mac && !\*group\)/,
    'MAC access selects exactly one direct MAC or a MAC group.');
  assert.match(mac, /!cl_schedule\(jget\(rule, "schedule"\), e\)/);
  assert.match(macSource, /^#define MAX_MAC_ACCESS_RULES 32$/m);
  assert.match(cFunction(macSource, 'set_mac_access'), /409, "mac_access_unavailable"[\s\S]*!mac_access_refs\([\s\S]*run_command\(check,[\s\S]*write_atomic\(MAC_ACCESS_FILE,[\s\S]*run_command\(reload,/);
  assert.match(cFunction(config, 'prepare_firewall'), /409, "connection_limits_unavailable"/);
});

test('connection.limits accepts the same independent TCP and UDP limits in the editor and C writer', () => {
  const inputs = cFunction(app, 'appendConnectionLimits');
  assert.match(inputs, /for \(const protocol of \['tcp', 'udp'\]\)[\s\S]*makeInput\('', 'text'/);
  assert.match(inputs, /input.inputMode = 'numeric'; input.pattern = '\[0-9\]\+'; input.required = true/);
  assert.match(inputs, /td.append\(inputs\[field\]\); row.append\(td\)/);
  assert.match(cFunction(app, 'readConnectionLimits'), /tcp_limit: read\(inputs.tcp_limit, 'TCP'\), udp_limit: read\(inputs.udp_limit, 'UDP'\)/);
  assert.match(cFunction(app, 'stageSecurityRule'), /readConnectionLimits\(state.security.editor.inputs\)/);
  const validate = cFunction(limitSource, 'cl_validate');
  assert.deepEqual(keys(validate, 'keys'), ['rules']);
  assert.deepEqual(keys(validate, 'fields').sort(),
    ['addresses', 'enabled', 'group', 'name', 'outlet', 'schedule', 'source_type', 'tcp_limit', 'udp_limit']);
  assert.match(limitSource, /^#define CL_MAX_RULES_PER_FAMILY 20$/m);
  assert.match(limitSource, /^#define CL_MAX_RULES \(3 \* CL_MAX_RULES_PER_FAMILY\)$/m);
  assert.match(validate, /nat_policy_array\(rules, CL_MAX_RULES\)/);
  assert.match(validate, /\+\+counts\[family\] > CL_MAX_RULES_PER_FAMILY/);
  assert.match(validate, /!cl_schedule\(jget\(rule, "schedule"\), e\)/);
  assert.match(cFunction(limitSource, 'set_connection_limits'), /409, "connection_limits_unavailable"[\s\S]*!cl_check_refs\(body, e\)[\s\S]*cl_apply_document\(/);
});

test('NTP and ARP preserve exact bounded preparation fields, package ownership and real UI entry points', () => {
  const ntp = cFunction(config, 'prepare_ntp');
  assert.deepEqual(keys(ntp, 'keys'), NTP_POST_FIELDS);
  assert.match(ntp, /ntp_runtime_available\(/);
  assert(ntp.indexOf('ntp_runtime_available(') < ntp.indexOf('set_option('),
    'NTP capability must be verified before any in-memory UCI mutation.');
  assert.match(ntp, /named_section\(ctx,\s*system,\s*"ntp",\s*"timeserver"\)/);
  assert.match(ntp, /ntp_json_array\(value,\s*replacement,\s*MAX_NTP_SERVERS,\s*true,\s*e\)/);
  assert.match(ntp, /ch->packages\[ch->count\+\+\] = system/);
  assert.doesNotMatch(ntp, /\b(?:uci_commit|run_command|save_pending|create_snapshot)\s*\(/);
  assert.match(config, /^#define MAX_NTP_SERVERS 4$/m);

  const arp = cFunction(config, 'prepare_arp');
  assert.deepEqual(keys(arp, 'topkeys'), ['entries']);
  assert.deepEqual(keys(arp, 'entrykeys'), ARP_POST_FIELDS,
    'The sole legacy ipaddr alias is explicit; capability/name/status fields must not leak into the write allowlist.');
  const getArp = cFunction(config, 'get_arp');
  assert.deepEqual([...getArp.matchAll(/add_(?:string|bool)\(item,\s*"([^"]+)"/g)].map(match => match[1]),
    ARP_GET_FIELDS);
  assert.match(arp, /json_object_array_length\(array\)\) > MAX_ARP_ENTRIES/);
  assert.match(config, /^#define MAX_ARP_ENTRIES 64$/m);
  assert.match(arp, /arp_vlan_interfaces\(/);
  assert.match(arp, /arp_collect_entries\(/);
  assert.match(arp, /arp_entries_valid\(entries,\s*count,\s*e\)/);
  assert.match(arp, /arp_external_conflicts\(ctx,\s*network,\s*entries,\s*count,\s*e\)/);
  assert.match(arp, /entries\[i\]\.enabled\s*\?\s*"neighbor"\s*:\s*"r3g_arp"/,
    'Enabled ARP bindings are native netifd neighbors; disabled records use the inert managed r3g_arp type.');
  assert.match(arp, /set_option\(ctx,\s*section,\s*"r3g_mac",\s*entries\[i\]\.mac,\s*e\)/);
  assert.match(arp, /if\s*\(entries\[i\]\.enabled\)\s*\{[\s\S]*?set_option\(ctx,\s*section,\s*"mac",\s*entries\[i\]\.mac,\s*e\)[\s\S]*?\}\s*else if\s*\(!delete_option\(ctx,\s*section,\s*"mac",\s*e\)\)/,
    'Disabled ARP configuration must retain its original MAC under r3g_mac and remove the active neighbor MAC.');
  const managedArp = cFunction(config, 'arp_managed_entry');
  assert.match(managedArp, /disabled ARP record must be stored outside netifd neighbor sections without a native MAC/);
  assert.match(managedArp, /A disabled ARP record still exists as an active netifd neighbor/);
  assert(arp.indexOf('arp_external_conflicts(') < arp.indexOf('delete_section('),
    'Complete ARP validation and external-neighbor conflict checks must precede mutation.');
  assert.match(arp, /ch->packages\[ch->count\+\+\] = network/);
  assert.doesNotMatch(arp, /\b(?:uci_commit|run_command|save_pending|create_snapshot)\s*\(/);

  const views = viewInventory('CONFIG_VIEWS');
  assert(views.includes('arp'));
  assert.equal(configAction('arp'), 'arp');
  const systemStart = html.indexOf('<section id="view-system"');
  const systemEnd = html.indexOf('<section id="view-logs"', systemStart);
  assert(systemStart >= 0 && systemEnd > systemStart);
  assert.match(html.slice(systemStart, systemEnd),
    /<form\b(?=[^>]*id="ntp-form")(?=[^>]*data-ntp-form="true")[^>]*>/);
  const selector = html.slice(systemStart, systemEnd).match(/<select\b[^>]*id="ntp-server-preset"[^>]*>[\s\S]*?<\/select>/)?.[0];
  assert(selector);
  const expected = ['ntp.aliyun.com', 'ntp.tencent.com', 'ntp.ntsc.ac.cn', 'custom'];
  const options = [...selector.matchAll(/<option\b[^>]*value="([^"]+)"[^>]*>([^<]+)<\/option>/g)];
  assert.deepEqual(options.map(option => option[1]), expected);
  const providers = options.slice(0, -1);
  for (const [, address, label] of providers) assert(label.includes(address));
  // The integration may run this suite before or after applying the copy updates.
  if (providers.some(([, address, label]) => label !== address)) {
    for (const [index, name] of ['阿里云', '腾讯', '国家授时中心'].entries()) {
      assert(providers[index][2].includes(name));
    }
  }
  assert.equal(options.at(-1)[2], '自定义');
  const presets = app.match(/const NTP_PRESETS = \[([\s\S]*?)\];/)?.[1];
  assert(presets);
  assert.deepEqual([...presets.matchAll(/\['([^']+)',/g)].map(option => option[1]), expected);
  assert.doesNotMatch(html, /data-view="ntp"|id="view-ntp"/);
  assert.match(html, /<form\b(?=[^>]*id="arp-form")(?=[^>]*data-arp-form="true")[^>]*>/);
  assert.match(html, /data-view="arp"/);
  const load = cFunction(app, 'loadConfiguration');
  assert.match(load, /const needsNtp = key === 'system'/);
  assert.match(load, /needsNtp \? api\('ntp',\s*\{ signal: controller\.signal \}\)/);
  assert.match(load, /const needsVlan = \['dhcp', 'static-routes', 'arp'\]\.includes\(key\)/);
  assert.match(cFunction(app, 'saveNtp'), /api\('ntp',\s*\{ method: 'POST',\s*body: payload \}\)/);
  assert.match(cFunction(app, 'collectConfiguration'), /key === 'arp'\) return collectArp\(\)/);
  assert.match(cFunction(app, 'collectArp'), /return \{ entries \}/,
    'ARP posts the complete entries list, not GET capability metadata or a fictional top-level mode.');
  assert.match(main, /!post && !strcmp\(action,\s*"wol"\)\) data = wol_get\(&error\)/);
  assert.match(main, /post && !strcmp\(action,\s*"wol"\)\) data = wol_wake\(body,\s*&error\)/);
  assert(!actionNames(cFunction(config, 'config_set')).includes('wol'));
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
  const ddnsHeaders = [...ddnsView.matchAll(/<th[^>]*>([^<]*)<\/th>/g)].map(match => match[1]);
  assert.deepEqual(ddnsHeaders,
    ['序号', '名称', '服务商', '域名', '记录类型', '地址来源接口', 'MAC 地址', '更新结果', '操作']);
  assert.match(ddnsView, /id="ddns-unavailable"/);
  assert.match(ddnsView, /<article\b(?=[^>]*id="ddns-editor")(?=[^>]*\bhidden(?:\s|>))[^>]*>/,
    'DDNS starts with a closed editor; the row/add triggers expose it only when requested.');
  assert.match(ddnsView, /<button\b(?=[^>]*id="ddns-add")(?=[^>]*type="button")[^>]*>\+添加DDNS<\/button>/);
  assert.match(ddnsView, /<button\b(?=[^>]*id="ddns-save")(?=[^>]*type="submit")[^>]*>保存<\/button>/);
  assert.doesNotMatch(ddnsView, /onclick=/i);
  assert.match(cFunction(app, 'scheduleStatus'), /!\['overview',\s*'traffic',\s*'dhcp-clients',\s*'dhcp-blacklist'\]\.includes\(state\.view\)|\['overview',\s*'traffic',\s*'dhcp-clients',\s*'dhcp-blacklist'\]\.includes\(state\.view\)/);

  const append = cFunction(app, 'appendDdnsRow');
  assert.match(append, /service\.interface/);
  assert.match(append, /const result = cell\('未知'\); result\.title = '[^']+'/);
  assert.match(append, /makeStatusToggle\(service\.enabled/);
  assert.match(append, /confirmImmediateDelete/);
  const editor = cFunction(app, 'renderDdnsEditor');
  for (const nativeField of ['ddns-name', 'ddns-domain', 'ddns-lookup-host', 'ddns-interface',
    'ddns-family', 'ddns-enabled']) assert(editor.includes(nativeField), `Missing native DDNS editor field ${nativeField}.`);
  assert.match(editor, /Cloudflare API Token/);
  assert.match(editor, /自定义 HTTPS URL/);
  assert.match(editor, /addFormRow\(editor, '记录类型', family,/);
  assert.match(editor, /addFormRow\(editor, '地址来源接口', iface,/);
  assert.match(editor, /service\.interface = iface\.value; service\.ip_network = iface\.value/);
  assert.match(cFunction(app, 'ddnsPayload'), /service\.ip_source === 'network'/);
  const providerFields = cFunction(app, 'syncDdnsControls');
  assert.match(providerFields, /key === 'token' \? editor\.provider\.value === 'cloudflare'/);
  assert.match(providerFields, /key === 'update_url' \? editor\.provider\.value === 'custom'/);
  assert.match(editor, /\['username', '账户', 'username_set'\]/);
  assert.match(editor, /\['token', 'Cloudflare API Token', 'token_set'\]/);
  assert.match(editor, /makeInput\('ddns-' \+ key,\s*'password'\)/,
    'Credential editor IDs are generated from the canonical credential key list.');
  assert.match(editor, /(?:只写不读|不会(?:读取或回填|回显))/);
  assert.match(editor, /input\.placeholder\s*=\s*service\[flag\]/);
  assert.doesNotMatch(editor, /input\.value\s*=\s*service\[/);
  const collect = cFunction(app, 'collectDdns');
  assert.match(collect, /ddnsPayload/);
  assert.doesNotMatch(collect, /return\s*\{[^}]*\b(?:password|token|update_url)\b/);
  const payload = cFunction(app, 'ddnsPayload');
  assert.match(payload, /ip_source:\s*'network'/);
  assert.match(payload, /ip_network:\s*iface/);
  assert.match(payload, /use_ipv6:\s*service\.use_ipv6/);
  assert.match(payload, /if \(value\) item\[outputKey\] = value/);
  const nativeGet = cFunction(config, 'ddns_add_service_json');
  for (const field of ['id', 'name', 'provider', 'domain', 'ip_source', 'interface',
    'ip_network', 'use_ipv6', 'enabled', 'lookup_host', 'mac', 'last_result',
    'credentials_set', 'username_set', 'password_set', 'token_set', 'update_url_set'])
    assert(nativeGet.includes(`"${field}"`), `Missing DDNS native/read-only contract field: ${field}`);
  for (const secret of ['username', 'password', 'token', 'update_url'])
    assert.doesNotMatch(nativeGet, new RegExp(`add_string\\(item,\\s*"${secret}"`),
      `DDNS GET must expose only presence flags, never ${secret}.`);
});

test('traffic tables use unique family lookups, status availability, and IPv6 demo evidence', () => {
  for (const family of ['ipv4', 'ipv6']) {
    const tablePattern = new RegExp(`<table\\b(?=[^>]*data-traffic-table="${family}")`, 'g');
    assert.equal([...html.matchAll(tablePattern)].length, 1,
      `There must be exactly one static ${family} traffic table lookup target.`);
    for (const id of [`traffic-${family}-table`, `traffic-${family}-body`])
      assert.equal((html.match(new RegExp(`\\bid="${id}"`, 'g')) || []).length, 1,
        `Traffic lookup ID must be unique: ${id}`);
  }

  const ipv4Source = cFunction(app, 'trafficSource');
  assert.match(ipv4Source, /device_traffic_status/);
  assert.match(ipv4Source, /statusName/);
  assert.match(ipv4Source, /['"]available['"]\s*,\s*['"]empty['"]\]\.includes\(statusName\)/);
  assert.match(ipv4Source, /statusName\s*\|\|\s*['"]unavailable['"]/);
  assert.match(ipv4Source, /available\s*:/);
  assert.match(ipv4Source, /statusName\s*\|\|\s*['"]unavailable['"]/,
    'IPv4 traffic must preserve empty versus unavailable source status.');

  const ipv6Source = cFunction(app, 'trafficIPv6Source');
  assert.match(ipv6Source, /device_traffic_ipv6_status/);
  assert.match(ipv6Source, /identity_status/);
  assert.match(ipv6Source, /conntrack_status/);
  assert.match(ipv6Source, /identityStatus\s*===\s*['"]available['"]\s*&&\s*conntrackStatus\s*===\s*['"]available['"]/);
  assert.doesNotMatch(ipv6Source, /device_traffic_ipv6_available/);
  assert.match(ipv6Source, /远端|remote/i,
    'IPv6 traffic must not claim an arbitrary remote peer is a LAN device.');
  assert.match(cFunction(app, 'renderTrafficFamily'), /row\.online\s*===\s*true/);

  const demo = cFunction(app, 'demoRequest');
  assert.match(demo, /device_traffic_ipv6_status\s*:\s*\{[\s\S]*?identity_status\s*:\s*['"]available['"][\s\S]*?conntrack_status\s*:\s*['"]available['"]/,
    'Demo status must expose both IPv6 identity and conntrack availability.');
  const rows = /device_traffic_ipv6\s*:\s*\[([\s\S]*?)\]\s*,\s*interfaces\s*:/.exec(demo)?.[1];
  assert(rows, 'Demo data must include an explicit IPv6 traffic array.');
  assert((rows.match(/\bdemo\s*:\s*true\b/g) || []).length >= 3);
  assert((rows.match(/\bonline\s*:\s*true\b/g) || []).length >= 3);
  const fullAddress = '2001:0db8:0008:0001:0211:22ff:fe33:4455';
  assert.equal(fullAddress.length, 39);
  assert.match(rows, new RegExp(fullAddress.replace(/:/g, '\\:')));
});

test('DoH1–4 URL inputs fill their field-control and can shrink on narrow screens', () => {
  const settings = html.match(/<section\b[^>]*id="dns-panel-settings"[\s\S]*?<\/section>/)?.[0];
  assert(settings);
  for (const id of ['dns-primary', 'dns-secondary', 'dns-upstream-3', 'dns-upstream-4']) {
    assert.match(settings, new RegExp(`<div\\b(?=[^>]*\\bclass="(?:[^"]*\\s)?field-control(?:\\s[^"]*)?")[^>]*>\\s*<input\\b[^>]*id="${id}"`));
    for (const viewport of [1440, 320]) {
      const style = cssSourceStyle(['input', 'input[type=url]', '.field-control>input',
        '#dns-panel-settings .field-control>input[type=url]', `#${id}`], viewport);
      assert.equal(style.width, '100%', `${id} URL width at ${viewport}px`);
      assert.match(style['min-width'], /^0(?:px)?$/, `${id} URL minimum width at ${viewport}px`);
    }
  }
});

test('fixed53 exposes four typed upstream inputs while preserving readonly rows and per-row identities', () => {
  const form = html.match(/<form\b(?=[^>]*id="dns-form")(?=[^>]*data-config="dns")[^>]*>[\s\S]*?<\/form>/)?.[0];
  assert(form, 'Missing DNS configuration form.');
  for (const id of ['dns-primary', 'dns-secondary', 'dns-upstream-3', 'dns-upstream-4'])
    assert.equal((form.match(new RegExp(`\\bid="${id}"`, 'g')) || []).length, 1);
  assert.doesNotMatch(form, /dns-upstream-[5-9]/);
  for (const id of ['dns-upstream-3-row', 'dns-upstream-4-row'])
    assert.match(form, new RegExp(`id="${id}"[^>]*class="form-row"`));

  assert.match(cFunction(app, 'syncDnsControls'), /contract === 'fixed53-page-v2'[\s\S]*syncDnsFixedPageControls\(\)/);
  const sync = cFunction(app, 'syncDnsFixedPageControls');
  assert.match(sync, /row\.hidden = false/);
  for (const id of ['dns-primary-label', 'dns-secondary-label', 'dns-upstream-3-label', 'dns-upstream-4-label'])
    assert.match(form, new RegExp(`id="${id}"`), `Missing persistent DNS label ID ${id}.`);
  assert.match(sync, /'上游DNS' \+ \(index \+ 1\)/);
  assert.match(sync, /readOnly = Boolean\(saved && !saved\.editable\)/);
  assert.match(sync, /上游协议（非DNS提供者或WAN绑定）/);
  assert.doesNotMatch(html + app, /主\s*DNS|备用\s+DNS/,
    'The rest of the UI must call these 首选DNS / 备用DNS rather than main/backup DNS.');
  const collect = cFunction(app, 'collectDnsFixedPreferences');
  assert.match(collect, /saved && !saved\.editable\) return/);
  assert.match(collect, /type === 'https' \? validDnsHttps\(address\) : type === 'udp' && validDnsAddress\(address\)/);
  assert.match(collect, /changes\.push\(\{ id: saved\.id, remove: true \}\)/);
  assert.match(collect, /changes\.push\(\{ id: saved\?\.id \|\| '', address, type/);
});

test('IPv6 WAN/LAN tabs remain horizontal and share one direct-save form', () => {
  const forms = [...html.matchAll(/<form\b[^>]*id="ipv6-form"[^>]*>/g)];
  assert.equal(forms.length, 1);
  assert.match(forms[0][0], /data-config="ipv6"/);
  const tablist = html.match(/<div\b(?=[^>]*id="ipv6-config-tabs")[^>]*>/)?.[0];
  assert(tablist && /role="tablist"/.test(tablist) && /aria-orientation="horizontal"/.test(tablist));
  assert.deepEqual([...html.matchAll(/<button\b[^>]*data-ipv6-tab="([^"]+)"/g)].map(match => match[1]),
    ['wan', 'wan2', 'lan']);
  for (const [tab, panel] of [['ipv6-tab-wan', 'ipv6-wan-panel'], ['ipv6-tab-wan2', 'ipv6-wan2-panel'], ['ipv6-tab-lan', 'ipv6-lan-panel']]) {
    assert.match(html, new RegExp(`id="${tab}"[^>]*aria-controls="${panel}"`));
    assert.match(html, new RegExp(`id="${panel}"[^>]*role="tabpanel"`));
  }
  assert.match(cFunction(app, 'setIPv6Tab'), /panel\.hidden\s*=\s*!active/);
});

test('DHCP client actions stay in three nowrap slots and ARP add/remove is stateful', () => {
  const clients = cFunction(app, 'renderDhcpClients');
  assert.match(clients, /const staticButton/);
  assert.match(clients, /const blacklistButton/);
  assert.match(clients, /const arpButton/);
  assert.match(clients, /controls\.append\(staticButton,\s*blacklistButton,\s*arpButton\)/);
  assert.match(css, /\.client-quick-actions\{[^}]*white-space:nowrap/);
  assert.match(css, /\.client-quick-actions \.button\{[^}]*white-space:nowrap/);
  assert.match(css, /\.client-quick-actions\{[^}]*grid-template-columns:/);

  const sync = cFunction(app, 'syncDhcpClientActions');
  assert.match(sync, /arpAvailability\.kind\s*===\s*'bound'/);
  assert.match(sync, /移除ARP绑定/);
  assert.match(sync, /加入ARP绑定/);
  const stage = cFunction(app, 'stageArpFromDhcpClient');
  assert.match(stage, /if\s*\(eligibility\.kind\s*===\s*'bound'\)[\s\S]*?askConfirm/);
  assert.match(stage, /const baseline\s*=\s*state\.config\.arp/,
    'ARP client removal must use the latest loaded ARP baseline.');
  assert.match(stage,
    /const payload\s*=\s*\{\s*entries:\s*baseline\.entries\.filter\(item\s*=>\s*item\.id\s*!==\s*binding\.id\)\.map/,
    'ARP client removal must preserve every baseline sibling and remove only the matched stable ID.');
  assert.match(stage, /saveArpClientBinding\(payload,\s*\{[\s\S]*operation:\s*'remove'/);
  assert.match(stage, /saveArpClientBinding\(payload,\s*\{[\s\S]*operation:\s*'add'/);
  assert.match(stage, /mode:\s*'normal'/, 'Client quick-add must use ordinary ARP binding mode.');
  assert.match(stage, /iface:\s*entry\.interface/);
  const actionRules = [...css.matchAll(/\.client-quick-actions\s*\{([^}]*)\}/g)].map(match => match[1]);
  const grid = actionRules.map(rule => /grid-template-columns\s*:\s*([^;]+)/.exec(rule)?.[1]).find(Boolean);
  assert(grid, 'The client quick-action row must have an explicit fixed-slot grid.');
  let tracks = 0, depth = 0, token = '';
  for (const char of grid) {
    if (char === '(') depth++;
    else if (char === ')') depth--;
    if (/\s/.test(char) && depth === 0) { if (token) tracks++; token = ''; }
    else token += char;
  }
  if (token) tracks++;
  if (/^repeat\(\s*3\s*,/.test(grid)) tracks = 3;
  assert.equal(tracks, 3, 'The client quick-action row must reserve exactly three fixed slots.');
});

test('ARP bindings retain per-entry LAN1/LAN2 interfaces', () => {
  assert.match(html, /id="arp-entry-interface"[^>]*data-arp-interface-source="port-vlan"/);
  const vlanInterfaces = cFunction(app, 'arpVlanInterfaces');
  assert.match(vlanInterfaces, /port\.id\s*===\s*'lan1'/);
  assert.match(vlanInterfaces, /port\.id\s*===\s*'lan2'/);
  assert.match(vlanInterfaces, /'r3g_lan2'/);
  assert.match(vlanInterfaces, /Number\(lan2\.vid\)\s*!==\s*Number\(lan1\.vid\)/);
  assert.doesNotMatch(vlanInterfaces, /['"]wan['"]/);
  const valid = cFunction(app, 'validArpEntry');
  assert.match(valid, /interfaces\.includes\(arpEntryValue\(entry,\s*'interface'\)\)/);
  const update = cFunction(app, 'updateArpRow');
  assert.match(update, /entry\.interface/);
  assert.match(cFunction(app, 'collectArp'), /interface:\s*entry\.interface/,
    'Each ARP entry must serialize its own selected LAN interface.');
  assert.match(cFunction(app, 'editArpRow'), /populateArpInterfaces\(entry\.interface\)/,
    'Editing an existing binding must select its own saved LAN interface.');
});

test('ARP numbered table stages enabled toggle, edit and confirmed delete in one action cell', () => {
  const table = html.match(/<table\b(?=[^>]*id="arp-bindings-table")[^>]*>[\s\S]*?<\/table>/)?.[0];
  assert(table, 'Missing the real ARP binding table.');
  assert.deepEqual([...table.matchAll(/<th\b[^>]*>([^<]*)<\/th>/g)].map(match => match[1]),
    ['序号', '名称', 'IPv4 地址', 'MAC 地址', '接口', '绑定类型', '操作']);
  assert.doesNotMatch(table, /在线|离线|状态/,
    'ARP rows expose configured enabled state as an action, not runtime-neighbor status.');
  assert.match(table, /data-empty-colspan="7"/);
  assert((table.match(/colspan="7"/g) || []).length >= 1);
  const update = cFunction(app, 'updateArpRow');
  const actionText = /entry\.enabled\s*\?\s*['"]停用['"]\s*:\s*['"]启用['"]/.test(update) ||
    /makeStatusToggle\(\s*!entry\.enabled\b/.test(update);
  assert(actionText,
    'An enabled ARP entry must offer 停用, and a disabled entry must offer 启用.');
  assert.match(update, /entry\.enabled\s*=\s*!entry\.enabled/);
  assert.match(update, /commitImmediateToggle\('arp'/,
    'Changing an existing ARP enabled state must commit immediately from the saved config baseline.');
  assert.match(update, /state\.config\.arp/);
  assert.match(update, /matches\.length\s*!==\s*1/,
    'An ambiguous or missing saved ARP row must not be toggled.');
  assert.match(update, /if\s*\(!row\.persisted\)[\s\S]*?markDirty\('arp'\)/,
    'Only an unsaved staged ARP row may remain a bottom-save draft.');
  const cells = /row\.tr\.replaceChildren\(([\s\S]*?)\);/.exec(update)?.[1] || '';
  assert.equal((cells.match(/\b(?:cell|deviceNameCell)\(/g) || []).length, 5,
    'Only the five descriptive fields stay outside the final action cell.');
  assert.doesNotMatch(cells, /entry\.enabled/,
    'The enabled action must not become a separate table data cell.');
  const actionItems = /actionGroup\.append\(([^)]*)\)/.exec(update)?.[1]?.split(',').map(value => value.trim()) || [];
  assert.equal(actionItems.length, 3, 'The action cell must contain exactly three controls.');
  assert.equal(actionItems[0], 'toggle');
  assert.equal(actionItems[1], 'edit');
  assert.equal(actionItems[2], 'remove');
  const remove = cFunction(app, 'removeArpRow');
  const localDelete = /if\s*\(!row\.persisted\)\s*\{([\s\S]*?)\n\s*\}/.exec(remove);
  assert(localDelete, 'Unsaved ARP rows need a distinct local-delete branch.');
  assert.match(localDelete[1], /state\.arpRows\s*=\s*state\.arpRows\.filter\(item\s*=>\s*item\s*!==\s*row\)/);
  assert.match(localDelete[1], /row\.tr\.remove\(\)/);
  assert.match(localDelete[1], /markDirty\('arp'\)/);
  assert.match(localDelete[1], /\breturn;/,
    'Removing an unsaved ARP row must stay local and mark the draft dirty.');
  const persistedDelete = remove.slice(localDelete.index + localDelete[0].length);
  assert.match(persistedDelete, /state\.config\.arp/,
    'Persisted deletion must build from the last-read ARP configuration.');
  assert.match(persistedDelete, /if\s*\(matches\.length\s*!==\s*1\)[\s\S]*?return;/,
    'Persisted deletion must reject a missing or ambiguous baseline identity match.');
  assert.match(persistedDelete, /const payload\s*=\s*\{\s*entries:\s*baseline\.entries\.filter/);
  assert.match(persistedDelete, /confirmImmediateDelete\(\{\s*view:\s*'arp'[\s\S]*?\bpayload,/,
    'Only a uniquely matched persisted ARP row may use confirmed immediate deletion.');
  const stageArp = cFunction(app, 'stageArpEntry');
  assert.match(stageArp, /enabled:\s*state\.arpEditing\s*\?\s*state\.arpEditing\.entry\.enabled\s*:\s*true/,
    'Editing a saved ARP row must preserve its enabled flag.');
  assert.match(cFunction(app, 'collectArp'), /enabled:\s*entry\.enabled/,
    'The ARP save payload must preserve each configuration enabled boolean.');
  for (const viewport of [1440, 320])
    sourceActionCapacity('.arp-table', 7, viewport, 3, '.arp-row-actions', true);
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
  assert.match(html, /<table\b[^>]*class="data-table lease-table dhcp-static-lease-table"/,
    'Static leases use shared data-table header and body alignment.');
  for (const rule of rules.filter(rule => rule.selectors.some(selector =>
    /#view-dhcp-static|\.dhcp-static-lease-table/.test(selector) && /\b(?:th|td)\b/.test(selector)) &&
    /(?:^|;)\s*text-align\s*:/.test(rule.declarations))) {
    assert(hasDeclaration(rule, 'text-align', 'center(?:\\s*!important)?'),
      'Static lease rules must not override shared table centering.');
  }
  const headerSelectors = ['.data-table thead th', '.route-editor-table>thead>tr>th',
    '.blacklist-section .lease-table>thead>tr>th'];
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
