// SPDX-License-Identifier: GPL-2.0-only
// Device-traffic source contracts only.  This test reads the deployed HTML/JS
// and the C status producer; it does not start a browser, CGI, service or
// router.  In particular, a DHCP lease is not an online-device measurement.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';

const read = path => fs.readFileSync(new URL('../' + path, import.meta.url), 'utf8');
const html = read('package/r3g-ui/files/www/index.html');
const app = read('package/r3g-ui/files/www/assets/app.js');
const css = read('package/r3g-ui/files/www/assets/app.css');
const status = read('package/r3g-ui/src/status.c');
const config = read('package/r3g-ui/src/config.c');

const DEVICE_FIELDS = {
  root: 'device_traffic',
  device: ['name'],
  ip: ['ip'],
  mac: ['mac'],
  upload: ['upload_speed_bps'],
  download: ['download_speed_bps'],
  tcp: ['tcp_connections'],
  udp: ['udp_connections'],
  daily: ['daily_bytes'],
  uptime: ['online_seconds']
};

function escaped(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function attributes(value) {
  const result = {};
  for (const match of value.matchAll(
    /([^\s=/'">]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s'"=<>`]+)))?/g
  )) result[match[1].toLowerCase()] = match[2] ?? match[3] ?? match[4] ?? '';
  return result;
}

function openTag(source, tag, predicate = () => true, from = 0) {
  const pattern = new RegExp(`<${tag}\\b((?:"[^"]*"|'[^']*'|[^'">])*)>`, 'gi');
  pattern.lastIndex = from;
  for (const match of source.slice(from).matchAll(pattern)) {
    const index = from + match.index;
    const attrs = attributes(match[1]);
    if (predicate(attrs)) return { index, end: index + match[0].length, attrs, text: match[0] };
  }
  return null;
}

function elementBlock(source, tag, predicate = () => true, from = 0) {
  const opening = openTag(source, tag, predicate, from);
  assert(opening, `Missing <${tag}> element matching the contract.`);
  const token = new RegExp(`<\\/?${tag}\\b(?:"[^"]*"|'[^']*'|[^'">])*?>`, 'gi');
  token.lastIndex = opening.end;
  let depth = 1;
  for (const match of source.matchAll(token)) {
    if (match.index < opening.end) continue;
    if (match[0][1] === '/') {
      depth--;
      if (!depth) return source.slice(opening.index, match.index + match[0].length);
    } else if (!/\/>$/.test(match[0])) depth++;
  }
  assert.fail(`Unclosed <${tag}> element in source.`);
}

function elementById(source, id, tag = '[a-z][\\w:-]*') {
  return elementBlock(source, tag, attrs => attrs.id === id);
}

function blockAttributes(block) {
  const match = /^<([a-z][\w:-]*)\b((?:"[^"]*"|'[^']*'|[^'">])*)>/i.exec(block);
  assert(match, 'Missing opening tag for element block.');
  return attributes(match[2]);
}

function tags(source, tag) {
  const pattern = new RegExp(`<${tag}\\b((?:"[^"]*"|'[^']*'|[^'">])*)>`, 'gi');
  return [...source.matchAll(pattern)].map(match => ({
    index: match.index,
    end: match.index + match[0].length,
    attrs: attributes(match[1]),
    text: match[0]
  }));
}

function tagText(block, tag, index = 0) {
  const pattern = new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)<\\/${tag}>`, 'gi');
  const match = [...block.matchAll(pattern)][index];
  assert(match, `Missing ${tag} content.`);
  return match[1].replace(/<[^>]*>/g, '').replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&#39;/g, "'").replace(/&quot;/g, '"')
    .replace(/\s+/g, ' ').trim();
}

function openingText(source, tag, opening) {
  const index = tags(source, tag).findIndex(item => item.index === opening.index);
  assert(index >= 0, `Missing ${tag} in source.`);
  return tagText(source, tag, index);
}

function cFunctionIn(source, name) {
  const masked = source.replace(
    /\/\*[\s\S]*?\*\/|\/\/[^\n]*|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'/g,
    value => value.replace(/[^\n]/g, ' ')
  );
  const match = new RegExp(`\\b${escaped(name)}\\s*\\([^;{}]*\\)\\s*\\{`).exec(masked);
  assert(match, `Missing C function ${name}.`);
  const opening = masked.indexOf('{', match.index);
  let depth = 0;
  for (let index = opening; index < masked.length; index++) {
    if (masked[index] === '{') depth++;
    else if (masked[index] === '}' && --depth === 0) return source.slice(match.index, index + 1);
  }
  assert.fail(`Unclosed C function ${name}.`);
}

function cFunction(name) {
  return cFunctionIn(status, name);
}

function jsFunction(name) {
  const match = new RegExp(`^  (?:async )?function ${escaped(name)}\\(`, 'm').exec(app);
  assert(match, `Missing frontend function ${name}.`);
  const opening = app.indexOf('{', match.index);
  let depth = 0;
  let quote = '';
  for (let index = opening; index < app.length; index++) {
    const char = app[index];
    if (quote) {
      if (char === '\\') index++;
      else if (char === quote) quote = '';
      continue;
    }
    if (char === '"' || char === "'" || char === '`') {
      quote = char;
      continue;
    }
    if (char === '{') depth++;
    else if (char === '}' && --depth === 0) return app.slice(match.index, index + 1);
  }
  assert.fail(`Unclosed frontend function ${name}.`);
}

function fieldReference(source, aliases) {
  return aliases.find(field => new RegExp(`(?:\\.${escaped(field)}\\b|['"]${escaped(field)}['"])`).test(source));
}

function fieldPattern(field) {
  return new RegExp(`(?:\\.${escaped(field)}\\b|['"]${escaped(field)}['"])`);
}

function selectedField(source, aliases, label) {
  const field = fieldReference(source, aliases);
  assert(field, `Missing device-traffic ${label} field reference.`);
  return field;
}

test('IPv4 traffic is the first active horizontal tab with a numbered nine-column stable panel', () => {
  const navigation = tags(html, 'button').find(item => item.attrs['data-view'] === 'traffic');
  assert(navigation, 'The primary sidebar must keep the realtime-traffic destination.');
  assert.match(openingText(html, 'button', navigation), /实时流量/,
    'The navigation item remains 实时流量 while family tabs label their address family.');
  const view = elementById(html, 'view-traffic', 'section');
  const tablist = elementBlock(view, 'div', attrs => attrs.role === 'tablist');
  const tablistAttrs = blockAttributes(tablist);
  assert.equal(tablistAttrs['aria-orientation'], 'horizontal',
    'Realtime-traffic tabs must be explicitly horizontal.');
  const tabTags = tags(tablist, 'button').filter(item => item.attrs.role === 'tab');
  assert(tabTags.length >= 2, 'Realtime traffic must expose a horizontal tab set.');

  const first = tabTags[0];
  assert.equal(openingText(tablist, 'button', first), 'IPV4流量',
    'IPv4 device traffic must be the first traffic tab.');
  assert(first.attrs.id, 'The device traffic tab needs a stable id.');
  assert.equal(first.attrs['aria-selected'], 'true',
    'The first device traffic tab must be active by default.');
  assert.match(` ${first.attrs.class || ''} `, /\bis-active\b/,
    'The first device traffic tab must carry the active class.');
  assert(first.attrs['aria-controls'], 'The active traffic tab must point at a stable tabpanel id.');

  const panel = elementById(view, first.attrs['aria-controls'], 'section');
  const panelAttrs = blockAttributes(panel);
  assert.equal(panelAttrs.role, 'tabpanel');
  assert.equal(panelAttrs['aria-labelledby'], first.attrs.id);
  assert.equal(first.attrs['data-traffic-tab'], 'ipv4');
  assert.equal(panelAttrs['data-traffic-tabpanel'], 'ipv4');
  assert(!Object.hasOwn(panelAttrs, 'hidden'),
    'The default device traffic panel must not be hidden.');
  assert.equal(first.attrs['aria-controls'], 'traffic-ipv4-panel',
    'The IPv4 tabpanel id must remain a stable traffic-ipv4 id.');

  const table = openTag(panel, 'table');
  assert(table, 'The device traffic tabpanel must contain a table.');
  const tableBlock = elementBlock(panel, 'table', () => true);
  const headings = tags(tableBlock, 'th').map(item => {
    const after = tableBlock.slice(item.end);
    return after.slice(0, after.toLowerCase().indexOf('</th>')).replace(/<[^>]*>/g, '')
      .replace(/\s+/g, ' ').trim();
  });
  assert.deepEqual(headings, ['序号', '设备名称', 'IPv4 地址', 'MAC 地址', '上行速率', '下行速率',
    'TCP/UDP 连接数', '今日流量', '在线时长'],
  'IPv4 traffic adds only a sequence column before the existing eight telemetry columns.');
  assert.doesNotMatch(tableBlock, /<(?:input|select|textarea)\b/i,
    'Read-only traffic observations must not become editable configuration names.');
  const bodies = tags(tableBlock, 'tbody');
  assert.equal(bodies.length, 1, 'Device traffic must have exactly one stable tbody.');
  assert.equal(bodies[0].attrs.id, 'traffic-ipv4-body',
    'The IPv4 traffic tbody id is a stable frontend/backend join point.');
  assert.equal(bodies[0].attrs['data-traffic-tbody'], 'ipv4');
  assert.equal(bodies[0].attrs['data-traffic-scope'], 'online');
  assert.equal(table.attrs['data-traffic-scope'], 'online');
  assert.equal(table.attrs['data-online-only'], 'true',
    'The device traffic table must explicitly be online-only.');
  assert.match(panel, /data-traffic-count="ipv[46]"/);
  assert.match(panel, /data-online-only="true"/);
  assert.match(panel, /不包含离线 DHCP 租约/,
    'The device traffic panel must not present DHCP leases as online devices.');
  assert.doesNotMatch(panel, /id=["'](?:clients|dhcp-clients)-body["']/,
    'Device traffic must have its own tbody, not reuse the DHCP lease tbody.');
  const emptyCells = [...tableBlock.matchAll(/<td\b[^>]*\bcolspan=["']?(\d+)/gi)].map(match => Number(match[1]));
  assert(emptyCells.length && emptyCells.every(value => value === 9), 'Empty device traffic rows must span all nine columns.');

  for (const tab of tabTags) {
    assert(tab.attrs.id && tab.attrs['aria-controls'], 'Every traffic tab needs stable ARIA ids.');
    const target = elementById(view, tab.attrs['aria-controls'], 'section');
    const targetAttrs = blockAttributes(target);
    assert.equal(targetAttrs.role, 'tabpanel');
    assert.equal(targetAttrs['aria-labelledby'], tab.attrs.id);
    assert.equal(Object.hasOwn(targetAttrs, 'hidden'), tab.attrs['aria-selected'] !== 'true',
      'Tab selection and tabpanel visibility must agree.');
  }
});

test('IPv4 and IPv6 traffic tabs identify their family and provide family-specific table headers', () => {
  const view = elementById(html, 'view-traffic', 'section');
  const tabs = tags(view, 'button').filter(item => item.attrs.role === 'tab');
  for (const family of ['ipv4', 'ipv6']) {
    const tab = tabs.find(item => item.attrs['data-traffic-tab'] === family ||
      item.attrs['data-traffic-family-tab'] === family ||
      new RegExp(family.toUpperCase()).test(openingText(view, 'button', item)));
    assert(tab, `The traffic view needs an explicit ${family.toUpperCase()} tab.`);
    assert.match(openingText(view, 'button', tab), new RegExp(family.toUpperCase()),
      `${family.toUpperCase()} must be named in the visible traffic tab label.`);
    let tableScope = view;
    if (tab.attrs['aria-controls']) {
      assert(tab.attrs.id, `${family} traffic tab needs a stable ARIA id.`);
      const panel = elementById(view, tab.attrs['aria-controls'], 'section');
      assert.equal(blockAttributes(panel).role, 'tabpanel');
      assert.equal(blockAttributes(panel)['aria-labelledby'], tab.attrs.id);
      tableScope = panel;
    }
    const tables = tags(tableScope, 'table');
    const familyTable = tables.find(item => item.attrs['data-traffic-family'] === family ||
      item.attrs['data-traffic-table'] === family ||
      (item.attrs['aria-label'] || '').toUpperCase().includes(family.toUpperCase())) ||
      (tables.length === 1 ? tables[0] : null);
    assert(familyTable, `The ${family.toUpperCase()} tab must own or identify a real family-specific table.`);
    const table = elementBlock(tableScope, 'table', attrs => familyTable.attrs.id
      ? attrs.id === familyTable.attrs.id
      : familyTable.attrs['data-traffic-family']
        ? attrs['data-traffic-family'] === family
        : familyTable.attrs['data-traffic-table']
          ? attrs['data-traffic-table'] === family
          : familyTable.attrs['aria-label']
            ? attrs['aria-label'] === familyTable.attrs['aria-label']
            : true);
    const headings = tags(table, 'th').map((_item, index) => tagText(table, 'th', index));
    assert.deepEqual(headings, ['序号', '设备名称', family === 'ipv4' ? 'IPv4 地址' : 'IPv6 地址',
      'MAC 地址', '上行速率', '下行速率', 'TCP/UDP 连接数', '今日流量', '在线时长'],
    `${family.toUpperCase()} table must retain its sequence plus eight address-family-specific telemetry columns.`);
    assert.deepEqual(tags(table, 'th').map(item => item.attrs.class),
      ['col-sequence', 'col-name', 'col-address', 'col-mac', 'col-tx-rate', 'col-rx-rate',
        'col-connections', 'col-daily', 'col-duration']);
    const body = tags(table, 'tbody')[0];
    assert(body, `${family.toUpperCase()} traffic needs a real tbody.`);
    const headerCount = headings.length;
    const emptyColspans = [...table.matchAll(/<td\b[^>]*\bcolspan=["']?(\d+)/gi)]
      .map(match => Number(match[1]));
    assert(emptyColspans.every(value => value === headerCount),
      `${family.toUpperCase()} empty rows must span the actual family-specific headers.`);
  }
});

test('interface traffic keeps totals and rates in separate receive and transmit columns', () => {
  const table = elementBlock(html, 'table', attrs => attrs.class?.split(/\s+/).includes('interfaces-table'));
  assert(table);
  assert.deepEqual(tags(table, 'th').map((_, index) => tagText(table, 'th', index)),
    ['序号', '接口', '接收总量', '发送总量', '接收速率', '发送速率']);
  assert.equal(tags(table, 'tbody')[0].attrs.id, 'interfaces-body');
});

test('IPv6 traffic address column is wider than IPv4 and narrow screens retain horizontal table scrolling', () => {
  const columnWidth = family => {
    // Source-only cascade for the two literal traffic-table profile selectors,
    // not a browser geometry calculation. Width variables must stay percentages.
    const selectors = ['.traffic-family-table', `.traffic-family-table[data-traffic-table="${family}"]`];
    const columns = new Map();
    for (const [, selector, declarations] of css.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
      if (!selector.split(',').some(value => selectors.includes(value.trim()))) continue;
      for (const [, key, value] of declarations.matchAll(/(?:^|;)\s*--col-([\w-]+)\s*:\s*([^;]+)/g)) {
        assert.match(value.trim(), /^\d+(?:\.\d+)?%$/, `${family} col-${key} must use a percentage.`);
        columns.set(key, parseFloat(value));
      }
    }
    const roles = ['sequence', 'name', 'address', 'mac', 'tx-rate', 'rx-rate', 'connections', 'daily', 'duration'];
    assert(roles.every(role => columns.has(role)), `Missing semantic ${family.toUpperCase()} traffic profile.`);
    assert.equal(roles.reduce((sum, role) => sum + columns.get(role), 0), 100,
      'Sequence and all eight telemetry columns must share exactly 100%.');
    assert(columns.get('address') > columns.get('sequence'));
    assert.match(css, /\.data-table\s+\.col-address\s*\{\s*width\s*:\s*var\(--col-address,\s*[\d.]+%\)/,
      'The address share must actually size the semantic address cells.');
    return { value: columns.get('address'), unit: '%' };
  };
  const ipv4 = columnWidth('ipv4');
  const ipv6 = columnWidth('ipv6');
  assert.equal(ipv6.unit, ipv4.unit);
  assert(ipv6.value > ipv4.value,
    `The IPv6 address column (${ipv6.value}${ipv6.unit}) must be wider than IPv4 (${ipv4.value}${ipv4.unit}).`);
  assert.match(css, /\.table-scroll\s*\{[^}]*overflow-x\s*:\s*auto/i,
    'Traffic tables must remain horizontally scrollable when the viewport is narrow.');
  assert.match(css, /\.traffic-family-table\s*\{[^}]*min-width\s*:\s*(?:\d{3,}px|(?:1\d{2,}|[2-9]\d{2,})%)/i,
    'Family traffic tables must retain a wide minimum width so table-scroll can provide useful overflow.');
});

test('frontend renders the backend device-traffic fields and fails closed on null values', () => {
  const render = jsFunction('renderTrafficFamily');
  assert.match(render, /syncRecordTable\(body\)/,
    'Rendered observations and empty rows must receive the shared sequence/semantic-column pass.');
  const statusRenderer = jsFunction('renderStatus');
  const producer = cFunction('device_traffic');
  const renderHelpers = ['trafficDeviceLabel', 'trafficRateLabel', 'trafficConnectionValue',
    'trafficDailyLabel', 'trafficDurationLabel'].map(jsFunction).join('\n');
  const renderSource = render + '\n' + renderHelpers;
  const sourcePicker = jsFunction('trafficSource');
  const fields = Object.fromEntries(Object.entries(DEVICE_FIELDS)
    .filter(([name]) => name !== 'root')
    .map(([name, aliases]) => [name, selectedField(renderSource, aliases, name)]));
  assert.equal(fields.device, fieldReference(renderSource, DEVICE_FIELDS.device));
  for (const [name, aliases] of Object.entries(DEVICE_FIELDS).filter(([key]) => key !== 'root')) {
    const backendField = aliases.find(field => producer.includes(`"${field}"`));
    assert.equal(fields[name], backendField,
      `${name} must be rendered using the same field emitted by status.c.`);
  }

  assert.match(statusRenderer, /renderDeviceTraffic\s*\(\s*data\.device_traffic\b/,
    'Status rendering must pass the backend device_traffic field to the device table.');
  assert.match(render, /deviceNameCell\(trafficDeviceLabel\(row\)\)/,
    'Both traffic families must use the shared device-name display for their backend label.');
  for (const name of ['device', 'ip', 'mac']) assert.match(renderSource, fieldPattern(fields[name]),
    `Device ${name} must be rendered from the backend row.`);
  assert.match(render, /row\.online\s*===\s*true/,
    'Only backend rows explicitly marked online=true may enter the device table.');
  assert.match(sourcePicker, /Object\.hasOwn\(row,\s*['"]online['"]\)/,
    'The DHCP clients array is not an online source unless the backend explicitly marks online evidence.');
  for (const name of ['upload', 'download']) {
    const reference = fieldPattern(fields[name]);
    const position = renderSource.search(reference);
    const context = renderSource.slice(Math.max(0, position - 220), position + 220);
    assert.match(context, /KB\/s|formatBytes\s*\(/,
      `${name} must be formatted as a bounded KB/s value, not displayed as raw bytes.`);
  }
  for (const name of ['tcp', 'udp']) assert.match(renderSource, fieldPattern(fields[name]),
    `${name.toUpperCase()} must come from its backend field.`);
  assert.match(render, /TCP\s*\/\s*UDP|tcp[\s\S]{0,160}udp|udp[\s\S]{0,160}tcp/i,
    'TCP and UDP must be rendered as the combined protocol column.');
  const dailyPosition = renderSource.search(fieldPattern(fields.daily));
  assert.match(renderSource.slice(Math.max(0, dailyPosition - 220), dailyPosition + 220), /formatBytes\s*\(/,
    'Daily traffic must be formatted as a byte quantity (KB/KiB).');
  const uptimePosition = renderSource.search(fieldPattern(fields.uptime));
  assert.match(renderSource.slice(Math.max(0, uptimePosition - 180), uptimePosition + 180), /formatDuration\s*\(/,
    'Online duration must use the bounded duration formatter.');

  const bytes = jsFunction('formatBytes');
  const duration = jsFunction('formatDuration');
  assert.match(bytes, /value\s*===\s*null|n\s*===\s*null/,
    'Byte formatting must explicitly reject null.');
  assert.match(bytes, /(?:KB|KiB)/i, 'Byte formatting must expose a KB/KiB unit.');
  assert.match(duration, /value\s*===\s*null|n\s*===\s*null/,
    'Duration formatting must explicitly reject null.');
  for (const helper of ['trafficRateLabel', 'trafficConnectionValue', 'trafficDailyLabel', 'trafficDurationLabel'])
    assert.match(jsFunction(helper), /null|return ['"]—['"]/,
      `${helper} must fail closed when telemetry is null or malformed.`);
  assert.match(render, /row\s*&&\s*typeof row\s*===\s*['"]object['"]/,
    'Device traffic rendering must reject null/non-object backend rows before reading fields.');
  assert.doesNotMatch(renderSource, /(?:tcp|udp|daily|online|upload|download)[^;\n]*(?:\?\?|&&?)\s*0\b/i,
    'Missing telemetry must not be converted into a fabricated zero.');
  assert.doesNotMatch(renderSource, /(?:fixture|Math\.sin|Math\.random)/i,
    'Device traffic rows must never be generated from demo or fabricated samples.');
});

test('overview and traffic poll every three seconds, DHCP and UPnP every five, with shared pause guards', () => {
  assert.match(app, /const\s+LIVE_STATUS_POLL_MS\s*=\s*3000\b/);
  assert.match(app, /const\s+DHCP_POLL_MS\s*=\s*5000\b/);
  assert.doesNotMatch(app, /\bsetInterval\s*\(/,
    'Polling must remain cancellable timeout-based polling, not an unbounded interval.');
  const canPoll = jsFunction('canPoll');
  for (const condition of [
    /state\.session\s*&&\s*state\.session\.authenticated/,
    /online\(\)/,
    /!document\.hidden/,
    /!state\.rebooting/,
    /!state\.writing/,
    /!state\.dialogOpen/
  ]) assert.match(canPoll, condition, `Polling guard missing ${condition}.`);
  const schedule = jsFunction('scheduleStatus');
  assert.match(schedule, /clearTimeout\(state\.statusTimer\)/);
  assert.match(schedule, /const upnp = upnpStatusActive\(\)/);
  assert.match(schedule, /!canPoll\(\)\s*\|\|\s*\(!upnp\s*&&\s*!\['overview',\s*'traffic',\s*'dhcp-clients',\s*'dhcp-blacklist'\]\.includes\(state\.view\)\)\)\s*return/);
  assert.match(schedule, /const delay\s*=\s*upnp\s*\?\s*5000\s*:\s*\['overview',\s*'traffic'\]\.includes\(state\.view\)\s*\?\s*LIVE_STATUS_POLL_MS\s*:\s*DHCP_POLL_MS/);
  assert.match(schedule, /if \(viewEpoch !== state\.viewEpoch\) return;\s*if \(canPoll\(\)\) await \(upnp \? refreshUpnpStatus\(\) : refreshStatus\(\)\);\s*if \(viewEpoch === state\.viewEpoch\) scheduleStatus\(\);\s*\},\s*delay\)/,
    'Wait for each status read to finish before scheduling another one.');
  const refresh = jsFunction('refreshStatus');
  for (const condition of [/!online\(\)/, /document\.hidden/, /state\.rebooting/, /state\.writing/])
    assert.match(refresh, condition, `Status refresh must pause on ${condition}.`);
});

test('backend device traffic is independent of DHCP leases, uses real bounded sources, and exposes no fake rows', () => {
  const producer = cFunction('device_traffic');
  const statusGetter = cFunction('status_get');
  const conntrackReader = cFunction('device_conntrack_read');
  const arpReader = cFunction('device_arp_read');
  const boundedReader = cFunction('device_text_bounded');
  const ipMapBuilder = cFunction('device_client_ip_map_build');
  const ipMapLookup = cFunction('device_client_ip_lookup');
  const parserSources = [producer, conntrackReader, arpReader, boundedReader, ipMapBuilder, ipMapLookup].join('\n');
  assert.match(statusGetter, /device_traffic\s*\(\s*\)/,
    'status must expose the real device_traffic producer, not a frontend-only fixture.');
  assert.match(statusGetter, /device_traffic_identity_context\s*=\s*client_rows/,
    'DHCP rows may provide identity context only; the producer must use a separate online-evidence pass.');
  assert.match(statusGetter, /json_object_object_add\(\s*out,\s*"device_traffic"\s*,\s*device_traffic\(\)\s*\)/);
  assert.match(statusGetter, /"device_traffic_status"/);

  const emittedFields = [...producer.matchAll(
    /\b(?:add_(?:string|bool|int)|json_object_object_add)\s*\([^,]+,\s*"([^"]+)"/g
  )].map(match => match[1]);
  const backendFields = Object.fromEntries(Object.entries(DEVICE_FIELDS)
    .filter(([name]) => name !== 'root')
    .map(([name, aliases]) => {
      const field = aliases.find(value => emittedFields.includes(value) || producer.includes(`"${value}"`));
      assert(field, `Backend device traffic must define the ${name} field.`);
      return [name, field];
    }));
  assert.equal(new Set(Object.values(backendFields)).size, Object.values(backendFields).length,
    'Device traffic fields must not alias two metrics to one JSON key.');

  assert(/\/proc\/net\/(?:arp|nf_conntrack|netstat|tcp|udp)|\/sys\/class\/net\//.test(parserSources),
    'Online devices and traffic must be derived from a real proc/sys source.');
  assert.match(parserSources, /(?:read_text|open|fopen|sscanf|strtok_r|inet_pton)\s*\(/,
    'Device traffic must parse a real source instead of returning invented objects.');
  assert.match(parserSources, /(?:MAX_[A-Z0-9_]+|count\s*<\s*\d+|lines?\s*<\s*\d+|bytes?\s*<\s*\d+)/,
    'Device traffic parsing must have an explicit row/line/byte bound.');
  assert.doesNotMatch(producer, /\bclients\s*\(\s*\)|client_config_load|\/tmp\/.*(?:lease|dhcp)/i,
    'DHCP lease data must never be used as online evidence.');
  assert.match(producer, /if\s*\(!observations\[i\]\.conntrack_seen\s*&&\s*!observations\[i\]\.neighbor_seen\)\s*continue/,
    'A DHCP identity row must be dropped unless current conntrack or complete ARP evidence marks it online.');
  assert.match(producer, /add_bool\(row,\s*"online",\s*true\)/);
  assert.match(producer, /device_add_null\(row,\s*"name"\)/,
    'Names from DHCP leases are not independently corroborated device identity and remain null.');
  assert.match(producer, /if\s*\(observations\[i\]\.neighbor_seen[\s\S]*?"arp_neighbor"/,
    'A displayed MAC must come from the current ARP neighbor, never merely from a DHCP lease.');
  assert.doesNotMatch(producer, /add_string\(row,\s*"mac"\s*,\s*lease_mac/,
    'Lease MAC values must not be presented as current neighbor identity.');
  assert.match(statusGetter, /json_object_object_add\(\s*out,\s*"clients"\s*,\s*client_rows\s*\)/,
    'The DHCP lease response remains a separate identity list, not the device traffic list.');
  for (const field of ['upload_speed_bps', 'download_speed_bps', 'daily_bytes', 'online_seconds'])
    assert.match(producer, new RegExp(`device_add_null\\(row,\\s*"${field}"`),
      `${field} must be explicit null when the real source cannot provide it.`);
  assert.doesNotMatch(producer, /(?:192\.168\.|10\.0\.0\.|172\.(?:1[6-9]|2\d|3[01])\.|aa:bb|fixture|demo|example)/i,
    'Backend rows must not contain fictional addresses or demo data.');
  assert.match(parserSources, /(?:arp|nf_conntrack|conntrack|neighbor|neigh)/i,
    'The producer must identify current online devices from a runtime neighbor/connection source.');
  assert.match(conntrackReader, /device_client_ip_lookup\s*\(/);
  assert.match(arpReader, /device_client_ip_lookup\s*\(/);
  assert.doesNotMatch(conntrackReader, /device_client_ip_index\s*\(/,
    'A cached bounded unique-IP lookup must replace repeated O(clients²) scans.');
  assert.match(ipMapBuilder, /DEVICE_CLIENT_MAP_SLOTS/);
  assert.match(ipMapBuilder, /entry->row\s*=\s*-1/,
    'Duplicate client IPv4 identities must be marked ambiguous and not attributed.');
  assert.match(ipMapLookup, /probe\s*<\s*DEVICE_CLIENT_MAP_SLOTS/);
});

test('traffic status explicitly distinguishes empty, unavailable, truncated and malformed conntrack evidence', () => {
  const producer = cFunction('device_traffic');
  const textReader = cFunction('device_conntrack_text_read');
  const conntrackReader = cFunction('device_conntrack_read');
  const statusName = cFunction('device_conntrack_status_name');
  const statusReason = cFunction('device_conntrack_status_reason');
  const getter = cFunction('status_get');

  for (const status of ['unavailable', 'empty', 'available', 'truncated', 'parse_failure']) {
    assert.match(statusName, new RegExp(`return "${status}"`),
      `The source-status schema must retain the ${status} distinction.`);
  }
  for (const reason of ['source_read_success_empty', 'source_exceeds_byte_or_line_bound',
    'malformed_tcp_udp_conntrack_record', 'all_conntrack_paths_unavailable']) {
    assert.match(statusReason, new RegExp(`return "${reason}"`));
  }
  assert.match(textReader, /DEVICE_CONNTRACK_EMPTY/);
  assert.match(textReader, /DEVICE_CONNTRACK_TRUNCATED/);
  assert.match(textReader, /DEVICE_CONNTRACK_UNAVAILABLE/);
  assert.match(textReader, /DEVICE_CONNTRACK_PARSE_FAILURE/);
  assert.match(conntrackReader, /parsed\s*==\s*DEVICE_CT_MALFORMED/);
  assert.match(conntrackReader, /return DEVICE_CONNTRACK_PARSE_FAILURE/);
  assert.match(conntrackReader, /if\s*\(errors\)/);
  assert.match(conntrackReader, /memset\s*\(/,
    'Any malformed TCP/UDP tuple invalidates accumulated observations rather than retaining partial telemetry.');
  assert.match(producer, /"parse_errors"/);
  assert.match(producer, /"client_identity_status"/);
  assert.match(getter, /"device_traffic_status"[\s\S]{0,260}"device_traffic_ipv6_status"/,
    'Both status objects must be in the real status response beside their corresponding row arrays.');
});

test('IPv6 traffic rows require exact local odhcpd lease identity intersected with complete conntrack tuples', () => {
  const ipParser = cFunction('device_ip');
  const conntrackParser = cFunction('device_ct_parse');
  const ipv6TupleParser = cFunction('device_ct_ipv6_tuples');
  const ipv6Normalizer = cFunction('device_ipv6_normalize');
  const ipv6AddressCollector = cFunction('device_ipv6_observation_index');
  const ipv6Identities = cFunction('device_ipv6_identities_load');
  const tupleMatcher = cFunction('device_ct_matches');
  const conntrackReader = cFunction('device_conntrack_read');
  const producer = cFunction('device_traffic');
  const statusGetter = cFunction('status_get');

  assert.match(ipParser, /inet_pton\s*\(\s*AF_INET6/,
    'The backend must validate IPv6 conntrack tuple endpoints as IPv6, not accept opaque text.');
  assert.match(conntrackParser, /"tcp6"/);
  assert.match(conntrackParser, /"udp6"/);
  assert.match(conntrackParser, /tcp\s*\?\s*"tcp"\s*:\s*"udp"/,
    'The kernel tcp6/udp6 names must map into the JSON TCP/UDP counters.');
  assert.match(ipv6Normalizer, /inet_pton\s*\(\s*AF_INET6/);
  assert.match(ipv6Normalizer, /inet_ntop\s*\(\s*AF_INET6/);
  assert.match(ipv6Identities, /ubus_call\s*\(\s*"dhcp"\s*,\s*"ipv6leases"\s*\)/,
    'IPv6 row identity must originate from local odhcpd DHCPv6 leases, not arbitrary conntrack peers.');
  assert.match(ipv6Identities, /"ipv6-addr"/);
  assert.match(ipv6Identities, /"address"/);
  assert.match(ipv6Identities, /"prefix-length"/);
  assert.match(ipv6Identities, /json_object_get_int64\s*\(\s*prefix_length\s*\)\s*!=\s*128/,
    'Only exact host-address lease entries become IPv6 device identities.');
  assert.match(ipv6TupleParser, /device_ipv6_normalize\s*\(/);
  assert.match(ipv6TupleParser, /device_ipv6_address_add\s*\(/);
  assert.match(ipv6AddressCollector, /index\s*<\s*count/);
  assert.match(ipv6AddressCollector, /return\s+-1\s*;/,
    'An arbitrary remote IPv6 peer absent from the local lease identities must not create an observation.');
  assert.doesNotMatch(ipv6AddressCollector, /\(\*count\)\+\+/,
    'IPv6 conntrack addresses cannot grow the local-identity set.');
  assert.match(tupleMatcher, /tuples\[i\]\.src[\s\S]*tuples\[i\]\.dst/,
    'The same parsed schema must match both endpoints of IPv4 and IPv6 conntrack tuples.');
  assert.match(conntrackParser, /sources\s*!=\s*2/);
  assert.match(conntrackParser, /device_ct_tuple_complete\s*\(\s*&tuples\[0\]\s*\)/);
  assert.match(conntrackParser, /device_ct_tuple_complete\s*\(\s*&tuples\[1\]\s*\)/);
  assert.match(conntrackParser, /DEVICE_CT_MALFORMED/);
  assert.match(conntrackReader, /parsed\s*==\s*DEVICE_CT_MALFORMED[\s\S]*continue/);
  assert.match(conntrackReader, /\/proc\/net\/nf_conntrack/);
  assert.match(conntrackReader, /device_ct_parse\s*\(/);
  assert.match(conntrackReader, /device_ct_ipv6_tuples\s*\(/);
  assert.match(conntrackReader, /device_ipv6_observation_index\s*\(/);
  assert.match(conntrackReader, /device_ipv6_observation_index\s*\([\s\S]{0,300}addresses\[a\]/);
  assert.match(producer, /"tcp_connections"/);
  assert.match(producer, /"udp_connections"/);
  assert.match(producer, /"ip",\s*observation->ip/,
    'IPv6 output rows must use normalized address fields from the real conntrack tuples.');
  assert.match(producer, /add_bool\s*\(\s*row\s*,\s*"online"\s*,\s*true\s*\)/);
  assert.match(producer, /device_add_u64\s*\(\s*row\s*,\s*"upload_bytes"\s*,\s*observation->upload_bytes/);
  assert.match(producer, /device_add_u64\s*\(\s*row\s*,\s*"download_bytes"\s*,\s*observation->download_bytes/);
  assert.match(producer, /device_add_null\s*\(\s*row\s*,\s*"upload_speed_bps"/,
    'Conntrack byte counters must not be mislabeled as a sampled speed.');
  assert.match(producer, /device_add_null\s*\(\s*row\s*,\s*"daily_bytes"/,
    'Current flow counters must not be mislabeled as daily totals.');
  assert.match(producer, /ipv6_identity_status\s*==\s*DEVICE_IPV6_IDENTITY_AVAILABLE\s*&&\s*conntrack_status\s*==\s*DEVICE_CONNTRACK_AVAILABLE/,
    'IPv6 output rows must require both authoritative local identity and a complete conntrack source.');
  assert.match(producer, /"identity_source",\s*"odhcpd_ipv6leases\.ipv6-addr"/);
  assert.match(producer, /"online_scope",\s*"current IPv6 conntrack entry intersected with exact odhcpd ipv6-addr lease evidence"/);
  assert.match(producer, /"name_source",\s*"not_provided_by_ipv6_lease_contract"/);
  assert.match(producer, /"mac_source",\s*"not_provided_by_ipv6_lease_contract"/);
  assert.match(producer, /json_object_array_add\s*\(\s*device_traffic_ipv6_context\s*,\s*row\s*\)/);
  assert.match(statusGetter, /"device_traffic_ipv6"\s*,\s*device_traffic_ipv6_take\s*\(\s*\)/,
    'The real status response must expose the independently collected IPv6 conntrack rows.');
  assert.match(statusGetter, /"device_traffic_ipv6_status"/);
});

test('IPv6 identity status preserves unavailable, empty, truncated and parse-failure lease evidence', () => {
  const identities = cFunction('device_ipv6_identities_load');
  const serverFilter = cFunction('client_ipv6_servers');
  const activeInterface = cFunction('client_ipv6_interface_active');
  const name = cFunction('device_ipv6_identity_status_name');
  const reason = cFunction('device_ipv6_identity_status_reason');
  const producer = cFunction('device_traffic');

  assert.match(serverFilter, /!strcmp\s*\(\s*binding\s*,\s*"lan"\s*\)/);
  assert.match(serverFilter, /!strcmp\s*\(\s*binding\s*,\s*"r3g_lan2"\s*\)/);
  assert.match(serverFilter, /"dhcpv6"[\s\S]{0,100}"server"/);
  assert.match(serverFilter, /client_option_bool[\s\S]*?pool,\s*"ignore"[\s\S]*?false/);
  assert.match(serverFilter, /client_option_bool[\s\S]*?pool,\s*"disabled"[\s\S]*?false/);
  assert.match(serverFilter, /"r3g_managed"/,
    'Dedicated LAN2 lease identity must be backed by the managed independent VLAN server.');
  assert.match(serverFilter, /strcmp\(binding,\s*"lan"\)/);
  assert.match(serverFilter, /strcmp\(binding,\s*"r3g_lan2"\)/);
  assert.match(serverFilter, /strcmp\(binding,\s*"lan"\)[\s\S]*?strcmp\(binding,\s*"r3g_lan2"\)[\s\S]*?continue/,
    'No WAN or arbitrary UCI interface binding is accepted as a local DHCPv6 identity interface.');
  assert.match(serverFilter, /client_switch_vlan/);
  assert.match(serverFilter, /lan2_vid\s*!=\s*lan1_vid/,
    'LAN2 is allowed only when VLAN topology separates it from LAN1.');
  assert.match(serverFilter, /"6t"/,
    'The IPv6 identity allowlist must derive from the supported R3G v1 switch topology.');
  assert.match(activeInterface, /"proto"/);
  assert.match(activeInterface, /"static"/);
  assert.match(activeInterface, /"disabled"/);
  assert.match(activeInterface, /client_interface_uses_device/);
  assert.match(activeInterface, /eth0\.%u/);
  assert.match(identities, /"network\.interface\.%s"/);
  assert.match(identities, /"l3_device"/);
  assert.match(identities, /jbool\s*\(\s*network_status\s*,\s*"up"\s*,\s*false\s*\)/,
    'Lease-table mapping requires the configured LAN interface to be currently up.');
  assert.match(identities, /allowed_devices/);
  assert.match(identities, /if\s*\(!allowed\)\s*continue/,
    'WAN and unknown odhcpd interface keys must not contribute local IPv6 identities.');
  assert.match(identities, /DEVICE_IPV6_IDENTITY_NO_SAFE_INTERFACE/);
  assert.match(identities, /DEVICE_IPV6_IDENTITY_CONFIG_UNAVAILABLE/);
  assert.match(identities, /!device_ipv6_server_config_available/);
  assert.match(identities, /!device_ipv6_server_binding_count/);
  assert.match(identities, /DEVICE_IPV6_IDENTITY_UNAVAILABLE/);
  assert.match(identities, /DEVICE_IPV6_IDENTITY_EMPTY/);
  assert.match(identities, /DEVICE_IPV6_IDENTITY_TRUNCATED/);
  assert.match(identities, /DEVICE_IPV6_IDENTITY_PARSE_FAILURE/);
  assert.match(identities, /MAX_DEVICE_IPV6_INTERFACES/);
  assert.match(identities, /MAX_DEVICE_IPV6_LEASES/);
  assert.match(identities, /MAX_DEVICE_IPV6_ADDR_ENTRIES/);
  assert.match(identities, /\*identity_count\s*=\s*0/);
  for (const status of ['config_unavailable', 'no_safe_interface', 'unavailable',
    'empty', 'available', 'truncated', 'parse_failure'])
    assert.match(name, new RegExp(`return "${status}"`));
  assert.match(name, /DEVICE_IPV6_IDENTITY_CONFIG_UNAVAILABLE/);
  assert.match(name, /DEVICE_IPV6_IDENTITY_NO_SAFE_INTERFACE/);
  assert.match(reason, /odhcpd_ipv6leases_unavailable_or_invalid_json/);
  assert.match(reason, /no_ipv6_addr_lease_entries/);
  assert.match(reason, /LAN_DHCPv6_server_config_or_runtime_interface_unavailable/);
  assert.match(reason, /no_enabled_supported_LAN_DHCPv6_server/);
  assert.match(reason, /ipv6_lease_address_limit_exceeded/);
  assert.match(reason, /odhcpd_ipv6leases_response_shape_invalid/);
  assert.match(producer, /"identity_status"/);
  assert.match(producer, /"identity_reason"/);
  assert.match(producer, /"conntrack_status"/);
  assert.match(producer, /"conntrack_reason"/);
  assert.match(producer, /"lease_address_count"/);
});

test('IPv4 identity mapping is cached and DHCP-only name/MAC are not reported as corroborated', () => {
  const builder = cFunction('device_client_ip_map_build');
  const lookup = cFunction('device_client_ip_lookup');
  const reader = cFunction('device_conntrack_read');
  const arp = cFunction('device_arp_read');
  const producer = cFunction('device_traffic');

  assert.match(builder, /DEVICE_CLIENT_MAP_SLOTS/);
  assert.match(builder, /entry->row\s*=\s*-1/,
    'Repeated client IPv4 addresses must become ambiguous and be excluded.');
  assert.match(lookup, /probe\s*<\s*DEVICE_CLIENT_MAP_SLOTS/);
  assert.match(reader, /device_client_ip_lookup\s*\(/);
  assert.match(arp, /device_client_ip_lookup\s*\(/);
  assert.doesNotMatch(reader, /device_client_ip_index/);
  assert.match(producer, /device_add_null\(row,\s*"name"\)/);
  assert.match(producer, /"name_source",\s*"lease_name_not_identity_verified"/);
  assert.match(producer, /if\s*\(observations\[i\]\.neighbor_seen[\s\S]*?"arp_neighbor"/);
  assert.match(producer, /device_add_null\(row,\s*"mac"\)/);
  assert.doesNotMatch(producer, /add_string\(row,\s*"mac"\s*,\s*jstr\(client/);
});

test('ARP backend derives only independent LAN bindings and validates every address against its selected subnet', () => {
  const vlanValues = cFunctionIn(config, 'arp_vlan_port_values');
  const vlanInterfaces = cFunctionIn(config, 'arp_vlan_interfaces');
  const managedEntry = cFunctionIn(config, 'arp_managed_entry');
  const entriesValid = cFunctionIn(config, 'arp_entries_valid');
  const prepare = cFunctionIn(config, 'prepare_arp');

  assert.match(vlanInterfaces, /arp_vlan_port\s*\(\s*ports\s*,\s*"lan1"\s*\)/);
  assert.match(vlanInterfaces, /arp_vlan_port\s*\(\s*ports\s*,\s*"lan2"\s*\)/);
  assert.doesNotMatch(vlanInterfaces, /arp_vlan_port\s*\(\s*ports\s*,\s*"wan"\s*\)/,
    'WAN must never be considered an ARP binding interface.');
  assert.match(vlanValues, /!strcmp\s*\(\s*id\s*,\s*"lan1"\s*\)\s*\?\s*"lan"\s*:\s*"r3g_lan2"/,
    'The two physical LAN ports must map to independent logical interface names.');
  assert.match(vlanInterfaces, /json_object_get_int64\s*\(\s*lan2_vid\s*\)\s*==\s*json_object_get_int64\s*\(\s*lan1_vid\s*\)/);
  assert.match(vlanInterfaces, /else\s*\{[\s\S]*?arp_vlan_port_values\s*\(\s*ctx\s*,\s*network\s*,\s*lan2/);
  assert.match(vlanInterfaces, /if\s*\(\s*json_object_get_int64\s*\(\s*lan2_vid\s*\)\s*==[\s\S]*?else\s*\{/,
    'A shared LAN1/LAN2 VID must suppress a second interface; only a dedicated VID creates LAN2.');

  assert.match(managedEntry, /host_ip_valid\s*\(\s*ip\s*,\s*binding->ip\s*,\s*binding->mask\s*\)/,
    'Existing entries must be checked against the subnet for their own selected interface.');
  assert.match(prepare, /binding\s*=\s*arp_interface_find\s*\(\s*bindings\s*,\s*interface_count\s*,\s*interface\s*\)/);
  assert.match(prepare, /host_ip_valid\s*\(\s*ip\s*,\s*binding->ip\s*,\s*binding->mask\s*\)/,
    'Submitted entries must use the selected interface subnet, not one global LAN subnet.');
  assert.match(entriesValid, /!strcmp\s*\(\s*entries\[i\]\.interface\s*,\s*entries\[j\]\.interface\s*\)\s*&&\s*!strcmp\s*\(\s*entries\[i\]\.ip\s*,\s*entries\[j\]\.ip\s*\)/,
    'Distinct LAN1/LAN2 entries are allowed; only duplicate interface/IP pairs are rejected.');
});
