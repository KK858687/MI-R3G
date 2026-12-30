// SPDX-License-Identifier: GPL-2.0-only
// Source-derived semantic table/CSS contracts. Not browser geometry, a firmware
// build, or hardware validation. No CGI, service, filesystem writes or network.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const www = new URL('../package/r3g-ui/files/www/', import.meta.url);
const css = readFileSync(new URL('assets/app.css', www), 'utf8');
const html = readFileSync(new URL('index.html', www), 'utf8');
const app = readFileSync(new URL('assets/app.js', www), 'utf8');
const admin = readFileSync(new URL('assets/admin-pages.js', www), 'utf8');
const widths = [320, 390, 1366, 1920];

function split(source, separator = ',') {
  const result = [];
  let start = 0, depth = 0, quote = '';
  for (let i = 0; i < source.length; i++) {
    const char = source[i];
    if (char === '\\') { i++; continue; }
    if (quote) { if (char === quote) quote = ''; continue; }
    if (char === '"' || char === "'") quote = char;
    else if (char === '(' || char === '[') depth++;
    else if (char === ')' || char === ']') depth--;
    else if (char === separator && !depth) { result.push(source.slice(start, i).trim()); start = i + 1; }
  }
  result.push(source.slice(start).trim());
  return result.filter(Boolean);
}

function expand(selector) {
  const start = selector.indexOf(':is(');
  if (start < 0) return [selector.trim()];
  let depth = 1, end = start + 4;
  for (; end < selector.length && depth; end++) {
    if (selector[end] === '(') depth++;
    if (selector[end] === ')') depth--;
  }
  assert.equal(depth, 0, 'Unclosed :is().');
  return split(selector.slice(start + 4, end - 1)).flatMap(part => expand(selector.slice(0, start) + part + selector.slice(end)));
}

const ruleCache = new Map();
function rulesOf(source) {
  if (ruleCache.has(source)) return ruleCache.get(source);
  function parse(block, media = []) {
    const rules = [];
    let cursor = 0;
    while (cursor < block.length) {
      const opening = block.indexOf('{', cursor);
      if (opening < 0) break;
      const header = block.slice(cursor, opening).trim();
      let depth = 1, end = opening + 1;
      for (; end < block.length && depth; end++) {
        if (block[end] === '{') depth++;
        if (block[end] === '}') depth--;
      }
      assert.equal(depth, 0, 'Unclosed CSS rule.');
      const body = block.slice(opening + 1, end - 1);
      if (header.startsWith('@media')) rules.push(...parse(body, [...media, header]));
      else if (!header.startsWith('@')) rules.push({
        selectors: split(header).flatMap(expand), media,
        declarations: split(body, ';').map(declaration => {
          const colon = declaration.indexOf(':');
          assert(colon > 0, `Malformed CSS declaration: ${declaration}`);
          return [declaration.slice(0, colon).trim(), declaration.slice(colon + 1).trim()];
        })
      });
      cursor = end;
    }
    return rules;
  }
  const rules = parse(source.replace(/\/\*[\s\S]*?\*\//g, ''));
  ruleCache.set(source, rules);
  return rules;
}

function atWidth(query, width) {
  if (!/\bwidth\b/.test(query)) return false; // Not forced-colors/reduced-motion/browser emulation.
  const maximum = /max-width\s*:\s*([\d.]+)px/.exec(query);
  const minimum = /min-width\s*:\s*([\d.]+)px/.exec(query);
  const range = /([\d.]+)px\s*<=\s*width\s*<=\s*([\d.]+)px/.exec(query);
  return (!maximum || width <= +maximum[1]) && (!minimum || width >= +minimum[1]) &&
    (!range || (+range[1] <= width && width <= +range[2]));
}

// A small source-selector evaluator for the selectors used by sizing rules,
// deliberately not a DOM/CSS rendering engine. Unsupported pseudos do not match.
const tokenCache = new Map();
function tokensOf(selector) {
  if (tokenCache.has(selector)) return tokenCache.get(selector);
  const tokens = [];
  let part = '', depth = 0, quote = '';
  const flush = () => { if (part.trim()) tokens.push(part.trim()); part = ''; };
  for (const char of selector) {
    if (quote) { part += char; if (char === quote) quote = ''; continue; }
    if (char === '"' || char === "'") { quote = char; part += char; }
    else if (char === '(' || char === '[') { depth++; part += char; }
    else if (char === ')' || char === ']') { depth--; part += char; }
    else if (!depth && char === '>') { flush(); if (tokens.at(-1) === ' ') tokens.pop(); tokens.push('>'); }
    else if (!depth && /\s/.test(char)) { flush(); if (tokens.length && ![' ', '>'].includes(tokens.at(-1))) tokens.push(' '); }
    else part += char;
  }
  flush(); if (tokens.at(-1) === ' ') tokens.pop();
  tokenCache.set(selector, tokens);
  return tokens;
}

class Node {
  constructor(tag, attrs = {}, text = '') { this.tag = tag; this.attrs = attrs; this.children = []; this.parent = null; this.text = text; this.states = new Set(); }
  get tagName() { return this.tag.toUpperCase(); }
  get id() { return this.attrs.id || ''; }
  set id(value) { this.attrs.id = value; }
  get className() { return this.attrs.class || ''; }
  set className(value) { this.attrs.class = value; }
  get textContent() { return this.text || this.children.map(child => child.textContent).join(''); }
  set textContent(value) { this.text = String(value); this.children = []; }
  get colSpan() { return +(this.attrs.colspan || 1); }
  set colSpan(value) { this.attrs.colspan = String(value); }
  get hidden() { return Object.hasOwn(this.attrs, 'hidden'); }
  append(...nodes) { for (const child of nodes) { child.parent = this; this.children.push(child); } }
  replaceChildren(...nodes) { this.children = []; this.text = ''; this.append(...nodes); }
  descendants() { return this.children.flatMap(child => [child, ...child.descendants()]); }
  querySelector(selector) { return this.descendants().find(child => matches(child, selector)) || null; }
}
const classes = node => node.className.split(/\s+/).filter(Boolean);
function matchesCompound(node, source) {
  if (!node) return false;
  let rest = source;
  const tag = /^(\*|[a-z][\w-]*)/i.exec(rest);
  if (tag) { if (tag[1] !== '*' && tag[1].toLowerCase() !== node.tag) return false; rest = rest.slice(tag[0].length); }
  while (rest) {
    let match;
    if ((match = /^([.#])([\w-]+)/.exec(rest))) {
      if (match[1] === '.' ? !classes(node).includes(match[2]) : node.attrs.id !== match[2]) return false;
    } else if ((match = /^\[([\w-]+)(?:([*^$]?=)["']?([^\]"']*)["']?)?\]/.exec(rest))) {
      const value = node.attrs[match[1]];
      if (value === undefined || (match[2] === '=' && value !== match[3]) ||
        (match[2] === '*=' && !value.includes(match[3]))) return false;
    } else if (rest.startsWith(':has(') || rest.startsWith(':not(')) {
      const name = rest.slice(1, 4);
      let depth = 1, end = 5;
      for (; end < rest.length && depth; end++) { if (rest[end] === '(') depth++; if (rest[end] === ')') depth--; }
      const argument = rest.slice(5, end - 1);
      const found = name === 'has' ? node.descendants().some(child => matches(child, argument)) : matches(node, argument);
      if (name === 'has' ? !found : found) return false;
      rest = rest.slice(end); continue;
    } else if ((match = /^:(first-child|last-child|root|focus-visible|disabled|enabled|checked)\b/.exec(rest))) {
      const state = match[1], siblings = node.parent?.children || [];
      if (state === 'first-child' && siblings[0] !== node || state === 'last-child' && siblings.at(-1) !== node ||
        state === 'root' && node.tag !== 'html') return false;
      if (['focus-visible', 'checked'].includes(state) && !node.states.has(state)) return false;
      if (state === 'disabled' && !Object.hasOwn(node.attrs, 'disabled')) return false;
      if (state === 'enabled' && Object.hasOwn(node.attrs, 'disabled')) return false;
    } else return false;
    rest = rest.slice(match[0].length);
  }
  return true;
}
function matches(node, selector) {
  return split(selector).some(part => {
    const tokens = tokensOf(part);
    function walk(current, index) {
      if (index < 0) return true;
      if (!matchesCompound(current, tokens[index])) return false;
      if (!index) return true;
      if (tokens[index - 1] === '>') return walk(current.parent, index - 2);
      if (tokens[index - 1] !== ' ') return false;
      for (let parent = current.parent; parent; parent = parent.parent) if (walk(parent, index - 2)) return true;
      return false;
    }
    return walk(node, tokens.length - 1);
  });
}

function parseHtml(source) {
  source = source.replace(/<!--[\s\S]*?-->/g, '');
  const root = new Node('document'), stack = [root];
  const voids = new Set('area base br col embed hr img input link meta param source track wbr'.split(' '));
  for (const match of source.matchAll(/<(\/?)([a-z][\w-]*)\b((?:"[^"]*"|'[^']*'|[^'">])*)>/gi)) {
    const tag = match[2].toLowerCase();
    if (match[1]) {
      const index = stack.findLastIndex(node => node.tag === tag);
      if (index > 0) {
        if (['th', 'td'].includes(tag)) stack[index].text = source.slice(stack[index].contentStart, match.index).replace(/<[^>]*>/g, '').trim();
        stack.length = index;
      }
      continue;
    }
    const attrs = {};
    for (const item of match[3].matchAll(/([^\s=/'">]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s'"=<>`]+)))?/g)) attrs[item[1]] = item[2] ?? item[3] ?? item[4] ?? '';
    const node = new Node(tag, attrs); node.contentStart = match.index + match[0].length;
    stack.at(-1).append(node); if (!voids.has(tag)) stack.push(node);
  }
  return root;
}

const definition = name => {
  const match = app.match(new RegExp(`^  function ${name}\\([^;{}]*\\)\\s*\\{[\\s\\S]*?^  \\}`, 'm'));
  assert(match, `Missing production function: ${name}`); return match[0];
};
const columnKeys = app.match(/^  const RECORD_COLUMN_KEYS = \{[\s\S]*?^  \};/m)?.[0];
assert(columnKeys, 'Production semantic column map is required.');
const make = (tag, name = '', text = '') => new Node(tag, name ? { class: name } : {}, text);
const root = parseHtml(html);
const context = vm.createContext({
  document: root, str: value => String(value ?? ''), nodeParent: node => node?.parent,
  element: make, cell: (text, name = '') => make('td', name, text),
  all: (selector, parent = root) => parent.descendants().filter(node => matches(node, selector))
});
vm.runInContext(columnKeys + '\n' + definition('syncRecordTable') + '\n' + definition('syncRecordTables') + '\nsyncRecordTables();', context);

const tables = root.descendants().filter(node => node.tag === 'table' && classes(node).includes('data-table'));
const headings = table => table.querySelector('thead')?.querySelector('tr')?.children || [];
const named = node => node.attrs.id || node.attrs['aria-label'] || node.className;
const role = node => classes(node).find(value => value.startsWith('col-'));

// Static routes and the optional WAN2 header are produced by actual JS. Exercise
// those schemas too, not just the HTML's initial empty tables.
function dynamicTable(name, labels, parentAttrs, rowAttrs = {}) {
  const parent = new Node('section', parentAttrs), table = make('table', 'data-table ' + name);
  const head = make('thead'), header = make('tr'), body = make('tbody'), row = new Node('tr', rowAttrs);
  labels.forEach(label => header.append(make('th', '', label)));
  labels.filter((label, index) => index !== 0 || label !== '序号').forEach(() => row.append(make('td', '', 'value')));
  head.append(header); body.append(row); table.append(head, body); parent.append(table);
  context.dynamicBody = body; vm.runInContext('syncRecordTable(dynamicBody)', context);
  return table;
}
const routesDefinition = definition('renderStaticRoutes');
const routeLabels = vm.runInNewContext(routesDefinition.match(/(\[[^\[\]]*'地址族'[^\[\]]*\])\.forEach\(label/)?.[1] || 'null');
assert(Array.isArray(routeLabels), 'Static-route production header schema was not found.');
const route4 = dynamicTable('route-editor-table', routeLabels, { id: 'view-static-routes' }, { class: 'route-editor-table-row', 'data-family': 'ipv4' });
const route6 = dynamicTable('route-editor-table', routeLabels, { id: 'view-static-routes' }, { class: 'route-editor-table-row', 'data-family': 'ipv6' });
const nat = tables.find(table => classes(table).includes('nat-rule-table'));
assert(nat);
const natLabels = headings(nat).map(node => node.textContent);
natLabels.splice(natLabels.indexOf('WAN 端口'), 0, '进接口');
const nat2 = dynamicTable('nat-rule-table', natLabels, { id: 'view-nat' });
headings(nat2).find(node => node.textContent === '进接口').className += ' nat-inlet-column';
const trafficLabelsSource = definition('trafficHeader').match(/const labels = (\[[\s\S]*?\]);/)?.[1];
assert(trafficLabelsSource, 'Production dynamic traffic header was not found.');
const dynamicTraffic = ['ipv4', 'ipv6'].map(family => {
  const table = dynamicTable('device-traffic-table', vm.runInNewContext(trafficLabelsSource, { family }), { id: 'view-traffic' });
  table.attrs['data-device-traffic-table'] = family; return table;
});
const profiles = [...tables, route4, route6, nat2, ...dynamicTraffic];

function styleOf(node, width, source = css) {
  const result = new Map();
  for (const rule of rulesOf(source)) {
    if (!rule.media.every(query => atWidth(query, width))) continue;
    for (const selector of rule.selectors) {
      if (!matches(node, selector)) continue;
      const weight = (selector.match(/#[\w-]+/g) || []).length * 10000 +
        (selector.match(/\.[\w-]+|\[[^\]]+\]|:(?!:)[\w-]+/g) || []).length * 100 +
        (selector.match(/(?:^|[\s>+~])[a-z][\w-]*/g) || []).length;
      for (const [property, raw] of rule.declarations) {
        const priority = weight + (/!important\s*$/.test(raw) ? 1000000 : 0), value = raw.replace(/\s*!important\s*$/, '');
        const put = (name, text) => { if (!result.has(name) || result.get(name).priority <= priority) result.set(name, { value: text, priority }); };
        put(property, value);
        if (property === 'overflow') { const parts = split(value, ' '); put('overflow-x', parts[0]); put('overflow-y', parts[1] || parts[0]); }
      }
    }
  }
  return Object.fromEntries([...result].map(([key, item]) => [key, item.value]));
}
function resolve(value, variables) {
  assert(value, 'Missing column width.');
  for (let attempt = 0; value.includes('var(') && attempt < 20; attempt++) value = value.replace(/var\((--[\w-]+)(?:,\s*([^()]+))?\)/g, (_, key, fallback) => {
    assert(variables[key] || fallback, `Undefined width variable: ${key}`); return variables[key] || fallback;
  });
  assert(!value.includes('var('), `Unresolved width: ${value}`); return value;
}
function columnWidths(table, width, source = css) {
  const variables = styleOf(table, width, source);
  return headings(table).map(header => {
    assert(role(header) && !/^col-value-/.test(role(header)), `Unmapped semantic column: ${header.textContent}`);
    const value = resolve(styleOf(header, width, source).width, variables);
    assert.match(value, /^\d+(?:\.\d+)?%$/, `${named(table)} / ${header.textContent} must use a percentage, not ${value}`);
    return parseFloat(value);
  });
}
function checkProfile(table, width, source = css) {
  const sizes = columnWidths(table, width, source);
  assert.equal(headings(table)[0].textContent, '序号');
  assert(Math.abs(sizes.reduce((sum, value) => sum + value, 0) - 100) < .001, `${named(table)} columns must total 100%, got ${sizes}`);
  assert(sizes.every(value => value > 0 && value <= 100), 'Every data column needs a positive share.');
  assert(sizes[0] > 0 && sizes[0] <= 6, 'A sequence column must stay compact.');
  assert.equal(styleOf(table, width, source)['table-layout'], 'fixed');
  for (const header of headings(table)) {
    const cell = make('td', role(header), 'value'), row = make('tr'), body = table.querySelector('tbody');
    row.append(cell); body.append(row);
    assert.equal(resolve(styleOf(cell, width, source).width, styleOf(table, width, source)), resolve(styleOf(header, width, source).width, styleOf(table, width, source)), 'Editor/body/header columns must use the same semantic percentage.');
    body.children.pop();
  }
}
function noFixedColumns(source) {
  for (const rule of rulesOf(source)) for (const [property, value] of rule.declarations) {
    if (/^--col-/.test(property)) { assert.match(value, /^\d+(?:\.\d+)?%$/, `Column variable ${property} must be a percentage.`); continue; }
    if (!/^(?:(?:min|max)-)?(?:width|inline-size)$/.test(property)) continue;
    for (const selector of rule.selectors) {
      const subject = tokensOf(selector).at(-1) || '';
      const column = /^(?:th|td|col)(?=[.#[:]|$)|^\.(?:col-[\w-]+|action-column|client-actions-column|client-actions|client-device)(?=[:.#[]|$)/.test(subject);
      const container = /^\.(?:inline-entry-editor|security-row-editor|config-row-actions|arp-row-actions|nat-row-actions|ddns-row-actions|dns-subscription-actions|route-row-actions|lease-row-actions|blacklist-row-actions|client-quick-actions)(?=[:.#[]|$)/.test(subject);
      if (!column && !container) continue;
      assert(!/\d(?:px|r?em|ch|ex|[dls]?v[wh]|cqw)\b/i.test(value), `Fixed column ${selector} { ${property}: ${value} }`);
      if (property === 'width' && column) {
        assert(!/:(?:nth|first|last)(?:-child|-of-type)\b/.test(selector), `Use a stable semantic column, not ${selector}`);
        assert(/%|^var\(/.test(value), `Column widths must be percentages: ${selector} / ${value}`);
      }
    }
  }
}

test('all static and JS-generated record table profiles use semantic percentages totaling 100%', () => {
  assert(tables.length >= 25, 'Discover the real page tables, not a hand-picked subset.');
  noFixedColumns(css);
  for (const table of profiles) for (const width of widths) checkProfile(table, width);
});

test('source schemas keep names second, distinguish hostnames/accounts, and never number detail tables', () => {
  for (const className of ['dns-rule-table', 'dns-override-table', 'dhcp-static-lease-table', 'dhcp-blacklist-table']) {
    const matching = tables.filter(table => classes(table).includes(className));
    assert(matching.length); for (const table of matching) assert.equal(role(headings(table)[1]), 'col-name');
  }
  assert.equal(role(headings(route4)[1]), 'col-name');
  const lease = tables.find(table => classes(table).includes('dhcp-static-lease-table'));
  assert(headings(lease).some(node => role(node) === 'col-hostname'));
  assert.match(admin, /node\('td', 'col-name'\)/); assert.match(admin, /node\('td', 'col-username'\)/);
  for (const table of root.descendants().filter(node => node.tag === 'table' && classes(node).includes('detail-table'))) {
    assert.equal(table.querySelector('.col-sequence'), null);
    const header = table.querySelector('th'), value = table.querySelector('td');
    for (const width of widths) {
      assert.equal(styleOf(header, width).width, '30%'); assert.equal(styleOf(value, width).width, '70%');
      assert.notEqual(styleOf(header, width)['text-align'], 'center');
    }
  }
});

test('address space exceeds short selectors and IPv6 receives a wider share than IPv4', () => {
  const traffic = family => tables.find(table => table.attrs['data-traffic-table'] === family);
  const share = (table, key, width) => columnWidths(table, width)[headings(table).findIndex(node => role(node) === 'col-' + key)];
  for (const width of widths) {
    assert(share(traffic('ipv6'), 'address', width) > share(traffic('ipv4'), 'address', width));
    for (const [table, wide, small] of [[route6, 'target', 'family'], [route6, 'gateway', 'metric'],
      [tables.find(table => classes(table).includes('arp-table')), 'mac', 'interface'],
      [tables.find(table => table.parent?.parent?.attrs.id === 'connection-limits-form') || tables.find(table => headings(table).some(node => role(node) === 'col-tcp-limit')), 'source', 'outlet'],
      [tables.find(table => classes(table).includes('dns-rule-table')), 'domain', 'mode']])
      assert(share(table, wide, width) > share(table, small, width), `${wide} needs a larger share than ${small}.`);
  }
});

function responsiveControls(source = css) {
  const security = new Node('form', { class: 'security-rules', id: 'connection-limits-form' });
  const table = make('table', 'data-table security-rule-table'), body = make('tbody'), row = make('tr', 'security-row-editor inline-entry-editor');
  security.append(table); table.append(body); body.append(row);
  const fieldCell = make('td', 'col-source'), label = make('label'), textarea = make('textarea'); row.append(fieldCell); fieldCell.append(label); label.append(textarea);
  for (const width of widths) {
    const field = styleOf(textarea, width, source);
    assert.equal(field.width, '100%'); assert.equal(field['min-width'], '0'); assert.equal(field['max-width'], '100%'); assert.equal(field.resize, 'none');
    textarea.states.add('focus-visible'); assert.match(styleOf(textarea, width, source).outline, /solid/); textarea.states.clear();
    textarea.attrs.disabled = ''; assert.equal(styleOf(textarea, width, source).cursor, 'not-allowed'); delete textarea.attrs.disabled;
    const actions = make('div', 'client-quick-actions');
    assert.equal(styleOf(actions, width, source)['grid-template-columns'], 'repeat(3,minmax(0,1fr))');
    for (const name of ['table-scroll', 'route-editor-scroll']) assert.equal(styleOf(make('div', name), width, source)['overflow-x'], 'auto');
    for (const tag of ['html', 'body']) for (const property of ['overflow-x', 'overflow-y']) assert(!['hidden', 'clip'].includes(styleOf(make(tag), width, source)[property]), 'Never conceal page overflow globally.');
  }
}
test('inline editors use their percentage cells, retain local scroll/focus/disabled states, and forbid source resizing', () => responsiveControls());

test('every actual HTML table text field and dropdown is constrained to its own cell', () => {
  const fields = tables.flatMap(table => table.descendants().filter(node =>
    ['input', 'select', 'textarea'].includes(node.tag) && !['checkbox', 'radio', 'hidden'].includes(node.attrs.type)));
  assert(fields.length >= 20, 'Exercise the real ARP, subscription, security and UPnP editor controls.');
  for (const field of fields) for (const width of widths) {
    const style = styleOf(field, width);
    assert.equal(style.width, '100%', `${named(field)} must fill, not enlarge, its cell.`);
    assert.equal(style['min-width'], '0', `${named(field)} must not impose an intrinsic column width.`);
    assert(['100%', 'none'].includes(style['max-width']), `${named(field)} must not retain a pixel/character width cap.`);
  }
});

test('contracts detect fixed/clamped/character widths, broken totals and editor regressions', () => {
  for (const regression of [
    '.arp-table .col-address{width:156px}', '.data-table td:first-child{min-width:4ch}',
    '.dns-rule-table th.col-mode{width:clamp(80px,10%,130px)}', '.data-table{--col-name:12rem}',
    '.data-table th:nth-child(2){width:20%}', '.route-row-actions{min-width:154px}',
    '.inline-entry-editor{width:60em}'
  ]) assert.throws(() => noFixedColumns(css + '\n' + regression), assert.AssertionError);
  for (const regression of ['.nat-rule-table{--col-address:50%}', '.nat-rule-table .col-sequence{width:40%}'])
    assert.throws(() => checkProfile(nat, 390, css + '\n' + regression), assert.AssertionError);
  for (const regression of ['.security-rules .security-row-editor textarea{resize:both}',
    '.client-quick-actions{grid-template-columns:84px 74px 88px}', 'body{overflow-x:hidden}'])
    assert.throws(() => responsiveControls(css + '\n' + regression), assert.AssertionError);
  assert.doesNotThrow(() => { noFixedColumns(css + '\n.data-table td{padding-block:6px}'); checkProfile(nat, 390, css + '\n.data-table td{padding-block:6px}'); });
});
