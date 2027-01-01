// SPDX-License-Identifier: GPL-2.0-only
// Source/CSS contracts, not browser geometry. No CGI, services or network access.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const www = new URL('../package/r3g-ui/files/www/', import.meta.url);
const css = readFileSync(new URL('assets/app.css', www), 'utf8');
const html = readFileSync(new URL('index.html', www), 'utf8');
const app = readFileSync(new URL('assets/app.js', www), 'utf8');

function split(source, separator = ',') {
  const parts = [];
  let start = 0, depth = 0, quote = '';
  for (let i = 0; i < source.length; i++) {
    const char = source[i];
    if (char === '\\') { i++; continue; }
    if (quote) { if (char === quote) quote = ''; continue; }
    if (char === '"' || char === "'") quote = char;
    else if (char === '(' || char === '[') depth++;
    else if (char === ')' || char === ']') depth--;
    else if (char === separator && !depth) { parts.push(source.slice(start, i).trim()); start = i + 1; }
  }
  parts.push(source.slice(start).trim());
  return parts.filter(Boolean);
}

const normalize = value => value.replace(/\s*([>+~])\s*/g, '$1').replace(/\s+/g, ' ').trim();
function expand(selector) {
  const start = selector.indexOf(':is(');
  if (start < 0) return [normalize(selector)];
  let depth = 1, end = start + 4;
  for (; end < selector.length && depth; end++) {
    if (selector[end] === '(') depth++;
    if (selector[end] === ')') depth--;
  }
  assert.equal(depth, 0, 'Unclosed selector group.');
  return split(selector.slice(start + 4, end - 1)).flatMap(part => expand(selector.slice(0, start) + part + selector.slice(end)));
}

const cache = new Map();
function rulesOf(source) {
  if (cache.has(source)) return cache.get(source);
  function parse(block, queries = []) {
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
      if (header.startsWith('@media')) rules.push(...parse(body, [...queries, header]));
      else if (!header.startsWith('@')) rules.push({
        selectors: split(header).flatMap(expand), queries,
        declarations: split(body, ';').map(value => {
          const colon = value.indexOf(':');
          assert(colon > 0, `Malformed declaration: ${value}`);
          return [value.slice(0, colon).trim(), value.slice(colon + 1).trim()];
        })
      });
      cursor = end;
    }
    return rules;
  }
  const rules = parse(source.replace(/\/\*[\s\S]*?\*\//g, ''));
  cache.set(source, rules);
  return rules;
}

function atWidth(query, width) {
  if (!/\bwidth\b/.test(query)) return false;
  const max = /max-width\s*:\s*([\d.]+)px/.exec(query);
  const min = /min-width\s*:\s*([\d.]+)px/.exec(query);
  const range = /([\d.]+)px\s*<=\s*width\s*<=\s*([\d.]+)px/.exec(query);
  return (!max || width <= +max[1]) && (!min || width >= +min[1]) &&
    (!range || (+range[1] <= width && width <= +range[2]));
}

// Match only the explicit selector forms below, with relevant shorthand expansion.
// This intentionally does not implement a general DOM or CSS rendering engine.
function sourceStyle(selectors, width, source = css) {
  const wanted = new Set(selectors.map(normalize)), properties = new Map();
  for (const rule of rulesOf(source)) {
    if (!rule.queries.every(query => atWidth(query, width))) continue;
    for (const selector of rule.selectors.filter(value => wanted.has(value))) {
      const specificity = (selector.match(/#[\w-]+/g) || []).length * 10000 +
        (selector.match(/\.[\w-]+|\[[^\]]+\]|:(?!:)[\w-]+/g) || []).length * 100 +
        (selector.match(/(?:^|[\s>+~])[a-z][\w-]*/g) || []).length;
      for (const [property, raw] of rule.declarations) {
        const weight = specificity + (/!important\s*$/.test(raw) ? 1000000 : 0);
        const value = raw.replace(/\s*!important\s*$/, '');
        const put = (name, text) => {
          if (!properties.has(name) || properties.get(name).weight <= weight)
            properties.set(name, { value: text, weight });
        };
        put(property, value);
        const parts = split(value, ' ');
        if (property === 'overflow') {
          put('overflow-x', parts[0]); put('overflow-y', parts[1] || parts[0]);
        } else if (['margin', 'padding'].includes(property)) {
          [parts[0], parts[1] || parts[0], parts[2] || parts[0], parts[3] || parts[1] || parts[0]]
            .forEach((part, index) => put(`${property}-${['top', 'right', 'bottom', 'left'][index]}`, part));
        } else if (/^(?:margin|padding)-block$/.test(property)) {
          put(property.replace('block', 'top'), parts[0]); put(property.replace('block', 'bottom'), parts[1] || parts[0]);
        } else if (property === 'flex' && /^[\d.]/.test(value)) {
          put('flex-grow', parts[0]); put('flex-shrink', parts[1] || '1');
        }
      }
    }
  }
  return Object.fromEntries([...properties].map(([key, entry]) => [key, entry.value]));
}

function node(tag, attrs = {}, parent = null) { return { tag, attrs, parent }; }
function htmlNodes(source) {
  const nodes = [], stack = [], voids = new Set('area base br col embed hr img input link meta param source track wbr'.split(' '));
  for (const match of source.replace(/<!--[\s\S]*?-->/g, '').matchAll(/<(\/?)([a-z][\w-]*)\b((?:"[^"]*"|'[^']*'|[^'">])*)>/gi)) {
    const tag = match[2].toLowerCase();
    if (match[1]) {
      const index = stack.findLastIndex(entry => entry.tag === tag);
      if (index >= 0) stack.length = index;
      continue;
    }
    const attrs = {};
    for (const value of match[3].matchAll(/([^\s=/'">]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s'"=<>`]+)))?/g))
      attrs[value[1]] = value[2] ?? value[3] ?? value[4] ?? '';
    const current = node(tag, attrs, stack.at(-1));
    nodes.push(current);
    if (!voids.has(tag)) stack.push(current);
  }
  return nodes;
}

const classes = current => (current.attrs.class || '').split(/\s+/).filter(Boolean);
const atoms = current => [current.tag, ...classes(current).map(name => '.' + name),
  ...(current.attrs.id ? ['#' + current.attrs.id] : []),
  ...(current.attrs.role ? [`[role=${current.attrs.role}]`] : [])];
function selectorsFor(current, state = '') {
  const subjects = atoms(current).map(value => value + state), selectors = ['*', ...subjects];
  for (let parent = current.parent; parent; parent = parent.parent) for (const ancestor of atoms(parent)) {
    for (const subject of subjects) {
      selectors.push(`${ancestor} ${subject}`);
      if (parent === current.parent) {
        selectors.push(`${ancestor}>${subject}`);
        for (let scope = parent.parent; scope; scope = scope.parent) for (const prefix of atoms(scope))
          selectors.push(`${prefix} ${ancestor}>${subject}`);
      }
    }
  }
  return selectors;
}

const nodes = htmlNodes(html);
const tablists = nodes.filter(current => current.attrs.role === 'tablist');
const dynamicTabs = [...app.matchAll(/element\(\s*'([\w-]+)',\s*'([^']*\btabs\b[^']*)'\s*\)/g)]
  .map(match => node(match[1], { class: match[2], role: 'tablist' }));
const describe = current => current.attrs.id || current.attrs['aria-label'] || current.attrs.class;

function checkTablist(current, width, source = css) {
  const style = sourceStyle(selectorsFor(current), width, source);
  assert.equal(style.display, 'flex');
  assert.equal(style['overflow-x'], 'auto', 'Needed horizontal scrolling must remain available.');
  assert.equal(style['overflow-y'], 'hidden', 'A horizontal tab strip must not create a vertical scrollbar.');
  assert.equal(style['flex-wrap'], 'nowrap');
  assert.equal(style['box-sizing'], 'border-box');
  assert(['auto', undefined].includes(style.height), 'Tab strips must grow with text and native horizontal scrollbars.');
  assert(!style['max-height'] || style['max-height'] === 'none', 'Do not clip a tab strip to a fixed maximum height.');
  const children = nodes.filter(child => child.parent === current && child.attrs.role === 'tab');
  if (!children.length) children.push(node('button', { class: 'tab', role: 'tab' }, current));
  for (const tab of children) {
    const button = sourceStyle(selectorsFor(tab), width, source);
    for (const side of ['top', 'bottom']) assert(parseFloat(button[`margin-${side}`] || '0') >= 0, `Negative ${side} tab margins overrun the strip.`);
    assert.equal(button['flex-shrink'], '0');
    assert.equal(button['white-space'], 'nowrap');
    assert(Number(button['line-height']) >= 1.2, 'Use a predictable, readable line box.');
    const focus = sourceStyle([...selectorsFor(tab), ...selectorsFor(tab, ':focus-visible')], width, source);
    const outline = parseFloat(focus['outline-width'] || focus.outline);
    const offset = parseFloat(focus['outline-offset'] || '0');
    const top = parseFloat(style['padding-top'] || '0'), bottom = parseFloat(style['padding-bottom'] || '0');
    assert(outline > 0, 'Keyboard focus must retain a visible ring.');
    assert(Math.max(0, outline + offset) <= Math.min(top, bottom), 'Focus must fit inside the clipped cross axis.');
  }
}

test('discover all static and dynamically created page tab strips', () => {
  assert(tablists.length > 0 && dynamicTabs.length > 0);
  for (const current of tablists) assert(classes(current).includes('tabs'), `${describe(current)} must share the tab strip contract.`);
  for (const view of ['network', 'ipv6', 'dhcp', 'dhcp-blacklist', 'nat', 'connection-limits', 'vpn-frp', 'dns'])
    assert(tablists.some(current => {
      for (let ancestor = current; ancestor; ancestor = ancestor.parent) if (ancestor.attrs.id === 'view-' + view) return true;
      return false;
    }), `Expected a tab strip in ${view}.`);
  assert(dynamicTabs.some(current => classes(current).includes('wifi-band-tabs')), 'Generated Wi-Fi/radio tabs must be included.');
});

for (const current of [...tablists, ...dynamicTabs]) {
  test(`tab strip preserves one-axis scrolling and focus: ${describe(current)}`, () => {
    for (const width of [1600, 1366, 900, 701, 700, 430, 390, 320]) checkTablist(current, width);
  });
}

test('table/group scroll regions and document scrolling are not suppressed', () => {
  for (const width of [1366, 390, 320]) {
    for (const selector of ['.table-scroll', '.route-editor-scroll'])
      assert.equal(sourceStyle(['*', selector], width)['overflow-x'], 'auto');
    for (const tag of ['html', 'body']) {
      const style = sourceStyle(['*', tag], width);
      for (const axis of ['overflow-x', 'overflow-y']) assert(!['hidden', 'clip'].includes(style[axis]), `${tag} must not conceal overflow globally.`);
    }
  }
});

test('inline security editors constrain fields, preserve native switches and expose invalid/focus states', () => {
  for (const field of ['input:not([type=checkbox])', 'textarea', 'select']) {
    const selector = `.security-rules .security-row-editor ${field}`;
    const style = sourceStyle(['*', selector], 390);
    assert.equal(style.width, '100%'); assert.equal(style['min-width'], '0'); assert.equal(style['max-width'], '100%');
    assert(parseFloat(style['min-height']) >= 32);
  }
  const actions = sourceStyle(['.config-row-actions', '.security-rules .security-row-editor .config-row-actions'], 390);
  assert.equal(actions['flex-wrap'], 'nowrap');
  const invalid = sourceStyle(['.security-rules .security-row-editor textarea[aria-invalid=true]'], 390);
  assert(invalid['border-color']);
  const focus = sourceStyle(['.security-rules .security-row-editor textarea:focus-visible'], 390);
  assert(parseFloat(focus['outline-offset']) < 0);
  const sharedSwitch = ['*', 'input', 'input[type=checkbox]', 'input[type=checkbox][role=switch]'];
  const scopedSwitch = sourceStyle([...sharedSwitch, '.security-rules .security-row-editor input'], 390);
  for (const property of ['width', 'height', 'appearance'])
    assert.equal(scopedSwitch[property], sourceStyle(sharedSwitch, 390)[property], 'Text-field sizing must not stretch the switch.');
  for (const id of ['connection-limits-tcp-limit', 'connection-limits-udp-limit']) {
    const field = nodes.find(current => current.attrs.id === id);
    assert.equal(field?.attrs.type, 'text'); assert.equal(field.attrs.inputmode, 'numeric');
  }
  assert.match(app, /function appendConnectionLimits\([\s\S]*?makeInput\('',\s*'text'/);
});

test('maintenance file and account datetime controls fit their cells without hiding table scrollbars', () => {
  for (const selector of ['input[type=datetime-local]', '.field-control>input[type=file]']) {
    const style = sourceStyle(['*', selector], 390);
    assert.equal(style.width, '100%'); assert.equal(style['max-width'], '100%');
    assert.equal(style['box-sizing'], 'border-box');
    assert(parseFloat(style['min-height']) >= 32);
  }
  const table = sourceStyle(['.route-editor-table', '#view-vpn-accounts .route-editor-table'], 390);
  assert(parseFloat(table['min-width']) > 390, 'Account dates/passwords retain a useful horizontally scrollable table.');
  assert.equal(sourceStyle(['.config-row-actions', '#vpn-accounts-body .config-row-actions'], 390)['flex-wrap'], 'wrap');
});

test('contracts reject clipped/vertical tabs, negative margins and clipped focus but permit spacing changes', () => {
  const network = tablists.find(current => classes(current).includes('network-tabs'));
  for (const regression of [
    '#view-network .network-tabs{overflow-y:auto}',
    '#view-network .network-tabs{overflow:hidden}',
    '#view-network .network-tabs{height:20px}',
    '#view-network .network-tabs>.tab{margin-bottom:-1px}',
    '#view-network .network-tabs>.tab:focus-visible{outline-offset:3px}'
  ]) assert.throws(() => checkTablist(network, 390, css + '\n' + regression), assert.AssertionError);
  assert.doesNotThrow(() => checkTablist(network, 390, css + '\n.tabs{padding-inline:6px}'));
});
