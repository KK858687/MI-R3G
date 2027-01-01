// SPDX-License-Identifier: GPL-2.0-only
// Static HTML/CSS contracts for the two real security editor rows. Authored
// selectors are checked against label-nested controls, not browser geometry.
// No application startup, browser, network, CGI, service or device is run.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const www = new URL('../package/r3g-ui/files/www/', import.meta.url);
const html = readFileSync(new URL('index.html', www), 'utf8');
const css = readFileSync(new URL('assets/app.css', www), 'utf8');
const app = readFileSync(new URL('assets/app.js', www), 'utf8');
const widths = [320, 390, 1366, 1920]; // Width-query source checks, not rendered viewports.
const profiles = [
  { key: 'connection-limits', headings: ['序号', '名称', '源地址', '分组', 'TCP上限', 'UDP上限', '出口', '生效时间', '操作'],
    fields: ['name', 'addresses', 'group', 'tcp-limit', 'udp-limit', 'outlet', 'time-group', 'enabled'] },
  { key: 'mac-access', headings: ['序号', '名称', '终端名称', 'MAC 地址', 'MAC 分组', '出口', '生效时间', '操作'],
    fields: ['name', 'terminal', 'mac', 'group', 'outlet', 'time-group', 'enabled'] }
];

const elements = node => node.children.filter(child => child.tag !== '#text');
const descendants = node => elements(node).flatMap(child => [child, ...descendants(child)]);
const classes = node => (node.attrs.class || '').split(/\s+/).filter(Boolean);
const text = node => node.tag === '#text' ? node.value : node.children.map(text).join('');
const visibleText = node => Object.hasOwn(node.attrs, 'hidden') ? '' :
  node.tag === '#text' ? node.value : node.children.map(visibleText).join('');
const closest = (node, tag) => !node ? null : node.tag === tag ? node : closest(node.parent, tag);
const decode = value => value.replace(/&(?:amp|lt|gt|quot|apos|#39|#x[\da-f]+|#\d+);/gi, entity => {
  const named = { '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&apos;': "'", '&#39;': "'" };
  if (Object.hasOwn(named, entity)) return named[entity];
  return String.fromCodePoint(entity[2].toLowerCase() === 'x' ? parseInt(entity.slice(3), 16) : parseInt(entity.slice(2), 10));
});

function parseSecurityHtml() {
  const source = profiles.map(({ key }) => {
    const section = html.match(new RegExp(`<section\\b[^>]*\\bid="view-${key}"[^>]*>[\\s\\S]*?</section>`))?.[0];
    assert(section, `Missing security page ${key}.`); return section;
  }).join('\n');
  const root = { tag: '#root', attrs: {}, children: [], parent: null }, stack = [root];
  const voids = new Set(['input', 'br', 'hr']);
  let previous = 0;
  for (const token of source.matchAll(/<!--[\s\S]*?-->|<(\/?)([a-z][\w-]*)\b((?:"[^"]*"|'[^']*'|[^'">])*)>/gi)) {
    const value = source.slice(previous, token.index); previous = token.index + token[0].length;
    if (value) stack.at(-1).children.push({ tag: '#text', attrs: {}, value: decode(value) });
    if (token[0].startsWith('<!--')) continue;
    const tag = token[2].toLowerCase();
    if (token[1]) { assert.equal(stack.at(-1).tag, tag, 'Security HTML must remain properly nested.'); stack.pop(); continue; }
    const node = { tag, attrs: {}, children: [], parent: stack.at(-1) };
    for (const attr of token[3].matchAll(/([^\s=/'">]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s'"=<>`]+)))?/g))
      node.attrs[attr[1]] = decode(attr[2] ?? attr[3] ?? attr[4] ?? '');
    node.parent.children.push(node);
    if (!voids.has(tag)) stack.push(node);
  }
  assert.equal(stack.length, 1, 'Security sections must close all their elements.');
  return root;
}
const root = parseSecurityHtml();
const byId = id => {
  const found = descendants(root).filter(node => node.attrs.id === id);
  assert.equal(found.length, 1, `Exactly one original control ID ${id} is required.`); return found[0];
};

// Deliberately limited source-selector reader: descendant/child selectors,
// :is(), :not(), attributes and basic control states used by these rules.
// Unsupported selectors do not match; no DOM, UA stylesheet or layout is emulated.
function split(source, separator = ',') {
  const parts = []; let start = 0, depth = 0, quote = '';
  for (let index = 0; index < source.length; index++) {
    const char = source[index];
    if (char === '\\') { index++; continue; }
    if (quote) { if (char === quote) quote = ''; continue; }
    if (char === '"' || char === "'") quote = char;
    else if (char === '(' || char === '[') depth++;
    else if (char === ')' || char === ']') depth--;
    else if (char === separator && !depth) { parts.push(source.slice(start, index).trim()); start = index + 1; }
  }
  parts.push(source.slice(start).trim()); return parts.filter(Boolean);
}
function expandIs(selector) {
  const start = selector.indexOf(':is(');
  if (start < 0) return [selector];
  let depth = 1, end = start + 4;
  for (; end < selector.length && depth; end++) { if (selector[end] === '(') depth++; if (selector[end] === ')') depth--; }
  assert.equal(depth, 0, 'Balanced :is() is required.');
  return split(selector.slice(start + 4, end - 1)).flatMap(part => expandIs(selector.slice(0, start) + part + selector.slice(end)));
}
function selectorTokens(selector) {
  const result = []; let part = '', depth = 0, quote = '';
  const flush = () => { if (part.trim()) result.push(part.trim()); part = ''; };
  for (const char of selector) {
    if (quote) { part += char; if (char === quote) quote = ''; continue; }
    if (char === '"' || char === "'") { quote = char; part += char; }
    else if (char === '(' || char === '[') { depth++; part += char; }
    else if (char === ')' || char === ']') { depth--; part += char; }
    else if (!depth && char === '>') { flush(); if (result.at(-1) === ' ') result.pop(); result.push('>'); }
    else if (!depth && /\s/.test(char)) { flush(); if (result.length && ![' ', '>'].includes(result.at(-1))) result.push(' '); }
    else part += char;
  }
  flush(); if (result.at(-1) === ' ') result.pop(); return result;
}
function compoundMatches(node, selector) {
  if (!node) return false;
  let rest = selector, match;
  if ((match = /^(\*|[a-z][\w-]*)/i.exec(rest))) {
    if (match[1] !== '*' && node.tag !== match[1].toLowerCase()) return false;
    rest = rest.slice(match[0].length);
  }
  while (rest) {
    if ((match = /^([.#])([\w-]+)/.exec(rest))) {
      if (match[1] === '.' ? !classes(node).includes(match[2]) : node.attrs.id !== match[2]) return false;
    } else if ((match = /^\[([\w-]+)(?:([*^$]?=)["']?([^\]"']*)["']?)?\]/.exec(rest))) {
      const value = node.attrs[match[1]];
      if (value === undefined || match[2] === '=' && value !== match[3] || match[2] === '*=' && !value.includes(match[3]) ||
        match[2] === '^=' && !value.startsWith(match[3]) || match[2] === '$=' && !value.endsWith(match[3])) return false;
    } else if (rest.startsWith(':not(')) {
      let depth = 1, end = 5;
      for (; end < rest.length && depth; end++) { if (rest[end] === '(') depth++; if (rest[end] === ')') depth--; }
      if (matches(node, rest.slice(5, end - 1))) return false;
      rest = rest.slice(end); continue;
    } else if ((match = /^:(first-child|last-child|disabled|enabled|checked|focus-visible|focus|hover)\b/.exec(rest))) {
      const state = match[1], siblings = node.parent ? elements(node.parent) : [];
      if (state === 'first-child' && siblings[0] !== node || state === 'last-child' && siblings.at(-1) !== node) return false;
      if (state === 'disabled' && !Object.hasOwn(node.attrs, 'disabled') || state === 'enabled' && Object.hasOwn(node.attrs, 'disabled')) return false;
      if (['checked', 'focus-visible', 'focus', 'hover'].includes(state) && !node.states?.has(state)) return false;
    } else return false;
    rest = rest.slice(match[0].length);
  }
  return true;
}
function matches(node, selector) {
  return split(selector).flatMap(expandIs).some(part => {
    const tokens = selectorTokens(part);
    const walk = (current, index) => {
      if (!compoundMatches(current, tokens[index])) return false;
      if (!index) return true;
      if (tokens[index - 1] === '>') return walk(current.parent, index - 2);
      if (tokens[index - 1] !== ' ') return false;
      for (let parent = current.parent; parent; parent = parent.parent) if (walk(parent, index - 2)) return true;
      return false;
    };
    return tokens.length > 0 && walk(node, tokens.length - 1);
  });
}
function parseCss(source, media = []) {
  const rules = []; let cursor = 0;
  while (cursor < source.length) {
    const opening = source.indexOf('{', cursor); if (opening < 0) break;
    const header = source.slice(cursor, opening).trim(); let depth = 1, end = opening + 1;
    for (; end < source.length && depth; end++) { if (source[end] === '{') depth++; if (source[end] === '}') depth--; }
    assert.equal(depth, 0, 'Balanced CSS rule blocks are required.');
    const body = source.slice(opening + 1, end - 1);
    if (header.startsWith('@media')) rules.push(...parseCss(body, [...media, header]));
    else if (!header.startsWith('@')) for (const selector of split(header)) rules.push({
      selector, media, declarations: split(body, ';').map(item => {
        const colon = item.indexOf(':'); assert(colon > 0, `Invalid declaration: ${item}`);
        return [item.slice(0, colon).trim(), item.slice(colon + 1).trim()];
      })
    });
    cursor = end;
  }
  return rules;
}
const rules = parseCss(css.replace(/\/\*[\s\S]*?\*\//g, ''));
function atWidth(query, width) {
  if (!/\bwidth\b/.test(query)) return false; // Do not pretend to exercise forced-colors, motion, etc.
  const max = /max-width\s*:\s*([\d.]+)px/.exec(query), min = /min-width\s*:\s*([\d.]+)px/.exec(query);
  return (!max || width <= +max[1]) && (!min || width >= +min[1]);
}
function specificity(selector) {
  // :is()/:not() contribute their most specific argument, not a pseudo-class.
  let value = 0, source = selector;
  for (let start; (start = source.search(/:(?:is|not)\(/)) >= 0;) {
    const opening = source.indexOf('(', start); let depth = 1, end = opening + 1;
    for (; end < source.length && depth; end++) { if (source[end] === '(') depth++; if (source[end] === ')') depth--; }
    value += Math.max(...split(source.slice(opening + 1, end - 1)).map(specificity));
    source = source.slice(0, start) + source.slice(end);
  }
  return value + (source.match(/#[\w-]+/g) || []).length * 10000 +
    (source.match(/\.[\w-]+|\[[^\]]+\]|:(?!:)[\w-]+/g) || []).length * 100 +
    (source.match(/(?:^|[\s>+~])[a-z][\w-]*/g) || []).length;
}
function authoredStyle(node, width) {
  const result = new Map();
  for (const rule of rules) {
    if (!rule.media.every(query => atWidth(query, width)) || !matches(node, rule.selector)) continue;
    for (const [property, raw] of rule.declarations) {
      const value = raw.replace(/\s*!important\s*$/, ''), priority = specificity(rule.selector) + (/!important\s*$/.test(raw) ? 1000000 : 0);
      const put = (key, item) => { if (!result.has(key) || result.get(key).priority <= priority) result.set(key, { value: item, priority, selector: rule.selector }); };
      put(property, value);
      if (property === 'margin') { const values = value.split(/\s+/); put('margin-top', values[0]); }
      if (property === 'margin-block') { const values = value.split(/\s+/); put('margin-top', values[0]); }
      if (property === 'margin-block-start') put('margin-top', value);
      if (property === 'flex-flow') {
        const values = value.split(/\s+/); put('flex-direction', values.find(item => /^(?:row|column)(?:-reverse)?$/.test(item)) || 'row');
        put('flex-wrap', values.find(item => /^(?:nowrap|wrap|wrap-reverse)$/.test(item)) || 'nowrap');
      }
    }
  }
  return result;
}
const valueOf = (style, property) => style.get(property)?.value;
const locallyScoped = selector => /\.security-row-editor\b|#(?:connection-limits|mac-access)-editor\b/.test(selector);
const fieldsOf = row => descendants(row).filter(node => ['input', 'textarea', 'select'].includes(node.tag));

for (const { key, headings, fields } of profiles) {
  test(`${key}: original ${headings.length}-column editor, labels, IDs and actions are preserved`, () => {
    const row = byId(`${key}-editor`), storage = byId(`${key}-editor-storage`), table = closest(row, 'table');
    assert.equal(row.tag, 'tr'); assert.equal(row.parent, storage); assert.equal(storage.tag, 'tbody');
    assert(Object.hasOwn(storage.attrs, 'hidden')); assert(Object.hasOwn(row.attrs, 'hidden'));
    assert.equal(elements(row).length, headings.length); assert(elements(row).every(node => node.tag === 'td'));
    assert.deepEqual(descendants(table).filter(node => node.tag === 'th').map(node => text(node).trim()), headings);
    assert.deepEqual(fieldsOf(row).map(node => node.attrs.id), fields.map(field => `${key}-${field}`));
    for (const field of fieldsOf(row)) {
      assert.equal(field.parent.tag, 'label', `${field.attrs.id} retains its label wrapper.`);
      for (const id of (field.attrs['aria-describedby'] || '').split(/\s+/).filter(Boolean)) byId(id);
    }
    for (const [action, label] of [['stage', '加入列表'], ['cancel', '取消']]) {
      const button = byId(`${key}-${action}`); assert.equal(closest(button, 'tr'), row);
      assert.equal(button.tag, 'button'); assert.equal(button.attrs.type, 'button'); assert.equal(text(button).trim(), label);
      assert(classes(button).includes('table-action-button'));
    }
    assert(classes(byId(`${key}-stage`)).includes('table-edit-toggle'));
  });

  test(`${key}: the label-wrapped switch has its accessible name without visible enable text`, () => {
    const control = byId(`${key}-enabled`), label = control.parent;
    assert.equal(control.tag, 'input'); assert.equal(control.attrs.type, 'checkbox'); assert.equal(control.attrs.role, 'switch');
    assert.equal(control.attrs['aria-label'], '启用规则', 'Removing visible text must retain the accessible switch name.');
    assert.equal(label.tag, 'label'); assert(classes(label).includes('check-line'));
    assert.equal(visibleText(label).trim(), '', 'Do not retain visible 启用规则 beside the switch.');
    assert.equal(visibleText(elements(byId(`${key}-editor`)).at(-1)).replace(/\s+/g, ''), '加入列表取消');
    for (const node of [control, label]) { assert(!Object.hasOwn(node.attrs, 'hidden')); assert.notEqual(node.attrs['aria-hidden'], 'true'); }
  });

  test(`${key}: switch, stage and cancel share one direct action group in the last cell`, () => {
    const row = byId(`${key}-editor`), cell = elements(row).at(-1), group = byId(`${key}-stage`).parent;
    assert(classes(cell).includes('security-editor-actions'), 'The actions need their dedicated cell scope.');
    assert.equal(group.tag, 'div'); assert(classes(group).includes('config-row-actions')); assert.equal(group.parent, cell);
    assert.deepEqual(elements(cell), [group], 'Do not separate the switch label from the buttons.');
    assert.deepEqual(elements(group), [byId(`${key}-enabled`).parent, byId(`${key}-stage`), byId(`${key}-cancel`)]);
    assert.equal(text(group).replace(/\s+/g, ''), '加入列表取消', 'No br or extra visible action label is needed.');
  });

  test(`${key}: authored action CSS stays centered and nowrap without a top-margin offset`, () => {
    const group = byId(`${key}-stage`).parent, label = byId(`${key}-enabled`).parent;
    for (const width of widths) {
      const style = authoredStyle(group, width), prefix = `${key}, source width ${width}`;
      assert(['flex', 'inline-flex'].includes(valueOf(style, 'display')), prefix);
      assert.equal(valueOf(style, 'flex-wrap'), 'nowrap', `${prefix}: later shared table CSS must not restore wrapping.`);
      assert.equal(valueOf(style, 'flex-direction') || 'row', 'row', prefix);
      assert.equal(valueOf(style, 'align-items'), 'center', prefix); assert.equal(valueOf(style, 'justify-content'), 'center', prefix);
      assert.equal(valueOf(style, 'white-space'), 'nowrap', prefix);
      assert.match(valueOf(style, 'margin-top') || '0', /^0(?:px|rem|em)?$/, `${prefix}: no old six-pixel top margin.`);
      assert.match(valueOf(authoredStyle(label, width), 'margin-top') || '0', /^0(?:px|rem|em)?$/, prefix);
    }
  });

  test(`${key}: label-nested input, textarea and select text has a local center declaration`, () => {
    const fields = fieldsOf(byId(`${key}-editor`)).filter(node => node.attrs.type !== 'checkbox');
    assert(fields.length >= 6, 'Exercise all of the original real text controls.');
    for (const field of fields) for (const width of widths) {
      const entry = authoredStyle(field, width).get('text-align');
      assert.equal(entry?.value, 'center', `${field.attrs.id}: td>input/select/textarea misses label-nested controls (${width}).`);
      assert(locallyScoped(entry.selector), `${field.attrs.id}: keep the alignment fix local to the security editors.`);
    }
  });

  test(`${key}: label-nested select selected text has an explicit local text-align-last center`, () => {
    const selects = fieldsOf(byId(`${key}-editor`)).filter(node => node.tag === 'select');
    assert.equal(selects.length, 3);
    for (const select of selects) for (const width of widths) {
      const entry = authoredStyle(select, width).get('text-align-last');
      assert.equal(entry?.value, 'center', `${select.attrs.id}: selected text, including 全天, must be centered (${width}).`);
      assert(locallyScoped(entry.selector), `${select.attrs.id}: do not change unrelated settings dropdowns.`);
    }
  });
}

test('source addresses remain non-resizable and protocol limits remain spinner-free text controls', () => {
  const addresses = byId('connection-limits-addresses'); assert.equal(addresses.tag, 'textarea'); assert.equal(addresses.attrs.rows, '1');
  for (const width of widths) assert.equal(valueOf(authoredStyle(addresses, width), 'resize'), 'none');
  for (const protocol of ['tcp', 'udp']) {
    const input = byId(`connection-limits-${protocol}-limit`);
    assert.equal(input.attrs.type, 'text'); assert.equal(input.attrs.inputmode, 'numeric'); assert.equal(input.attrs.pattern, '[0-9]+');
    assert(Object.hasOwn(input.attrs, 'required'));
  }
  const appendLimits = app.match(/^  function appendConnectionLimits\([^]*?^  \}/m)?.[0]; assert(appendLimits);
  assert.match(appendLimits, /makeInput\('',\s*'text',\s*rule\[field\]\)/);
  assert.match(appendLimits, /input\.inputMode\s*=\s*'numeric'/); assert.match(appendLimits, /input\.pattern\s*=\s*'\[0-9\]\+'/);
  assert.doesNotMatch(appendLimits, /makeInput\([^\n]*'number'/);
});

test('the actual IPv4 source placeholder and all-day schedule options remain intact', () => {
  const updateSource = app.match(/^  function updateSecuritySource\([^]*?^  \}/m)?.[0]; assert(updateSource);
  assert.match(updateSource, /addresses\.placeholder\s*=\s*\{[^}]*ipv4:\s*'192\.168\.1\.1\/24'[^}]*\}\[type\]/);
  for (const { key } of profiles) {
    const option = elements(byId(`${key}-time-group`))[0];
    assert.equal(option.tag, 'option'); assert.equal(option.attrs.value, ''); assert.equal(text(option), '全天');
  }
});
