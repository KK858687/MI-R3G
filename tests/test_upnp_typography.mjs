// SPDX-License-Identifier: GPL-2.0-only
// Source/CSS contracts only: no browser, CGI, services or router connection.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const www = new URL('../package/r3g-ui/files/www/', import.meta.url);
const css = readFileSync(new URL('assets/app.css', www), 'utf8');
const html = readFileSync(new URL('index.html', www), 'utf8');

// Read the known selector groups and width queries used by these contracts.
// This is not a CSS engine and makes no computed-style or layout claims.
function splitOutside(source, delimiter = ',') {
  let depth = 0, quote = '', start = 0;
  const parts = [];
  for (let i = 0; i < source.length; i++) {
    const char = source[i];
    if (char === '\\') { i++; continue; }
    if (quote) { if (char === quote) quote = ''; continue; }
    if (char === '"' || char === "'") quote = char;
    else if (char === '(' || char === '[') depth++;
    else if (char === ')' || char === ']') depth--;
    else if (char === delimiter && depth === 0) {
      parts.push(source.slice(start, i).trim()); start = i + 1;
    }
  }
  parts.push(source.slice(start).trim());
  return parts.filter(Boolean);
}

const normalize = selector => selector.replace(/\s*([>+~])\s*/g, '$1').replace(/\s+/g, ' ').trim();
function expandGroups(selector) {
  const start = selector.indexOf(':is(');
  if (start < 0) return [normalize(selector)];
  let depth = 1, end = start + 4;
  for (; end < selector.length && depth; end++) {
    if (selector[end] === '(') depth++;
    if (selector[end] === ')') depth--;
  }
  assert.equal(depth, 0, 'Unclosed :is() selector.');
  return splitOutside(selector.slice(start + 4, end - 1)).flatMap(part =>
    expandGroups(selector.slice(0, start) + part + selector.slice(end)));
}

const ruleCache = new Map();
function rulesOf(source) {
  if (ruleCache.has(source)) return ruleCache.get(source);
  function read(block, media = []) {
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
      if (header.startsWith('@media')) rules.push(...read(body, [...media, header]));
      else if (!header.startsWith('@')) rules.push({
        selectors: splitOutside(header).flatMap(expandGroups), media,
        declarations: splitOutside(body, ';').map(declaration => {
          const colon = declaration.indexOf(':');
          assert(colon > 0, `Invalid declaration: ${declaration}`);
          return [declaration.slice(0, colon).trim(), declaration.slice(colon + 1).trim()];
        })
      });
      cursor = end;
    }
    return rules;
  }
  const rules = read(source.replace(/\/\*[\s\S]*?\*\//g, ''));
  ruleCache.set(source, rules);
  return rules;
}

function atWidth(media, width) {
  if (!/\bwidth\b/.test(media)) return false; // Do not apply forced-colors/reduced-motion rules.
  const maximum = /max-width\s*:\s*([\d.]+)px/.exec(media);
  const minimum = /min-width\s*:\s*([\d.]+)px/.exec(media);
  const range = /([\d.]+)px\s*<=\s*width\s*<=\s*([\d.]+)px/.exec(media);
  return (!maximum || width <= Number(maximum[1])) && (!minimum || width >= Number(minimum[1])) &&
    (!range || (width >= Number(range[1]) && width <= Number(range[2])));
}

function sourceStyle(selectors, width, source = css) {
  const wanted = new Set(selectors.map(normalize)), properties = new Map();
  for (const rule of rulesOf(source)) {
    if (!rule.media.every(media => atWidth(media, width))) continue;
    for (const selector of rule.selectors.filter(value => wanted.has(value))) {
      const specificity = (selector.match(/#[\w-]+/g) || []).length * 10000 +
        (selector.match(/\.[\w-]+|\[[^\]]+\]|:(?!:)[\w-]+/g) || []).length * 100 +
        (selector.match(/(?:^|[\s>+~])(?:[a-z][\w-]*)\b/g) || []).length;
      for (const [property, raw] of rule.declarations) {
        const weight = specificity + (/!important\s*$/.test(raw) ? 1000000 : 0);
        const value = raw.replace(/\s*!important\s*$/, '');
        const put = (name, text) => {
          if (!properties.has(name) || properties.get(name).weight <= weight)
            properties.set(name, { value: text, weight });
        };
        put(property, value);
        if (property === 'font') {
          const inherited = ['inherit', 'unset'].includes(value);
          const size = /(?:^|\s)([\d.]+(?:px|rem|em|%))(?=\s|\/)/.exec(value);
          assert(inherited || size, `Expected an explicit size in font shorthand: ${value}`);
          put('font-size', inherited ? value : size[1]);
          put('font-weight', inherited ? value : /\bbold\b/.test(value) ? '700' : /\b[1-9]00\b/.exec(value)?.[0] || '400');
        }
      }
    }
  }
  return Object.fromEntries([...properties].map(([property, entry]) => [property, entry.value]));
}

const inheritedType = { 'font-size': '16px', 'font-weight': '400', color: 'CanvasText' };
function typography(selectors, width, source, parent = inheritedType) {
  const local = sourceStyle(selectors, width, source);
  const variables = { ...sourceStyle([':root'], width, source), ...parent, ...local };
  const resolve = value => value.replace(/var\((--[\w-]+)\)/g, (_, key) => {
    assert(variables[key], `Undefined CSS variable: ${key}`);
    return resolve(variables[key]);
  });
  const result = { ...parent };
  for (const property of Object.keys(inheritedType)) {
    if (local[property] && !['inherit', 'unset'].includes(local[property])) result[property] = resolve(local[property]);
  }
  result['font-weight'] = ({ normal: '400', bold: '700' })[result['font-weight']] || result['font-weight'];
  return Object.fromEntries(Object.keys(inheritedType).map(property => [property, result[property]]));
}

function sharedTypography(source, width) {
  const root = typography([':root'], width, source);
  const form = typography(['#upnp-settings-form'], width, source, root);
  assert.deepEqual(form, root, 'UPnP must inherit the ordinary form text.');
  const roles = [
    [['.form-row>label', '.form-row>.row-label'], ['.upnp-setting-title']],
    [['.field-help'], ['#upnp-settings-form .field-help', '.upnp-setting .field-help']],
    [['.check-line'], ['.upnp-setting .check-line', '#upnp-settings-form .check-line']],
    [['h2', '.panel-heading h2'], ['#upnp-settings-form .panel-heading h2']],
    [['.read-only'], ['#upnp-settings-form .read-only']],
    [['.notice', '.notice-warning'], ['#upnp-settings-form .notice']],
    [['.tab'], ['.upnp-settings-tabs>.tab']],
    [['.button'], ['#upnp-settings-form .button']],
    [['.button', '.button-small'], ['#upnp-settings-form .button']],
    [['.save-bar p'], ['#upnp-settings-form .save-bar p']],
    [['.data-table td', '.data-table tbody td'], ['#upnp-settings-form .upnp-policy-table td']],
    [['.data-table td', '.data-table tbody td', '.data-table .table-empty'], ['#upnp-settings-form .upnp-policy-table td', '#upnp-settings-form .table-empty']],
    [['input::placeholder'], ['#upnp-settings-form input::placeholder']]
  ];
  for (const [shared, scoped] of roles) assert.deepEqual(
    typography([...shared, ...scoped], width, source, form), typography(shared, width, source, root),
    `${scoped.join(', ')} must use the shared text role at ${width}px.`);
  const control = typography(['input', 'input[type=text]', 'select'], width, source, root);
  for (const selector of ['input:not([type=checkbox])', 'select', 'textarea', '.upnp-ip-range input']) {
    const actual = typography(['input', 'select', `#upnp-settings-form ${selector}`], width, source, form);
    assert.deepEqual(actual, control, `${selector} must not introduce a UPnP-only input font at ${width}px.`);
  }
  assert.equal(typography(['.upnp-week span'], width, source, form)['font-weight'], root['font-weight']);
}

for (const width of [1600, 1366, 900, 701, 700, 430, 390, 320]) {
  test(`UPnP uses the shared text roles at source-contract width ${width}px`, () => sharedTypography(css, width));
}

test('UPnP keeps its responsive grid and generous control hit areas', () => {
  const grid = width => sourceStyle(['.upnp-setting'], width);
  assert.equal(grid(1366).display, 'grid');
  assert(splitOutside(grid(1366)['grid-template-columns'], ' ').length > 1);
  assert.equal(splitOutside(grid(320)['grid-template-columns'], ' ').length, 1);
  assert.equal(sourceStyle(['.upnp-ip-range'], 320).display, 'grid');
  for (const [selectors, minimum] of [
    [['.upnp-setting .check-line'], 32], [['.upnp-week label'], 32],
    [['.upnp-settings-tabs>.tab'], 40], [['#upnp-settings-form .button'], 34],
    [['#upnp-settings-form input:not([type=checkbox])'], 34]
  ]) assert(parseFloat(sourceStyle(selectors, 320)['min-height']) >= minimum, `${selectors} must remain touchable.`);
});

test('weekly selection, keyboard focus and disabled native controls remain distinct', () => {
  const style = selector => sourceStyle([selector], 390);
  assert.notEqual(style('.upnp-week input:checked+span').background, style('.upnp-week span').background);
  assert.match(style('.upnp-week input:focus-visible+span').outline, /\bsolid\b/);
  assert(Number(style('.upnp-week input:disabled+span').opacity) < 1);
  assert.notEqual(style('#upnp-settings-form .upnp-week input:disabled').cursor, 'pointer');
  const disabled = style('#upnp-settings-form input:not([type=checkbox]):disabled');
  assert(disabled.background && disabled.color, 'Disabled inputs retain a visible state.');
  const form = /<form\b(?=[^>]*\bid="upnp-settings-form")[^>]*>[\s\S]*?<\/form>/.exec(html)?.[0];
  assert(form, 'UPnP settings form must exist.');
  for (const id of ['upnp-settings-fields', 'upnp-default-line', 'upnp-restart-time', 'upnp-settings-save'])
    assert.match(form, new RegExp(`<[^>]+\\bid="${id}"[^>]*\\bdisabled(?:\\s|>)`));
  const week = /<div\b(?=[^>]*\bid="upnp-restart-days")[^>]*>([\s\S]*?)<\/div>/.exec(form)?.[1];
  assert(week, 'Weekly schedule must exist.');
  const days = [...week.matchAll(/<input\b[^>]*>/g)].map(match => match[0]);
  assert.equal(days.length, 7);
  for (const day of days) {
    assert.match(day, /\btype="checkbox"/);
    assert.match(day, /\baria-label="[^"]+"/);
    assert.match(day, /\bdisabled(?:\s|>)/);
  }
});

test('typography contracts detect size, color and weight regressions without freezing spacing', () => {
  for (const regression of [
    '#upnp-settings-form{font-size:14px}',
    '#upnp-settings-form .panel-heading h2{font-size:16px}',
    '#upnp-settings-form .field-help{color:#293640}',
    '#upnp-settings-form .field-help{font:14px sans-serif}',
    '.upnp-setting-title{font-weight:600}',
    '@media(max-width:430px){#upnp-settings-form input:not([type=checkbox]){font-size:16px}}'
  ]) assert.throws(() => sharedTypography(css + '\n' + regression, 390), assert.AssertionError);
  assert.doesNotThrow(() => sharedTypography(css + '\n.upnp-setting{gap:14px;padding-block:12px}', 390));
});
