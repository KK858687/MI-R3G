// SPDX-License-Identifier: GPL-2.0-only
// Node built-ins only. Never boot the browser app or contact the CGI/router.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const PACKAGE = path.join(ROOT, 'package/r3g-ui');
const WWW = path.join(PACKAGE, 'files/www');
const read = name => fs.readFileSync(name, 'utf8');
const html = read(path.join(WWW, 'index.html'));
const js = read(path.join(WWW, 'assets/app.js'));
const css = read(path.join(WWW, 'assets/app.css'));
const makefile = read(path.join(PACKAGE, 'Makefile'));
const backend = read(path.join(PACKAGE, 'src/main.c'));
const config = read(path.join(PACKAGE, 'src/config.c'));
const CONFIG_ACTIONS = ['network', 'wifi', 'dhcp', 'firewall', 'system', 'vlan', 'ipv6', 'routes', 'dns', 'ddns'];
const FEATURE_ACTIONS = ['vlan', 'ipv6', 'routes'];
const CONFIG_FORMS = CONFIG_ACTIONS.filter(action => action !== 'routes').map(action => [action + '-form', action])
  .concat([['routes-form', 'routes'], ['dhcp-static-form', 'dhcp'], ['dhcp-blacklist-form', 'dhcp'], ['dhcp-clients-form', 'dhcp']]);
const DIRECT_ACTIONS = ['session', 'login', 'setup', 'logout', 'status', 'logs',
  'password', 'reboot'];
const LEGACY_BACKEND_ACTIONS = ['apply.status', 'apply.confirm', 'apply.revert'];

// This is a focused tag/attribute reader, not a general HTML parser. It handles
// quoting and comments, so checks do not depend on indentation or attribute order.
function tagsOf(source) {
  const tags = [];
  const withoutComments = source.replace(/<!--[\s\S]*?-->/g, '');
  const pattern = /<([a-z][\w:-]*)\b((?:"[^"]*"|'[^']*'|[^'">])*)>/gi;
  for (const match of withoutComments.matchAll(pattern)) {
    const attrs = new Map();
    const attributes = /([^\s=/'">]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s'"=<>`]+)))?/g;
    for (const attribute of match[2].matchAll(attributes)) {
      const name = attribute[1].toLowerCase();
      assert(!attrs.has(name), `Duplicate attribute ${name} on <${match[1]}>`);
      attrs.set(name, attribute[2] ?? attribute[3] ?? attribute[4] ?? '');
    }
    tags.push({ name: match[1].toLowerCase(), attrs, end: match.index + match[0].length });
  }
  return { tags, source: withoutComments };
}

// A small lexer is sufficient for source contracts; unlike substring checks it
// ignores comments and string contents when checking executable-code sinks.
function tokensOf(source) {
  const tokens = [];
  const regexAfter = new Set(['(', '[', '{', '=', ':', ',', ';', '!', '?', 'return',
    '=>', '&&', '||', '??', '===', '!==', '==', '!=', '+', '-', '*']);
  let index = 0;
  while (index < source.length) {
    const start = index;
    const char = source[index];
    if (/\s/.test(char)) { index++; continue; }
    if (source.startsWith('//', index)) {
      const end = source.indexOf('\n', index + 2);
      index = end < 0 ? source.length : end + 1;
      continue;
    }
    if (source.startsWith('/*', index)) {
      const end = source.indexOf('*/', index + 2);
      assert(end >= 0, 'Unterminated source comment');
      index = end + 2;
      continue;
    }
    if (char === '"' || char === "'" || char === '`') {
      index++;
      let value = '';
      let closed = false;
      while (index < source.length) {
        const byte = source[index++];
        if (byte === char) { closed = true; break; }
        if (byte !== '\\') { value += byte; continue; }
        const escaped = source[index++];
        const escapes = { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', v: '\v', 0: '\0' };
        if (escaped === 'u' && /^[0-9a-f]{4}$/i.test(source.slice(index, index + 4))) {
          value += String.fromCharCode(parseInt(source.slice(index, index + 4), 16));
          index += 4;
        } else if (escaped === 'x' && /^[0-9a-f]{2}$/i.test(source.slice(index, index + 2))) {
          value += String.fromCharCode(parseInt(source.slice(index, index + 2), 16));
          index += 2;
        } else if (escaped !== '\n') value += escapes[escaped] ?? escaped;
      }
      assert(closed, 'Unterminated source string');
      tokens.push({ kind: char === '`' ? 'template' : 'string', value, start, end: index });
      continue;
    }
    if (char === '/' && (!tokens.length || regexAfter.has(tokens.at(-1).value))) {
      index++;
      let inClass = false;
      let closed = false;
      while (index < source.length) {
        const byte = source[index++];
        if (byte === '\\') { index++; continue; }
        if (byte === '[') inClass = true;
        else if (byte === ']') inClass = false;
        else if (byte === '/' && !inClass) { closed = true; break; }
      }
      assert(closed, 'Unterminated regex literal');
      while (/[a-z]/i.test(source[index] || '') && index < source.length) index++;
      tokens.push({ kind: 'regex', value: '<regex>', start, end: index });
      continue;
    }
    const identifier = /^[\p{L}_$][\p{L}\p{N}_$]*/u.exec(source.slice(index));
    if (identifier) {
      index += identifier[0].length;
      tokens.push({ kind: 'identifier', value: identifier[0], start, end: index });
      continue;
    }
    const operator = /^(?:===|!==|=>|&&|\|\||\?\?|==|!=|\?\.|\+\+|--|<=|>=)/.exec(source.slice(index));
    index += operator ? operator[0].length : 1;
    tokens.push({ kind: 'punctuation', value: operator ? operator[0] : char, start, end: index });
  }
  return tokens;
}

const { tags, source: htmlWithoutComments } = tagsOf(html);
const tokens = tokensOf(js);
const isCode = token => token && !['string', 'template', 'regex'].includes(token.kind);
const constants = name => {
  const index = tokens.findIndex((token, i) => token.value === name && tokens[i + 1]?.value === '=');
  assert(index >= 0, `Missing frontend constant ${name}`);
  const result = [];
  for (let i = index + 2; i < tokens.length && tokens[i].value !== ';'; i++) result.push(tokens[i]);
  return result;
};

function localAsset(reference, from = path.join(WWW, 'index.html')) {
  assert(reference, 'Empty asset reference');
  assert(!/^(?:[a-z][a-z\d+.-]*:|\/\/)/i.test(reference), `External/embedded resource: ${reference}`);
  assert(!reference.includes('\\'), `Backslash in resource path: ${reference}`);
  if (reference.startsWith('#')) return;
  const relativeFrom = path.relative(WWW, from).split(path.sep).join('/');
  const url = new URL(reference, 'https://router.invalid/' + relativeFrom);
  const target = path.resolve(WWW, '.' + decodeURIComponent(url.pathname));
  const relative = path.relative(WWW, target);
  assert(relative && !relative.startsWith('..') && !path.isAbsolute(relative), `Asset escapes www: ${reference}`);
  assert(fs.existsSync(target) && fs.statSync(target).isFile(), `Missing deployed asset: ${reference}`);
  return target;
}

test('HTML loads deployed local CSS/JS and the package installs matching paths', () => {
  assert(html.trimStart().toLowerCase().startsWith('<!doctype html>'));
  assert(js.length > 100 && css.length > 100, 'Frontend assets must not be empty placeholders');
  const scripts = tags.filter(tag => tag.name === 'script');
  const styles = tags.filter(tag => tag.name === 'link' && /(?:^|\s)stylesheet(?:\s|$)/i.test(tag.attrs.get('rel') || ''));
  assert(scripts.length && styles.length, 'Expected separately deployed script and stylesheet');
  assert(scripts.some(tag => localAsset(tag.attrs.get('src')) === path.join(WWW, 'assets/app.js')));
  assert(styles.some(tag => localAsset(tag.attrs.get('href')) === path.join(WWW, 'assets/app.css')));
  for (const tag of scripts) assert(tag.attrs.has('defer') || tag.attrs.get('type') === 'module', 'Scripts must not block parsing');
  const install = /define\s+Package\/r3g-ui\/install\b([\s\S]*?)^\s*endef/m.exec(makefile)?.[1];
  assert(install, 'Missing package install recipe');
  const lines = install.replace(/\\\r?\n/g, ' ').split(/\r?\n/).map(line => line.trim()).filter(line => !line.startsWith('#'));
  assert(lines.some(line => line.includes('files/www/index.html') && line.includes('$(1)/www/index.html')), 'index.html must be installed');
  for (const asset of ['app.js', 'app.css']) {
    assert(lines.some(line => (line.includes('files/www/assets/*') || line.includes('files/www/assets/' + asset)) &&
      line.includes('$(1)/www/assets')), `Makefile must install assets/${asset}`);
  }
  const apiTokens = constants('API');
  assert(apiTokens.length === 1 && apiTokens[0].kind === 'string', 'API endpoint must be a fixed local path');
  const endpoint = apiTokens[0].value;
  assert(endpoint.startsWith('/cgi-bin/') && !/[?#]/.test(endpoint), 'Unexpected CGI endpoint');
  assert(lines.some(line => line.includes('$(INSTALL_BIN)') && line.includes('$(PKG_BUILD_DIR)/r3g-api') &&
    line.includes('$(1)/www' + endpoint)), 'Frontend API endpoint and installed CGI must agree');
});

test('configuration saves are direct 保存 actions without pre-save confirmation or dirty-navigation prompts', () => {
  const forms = [...html.matchAll(/<form\b(?=[^>]*\bdata-config=)[^>]*>([\s\S]*?)<\/form>/gi)];
  assert.deepEqual(tags.filter(tag => tag.name === 'form' && tag.attrs.has('data-config'))
    .map(tag => [tag.attrs.get('id'), tag.attrs.get('data-config')]).sort(), [...CONFIG_FORMS].sort(),
  'The exact configuration form inventory includes DDNS and all existing DHCP subpages.');
  assert.equal(forms.length, CONFIG_FORMS.length, 'Every configuration form needs a save control.');
  for (const match of forms) {
    const submits = [...match[1].matchAll(/<button\b[^>]*\btype=["']submit["'][^>]*>([\s\S]*?)<\/button>/gi)]
      .map(button => button[1].replace(/<[^>]+>/g, '').trim());
    assert.equal(submits.length, 1, 'Each config form must have exactly one submit control.');
    assert.equal(submits[0], '保存', 'Every configuration save control must be labeled 保存.');
  }
  assert.doesNotMatch(html, /<button\b[^>]*\btype=["']submit["'][^>]*>\s*检查并应用\s*<\/button>/i);
  const saveStart = js.indexOf('async function saveConfiguration(');
  const saveEnd = js.indexOf('\n  async function savePassword(', saveStart);
  const saveFunction = js.slice(saveStart, saveEnd);
  assert(saveStart >= 0 && saveEnd > saveStart, 'Missing saveConfiguration source.');
  assert.doesNotMatch(saveFunction, /\baskConfirm\s*\(/);
  assert.doesNotMatch(saveFunction, /\b(?:setPending|resolvePending|checkPending)\s*\(/);
  assert.match(saveFunction, /\bapi\(configAction\(key\),\s*\{\s*method:\s*'POST'/);
  const navigateStart = js.indexOf('async function navigate(');
  const navigateEnd = js.indexOf('\n  function validConfig(', navigateStart);
  const navigateFunction = js.slice(navigateStart, navigateEnd);
  assert.doesNotMatch(navigateFunction, /\baskConfirm\s*\(/);
});

test('no external CDN/resources, inline scripts/events/styles, or weakened CSP', () => {
  for (const tag of tags) {
    assert(!['iframe', 'object', 'embed', 'base', 'style'].includes(tag.name), `Unexpected embedded/inline element: ${tag.name}`);
    for (const [name, value] of tag.attrs) {
      assert(!/^on/i.test(name), `Inline handler ${name} is forbidden`);
      assert(name !== 'style', 'Styles belong in app.css');
      assert(!/^\s*javascript:/i.test(value), `Executable URL in ${name}`);
      if (['src', 'poster'].includes(name) || (tag.name === 'link' && name === 'href')) localAsset(value);
      if (name === 'srcset') {
        for (const item of value.split(',')) localAsset(item.trim().split(/\s+/)[0]);
      }
    }
    if (tag.name === 'script') {
      assert(tag.attrs.get('src'), 'Inline script element is forbidden');
      const end = htmlWithoutComments.toLowerCase().indexOf('</script', tag.end);
      assert(end >= tag.end, 'Unclosed script element');
      assert.equal(htmlWithoutComments.slice(tag.end, end).trim(), '', 'External script must not contain inline code');
    }
  }
  const cspMeta = tags.filter(tag => tag.name === 'meta' &&
    tag.attrs.get('http-equiv')?.toLowerCase() === 'content-security-policy');
  assert.equal(cspMeta.length, 1, 'Exactly one CSP policy expected');
  const directives = new Map(cspMeta[0].attrs.get('content').split(';').map(value => value.trim()).filter(Boolean)
    .map(value => { const [name, ...sources] = value.split(/\s+/); return [name, sources]; }));
  for (const directive of ['default-src', 'script-src', 'style-src', 'connect-src', 'base-uri', 'form-action']) {
    assert.deepEqual(directives.get(directive), ["'self'"], `${directive} must be same-origin only`);
  }
  assert.deepEqual(directives.get('object-src'), ["'none'"]);
  assert(!/unsafe-inline|unsafe-eval|https?:|\*/i.test(cspMeta[0].attrs.get('content')), 'CSP must not allow remote or unsafe sources');
  const cssWithoutComments = css.replace(/\/\*[\s\S]*?\*\//g, '');
  for (const match of cssWithoutComments.matchAll(/url\(\s*(?:"([^"]*)"|'([^']*)'|([^\s)]+))\s*\)/gi)) {
    localAsset(match[1] ?? match[2] ?? match[3], path.join(WWW, 'assets/app.css'));
  }
  for (const match of cssWithoutComments.matchAll(/@import\s+(?:"([^"]*)"|'([^']*)')/gi)) {
    localAsset(match[1] ?? match[2], path.join(WWW, 'assets/app.css'));
  }
});

test('JS compiles and avoids dynamic code, raw HTML sinks, and persistent credential stores', () => {
  new vm.Script(js, { filename: 'assets/app.js' }); // Compile only, never bootstrap.
  const forbidden = new Set(['eval', 'Function', 'innerHTML', 'outerHTML', 'insertAdjacentHTML',
    'localStorage', 'sessionStorage']);
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    const propertyString = token.kind === 'string' && tokens[i - 1]?.value === '[' && tokens[i + 1]?.value === ']';
    if ((isCode(token) || propertyString) && forbidden.has(token.value)) {
      assert.fail(`Forbidden executable-code/HTML/storage sink: ${token.value}`);
    }
    if (isCode(token) && token.value === 'document' && tokens[i + 1]?.value === '.' &&
      ['write', 'writeln'].includes(tokens[i + 2]?.value)) assert.fail('document.write is forbidden');
    if (isCode(token) && ['setTimeout', 'setInterval'].includes(token.value) && tokens[i + 1]?.value === '(') {
      assert(!['string', 'template'].includes(tokens[i + 2]?.kind), 'Timers must receive callbacks, not code strings');
    }
    if (isCode(token) && token.value === 'import') {
      const next = tokens[i + 1];
      if (next?.kind === 'string') localAsset(next.value, path.join(WWW, 'assets/app.js'));
      else if (next?.value === '(' && tokens[i + 2]?.kind === 'string') localAsset(tokens[i + 2].value, path.join(WWW, 'assets/app.js'));
    }
  }
  assert(tokens.some(token => isCode(token) && token.value === 'textContent'), 'Use text-safe DOM rendering for device data');
});

test('HTML IDs, labels, accessibility references, JS literal lookups, and navigation agree', () => {
  const ids = new Set();
  for (const tag of tags) {
    if (tag.attrs.has('id')) {
      const id = tag.attrs.get('id');
      assert(id && !ids.has(id), `Empty or duplicate ID: ${id}`);
      ids.add(id);
    }
  }
  const generatedIds = new Set(['ddns-provider', 'ddns-name', 'ddns-domain', 'ddns-lookup-host',
    'ddns-family', 'ddns-interface', 'ddns-enabled']);
  const editorSource = functionSource('renderDdnsEditor');
  const createdIds = [...editorSource.matchAll(/\bmake(?:Input|Select|Check)\('([^']+)'/g)].map(match => match[1]);
  assert.deepEqual(createdIds.filter(id => id !== 'ddns-').sort(),
    ['ddns-name', 'ddns-domain', 'ddns-lookup-host', 'ddns-family', 'ddns-enabled'].sort(),
    'Only the exact, source-verified DDNS editor fields may satisfy runtime-generated ID lookups.');
  assert.match(editorSource, /makeInput\('ddns-' \+ key/);
  assert.match(editorSource, /makeCheck\('ddns-' \+ key \+ '-clear'/);
  for (const id of generatedIds) assert(!ids.has(id), `Generated DDNS ID must not duplicate a deployed HTML ID: ${id}`);
  for (const tag of tags) {
    for (const attr of ['for', 'aria-controls', 'aria-labelledby', 'aria-describedby']) {
      if (!tag.attrs.has(attr)) continue;
      for (const id of tag.attrs.get(attr).split(/\s+/)) assert(ids.has(id), `Missing ${attr} target: ${id}`);
    }
    for (const attr of ['data-view', 'data-go']) {
      if (tag.attrs.has(attr)) assert(ids.has('view-' + tag.attrs.get(attr)), `Missing navigation view: ${tag.attrs.get(attr)}`);
    }
  }
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].value === '$' && tokens[i + 1]?.value === '(' && tokens[i + 2]?.kind === 'string' && tokens[i + 3]?.value === ')') {
      assert(ids.has(tokens[i + 2].value) || generatedIds.has(tokens[i + 2].value),
        `JS refers to missing static/generated HTML ID: ${tokens[i + 2].value}`);
    }
    if (['text', 'inputValue'].includes(tokens[i].value) && tokens[i + 1]?.value === '(' &&
      tokens[i + 2]?.kind === 'string' && tokens[i + 3]?.value === ',') {
      assert(ids.has(tokens[i + 2].value), `JS helper refers to missing HTML ID: ${tokens[i + 2].value}`);
    }
  }
  for (const action of CONFIG_ACTIONS) {
    assert(ids.has('view-' + action) && ids.has(action + '-form'), `Missing configuration view/form for ${action}`);
    assert(tags.some(tag => tag.name === 'form' && tag.attrs.get('data-config') === action));
  }
  for (const id of ['auth-screen', 'auth-form', 'app-shell', 'demo-banner', 'action-dialog',
    'password-form', 'reboot-form', 'log-lines']) assert(ids.has(id), `Missing control: ${id}`);
  for (const id of ['apply-banner', 'confirm-apply', 'revert-apply', 'apply-seconds'])
    assert(!ids.has(id), `Retired transaction control must not be deployed: ${id}`);
});

test('routes and DHCP use separate Tomato-style subpages while retaining the existing API actions', () => {
  const ids = new Set(tags.filter(tag => tag.attrs.has('id')).map(tag => tag.attrs.get('id')));
  const navViews = new Set(tags.filter(tag => tag.attrs.has('data-view')).map(tag => tag.attrs.get('data-view')));
  for (const view of ['routes', 'static-routes', 'dhcp', 'dhcp-static', 'dhcp-blacklist']) {
    assert(navViews.has(view), `Missing route/DHCP submenu entry: ${view}`);
    assert(ids.has('view-' + view), `Missing submenu page: view-${view}`);
  }

  const tabById = id => tags.find(tag => tag.attrs.get('id') === id);
  for (const [tabId, panelId, selected] of [
    ['routes-tab-ipv4', 'routes-ipv4-panel', 'true'],
    ['routes-tab-ipv6', 'routes-ipv6-panel', 'false']
  ]) {
    const tab = tabById(tabId);
    const panel = tabById(panelId);
    assert(tab && tab.name === 'button', `Missing route tab button: ${tabId}`);
    assert.equal(tab.attrs.get('role'), 'tab');
    assert.equal(tab.attrs.get('aria-controls'), panelId);
    assert.equal(tab.attrs.get('aria-selected'), selected);
    assert(panel && panel.name === 'section', `Missing route table panel: ${panelId}`);
    assert.equal(panel.attrs.get('role'), 'tabpanel');
    assert.equal(panel.attrs.get('aria-labelledby'), tabId);
    assert.equal(panel.attrs.has('hidden'), selected === 'false', `Route tab/panel visibility mismatch: ${panelId}`);
  }

  const serverTabs = tabById('dhcp-server-tabs');
  assert(serverTabs, 'Missing horizontal DHCP server tab container');
  assert.equal(serverTabs.attrs.get('role'), 'tablist');
  assert.equal(serverTabs.attrs.get('aria-label'), 'DHCP 服务实例');
  const vlanTabs = tabById('vlan-port-tabs');
  assert(vlanTabs, 'Missing horizontal VLAN port tab container');
  assert.equal(vlanTabs.attrs.get('role'), 'tablist');
  assert.equal(tabById('vlan-form').attrs.get('data-config'), 'vlan');
  assert(ids.has('dhcp-static-form'), 'Missing separate DHCP static lease form');
  assert(ids.has('dhcp-blacklist-form'), 'Missing separate DHCP blacklist form');
  assert.match(html, /id="view-dhcp-blacklist"[^>]*aria-label="DHCP黑名单"/,
    'DHCP blacklist page title must be exactly DHCP黑名单.');
  assert.match(html, /<h2>DHCP黑名单<\/h2>/);
  assert.match(js, /['"]dhcp-blacklist['"]:\s*\['DHCP黑名单'/,
    'Navigation/page title must match the exact no-space label.');
  assert.match(js, /dhcp:\s*\['DHCP服务器'/,
    'The DHCP server page title must be the exact no-space label DHCP服务器.');
  const configForms = tags.filter(tag => tag.name === 'form' && tag.attrs.has('data-config'));
  assert(configForms.some(tag => tag.attrs.get('id') === 'routes-form' && tag.attrs.get('data-config') === 'routes'),
    'Static route editor must continue to submit the routes action.');
  assert(configForms.some(tag => tag.attrs.get('id') === 'dhcp-form' && tag.attrs.get('data-config') === 'dhcp'),
    'DHCP server page must continue to submit the dhcp action.');
  assert(configForms.some(tag => tag.attrs.get('id') === 'dhcp-static-form' && tag.attrs.get('data-config') === 'dhcp'),
    'Static lease page must continue to submit the dhcp action.');
  assert(configForms.some(tag => tag.attrs.get('id') === 'dhcp-blacklist-form' && tag.attrs.get('data-config') === 'dhcp'),
    'DHCP blacklist page must continue to submit the dhcp action.');
  assert.match(html, /<form\b(?=[^>]*id="ipv6-form")(?=[^>]*data-config="ipv6")[^>]*>[\s\S]*?id="ipv6-wan-enabled"[\s\S]*?id="ipv6-lan-enabled"/,
    'Independent WAN/LAN IPv6 toggles must remain inside ipv6-form and keep the ipv6 action.');
  for (const id of ['ipv6-wan-enabled', 'ipv6-lan-enabled']) {
    const toggle = tabById(id);
    assert(toggle && toggle.name === 'input' && toggle.attrs.get('type') === 'checkbox',
      `Missing independent IPv6 toggle: ${id}`);
    assert(tags.some(tag => tag.name === 'label' && tag.attrs.get('for') === id),
      `IPv6 toggle requires an associated visible label: ${id}`);
  }
  for (const [tabId, panelId, selected, label] of [
    ['dhcp-blacklist-tab-ipv4', 'dhcp-blacklist-ipv4-panel', 'true', 'IPv4 DHCP'],
    ['dhcp-blacklist-tab-ipv6', 'dhcp-blacklist-ipv6-panel', 'false', 'IPv6 DHCPv6']
  ]) {
    const tab = tabById(tabId);
    const panel = tabById(panelId);
    assert(tab && tab.name === 'button', `Missing DHCP blacklist tab button: ${tabId}`);
    assert.equal(tab.attrs.get('role'), 'tab');
    assert.equal(tab.attrs.get('aria-controls'), panelId);
    assert.equal(tab.attrs.get('aria-selected'), selected);
    assert(panel && panel.name === 'section', `Missing DHCP blacklist panel: ${panelId}`);
    assert.equal(panel.attrs.get('role'), 'tabpanel');
    assert.equal(panel.attrs.get('aria-labelledby'), tabId);
    assert.equal(panel.attrs.has('hidden'), selected === 'false');
    assert(html.includes(`>${label}</button>`), `Missing DHCP blacklist tab label: ${label}`);
  }
  assert.match(html, /<th\b[^>]*>优先级<\/th>/, 'Route tables must display the localized metric label as 优先级.');

  assert.match(css, /#routes-tab-ipv4,#routes-tab-ipv6/);
  assert.match(css, /#dhcp-server-tabs\s*\{[^}]*overflow-x:auto/);
  assert.match(css, /#dhcp-server-tabs \.tab\[aria-selected=true\]/);
  assert.match(css, /#dhcp-blacklist-tab-ipv4,#dhcp-blacklist-tab-ipv6/);
});

test('every required API action is wired in frontend and backend', () => {
  const frontendActions = new Set();
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].value !== 'api' || tokens[i + 1]?.value !== '(' || tokens[i - 1]?.value === 'function') continue;
    let depth = 0;
    for (let j = i + 2; j < tokens.length; j++) {
      const token = tokens[j];
      if (!depth && [',', ')'].includes(token.value)) break;
      if (['(', '[', '{'].includes(token.value)) depth++;
      if ([')', ']', '}'].includes(token.value)) depth--;
      if (token.kind === 'string') frontendActions.add(token.value);
    }
  }
  for (const action of DIRECT_ACTIONS) assert(frontendActions.has(action), `Missing frontend API call: ${action}`);
  for (const action of LEGACY_BACKEND_ACTIONS)
    assert(!frontendActions.has(action), `Direct-save frontend must never invoke ${action}.`);
  const configValues = constants('CONFIG_VIEWS').filter(token => token.kind === 'string').map(token => token.value)
     .map(view => ({ 'static-routes': 'routes', 'dhcp-static': 'dhcp', 'dhcp-blacklist': 'dhcp', 'dhcp-clients': 'dhcp' })[view] || view);
  assert.deepEqual([...new Set(configValues)].sort(), [...CONFIG_ACTIONS].sort(),
    'UI subpages must map back to the established configuration action inventory.');
  const backendWithoutComments = backend.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');
  const backendLiterals = new Set([...backendWithoutComments.matchAll(/"([^"\\]*(?:\\.[^"\\]*)*)"/g)].map(match => match[1]));
  for (const action of [...DIRECT_ACTIONS, ...LEGACY_BACKEND_ACTIONS, ...CONFIG_ACTIONS])
    assert(backendLiterals.has(action), `Missing backend API dispatch: ${action}`);
});

function cFunction(source, name) {
  const masked = source.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g,
    value => value.replace(/[^\n]/g, ' '));
  const match = new RegExp(`\\b${name}\\s*\\([^;{}]*\\)\\s*\\{`).exec(masked);
  assert(match, `Missing C function ${name}`);
  const opening = masked.indexOf('{', match.index);
  let depth = 0;
  for (let i = opening; i < masked.length; i++) {
    if (masked[i] === '{') depth++;
    else if (masked[i] === '}' && --depth === 0) return source.slice(match.index, i + 1);
  }
  assert.fail(`Unclosed C function ${name}`);
}

test('network feature and expanded DHCP actions use direct commit/reload without a watchdog-save gate', () => {
  const backendActions = new Set([...cFunction(backend, 'config_action').matchAll(/"([^"]+)"/g)].map(match => match[1]));
  const viewActions = new Set(constants('CONFIG_VIEWS').filter(token => token.kind === 'string').map(token => token.value)
    .map(view => ({ 'static-routes': 'routes', 'dhcp-static': 'dhcp', 'dhcp-blacklist': 'dhcp', 'dhcp-clients': 'dhcp' })[view] || view));
  const backendFeatures = FEATURE_ACTIONS.filter(action => backendActions.has(action));
  const frontendFeatures = FEATURE_ACTIONS.filter(action => viewActions.has(action));

  const get = cFunction(config, 'config_get');
  const set = cFunction(config, 'config_set');
  const dispatchedFeatures = FEATURE_ACTIONS.filter(action =>
    get.includes(`"${action}"`) || set.includes(`"${action}"`));
  assert.deepEqual(backendFeatures.sort(), [...FEATURE_ACTIONS].sort(),
    'The backend must expose vlan, ipv6 and routes together, not partially.');
  assert.deepEqual(frontendFeatures.sort(), [...FEATURE_ACTIONS].sort(),
    'The frontend must expose vlan, ipv6 and routes together, not partially.');
  assert.deepEqual(dispatchedFeatures.sort(), [...FEATURE_ACTIONS].sort(),
    'The config.c GET/POST handlers must be wired as one contract set.');

  const executable = set.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, '');
  for (const name of ['restore_snapshot', 'save_pending', 'pending_description',
    'watchdog_healthy', 'watchdog_still_healthy'])
    assert.doesNotMatch(executable, new RegExp(`\\b${name}\\s*\\(`), `Direct saves must not call ${name}.`);
  assert.doesNotMatch(executable, /\bguarded\b/);
   assert.doesNotMatch(executable, /create_snapshot\(/);
   assert.match(executable, /commit_changes\(ctx,\s*&ch,\s*e\)/);
   assert.match(executable, /reload_pending\(action\)/);
   assert.doesNotMatch(executable, /finish_snapshot\(/);
  assert.match(executable, /add_bool\(out,\s*"applied",\s*true\)/);
  for (const action of ['dhcp', ...FEATURE_ACTIONS, 'ddns']) {
    assert.match(get, new RegExp(`"${action}"`), `GET ${action} must use config_get`);
    assert.match(set, new RegExp(`"${action}"`), `POST ${action} must use config_set`);
    assert.equal([...executable.matchAll(new RegExp(`prepare_${action}\\(ctx,\\s*body,\\s*&ch,\\s*e\\)`, 'g'))].length, 1,
      `${action} must prepare exactly once before its direct commit, not revalidate around a watchdog probe.`);
  }
});

test('password inputs are blank, typed as secrets, and marked for explicit clearing', () => {
  const passwords = tags.filter(tag => tag.name === 'input' && tag.attrs.get('type') === 'password');
  assert(passwords.length >= 5, 'Expected login/setup, PPPoE, and password-change inputs');
  for (const input of passwords) {
    assert(input.attrs.has('data-secret'), `Secret field must be cleared: ${input.attrs.get('id')}`);
    assert(!input.attrs.get('value'), `Never embed a password: ${input.attrs.get('id')}`);
    assert(['current-password', 'new-password'].includes(input.attrs.get('autocomplete')), 'Use password-aware autocomplete');
  }
  assert(tags.find(tag => tag.attrs.get('id') === 'demo-banner').attrs.has('hidden'), 'Demo must not appear by default');
  assert(tags.find(tag => tag.attrs.get('id') === 'app-shell').attrs.has('hidden'), 'App starts behind session discovery');
});

function functionSource(name) {
  const index = tokens.findIndex((token, i) => token.value === 'function' && tokens[i + 1]?.value === name);
  assert(index >= 0, `Missing function ${name}`);
  const start = tokens[index - 1]?.value === 'async' ? tokens[index - 1].start : tokens[index].start;
  let parens = 0;
  let opening = index + 2;
  for (; opening < tokens.length; opening++) {
    const token = tokens[opening];
    if (token.value === '(') parens++;
    else if (token.value === ')') parens--;
    else if (token.value === '{' && !parens) break;
  }
  let braces = 0;
  for (let i = opening; i < tokens.length; i++) {
    if (!isCode(tokens[i])) continue;
    if (tokens[i].value === '{') braces++;
    else if (tokens[i].value === '}' && --braces === 0) return js.slice(start, tokens[i].end);
  }
  assert.fail(`Unclosed function ${name}`);
}

function expressionSource(name) {
  const value = constants(name);
  return js.slice(value[0].start, value.at(-1).end);
}

test('demo is an explicit URL opt-in, not a protocol/file/network fallback', () => {
  const flag = expressionSource('DEMO');
  for (const search of ['', '?demo=0', '?demo=true', '?demo=', '?other=demo', '?demo=10', '?demo=1']) {
    for (const protocol of ['https:', 'http:', 'file:']) {
      const value = vm.runInNewContext(flag, { URLSearchParams, window: { location: { search, protocol } } }, { timeout: 1000 });
      assert.equal(value, search === '?demo=1', `Unexpected demo mode for ${protocol} ${search}`);
    }
  }
  assert(tokens.some((token, i) => token.value === 'const' && tokens[i + 1]?.value === 'DEMO'), 'Demo flag must be immutable');
});

// Only the extracted transport function is evaluated. Every environment side
// effect is stubbed; no real timers, browser startup, fetch, or CGI can run.
function transportHarness({ demo = false, secure = true, online = true, fetchImpl } = {}) {
  const calls = [];
  const demoCalls = [];
  class ApiError extends Error {
    constructor(code, message, status = 0) { super(message); this.code = code; this.status = status; }
  }
  const state = { session: { authenticated: true, csrf: 'test-csrf-not-a-secret' }, controllers: new Set() };
  const context = {
    DEMO: demo, API: '/cgi-bin/r3g-api', MAX_BODY: 16384, state, ApiError, AbortController,
    secureTransport: () => secure, online: () => online,
    bytesOf: value => new TextEncoder().encode(value).length,
    str: value => value === undefined || value === null ? '' : String(value),
    demoRequest: async (...args) => { demoCalls.push(args); return { demo: true }; },
    fetch: async (...args) => { calls.push(args); return fetchImpl ? fetchImpl(...args) : { ok: true, status: 200, text: async () => '{"ok":true,"data":{"device":true}}' }; },
    window: { setTimeout: () => 1, clearTimeout: () => {} }
  };
  const api = vm.runInNewContext('(' + functionSource('api') + ')', context, { timeout: 1000 });
  return { api, calls, demoCalls, state };
}

test('isolated API transport fails closed on network/JSON/auth errors without demo fallback', async () => {
  const failures = [
    async () => { throw new Error('simulated network failure'); },
    async () => ({ ok: true, status: 200, text: async () => '<html>not an API</html>' }),
    async () => ({ ok: true, status: 200, text: async () => '{"not":"the envelope"}' }),
    async () => ({ ok: false, status: 401, text: async () => '{"ok":false,"error":{"code":"AUTH_REQUIRED","message":"sign in"}}' })
  ];
  for (const fetchImpl of failures) {
    const harness = transportHarness({ fetchImpl });
    await assert.rejects(harness.api('status'));
    assert.equal(harness.calls.length, 1);
    assert.equal(harness.demoCalls.length, 0, 'Network/API errors must not manufacture demo data');
    assert.equal(harness.state.controllers.size, 0, 'Abort controllers must be released');
  }
  const demo = transportHarness({ demo: true });
  const data = await demo.api('status');
  assert.equal(data.demo, true);
  assert.equal(demo.demoCalls.length, 1);
  assert.equal(demo.calls.length, 0, 'Explicit demo must never contact the device');
});

test('isolated bootstrap leaves the real app unavailable after session discovery fails', async () => {
  const elements = new Map();
  const state = { epoch: 0, session: { authenticated: true } };
  const forbiddenCalls = [];
  const context = {
    state,
    $: id => {
      if (!elements.has(id)) elements.set(id, {});
      return elements.get(id);
    },
    resetSessionState: () => { state.epoch++; },
    modeText: device => device,
    api: async action => { assert.equal(action, 'session'); throw new Error('device unavailable'); },
    authMessage: () => {}, describeError: error => error.message,
    modeText: device => device,
    authenticated: async () => { forbiddenCalls.push('authenticated'); },
    showAuth: () => { forbiddenCalls.push('showAuth'); },
    demoData: () => { forbiddenCalls.push('demoData'); return {}; },
    demoRequest: async () => { forbiddenCalls.push('demoRequest'); return {}; }
  };
  const bootstrap = vm.runInNewContext('(' + functionSource('bootstrap') + ')', context, { timeout: 1000 });
  await bootstrap();
  assert.equal(state.session, null);
  assert.equal(elements.get('app-shell').hidden, true);
  assert.equal(elements.get('auth-form').hidden, true);
  assert.equal(elements.get('auth-retry').hidden, false);
  assert.deepEqual(forbiddenCalls, [], 'A failed real session must never authenticate or seed mock data');
});

test('isolated API POST requires HTTPS/online, local credentials and CSRF, and bounded JSON', async () => {
  for (const options of [{ secure: false }, { online: false }]) {
    const harness = transportHarness(options);
    await assert.rejects(harness.api('password', { method: 'POST', body: {} }));
    assert.equal(harness.calls.length, 0, 'Unsafe POST must not reach fetch');
  }
  const harness = transportHarness();
  const response = await harness.api('system', { method: 'POST', body: { hostname: 'test-router' } });
  assert.equal(response.device, true);
  const [url, options] = harness.calls[0];
  assert.equal(url, '/cgi-bin/r3g-api?action=system');
  assert.equal(options.credentials, 'same-origin');
  assert.equal(options.cache, 'no-store');
  assert.equal(options.redirect, 'error');
  assert.equal(options.headers['Content-Type'], 'application/json');
  assert.equal(options.headers['X-CSRF-Token'], harness.state.session.csrf);
  assert.equal(options.headers['X-R3G-Request'], '1');
  assert.deepEqual(JSON.parse(options.body), { hostname: 'test-router' });
  await assert.rejects(harness.api('system', { method: 'POST', body: { description: 'x'.repeat(16384) } }));
  await assert.rejects(harness.api('system', { method: 'POST', body: { description: '\u8def'.repeat(6000) } }));
  assert.equal(harness.calls.length, 1, 'Oversized POST must not reach fetch');
});
