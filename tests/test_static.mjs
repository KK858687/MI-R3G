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
const CONFIG_ACTIONS = ['network', 'wifi', 'dhcp', 'firewall', 'system', 'vlan', 'ipv6', 'routes', 'dns', 'ddns', 'arp'];
const EXTRA_CONFIG_FORMS = [
  ['nat-form', 'nat'], ['nat-policy-form', 'nat.policies'], ['upnp-settings-form', 'upnp'],
  ['ip-groups-form', 'ip.groups'], ['ipv6-groups-form', 'ipv6.groups'], ['mac-groups-form', 'mac.groups'],
  ['time-groups-form', 'time.groups'], ['connection-limits-form', 'connection.limits'], ['mac-access-form', 'mac.access']
];
const CONFIG_BACKEND_ACTIONS = [...CONFIG_ACTIONS, ...EXTRA_CONFIG_FORMS.map(([, action]) => action)];
const FEATURE_ACTIONS = ['vlan', 'ipv6', 'routes'];
const CONFIG_FORMS = CONFIG_ACTIONS.filter(action => !['routes', 'arp'].includes(action)).map(action => [action + '-form', action])
  .concat([['routes-form', 'routes'], ['dhcp-static-form', 'dhcp'], ['dhcp-blacklist-form', 'dhcp'], ['dhcp-clients-form', 'dhcp']], EXTRA_CONFIG_FORMS);
const SPECIAL_CONFIG_FORMS = [
  ['arp-form', 'data-arp-form', '保存 ARP 绑定'],
  ['ntp-form', 'data-ntp-form', '保存 NTP 设置']
];
const DIRECT_ACTIONS = ['session', 'login', 'setup', 'logout', 'status', 'logs',
  'password', 'reboot', 'wol', 'upnp.status'];
const LEGACY_BACKEND_ACTIONS = ['apply.status', 'apply.confirm', 'apply.revert'];

test('shared page heading keeps the breadcrumb, title and description in one column', () => {
  assert.match(html, /<div class="page-heading">\s*<div class="page-heading-text">\s*<div class="breadcrumb">[^]*?<\/div>\s*<h1 id="page-title"[^>]*>[^<]*<\/h1>\s*<p id="page-description">[^<]*<\/p>\s*<\/div>\s*<\/div>/);
  assert.doesNotMatch(html, /id="(?:last-updated|refresh-button)"/);
});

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

test('the network page uses one 保存 for WAN, WAN2 and LAN, including MultiWAN and redial', () => {
  const network = html.slice(html.indexOf('id="view-network"'), html.indexOf('id="view-multiwan"'));
  const { tags, source } = tagsOf(network);
  const byId = id => tags.find(tag => tag.attrs.get('id') === id);
  const tabs = tags.filter(tag => tag.attrs.has('data-network-tab'));
  assert.deepEqual(tabs.map(tab => tab.attrs.get('data-network-tab')), ['wan', 'wan2', 'lan']);
  assert(tabs[1].attrs.has('hidden'));
  assert.deepEqual([...source.matchAll(/<\/?form\b[^>]*>/g)].map(([tag]) => tag.startsWith('</') ? '/' : '+'), ['+', '/']);
  const form = byId('network-form');
  assert.equal(form?.name, 'form');
  assert.equal(form.attrs.get('data-config'), 'network');
  const formEnd = source.indexOf('</form>', form.end);
  const inForm = tag => tag.end > form.end && tag.end < formEnd;
  for (const id of ['multiwan-enabled', 'multiwan-port']) {
    assert(byId(id).end < tabs[0].end);
    assert.equal(byId(id).attrs.get('form'), 'network-form');
  }
  for (const id of ['network-wan', 'network-wan2', 'network-lan', 'multiwan-proto', 'wan2-redial-enabled', 'wan2-redial-time']) {
    const control = byId(id);
    assert(control && inForm(control), `${id} must be inside network-form.`);
    if (control.attrs.has('form')) assert.equal(control.attrs.get('form'), 'network-form');
  }
  const submits = tags.filter(tag => tag.attrs.get('type') === 'submit' ||
    (tag.name === 'button' && !tag.attrs.has('type')));
  assert.deepEqual(submits.map(tag => tag.attrs.get('id')), ['network-save']);
  assert(inForm(submits[0]));
  assert.match(source.slice(submits[0].end), /^\s*保存\s*<\/button>/);
  const retired = /\bnetwork-(?:multiwan-(?:form|save)|wan2-redial-save)\b/;
  assert.doesNotMatch(source, retired);
  assert.doesNotMatch(js, retired);
  assert.match(css, /#view-network \.network-tabs\{[^}]*flex-wrap:nowrap/);

  const save = functionSource('saveConfiguration');
  assert.match(save, /if \(wan2Changed\) \{[\s\S]*?if \(!await saveMultiwan\('network'\)[^\n]*\) return;[\s\S]*?payload = collectNetwork\(\)[\s\S]*?api\(configAction\(key\),\s*\{\s*method:\s*'POST'/,
    'With pending WAN2 changes, the ordinary network POST must wait for the MultiWAN result and collect the network fields again.');
  assert.match(functionSource('saveMultiwan'), /return loadMultiwan\(\{ expected, failed \}\)/,
    'The WAN2 save must return the result of the device readback.');
});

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
function navigationEntries(labelId) {
  const labelIndex = htmlWithoutComments.indexOf(`aria-labelledby="${labelId}"`);
  assert(labelIndex >= 0, `Missing navigation group label: ${labelId}`);
  const groupStart = htmlWithoutComments.lastIndexOf('<div', labelIndex);
  assert(groupStart >= 0, `Missing navigation group for: ${labelId}`);
  let depth = 0;
  let groupEnd = -1;
  for (const match of htmlWithoutComments.slice(groupStart).matchAll(/<\/?div\b[^>]*>/g)) {
    if (match[0].startsWith('</')) depth--;
    else depth++;
    if (depth === 0) { groupEnd = groupStart + match.index + match[0].length; break; }
  }
  assert(groupEnd > groupStart, `Unclosed navigation group for: ${labelId}`);
  const group = htmlWithoutComments.slice(groupStart, groupEnd);
  return [...group.matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/g)].map(match => {
    const view = /\bdata-view="([^"]+)"/.exec(match[1])?.[1];
    const subview = /\bdata-nat-subview="([^"]+)"/.exec(match[1])?.[1];
    if (!view) return null;
    const spans = [...match[2].matchAll(/<span\b[^>]*>([\s\S]*?)<\/span>/g)]
      .map(span => span[1].replace(/<[^>]*>/g, '').trim());
    return { view, subview, label: spans.at(-2) || match[2].replace(/<[^>]*>/g, '').trim() };
  }).filter(Boolean);
}
const constants = name => {
  const index = tokens.findIndex((token, i) => token.value === name && tokens[i + 1]?.value === '=');
  assert(index >= 0, `Missing frontend constant ${name}`);
  const result = [];
  for (let i = index + 2; i < tokens.length && tokens[i].value !== ';'; i++) result.push(tokens[i]);
  return result;
};

function configViews(name = 'CONFIG_VIEWS') {
  const list = constants(name);
  assert.equal(list.shift()?.value, '[', `Expected ${name} array.`);
  assert.equal(list.pop()?.value, ']', `Expected ${name} array.`);
  const views = [];
  while (list.length) {
    const entry = list.shift();
    if (entry.kind === 'string') views.push(entry.value);
    else {
      assert.equal(name, 'CONFIG_VIEWS');
      assert.deepEqual([entry, ...list.splice(0, 3)].map(token => token.value), ['.', '.', '.', 'GROUP_CONFIGS']);
      views.push(...configViews('GROUP_CONFIGS'));
    }
    if (list.length) assert.equal(list.shift().value, ',', `Expected a separator in ${name}.`);
  }
  assert.equal(new Set(views).size, views.length, `${name} must not repeat a configuration view.`);
  return views;
}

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
  const formTags = tags.filter(tag => tag.name === 'form' && tag.attrs.has('data-config'));
  assert.deepEqual(formTags.map(tag => [tag.attrs.get('id'), tag.attrs.get('data-config')]).sort(), [...CONFIG_FORMS].sort(),
    'Every generic save form must have an explicit configuration action.');
  assert.equal(forms.length, formTags.length, 'Every configuration form must be closed.');
  for (const match of forms) {
    const submits = [...match[1].matchAll(/<button\b[^>]*\btype=["']submit["'][^>]*>([\s\S]*?)<\/button>/gi)]
      .map(button => button[1].replace(/<[^>]+>/g, '').trim());
    if (/^<form\b[^>]*\bid="dhcp-clients-form"/.test(match[0])) {
      assert.deepEqual(submits, [], 'Client quick actions have no second form-level save.');
      assert.match(functionSource('saveConfiguration'), /\|\| key === 'dhcp-clients' \|\| (?:!isCurrentView\(\)|activeConfigKey\(\) !== key)\) return;/);
      assert.match(functionSource('changeDhcpClient'), /if \(scope\) await confirmImmediateDelete\([\s\S]*else await commitImmediateToggle\(view, payload, successMessage\)/);
      continue;
    }
    assert.equal(submits.length, 1, 'Each editable config form must have exactly one submit control.');
    if (/^<form\b[^>]*\bdata-config="dns"/.test(match[0])) {
      assert.equal(submits[0], '保存 DNS 设置');
      assert.match(match[1], /<button\b(?=[^>]*id="dns-save-domains")(?=[^>]*type="button")[^>]*>保存手填域名<\/button>/,
        'Manual domains have a separate save action that must not submit DNS settings.');
    } else assert.equal(submits[0], '保存');
  }
  const specialForms = tags.filter(tag => tag.name === 'form' &&
    (tag.attrs.has('data-arp-form') || tag.attrs.has('data-ntp-form')));
  assert.deepEqual(specialForms.map(tag => [
    tag.attrs.get('id'), tag.attrs.has('data-arp-form') ? 'data-arp-form' : 'data-ntp-form'
  ]).sort(), SPECIAL_CONFIG_FORMS.map(([id, marker]) => [id, marker]).sort());
  for (const [id, marker, label] of SPECIAL_CONFIG_FORMS) {
    const tag = specialForms.find(tag => tag.attrs.get('id') === id);
    assert.equal(tag.attrs.get(marker), 'true');
    assert(!tag.attrs.has('data-config'), `${id} must not acquire a second generic submit binding.`);
    const end = htmlWithoutComments.indexOf('</form>', tag.end);
    assert(end > tag.end, `Missing closing form tag: ${id}`);
    const submits = [...htmlWithoutComments.slice(tag.end, end)
      .matchAll(/<button\b[^>]*\btype=["']submit["'][^>]*>([\s\S]*?)<\/button>/gi)]
      .map(button => button[1].replace(/<[^>]+>/g, '').trim());
    assert.deepEqual(submits, [label], `${id} must keep exactly one explicit save control.`);
  }
  assert.doesNotMatch(html, /<button\b[^>]*\btype=["']submit["'][^>]*>\s*检查并应用\s*<\/button>/i);
  const saveStart = js.indexOf('async function saveConfiguration(');
  const saveEnd = js.indexOf('\n  async function savePassword(', saveStart);
  const saveFunction = js.slice(saveStart, saveEnd);
  assert(saveStart >= 0 && saveEnd > saveStart, 'Missing saveConfiguration source.');
  assert.doesNotMatch(saveFunction, /\baskConfirm\s*\(/);
  assert.doesNotMatch(saveFunction, /\b(?:setPending|resolvePending|checkPending)\s*\(/);
  assert.match(saveFunction, /\bapi\(configAction\(key\),\s*\{\s*method:\s*'POST'/);
  const ntpSave = functionSource('saveNtp');
  assert.doesNotMatch(ntpSave, /\b(?:askConfirm|setPending|resolvePending|checkPending)\s*\(/);
  assert.match(ntpSave, /\bapi\('ntp',\s*\{\s*method:\s*'POST',\s*body:\s*payload/);
  assert.match(ntpSave, /requireApplied\(result\)/);
  const navigateStart = js.indexOf('async function navigate(');
  const navigateEnd = js.indexOf('\n\n  const NTP_PRESETS', navigateStart);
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
    assert(tags.some(tag => tag.name === 'form' && tag.attrs.get('id') === action + '-form' &&
      (action === 'arp' ? tag.attrs.get('data-arp-form') === 'true' : tag.attrs.get('data-config') === action)));
  }
  assert(ids.has('ntp-form') && !ids.has('view-ntp'),
    'NTP has its own save form inside system settings, not an invented standalone configuration view.');
  assert(ids.has('wol-form') && !tags.find(tag => tag.attrs.get('id') === 'wol-form').attrs.has('data-config'),
    'WOL is a special operation form, not a UCI configuration save.');
  for (const id of ['auth-screen', 'auth-form', 'app-shell', 'demo-banner', 'action-dialog',
    'password-form', 'reboot-form', 'log-lines']) assert(ids.has(id), `Missing control: ${id}`);
  for (const id of ['apply-banner', 'confirm-apply', 'revert-apply', 'apply-seconds'])
    assert(!ids.has(id), `Retired transaction control must not be deployed: ${id}`);
});

test('general refresh is removed while the log viewer retains its own automatic refresh', () => {
  assert.doesNotMatch(htmlWithoutComments, /<button\b[^>]*(?:id="refresh(?:-button)?"|data-action="refresh")|<button\b[^>]*>\s*刷新\s*<\/button>/);
  assert.doesNotMatch(js, /\brefreshCurrent\b/);
  assert(tags.some(tag => tag.name === 'input' && tag.attrs.get('id') === 'logs-auto'));
  assert.match(functionSource('bindEvents'), /\$\('logs-auto'\)\.addEventListener\('change'/);
});

test('routes and DHCP use separate Tomato-style subpages while retaining the existing API actions', () => {
  const ids = new Set(tags.filter(tag => tag.attrs.has('id')).map(tag => tag.attrs.get('id')));
  const navViews = new Set(tags.filter(tag => tag.attrs.has('data-view')).map(tag => tag.attrs.get('data-view')));
  for (const view of ['routes', 'static-routes', 'dhcp', 'dhcp-static', 'dhcp-blacklist']) {
    assert(navViews.has(view), `Missing route/DHCP submenu entry: ${view}`);
    assert(ids.has('view-' + view), `Missing submenu page: view-${view}`);
  }

  const tabById = id => tags.find(tag => tag.attrs.get('id') === id);
  const routeNav = html.match(/<button\b[^>]*data-view="routes"[^>]*>[\s\S]*?<\/button>/)?.[0];
  assert(routeNav);
  assert.match(routeNav, />\s*路由表\s*</);
  const routeTitle = tabById('view-routes').attrs.get('aria-label');
  assert.match(routeTitle, /^(?:IPv4\/IPv6)?路由表$/);
  assert.equal(js.match(/\broutes:\s*\['([^']+)'/)?.[1], routeTitle);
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

test('IPv6 route protocol and interface columns leave room for centered text', () => {
  const centered = [...css.matchAll(/([^{}]+)\{([^}]*)\}/g)].some(([, selectors, body]) =>
    selectors.split(',').map(value => value.trim()).includes('.data-table thead th') && /text-align\s*:\s*center/.test(body));
  assert(centered, 'The shared record headers retain centered text.');
  const declarations = [...css.matchAll(/#routes-ipv6-panel \.route-status-table\s*\{([^}]*)\}/g)].at(-1)?.[1];
  assert(declarations, 'The IPv6 route table must have source-verifiable semantic width budgets.');
  const width = Number(/min-width\s*:\s*(\d+)px/.exec(declarations)?.[1]);
  for (const column of ['protocol', 'interface']) {
    const share = Number(new RegExp(`--col-${column}\\s*:\\s*(\\d+)%`).exec(declarations)?.[1]);
    assert(width * share / 100 >= 64, `${column} retains at least 64px after adding sequence numbers.`);
  }
});

test('data tables have named, keyboard-focusable scroll regions, including the generated route table', () => {
  const names = new Set();
  const checkRegion = attrs => {
    const name = attrs.get('aria-label')?.trim();
    assert(name && !names.has(name), `Missing or repeated table scroll region name: ${name}`);
    names.add(name);
    assert.equal(attrs.get('role'), 'region', name);
    assert.equal(attrs.get('tabindex'), '0', name);
  };
  const hasClass = (tag, value) => tag?.attrs.get('class')?.split(/\s+/).includes(value);
  for (const [index, tag] of tags.entries()) {
    if (tag.name === 'table' && hasClass(tag, 'data-table')) {
      assert(hasClass(tags[index - 1], 'table-scroll'), `Missing scroll wrapper for ${tag.attrs.get('class')}`);
    }
    if (hasClass(tag, 'table-scroll')) checkRegion(tag.attrs);
  }
  assert(tags.some(tag => hasClass(tag, 'interfaces-table')));
  const h = editorHarness(['renderStaticRoutes', 'updateEmptyRoutes']);
  h.state.inlineEditors = {};
  h.renderStaticRoutes({ routes: [] });
  const wrap = h.$('routes-editor').querySelector('.table-scroll');
  assert(wrap?.querySelector('table'));
  checkRegion(new Map([...wrap.attrs, ['tabindex', String(wrap.tabIndex)]]));
});

test('traffic keeps 实时流量 in navigation and labels family tabs and address headers', () => {
  const h = editorHarness(['trafficHeader']);
  for (const family of ['ipv4', 'ipv6']) {
    const header = h.$('header-' + family);
    h.trafficHeader({ querySelector: selector => selector === 'thead tr' ? header : null }, family);
    assert.deepEqual(header.children.map(th => th.textContent), ['序号', '设备名称',
      family === 'ipv4' ? 'IPv4 地址' : 'IPv6 地址', 'MAC 地址', '上行速率', '下行速率',
      'TCP/UDP 连接数', '今日流量', '在线时长']);
    assert(header.children.every(th => th.tagName === 'th' && th.scope === 'col'));
  }
  const trafficNav = htmlWithoutComments.match(/<button\b(?=[^>]*data-view="traffic")[^>]*>[\s\S]*?<\/button>/)?.[0];
  assert(trafficNav, 'Missing traffic navigation entry.');
  assert.match(trafficNav, />实时流量</, 'The sidebar label must remain exactly 实时流量.');
  assert.doesNotMatch(trafficNav, /IPV[46]流量/, 'Family labels belong in the horizontal tabs, not the sidebar.');

  const tablist = tags.find(tag => tag.attrs.get('id') === 'traffic-tabs');
  assert(tablist && tablist.attrs.get('role') === 'tablist' &&
    tablist.attrs.get('aria-orientation') === 'horizontal', 'Traffic tabs must be horizontal.');
  for (const [id, label] of [
    ['traffic-tab-ipv4', 'IPV4流量'],
    ['traffic-tab-ipv6', 'IPV6流量'],
    ['traffic-tab-interfaces', '接口流量']
  ]) {
    const tab = tags.find(tag => tag.name === 'button' && tag.attrs.get('id') === id);
    const source = htmlWithoutComments.match(new RegExp(`<button\\b(?=[^>]*id="${id}")[^>]*>[\\s\\S]*?<\\/button>`))?.[0];
    assert(tab && tab.attrs.get('role') === 'tab' && source,
      `Missing horizontal traffic tab ${label}.`);
    const actualLabel = source.replace(/<[^>]*>/g, '').trim();
    assert(id === 'traffic-tab-interfaces'
      ? ['接口流量', '接口流量 / 曲线'].includes(actualLabel)
      : actualLabel === label, `Unexpected traffic tab label for ${id}.`);
  }
  for (const [family, address] of [['ipv4', 'IPv4 地址'], ['ipv6', 'IPv6 地址']]) {
    const tables = tags.filter(tag => tag.name === 'table' &&
      tag.attrs.get('data-traffic-table') === family);
    assert.equal(tables.length, 1, `There must be exactly one static ${family} traffic table.`);
    const table = htmlWithoutComments.match(new RegExp(`<table\\b(?=[^>]*data-traffic-table="${family}")[^>]*>[\\s\\S]*?<\\/table>`))?.[0];
    assert(table, `Missing ${family} traffic table.`);
    const headers = [...table.matchAll(/<th\b[^>]*>([^<]*)<\/th>/g)].map(match => match[1]);
    assert.equal(headers.length, 9, `${family} traffic table retains eight observed fields plus its sequence.`);
    assert.equal(headers[0], '序号');
    assert.equal(headers[2], address,
      `${family} address header casing must remain exact.`);
    for (const id of [`traffic-${family}-table`, `traffic-${family}-body`]) {
      assert.equal(tags.filter(tag => tag.attrs.get('id') === id).length, 1,
        `Traffic family lookup ID must occur exactly once: ${id}`);
    }
  }
  const trafficBodySource = functionSource('trafficBody');
  for (const id of ['traffic-ipv4-body', 'traffic-ipv6-body']) {
    assert.equal([...trafficBodySource.matchAll(new RegExp(`['"]${id}['"]`, 'g'))].length, 1,
      `Traffic body lookup must not duplicate ${id}.`);
  }
});

test('IPv6 traffic address CSS is wider than IPv4 and remains readable in a scroller', () => {
  const rules = [...css.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/([^{}]+)\{([^{}]*)\}/g)]
    .map(match => ({ selector: match[1].trim(), declarations: match[2] }));
  const base = rules.find(item => item.selector.split(',').map(value => value.trim()).includes('.traffic-family-table') && /--col-address\s*:/.test(item.declarations));
  const ipv6 = rules.find(item => item.selector.includes('.device-traffic-table[data-device-traffic-table="ipv6"]') &&
    /--col-address\s*:/.test(item.declarations));
  assert(base && ipv6, 'Missing separate base IPv4 and IPv6 address-column width rules.');
  const ipv4Width = /(?:^|;)\s*--col-address\s*:\s*([\d.]+)(px|%)/.exec(base.declarations);
  const ipv6Width = /(?:^|;)\s*--col-address\s*:\s*([\d.]+)(px|%)/.exec(ipv6.declarations);
  assert(ipv4Width && ipv6Width);
  assert.equal(ipv6Width[2], ipv4Width[2]);
  assert(Number(ipv6Width[1]) > Number(ipv4Width[1]),
    `IPv6 address column ${ipv6Width[1]}${ipv6Width[2]} must exceed IPv4 ${ipv4Width[1]}${ipv4Width[2]}.`);
  assert.match(css, /\.table-scroll\s*\{[^}]*overflow-x\s*:\s*auto/i);
  const addressStyle = rules.find(item => item.selector.includes('.data-table :is(.col-address,') && /white-space\s*:\s*nowrap/.test(item.declarations));
  assert(addressStyle, 'Semantic address cells remain unbroken independently of their column positions.');
  assert.doesNotMatch(addressStyle.declarations, /overflow-wrap\s*:\s*anywhere|word-break\s*:\s*break-all/);
  const table = ipv6;
  const minWidth = /min-width\s*:\s*([\d.]+)px/.exec(table?.declarations || '');
  assert(minWidth, 'The IPv6 table needs a minimum width inside the horizontal scroller.');
  const addressWidth = Number(ipv6Width[1]) * (ipv6Width[2] === '%' ? Number(minWidth[1]) / 100 : 1);
  // Static layout budget: 39 monospace characters at 8px plus two 8px cell insets.
  assert(addressWidth >= 39 * 8 + 16, 'Reserve space for a full IPv6 address on one line.');
});

test('ARP add/edit editor is hidden until explicit row or add triggers', () => {
  const editor = tags.find(tag => tag.attrs.get('id') === 'arp-entry-editor');
  assert(editor && editor.name === 'tr' && editor.attrs.has('hidden'),
    'The inline ARP entry editor row must start hidden in static HTML.');
  const table = htmlWithoutComments.match(/<table\b(?=[^>]*id="arp-bindings-table")[^>]*>[\s\S]*?<\/table>/)?.[0] || '';
  const bodies = [...table.matchAll(/<tbody\b[^>]*>[\s\S]*?<\/tbody>/g)].map(match => match[0]);
  assert.equal(bodies.length, 2, 'ARP editor rows and saved bindings need separate table bodies.');
  assert(bodies.some(body => /id="arp-bindings-body"/.test(body) && !/id="arp-entry-editor"/.test(body)));
  const editorBody = bodies.find(body => /<tbody\b[^>]*>\s*<tr\b[^>]*id="arp-entry-editor"/.test(body));
  assert(editorBody, 'The inline editor is a direct child of its own table body.');
  assert.equal([...editorBody.matchAll(/<td\b/g)].length, 7);
  const add = tags.find(tag => tag.attrs.get('id') === 'arp-add-binding');
  assert(add && add.name === 'button' && add.attrs.get('type') === 'button' &&
    add.attrs.get('data-arp-action') === 'add', 'ARP add is an explicit non-submit trigger.');
  assert.match(functionSource('bindArpControls'), /clearArpEditor\(true\)/);
  assert.match(functionSource('editArpRow'), /canOpenInlineEditor\('arp'\)[\s\S]*?row\.tr\.classList\.add\('inline-entry-editor'\)/);
  assert.match(functionSource('updateArpRow'), /data-arp-action',\s*'edit'/);
});

test('DNS list panels use subscription table bodies and keep manual domain textareas', () => {
  for (const list of ['blacklist', 'whitelist']) {
    const body = tags.find(tag => tag.attrs.get('id') === `dns-${list}-subscriptions`);
    assert.equal(body?.name, 'tbody');
    assert.match(htmlWithoutComments,
      new RegExp(`<table\\b[^>]*>(?:(?!<\\/table>)[\\s\\S])*?<tbody\\b[^>]*id="dns-${list}-subscriptions"`),
      `The ${list} subscriptions body must be in a table.`);
    const button = tags.find(tag => tag.attrs.get('id') === `dns-add-${list}-subscription`);
    assert.equal(button?.name, 'button');
    assert.equal(button.attrs.get('type'), 'button');
    assert.equal(tags.find(tag => tag.attrs.get('id') === `dns-${list}-domains`)?.name, 'textarea');
    assert.equal(tags.some(tag => tag.attrs.get('id') === `dns-${list}-urls`), false);
  }
});

test('ARP has seven numbered columns and configuration enable/disable lives with edit/delete actions', () => {
  const table = htmlWithoutComments.match(/<table\b(?=[^>]*id="arp-bindings-table")[^>]*>[\s\S]*?<\/table>/)?.[0];
  assert(table, 'Missing the ARP binding table.');
  assert.deepEqual([...table.matchAll(/<th\b[^>]*>([^<]*)<\/th>/g)].map(match => match[1]),
    ['序号', '名称', 'IPv4 地址', 'MAC 地址', '接口', '绑定类型', '操作'],
    'ARP gains a sequence column, never a standalone configuration status column.');
  const body = tags.find(tag => tag.attrs.get('id') === 'arp-bindings-body');
  assert.equal(body?.attrs.get('data-empty-colspan'), '7');
  const colspans = [...table.matchAll(/\bcolspan="(\d+)"/g)].map(match => Number(match[1]));
  assert(colspans.length > 0 && colspans.every(value => value === 7));
  const render = functionSource('renderArp');
  const remove = functionSource('removeArpRow');
  for (const [name, source] of [['renderArp', render], ['removeArpRow', remove]]) {
    assert.match(source, /emptyRow\([^,]+,\s*6,/, `${name} supplies its six descriptive/action cells before sequence decoration.`);
  }
  assert.match(functionSource('emptyRow'), /syncRecordTable\(body\)/,
    'The shared empty-row helper must expand the final colspan to all seven numbered columns.');
  const update = functionSource('updateArpRow');
  assert.match(update, /makeStatusToggle\(entry\.enabled/);
  assert.match(update, /actionGroup\.append\([^)]*(?:toggle|status)[^)]*\)/);
  assert.match(update, /actionGroup\.append\([^)]*edit[^)]*remove[^)]*\)/);
  const actionItems = /actionGroup\.append\(([^)]*)\)/.exec(update)?.[1]?.split(',').map(value => value.trim()) || [];
  assert.deepEqual(actionItems, ['toggle', 'edit', 'remove'],
    'The ARP operation cell must contain config toggle, edit, then delete—no separate status column.');
  assert.doesNotMatch(update, /\bentry\.online\b/,
    'The ARP enabled toggle controls saved configuration, never observed online status.');
  assert.match(functionSource('collectArp'), /enabled:\s*entry\.enabled/,
    'ARP writes the config enabled boolean returned by GET.');
});

test('every configuration-toggle table keeps its toggle in 操作, not a standalone 状态 column', () => {
  const headersOf = table => [...table.matchAll(/<th\b[^>]*>([^<]*)<\/th>/g)].map(match => match[1]);
  const staticTable = (id, message) => {
    const table = [...htmlWithoutComments.matchAll(/<table\b[^>]*>[\s\S]*?<\/table>/g)]
      .map(match => match[0]).find(source => new RegExp(`\\bid="${id}"`).test(source));
    assert(table, message);
    return table;
  };
  const assertOperationHeaders = (name, headers, expected) => {
    assert(!headers.includes('状态'), `${name} must not retain a standalone configuration 状态 column.`);
    assert.deepEqual(headers, expected, `${name} must end with its actual 操作 column.`);
  };
  const assertRowToggle = (name, source, toggle) => {
    assert.match(source, /makeStatusToggle\(/, `${name} needs its per-row configuration toggle.`);
    assert.match(source, new RegExp(
      `(actions|actionGroup|rowActions|operation|action)\\.append\\([^)]*\\b${toggle}\\b(?:\\);\\s*\\1\\.append\\(|[^)]*)\\b(?:remove|delete)\\b[^)]*\\)`),
    `${name} must put its configuration toggle and delete action together in 操作.`);
    assert.doesNotMatch(source, new RegExp(`\\[\\s*${toggle}\\s*,`),
      `${name} must not render the toggle as a standalone first/status cell.`);
    assert.doesNotMatch(source, /\b(?:status|enabled|active|toggle)Cell\b/,
      `${name} must not build a separate status cell for its configuration toggle.`);
  };

  const leaseTable = staticTable('leases-body', 'Missing DHCP static-lease table.');
  assertOperationHeaders('DHCP static leases', headersOf(leaseTable),
    ['序号', '名称', '主机名', 'MAC 地址', 'IPv4 地址', '子网掩码', '首选 DNS', '备选 DNS', '操作']);
  assert.match(leaseTable, /colspan="9"/i);
  assertRowToggle('DHCP static leases', functionSource('appendLease'), 'enabled');
  assert.match(functionSource('updateEmptyLeases'), /colSpan\s*=\s*9/);

  for (const family of ['ipv4', 'ipv6']) {
    const table = staticTable(`blacklist-${family}-body`, `Missing DHCP ${family} blacklist table.`);
    assertOperationHeaders(`DHCP ${family} blacklist`, headersOf(table),
      ['序号', '名称', 'MAC 地址', '时间分组', '操作']);
    assert.match(table, /colspan="5"/i);
  }
  assertRowToggle('DHCP v4/v6 blacklists', functionSource('appendBlacklistRow'), 'enabled');
  assert.match(functionSource('updateEmptyBlacklist'), /colSpan\s*=\s*5/);

  for (const [id, columns] of [
    ['connection-limits-body', ['序号', '名称', '源地址', '分组', 'TCP上限', 'UDP上限', '出口', '生效时间', '操作']],
    ['mac-access-body', ['序号', '名称', '终端名称', 'MAC 地址', 'MAC 分组', '出口', '生效时间', '操作']],
    ['nat-policy-rules-body', ['序号', '名称', '动作', '进接口', '出接口', '源 IP', '目的 IP', '转换地址', '时间分组', '操作']],
    ['upnp-policy-body', ['序号', '名称', 'IP 列表', 'IP 分组', '线路', '时间分组', '备注', '操作']]
  ]) {
    const table = staticTable(id, `Missing table with ${id}.`);
    assertOperationHeaders(id, headersOf(table), columns);
    assert.match(table, new RegExp(`colspan="${columns.length}"`));
  }
  assertRowToggle('Scheduled security rules', functionSource('renderSecurityRows'), 'toggle');
  assert.match(functionSource('renderSecurityRows'), /emptyRow\(body, key === 'connection-limits' \? 8 : 7,/);

  const routeRender = functionSource('renderStaticRoutes');
  const routeHeader = /\[([^\]]+)\]\.forEach\(label/.exec(routeRender)?.[1];
  assert(routeHeader, 'Static-route header must be explicitly generated from its real column list.');
  const routeHeaders = [...routeHeader.matchAll(/'([^']*)'/g)].map(match => match[1]);
  assertOperationHeaders('Static routes', routeHeaders,
    ['序号', '名称', '地址族', '目标地址', '子网掩码 / 前缀长度', '网关', '优先级', '接口', '操作']);
  assertRowToggle('Static routes', functionSource('appendRoute'), 'active');
  assert.match(functionSource('updateEmptyRoutes'), /colSpan\s*=\s*9/);

  const natTable = htmlWithoutComments.match(
    /<table\b(?=[^>]*class="[^"]*\bnat-rule-table\b[^"]*")[^>]*>[\s\S]*?<\/table>/)?.[0];
  assert(natTable, 'Missing NAT port-mapping table.');
  assertOperationHeaders('NAT port mappings', headersOf(natTable),
    ['序号', '名称', '协议', 'WAN 端口', 'LAN IPv4 地址', 'LAN 端口', '回环', '操作']);
  assert.match(natTable, /colspan="8"/i);
  assertRowToggle('NAT port mappings', functionSource('appendNatRule'), 'status');

  const ddnsTable = htmlWithoutComments.match(
    /<table\b(?=[^>]*class="[^"]*\bddns-table\b[^"]*")[^>]*>[\s\S]*?<\/table>/)?.[0];
  assert(ddnsTable, 'Missing DDNS table.');
  const ddnsHeaders = headersOf(ddnsTable);
  assert(!ddnsHeaders.includes('状态'), 'DDNS configured enable state must not become a standalone status column.');
  assert(ddnsHeaders.includes('更新结果'), 'DDNS runtime 更新结果 must remain a distinct column.');
  assert.equal(ddnsHeaders.at(-1), '操作');
  const ddnsRow = functionSource('appendDdnsRow');
  assert.match(ddnsRow, /makeStatusToggle\(service\.enabled/);
  assert.match(ddnsRow, /actions\.append\([^)]*\btoggle\b[^)]*\bremove\b[^)]*\)/,
    'DDNS enable/disable belongs beside edit/delete in 操作.');
  assert.match(ddnsRow, /tr\.append\([\s\S]*?result,\s*action\)/,
    'DDNS runtime update result stays separate from its configuration toggle.');

  const clientsTable = staticTable('dhcp-clients-body', 'Missing DHCP client runtime table.');
  assert(headersOf(clientsTable).includes('分配类型'),
    'DHCP client classification is runtime information and remains in 分配类型.');
  assert.doesNotMatch(functionSource('renderDhcpClients'), /makeStatusToggle/,
    'Read-only DHCP client status must not be converted into a configuration toggle.');
});

test('connection limits has IPv4, IPv6 and MAC tabs sharing one rule form', () => {
  const form = tags.find(tag => tag.attrs.get('id') === 'connection-limits-form');
  assert.equal(form?.attrs.get('data-config'), 'connection.limits');
  const formSource = htmlWithoutComments.slice(form.end, htmlWithoutComments.indexOf('</form>', form.end));
  const tabList = /<div\b(?=[^>]*\brole="tablist")[^>]*>[\s\S]*?<\/div>/.exec(formSource)?.[0];
  assert(tabList, 'The rule form must contain a tab list.');
  const tabButtons = tagsOf(tabList).tags.filter(tag => tag.name === 'button');
  assert.deepEqual(tabButtons.map(tag => tag.attrs.get('data-limit-tab')), ['ipv4', 'ipv6', 'mac']);
  for (const [index, label] of ['IPv4 限制', 'IPv6 限制', 'MAC 限制'].entries()) {
    const { attrs, end } = tabButtons[index];
    assert.equal(attrs.get('id'), 'limit-tab-' + attrs.get('data-limit-tab'));
    assert.equal(attrs.get('type'), 'button');
    assert.equal(attrs.get('role'), 'tab');
    assert.equal(attrs.get('aria-controls'), 'connection-limits-panel');
    assert.equal(attrs.get('aria-selected'), index === 0 ? 'true' : 'false');
    assert.equal(Number(attrs.get('tabindex') ?? 0), index === 0 ? 0 : -1);
    assert.equal(tabList.slice(end, tabList.indexOf('</button>', end)).trim(), label);
  }
  const panel = tagsOf(formSource).tags.find(tag => tag.attrs.get('id') === 'connection-limits-panel');
  assert.equal(panel?.attrs.get('role'), 'tabpanel');
  assert.equal(panel.attrs.get('aria-labelledby'), 'limit-tab-ipv4');
  assert(!panel.attrs.has('hidden'));

  const bind = functionSource('bindSecurityRules');
  assert.match(bind, /addEventListener\('click', \(\) => activate\(button\)\)/);
  assert.match(bind, /addEventListener\('keydown',[\s\S]*?Home:[\s\S]*?End:[\s\S]*?ArrowLeft:[\s\S]*?ArrowRight:[\s\S]*?if \(activate\(tabs\[next\]\)\) tabs\[next\]\.focus\(\)/);
  assert.match(functionSource('setConnectionLimitTab'), /if \(state\.security\.editor\) \{[\s\S]*?return false;/,
    'An unfinished inline editor must not silently lose its family or focus.');
  const render = functionSource('renderSecurityRows');
  assert.match(render, /setAttribute\('aria-labelledby', 'limit-tab-' \+ tab\)/);
  assert.match(render, /if \(limits && rule\.source_type !== tab\) return;/);
  assert.match(functionSource('openSecurityEditor'), /type: key === 'connection-limits' \? rule\?\.source_type \|\| state\.security\.tab : 'mac'/);
  assert.match(functionSource('updateSecuritySource'), /addCreateGroupChoice\(select, limitGroupKeys\[type\]\)/);
  assert.match(functionSource('openSecurityEditor'), /addCreateGroupChoice\(select, 'time-groups'\)/);
  assert.match(functionSource('collectSecurityRules'), /const \{ rules, limitInputs \} = state\.security;[\s\S]*?rules\.map\([\s\S]*?return \{ rules: clone\(draft\) \};/,
    'A single save must collect the rules from all three families.');
});

test('connection limits requests and validates IPv6 groups with the other source groups', async () => {
  const responses = {
    'time.groups': { groups: [{ name: 'Weekdays', days: ['1', '2'], start: '08:00', end: '18:00' }] },
    'ip.groups': { groups: [{ name: 'IPv4 clients', addresses: ['192.0.2.0/24'] }] },
    'ipv6.groups': { groups: [{ name: 'IPv6 clients', addresses: ['2001:db8::/64'] }, { name: 'Empty', addresses: [] }] },
    'mac.groups': { groups: [{ name: 'MAC clients', addresses: ['02:11:22:33:44:55'] }] }
  };
  const calls = [];
  const signal = new AbortController().signal;
  const constantsSource = ['bytesOf', 'validIPv4', 'validMac', 'NAT_POLICY_LIMITS']
    .map(name => `const ${name} = ${expressionSource(name)};`).join('\n');
  const validators = ['natPolicyName', 'hasExactFields', 'validWeeklyGroup', 'upnpRestartTime', 'groupAddress', 'validGroupConfig',
    'ipGroupAddress', 'natPolicyCIDR', 'natPolicyIPNumber', 'ipv6GroupAddress', 'ipv6Words', 'formatGroupIPv6', 'securityReferencesValid'];
  const readSecurityGroups = vm.runInNewContext(constantsSource + '\n' +
    [...validators, 'readSecurityGroups'].map(functionSource).join('\n') + '\nreadSecurityGroups;', {
    TextEncoder,
    ApiError: class extends Error { constructor(code, message) { super(message); this.code = code; } },
    api: async (action, options) => {
      assert.equal(options.signal, signal);
      assert.equal(options.method ?? 'GET', 'GET');
      assert(Object.hasOwn(responses, action), `Unexpected group request: ${action}`);
      calls.push(action);
      return responses[action];
    }
  }, { timeout: 1000 });
  const schedule = { mode: 'group', name: 'Weekdays' };
  const rule = { source_type: 'ipv6', group: 'IPv6 clients', schedule };
  const groups = await readSecurityGroups('connection-limits', [rule], signal);
  assert.deepEqual(calls.splice(0).sort(), Object.keys(responses).sort());
  for (const [family, action] of [['time', 'time.groups'], ['ipv4', 'ip.groups'], ['ipv6', 'ipv6.groups'], ['mac', 'mac.groups']]) {
    assert.deepEqual(groups[family], responses[action].groups);
  }
  for (const group of ['IPv4 clients', 'Empty', 'Missing']) {
    await assert.rejects(readSecurityGroups('connection-limits', [{ ...rule, group }], signal), { code: 'INVALID_RESPONSE' });
  }
  responses['ipv6.groups'] = { groups: [{ name: 'IPv6 clients', addresses: ['192.0.2.1'] }] };
  await assert.rejects(readSecurityGroups('connection-limits', [rule], signal), { code: 'INVALID_RESPONSE' });
  calls.length = 0;
  await readSecurityGroups('mac-access', [{ schedule, group: 'MAC clients' }], signal);
  assert.deepEqual(calls, ['time.groups', 'mac.groups']);
  for (const group of ['Missing', 'IPv4 clients'])
    await assert.rejects(readSecurityGroups('mac-access', [{ schedule, group }], signal), { code: 'INVALID_RESPONSE' });
});

test('time groups and UPnP expose all weekdays, bounded restart controls and separate mapping status', () => {
  const attrs = id => {
    const tag = tags.find(candidate => candidate.attrs.get('id') === id);
    assert(tag, `Missing control ${id}`);
    return tag.attrs;
  };
  for (const [id, end] of [['time-groups-days', 'fieldset'], ['upnp-restart-days', 'div']]) {
    const block = htmlWithoutComments.match(new RegExp(`id="${id}"[^>]*>([\\s\\S]*?)</${end}>`))?.[1];
    assert(block, `Missing weekday choices in ${id}`);
    const days = [...block.matchAll(/<input\b(?=[^>]*type="checkbox")[^>]*value="(\d)"[^>]*>/g)];
    assert.deepEqual(days.map(match => match[1]), [...'1234560']);
    if (id === 'upnp-restart-days') for (const [tag] of days) assert.match(tag, /\bdisabled\b/);
  }
  for (const id of ['time-groups-start', 'time-groups-end', 'upnp-restart-time']) {
    assert.equal(attrs(id).get('type'), 'time');
    assert.equal(attrs(id).get('step'), '60');
  }
  assert.equal(attrs('time-groups-end-midnight').get('type'), 'checkbox');
  assert.equal(attrs('upnp-restart-time').get('value'), '00:00');
  assert.equal(attrs('upnp-allowed-start').get('value'), '0.0.0.0');
  assert.equal(attrs('upnp-allowed-end').get('value'), '255.255.255.255');
  assert(attrs('upnp-settings-fields').has('disabled'));
  assert.doesNotMatch(htmlWithoutComments, /id="upnp-line-interval"/);
  for (const tab of ['basic', 'policy']) {
    assert.equal(attrs(`upnp-settings-tab-${tab}`).get('aria-controls'), `upnp-settings-panel-${tab}`);
    assert.equal(attrs(`upnp-settings-panel-${tab}`).get('aria-labelledby'), `upnp-settings-tab-${tab}`);
  }
  assert.equal(attrs('upnp-address-single').get('type'), 'text');
  for (const id of ['upnp-policy-time-group', 'nat-policy-rule-time-group'])
    assert(tags.some(tag => tag.name === 'select' && tag.attrs.get('id') === id));
  const status = htmlWithoutComments.match(/<article\b[^>]*id="nat-upnp-panel"[\s\S]*?<\/article>/)?.[0];
  assert(status);
  assert.deepEqual([...status.matchAll(/<th\b[^>]*>([^<]*)<\/th>/g)].map(match => match[1]),
    ['序号', '协议', '外部端口', '内部 IPv4 地址', '内部端口', '创建时间', '应用描述', '线路', '操作']);
  assert.match(status, /colspan="9"/);
  assert.doesNotMatch(status, /<form\b|type="submit"/);
});

test('DDNS lists nine columns and uses the shared Add button with no selection or JSON transfer', () => {
  const ddnsView = htmlWithoutComments.match(/<section\b(?=[^>]*id="view-ddns")[\s\S]*?<\/section>/)?.[0];
  assert(ddnsView, 'Missing Dynamic DNS view.');
  const form = tags.find(tag => tag.name === 'form' && tag.attrs.get('id') === 'ddns-form');
  assert(form && form.attrs.get('data-config') === 'ddns');
  const editor = tags.find(tag => tag.attrs.get('id') === 'ddns-editor');
  assert(editor && editor.attrs.has('hidden'), 'DDNS editor must open only after Add/Edit.');
  const table = ddnsView.match(/<table\b[^>]*class="data-table ddns-table"[^>]*>[\s\S]*?<\/table>/)?.[0];
  assert(table, 'Missing static DDNS service table.');
  const headers = [...table.matchAll(/<th\b[^>]*>([^<]*)<\/th>/g)].map(match => match[1]);
  assert.deepEqual(headers,
    ['序号', '名称', '服务商', '域名', '记录类型', '地址来源接口', 'MAC 地址', '更新结果', '操作']);
  assert.match(table, /<td\b[^>]*colspan="9"/);
  assert(ddnsView.indexOf('<table') < ddnsView.indexOf('<article id="ddns-editor"'),
    'DDNS must show the list before the add/edit editor.');
  assert(ddnsView.indexOf('id="ddns-add"') < ddnsView.indexOf('<article id="ddns-editor"'),
    'The Add trigger must precede the initially closed editor.');
  const add = tags.find(tag => tag.name === 'button' && tag.attrs.get('id') === 'ddns-add');
  assert(add);
  assert.equal(add.attrs.get('type'), 'button');
  for (const style of ['button', 'button-small']) assert(add.attrs.get('class')?.split(/\s+/).includes(style));
  assert.match(ddnsView, /id="ddns-add"[^>]*>\+添加DDNS<\/button>/);
  assert.doesNotMatch(ddnsView, /ddns-(?:import|export|selection)|type="file"|导入|导出/);
  assert.doesNotMatch(functionSource('appendDdnsRow'), /ddns-selection|checkbox/);
  assert.doesNotMatch(js, /\b(?:validateDdnsImport|exportDdnsTemplate|importDdnsFile)\b/);
  const scheduleStatus = functionSource('scheduleStatus');
  assert.doesNotMatch(scheduleStatus, /ddns|result|update/i,
    'An empty DDNS list must not start a status or update-result poll.');

  const render = functionSource('renderDdnsEditor');
  for (const field of ['ddns-provider', 'ddns-name', 'ddns-domain', 'ddns-lookup-host',
    'ddns-family', 'ddns-interface', 'ddns-enabled'])
    assert(render.includes(field), `Missing native DDNS field ${field}.`);
  for (const key of ['username', 'password', 'token', 'update_url'])
    assert(render.includes(`'${key}'`), `Missing explicit provider credential/native URL field ${key}.`);
  const providerFields = functionSource('syncDdnsControls');
  assert.match(providerFields, /key === 'token' \? editor\.provider\.value === 'cloudflare'/);
  assert.match(providerFields, /key === 'update_url' \? editor\.provider\.value === 'custom'/);
  assert.match(functionSource('ddnsPayload'), /ip_source:\s*'network'[\s\S]*?ip_network:\s*iface/);
});

test('traffic availability follows real status objects and never promotes IPv6 remote peers', () => {
  const ipv4Source = functionSource('trafficSource');
  assert.match(ipv4Source, /device_traffic_status/);
  assert.match(ipv4Source, /statusName/);
  assert.match(ipv4Source, /['"]available['"]\s*,\s*['"]empty['"]\]\.includes\(statusName\)/,
    'IPv4 source availability must follow device_traffic_status.status.');
  assert.match(ipv4Source, /statusName\s*\|\|\s*['"]unavailable['"]/,
    'Unavailable IPv4 status must not be confused with a readable empty source.');
  assert.match(ipv4Source, /available\s*:/);

  const ipv6Source = functionSource('trafficIPv6Source');
  assert.match(ipv6Source, /device_traffic_ipv6_status/);
  assert.match(ipv6Source, /identity_status/);
  assert.match(ipv6Source, /conntrack_status/);
  assert.match(ipv6Source, /identityStatus\s*===\s*['"]available['"]\s*&&\s*conntrackStatus\s*===\s*['"]available['"]/);
  assert.doesNotMatch(ipv6Source, /device_traffic_ipv6_available/,
    'IPv6 traffic must not depend on the retired availability flag.');
  assert.match(ipv6Source, /远端|remote/i,
    'IPv6 unavailable status must explicitly avoid claiming remote peers are LAN devices.');

  const render = functionSource('renderTrafficFamily');
  assert.match(render, /row\.online\s*===\s*true/);
  assert.match(render, /远端|remote/i);
});

test('demo traffic uses the IPv6 status schema and three explicit IPv6 rows', () => {
  const demo = functionSource('demoRequest');
  assert.match(demo, /device_traffic_ipv6_status\s*:\s*\{[\s\S]*?identity_status\s*:\s*['"]available['"][\s\S]*?conntrack_status\s*:\s*['"]available['"]/,
    'Demo status must expose both authoritative IPv6 sources as available.');
  const rows = /device_traffic_ipv6\s*:\s*\[([\s\S]*?)\]\s*,\s*interfaces\s*:/.exec(demo)?.[1];
  assert(rows, 'Demo status must contain an explicit IPv6 traffic row array.');
  assert((rows.match(/\bdemo\s*:\s*true\b/g) || []).length >= 3,
    'Demo status must contain at least three explicit demo-only IPv6 rows.');
  assert((rows.match(/\bonline\s*:\s*true\b/g) || []).length >= 3);
  const fullAddress = '2001:0db8:0008:0001:0211:22ff:fe33:4455';
  assert.equal(fullAddress.length, 39);
  assert.match(rows, new RegExp(fullAddress.replace(/:/g, '\\:')),
    'Demo status must include a full 39-character IPv6 address.');
});

test('DNS upstream slots are one form and are visible only for multi or DoH modes', () => {
  const form = htmlWithoutComments.match(/<form\b(?=[^>]*id="dns-form")(?=[^>]*data-config="dns")[^>]*>[\s\S]*?<\/form>/)?.[0];
  assert(form, 'Missing the single DNS configuration form.');
  for (const id of ['dns-primary', 'dns-secondary', 'dns-upstream-3', 'dns-upstream-4']) {
    assert.equal((form.match(new RegExp(`\\bid="${id}"`, 'g')) || []).length, 1,
      `DNS upstream input must occur exactly once: ${id}`);
  }
  assert.doesNotMatch(form, /dns-upstream-[5-9]/, 'DNS must not advertise more than four upstream slots.');
  for (const id of ['dns-upstream-3-row', 'dns-upstream-4-row']) {
    const row = tags.find(tag => tag.attrs.get('id') === id);
    assert(row && row.attrs.has('hidden'), `${id} must start hidden outside managed SmartDNS modes.`);
  }
  const sync = functionSource('syncDnsControls');
  assert.match(sync, /const fourUpstreams\s*=\s*enabled\s*&&\s*\['multi',\s*'doh'\]\.includes\(mode\)/);
  assert.match(sync, /upstream3Row\.hidden\s*=\s*!fourUpstreams/);
  assert.match(sync, /upstream4Row\.hidden\s*=\s*!fourUpstreams/);
  const collect = functionSource('collectDns');
  const extraLine = /const extraUpstreams\s*=\s*([^;]+);/.exec(collect)?.[1] || '';
  const upstreamLine = /const upstreams\s*=\s*([^;]+);/.exec(collect)?.[1] || '';
  const supportedModeGate = /fourUpstreams|\[['"]multi['"],\s*['"]doh['"]\]\.includes\(mode\)|mode\s*===\s*['"]multi['"][\s\S]*?mode\s*===\s*['"]doh['"]/;
  assert(supportedModeGate.test(extraLine) || supportedModeGate.test(upstreamLine),
    'Only multi / DoH collection may include slots three and four.');
  assert.match(collect, /mode\s*===\s*'udp'[\s\S]*?mode\s*===\s*'proxy'|mode\s*===\s*'proxy'[\s\S]*?mode\s*===\s*'udp'/,
    'DNS collection must retain explicit UDP/proxy mode handling.');
});

test('DNS labels follow upstream mode without changing input IDs or payload keys', () => {
  const form = htmlWithoutComments.match(/<form\b(?=[^>]*id="dns-form")(?=[^>]*data-config="dns")[^>]*>[\s\S]*?<\/form>/)?.[0];
  assert(form, 'Missing DNS settings form.');
  for (const id of ['dns-primary', 'dns-secondary', 'dns-upstream-3', 'dns-upstream-4']) {
    assert.equal((form.match(new RegExp(`\\bid="${id}"`, 'g')) || []).length, 1,
      `Presentation-label changes must preserve the existing DNS input ID: ${id}`);
  }
  assert.match(form, /<label\b[^>]*id="dns-primary-label"[^>]*for="dns-primary">首选DNS<\/label>/);
  assert.match(form, /<label\b[^>]*id="dns-secondary-label"[^>]*for="dns-secondary">备用DNS<\/label>/);

  const sync = functionSource('syncDnsControls');
  assert.match(sync, /const dnsLabels\s*=\s*mode\s*===\s*['"]doh['"]/);
  assert.match(sync, /mode\s*===\s*['"]multi['"]/);
  for (const label of ['上游DNS1', '上游DNS2', '上游DoH1', '上游DoH2', '上游DoH3', '上游DoH4'])
    assert(sync.includes(label), `DNS mode switch must provide the requested label ${label}.`);
  assert.match(sync, /dnsLabels\[index\]/);
  assert.match(sync, /dns-primary-label[\s\S]*dns-upstream-4-label/);
  assert.match(sync, /首选DNS/);
  assert.match(sync, /备用DNS/);
  assert.match(sync, /dns-upstream-3/);
  assert.match(sync, /dns-upstream-4/);

  assert.doesNotMatch(html + '\n' + js, /主(?:\s*\/\s*备用)?\s*DNS|备用\s+DNS/,
    'Visible help, validation and summary text must use 首选DNS / 备用DNS instead of main/backup DNS.');
  assert.doesNotMatch(form, /dns-upstream-port|name="upstream_port"/);
  for (const id of ['dns-dualstack', 'dns-intercept'])
    assert.match(form, new RegExp(`<input\\b(?=[^>]*id="${id}")[^>]*type="checkbox"`));
  for (const kind of ['blacklist', 'whitelist']) {
    assert.match(form, new RegExp(`<textarea\\b[^>]*id="dns-${kind}-domains"`));
    for (const field of ['url', 'name'])
      assert.match(form, new RegExp(`<input\\b[^>]*id="dns-${kind}-subscription-${field}"`));
  }
  for (const name of ['collectDns', 'dnsPayloadFromBaseline'])
    assert.doesNotMatch(functionSource(name), /upstream_port|dns-upstream-port/,
      'The fixed SmartDNS port is response metadata only.');
});

test('DHCP static leases expose optional netmask inheritance without dropping DNS fields', () => {
  const row = functionSource('appendLease');
  assert.match(row, /makeInput\('',\s*'text',\s*(?:typeof lease\.netmask === 'string' \?\s*)?lease\.netmask/);
  assert.match(row, /静态租约子网掩码/);
  assert.match(row, /留空继承 DHCP/);
  assert.match(row, /controls:\s*\[displayName,\s*name,\s*mac,\s*ip,\s*netmask,\s*dnsPrimary,\s*dnsAlternate\],\s*validate:\s*collectDhcpStatic/);
  assert.match(functionSource('openConfigRowEditor'), /\[\.\.\.controls,\s*actions\]\.forEach/);
  const collect = functionSource('collectDhcpStatic');
  assert.match(collect, /const leaseMask\s*=\s*row\.netmask\.value\.trim\(\)/);
  assert.match(collect, /return \{ id: row\.id, display_name, name, mac, ip, netmask:\s*leaseMask/);
  assert.match(collect, /row\.dnsPrimary|row\.dnsAlternate/,
    'Adding netmask must preserve the existing per-lease DNS override fields.');
});

test('IPv6 WAN and LAN are horizontal tabs inside one IPv6 form without requiring deferred prefix assignment', () => {
  const formTags = tags.filter(tag => tag.name === 'form' && tag.attrs.get('id') === 'ipv6-form');
  assert.equal(formTags.length, 1, 'IPv6 WAN and LAN must share exactly one form.');
  assert.equal(formTags[0].attrs.get('data-config'), 'ipv6');
  const tabs = tags.filter(tag => tag.name === 'button' && tag.attrs.has('data-ipv6-tab'));
  assert.deepEqual(tabs.map(tag => tag.attrs.get('data-ipv6-tab')), ['wan', 'wan2', 'lan']);
  assert.equal(tabs[1].attrs.has('hidden'), true);
  const tablist = tags.find(tag => tag.attrs.get('id') === 'ipv6-config-tabs');
  assert(tablist && tablist.attrs.get('role') === 'tablist' &&
    tablist.attrs.get('aria-orientation') === 'horizontal');
  for (const [tabId, panelId, selected] of [
    ['ipv6-tab-wan', 'ipv6-wan-panel', 'true'],
    ['ipv6-tab-wan2', 'ipv6-wan2-panel', 'false'],
    ['ipv6-tab-lan', 'ipv6-lan-panel', 'false']
  ]) {
    const tab = tags.find(tag => tag.attrs.get('id') === tabId);
    const panel = tags.find(tag => tag.attrs.get('id') === panelId);
    assert(tab && panel && tab.attrs.get('role') === 'tab' && panel.attrs.get('role') === 'tabpanel');
    assert.equal(tab.attrs.get('aria-controls'), panelId);
    assert.equal(tab.attrs.get('aria-selected'), selected);
    assert.equal(panel.attrs.has('hidden'), selected === 'false');
  }
  const setTab = functionSource('setIPv6Tab');
  assert.match(setTab, /panel\.hidden\s*=\s*!active/);
});

test('saved Wi-Fi delete controls follow removable capabilities and send isolated minimal payloads', () => {
  const validWifi = functionSource('validWifiConfig');
  assert.equal((validWifi.match(/typeof item\.removable\s*===\s*'boolean'/g) || []).length, 2,
    'Individual AP and combined-pair capability fields must both be strictly boolean.');
  assert.doesNotMatch(validWifi, /Boolean\(item\.removable\)|item\.removable\s*!==\s*false/,
    'A missing or truthy non-boolean capability must not enable deletion.');

  const render = functionSource('renderWifi');
  const combined = functionSource('renderWifiCombined');
  const controls = functionSource('updateWifiControls');
  assert.match(controls,
    /const removable = iface\.saved && iface\.saved\.removable === true;[\s\S]*?const dirty = state\.dirty\.has\('wifi'\);[\s\S]*?iface\.savedPairMember = Boolean\(iface\.saved && savedPairIds\.has\(iface\.saved\.id\)\);[\s\S]*?iface\.remove\.disabled = unavailable \|\|\s*\(!iface\.isNew && \(!removable \|\| iface\.savedPairMember \|\| dirty\)\)/,
    'A saved AP delete control must derive capability, paired membership and dirty state, and disable when any blocks safe deletion.');
  assert.match(controls,
    /const removable = row\.saved && row\.saved\.removable === true;[\s\S]*?const dirty = state\.dirty\.has\('wifi'\);[\s\S]*?row\.remove\.disabled = unavailable \|\|\s*\(!row\.isNew && \(!removable \|\| dirty\)\)/,
    'A combined delete control must derive strict removability from its loaded saved snapshot and block deletion while edits are dirty.');
  assert.match(render, /remove_interfaces/);
  assert.match(combined, /remove_combined/);
  assert.match(render, /confirmImmediateDelete/);
  assert.match(combined, /confirmImmediateDelete/);

  assert.match(render,
    /payload:\s*\{\s*remove_interfaces:\s*\[\s*id\s*\]\s*\}/,
    'Individual saved-SSID deletion must use only {remove_interfaces:[stableInterfaceId]}.');
  assert.match(combined,
    /payload:\s*\{\s*remove_combined:\s*\[\s*id\s*\]\s*\}/,
    'Combined saved-SSID deletion must use only {remove_combined:[stablePairId]}.');
  assert.doesNotMatch(render + '\n' + combined, /\bcollectWifi\s*\(/,
    'Immediate saved-SSID deletion must not collect ordinary radio or AP edits.');

  const add = functionSource('appendWifiApEditor');
  assert.match(add, /remove\.addEventListener\('click',\s*(?:async\s*)?\(\)\s*=>\s*\{[\s\S]*?confirmDynamicDelete/,
    'Unsaved AP deletion remains a confirmed local draft operation.');
  assert.doesNotMatch(add, /\b(?:api|fetch)\s*\(/,
    'Removing an unsaved AP must not issue a device request.');
  assert.match(add, /radio\.interfaces\s*=\s*radio\.interfaces\.filter\(item\s*=>\s*item\s*!==\s*model\)/);
});

test('WOL table never displays an IP address and keeps only name/MAC/interface/status/action', () => {
  const view = htmlWithoutComments.match(/<section\b(?=[^>]*id="view-wol")[\s\S]*?<\/section>/)?.[0];
  assert(view, 'Missing WOL view.');
  const table = view.match(/<table\b(?=[^>]*id="wol-devices-table")[^>]*>[\s\S]*?<\/table>/)?.[0];
  assert(table, 'Missing WOL static-device table.');
  assert.deepEqual([...table.matchAll(/<th\b[^>]*>([^<]*)<\/th>/g)].map(match => match[1]),
    ['序号', '设备名称', 'MAC 地址', '接口', '在线状态', '操作']);
  assert.doesNotMatch(view, /IP地址|IPv4|ipv4|data-wol-field="ip"/i,
    'WOL must not expose or render a static-target IP column.');
  const render = functionSource('renderWol');
  assert.doesNotMatch(render, /wolDeviceIp|row\.ip|row\.ipv4|row\.ip_address/,
    'WOL row rendering must not read an IP for display.');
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
  const natEntries = navigationEntries('nat-nav-label');
  assert.deepEqual(navigationEntries('groups-nav-label').map(({ view, label }) => [view, label]),
    [['ip-groups', 'IP分组'], ['mac-groups', 'MAC分组'], ['time-groups', '时间分组']]);
  assert.deepEqual(navigationEntries('security-nav-label').map(({ view, label }) => [view, label]),
    [['firewall', '防火墙与加速'], ['arp', 'ARP绑定'], ['connection-limits', '连接数限制'], ['mac-access', 'MAC访问限制']]);
  assert.deepEqual(natEntries.map(({ subview, label }) => [subview, label]).sort(), [
    ['dmz', 'DMZ主机'], ['ports', '端口映射'], ['rules', 'NAT规则'],
    ['upnp', 'UPNP状态'], ['upnp-settings', 'UPNP设置']
  ]);
  assert.match(htmlWithoutComments, /id="nat-nav-label"[^>]*>NAT设置</,
    'The NAT navigation group title must be NAT设置.');
  assert.match(js, /nat:\s*\['NAT设置'/);
  const natToggle = tags.find(tag => tag.attrs.get('id') === 'nat-nav-toggle');
  const natItems = tags.find(tag => tag.attrs.get('id') === 'nat-nav-items');
  assert(natToggle && natToggle.name === 'button' && natToggle.attrs.get('aria-expanded') === 'false');
  assert.equal(natToggle.attrs.get('aria-controls'), 'nat-nav-items');
  assert(natItems && natItems.attrs.has('hidden'), 'The NAT menu must start collapsed.');
  assert.deepEqual([...new Set(natEntries.map(entry => entry.view))], ['nat'],
    'NAT subviews must remain inside one NAT page.');
  const statusPanel = tags.find(tag => tag.attrs.get('id') === 'nat-upnp-panel');
  assert(statusPanel);
  assert.equal(statusPanel.attrs.get('data-nat-panel'), 'upnp');
  assert(statusPanel.attrs.has('hidden'));
  assert(!statusPanel.attrs.has('data-config'));
  const configAction = vm.runInNewContext('(' + functionSource('configAction') + ')', {}, { timeout: 1000 });
  for (const [id, action] of EXTRA_CONFIG_FORMS) {
    const key = id === 'nat-policy-form' ? 'nat.policies' : id.slice(0, -'-form'.length);
    assert.equal(configAction(key), action, `${id} must save through ${action}.`);
  }
  const bind = functionSource('bindEvents');
  assert.match(bind, /all\('\.nav-group-toggle'\)\.forEach\(toggle => toggle\.addEventListener\('click'/,
    'The collapsed NAT group needs a real expand/collapse click handler.');
  assert.match(bind, /button\.dataset\.view\s*===\s*'nat'\s*&&\s*button\.dataset\.natSubview[\s\S]*?navigate\('nat',\s*\{\s*natSubview:\s*button\.dataset\.natSubview\s*\}\)/,
    'Clicking a NAT child must select an in-page subview rather than navigate to a second page.');
  const navigate = functionSource('navigate');
  assert.match(navigate, /view\s*===\s*state\.view[\s\S]*?view\s*===\s*'nat'[\s\S]*?setNatSubview\(next\)[\s\S]*?await refreshUpnpStatus\(\);[\s\S]*?await loadConfiguration\(nextKey\);\s*return/,
    'A NAT subview click while already on NAT must not reload a different page.');
  const setNatSubview = functionSource('setNatSubview');
  assert.match(setNatSubview, /\[data-nat-panel\]/);
  assert.match(setNatSubview, /\[data-nat-subview\]/);
  const configValues = configViews().map(configAction);
  assert.deepEqual([...new Set(configValues)].sort(), [...CONFIG_BACKEND_ACTIONS].sort(),
    'UI subpages must map back to the established configuration action inventory.');
  const backendWithoutComments = backend.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');
  const backendLiterals = new Set([...backendWithoutComments.matchAll(/"([^"\\]*(?:\\.[^"\\]*)*)"/g)].map(match => match[1]));
  for (const action of [...DIRECT_ACTIONS, ...LEGACY_BACKEND_ACTIONS, ...CONFIG_BACKEND_ACTIONS, 'ntp', 'ntp.sync', 'upnp.delete', 'upnp.cleanup'])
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
  const configAction = vm.runInNewContext('(' + functionSource('configAction') + ')', {}, { timeout: 1000 });
  const viewActions = new Set(configViews().map(configAction));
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
  for (const action of ['dhcp', ...FEATURE_ACTIONS, 'ddns', 'ntp', 'arp']) {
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

// Exercise only named production renderers and their event callbacks. This tiny
// in-memory DOM has no browser bootstrap, real timer, fetch, CGI, or device path.
function editorHarness(names, overrides = {}) {
  const nodes = new Map();
  class Node {
    constructor(name, className = '', content = '') {
      this.tagName = name.toLowerCase(); this.className = className; this.content = String(content);
      this.children = []; this.parent = null; this.attrs = new Map(); this.events = new Map(); this.dataset = {};
      this.value = ''; this.checked = false; this.disabled = false; this.hidden = false;
      this.classList = {
        contains: value => this.className.split(/\s+/).includes(value),
        add: value => { if (!this.classList.contains(value)) this.className = (this.className + ' ' + value).trim(); },
        remove: value => { this.className = this.className.split(/\s+/).filter(item => item !== value).join(' '); },
        toggle: (value, force) => {
          const enabled = force === undefined ? !this.classList.contains(value) : force;
          this.classList[enabled ? 'add' : 'remove'](value); return enabled;
        }
      };
    }
    set id(value) { this._id = value; nodes.set(value, this); }
    get id() { return this._id || ''; }
    get options() { return this.children.filter(child => child.tagName === 'option'); }
    get textContent() { return this.content + this.children.map(child => child.textContent).join(''); }
    set textContent(value) { this.content = String(value); this.children = []; }
    append(...children) {
      for (let child of children) {
        if (!(child instanceof Node)) child = new Node('#text', '', child);
        child.remove(); child.parent = this; this.children.push(child);
      }
    }
    prepend(...children) {
      for (let child of children.reverse()) {
        if (!(child instanceof Node)) child = new Node('#text', '', child);
        child.remove(); child.parent = this; this.children.unshift(child);
      }
    }
    replaceChildren(...children) {
      this.children.forEach(child => { child.parent = null; });
      this.children = []; this.content = ''; this.append(...children);
    }
    remove() {
      if (this.parent) this.parent.children = this.parent.children.filter(child => child !== this);
      this.parent = null;
    }
    setAttribute(name, value) {
      this.attrs.set(name, String(value));
      if (name === 'id') this.id = String(value);
      if (name === 'class') this.className = String(value);
      if (name.startsWith('data-')) this.dataset[name.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase())] = String(value);
    }
    getAttribute(name) { return this.attrs.get(name) ?? null; }
    hasAttribute(name) { return this.attrs.has(name); }
    removeAttribute(name) { this.attrs.delete(name); }
    matches(selector) {
      if (selector.startsWith('.')) return this.classList.contains(selector.slice(1));
      const attribute = /^\[([\w-]+)(?:=["']?([^"'\]]+)["']?)?\]$/.exec(selector);
      if (attribute) return this.hasAttribute(attribute[1]) &&
        (attribute[2] === undefined || this.getAttribute(attribute[1]) === attribute[2]);
      return this.tagName === selector.toLowerCase();
    }
    querySelectorAll(selector) {
      const selectors = selector.split(',').map(value => value.trim());
      const descendants = this.children.flatMap(child => [child, ...child.querySelectorAll('*')]);
      return selector === '*' ? descendants : descendants.filter(child => selectors.some(value => child.matches(value)));
    }
    querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
    addEventListener(name, callback) {
      if (!this.events.has(name)) this.events.set(name, []);
      this.events.get(name).push(callback);
    }
    async emit(name) {
      for (const callback of this.events.get(name) || []) await callback({ target: this, preventDefault() {} });
    }
    click() { return this.emit('click'); }
    focus() {}
  }
  const element = (name, className = '', content = '') => new Node(name, className, content);
  const $ = id => {
    if (!nodes.has(id)) { const node = element('div'); node.id = id; }
    return nodes.get(id);
  };
  const option = (select, value, label) => {
    const node = element('option', '', label); node.value = value; select.append(node); return node;
  };
  const makeInput = (id, type = 'text', value = '') => {
    const node = element('input'); if (id) node.id = id; node.type = type; node.value = value; return node;
  };
  const makeSelect = (id, choices, value) => {
    const node = element('select'); if (id) node.id = id;
    choices.forEach(([key, label]) => option(node, key, label)); node.value = value; return node;
  };
  const makeCheck = (id, checked, label) => {
    const input = makeInput(id, 'checkbox'); input.checked = checked;
    const wrapper = element('label', 'check-line', label); wrapper.append(input);
    return { input, wrapper };
  };
  const state = {
    ready: new Set(['wifi', 'ddns']), dirty: new Set(), config: {}, wifiRows: [], wifiCombinedRows: [],
    ddnsProviders: [], ddnsDraft: [], ddnsRows: [], ddnsEditor: null
  };
  const document = { body: element('body'), createTextNode: value => element('#text', '', value),
    createElement: name => element(name), createElementNS: (namespace, name) => {
      assert.equal(namespace, 'http://www.w3.org/2000/svg');
      return element(name);
    } };
  const context = {
    $, optionalId: id => nodes.get(id) || null, all: (selector, root = document.body) => root.querySelectorAll(selector),
    element, option, makeInput, makeSelect, makeCheck, document, state,
    clone: value => JSON.parse(JSON.stringify(value)), str: value => value === undefined || value === null ? '' : String(value),
    writeBlocked: () => false,
    markDirty: key => state.dirty.add(key), clearSecrets: () => {}, syncDdnsControls: () => {},
    updateWifiControls: () => {}, flash: () => {}, nextWifiId: () => 'r3g_pair_test',
    makeStatusToggle: checked => { const node = element('button'); node.checked = checked; return node; },
    addFormRow: (root, label, control, help = '') => {
      const row = element('div', 'form-row'); row.append(control, element('p', 'field-help', help)); root.append(row); return row;
    },
    cell: (value, className = '') => element('td', className, value ?? '—'),
    emptyRow: (root, columns, label) => {
      const row = element('tr'), cell = element('td', 'table-empty', label); cell.colSpan = columns;
      row.append(cell); root.append(row);
    },
    // This extracted-renderer fixture tests scroll-region markup; complete
    // sequence numbering is exercised against the real closure in behavior tests.
    syncRecordTable: () => {},
    RECORD_COLUMN_KEYS: vm.runInNewContext('(' + expressionSource('RECORD_COLUMN_KEYS') + ')', {}, { timeout: 1000 }),
    toggleDdnsStatus: () => assert.fail('Renderer test must not submit a DDNS status write.'),
    confirmDynamicDelete: () => assert.fail('Renderer test must not delete a DDNS row.'),
    DDNS_PROVIDERS: vm.runInNewContext(expressionSource('DDNS_PROVIDERS'), {}, { timeout: 1000 })
  };
  Object.assign(context, overrides);
  const exposed = vm.runInNewContext(names.map(functionSource).join('\n') +
    '\n;({' + names.join(',') + '})', context, { timeout: 1000 });
  return { ...exposed, state, $ };
}

test('dual-band enable change owns its claimed AP set and activates without a ReferenceError', async () => {
  const render = functionSource('renderWifiCombined');
  const enableHandler = render.slice(render.indexOf("enabled.input.addEventListener('change'"),
    render.indexOf("add.addEventListener('click'"));
  assert(enableHandler, 'Missing the dual-band enable change handler.');
  assert.match(enableHandler, /addWifiCombinedPair\(\)/,
    'The enable callback must delegate to the same scoped AP-claim helper as Add.');
  const addPair = functionSource('addWifiCombinedPair');
  assert.match(addPair, /\bconst claimed\s*=\s*new Set\(/);
  assert.match(addPair, /!claimed\.has\(iface\.original\.id\)/);
  const h = editorHarness(['renderWifiCombined', 'addWifiCombinedPair', 'wifiBand']);
  const wifiRow = (band, id, ssid) => {
    const original = { id, ssid, encryption: 'psk2', key_set: true, disabled: false,
      macfilter: 'disable', maclist: [] };
    return {
      original: { band, interfaces: [original] },
      interfaces: [{
        original, isNew: false, ssid: { value: ssid }, encryption: { value: 'psk2' },
        active: { checked: true }, key: { value: '' }, ack: { checked: false },
        macfilter: { value: 'disable' }, maclist: { value: '' }
      }]
    };
  };
  h.state.wifiRows = [wifiRow('2.4 GHz', 'ap2', 'Home'), wifiRow('5 GHz', 'ap5', 'Home-5')];
  h.renderWifiCombined();
  const enabled = h.$('wifi-combined-enabled');
  enabled.checked = true;
  await assert.doesNotReject(() => enabled.emit('change'),
    'Enabling dual-band must execute the real callback without an unbound claimed set.');
  assert.equal(h.state.wifiCombinedRows.length, 1);
  const pair = h.state.wifiCombinedRows[0].original;
  assert.equal(pair.interface_2g, 'ap2');
  assert.equal(pair.interface_5g, 'ap5');
  assert.equal(h.state.dirty.has('wifi'), true);
});

test('confirmed unsaved Wi-Fi SSID removal is local-only, not saved AP deletion, and preserves survivor drafts', async () => {
  const confirmations = [];
  let nextId = 0;
  const h = editorHarness(['appendWifiApEditor', 'renumberWifiSsidSlots'], {
    nextWifiId: () => 'r3g_ap_test_' + (++nextId),
    confirmDynamicDelete: async request => {
      confirmations.push(request);
      request.remove();
      return true;
    }
  });
  h.state.epoch = 3;
  h.state.viewEpoch = 9;
  const panel = h.$('wifi-test-panel');
  const radio = {
    original: { id: 'radio-2g', band: '2.4 GHz', interfaces: [] },
    interfaces: [], panel
  };
  h.state.wifiRows = [radio];
  h.appendWifiApEditor(radio);
  h.appendWifiApEditor(radio);
  assert.equal(radio.interfaces.length, 2);
  const [removed, survivor] = radio.interfaces;
  removed.ssid.value = 'remove-me';
  removed.key.value = 'removed-password';
  survivor.ssid.value = 'keep-this-ssid';
  survivor.encryption.value = 'sae-mixed';
  survivor.key.value = 'keep-this-password';
  survivor.macfilter.value = 'allow';
  survivor.maclist.value = '02:00:00:00:00:22';
  const oldHeading = survivor.heading;

  await removed.remove.click();
  assert.equal(confirmations.length, 1, 'A destructive action is confirmed before editing the local draft.');
  assert.equal(confirmations[0].key, 'wifi');
  assert.equal(confirmations[0].current(), false,
    'The stale-row predicate must no longer report the confirmed removed model after removal.');
  assert.deepEqual(radio.interfaces, [survivor], 'Only the selected unsaved AP model is removed.');
  assert.equal(removed.heading.parent, null);
  assert.equal(oldHeading.parent, panel, 'The surviving row DOM remains intact.');
  assert.equal(survivor.ordinal.textContent, '无线网络 1');
  assert.equal(survivor.remove.getAttribute('aria-label'), '移除无线网络 1');
  assert.equal(survivor.ssid.value, 'keep-this-ssid');
  assert.equal(survivor.encryption.value, 'sae-mixed');
  assert.equal(survivor.key.value, 'keep-this-password');
  assert.equal(survivor.macfilter.value, 'allow');
  assert.equal(survivor.maclist.value, '02:00:00:00:00:22');
});

test('DDNS row icons expose their actions and A/AAAA edits keep the update result independent', async () => {
  const h = editorHarness(['element', 'svgNode', 'setRowIcon', 'makeStatusToggle', 'setStatusToggle',
    'renderDdnsTable', 'ddnsCredentialsPending', 'appendDdnsRow', 'renderDdnsEditor'], { SVG_NS: 'http://www.w3.org/2000/svg' });
  h.state.config.ddns = { available: true, interfaces: ['wan', 'wan6'] };
  h.state.ddnsProviders = [{ id: 'cloudflare', available: true, ipv6: true }];
  const service = { id: 'saved', name: 'home', provider: 'cloudflare', domain: 'home@example.test',
    lookup_host: 'home.example.test', interface: 'wan', ip_network: 'wan', ip_source: 'network',
    use_ipv6: false, enabled: true };
  h.state.ddnsDraft = [service];
  h.renderDdnsTable();
  const checkRow = (type, iface, enabled) => {
    const { tr, edit, toggle, remove } = h.state.ddnsRows[0];
    assert.equal(tr.children.length, 9);
    assert.equal(tr.children[0].textContent, '1');
    assert.deepEqual(tr.children.slice(4, 8).map(td => td.textContent), [type, iface, '—', '未知']);
    assert.equal(tr.children[7].querySelector('button'), null);
    const buttons = tr.children[8].querySelectorAll('button');
    assert.equal(buttons.length, 3);
    const paths = new Set();
    const actions = ['编辑', enabled ? '停用' : '启用', '删除'];
    buttons.forEach((button, index) => {
      assert.equal(button, [edit, toggle, remove][index]);
      assert.equal(button.type, 'button');
      assert(button.getAttribute('aria-label')?.startsWith(actions[index]));
      assert(button.events.has('click'));
      const svg = button.querySelector('svg');
      if (button === toggle) {
        assert.equal(svg, null);
        assert(button.classList.contains('table-status-toggle'));
        return;
      }
      assert.equal(button.getAttribute('data-row-icon'), actions[index]);
      assert.equal(svg.getAttribute('aria-hidden'), 'true');
      const path = svg.querySelector('path').getAttribute('d');
      assert.match(path, /^M\d/);
      paths.add(path);
    });
    assert.equal(paths.size, 2);
    assert.equal(toggle.getAttribute('aria-pressed'), String(enabled));
    return toggle.getAttribute('aria-label');
  };
  const pause = checkRow('A（IPv4）', 'wan', true);
  await h.state.ddnsRows[0].edit.click();
  const family = h.$('ddns-family');
  assert.deepEqual(family.options.map(item => item.textContent), ['A（IPv4）', 'AAAA（IPv6）']);
  family.value = 'ipv6';
  await family.emit('change');
  assert.equal(service.ip_network, 'wan6');
  checkRow('AAAA（IPv6）', 'wan6', true);
  h.$('ddns-enabled').checked = false;
  await h.$('ddns-enabled').emit('change');
  assert.notEqual(checkRow('AAAA（IPv6）', 'wan6', false), pause);
});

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

// Only the extracted transport function is evaluated. Network, delay and browser
// effects are local stubs; no browser startup, real fetch, CGI, or device runs.
function transportHarness({ demo = false, secure = true, online = true, fetchImpl } = {}) {
  const calls = [];
  const demoCalls = [];
  class ApiError extends Error {
    constructor(code, message, status = 0) { super(message); this.code = code; this.status = status; }
  }
  const state = { session: { authenticated: true, csrf: 'test-csrf-not-a-secret' }, controllers: new Set() };
  const context = {
    DEMO: demo, API: '/cgi-bin/r3g-api', MAX_BODY: 16384, MAX_DNS_BODY: 65536, MAX_CONNECTION_LIMITS_BODY: 65536,
    state, ApiError, AbortController, queueMicrotask,
    secureTransport: () => secure, online: () => online,
    bytesOf: value => new TextEncoder().encode(value).length,
    str: value => value === undefined || value === null ? '' : String(value),
    demoRequest: async (...args) => { demoCalls.push(args); return { demo: true }; },
    fetch: async (...args) => { calls.push(args); return fetchImpl ? fetchImpl(...args) : { ok: true, status: 200, text: async () => '{"ok":true,"data":{"device":true}}' }; },
     window: {
       setTimeout: (callback, delay) => {
         if (delay < 12000) queueMicrotask(callback); // retry backoff only; request deadline stays inert
         return 1;
       },
       clearTimeout: () => {}
     }
  };
  const api = vm.runInNewContext('(' + functionSource('api') + ')', context, { timeout: 1000 });
  return { api, calls, demoCalls, state };
}

test('isolated API transport rejects malformed/auth reads and cancels transient retries without demo fallback', async () => {
  const failures = [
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
  const cancel = new AbortController();
  const retry = transportHarness({ fetchImpl: async () => {
    cancel.abort();
    throw new Error('simulated transient network failure');
  } });
  await assert.rejects(retry.api('status', { signal: cancel.signal }), /ABORTED|取消/);
  assert.equal(retry.calls.length, 1, 'An aborted read must not retry after network failure.');
  assert.equal(retry.demoCalls.length, 0);
  assert.equal(retry.state.controllers.size, 0);

  let attempts = 0;
  const recovered = transportHarness({ fetchImpl: async () => {
    attempts++;
    if (attempts === 1) throw new Error('simulated transient network failure');
    return { ok: true, status: 200, text: async () => '{"ok":true,"data":{"device":true}}' };
  } });
  const recoveredData = await recovered.api('status');
  assert.equal(recoveredData.device, true);
  assert.equal(recovered.calls.length, 2, 'A transient GET failure must be retried with cancellable backoff.');
  assert.equal(recovered.state.controllers.size, 0);
  let writeAttempts = 0;
  const failedWrite = transportHarness({ fetchImpl: async () => {
    writeAttempts++;
    throw new Error('simulated write transport failure');
  } });
  await assert.rejects(failedWrite.api('dhcp', { method: 'POST', body: { leases: [] } }), /无法连接设备/);
  assert.equal(writeAttempts, 1, 'POST writes are never retried after an ambiguous network failure.');
  assert.equal(failedWrite.calls.length, 1);
  assert.equal(failedWrite.demoCalls.length, 0);
  assert.equal(failedWrite.state.controllers.size, 0);
  const demo = transportHarness({ demo: true });
  const data = await demo.api('status');
  assert.equal(data.demo, true);
  assert.equal(demo.demoCalls.length, 1);
  assert.equal(demo.calls.length, 0, 'Explicit demo must never contact the device');
});

test('isolated transport uses exact UTF-8 byte ceilings: DNS and connection limits 64 KiB, ordinary writes 16 KiB', async () => {
  for (const [name, expected] of [['MAX_BODY', 16384], ['MAX_DNS_BODY', 65536], ['MAX_CONNECTION_LIMITS_BODY', 65536]])
    assert.equal(vm.runInNewContext(expressionSource(name)), expected, name);
  const bodyAt = size => {
    const fixed = new TextEncoder().encode(JSON.stringify({ padding: '' })).length;
    const length = size - fixed;
    const body = { padding: '界'.repeat(Math.floor(length / 3)) + 'x'.repeat(length % 3) };
    assert.equal(new TextEncoder().encode(JSON.stringify(body)).length, size);
    return body;
  };
  for (const action of ['dns', 'connection.limits', 'dns.refresh', 'multiwan', 'firewall', 'vpn.accounts']) {
    const maximum = ['dns', 'connection.limits'].includes(action) ? 65536 : 16384;
    const h = transportHarness();
    await h.api(action, { method: 'POST', body: bodyAt(maximum) });
    assert.equal(h.calls.length, 1, action + ' accepts exactly its byte ceiling.');
    const [, options] = h.calls[0];
    assert.equal(options.credentials, 'same-origin');
    assert.equal(options.headers['X-CSRF-Token'], 'test-csrf-not-a-secret');
    await assert.rejects(h.api(action, { method: 'POST', body: bodyAt(maximum + 1) }), { code: 'BODY_TOO_LARGE' });
    assert.equal(h.calls.length, 1, action + ' rejects one excess byte before transport, without replay.');
  }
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
