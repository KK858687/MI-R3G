// SPDX-License-Identifier: GPL-2.0-only
// DDNS source contracts and frontend handlers with test DOM and transport doubles.
// No CGI, UCI, service, target package, DNS update or hardware is executed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';

const read = path => fs.readFileSync(new URL('../' + path, import.meta.url), 'utf8');
const config = read('package/r3g-ui/src/config.c');
const main = read('package/r3g-ui/src/main.c');
const app = read('package/r3g-ui/files/www/assets/app.js');
const html = read('package/r3g-ui/files/www/index.html');
const copy = value => JSON.parse(JSON.stringify(value));
const PROVIDERS = [
  ['cloudflare', 'Cloudflare'], ['3322', '3322'], ['oray', '花生壳'],
  ['dnspod', 'DNSPod'], ['aliyun', '阿里云'], ['custom', '自定义']
];
const GET_SERVICE_FIELDS = [
  'id', 'name', 'provider', 'domain', 'ip_source', 'interface', 'ip_network',
  'use_ipv6', 'record_type', 'enabled', 'available', 'family_supported', 'lookup_host',
  'mac', 'last_result', 'last_update', 'credentials_set', 'update_url_set',
  'username_set', 'password_set', 'token_id_set', 'token_key_set', 'token_set'
];
const POST_SERVICE_FIELDS = [
  'id', 'name', 'provider', 'domain', 'ip_source', 'interface', 'ip_network',
  'use_ipv6', 'enabled', 'lookup_host', 'username', 'password', 'token', 'token_id', 'token_key',
  'username_clear', 'password_clear', 'token_clear', 'update_url', 'update_url_clear'
];
const DDNS_TRANSFER_FIELDS = ['name', 'provider', 'domain', 'lookup_host', 'use_ipv6'];
const DDNS_TRANSFER_SECRETS = [
  'username', 'password', 'token', 'token_id', 'token_key', 'update_url', 'secret'
];

function cFunction(name) {
  const masked = config.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g,
    value => value.replace(/[^\n]/g, ' '));
  const match = new RegExp(`\\b${name}\\s*\\([^;{}]*\\)\\s*\\{`).exec(masked);
  assert(match, `Missing implemented C function ${name}.`);
  const opening = masked.indexOf('{', match.index);
  let depth = 0;
  for (let index = opening; index < masked.length; index++) {
    if (masked[index] === '{') depth++;
    if (masked[index] === '}' && --depth === 0) return config.slice(match.index, index + 1);
  }
  assert.fail(`Unclosed C function ${name}.`);
}
function jsFunction(name) {
  const match = new RegExp(`^  (?:async )?function ${name}\\(`, 'm').exec(app);
  assert(match, `Missing implemented frontend function ${name}.`);
  const lineEnd = app.indexOf('\n', match.index);
  if (app.slice(match.index, lineEnd).trimEnd().endsWith('}')) return app.slice(match.index, lineEnd);
  const end = app.indexOf('\n  }', lineEnd);
  assert(end !== -1, `Unclosed frontend function ${name}.`);
  return app.slice(match.index, end + 4);
}
function arrayKeys(source, name) {
  const match = new RegExp(`\\b${name}\\[\\]\\s*=\\s*\\{([^}]+)\\}`).exec(source);
  assert(match, `Missing ${name} allowlist.`);
  return [...match[1].matchAll(/"([^"]+)"/g)].map(match => match[1]);
}
function jsonFields(source, object) {
  return [...source.matchAll(new RegExp(
    `\\b(?:add_(?:string|bool|int)|json_object_object_add)\\(\\s*${object},\\s*"([^"]+)"`, 'g'))]
    .map(match => match[1]);
}
function loadFrontend(exports, { window = {}, document = {}, ...globals } = {}, setup = '') {
  const startup = /\r?\n  createCharts\(\);\r?\n  bindEvents\(\);\r?\n  void bootstrap\(\);(?=\r?\n\}\)\(\);)/;
  assert(startup.test(app), 'Strip the explicit startup tail; never bootstrap the device frontend.');
  const context = {
    window: { location: { search: '', protocol: 'https:' }, ...window },
    navigator: { onLine: true }, document,
    fetch() { assert.fail('A DDNS frontend test must not send a real request.'); }, ...globals
  };
  const isolated = app.replace(startup, `\n${setup}\n  return { ${exports} };`);
  return new Function(...Object.keys(context), `return ${isolated}`)(...Object.values(context));
}
function frontend() {
  return loadFrontend('state, validConfig, DDNS_PROVIDERS');
}
function ddnsTransferFrontend() {
  for (const name of ['validateDdnsImport', 'exportDdnsTemplate', 'importDdnsFile']) jsFunction(name);
  const blobs = [];
  const nodes = new Map();
  const node = () => ({
    className: '', textContent: '', hidden: false, attributes: {},
    replaceChildren() {}, append() {}, setAttribute(key, value) { this.attributes[key] = value; },
    click() {}, remove() {}
  });
  const document = {
    body: { append() {} },
    getElementById(id) {
      if (!nodes.has(id)) nodes.set(id, node());
      return nodes.get(id);
    },
    createElement: () => node(),
    createTextNode: text => ({ textContent: text })
  };
  class CapturedBlob {
    constructor(parts, options) {
      this.parts = parts;
      this.type = options?.type || '';
      blobs.push(this);
    }
  }
  const frontend = loadFrontend('state, validateDdnsImport, exportDdnsTemplate, importDdnsFile', {
    window: { setTimeout: () => 0 },
    Blob: CapturedBlob,
    URL: { createObjectURL: () => 'blob:ddns-test', revokeObjectURL() {} },
    document
  });
  return { ...frontend, blobs };
}
function serviceFixture(index = 0) {
  return {
    id: 'r3g_ddns_' + index, name: 'service-' + index, provider: 'custom',
    domain: `home${index}.example.org`, ip_source: 'network', interface: 'wan', ip_network: 'wan',
    use_ipv6: false, record_type: 'A', enabled: false, available: true, family_supported: true,
    lookup_host: `home${index}.example.org`,
    mac: '', last_result: 'unknown', last_update: null,
    credentials_set: true, update_url_set: true, username_set: true, password_set: true,
    token_id_set: false, token_key_set: false, token_set: false
  };
}
function getFixture(count = 1) {
  return {
    available: true, max_services: 8, reason: '',
    providers: PROVIDERS.map(([id, label]) => ({
      id, label, service: ({ cloudflare: 'cloudflare.com-v4', '3322': '3322.org', oray: 'oray.com',
        dnspod: 'dnspod.cn', aliyun: '', custom: '' })[id],
      available: ['cloudflare', 'dnspod', 'custom'].includes(id),
      ipv6: ['cloudflare', 'dnspod'].includes(id),
      reason: ['cloudflare', 'dnspod', 'custom'].includes(id) ? '' : 'Pinned secure provider is unavailable.'
    })),
    interfaces: ['wan', 'wan6'], services: Array.from({ length: count }, (_, index) => serviceFixture(index))
  };
}

// The DDNS table and editor need a small tree with bubbling input/change events.
class TestNode {
  children = [];
  attributes = new Map();
  listeners = new Map();
  className = '';
  dataset = {};
  value = '';
  textContent = '';
  checked = false;
  disabled = false;
  classList = {
    contains: name => this.className.split(/\s+/).includes(name),
    toggle: (name, enabled) => {
      const names = new Set(this.className.split(/\s+/).filter(Boolean));
      if (enabled ?? !names.has(name)) names.add(name); else names.delete(name);
      this.className = [...names].join(' ');
      return names.has(name);
    }
  };

  constructor(tagName) { this.tagName = tagName; }
  get options() { return this.children.filter(node => node.tagName === 'option'); }
  append(...nodes) { nodes.forEach(node => { node.parent = this; this.children.push(node); }); }
  replaceChildren(...nodes) {
    this.children.forEach(node => { node.parent = null; });
    this.children = [];
    this.append(...nodes);
  }
  setAttribute(key, value) { this.attributes.set(key, String(value)); }
  getAttribute(key) { return this.attributes.get(key) ?? null; }
  hasAttribute(key) { return this.attributes.has(key); }
  querySelectorAll(selector) {
    const matches = node => selector.startsWith('.') ? node.classList.contains(selector.slice(1)) :
      selector.startsWith('[id="') ? node.id === selector.slice(5, -2) :
        selector === '[data-secret]' ? 'secret' in node.dataset : node.tagName === selector;
    return this.children.flatMap(node => [ ...(matches(node) ? [node] : []), ...node.querySelectorAll(selector) ]);
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  focus() {}
  addEventListener(type, handler) {
    this.listeners.set(type, [...(this.listeners.get(type) || []), handler]);
  }
  dispatch(type, { force = false } = {}) {
    if (this.disabled && !force) return;
    const path = [];
    for (let ancestor = this; ancestor; ancestor = ancestor.parent) path.push(ancestor);
    const event = { target: this, preventDefault() {} };
    for (const node of path) for (const handler of node.listeners.get(type) || []) handler(event);
  }
}

const settled = () => new Promise(resolve => setImmediate(resolve));

function ddnsDraftFrontend() {
  const root = new TestNode('document');
  const form = new TestNode('form');
  form.id = 'ddns-form';
  root.append(form);
  for (const id of ['ddns-body', 'ddns-editor', 'ddns-save', 'ddns-add', 'ddns-import', 'ddns-export',
    'ddns-import-file', 'ddns-providers', 'ddns-unavailable']) {
    const node = new TestNode('div');
    node.id = id;
    form.append(node);
  }
  const fallback = new Map();
  const findId = id => root.querySelector(`[id="${id}"]`);
  const document = {
    getElementById(id) {
      const node = findId(id);
      if (node) return node;
      if (!fallback.has(id)) fallback.set(id, new TestNode('div'));
      return fallback.get(id);
    },
    querySelector: selector => root.querySelector(selector),
    querySelectorAll: selector => root.querySelectorAll(selector),
    createElement: tag => new TestNode(tag),
    createElementNS: (_, tag) => new TestNode(tag),
    createTextNode: text => Object.assign(new TestNode('#text'), { textContent: text }),
    addEventListener() {}
  };
  const calls = { posts: [], dialogs: [], reloads: [], flashes: [], fetches: [] };
  let resolveDialog;
  const doubles = {
    api(action, options) {
      calls.posts.push({ action, ...copy(options) });
      return Promise.resolve({ applied: true });
    },
    askConfirm(options) {
      calls.dialogs.push(options);
      return new Promise(resolve => { resolveDialog = resolve; });
    },
    loadConfiguration(view) { calls.reloads.push(view); },
    flash(message, kind) { calls.flashes.push({ message, kind }); },
    noop() {}
  };
  const helpers = loadFrontend('state, renderDdns, syncDdnsControls, immediateDraftClear', {
    window: { addEventListener() {} }, document, doubles,
    fetch(...args) { calls.fetches.push(args); assert.fail('Unexpected fetch in DDNS test.'); }
  }, `
    ({ api, askConfirm, loadConfiguration, flash } = doubles);
    scheduleStatus = doubles.noop;
    syncWriteAccess = () => syncDdnsControls();
    initTrafficView = () => null;
    bindNtpControls = bindArpControls = bindDnsSubscriptionControls = bindWolControls = setIPv6Tab = doubles.noop;
    bindEvents();`);
  const baseline = getFixture(2);
  baseline.services[1].enabled = true;
  Object.assign(helpers.state, { session: { authenticated: true }, view: 'ddns' });
  helpers.state.ready.add('ddns');
  helpers.state.config.ddns = baseline;
  helpers.renderDdns(baseline);
  helpers.syncDdnsControls();
  return { ...helpers, baseline, calls, findId,
    row: index => helpers.state.ddnsRows[index],
    confirm() { assert.equal(typeof resolveDialog, 'function'); resolveDialog(true); }
  };
}

test('DDNS frontend and backend expose exactly the six named providers', () => {
  assert.deepEqual(copy(frontend().DDNS_PROVIDERS), PROVIDERS);
  const table = config.match(/\bddns_provider_caps\[\]\s*=\s*\{([\s\S]*?)\n\};/)?.[1];
  assert(table, 'Missing the implemented provider table.');
  const providers = [...table.matchAll(/^\s*\{\s*"([^"]+)",\s*"([^"]+)"/gm)].map(([, id, label]) => [id, label]);
  assert.deepEqual(providers, PROVIDERS);
  assert.match(main, /!strcmp\(s,\s*"ddns"\)/);
});

test('DDNS GET and POST use the actual capability/services schema and eight-service bound', () => {
  const capability = cFunction('ddns_capability_object');
  const get = cFunction('get_ddns');
  const prepare = cFunction('prepare_ddns');
  assert.deepEqual([...jsonFields(capability, 'root'), ...jsonFields(get, 'root')].sort(),
    ['available', 'max_services', 'reason', 'providers', 'interfaces', 'services'].sort());
  assert.deepEqual(jsonFields(capability, 'item'),
    ['id', 'label', 'service', 'available', 'ipv6', 'reason']);
  assert.deepEqual(jsonFields(cFunction('ddns_add_service_json'), 'item'), GET_SERVICE_FIELDS);
  assert.deepEqual(arrayKeys(prepare, 'topkeys'), ['services']);
  assert.deepEqual(arrayKeys(prepare, 'servicekeys'), POST_SERVICE_FIELDS);
  assert.match(config, /^#define MAX_DDNS_SERVICES 8$/m);
  assert.match(capability, /add_int\(root,\s*"max_services",\s*MAX_DDNS_SERVICES\)/);
  assert.match(get, /\+\+count > MAX_DDNS_SERVICES/);
  assert.match(prepare, /json_object_array_length\(services\)\) > MAX_DDNS_SERVICES/);
  assert.doesNotMatch(prepare, /"(?:entries|schema|supported|editable|secret|account|endpoint)"/);
});

test('DDNS getter emits only presence markers, never plaintext credentials or custom URLs', () => {
  const get = cFunction('ddns_add_service_json');
  const fields = jsonFields(get, 'item');
  for (const field of [
    'username', 'password', 'token', 'token_id', 'token_key', 'secret', 'update_url',
    'account', 'endpoint'
  ]) {
    assert(!fields.includes(field), `${field} must not be a GET field.`);
  }
  for (const field of [
    'credentials_set', 'username_set', 'password_set', 'token_set', 'update_url_set',
    'token_id_set', 'token_key_set'
  ]) {
    assert.match(get, new RegExp(`add_bool\\(item,\\s*"${field}"`), field);
  }
  assert.match(get,
    /add_bool\(item,\s*"token_id_set",\s*!strcmp\(ddns_provider_caps\[provider\]\.id,\s*"dnspod"\)\s*&&\s*\*option\(ctx,\s*section,\s*"username",\s*""\)\)/,
    'DNSPod token_id presence must reflect only the native username option.');
  assert.match(get,
    /add_bool\(item,\s*"token_key_set",\s*!strcmp\(ddns_provider_caps\[provider\]\.id,\s*"dnspod"\)\s*&&\s*\*option\(ctx,\s*section,\s*"password",\s*""\)\)/,
    'DNSPod token_key presence must reflect only the native password option.');
  assert.match(get, /"token_set"[\s\S]*?"cloudflare"[\s\S]*?"Bearer"/);
});

test('DDNS display telemetry stays explicitly unknown instead of manufacturing success from UCI', () => {
  const get = cFunction('ddns_add_service_json');
  const list = cFunction('get_ddns');
  const prepare = cFunction('prepare_ddns');
  assert.match(get, /add_string\(item,\s*"last_result",\s*"unknown"\)/);
  assert.match(get, /json_object_object_add\(item,\s*"last_update",\s*(?:NULL|json_object_new_null\(\))\)/,
    'last_update must be an explicit JSON null/presence marker, never fabricated telemetry.');
  assert.match(get, /add_string\(item,\s*"mac",\s*""\)/, 'Do not invent an interface MAC without runtime evidence.');
  assert.doesNotMatch(get + prepare, /"r3g_last[^"]*"/);
  assert.doesNotMatch(prepare, /set_option\([^;]*"(?:last_result|last_update|r3g_last_result|r3g_last_update)"/);
  assert.match(list, /services\s*=\s*json_object_new_array\(\)/,
    'An empty DDNS configuration must return an empty services array.');
  assert.equal([...list.matchAll(/ddns_add_service_json\(/g)].length, 1,
    'Service status objects are constructed only for enumerated managed service sections.');
  assert.match(list, /uci_foreach_element\(&ddns->sections,\s*el\)[\s\S]*?ddns_add_service_json\(ctx,\s*network,\s*section,\s*services,\s*e\)/);
  assert.doesNotMatch(list, /\b(?:ddns_status|last_result|last_update|runtime_status|status_log)\b/i,
    'The GET path must not read or invent per-service runtime status.');
});

test('missing DDNS installation or secure provider support reports capability/409 before writes', () => {
  const base = cFunction('ddns_base_available');
  const provider = cFunction('ddns_provider_available');
  const prepare = cFunction('prepare_ddns');
  assert.match(base, /"2\.8\.2-58(?:\\n)?"/);
  for (const file of ['/usr/lib/ddns/dynamic_dns_updater.sh', '/usr/lib/ddns/dynamic_dns_functions.sh',
    '/usr/share/ddns/version', 'DDNS_CONFIG_PATH']) assert(base.includes(file), file);
  for (const id of ['aliyun', '3322', 'oray']) assert(provider.includes(`"${id}"`), id);
  assert.match(provider, /"aliyun"[\s\S]*?"3322"[\s\S]*?"oray"[\s\S]*?return false/);
  assert.match(provider, /ddns_script\("\/usr\/bin\/curl"\)/);
  assert(provider.includes('/etc/ssl/certs/ca-certificates.crt'));
  assert.match(cFunction('ddns_unavailable_error'), /fail\(e,\s*409,\s*"ddns_unavailable"/);
  assert.match(prepare, /if \(!ddns_base_available\(\)\)\s*return ddns_unavailable_error/);
  assert.match(prepare, /!ddns_provider_available\(\(size_t\)provider\)/);
  assert(prepare.indexOf('ddns_sections_safe(') < prepare.indexOf('set_option('));
  const table = config.match(/\bddns_provider_caps\[\]\s*=\s*\{([\s\S]*?)\n\};/)[1];
  assert.match(table, /"3322"[\s\S]*?uses HTTP/);
  assert.match(table, /"oray"[\s\S]*?uses HTTP/);
  assert.match(table, /"aliyun"[\s\S]*?No pinned/);
  assert.match(provider,
    /!strcmp\(provider->id,\s*"aliyun"\)\s*\|\|\s*!strcmp\(provider->id,\s*"3322"\)\s*\|\|\s*!strcmp\(provider->id,\s*"oray"\)[\s\S]*?return false/);
  assert.match(cFunction('ddns_capability_object'),
    /bool available\s*=\s*ddns_provider_available\(i\)[\s\S]*?add_bool\(item,\s*"available",\s*available\)/,
    'The provider capability response must publish the enforced unavailable result.');
  assert.match(table,
    /\{\s*"3322",\s*"3322",\s*"3322\.org",\s*NULL,[\s\S]*?uses HTTP[\s\S]*?,\s*false\s*\}/);
  assert.match(table,
    /\{\s*"oray",\s*"花生壳",\s*"oray\.com",\s*NULL,[\s\S]*?uses HTTP[\s\S]*?,\s*false\s*\}/);
  assert.match(table,
    /\{\s*"aliyun",\s*"阿里云",\s*"",\s*NULL,[\s\S]*?No pinned ddns-scripts Aliyun provider\/package is available\."\s*,\s*false\s*\}/);
});

test('only verified classic provider definitions are recognized; incompatible DNSPod aliases fail closed', () => {
  const identify = cFunction('ddns_provider_for_service');
  assert.match(identify, /"cloudflare\.com-v4"/);
  assert.match(identify, /"dnspod\.cn"/);
  assert.match(identify, /if \(!\*service\) return ddns_provider_index\("custom"\)/);
  assert.doesNotMatch(identify, /"dnspod\.cn-v3"|"cloudflare\.com"|"aliyun\.com"/,
    'Unverified definition aliases must not be mapped to a different protocol.');
  const available = cFunction('ddns_provider_available');
  assert(available.includes('/usr/share/ddns/default/cloudflare.com-v4.json'));
  assert(available.includes('/usr/share/ddns/default/dnspod.cn.json'));
  assert.match(available, /jstr\(json,\s*"name"\),\s*provider->service/);
  assert.match(available, /jstr\(v4,\s*"url"\)[\s\S]*?jstr\(v6,\s*"url"\)/);
});

test('record_type follows use_ipv6 and rejects unsupported provider address families', () => {
  const get = cFunction('ddns_add_service_json');
  const prepare = cFunction('prepare_ddns');
  assert.match(get,
    /add_string\(item,\s*"record_type",\s*use_ipv6\s*&&\s*!ddns_provider_caps\[provider\]\.ipv6\s*\?\s*"unavailable"\s*:\s*use_ipv6\s*\?\s*"AAAA"\s*:\s*"A"\)/,
    'IPv4 maps to A, supported IPv6 maps to AAAA, and unsupported IPv6 is explicitly unavailable.');
  assert.match(get,
    /add_bool\(item,\s*"family_supported",\s*!use_ipv6\s*\|\|\s*ddns_provider_caps\[provider\]\.ipv6\)/);
  assert.match(prepare,
    /provider\s*<\s*0\s*\|\|\s*!ddns_provider_available\(\(size_t\)provider\)\s*\|\|\s*\(use_ipv6\s*&&\s*!ddns_provider_caps\[provider\]\.ipv6\)/,
    'POST must reject IPv6 when the provider does not advertise IPv6 capability.');
  assert.match(prepare,
    /use_ipv6\s*\?\s*strcmp\(binding,\s*"wan6"\)\s*:\s*strcmp\(binding,\s*"wan"\)/,
    'The selected record family must remain bound to its matching WAN/WAN6 network.');
  const table = config.match(/\bddns_provider_caps\[\]\s*=\s*\{([\s\S]*?)\n\};/)[1];
  assert.match(table,
    /\{\s*"custom",\s*"自定义",\s*"",\s*NULL,[\s\S]*?false\s*\}/,
    'Custom IPv6 remains unsupported without a pinned fixed updater script.');
});

test('DNSPod token aliases map only to pinned native username/password options', () => {
  const prepare = cFunction('prepare_ddns');
  assert.deepEqual(arrayKeys(prepare, 'servicekeys').filter(key => key === 'token_id' || key === 'token_key'),
    ['token_id', 'token_key']);
  assert.match(prepare,
    /\(\(token_id_present\s*\|\|\s*token_key_present\)\s*&&\s*strcmp\(provider_id,\s*"dnspod"\)\)/,
    'The token aliases are accepted only for the pinned DNSPod provider.');
  assert.match(prepare, /\(token_id_present\s*&&\s*user_present\)/,
    'token_id cannot conflict with the native username input.');
  assert.match(prepare, /\(token_key_present\s*&&\s*password_present\)/,
    'token_key cannot conflict with the native password input.');
  assert.match(prepare,
    /snprintf\(user,\s*sizeof\(user\),\s*"%s",\s*clear_user\s*\?\s*""\s*:\s*token_id_present\s*&&\s*\*token_id\s*\?\s*token_id\s*:\s*user_present\s*&&\s*\*username\s*\?\s*username\s*:\s*option\(ctx,\s*section,\s*"username",\s*""\)\)/,
    'token_id is a write-only alias for the native username value.');
  assert.match(prepare,
    /snprintf\(secret,\s*sizeof\(secret\),\s*"%s",\s*clear_password\s*\|\|\s*clear_token\s*\?\s*""\s*:\s*token_present\s*&&\s*\*token\s*\?\s*token\s*:\s*token_key_present\s*&&\s*\*token_key\s*\?\s*token_key\s*:\s*password_present\s*&&\s*\*password\s*\?\s*password\s*:\s*option\(ctx,\s*section,\s*"password",\s*""\)\)/,
    'token_key is a write-only alias for the native password value.');
  assert.match(prepare, /set_option\(ctx,\s*section,\s*"username",\s*user,\s*e\)/);
  assert.match(prepare, /set_option\(ctx,\s*section,\s*"password",\s*secret,\s*e\)/);
  assert.doesNotMatch(prepare, /set_option\(ctx,\s*section,\s*"(?:token_id|token_key)"/,
    'Alias names must never be persisted as non-native UCI options.');
});

test('custom DDNS removes service_name and accepts native bracket substitutions, not legacy percent variables', () => {
  const validate = cFunction('ddns_https_update_url');
  const prepare = cFunction('prepare_ddns');
  assert.deepEqual(arrayKeys(validate, 'substitutions'),
    ['[DOMAIN]', '[USERNAME]', '[PASSWORD]', '[IP]', '[PARAMENC]', '[PARAMOPT]']);
  assert.match(validate, /dns_https_endpoint\(value\)/);
  assert.match(validate, /\(const char \*\)p < path/);
   assert.match(validate, /!p\[1\][\s\S]*?!p\[2\][\s\S]*?isxdigit\(p\[1\]\)[\s\S]*?isxdigit\(p\[2\]\)/,
    'Only actual percent-encoded bytes, not %h/%i/%p/%u substitution aliases, are allowed.');
  assert.doesNotMatch(validate, /p\[1\]\s*!=\s*'[hipu]'/);
  assert.match(prepare, /if \(!strcmp\(provider_id,\s*"custom"\)\)\s*\{\s*if \(!delete_option\(ctx,\s*section,\s*"service_name"/);
  assert.match(prepare, /ddns_https_update_url\(url\)/);
  assert.match(prepare, /else if \(!set_option\(ctx,\s*section,\s*"service_name",\s*ddns_provider_caps\[provider\]\.service/);
});

test('Cloudflare and classic DNSPod preserve native host@zone domains and derive a lookup host', () => {
  const domain = cFunction('ddns_domain_host');
  const prepare = cFunction('prepare_ddns');
  assert.match(domain, /strchr\(domain,\s*'@'\)/);
  assert.match(domain, /strchr\(at \+ 1,\s*'@'\)/, 'Multiple @ signs must be rejected.');
  assert.match(domain, /dns_rule_domain\(at \+ 1\)/);
  assert.match(domain, /\(domain_length = strlen\(domain\)\) > 253/);
  assert.match(domain, /if \(at == domain\)\s*\{[\s\S]*?memcpy\(host,\s*at \+ 1,\s*domain_length\)/);
  assert.match(domain, /memcpy\(host,\s*domain,\s*domain_length \+ 1\);\s*host\[record_length\] = '\.'/);
  assert.match(prepare, /ddns_domain_host\(domain,\s*!strcmp\(provider_id,\s*"cloudflare"\)\s*\|\|\s*!strcmp\(provider_id,\s*"dnspod"\),\s*host\)/);
  assert.match(prepare, /if \(!\*lookup\) lookup = host/);
  assert.match(prepare, /set_option\(ctx,\s*section,\s*"lookup_host",\s*lookup,\s*e\)/);
});

test('native DDNS address detection is constrained to matching WAN/WAN6 ip_network and source network', () => {
  for (const name of ['ddns_interface_valid', 'ddns_add_interfaces']) {
    assert.deepEqual(arrayKeys(cFunction(name), 'allowed'), ['wan', 'wan6']);
  }
  const prepare = cFunction('prepare_ddns');
  assert.match(prepare, /strcmp\(ip_source,\s*"network"\)/);
  assert.match(prepare, /strcmp\(binding,\s*interface\)/);
  assert.match(prepare, /use_ipv6 \? strcmp\(binding,\s*"wan6"\) : strcmp\(binding,\s*"wan"\)/);
  assert.match(prepare, /set_option\(ctx,\s*section,\s*"ip_source",\s*"network",\s*e\)/);
  assert.match(prepare, /set_option\(ctx,\s*section,\s*"ip_network",\s*binding,\s*e\)/);
  assert.doesNotMatch(prepare, /set_option\(ctx,\s*section,\s*"(?:network|ip_script|ip_url)"/);
});

test('omitted or empty secrets preserve stored credentials while explicit clear and aliases are validated', () => {
  const prepare = cFunction('prepare_ddns');
  for (const key of ['username', 'password', 'token', 'update_url']) {
    assert.match(prepare, new RegExp(`json_object_object_get_ex\\(item,\\s*"${key}"`), key);
    assert.match(prepare, new RegExp(`bool_field\\(item,\\s*"${key}_clear",\\s*false`), key);
  }
  assert.match(prepare, /user_present && \*username \? username : option\(ctx,\s*section,\s*"username",\s*""\)/);
  assert.match(prepare, /password_present && \*password \? password : option\(ctx,\s*section,\s*"password",\s*""\)/);
  assert.match(prepare, /url_present && \*update_url \? update_url : option\(ctx,\s*section,\s*"update_url",\s*""\)/);
  assert.match(prepare, /password_present && token_present/);
  assert.match(prepare, /token_present && strcmp\(provider_id,\s*"cloudflare"\)/);
  assert.match(prepare, /snprintf\(user,\s*sizeof\(user\),\s*"%s",\s*"Bearer"\)/);
  assert.match(cFunction('ddns_credential_valid'), /strlen\(value\) > 256/);
  assert.match(prepare, /strlen\(update_url\) > 255/);
  assert.match(prepare, /memset\(secret,\s*0,\s*sizeof\(secret\)\)/);
});

test('disabled unmanaged native defaults survive and enabled external scripts block DDNS reload', () => {
  const safe = cFunction('ddns_sections_safe');
  const prepare = cFunction('prepare_ddns');
  const get = cFunction('get_ddns');
  assert.match(safe, /strcmp\(option\(ctx,\s*section,\s*"r3g_managed",\s*""\),\s*"1"\)\)\s*\{\s*if \(enabled\)\s*return ddns_unavailable_error[\s\S]*?continue;/);
  assert.match(safe, /value->type != UCI_TYPE_STRING/);
  for (const key of ['update_script', 'ip_script', 'ip_url']) {
    assert(!arrayKeys(safe, 'managed_keys').includes(key), `${key} must not be silently activated.`);
  }
  assert.match(get, /strcmp\(section->type,\s*"service"\)\s*\|\|\s*strcmp\(option\(ctx,\s*section,\s*"r3g_managed",\s*""\),\s*"1"\)\) continue/);
  const deleting = prepare.slice(prepare.indexOf('uci_foreach_element_safe'));
  assert.match(deleting, /"r3g_managed"[\s\S]*?continue;[\s\S]*?delete_section/);
  assert(prepare.indexOf('ddns_sections_safe(') < prepare.indexOf('ddns_new_service('));
});

test('DDNS dispatch commits directly and uses a bounded fixed-argv DDNS reload, not a pending transaction', () => {
  assert.match(cFunction('config_get'), /!strcmp\(action,\s*"ddns"\)\) o = get_ddns\(ctx,\s*e\)/);
  const set = cFunction('config_set');
  assert.match(set, /!strcmp\(action,\s*"ddns"\)\) prepared = prepare_ddns\(ctx,\s*body,\s*&ch,\s*e\)/);
  assert.match(set, /commit_changes\(ctx,\s*&ch,\s*e\)/);
  assert.match(set, /add_bool\(out,\s*"applied",\s*true\)/);
  assert.doesNotMatch(set, /\b(?:create_snapshot|save_pending|pending_description)\s*\(/);
  const reload = cFunction('reload_pending');
  assert.match(reload, /ddns\[\]\s*=\s*\{\s*"\/etc\/init\.d\/ddns",\s*"reload",\s*NULL\s*\}/);
  assert.match(reload, /!strcmp\(kind,\s*"ddns"\)\)\s*return run_command\(ddns,\s*NULL,\s*0,\s*RELOAD_TIMEOUT\) == 0/);
  assert.match(jsFunction('collectConfiguration'), /key === 'ddns'\) return collectDdns\(\)/);
  assert.match(jsFunction('saveConfiguration'), /requireApplied\(result\)/);
  assert.doesNotMatch(jsFunction('saveConfiguration'), /\b(?:askConfirm|setPending|resolvePending)\s*\(/);
});

test('frontend accepts the actual available/providers/interfaces/services GET contract, not schema/entries guesses', () => {
  const { validConfig } = frontend();
  for (const count of [0, 1, 8]) assert.equal(validConfig('ddns', getFixture(count)), true, `${count} services`);
  assert.equal(validConfig('ddns', getFixture(9)), false);
  assert.equal(validConfig('ddns', { supported: true, editable: true, schema: 'r3g-ddns-v1',
    providers: PROVIDERS.map(([id]) => id), entries: [] }), false);
});

test('frontend DDNS validation rejects malformed capabilities and write-only GET leaks', () => {
  const { validConfig } = frontend();
  const invalid = [
    ['string available', data => { data.available = 'true'; }],
    ['too many services', data => { data.services = Array.from({ length: 9 }, (_, index) => serviceFixture(index)); }],
    ['provider string', data => { data.providers[0] = 'cloudflare'; }],
    ['provider availability type', data => { data.providers[0].available = 'true'; }],
    ['unknown provider', data => { data.services[0].provider = 'made-up'; }],
    ['name bound', data => { data.services[0].name = 'x'.repeat(65); }],
    ['domain bound', data => { data.services[0].domain = 'x'.repeat(254); }],
    ['lookup bound', data => { data.services[0].lookup_host = 'x'.repeat(254); }],
    ['enabled type', data => { data.services[0].enabled = '1'; }],
    ['family type', data => { data.services[0].use_ipv6 = '0'; }],
    ['presence type', data => { data.services[0].credentials_set = 'yes'; }],
    ...['username', 'password', 'token', 'secret', 'update_url'].map(field => [
      'plaintext ' + field, data => { data.services[0][field] = 'must-not-be-returned'; }
    ])
  ];
  assert.equal(validConfig('ddns', getFixture()), true, 'A valid baseline must pass before testing mutations.');
  for (const [label, mutate] of invalid) {
    const data = getFixture(); mutate(data);
    assert.equal(validConfig('ddns', data), false, label);
  }
});

test('DDNS import/export buttons have real local handlers and no network writes', () => {
  assert.match(html, /<section id="view-ddns"[\s\S]*?<\/section>/, 'Missing DDNS view.');
  for (const id of ['ddns-import', 'ddns-export'])
    assert.match(html, new RegExp(`<button\\b[^>]*\\bid="${id}"`), `${id} screenshot button is required.`);
  assert.match(html, /<input id="ddns-import-file" type="file"[^>]*hidden>/,
    'Import must use a local file picker.');
  const bind = jsFunction('bindEvents');
  const sync = jsFunction('syncDdnsControls');
  assert.match(sync,
    /importButton\.disabled\s*=\s*blocked\s*\|\|\s*!hasWritablePath\s*\|\|\s*state\.ddnsDraft\.length\s*>=\s*MAX_DDNS_SERVICES/,
    'Import must be gated by device availability and the eight-service draft bound.');
  assert.match(sync, /exportButton\.disabled\s*=\s*!state\.ddnsDraft\.length/,
    'Export is enabled only when there is a local draft to export.');
  assert.match(bind,
    /\$\('ddns-import'\)\.addEventListener\('click',[\s\S]*?\$\('ddns-import-file'\)\.click\(\)/,
    'Import button must open the local JSON picker.');
  assert.match(bind,
    /\$\('ddns-import-file'\)\.addEventListener\('change',\s*event\s*=>\s*\{[\s\S]*?event\.target\.files[\s\S]*?event\.target\.value\s*=\s*''[\s\S]*?importDdnsFile\(file\)/,
    'The local change handler must select one file, clear the picker and call the importer.');
  assert.match(bind, /\$\('ddns-export'\)\.addEventListener\('click',\s*exportDdnsTemplate\)/,
    'Export button must invoke the local DDNS exporter.');

  const exportHandler = jsFunction('exportDdnsTemplate');
  const importHandler = jsFunction('importDdnsFile');
  for (const [name, source] of [['export', exportHandler], ['import', importHandler]]) {
    assert.doesNotMatch(source, /\b(?:api|fetch)\s*\(/, `${name} must not call the device API.`);
    assert.doesNotMatch(source, /\b(?:saveConfiguration|commitImmediateToggle)\s*\(/,
      `${name} must not submit or immediately apply configuration.`);
  }
  assert.match(exportHandler, /const exportRows\s*=\s*selected\.length\s*\?\s*selected\s*:\s*state\.ddnsDraft/);
  assert.match(exportHandler, /const documentData\s*=\s*\{\s*format:\s*'r3g-lite-ddns-template',\s*version:\s*1,\s*services\s*\}/);
  assert.match(exportHandler, /JSON\.stringify\(/);
  assert.match(exportHandler, /\bBlob\s*\(/);
  assert.match(exportHandler, /URL\.createObjectURL\(/);
  assert.match(exportHandler, /\.download\s*=/);
  assert.match(exportHandler, /URL\.revokeObjectURL\(/);
  assert.match(exportHandler, /bytesOf\(content\)\s*>\s*MAX_BODY/,
    'Export must reject serialized output beyond the transfer limit.');
  assert.match(importHandler, /\b(?:FileReader|\.text\s*\()/,
    'Import must read the selected file locally.');
  assert.match(importHandler, /JSON\.parse\(/);
  assert.match(importHandler, /validateDdnsImport\(/);
  assert.match(importHandler, /state\.ddnsDraft\s*=/,
    'A valid import may stage the page draft only.');
  assert.doesNotMatch(importHandler, /state\.config\s*=/,
    'Import must not replace the saved baseline with uncommitted data.');
  assert.ok(importHandler.indexOf('validateDdnsImport(') < importHandler.indexOf('state.ddnsDraft ='),
    'Validation must finish before replacing the draft.');
});

test('DDNS export runs the local template handler and excludes credentials, URL and device IDs', () => {
  const transfer = ddnsTransferFrontend();
  transfer.state.ddnsDraft = [{
    id: 'must-not-export-an-id', name: 'home', provider: 'cloudflare',
    domain: 'home@example.org', lookup_host: 'home.example.org', use_ipv6: false, enabled: false,
    username: 'private-user', password: 'private-password', token: 'private-token',
    token_id: 'private-id', token_key: 'private-key', update_url: 'https://private.example/update'
  }];
  assert.equal(transfer.exportDdnsTemplate(), true, 'A local draft should export through the real handler.');
  assert.equal(transfer.blobs.length, 1, 'The real handler must create a local downloadable Blob.');
  const blob = transfer.blobs[0];
  assert.equal(blob.type, 'application/json;charset=utf-8');
  const exported = JSON.parse(blob.parts.join(''));
  assert.deepEqual(copy(Object.keys(exported).sort()), ['format', 'services', 'version']);
  assert.equal(exported.format, 'r3g-lite-ddns-template');
  assert.equal(exported.version, 1, 'Export must carry an explicit format version.');
  assert(Array.isArray(exported.services));
  assert.equal(exported.services.length, 1);
  assert.deepEqual(copy(Object.keys(exported.services[0]).sort()), [...DDNS_TRANSFER_FIELDS].sort(),
    'Exported service entries must use the fixed non-secret template allowlist.');
  for (const field of DDNS_TRANSFER_SECRETS)
    assert(!Object.hasOwn(exported.services[0], field), `${field} must never be exported.`);
  assert(!Object.hasOwn(exported.services[0], 'id'), 'Device-local IDs must not be exported.');
  assert.doesNotMatch(JSON.stringify(exported), /private-user|private-password|private-token|private-key|https:\/\/private/);
  transfer.state.ddnsDraft = Array.from({ length: 8 }, (_, index) => ({
    name: `home-${index}`, provider: 'cloudflare', domain: `host${index}@example.org`,
    lookup_host: `host${index}.example.org`, use_ipv6: false
  }));
  assert.equal(transfer.exportDdnsTemplate(), true);
  const bounded = JSON.parse(transfer.blobs[1].parts.join(''));
  assert.equal(bounded.services.length, 8, 'The exported template honors the backend service maximum.');

  const handler = jsFunction('exportDdnsTemplate');
  assert.match(handler, /bytesOf\(/, 'Serialized output must be checked in UTF-8 bytes.');
  assert.match(handler, /bytesOf\(content\)\s*>\s*MAX_BODY/,
    'Export must enforce the bounded 16 KiB transfer ceiling.');
});

test('DDNS import strictly rejects secret, unknown, oversized and unavailable-provider fields', () => {
  const transfer = ddnsTransferFrontend();
  transfer.state.config.ddns = getFixture(0);
  transfer.state.ddnsProviders = transfer.state.config.ddns.providers;
  const valid = {
    format: 'r3g-lite-ddns-template', version: 1,
    services: [{
      name: 'home', provider: 'cloudflare', domain: 'home@example.org',
      lookup_host: 'home.example.org', use_ipv6: false
    }]
  };
  const imported = transfer.validateDdnsImport(copy(valid));
  assert(Array.isArray(imported), 'A valid versioned template must return staged service entries.');
  assert.equal(imported.length, 1);
  assert.equal(imported[0].provider, 'cloudflare');
  assert.equal(imported[0].domain, 'home@example.org');

  const rejected = (value) => {
    try {
      const result = transfer.validateDdnsImport(value);
      return result === false || result === null;
    }
    catch (_) { return true; }
  };
  const invalid = [
    ['wrong version', data => { data.version = 2; }],
    ['wrong format', data => { data.format = 'other'; }],
    ['unknown root key', data => { data.extra = true; }],
    ['missing service list', data => { delete data.services; }],
    ['non-array service list', data => { data.services = {}; }],
    ['service unknown key', data => { data.services[0].extra = true; }],
    ['too many services', data => { data.services = Array.from({ length: 9 }, (_, index) => ({
      name: `home-${index}`, provider: 'cloudflare', domain: `host${index}@example.org`,
      lookup_host: `host${index}.example.org`, use_ipv6: false
    })); }],
    ['unknown provider', data => { data.services[0].provider = 'made-up'; }],
    ['pinned HTTP provider', data => { data.services[0].provider = '3322'; }],
    ['pinned unsupported Aliyun', data => { data.services[0].provider = 'aliyun'; }],
    ['unsupported custom IPv6', data => { data.services[0].provider = 'custom'; data.services[0].use_ipv6 = true; }],
    ['oversized name', data => { data.services[0].name = 'x'.repeat(65); }],
    ['oversized domain', data => { data.services[0].domain = 'x'.repeat(254); }],
    ['oversized lookup host', data => { data.services[0].lookup_host = 'x'.repeat(254); }]
  ];
  for (const field of DDNS_TRANSFER_SECRETS) {
    invalid.push([`secret root field ${field}`, data => { data[field] = 'must-not-import'; }]);
    invalid.push([`secret service field ${field}`, data => { data.services[0][field] = 'must-not-import'; }]);
  }
  for (const [label, mutate] of invalid) {
    const candidate = copy(valid);
    mutate(candidate);
    assert.equal(rejected(candidate), true, label);
  }

  const handler = jsFunction('importDdnsFile');
  assert.match(handler, /file\.size\s*>\s*MAX_BODY/,
    'The selected file size must be bounded before reading/parsing.');
  assert.match(handler, /bytesOf\(content\)\s*<=\s*MAX_BODY/,
    'Decoded JSON must also be bounded by UTF-8 byte length.');
});

test('DDNS selection and opening the editor leave a saved baseline eligible for an immediate toggle', async () => {
  const h = ddnsDraftFrontend();
  const saved = copy(h.baseline);
  h.row(0).select.checked = true;
  for (const type of ['input', 'change']) {
    h.row(0).select.dispatch(type);
    assert.equal(h.state.dirty.has('ddns'), false, `Row selection (${type}) is not a config edit.`);
  }
  h.row(0).edit.dispatch('click');
  assert(h.state.ddnsEditor, 'The saved row opened in the editor.');
  assert.equal(h.row(0).select.checked, true);
  assert.equal(h.state.dirty.has('ddns'), false, 'Opening the editor leaves the form clean.');
  assert.equal(h.immediateDraftClear('ddns'), true);
  h.row(0).toggle.dispatch('click');
  await settled();

  assert.equal(h.calls.posts.length, 1);
  const [{ action, method, body }] = h.calls.posts;
  assert.equal(action, 'ddns');
  assert.equal(method, 'POST');
  assert.deepEqual(body.services.map(({ id, enabled }) => [id, enabled]),
    [[saved.services[0].id, true], [saved.services[1].id, true]]);
  assert.deepEqual(h.baseline, saved);
  assert.deepEqual(h.calls.reloads, ['ddns']);
  assert.deepEqual(h.calls.fetches, []);
});

test('DDNS clean baseline allows an enabled service to be disabled immediately', async () => {
  const h = ddnsDraftFrontend();
  h.row(1).toggle.dispatch('click');
  await settled();

  assert.equal(h.calls.posts.length, 1);
  assert.deepEqual(h.calls.posts[0].body.services.map(({ id, enabled }) => [id, enabled]),
    h.baseline.services.map(({ id }) => [id, false]));
  assert.deepEqual(h.calls.fetches, []);
});

test('DDNS clean deletion waits for confirmation and submits only the remaining saved services', async () => {
  const h = ddnsDraftFrontend();
  h.row(0).remove.dispatch('click');
  assert.equal(h.calls.dialogs.length, 1);
  assert.deepEqual(h.calls.posts, []);
  h.confirm();
  await settled();

  assert.equal(h.calls.posts.length, 1);
  const [{ action, method, body }] = h.calls.posts;
  assert.equal(action, 'ddns');
  assert.equal(method, 'POST');
  assert.deepEqual(body.services.map(({ id }) => id), [h.baseline.services[1].id]);
  assert.deepEqual(h.calls.reloads, ['ddns']);
  assert.deepEqual(h.calls.fetches, []);
});

const draftChanges = {
  add(h) {
    h.findId('ddns-add').dispatch('click');
    assert.equal(h.state.ddnsDraft.length, 3);
    assert.equal(h.state.ddnsDraft[2].id, '');
  },
  async import(h) {
    const content = JSON.stringify({ format: 'r3g-lite-ddns-template', version: 1, services: [
      { name: 'imported', provider: 'cloudflare', domain: 'extra@example.org',
        lookup_host: 'extra.example.org', use_ipv6: false }
    ] });
    const picker = h.findId('ddns-import-file');
    picker.files = [{ size: Buffer.byteLength(content), text: async () => content }];
    picker.dispatch('change');
    await settled();
    assert.equal(h.state.ddnsDraft.length, 3);
    assert.equal(h.state.ddnsDraft[2].name, 'imported');
    assert.equal(h.state.ddnsDraft[2].enabled, false);
  },
  edit(h) {
    h.row(1).edit.dispatch('click');
    const domain = h.findId('ddns-domain');
    domain.value = 'edited.example.org';
    domain.dispatch('input');
    assert.equal(h.state.ddnsDraft[1].domain, domain.value);
  },
  'edit credentials'(h) {
    h.row(1).edit.dispatch('click');
    const password = h.findId('ddns-password');
    password.value = 'test-only-secret';
    password.dispatch('input');
  }
};

for (const [name, change] of Object.entries(draftChanges)) {
  test(`DDNS ${name} keeps the draft and blocks immediate changes to saved rows`, async () => {
    const h = ddnsDraftFrontend();
    const saved = copy(h.baseline);
    await change(h);
    const draft = copy(h.state.ddnsDraft);
    const editor = h.state.ddnsEditor;
    assert(editor);
    const password = editor.fields.password.value;
    assert.equal(h.state.dirty.has('ddns'), true);
    assert.equal(h.immediateDraftClear('ddns'), false);

    // Exercise the guards even if the page disables these controls while dirty.
    h.row(0).toggle.dispatch('click', { force: true });
    h.row(0).remove.dispatch('click', { force: true });
    await settled();

    assert.deepEqual(h.calls.posts, []);
    assert.deepEqual(h.calls.dialogs, []);
    assert.deepEqual(h.calls.reloads, []);
    assert.deepEqual(h.calls.fetches, []);
    assert.equal(h.state.config.ddns, h.baseline);
    assert.deepEqual(h.baseline, saved);
    assert.deepEqual(h.state.ddnsDraft, draft);
    assert.equal(h.state.ddnsEditor, editor);
    assert.equal(editor.fields.password.value, password);
    assert.equal(h.state.dirty.has('ddns'), true);
  });
}

test('DDNS deletion declines a confirmation if a draft appeared while the dialog was open', async () => {
  const h = ddnsDraftFrontend();
  h.row(1).edit.dispatch('click');
  assert.equal(h.state.dirty.has('ddns'), false);
  h.row(0).remove.dispatch('click');
  assert.equal(h.calls.dialogs.length, 1);
  const row = h.row(0);
  const password = h.findId('ddns-password');
  password.value = 'concurrent-draft';
  password.dispatch('input');
  assert.equal(h.state.dirty.has('ddns'), true);
  h.confirm();
  await settled();

  assert.equal(h.row(0), row);
  assert.equal(h.state.config.ddns, h.baseline);
  assert.equal(h.findId('ddns-password').value, 'concurrent-draft');
  assert.equal(h.state.dirty.has('ddns'), true);
  assert.deepEqual(h.calls.posts, []);
  assert.deepEqual(h.calls.reloads, []);
  assert.deepEqual(h.calls.fetches, []);
});

test('DDNS deletion declines a confirmation after its saved configuration object is replaced', async () => {
  const h = ddnsDraftFrontend();
  h.row(0).remove.dispatch('click');
  assert.equal(h.calls.dialogs.length, 1);
  const row = h.row(0);
  // The visible row and its saved ID/domain still match the replacement.
  const replacement = copy(h.baseline);
  replacement.services[1].enabled = false;
  h.state.config.ddns = replacement;
  h.confirm();
  await settled();

  assert.equal(h.row(0), row);
  assert.equal(h.state.config.ddns, replacement);
  assert.equal(h.state.dirty.has('ddns'), false);
  assert.deepEqual(h.calls.posts, []);
  assert.deepEqual(h.calls.reloads, []);
  assert.deepEqual(h.calls.fetches, []);
});
