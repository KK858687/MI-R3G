// SPDX-License-Identifier: GPL-2.0-only
// DDNS source contracts and the real frontend validator in a non-started VM.
// No CGI, UCI, service, target package, DNS update or hardware is executed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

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
  'use_ipv6', 'enabled', 'lookup_host', 'mac', 'last_result', 'last_update',
  'credentials_set', 'update_url_set', 'username_set', 'password_set', 'token_set'
];
const POST_SERVICE_FIELDS = [
  'id', 'name', 'provider', 'domain', 'ip_source', 'interface', 'ip_network',
  'use_ipv6', 'enabled', 'lookup_host', 'username', 'password', 'token',
  'username_clear', 'password_clear', 'token_clear', 'update_url', 'update_url_clear'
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
function frontend() {
  const startup = /\r?\n  createCharts\(\);\r?\n  bindEvents\(\);\r?\n  void bootstrap\(\);(?=\r?\n\}\)\(\);)/;
  assert(startup.test(app), 'Strip the explicit startup tail; never bootstrap the device frontend.');
  const isolated = app.replace(startup, '\n  globalThis.contract = { state, validConfig, DDNS_PROVIDERS };');
  const context = {
    URLSearchParams, TextEncoder, window: { location: { search: '', protocol: 'https:' } },
    navigator: { onLine: true }, document: {}
  };
  vm.runInNewContext(isolated, context, { timeout: 1000 });
  return context.contract;
}
function serviceFixture(index = 0) {
  return {
    id: 'r3g_ddns_' + index, name: 'service-' + index, provider: 'custom',
    domain: `home${index}.example.org`, ip_source: 'network', interface: 'wan', ip_network: 'wan',
    use_ipv6: false, enabled: false, lookup_host: `home${index}.example.org`,
    mac: '', last_result: 'unknown', last_update: null,
    credentials_set: true, username_set: true, password_set: true, token_set: false, update_url_set: true
  };
}
function getFixture(count = 1) {
  return {
    available: true, max_services: 8, reason: '',
    providers: PROVIDERS.map(([id, label]) => ({
      id, label, service: ({ cloudflare: 'cloudflare.com-v4', '3322': '3322.org', oray: 'oray.com',
        dnspod: 'dnspod.cn', aliyun: '', custom: '' })[id],
      available: ['cloudflare', 'dnspod', 'custom'].includes(id),
      ipv6: ['cloudflare', 'dnspod', 'custom'].includes(id),
      reason: ['cloudflare', 'dnspod', 'custom'].includes(id) ? '' : 'Pinned secure provider is unavailable.'
    })),
    interfaces: ['wan', 'wan6'], services: Array.from({ length: count }, (_, index) => serviceFixture(index))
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
  for (const field of ['username', 'password', 'token', 'secret', 'update_url', 'account', 'endpoint']) {
    assert(!fields.includes(field), `${field} must not be a GET field.`);
  }
  for (const field of ['credentials_set', 'username_set', 'password_set', 'token_set', 'update_url_set']) {
    assert.match(get, new RegExp(`add_bool\\(item,\\s*"${field}"`), field);
  }
  assert.match(get, /"token_set"[\s\S]*?"cloudflare"[\s\S]*?"Bearer"/);
});

test('DDNS display telemetry stays explicitly unknown instead of manufacturing success from UCI', () => {
  const get = cFunction('ddns_add_service_json');
  const prepare = cFunction('prepare_ddns');
  assert.match(get, /add_string\(item,\s*"last_result",\s*"unknown"\)/);
  assert.match(get, /json_object_object_add\(item,\s*"last_update",\s*(?:NULL|json_object_new_null\(\))\)/,
    'last_update must be an explicit JSON null/presence marker, never fabricated telemetry.');
  assert.match(get, /add_string\(item,\s*"mac",\s*""\)/, 'Do not invent an interface MAC without runtime evidence.');
  assert.doesNotMatch(get + prepare, /"r3g_last[^"]*"/);
  assert.doesNotMatch(prepare, /set_option\([^;]*"(?:last_result|last_update|r3g_last_result|r3g_last_update)"/);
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
  assert.match(domain, /snprintf\(host,\s*254,\s*"%s%s%s"/);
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

test('DDNS import/export are absent rather than fictional file operations', () => {
  assert.match(html, /<section id="view-ddns"[\s\S]*?<\/section>/, 'Missing DDNS view.');
  for (const id of ['ddns-import', 'ddns-export']) {
    assert.doesNotMatch(html, new RegExp(`\\bid="${id}"`), id);
    assert.doesNotMatch(app, new RegExp(`\\$\\(['"]${id}['"]\\)\\.addEventListener\\(`), id);
  }
  const ddns = ['renderDdns', 'appendDdnsRow', 'renderDdnsEditor', 'collectDdns'].map(jsFunction).join('\n');
  assert.doesNotMatch(ddns, /\b(?:FileReader|createObjectURL|readAsText)\b/);
});
