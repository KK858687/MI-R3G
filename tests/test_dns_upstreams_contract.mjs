// SPDX-License-Identifier: GPL-2.0-only
// DNS upstream UI behavior and source contracts. The isolated app functions
// below use local stubs only; no browser, CGI, service, or device is contacted.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const html = fs.readFileSync(new URL('../package/r3g-ui/files/www/index.html', import.meta.url), 'utf8');
const appSource = fs.readFileSync(new URL('../package/r3g-ui/files/www/assets/app.js', import.meta.url), 'utf8');
const configSource = fs.readFileSync(new URL('../package/r3g-ui/src/config.c', import.meta.url), 'utf8');

function jsFunction(name) {
  const start = appSource.search(new RegExp(`^  (?:async )?function ${name}\\(`, 'm'));
  assert(start >= 0, `Missing frontend function ${name}`);
  const next = appSource.slice(start + 1).search(/^  (?:async )?function \w+\(/m);
  return appSource.slice(start, next < 0 ? appSource.length : start + 1 + next);
}

function cFunction(name) {
  const start = configSource.search(new RegExp(`^static\\s+[\\w\\s*]+\\b${name}\\s*\\(`, 'm'));
  assert(start >= 0, `Missing backend function ${name}`);
  const next = configSource.slice(start + 1).search(/^static\s+/m);
  return configSource.slice(start, next < 0 ? configSource.length : start + 1 + next);
}

function appHarness() {
  const startup = /\n  createCharts\(\);\n  bindEvents\(\);\n  void bootstrap\(\);\n\}\)\(\);\s*$/;
  assert(startup.test(appSource), 'Locate app startup before stubbing it; do not bootstrap in this test.');
  const isolated = appSource.replace(startup,
    '\n  globalThis.dnsTest = { collectDns, validConfig, syncDnsControls, state };\n})();');
  const nodes = new Map();
  const node = id => {
    if (!nodes.has(id)) nodes.set(id, {
      id, value: '', checked: false, hidden: false, disabled: false, type: 'text',
      textContent: '', placeholder: '', title: '', parent: null,
      focus() {}, setAttribute() {}, removeAttribute() {}, addEventListener() {}
    });
    return nodes.get(id);
  };
  const document = {
    getElementById: node,
    querySelectorAll() { return []; },
    querySelector(selector) {
      const match = /^\[id=["']?([^"'\]]+)["']?\]$/.exec(selector);
      return match ? node(match[1]) : null;
    }
  };
  const window = { location: { search: '', protocol: 'https:' } };
  const context = vm.createContext({ window, document, navigator: { onLine: true },
    URLSearchParams, TextEncoder, AbortController, Date });
  vm.runInContext(isolated, context, { filename: 'isolated-dns-app.js', timeout: 1000 });
  return { app: context.dnsTest, node };
}

const copy = value => JSON.parse(JSON.stringify(value));
const baseDns = (mode, primary, secondary = '') => ({
  enabled: true, primary, secondary, block_aaaa: false, mode, force_proxy: mode === 'proxy',
  dualstack: false, intercept: false,
  blacklist_urls: [], blacklist_domains: [], whitelist_urls: [], whitelist_domains: [],
  serve_expired: false, upstream_port: 6053, cache_size: 150, rules: [], overrides: []
});

function fillDns(h, { mode = 'multi', primary = '1.1.1.1', secondary = '8.8.8.8',
  third = '2001:4860:4860::8888', fourth = '9.9.9.9' } = {}) {
  h.node('dns-enabled').checked = true;
  h.node('dns-mode').value = mode;
  h.node('dns-primary').value = primary;
  h.node('dns-secondary').value = secondary;
  h.node('dns-upstream-3').value = third;
  h.node('dns-upstream-4').value = fourth;
  h.node('dns-force-proxy').checked = mode === 'proxy';
  h.node('dns-serve-expired').checked = false;
  h.node('dns-cache-size').value = '150';
}

test('SmartDNS GET requires a fixed numeric port, typed settings and bounded legacy lists', () => {
  const h = appHarness();
  const response = { ...baseDns('multi', '1.1.1.1'), upstreams: ['1.1.1.1'], dualstack: true, intercept: true };
  const accepts = patch => h.app.validConfig('dns', { ...response, ...patch });
  assert.equal(accepts({}), true);
  for (const upstream_port of [undefined, '6053', 53, 6054]) assert.equal(accepts({ upstream_port }), false);
  for (const key of ['dualstack', 'intercept']) {
    assert.equal(accepts({ [key]: undefined }), false);
    assert.equal(accepts({ [key]: 1 }), false);
  }
  assert.equal(accepts({ mode: 'udp' }), false, 'Native mode cannot intercept client DNS.');
  assert.equal(accepts({ mode: 'udp', intercept: false }), true);
  for (const kind of ['blacklist', 'whitelist']) {
    for (const [field, max, item, bad] of [
      ['urls', 15, i => `https://lists.example.org/${i}.txt`, 'http://lists.example.org/file'],
      ['domains', 64, i => `host${i}.example.org`, '*.example.org']
    ]) {
      const key = `${kind}_${field}`;
      const values = Array.from({ length: max }, (_, i) => item(i));
      assert.equal(accepts({ [key]: values }), true, key);
      for (const invalid of [undefined, item(0), [bad], [...values, item(max)]])
        assert.equal(accepts({ [key]: invalid }), false, key);
    }
  }
  assert.match(configSource, /^#define DNS_SMART_PORT 6053$/m);
  assert.match(cFunction('get_dns'), /add_int\(root,\s*"upstream_port",\s*DNS_SMART_PORT\)/);
  assert.match(cFunction('prepare_dns'), /port != DNS_SMART_PORT/);
});

test('SmartDNS GET accepts bounded subscription records with typed metadata', () => {
  const h = appHarness();
  const { blacklist_urls, whitelist_urls, ...base } = baseDns('multi', '1.1.1.1');
  const response = { ...base, blacklist_subscriptions: [], whitelist_subscriptions: [] };
  assert.equal(h.app.validConfig('dns', response), true);
  for (const list of ['blacklist', 'whitelist']) {
    const key = `${list}_subscriptions`;
    const accepts = items => h.app.validConfig('dns', { ...response, [key]: items });
    const entries = Array.from({ length: 15 }, (_, i) => ({ name: `List ${i}`,
      url: `https://lists.example.org/${i}.txt`, enabled: i !== 14, count: i, updated_at: 1800000000 }));
    assert.equal(accepts(entries), true, key);
    assert.equal(accepts([...entries, { ...entries[0], url: 'https://lists.example.org/overflow.txt' }]), false, key);
    assert.equal(accepts(entries.map(entry => ({ ...entry, enabled: false }))), true, key);
    assert.equal(accepts([...entries, { ...entries[14], url: 'https://lists.example.org/disabled-overflow.txt' }]), false,
      `${key}: disabled entries count toward the same maximum`);
    assert.equal(accepts([entries[0], { ...entries[1], url: entries[0].url }]), false, key);
    for (const patch of [{ name: 1 }, { url: 'http://lists.example.org/0.txt' }, { enabled: 1 },
      { count: '1' }, { count: -1 }, { updated_at: '1800000000' }]) {
      assert.equal(accepts([{ ...entries[0], ...patch }]), false, `${key}: ${JSON.stringify(patch)}`);
    }
  }
});

test('DNS saves normalize manual domains and omit the fixed port even when switching to UDP', () => {
  const h = appHarness();
  fillDns(h, { third: '', fourth: '' });
  h.node('dns-dualstack').checked = true;
  h.node('dns-intercept').checked = true;
  h.node('dns-blacklist-domains').value = 'Ads.Example.org\n\n tracker.example.org ';
  h.node('dns-whitelist-domains').value = 'News.Example.org';
  const expected = {
    enabled: true, primary: '1.1.1.1', secondary: '8.8.8.8', upstreams: ['1.1.1.1', '8.8.8.8'],
    block_aaaa: false, dualstack: true, intercept: true, mode: 'multi', force_proxy: false,
    serve_expired: false, cache_size: 150, rules: [], overrides: [],
    blacklist_domains: ['ads.example.org', 'tracker.example.org'], whitelist_domains: ['news.example.org']
  };
  const withoutSubscriptions = ({ blacklist_urls, whitelist_urls, blacklist_subscriptions, whitelist_subscriptions, ...payload }) => copy(payload);
  assert.deepEqual(withoutSubscriptions(h.app.collectDns()), expected);
  h.node('dns-mode').value = 'udp';
  assert.deepEqual(withoutSubscriptions(h.app.collectDns()), { ...expected, mode: 'udp', intercept: false });
  h.node('dns-whitelist-domains').value += '\nnews.example.org';
  assert.throws(() => h.app.collectDns(), /重复/);
  h.node('dns-whitelist-domains').value = '';
  assert.deepEqual(copy(h.app.collectDns().whitelist_domains), []);
});

test('multi and DoH collect up to four nonempty distinct upstreams and omit empty slots', () => {
  const h = appHarness();
  const cases = [
    ['multi', ['1.1.1.1', '8.8.8.8', '2001:4860:4860::8888', '9.9.9.9']],
    ['doh', [
      'https://dns-one.example/dns-query', 'https://dns-two.example/dns-query',
      'https://dns-three.example/dns-query', 'https://dns-four.example/dns-query'
    ]]
  ];
  for (const [mode, endpoints] of cases) {
    fillDns(h, { mode, primary: endpoints[0], secondary: endpoints[1],
      third: endpoints[2], fourth: endpoints[3] });
    assert.deepEqual(copy(h.app.collectDns().upstreams), endpoints,
      `${mode} should preserve four validated endpoints in their configured order`);

    fillDns(h, { mode, primary: endpoints[0], secondary: '', third: '', fourth: endpoints[3] });
    assert.deepEqual(copy(h.app.collectDns().upstreams), [endpoints[0], endpoints[3]],
      `${mode} should omit blank optional slots without losing later nonempty entries`);
  }
});

test('multi and DoH require a primary and reject duplicate or invalid endpoint values', () => {
  const h = appHarness();
  const cases = [
    { mode: 'multi', primary: '1.1.1.1', secondary: '8.8.8.8', third: '9.9.9.9', fourth: '1.1.1.1' },
    { mode: 'doh', primary: 'https://dns-one.example/dns-query', secondary: 'https://dns-two.example/dns-query',
      third: 'https://dns-three.example/dns-query', fourth: 'https://DNS-ONE.example/dns-query' }
  ];
  for (const value of cases) {
    fillDns(h, value);
    assert.throws(() => h.app.collectDns(), /重复|不同|distinct/i,
      `${value.mode} must reject duplicate endpoints, including case-only URL duplicates`);
    fillDns(h, { ...value, fourth: value.mode === 'doh' ? 'http://dns-four.example/dns-query' : '224.0.0.1' });
    assert.throws(() => h.app.collectDns(), /HTTPS|单播|有效|上游/i,
      `${value.mode} must reject an endpoint outside its transport/address contract`);
    fillDns(h, { ...value, primary: '' });
    const firstUpstreamLabel = value.mode === 'doh' ? '上游DoH1' : '上游DNS1';
    assert.throws(() => h.app.collectDns(), new RegExp(firstUpstreamLabel),
      `${value.mode} must require its first upstream`);
  }
});

test('four-slot input and payload behavior is gated to multi and DoH, not UDP or proxy', () => {
  const h = appHarness();
  h.app.state.session = { authenticated: true };
  h.app.state.ready.add('dns');
  for (const mode of ['udp', 'proxy']) {
    fillDns(h, { mode, primary: '1.1.1.1', secondary: '8.8.8.8',
      third: '9.9.9.9', fourth: '149.112.112.112' });
    const payload = h.app.collectDns();
    assert(payload.upstreams.length <= 2,
      `${mode} must not turn optional third/fourth fields into four configured upstreams`);
    h.node('dns-upstream-3-row').hidden = false;
    h.node('dns-upstream-4-row').hidden = false;
    h.app.syncDnsControls();
    assert.equal(h.node('dns-upstream-3-row').hidden, true, `${mode} hides upstream slot 3.`);
    assert.equal(h.node('dns-upstream-4-row').hidden, true, `${mode} hides upstream slot 4.`);
  }
  for (const mode of ['multi', 'doh']) {
    fillDns(h, { mode });
    h.app.syncDnsControls();
    assert.equal(h.node('dns-upstream-3-row').hidden, false, `${mode} shows upstream slot 3.`);
    assert.equal(h.node('dns-upstream-4-row').hidden, false, `${mode} shows upstream slot 4.`);
  }

  const sync = jsFunction('syncDnsControls');
  assert.match(sync, /multi/);
  assert.match(sync, /doh/);
  assert.match(sync, /dns-upstream-3/);
  assert.match(sync, /dns-upstream-4/);
  assert.match(sync, /hidden\s*=/,
    'Additional upstream inputs must be visibly gated by the selected resolver mode.');
  const bind = jsFunction('bindEvents');
  assert.match(bind, /dns-mode[\s\S]*?syncDnsControls\(\)/,
    'Changing resolver mode must immediately update which upstream inputs are visible.');
  assert.match(jsFunction('renderDns'), /renderDnsSettings\(data\)/);
  const render = jsFunction('renderDnsSettings');
  assert.match(render, /data\.upstreams/);
  for (const id of ['dns-primary', 'dns-secondary', 'dns-upstream-3', 'dns-upstream-4']) {
    assert.match(render, new RegExp(`inputValue\\('${id}'`),
      `GET rendering must restore ${id} from the upstreams[] response.`);
  }
});

test('mode switches omit stale third/fourth slots from UDP and proxy payloads', () => {
  const h = appHarness();
  h.app.state.session = { authenticated: true };
  h.app.state.ready.add('dns');
  const assertFour = expected => {
    const payload = h.app.collectDns();
    assert(Array.isArray(payload.upstreams));
    assert.equal(payload.upstreams.length, 4, `${h.node('dns-mode').value} must allow four upstreams`);
    assert.deepEqual(copy(payload.upstreams), expected);
    assert.equal(payload.upstreams.length <= 4, true);
  };
  const assertTwo = expected => {
    const payload = h.app.collectDns();
    assert(Array.isArray(payload.upstreams));
    assert.equal(payload.upstreams.length, 2,
      `${h.node('dns-mode').value} must omit hidden third/fourth upstream slots`);
    assert.deepEqual(copy(payload.upstreams), expected);
    assert.deepEqual(copy(payload.upstreams), [payload.primary, payload.secondary]);
    assert.equal(payload.upstreams.includes('2001:4860:4860::8888'), false,
      'A stale third-slot value must not leak into a restricted mode payload.');
    assert.equal(payload.upstreams.includes('9.9.9.9'), false,
      'A stale fourth-slot value must not leak into a restricted mode payload.');
    assert.equal(h.node('dns-upstream-3-row').hidden, true);
    assert.equal(h.node('dns-upstream-4-row').hidden, true);
  };

  const multi = ['1.1.1.1', '8.8.8.8', '2001:4860:4860::8888', '9.9.9.9'];
  fillDns(h, { mode: 'multi', primary: multi[0], secondary: multi[1], third: multi[2], fourth: multi[3] });
  assertFour(multi);

  // Keep all four values in the controls, then switch modes. The hidden
  // controls must not remain in the collected payload.
  h.node('dns-mode').value = 'udp';
  h.node('dns-force-proxy').checked = false;
  h.app.syncDnsControls();
  assertTwo(multi.slice(0, 2));

  h.node('dns-mode').value = 'proxy';
  h.node('dns-force-proxy').checked = true;
  h.app.syncDnsControls();
  assertTwo(multi.slice(0, 2));

  const doh = [
    'https://dns-one.example/dns-query', 'https://dns-two.example/dns-query',
    'https://dns-three.example/dns-query', 'https://dns-four.example/dns-query'
  ];
  fillDns(h, { mode: 'doh', primary: doh[0], secondary: doh[1], third: doh[2], fourth: doh[3] });
  assertFour(doh);

  // Proxy mode has the IPv4/IPv6 endpoint contract, so change only its two
  // visible fields. The old DoH values remain in slots 3/4 and must be ignored.
  h.node('dns-mode').value = 'proxy';
  h.node('dns-force-proxy').checked = true;
  h.node('dns-primary').value = '149.112.112.112';
  h.node('dns-secondary').value = '223.5.5.5';
  h.app.syncDnsControls();
  assertTwo(['149.112.112.112', '223.5.5.5']);
  assert.equal(h.app.collectDns().upstreams.includes(doh[2]), false);
  assert.equal(h.app.collectDns().upstreams.includes(doh[3]), false);
});

test('frontend response validation accepts four managed-mode endpoints and rejects invalid four-slot data', () => {
  const h = appHarness();
  const valid = {
    ...baseDns('multi', '1.1.1.1', '8.8.8.8'),
    upstreams: ['1.1.1.1', '8.8.8.8', '2001:4860:4860::8888', '9.9.9.9']
  };
  assert.equal(h.app.validConfig('dns', valid), true);
  assert.equal(h.app.validConfig('dns', { ...valid, upstreams: [...valid.upstreams, '149.112.112.112'] }), false);
  assert.equal(h.app.validConfig('dns', { ...valid, upstreams: ['1.1.1.1', '8.8.8.8', '9.9.9.9', '1.1.1.1'] }), false);
  assert.equal(h.app.validConfig('dns', { ...valid, upstreams: ['1.1.1.1', '8.8.8.8', '224.0.0.1', '9.9.9.9'] }), false);
  assert.equal(h.app.validConfig('dns', { ...valid, upstreams: ['1.1.1.1', '8.8.8.8', 'https://dns.example/dns-query', '9.9.9.9'] }), false);
  assert.equal(h.app.validConfig('dns', { ...valid, enabled: true, primary: '' }), false);
  assert.equal(h.app.validConfig('dns', { ...valid, mode: 'udp' }), false,
    'Native UDP must not accept an upstreams[] response with four values.');
  assert.equal(h.app.validConfig('dns', { ...valid, mode: 'proxy', force_proxy: true }), false,
    'Proxy mode must not accept an upstreams[] response with four values.');
});

test('DNS save is one direct configuration POST and does not enter a pending/revert flow', () => {
  assert.match(jsFunction('saveConfiguration'), /key === 'dns'[\s\S]*?return saveDnsSection\('settings'\)/);
  const section = jsFunction('saveDnsSection');
  assert.match(section, /collectDns\(true\)/);
  assert.match(section, /await commitDns\(payload,/);
  const save = section + jsFunction('commitDns');
  assert.equal((save.match(/method:\s*'POST'/g) || []).length, 1,
    'The DNS save path must send one direct POST, not one request per upstream slot.');
  assert.match(save, /requireApplied\(await api\('dns',\s*\{\s*method:\s*'POST',\s*body:\s*payload\s*\}\)\)/);
  assert.doesNotMatch(save, /apply\.(?:confirm|revert)|api\(['"]apply['"]/i);
});

test('backend GET exposes up to four managed SmartDNS upstreams and POST replaces them as one set', () => {
  const get = cFunction('get_dns');
  const prepare = cFunction('prepare_dns');
  const addServer = cFunction('smartdns_add_server');
  assert.match(configSource, /^#define MAX_DNS_UPSTREAMS 4$/m);
  assert.match(get, /json_object_new_array\(\)/);
  const managedScan = get.slice(get.indexOf('if (smart_enabled) {'));
  assert.match(managedScan, /r3g_managed/,
    'The GET upstream list must be populated from managed SmartDNS sections only.');
  assert.match(managedScan, /strcmp\(option\(ctx,\s*server,\s*"r3g_managed",\s*""\),\s*"1"\)/,
    'Unmanaged active UCI server sections must not be reported as managed DNS inputs.');
  assert.match(managedScan, /servers\s*>=\s*MAX_DNS_UPSTREAMS/);
  assert.match(managedScan, /"upstreams"/);
  assert.match(get, /json_object_array_add/);
  assert.match(prepare, /"upstreams"/);
  assert.match(prepare, /MAX_DNS_UPSTREAMS/);
  assert.match(prepare, /json_object_array_length\(upstreams\)\s*>\s*MAX_DNS_UPSTREAMS/);
  assert.match(prepare, /if\s*\(!\*address\)/, 'Blank slots must be omitted by the frontend, never stored as empty UCI upstreams.');
  assert.match(prepare, /if\s*\(enabled\s*&&\s*!\s*upstream_count\)/,
    'The backend must require a primary upstream when custom DNS is enabled.');
  assert.match(prepare, /dns_unicast/);
  assert.match(prepare, /dns_https_endpoint/);
  assert.match(prepare, /strcasecmp/);
  assert.match(prepare, /smartdns_add_server/);
  assert.match(addServer, /"r3g_managed",\s*"1"/);
  assert.match(addServer, /"ip"/);
  assert.match(addServer, /"type"/);
});

test('HTML keeps endpoint fields on one DNS form and does not wire per-upstream saves', () => {
  const form = /<form id="dns-form"[\s\S]*?<\/form>/.exec(html)?.[0];
  assert(form, 'DNS endpoints must remain in the one direct-save DNS form.');
  for (const id of ['dns-primary', 'dns-secondary', 'dns-upstream-3', 'dns-upstream-4']) {
    assert.match(form, new RegExp(`id="${id}"`), `DNS form is missing endpoint input ${id}.`);
  }
  assert.equal((form.match(/type="submit"/g) || []).length, 1,
    'Upstream slots must not each introduce an independent submit action.');
  assert.match(form, /id="dns-mode"/);
});
