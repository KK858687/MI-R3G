// SPDX-License-Identifier: GPL-2.0-only
// Source contracts and extracted production helpers, with isolated DOM/transport
// doubles. These are not browser computed-style, CGI, service or hardware tests.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const app = fs.readFileSync(new URL('../package/r3g-ui/files/www/assets/app.js', import.meta.url), 'utf8');
const css = fs.readFileSync(new URL('../package/r3g-ui/files/www/assets/app.css', import.meta.url), 'utf8');
const html = fs.readFileSync(new URL('../package/r3g-ui/files/www/index.html', import.meta.url), 'utf8');
const copy = value => JSON.parse(JSON.stringify(value));

function productionFunction(name) {
  const match = new RegExp(`^  (?:async )?function ${name}\\(`, 'm').exec(app);
  assert(match, `Missing production function ${name}.`);
  const lineEnd = app.indexOf('\n', match.index);
  const firstLine = app.slice(match.index, lineEnd).trimEnd();
  if (firstLine.endsWith('}')) return firstLine.trimStart();
  const end = app.indexOf('\n  }', lineEnd);
  assert(end !== -1, `Missing top-level closing brace for ${name}.`);
  return app.slice(match.index, end + 4).trimStart();
}

// Only the DOM operations used by the extracted row builders are modeled.
class Node {
  constructor(tag) {
    this.tagName = tag;
    this.children = [];
    this.attributes = new Map();
    this.listeners = new Map();
    this.className = '';
    this.dataset = {};
    this.value = '';
    this.text = '';
    this.disabled = false;
    this.classList = {
      contains: name => this.className.split(/\s+/).includes(name),
      toggle: (name, enabled) => {
        const names = new Set(this.className.split(/\s+/).filter(Boolean));
        if (enabled ?? !names.has(name)) names.add(name); else names.delete(name);
        this.className = [...names].join(' ');
      }
    };
  }
  get textContent() { return this.text + this.children.map(node => node.textContent).join(''); }
  set textContent(value) { this.replaceChildren(); this.text = String(value); }
  get options() { return this.children.filter(node => node.tagName === 'option'); }
  append(...nodes) {
    for (const node of nodes) {
      node.remove();
      node.parent = this;
      this.children.push(node);
    }
  }
  replaceChildren(...nodes) {
    this.children.forEach(node => { node.parent = null; });
    this.children = [];
    this.text = '';
    this.append(...nodes);
  }
  remove() {
    if (this.parent) this.parent.children = this.parent.children.filter(node => node !== this);
    this.parent = null;
  }
  setAttribute(name, value) { this.attributes.set(name, String(value)); }
  getAttribute(name) { return this.attributes.get(name) ?? null; }
  addEventListener(name, callback) {
    this.listeners.set(name, [...(this.listeners.get(name) || []), callback]);
  }
  async emit(type, properties = {}) {
    const event = { target: this, defaultPrevented: false,
      preventDefault() { this.defaultPrevented = true; }, ...properties };
    if (!this.disabled) for (const listener of this.listeners.get(type) || []) await listener(event);
    return event;
  }
  click() { return this.emit('click'); }
  // Native button defaults are modeled explicitly, not claimed as browser proof.
  async activateKey(key) {
    const down = await this.emit('keydown', { key });
    if (key === 'Enter' && !down.defaultPrevented) await this.click();
    const up = await this.emit('keyup', { key });
    if (key === ' ' && !down.defaultPrevented && !up.defaultPrevented) await this.click();
  }
  querySelectorAll(selector) {
    const choices = selector.split(',').map(value => value.trim());
    const found = [];
    const visit = parent => parent.children.forEach(node => {
      if (choices.some(choice => choice.startsWith('.')
        ? node.classList.contains(choice.slice(1)) : node.tagName === choice)) found.push(node);
      visit(node);
    });
    visit(this);
    return found;
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  focus() {}
}

function harness({ view = 'static-routes', result = { applied: true }, error = null } = {}) {
  const nodes = new Map();
  const $ = id => {
    if (!nodes.has(id)) nodes.set(id, new Node('div'));
    return nodes.get(id);
  };
  const state = {
    session: { authenticated: true }, epoch: 4, viewEpoch: 7, view,
    ready: new Set([view]), dirty: new Set(), config: {}, writing: false,
    pending: null, pendingUnknown: false, pendingPromise: null, dialogOpen: false,
    routeRows: [], routeCounter: 0, routeInterfaces: [['wan', 'WAN'], ['lan', 'LAN 1']],
    routeEditorBody: new Node('tbody'), leaseRows: [], dhcpServerRows: [],
    dhcpServerCounter: 0, dhcpInterfaces: [['lan', 'LAN 1']], blacklistRows: { ipv4: [], ipv6: [] },
    dnsRows: [], ddnsRows: [], ddnsProviders: [], ddnsDraft: [], ddnsEditor: null
  };
  const calls = { posts: [], reloads: [], dialogs: [], dirty: [], flashes: [] };
  let resolveDialog;
  const context = {
    state, $, document: {
      createElement: tag => new Node(tag),
      createTextNode: text => { const node = new Node('#text'); node.textContent = text; return node; }
    },
    str: value => value === null || value === undefined ? '' : String(value),
    clone: copy, bytesOf: value => Buffer.byteLength(value, 'utf8'), MAX_BODY: 16384,
    MAX_DDNS_SERVICES: 8,
    modeText: device => device, secureTransport: () => true, online: () => true,
    all: (selector, root) => root.querySelectorAll(selector),
    DDNS_PROVIDERS: [['cloudflare', 'Cloudflare'], ['3322', '3322'], ['oray', '花生壳'],
      ['dnspod', 'DNSPod'], ['aliyun', '阿里云'], ['custom', '自定义']],
    fail: (condition, message) => { if (!condition) throw new Error(message); },
    validConfig: () => true,
    validDnsDomain: value => typeof value === 'string' && value.length > 0 &&
      value.length <= 253 && value.split('.').every(label => label.length > 0 &&
        label.length <= 63 && !label.startsWith('-') && !label.endsWith('-') &&
        /^[A-Za-z0-9-]+$/.test(label)),
    ApiError: class extends Error {
      constructor(code, message) { super(message); this.code = code; }
    },
    api: async (action, options) => {
      assert.equal(options.method, 'POST');
      calls.posts.push({ action, ...copy(options) });
      if (error) throw error;
      return copy(result);
    },
    askConfirm: options => {
      calls.dialogs.push(options);
      state.dialogOpen = true;
      return new Promise(resolve => { resolveDialog = resolve; });
    },
    syncWriteAccess() {}, updateDirty: key => calls.dirty.push(key), scheduleStatus() {}, updateConnection() {},
    loadConfiguration: async key => { calls.reloads.push(key); },
    flash: (...values) => calls.flashes.push(values),
    describeError: error => error.message,
    handleError: error => calls.flashes.push([error.message, 'error']),
    updateEmptyRoutes() {}, updateEmptyLeases() {}, updateEmptyBlacklist() {},
    updateBlacklistDisplayNames() {}, updateDhcpServerTabs() {}, setDhcpServerTab() {},
    blacklistDeviceName: () => 'actual-client',
    emptyRow: (body, span, text) => {
      body.replaceChildren();
      const row = new Node('tr'); const cell = new Node('td');
      cell.colSpan = span; cell.textContent = text; row.append(cell); body.append(row);
    },
    renderDdnsEditor() {}, renderDdns() {}
  };
  const names = ['element', 'cell', 'makeStatusToggle', 'setStatusToggle', 'makeInput', 'makeCheck',
    'addFormRow', 'option', 'makeSelect', 'selectValue', 'configAction', 'writeBlocked', 'markDirty',
    'requireApplied', 'commitImmediateToggle', 'confirmDynamicDelete', 'appendRoute', 'toggleStaticRouteStatus',
    'validDdnsFqdn', 'ddnsDomainHost', 'ddnsPayload', 'toggleDdnsStatus',
    'appendLease', 'appendDhcpServer', 'appendBlacklistRow', 'appendDnsRule', 'appendDdnsRow'];
  vm.runInNewContext(names.map(productionFunction).join('\n') +
    `\nglobalThis.extracted = { ${names.join(', ')} };`, context, { timeout: 1000 });
  return { $, state, calls, f: context.extracted,
    confirm(value) { assert(resolveDialog, 'A confirmation must be requested first.'); state.dialogOpen = false; resolveDialog(value); },
    async drain() { for (let i = 0; i < 8; i++) await Promise.resolve(); }
  };
}

function dhcpFixture() {
  return {
    start: 50, limit: 80, leasetime: '12h', disabled: false,
    servers: [
      { id: 'lan', interface: 'lan', ipaddr: '192.168.8.1', netmask: '255.255.255.0',
        gateway: '192.168.8.1', dns: ['9.9.9.9'], start: 50, limit: 80, leasetime: '12h', disabled: false },
      { id: 'lan2', interface: 'r3g_lan2', ipaddr: '192.168.9.1', netmask: '255.255.255.0',
        gateway: '', dns: ['2606:4700:4700::1111'], start: 20, limit: 50, leasetime: '6h', disabled: true }
    ],
    leases: [
      { id: 'host_a', name: 'device-a', mac: '02:00:00:00:00:11', ip: '192.168.8.11', dns: ['1.1.1.1'], disabled: false },
      { id: 'host_b', name: 'device-b', mac: '02:00:00:00:00:12', ip: '192.168.8.12', dns: [], disabled: true }
    ],
    blacklist: {
      ipv4: [{ mac: '02:00:00:00:01:11', disabled: false }, { mac: '02:00:00:00:01:12', disabled: true }],
      ipv6: [{ mac: '02:00:00:00:02:11', disabled: false }, { mac: '02:00:00:00:02:12', disabled: true }]
    }
  };
}
function routeFixture() {
  return {
    ipv4: [], ipv6: [],
    routes: [
      { id: 'route_a', family: 'ipv4', target: '198.51.100.0', mask: '255.255.255.0',
        gateway: '192.0.2.1', metric: 2, interface: 'wan', enabled: true },
      { id: 'route_b', family: 'ipv6', target: '2001:db8:1::', mask: '64',
        gateway: 'fe80::1', metric: 7, interface: 'lan', enabled: false }
    ]
  };
}
const ddnsEntry = () => ({
  id: 'ddns_a', name: 'home', provider: 'custom', domain: 'home.example.org',
  ip_source: 'network', interface: 'wan', ip_network: 'wan', use_ipv6: false, enabled: false,
  lookup_host: 'home.example.org', mac: '', last_result: 'unknown', last_update: null,
  credentials_set: true, username_set: true, password_set: true, token_set: false, update_url_set: true
});
const ddnsConfig = () => ({
  available: true, max_services: 8, reason: '',
  providers: [
    { id: 'cloudflare', label: 'Cloudflare', service: 'cloudflare.com-v4', available: false, ipv6: true, reason: 'unavailable' },
    { id: '3322', label: '3322', service: '3322.org', available: false, ipv6: false, reason: 'unavailable' },
    { id: 'oray', label: '花生壳', service: 'oray.com', available: false, ipv6: false, reason: 'unavailable' },
    { id: 'dnspod', label: 'DNSPod', service: 'dnspod.cn', available: false, ipv6: true, reason: 'unavailable' },
    { id: 'aliyun', label: '阿里云', service: '', available: false, ipv6: false, reason: 'unavailable' },
    { id: 'custom', label: '自定义', service: '', available: true, ipv6: true, reason: '' }
  ],
  interfaces: ['wan', 'wan6'], services: [ddnsEntry()]
});
const deleteRenderers = [
  ['route', 'appendRoute', 'static-routes', h => h.f.appendRoute(routeFixture().routes[0], true), 'routeRows'],
  ['lease', 'appendLease', 'dhcp-static', h => h.f.appendLease(dhcpFixture().leases[0]), 'leaseRows'],
  ['DHCP service', 'appendDhcpServer', 'dhcp', h => h.f.appendDhcpServer(dhcpFixture().servers[0]), 'dhcpServerRows'],
  ['IPv4 blacklist', 'appendBlacklistRow', 'dhcp-blacklist', h => h.f.appendBlacklistRow('ipv4', dhcpFixture().blacklist.ipv4[0]), 'ipv4'],
  ['IPv6 blacklist', 'appendBlacklistRow', 'dhcp-blacklist', h => h.f.appendBlacklistRow('ipv6', dhcpFixture().blacklist.ipv6[0]), 'ipv6'],
  ['DNS rule', 'appendDnsRule', 'dns', h => h.f.appendDnsRule({ domain: 'example.org', mode: 'forward', target: 'default' }), 'dnsRows'],
  ['DDNS service', 'appendDdnsRow', 'ddns', h => h.f.appendDdnsRow(ddnsEntry()), 'ddnsRows']
];
const countRows = (h, key) => ['ipv4', 'ipv6'].includes(key) ? h.state.blacklistRows[key].length : h.state[key].length;

test('status controls are native non-submit buttons with truthful state text, class and ARIA', () => {
  const h = harness();
  const button = h.f.makeStatusToggle(true, '静态路由状态');
  assert.equal(button.tagName, 'button');
  assert.equal(button.type, 'button');
  assert.equal(button.getAttribute('role'), 'button');
  assert.equal(button.tabIndex, 0);
  assert.equal(button.getAttribute('aria-label'), '静态路由状态');
  for (const enabled of [true, false, true]) {
    h.f.setStatusToggle(button, enabled);
    assert.equal(button.textContent, enabled ? '启用' : '停用');
    assert.equal(button.value, enabled ? 'enabled' : 'disabled');
    assert.equal(button.getAttribute('aria-pressed'), String(enabled));
    assert.equal(button.classList.contains('table-status-toggle'), true);
    assert.equal(button.classList.contains('is-disabled'), !enabled);
    assert.equal(button.disabled, false, 'A disabled rule must still have an operable enable button.');
  }
});

test('status and destructive text controls share geometry while retaining default, blue and red colors', () => {
  const rules = [...css.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/([^{}]+)\{([^{}]*)\}/g)]
    .map(([, selector, body]) => ({ selectors: selector.split(',').map(value => value.trim()), body }));
  const shared = rules.find(rule => rule.selectors.includes('.table-status-toggle') &&
    rule.selectors.includes('.table-delete-toggle'));
  assert(shared, 'Status and delete classes must share the same text-button geometry rule.');
  assert.match(shared.body, /(?:^|;)\s*border\s*:\s*(?:0|1px solid transparent)(?:\s|;|$)/);
  assert.match(shared.body, /(?:^|;)\s*background\s*:\s*(?:none|transparent)(?:\s|;|$)/);
  assert.match(shared.body, /(?:^|;)\s*padding\s*:/);
  assert(rules.some(rule => rule.selectors.includes('.table-status-toggle') &&
    /color\s*:\s*(?:var\(--ink\)|inherit)/.test(rule.body)), 'Enabled text retains the normal text color.');
  assert(rules.some(rule => rule.selectors.includes('.table-status-toggle.is-disabled') &&
    /color\s*:\s*var\(--blue\)/.test(rule.body)), 'Disabled rule text must be blue.');
  assert(rules.some(rule => rule.selectors.includes('.table-delete-toggle') &&
    /color\s*:\s*var\(--red\)/.test(rule.body)), 'Destructive text must remain red.');
});

for (const [label, name, view, render, rows] of deleteRenderers) {
  test(`${label} delete control shares the destructive text class and cancels without a write or dirty change`, async () => {
    const h = harness({ view });
    const entry = render(h);
    const container = entry.panel || entry.row || entry.tr;
    const buttons = container.querySelectorAll('button').filter(button => /^(?:删除|删除服务)$/.test(button.textContent));
    assert.equal(buttons.length, 1, `${name} must render exactly one delete control.`);
    const remove = buttons[0];
    assert.equal(remove.type, 'button');
    assert(remove.classList.contains('table-delete-toggle'), `${name} must use the shared delete/status styling.`);
    const clicking = remove.click();
    assert.equal(h.calls.dialogs.length, 1);
    assert.equal(h.calls.dialogs[0].danger, true);
    assert.match(h.calls.dialogs[0].description, /不会立即发送设备请求/);
    assert.equal(countRows(h, rows), 1, 'The row remains while confirmation is open.');
    assert.equal(h.calls.posts.length, 0);
    assert.equal(h.state.dirty.size, 0);
    h.confirm(false);
    await clicking; await h.drain();
    assert.equal(countRows(h, rows), 1);
    assert.equal(h.calls.posts.length, 0);
    assert.equal(h.state.dirty.size, 0);
  });
}

test('every production 删除/删除服务 row builder retains the common confirmation gate', () => {
  const literals = [...app.matchAll(/element\('button',\s*'[^']*',\s*'(删除|删除服务)'\)/g)];
  assert.equal(literals.length, 6, 'Review new destructive renderers instead of silently leaving them untested.');
  for (const name of new Set(deleteRenderers.map(([, name]) => name))) {
    const source = productionFunction(name);
    assert.match(source, /confirmDynamicDelete\(/, `${name} must keep the confirmation helper.`);
  }
  const helper = productionFunction('confirmDynamicDelete');
  assert(helper.indexOf('await askConfirm(') < helper.indexOf('remove();'));
  assert.match(helper, /!confirmed/);
  assert.doesNotMatch(helper, /\b(?:api|commitImmediateToggle|saveConfiguration|setPending)\s*\(/,
    'Delete confirmation only edits the draft; it never writes or creates pending state.');
});

test('confirmed deletion changes only the draft and rejects stale or blocked confirmations', async () => {
  for (const changed of ['none', 'epoch', 'viewEpoch', 'view', 'ready', 'current', 'writing']) {
    const h = harness({ view: 'dns' });
    let removed = 0;
    let current = true;
    const deleting = h.f.confirmDynamicDelete({
      key: 'dns', view: 'dns', scope: 'DNS 域名规则', epoch: h.state.epoch, viewEpoch: h.state.viewEpoch,
      current: () => current, remove: () => { removed++; }
    });
    assert.equal(removed, 0);
    if (changed === 'epoch') h.state.epoch++;
    if (changed === 'viewEpoch') h.state.viewEpoch++;
    if (changed === 'view') h.state.view = 'system';
    if (changed === 'ready') h.state.ready.delete('dns');
    if (changed === 'current') current = false;
    if (changed === 'writing') h.state.writing = true;
    h.confirm(true);
    assert.equal(await deleting, changed === 'none', changed);
    assert.equal(removed, changed === 'none' ? 1 : 0, changed);
    assert.equal(h.state.dirty.has('dns'), changed === 'none', changed);
    assert.equal(h.calls.posts.length, 0, changed);
    assert.equal(h.state.pending, null, changed);
  }
});

for (const kind of ['route', 'lease', 'ipv4', 'ipv6']) {
  for (const enabled of [true, false]) {
    test(`${kind} ${enabled ? 'disable' : 'enable'} posts one full baseline payload, not unsaved edits`, async () => {
      const view = kind === 'route' ? 'static-routes' : kind === 'lease' ? 'dhcp-static' : 'dhcp-blacklist';
      const h = harness({ view });
      const baseline = kind === 'route' ? routeFixture() : dhcpFixture();
      const saved = kind === 'route' ? baseline.routes[0] :
        kind === 'lease' ? baseline.leases[0] : baseline.blacklist[kind][0];
      if (kind === 'route') saved.enabled = enabled; else saved.disabled = !enabled;
      h.state.config[view] = copy(baseline);
      const expected = kind === 'route' ? { routes: copy(baseline.routes) } : copy(baseline);
      if (kind === 'route') expected.routes[0].enabled = !enabled;
      else if (kind === 'lease') expected.leases[0].disabled = enabled;
      else expected.blacklist[kind][0].disabled = enabled;
      const row = kind === 'route' ? h.f.appendRoute(saved, true) :
        kind === 'lease' ? h.f.appendLease(saved) : h.f.appendBlacklistRow(kind, saved);
      if (kind === 'route') {
        row.target.value = '203.0.113.0'; row.metric.value = '200'; row.family.value = 'ipv6';
      } else if (kind === 'lease') {
        row.name.value = 'unsaved-name'; row.dns.value = '8.8.8.8';
      }
      await row.enabled.click(); await h.drain();
      assert.equal(h.calls.posts.length, 1);
      assert.equal(h.calls.posts[0].action, kind === 'route' ? 'routes' : 'dhcp');
      assert.deepEqual(h.calls.posts[0].body, expected);
      assert.deepEqual(h.state.config[view], baseline, 'Building the POST must not mutate the loaded baseline.');
      assert.deepEqual(h.calls.reloads, [view]);
      assert.equal(h.state.dirty.has(view), false);
      assert.equal(h.calls.dialogs.length, 0);
      assert.equal(h.state.dialogOpen, false);
      assert.equal(h.state.pending, null);
      assert.equal(h.state.writing, false);
    });
  }
}

test('DDNS status text is an immediate full services POST based on the saved baseline', async () => {
  const h = harness({ view: 'ddns' });
  const baseline = ddnsConfig();
  h.state.config.ddns = copy(baseline);
  h.state.ddnsProviders = copy(baseline.providers);
  const row = h.f.appendDdnsRow(copy(baseline.services[0]));
  row.service.name = 'unsaved-editor-name';
  const expected = {
    services: [{
      id: 'ddns_a', name: 'home', provider: 'custom', domain: 'home.example.org',
      lookup_host: 'home.example.org', ip_source: 'network', interface: 'wan',
      ip_network: 'wan', use_ipv6: false, enabled: true
    }]
  };
  const original = copy(h.state.config.ddns);
  assert.deepEqual([baseline.services[0].ip_source, baseline.services[0].interface,
     baseline.services[0].ip_network, baseline.services[0].use_ipv6, baseline.interfaces,
    baseline.providers.find(item => item.id === baseline.services[0].provider).available],
  ['network', 'wan', 'wan', false, ['wan', 'wan6'], true]);
  assert.doesNotThrow(() => h.f.ddnsPayload(copy(baseline.services), null));
  await row.toggle.click();
  await h.drain();
  assert.equal(h.calls.posts.length, 1, JSON.stringify(h.calls.flashes));
  assert.equal(h.calls.posts[0].action, 'ddns');
    assert.deepEqual(h.calls.posts[0].body, expected);
  assert.deepEqual(h.state.config.ddns, original, 'Immediate status writes must not mutate the loaded baseline.');
  assert.deepEqual(h.calls.reloads, ['ddns']);
  assert.equal(h.state.dirty.has('ddns'), false);
  assert.equal(h.calls.dialogs.length, 0);
  assert.equal(h.state.pending, null);
  assert.equal(h.state.writing, false);
});

test('DDNS immediate status rejects new, duplicate, unavailable and stale rows without POST', async () => {
  const h = harness({ view: 'ddns' });
  const baseline = ddnsConfig();
  h.state.config.ddns = copy(baseline);
  const cases = [
    { label: 'new', row: { service: { ...ddnsEntry(), id: '' } } },
    { label: 'missing', row: { service: { ...ddnsEntry(), id: 'not-saved' } } },
    { label: 'duplicate', row: { service: copy(baseline.services[0]) }, mutate: () => {
      h.state.config.ddns.services.push(copy(baseline.services[0]));
    }},
    { label: 'unavailable', row: { service: copy(baseline.services[0]) }, mutate: () => {
      h.state.config.ddns.services[0].provider = '3322';
    }},
    { label: 'not-in-view', row: { service: copy(baseline.services[0]) }, mutate: () => { h.state.view = 'network'; }},
    { label: 'not-current-row', row: { service: copy(baseline.services[0]) }, mutate: () => { h.state.ddnsRows = []; }}
  ];
  for (const item of cases) {
    h.state.view = 'ddns'; h.state.ready.add('ddns'); h.state.config.ddns = copy(baseline);
    h.state.ddnsRows = [item.row]; item.mutate?.();
    await h.f.toggleDdnsStatus(item.row); await h.drain();
    assert.equal(h.calls.posts.length, 0, item.label);
    assert.equal(h.calls.reloads.length, 0, item.label);
    assert.equal(h.calls.dialogs.length, 0, item.label);
    h.state.config.ddns = copy(baseline);
  }
});

for (const key of ['Enter', ' ']) {
  test(`native status button ${JSON.stringify(key)} activation sends only one POST`, async () => {
    const h = harness();
    h.state.config['static-routes'] = routeFixture();
    const row = h.f.appendRoute(routeFixture().routes[0], true);
    await row.enabled.activateKey(key); await h.drain();
    assert.equal(row.enabled.tagName, 'button', 'The modeled native default requires an actual button.');
    assert.equal(row.enabled.type, 'button', 'Keyboard activation must not submit the enclosing form.');
    assert.equal(h.calls.posts.length, 1);
    assert.equal(h.calls.dialogs.length, 0);
    assert.equal(h.state.pending, null);
  });
}

test('unsaved or ambiguous routes and changed DHCP identities cannot trigger an immediate write', async () => {
  for (const kind of ['new-route', 'duplicate-route', 'new-lease', 'changed-lease-mac', 'changed-lease-ip', 'changed-blacklist-mac']) {
    const view = kind.includes('route') ? 'static-routes' : kind.includes('lease') ? 'dhcp-static' : 'dhcp-blacklist';
    const h = harness({ view });
    const base = kind.includes('route') ? routeFixture() : dhcpFixture();
    h.state.config[view] = base;
    let row;
    if (kind.includes('route')) {
      row = h.f.appendRoute({ ...base.routes[0], id: kind === 'new-route' ? '' : base.routes[0].id }, true);
      if (kind === 'duplicate-route') base.routes.push(copy(base.routes[0]));
    } else if (kind.includes('lease')) {
      row = h.f.appendLease({ ...base.leases[0], id: kind === 'new-lease' ? '' : base.leases[0].id });
      if (kind.endsWith('mac')) row.mac.value = '02:00:00:00:00:99';
      if (kind.endsWith('ip')) row.ip.value = '192.168.8.99';
    } else {
      row = h.f.appendBlacklistRow('ipv4', base.blacklist.ipv4[0]);
      row.mac.value = '02:00:00:00:00:99';
    }
    await row.enabled.click(); await h.drain();
    assert.equal(h.calls.posts.length, 0, kind);
    assert.equal(h.calls.reloads.length, 0, kind);
    assert.equal(h.calls.dialogs.length, 0, kind);
  }
});

test('immediate toggles fail closed on unknown, legacy-pending and failed writes without retrying', async () => {
  for (const result of [{}, { applied: false }, { pending: true, applied: true }, null]) {
    const h = harness({ result });
    assert.equal(await h.f.commitImmediateToggle('static-routes', { routes: [] }, 'saved'), false);
    assert.equal(h.calls.posts.length, 1);
    assert.equal(h.calls.reloads.length, 0);
    assert.equal(h.state.dirty.has('static-routes'), false);
    assert.equal(h.state.ready.has('static-routes'), false);
    assert.equal(h.state.pending, null);
    assert.equal(h.state.writing, false);
  }
  for (const code of ['TIMEOUT', 'NETWORK_ERROR', 'INVALID_RESPONSE', 'HTTP_409']) {
    const h = harness({ error: Object.assign(new Error('test transport failure'), { code }) });
    assert.equal(await h.f.commitImmediateToggle('static-routes', { routes: [] }, 'saved'), false);
    assert.equal(h.calls.posts.length, 1, code);
    assert.equal(h.calls.reloads.length, 0, code);
    assert.equal(h.state.pending, null, code);
  }
});

test('blocked, unread, wrong-view and oversized toggles do not send requests', async () => {
  for (const blocked of ['writing', 'dialog', 'session', 'unread', 'wrong-view', 'dirty', 'oversized']) {
    const h = harness();
    if (blocked === 'writing') h.state.writing = true;
    if (blocked === 'dialog') h.state.dialogOpen = true;
    if (blocked === 'session') h.state.session = null;
    if (blocked === 'unread') h.state.ready.clear();
    if (blocked === 'wrong-view') h.state.view = 'system';
    if (blocked === 'dirty') h.state.dirty.add('static-routes');
    const payload = blocked === 'oversized' ? { routes: ['x'.repeat(16385)] } : { routes: [] };
    assert.equal(await h.f.commitImmediateToggle('static-routes', payload, 'saved'), false, blocked);
    assert.equal(h.calls.posts.length, 0, blocked);
    assert.equal(h.calls.reloads.length, 0, blocked);
  }
});

test('blacklist static and rebuilt headers agree with the MAC-before-device-name row order', () => {
  for (const family of ['ipv4', 'ipv6']) {
    const table = [...html.matchAll(/<table\b[^>]*>[\s\S]*?<\/table>/g)]
      .map(match => match[0]).find(table => table.includes(`id="blacklist-${family}-body"`));
    assert(table, `Missing ${family} blacklist table.`);
    assert.deepEqual([...table.matchAll(/<th\b[^>]*>([^<]+)<\/th>/g)].map(match => match[1]),
      ['状态', '客户端 MAC 地址', '设备名称', '操作']);
    const h = harness({ view: 'dhcp-blacklist' });
    const row = h.f.appendBlacklistRow(family, dhcpFixture().blacklist[family][0]);
    assert.equal(row.row.children[0].children[0], row.enabled);
    assert.equal(row.row.children[1].children[0], row.mac);
    assert.equal(row.row.children[2], row.name);
    assert.equal(row.name.textContent, 'actual-client');
  }
  assert.match(productionFunction('renderDhcpBlacklist'),
    /replaceTableHeader\(table,\s*\['状态',\s*'客户端 MAC 地址',\s*'设备名称',\s*'操作'\]\)/);
});

test('non-status protocol, address-family, DHCP interface and DNS mode controls remain selects', () => {
  const h = harness();
  const route = h.f.appendRoute(routeFixture().routes[0], true);
  assert.equal(route.family.tagName, 'select');
  assert.equal(route.interface.tagName, 'select');
  const server = h.f.appendDhcpServer(dhcpFixture().servers[0]);
  assert.equal(server.interface.tagName, 'select');
  const rule = h.f.appendDnsRule({ domain: 'example.org', mode: 'forward', target: 'default' });
  assert.equal(rule.mode.tagName, 'select');
  for (const id of ['wan-proto', 'wan6-mode', 'lan6-mode', 'dns-mode']) {
    // IPv6 controls use ipv6-* IDs in the deployed markup.
    const actual = id === 'wan6-mode' ? 'ipv6-wan-mode' : id === 'lan6-mode' ? 'ipv6-lan-mode' : id;
    assert.match(html, new RegExp(`<select\\b[^>]*id="${actual}"`), actual);
  }
});
