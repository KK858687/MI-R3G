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
  // Multiline destructured parameters can contain a line beginning "  }) {";
  // start searching for the function body's close only after its ") {".
  const bodyMarker = /\)\s*\{\s*$/.test(firstLine) ? lineEnd : app.indexOf(') {', lineEnd);
  assert(bodyMarker !== -1, `Missing function body start for ${name}.`);
  const bodyStart = /\)\s*\{\s*$/.test(firstLine) ? bodyMarker : bodyMarker + 3;
  const end = app.indexOf('\n  }', bodyStart);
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
    dnsRows: [], ddnsRows: [], ddnsProviders: [], ddnsDraft: [], ddnsEditor: null,
    arpRows: [], arpEditing: null, dnsOverrides: [], natRows: []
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
    optionalId: id => $(id),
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
    arpBody: () => $('arp-bindings-body'), updateArpCount() {}, clearArpEditor() { state.arpEditing = null; },
    updateBlacklistDisplayNames() {}, updateDhcpServerTabs() {}, setDhcpServerTab() {},
    blacklistDeviceName: () => 'actual-client',
    emptyRow: (body, span, text) => {
      body.replaceChildren();
      const row = new Node('tr'); const cell = new Node('td');
      cell.colSpan = span; cell.textContent = text; row.append(cell); body.append(row);
    },
    renderDdnsEditor() {}, renderDdns() {}, syncDdnsControls() {},
    renderDdnsTable: () => { state.ddnsRows = []; }
  };
  const names = ['element', 'cell', 'makeStatusToggle', 'setStatusToggle', 'makeInput', 'makeCheck',
    'addFormRow', 'option', 'makeSelect', 'selectValue', 'configAction', 'writeBlocked', 'markDirty',
    'requireApplied', 'commitImmediateToggle', 'confirmDynamicDelete', 'confirmImmediateDelete',
    'appendRoute', 'toggleStaticRouteStatus',
    'validDdnsFqdn', 'ddnsDomainHost', 'ddnsPayload', 'toggleDdnsStatus',
    'appendLease', 'appendDhcpServer', 'appendBlacklistRow', 'appendDnsRule', 'appendDnsOverride',
    'dnsPayloadFromBaseline', 'appendDdnsRow', 'appendNatRule',
    'arpInterfaceLabel', 'appendArpRow', 'updateArpRow', 'removeArpRow'];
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
const arpEntry = () => ({
  id: 'arp_a', name: 'device-a', ip: '192.168.8.11', mac: '02:00:00:00:00:11',
  interface: 'lan', mode: 'normal', enabled: true
});
const dnsFixture = () => ({
  enabled: true, primary: '1.1.1.1', secondary: '9.9.9.9', block_aaaa: true,
  mode: 'multi', force_proxy: false, serve_expired: true, upstream_port: 6053, cache_size: 4096,
  rules: [
    { domain: 'example.org', mode: 'forward', target: 'default' },
    { domain: 'keep.example.org', mode: 'proxy', target: 'primary' }
  ],
  overrides: [
    { domain: 'example.net', ip: '192.168.8.20' },
    { domain: 'keep.example.net', ip: '192.168.8.21' }
  ],
  upstreams: ['1.1.1.1', '9.9.9.9', '8.8.8.8', '8.8.4.4']
});
const natFixture = () => ({
  rules: [
    { id: 'nat_a', name: 'web', enabled: true, protocol: 'tcp', src_port: '8080',
      dest_ip: '192.168.8.20', dest_port: '80', reflection: false },
    { id: 'nat_b', name: 'ssh', enabled: false, protocol: 'tcp', src_port: '2222',
      dest_ip: '192.168.8.21', dest_port: '22', reflection: true }
  ],
  dmz: { enabled: true, host: '192.168.8.99' }
});
const arpFixture = () => ({
  mode: 'normal',
  entries: [
    arpEntry(),
    { id: 'arp_b', name: 'device-b', ip: '192.168.8.12', mac: '02:00:00:00:00:12',
      interface: 'lan', mode: 'unique', enabled: false }
  ]
});
const extraDdnsEntry = () => ({
  id: 'ddns_b', name: 'backup', provider: 'custom', domain: 'backup.example.net',
  lookup_host: 'backup.example.net', ip_source: 'network', interface: 'wan',
  ip_network: 'wan', use_ipv6: false, enabled: false
});
const deleteRenderers = [
  {
    label: 'route', name: 'appendRoute', view: 'static-routes', configKey: 'static-routes',
    rows: 'routeRows', baseline: routeFixture,
    render: (h, base) => h.f.appendRoute(base.routes[0], true),
    expected: base => ({ routes: base.routes.filter(item => item.id !== 'route_a').map(item => ({ ...item })) })
  },
  {
    label: 'lease', name: 'appendLease', view: 'dhcp-static', configKey: 'dhcp-static',
    rows: 'leaseRows', baseline: dhcpFixture,
    render: (h, base) => h.f.appendLease(base.leases[0]),
    expected: base => ({ ...copy(base), leases: base.leases.filter(item => item.id !== 'host_a') })
  },
  {
    label: 'DHCP service', name: 'appendDhcpServer', view: 'dhcp', configKey: 'dhcp',
    rows: 'dhcpServerRows', baseline: dhcpFixture,
    render: (h, base) => h.f.appendDhcpServer(base.servers[0]),
    expected: base => ({ ...copy(base), servers: base.servers.filter(item => item.id !== 'lan') })
  },
  {
    label: 'IPv4 blacklist', name: 'appendBlacklistRow', view: 'dhcp-blacklist',
    configKey: 'dhcp-blacklist', rows: 'ipv4', baseline: dhcpFixture,
    render: (h, base) => h.f.appendBlacklistRow('ipv4', base.blacklist.ipv4[0]),
    expected: base => ({
      ...copy(base),
      blacklist: { ...copy(base.blacklist), ipv4: base.blacklist.ipv4.filter(item => item.mac !== '02:00:00:00:01:11') }
    })
  },
  {
    label: 'IPv6 blacklist', name: 'appendBlacklistRow', view: 'dhcp-blacklist',
    configKey: 'dhcp-blacklist', rows: 'ipv6', baseline: dhcpFixture,
    render: (h, base) => h.f.appendBlacklistRow('ipv6', base.blacklist.ipv6[0]),
    expected: base => ({
      ...copy(base),
      blacklist: { ...copy(base.blacklist), ipv6: base.blacklist.ipv6.filter(item => item.mac !== '02:00:00:00:02:11') }
    })
  },
  {
    label: 'DNS rule', name: 'appendDnsRule', view: 'dns', configKey: 'dns',
    rows: 'dnsRows', baseline: dnsFixture,
    render: (h, base) => h.f.appendDnsRule(base.rules[0]),
    expected: base => ({ ...copy(base), rules: base.rules.filter(item => item.domain !== 'example.org') })
  },
  {
    label: 'DNS override', name: 'appendDnsOverride', view: 'dns', configKey: 'dns',
    rows: 'dnsOverrides', baseline: dnsFixture,
    render: (h, base) => h.f.appendDnsOverride(base.overrides[0]),
    expected: base => ({ ...copy(base), overrides: base.overrides.filter(item => item.domain !== 'example.net') })
  },
  {
    label: 'DDNS service', name: 'appendDdnsRow', view: 'ddns', configKey: 'ddns',
    rows: 'ddnsRows', baseline: () => ({ ...ddnsConfig(), services: [ddnsEntry(), extraDdnsEntry()] }),
    render: (h, base) => {
      h.state.ddnsProviders = copy(base.providers);
      return h.f.appendDdnsRow(base.services[0]);
    },
    expected: base => ({ services: [{
      id: 'ddns_b', name: 'backup', provider: 'custom', domain: 'backup.example.net',
      lookup_host: 'backup.example.net', ip_source: 'network', interface: 'wan',
      ip_network: 'wan', use_ipv6: false, enabled: false
    }] })
  },
  {
    label: 'ARP binding', name: 'updateArpRow', handler: 'removeArpRow', view: 'arp',
    configKey: 'arp', rows: 'arpRows', baseline: arpFixture,
    render: (h, base) => h.f.appendArpRow(base.entries[0], true),
    expected: base => ({ entries: base.entries.filter(item => item.id !== 'arp_a') })
  },
  {
    label: 'NAT port mapping', name: 'appendNatRule', view: 'nat', configKey: 'nat',
    rows: 'natRows', baseline: natFixture,
    render: (h, base) => h.f.appendNatRule(base.rules[0]),
    expected: base => ({ rules: base.rules.filter(item => item.id !== 'nat_a'), dmz: copy(base.dmz) })
  }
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
  const shared = rules.find(rule => rule.selectors.includes('.table-action-button') &&
    rule.selectors.includes('.table-status-toggle') && rule.selectors.includes('.table-delete-toggle'));
  assert(shared, 'Action, status and delete controls must share the same bordered button geometry rule.');
  assert.match(shared.body, /(?:^|;)\s*border\s*:\s*1px solid #[0-9a-f]{6}(?:\s|;|$)/i,
    'Status/delete controls use the same visible bordered button treatment.');
  assert.match(shared.body, /(?:^|;)\s*background\s*:\s*linear-gradient\([^;]+\)(?:\s|;|$)/i);
  assert.match(shared.body, /(?:^|;)\s*padding\s*:/);
  assert(rules.some(rule => rule.selectors.includes('.table-status-toggle') &&
    /color\s*:\s*(?:var\(--ink\)|inherit)/.test(rule.body)), 'Enabled text retains the normal text color.');
  assert(rules.some(rule => rule.selectors.includes('.table-status-toggle.is-disabled') &&
    /color\s*:\s*var\(--blue\)/.test(rule.body)), 'Disabled rule text must be blue.');
  assert(rules.some(rule => rule.selectors.includes('.table-delete-toggle') &&
    /color\s*:\s*var\(--red\)/.test(rule.body)), 'Destructive text must remain red.');
});

for (const spec of deleteRenderers) {
  test(`${spec.label} persisted deletion confirms then posts only the saved baseline change`, async () => {
    const { label, name, handler = name, view, configKey, rows, baseline: makeBaseline, render, expected } = spec;
    const h = harness({ view });
    const baseline = makeBaseline();
    h.state.config[configKey] = copy(baseline);
    const entry = render(h, copy(baseline));
    if (label === 'route') entry.target.value = '203.0.113.99';
    if (label === 'lease') { entry.name.value = 'unsaved-name'; entry.netmask.value = '255.255.254.0'; }
    if (label === 'DHCP service') entry.ipaddr.value = '192.0.2.99';
    if (label === 'DNS rule') entry.domain.value = 'draft.example.org';
    if (label === 'DNS override') entry.ip.value = '192.0.2.40';
    if (label === 'DDNS service') entry.service.name = 'unsaved-name';
    if (label === 'ARP binding') entry.entry.name = 'unsaved-name';
    if (label === 'NAT port mapping') entry.name.value = 'unsaved-name';
    const original = copy(baseline);
    h.state.dirty.add(view);
    const container = entry.panel || entry.row || entry.tr;
    const buttons = container.querySelectorAll('button').filter(button =>
      /^(?:删除|删除服务)$/.test(button.textContent));
    assert.equal(buttons.length, 1, `${name} must render exactly one delete control.`);
    const remove = buttons[0];
    assert.equal(remove.type, 'button');
    assert(remove.classList.contains('table-delete-toggle'), `${name} must use the shared delete/status styling.`);
    const clicking = remove.click();
    assert.equal(h.calls.dialogs.length, 1);
    assert.equal(h.calls.dialogs[0].danger, true);
    assert.match(h.calls.dialogs[0].description, /确认后将立即提交这一项的删除/);
    assert.equal(countRows(h, rows), 1, 'The row remains while confirmation is open.');
    assert.equal(h.calls.posts.length, 0);
    assert.equal(h.state.dirty.has(view), true, 'Other unsaved form edits remain isolated while confirmation is open.');
    h.confirm(false);
    await clicking; await h.drain();
    assert.equal(countRows(h, rows), 1);
    assert.equal(h.calls.posts.length, 0);
    assert.equal(h.state.dirty.has(view), true, 'Cancelling must preserve the unrelated draft.');
    assert.deepEqual(h.state.config[configKey], original);

    const confirmedHarness = harness({ view });
    const confirmedBaseline = makeBaseline();
    confirmedHarness.state.config[configKey] = copy(confirmedBaseline);
    const confirmedEntry = render(confirmedHarness, copy(confirmedBaseline));
    if (label === 'route') confirmedEntry.target.value = '203.0.113.99';
    if (label === 'lease') { confirmedEntry.name.value = 'unsaved-name'; confirmedEntry.netmask.value = '255.255.254.0'; }
    if (label === 'DHCP service') confirmedEntry.ipaddr.value = '192.0.2.99';
    if (label === 'DNS rule') confirmedEntry.domain.value = 'draft.example.org';
    if (label === 'DNS override') confirmedEntry.ip.value = '192.0.2.40';
    if (label === 'DDNS service') confirmedEntry.service.name = 'unsaved-name';
    if (label === 'ARP binding') confirmedEntry.entry.name = 'unsaved-name';
    if (label === 'NAT port mapping') confirmedEntry.name.value = 'unsaved-name';
    const confirmedOriginal = copy(confirmedBaseline);
    confirmedHarness.state.dirty.add(view);
    const confirmedContainer = confirmedEntry.panel || confirmedEntry.row || confirmedEntry.tr;
    const confirmedRemove = confirmedContainer.querySelectorAll('button')
      .find(button => /^(?:删除|删除服务)$/.test(button.textContent));
    const confirming = confirmedRemove.click();
    assert.equal(confirmedHarness.calls.dialogs.length, 1);
    assert.equal(countRows(confirmedHarness, rows), 1);
    confirmedHarness.confirm(true);
    await confirming; await confirmedHarness.drain();
    assert.equal(confirmedHarness.calls.posts.length, 1, 'A confirmed persisted-row deletion must submit immediately.');
    assert.equal(confirmedHarness.calls.posts[0].action,
      view === 'static-routes' ? 'routes' :
        ['dhcp-static', 'dhcp-blacklist'].includes(view) ? 'dhcp' : view);
    assert.deepEqual(confirmedHarness.calls.posts[0].body, expected(confirmedBaseline),
      'The POST must be rebuilt from the saved baseline, excluding only the stable target.');
    assert.deepEqual(confirmedHarness.state.config[configKey], confirmedOriginal,
      'Preparing the target-only request must not mutate the loaded baseline.');
    assert.deepEqual(confirmedHarness.calls.reloads, [view],
      'The page must re-read authoritative configuration after the write.');
    assert.equal(confirmedHarness.state.dirty.has(view), false);
    assert.equal(countRows(confirmedHarness, rows), 1,
      'The stale rendered row is left for the authoritative reload to reconcile.');
    assert.equal(confirmedHarness.state.pending, null);
    assert.equal(confirmedHarness.state.writing, false);
    assert.equal(confirmedHarness.calls.dialogs.length, 1);
    assert.match(productionFunction(handler), /confirmImmediateDelete\(/,
      `${name} must use the shared immediate-delete confirmation path.`);
  });
}

test('all nine production persisted-row delete builders use the shared immediate confirmation gate', () => {
  const literals = [...app.matchAll(/element\('button',\s*'[^']*',\s*'(删除|删除服务)'\)/g)];
  assert.equal(literals.length, 9, 'Review new destructive renderers instead of silently leaving them untested.');
  const rendererNames = [...app.matchAll(/^  (?:async )?function (\w+)\(/gm)]
    .map(match => match[1]).filter(name =>
      /element\('button',\s*'[^']*',\s*'(?:删除|删除服务)'\)/.test(productionFunction(name)));
  assert.deepEqual(rendererNames.sort(), [...new Set(deleteRenderers.map(spec => spec.name))].sort(),
    'Every persisted-row delete builder, including DNS override, NAT and delegated ARP controls, needs behavioral coverage.');
  for (const { name, handler = name } of deleteRenderers) {
    assert.match(productionFunction(handler), /confirmImmediateDelete\(/,
      `${name} must use the common confirm-then-apply helper.`);
  }
  const helper = productionFunction('confirmImmediateDelete');
  assert(helper.indexOf('await askConfirm(') < helper.indexOf('commitImmediateToggle('));
  assert.match(helper, /!confirmed/);
  assert.match(helper, /current\(\)/);
  assert.match(helper, /baselineClean/);
  assert.doesNotMatch(helper, /confirmDynamicDelete\(/,
    'Persisted configuration deletion must not use the local-draft-only helper.');
});

test('Wi-Fi saved AP/pair removals apply by stable ID while unsaved removals stay local', () => {
  const savedAp = productionFunction('renderWifi');
  assert.match(savedAp, /confirmImmediateDelete\(/);
  assert.match(savedAp, /payload:\s*\{\s*remove_interfaces:\s*\[id\]\s*\}/,
    'A saved standalone AP removal must send only its stable interface ID.');
  assert.match(savedAp, /stable\.removable === true/);
  assert.match(savedAp, /!ifaceRow\.paired && !ifaceRow\.savedPairMember/);
  assert.match(savedAp, /baselineClean:\s*true/,
    'Saved AP removal must refuse to mix in unrelated Wi-Fi drafts.');

  const unsavedAp = productionFunction('appendWifiApEditor');
  assert.match(unsavedAp, /confirmDynamicDelete\(/);
  assert.match(unsavedAp, /model\.isNew === true && model\.saved === null/);
  assert.match(unsavedAp, /domNodes\.forEach\(node => node\.remove\(\)\)/,
    'Confirmed unsaved AP removal must only remove its local editor nodes.');
  assert.doesNotMatch(unsavedAp, /confirmImmediateDelete\(/);

  const combined = productionFunction('renderWifiCombined');
  assert.match(combined, /row\.isNew[\s\S]*?confirmDynamicDelete\(/,
    'An unsaved combined SSID remains a local draft deletion.');
  assert.match(combined, /confirmImmediateDelete\(/);
  assert.match(combined, /payload:\s*\{\s*remove_combined:\s*\[id\]\s*\}/,
    'A saved combined SSID removal must send only its stable pair ID.');
  assert.match(combined, /row\.saved === stable && stable\.id === id && stable\.removable === true/);
  assert.match(combined, /baselineClean:\s*true/);
  assert.match(combined, /2\.4 GHz AP section 和 5 GHz AP section/,
    'Confirmation must identify that both saved AP sections are removed.');
});

test('confirmed unsaved-row deletion changes only the local draft and rejects stale or blocked confirmations', async () => {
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
      h.state.dirty.add(view);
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
        row.name.value = 'unsaved-name'; row.dnsPrimary.value = '8.8.8.8';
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
  h.state.dirty.add('ddns');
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
    assert.deepEqual(h.calls.reloads, ['static-routes']);
    assert.equal(h.state.dirty.has('static-routes'), false);
    assert.equal(h.state.ready.has('static-routes'), false);
    assert.equal(h.state.pending, null);
    assert.equal(h.state.writing, false);
  }
  for (const code of ['TIMEOUT', 'NETWORK_ERROR', 'INVALID_RESPONSE', 'HTTP_409']) {
    const h = harness({ error: Object.assign(new Error('test transport failure'), { code }) });
    assert.equal(await h.f.commitImmediateToggle('static-routes', { routes: [] }, 'saved'), false);
    assert.equal(h.calls.posts.length, 1, code);
    assert.deepEqual(h.calls.reloads, ['static-routes'], code);
    assert.equal(h.state.ready.has('static-routes'), !['TIMEOUT', 'NETWORK_ERROR', 'INVALID_RESPONSE'].includes(code), code);
    assert.equal(h.state.pending, null, code);
  }
});

test('blocked, unread, wrong-view and oversized toggles do not send requests', async () => {
  for (const blocked of ['writing', 'dialog', 'session', 'unread', 'wrong-view', 'oversized']) {
    const h = harness();
    if (blocked === 'writing') h.state.writing = true;
    if (blocked === 'dialog') h.state.dialogOpen = true;
    if (blocked === 'session') h.state.session = null;
    if (blocked === 'unread') h.state.ready.clear();
    if (blocked === 'wrong-view') h.state.view = 'system';
    const payload = blocked === 'oversized' ? { routes: ['x'.repeat(16385)] } : { routes: [] };
    assert.equal(await h.f.commitImmediateToggle('static-routes', payload, 'saved'), false, blocked);
    assert.equal(h.calls.posts.length, 0, blocked);
    assert.equal(h.calls.reloads.length, 0, blocked);
  }
});

test('blacklist headers and rows keep status controls inside the operation column', () => {
  for (const family of ['ipv4', 'ipv6']) {
    const table = [...html.matchAll(/<table\b[^>]*>[\s\S]*?<\/table>/g)]
      .map(match => match[0]).find(table => table.includes(`id="blacklist-${family}-body"`));
    assert(table, `Missing ${family} blacklist table.`);
    assert.deepEqual([...table.matchAll(/<th\b[^>]*>([^<]+)<\/th>/g)].map(match => match[1]),
      ['客户端 MAC 地址', '设备名称', '操作']);
    const h = harness({ view: 'dhcp-blacklist' });
    const row = h.f.appendBlacklistRow(family, dhcpFixture().blacklist[family][0]);
    assert.equal(row.row.children.length, 3, 'A standalone 状态 column must not be generated.');
    assert.equal(row.row.children[0].children[0], row.mac);
    assert.equal(row.row.children[1], row.name);
    assert.equal(row.row.children[2].children[0].children[0], row.enabled,
      'The status control must share 操作 with the delete button.');
    assert(row.row.children[2].children[0].children.some(node => node.classList.contains('table-delete-toggle')));
    assert.equal(row.name.textContent, 'actual-client');
  }
  assert.match(productionFunction('renderDhcpBlacklist'),
    /replaceTableHeader\(table,\s*\['客户端 MAC 地址',\s*'设备名称',\s*'操作'\]\)/);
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
  const arp = h.f.appendArpRow(arpEntry());
  assert.equal(arp.tr.children.length, 6, 'ARP must not add a standalone status column.');
  const actions = arp.tr.children[5].children[0];
  assert.deepEqual(actions.children.map(node => node.textContent), ['停用', '编辑', '删除'],
    'ARP status, edit and delete controls must share the final operation cell.');
  assert(actions.children[0].classList.contains('table-status-toggle'));
  assert(actions.children[2].classList.contains('table-delete-toggle'));
});
