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
const dnsListFields = app.match(/^  const DNS_LIST_FIELDS = \[[\s\S]*?^  \];/m)?.[0];
const definitions = [...app.matchAll(/^  const (?:DNS_LISTS|SVG_NS|MAX_ROUTES|MAX_LEASES|validIPv4|validIPv6|validInterfaceName|validMac|validRecordName|isSecurityPage) = .*;$/gm)]
  .map(match => match[0]).join('\n');
const unicastValidator = app.match(/^  const validUnicastIPv6 = [\s\S]*?^  };/m)?.[0];
const deviceNameSegments = app.match(/^  const deviceNameSegments = .*;$/m)?.[0];
const recordColumnKeys = app.match(/^  const RECORD_COLUMN_KEYS = \{[\s\S]*?^  \};/m)?.[0];
assert(dnsListFields, 'Extract the production DNS list definitions for baseline payloads.');
assert(unicastValidator, 'Extract the production IPv6 gateway and DNS address validator.');
assert(deviceNameSegments, 'Extract the production grapheme segmenter for device names.');
assert(recordColumnKeys, 'Extract the actual semantic header map, including sequence and independent names.');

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
      add: name => this.classList.toggle(name, true),
      remove: name => this.classList.toggle(name, false),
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
  get title() { return this.getAttribute('title') ?? ''; }
  set title(value) { this.setAttribute('title', value); }
  get options() { return this.children.filter(node => node.tagName === 'option'); }
  prepend(node) { node.remove(); node.parent = this; this.children.unshift(node); }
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
  removeAttribute(name) { this.attributes.delete(name); }
  hasAttribute(name) { return this.attributes.has(name); }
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
    const matches = (node, choice) => {
      if (choice.startsWith('.')) return node.classList.contains(choice.slice(1));
      if (/^\[[\w-]+\]$/.test(choice)) return node.hasAttribute(choice.slice(1, -1));
      const attribute = /^\[([^=\]]+)="([^"]*)"\]$/.exec(choice);
      return attribute ? node.getAttribute(attribute[1]) === attribute[2] : node.tagName === choice;
    };
    const visit = parent => parent.children.forEach(node => {
      if (choices.some(choice => matches(node, choice))) found.push(node);
      visit(node);
    });
    visit(this);
    return found;
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  focus() { this.focused = true; }
}

function harness({ view = 'static-routes', natSubview = view === 'nat' ? 'ports' : 'rules', result = { applied: true }, error = null } = {}) {
  const nodes = new Map();
  const $ = id => {
    for (const root of nodes.values()) {
      const attached = root.querySelectorAll('input,select,button').find(node => node.id === id);
      if (attached) return attached;
    }
    if (!nodes.has(id)) {
      const button = html.match(new RegExp(`<button id="${id}"[^>]*>`))?.[0];
      const node = new Node(button ? 'button' : 'div');
      if (button) {
        node.type = button.match(/type="([^"]+)"/)?.[1];
        node.className = button.match(/class="([^"]+)"/)?.[1] || '';
      }
      nodes.set(id, node);
    }
    return nodes.get(id);
  };
  const submit = new Node('button');
  submit.type = 'submit';
  submit.textContent = '保存';
  const state = {
    session: { authenticated: true }, epoch: 4, viewEpoch: 7, view,
    ready: new Set([view]), dirty: new Set(), dnsDirty: new Set(), config: {}, writing: false,
    pending: null, pendingUnknown: false, pendingPromise: null, dialogOpen: false,
    routeRows: [], routeCounter: 0, routeInterfaces: [['wan', 'WAN'], ['lan', 'LAN 1']],
    routeEditorBody: new Node('tbody'), inlineEditors: {}, leaseRows: [], dhcpServerRows: [],
     dhcpServerCounter: 0, dhcpInterfaces: [['lan', 'LAN 1']], blacklistRows: { ipv4: [], ipv6: [] },
     dhcpClientNames: new Map(), timeGroupNames: ['夜间'],
    dnsRows: [], ddnsRows: [], ddnsProviders: [], ddnsDraft: [], ddnsEditor: null,
    arpRows: [], arpEditing: null, arpInterfaces: ['lan'], arpMode: 'normal', dnsOverrides: [], natRows: [],
    natSubview
  };
  const calls = { posts: [], reads: [], reloads: [], dialogs: [], dirty: [], flashes: [] };
  let resolveDialog;
  const context = {
    state, $, CONFIG_VIEWS: ['static-routes', 'dhcp-static', 'dhcp-blacklist'], DEMO: false,
    configForm: () => ({ querySelector: selector => { assert.equal(selector, 'button[type="submit"]'); return submit; } }),
    window: { setTimeout, clearTimeout }, AbortController, clearSecrets() {}, scheduleLogs() {},
    document: {
      createElement: tag => new Node(tag),
      createElementNS: (namespaceURI, tag) => Object.assign(new Node(tag), { namespaceURI }),
      createTextNode: text => { const node = new Node('#text'); node.textContent = text; return node; }
    },
    str: value => value === null || value === undefined ? '' : String(value),
    clone: copy, bytesOf: value => Buffer.byteLength(value, 'utf8'), MAX_BODY: 16384,
    MAX_DDNS_SERVICES: 8, MAX_DNS_SUBSCRIPTIONS: 15, MAX_INTERFACE_DNS: 4, INTERFACE_DNS_FIELDS: {},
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
    api: async (action, options = {}) => {
      if (!options.method) {
        if (action === 'dhcp') {
          calls.reads.push(action);
          const previous = state.config[state.view];
          const next = copy({ ...previous, ...calls.posts.at(-1).body });
          for (const item of next.servers) item.dns ??= previous.servers.find(server => server.id === item.id).dns;
          return next;
        }
        assert.equal(action, 'dns');
        calls.reads.push(action);
        const { rules, overrides } = calls.posts.at(-1).body;
        return copy({ ...state.config.dns, rules, overrides });
      }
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
    // Table numbering/column decoration is outside these extracted action
    // units; the real helper exists in app.js and does not change write state.
    syncRecordTable() {}, syncRecordTables() {},
    syncWriteAccess() {}, updateDirty: key => calls.dirty.push(key), scheduleStatus() {}, updateConnection() {},
    loadConfiguration: async key => { calls.reloads.push(key); },
    flash: (...values) => calls.flashes.push(values),
    describeError: error => error.message,
    authError: () => false,
    handleError: error => calls.flashes.push([error.message, 'error']),
    arpBody: () => $('arp-bindings-body'), updateArpCount() {}, arpModeControl: () => $('arp-binding-type'),
    arpAddButtons: () => [], arpSaveButtons: () => [], syncArpControls() {}, syncDnsControls() {},
    updateDhcpServerTabs() {}, setDhcpServerTab() {},
    emptyRow: (body, span, text) => {
      body.replaceChildren();
      const row = new Node('tr'); const cell = new Node('td');
      cell.colSpan = span; cell.textContent = text; row.append(cell); body.append(row);
    },
    renderDdnsEditor() {}, renderDdns() {}, syncDdnsControls() {}, syncNatPolicyControls() {},
    renderDdnsTable: () => { state.ddnsRows = []; }
  };
  const names = ['element', 'cell', 'recordNameInput', 'displayDeviceName', 'deviceNameCell', 'blacklistDeviceName', 'updateBlacklistDisplayNames',
    'makeStatusToggle', 'setStatusToggle', 'makeInput', 'makeCheck',
    'nodeParent', 'dnsField', 'dnsAddressList', 'dnsAddressInputs', 'updateDnsAddressList', 'renderDnsAddressList', 'addDnsAddressInput',
    'svgNode', 'setRowIcon', 'inlineAction', 'hasInlineEditor', 'canOpenInlineEditor', 'openConfigRowEditor',
    'renderStaticRoutes', 'updateEmptyRoutes', 'updateEmptyLeases', 'collectRoutes', 'collectDhcpStatic',
     'saveConfiguration', 'activeConfigKey', 'natConfigKey', 'collectConfiguration', 'collectDhcpBlacklist', 'dnsSubscriptionButton',
    'validIPv4RouteMask', 'validIPv6RouteMask', 'canonicalRouteTarget', 'ipv6Words',
    'dhcpConfigBase', 'validMask', 'dhcpClientHostIP', 'validDhcpLeaseDNS', 'validDhcpLeaseDNSSlots', 'validDNS', 'configWritePayload',
    'addFormRow', 'option', 'makeSelect', 'selectValue', 'configAction', 'writeBlocked', 'markDirty',
    'requireApplied', 'uncertainCommit', 'commitWarning', 'immediateDraftClear', 'mergeDhcpRowChange', 'commitImmediateToggle', 'confirmDynamicDelete', 'confirmImmediateDelete',
    'appendRoute', 'toggleStaticRouteStatus',
    'validDdnsFqdn', 'ddnsDomainHost', 'ddnsPayload', 'toggleDdnsStatus',
    'appendLease', 'appendDhcpServer', 'appendBlacklistRow', 'updateEmptyBlacklist', 'appendDnsRule', 'appendDnsOverride',
    'timeGroupChoices', 'natPolicyChoices', 'addCreateGroupChoice',
    'dnsPayloadFromBaseline', 'readAfterWrite', 'readDnsAfterWrite', 'commitDns', 'appendDdnsRow', 'appendNatRule', 'natPortRange', 'collectNatRules', 'collectNat', 'syncNatControls',
    'arpInterfaceLabel', 'appendArpRow', 'updateArpRow', 'removeArpRow', 'arpEditorControl',
    'populateArpInterfaces', 'editArpRow', 'clearArpEditor', 'bindArpControls', 'stageArpEntry', 'validArpName', 'arpHostIPValid',
    'dnsJoinActions', 'dnsSubscriptionControl', 'openDnsSubscriptionEditor', 'closeDnsSubscriptionEditor'];
  vm.runInNewContext([definitions, unicastValidator, dnsListFields, deviceNameSegments, recordColumnKeys, ...names.map(productionFunction)].join('\n') +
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
      { id: 'host_a', display_name: '设备甲', name: 'device-a', mac: '02:00:00:00:00:11', ip: '192.168.8.11',
        netmask: '', dns: ['1.1.1.1'], disabled: false },
      { id: 'host_b', display_name: '设备乙', name: 'device-b', mac: '02:00:00:00:00:12', ip: '192.168.8.12',
        netmask: '', dns: [], disabled: true }
    ],
    blacklist: {
      ipv4: [{ name: 'IPv4甲', mac: '02:00:00:00:01:11', disabled: false }, { name: 'IPv4乙', mac: '02:00:00:00:01:12', disabled: true }],
      ipv6: [{ name: 'IPv6甲', mac: '02:00:00:00:02:11', disabled: false }, { name: 'IPv6乙', mac: '02:00:00:00:02:12', disabled: true }]
    }
  };
}
function routeFixture() {
  return {
    ipv4: [], ipv6: [],
    routes: [
      { id: 'route_a', name: '远端网络', family: 'ipv4', target: '198.51.100.0', mask: '255.255.255.0',
        gateway: '192.0.2.1', metric: 2, interface: 'wan', enabled: true },
      { id: 'route_b', name: 'IPv6网段', family: 'ipv6', target: '2001:db8:1::', mask: '64',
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
  dualstack: true, intercept: true,
  blacklist_urls: ['https://lists.example.org/deny.txt'], blacklist_domains: ['ads.example.org'],
  blacklist_subscriptions: [{ name: 'deny', url: 'https://lists.example.org/deny.txt', enabled: false,
    count: 12, updated_at: 1700000000 }],
  whitelist_urls: ['https://lists.example.org/allow.txt'], whitelist_domains: ['news.example.org'],
  rules: [
    { name: '默认转发', domain: 'example.org', mode: 'forward', target: 'default' },
    { name: '首选转发', domain: 'keep.example.org', mode: 'forward', target: 'primary' }
  ],
  overrides: [
    { name: '内网地址', domain: 'example.net', ip: '192.168.8.20' },
    { name: '备用地址', domain: 'keep.example.com', ip: '192.168.8.21' }
  ],
  upstreams: ['1.1.1.1', '9.9.9.9', '8.8.8.8', '8.8.4.4']
});
const expectedDnsDelete = (base, key, domain) => {
  const { upstream_port, blacklist_urls, blacklist_subscriptions, ...payload } = base;
  return { ...payload, blacklist_subscriptions: blacklist_subscriptions.map(({ name, url, enabled }) => ({ name, url, enabled })),
    [key]: base[key].filter(item => item.domain !== domain) };
};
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
    render: (h, base) => h.f.appendDhcpServer(base.servers[1]),
    expected: base => ({ ...copy(base), servers: base.servers.filter(item => item.id !== 'lan2') })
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
    expected: base => expectedDnsDelete(base, 'rules', 'example.org')
  },
  {
    label: 'DNS override', name: 'appendDnsOverride', view: 'dns', configKey: 'dns',
    rows: 'dnsOverrides', baseline: dnsFixture,
    render: (h, base) => h.f.appendDnsOverride(base.overrides[0]),
    expected: base => expectedDnsDelete(base, 'overrides', 'example.net')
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
const expectedDhcpWrite = body => {
  const payload = copy(body);
  // The fixture includes a persisted IPv6 server DNS address. The CGI retains
  // that unchanged legacy value when the field is omitted from the POST.
  const legacyServer = payload.servers.find(server => server.id === 'lan2');
  if (legacyServer?.disabled) delete payload.servers;
  else if (legacyServer) delete legacyServer.dns;
  return payload;
};

const natButton = (row, label) => row.querySelectorAll('button').find(button => button.textContent === label);

async function assertDraftGuard(h, saved, active) {
  const view = h.state.view;
  const baseline = copy(h.state.config[view]);
  const container = saved.tr || saved.row || saved.panel;
  const buttons = container.querySelectorAll('.table-status-toggle,.table-delete-toggle');
  assert.equal(buttons.length, view === 'dhcp' ? 1 : 2);
  const dirty = h.state.dirty.has(view);
  for (const button of buttons) {
    const before = h.calls.flashes.length;
    await button.click(); await h.drain();
    assert.equal(h.calls.flashes.length, before + 1);
    const [message, severity] = h.calls.flashes.at(-1);
    assert.match(message, active ? /完成或取消/ : /请先保存尚未提交的更改/);
    assert.equal(severity, 'warning');
    assert.equal(h.calls.dialogs.length, 0);
    assert.equal(h.calls.posts.length, 0);
    assert.deepEqual(h.calls.reloads, []);
    assert.deepEqual(h.state.config[view], baseline);
    assert.equal(h.state.dirty.has(view), dirty);
  }
}

test('NAT port mapping controls are disabled on the policy subview and enabled on the mapping subview', async () => {
  const h = harness({ view: 'nat', natSubview: 'rules' });
  const saved = h.f.appendNatRule(natFixture().rules[0]);
  const edit = natButton(saved.tr, '编辑');
  h.f.syncNatControls();
  assert.equal(edit.disabled, true);
  assert.equal(h.$('nat-add-rule').disabled, true);
  await edit.click();
  assert.equal(h.state.inlineEditors.nat, undefined);

  h.state.natSubview = 'ports';
  h.f.syncNatControls();
  assert.equal(h.$('nat-add-rule').disabled, false);
  assert.equal(edit.disabled, false);
  await edit.click();
  checkEditorIcons(saved.tr, '更新条目');
});

test('NAT editor stages a blank row at the top, validates it and saves only after joining the list', async () => {
  const h = harness({ view: 'nat' });
  const baseline = natFixture();
  const saved = h.f.appendNatRule(baseline.rules[0]);
  const body = h.$('nat-rules-body');
  h.$('nat-dmz-host').value = 'incomplete DMZ draft';
  const draft = h.f.appendNatRule({}, true);
  checkEditorIcons(draft.tr, '加入列表');
  assert.deepEqual(body.children, [draft.tr, saved.tr]);
  assert.deepEqual(h.state.natRows, [saved]);
  assert.deepEqual([draft.name.value, draft.sourcePort.value, draft.host.value, draft.destPort.value], ['', '', '', '']);
  assert.equal(draft.name.focused, true);
  assert.throws(() => h.f.collectNat(), /完成或取消/);
  await natButton(draft.tr, '加入列表').click();
  assert.match(h.calls.flashes.at(-1)[0], /名称为必填/);
  assert.equal(h.state.dirty.has('nat'), false);
  draft.name.value = 'test';
  draft.sourcePort.value = '65536';
  draft.host.value = '192.168.8.33';
  draft.destPort.value = '8443';
  draft.reflection.checked = true;
  await natButton(draft.tr, '加入列表').click();
  assert.match(h.calls.flashes.at(-1)[0], /WAN 端口/);
  draft.sourcePort.value = '8000-8002';
  await natButton(draft.tr, '加入列表').click();
  assert.deepEqual(body.children, [saved.tr, draft.tr]);
  assert.deepEqual(h.state.natRows, [saved, draft]);
  assert.equal(draft.tr.querySelectorAll('input,select').length, 0);
  assert.equal(h.state.dirty.has('nat'), true);
  assert.equal(h.calls.posts.length, 0);
  assert.throws(() => h.f.collectNat(), /DMZ 主机地址/);
  h.$('nat-dmz-host').value = '';
  assert.deepEqual(copy(h.f.collectNat()).rules[1], {
    name: 'test', enabled: true, protocol: 'tcp', src_zone: 'wan', src_port: '8000-8002',
    dest_zone: 'lan', dest_ip: '192.168.8.33', dest_port: '8443', reflection: true
  });
});

test('NAT cancel restores the original row and checkbox; draft guards preserve staged fields', async () => {
  const h = harness({ view: 'nat' });
  const baseline = natFixture();
  h.state.config.nat = copy(baseline);
  const first = h.f.appendNatRule(baseline.rules[0]);
  const second = h.f.appendNatRule(baseline.rules[1]);
  const body = h.$('nat-rules-body');
  const text = second.tr.children.slice(0, 6).map(cell => cell.textContent);
  await natButton(second.tr, '编辑').click();
  assert.deepEqual(body.children, [first.tr, second.tr]);
  second.name.value = 'cancelled';
  second.reflection.checked = false;
  checkEditorIcons(second.tr, '更新条目');
  await assertDraftGuard(h, first, true);
  assert.equal(second.name.value, 'cancelled');
  await natButton(second.tr, '取消').click();
  assert.deepEqual(second.tr.children.slice(0, 6).map(cell => cell.textContent), text);
  assert.equal(second.reflection.checked, true);
  assert.equal(h.state.dirty.has('nat'), false);

  await natButton(second.tr, '编辑').click();
  second.name.value = 'staged';
  second.reflection.checked = false;
  await natButton(second.tr, '更新条目').click();
  assert.deepEqual(body.children, [first.tr, second.tr]);
  assert.equal(h.state.dirty.has('nat'), true);
  assert.equal(h.calls.posts.length, 0);
  h.$('nat-dmz-host').value = '192.168.8.88';
  assert.equal(h.f.collectNat().rules[1].name, 'staged');
  assert.equal(h.f.collectNat().rules[1].reflection, false);
  await assertDraftGuard(h, first, false);
  assert.equal(h.f.collectNat().rules[1].name, 'staged');
  assert.equal(h.$('nat-dmz-host').value, '192.168.8.88');
});

test('NAT cancels a first draft without leaving a row in the payload', async () => {
  const h = harness({ view: 'nat' });
  const body = h.$('nat-rules-body');
  const draft = h.f.appendNatRule({}, true);
  draft.name.value = 'discarded';
  await natButton(draft.tr, '取消').click();
  assert.equal(body.children.length, 1);
  assert.equal(body.children[0].children[0].colSpan, 7,
    'This unit excludes the presentation-only sequence-column decorator.');
  assert.deepEqual(copy(h.f.collectNat()).rules, []);
  assert.equal(h.state.dirty.has('nat'), false);
  assert.equal(h.calls.posts.length, 0);
});

function checkIcon(button, action) {
  assert.equal(button.tagName, 'button');
  assert.equal(button.type, 'button');
  assert.equal(button.getAttribute('data-row-icon'), action);
  assert.equal(button.querySelector('.row-icon-label').textContent, action);
  assert.equal(button.querySelectorAll('svg').length, 1);
  const svg = button.querySelector('svg');
  assert.equal(svg.namespaceURI, 'http://www.w3.org/2000/svg');
  assert.equal(svg.getAttribute('aria-hidden'), 'true');
  assert.equal(svg.getAttribute('focusable'), 'false');
  const path = svg.querySelector('path').getAttribute('d');
  assert.match(path, /^M\d/);
  return path;
}

function checkEditorIcons(container, caption, adding = caption === '加入列表') {
  const buttons = container.querySelectorAll('button');
  assert.deepEqual(buttons.map(button => button.textContent), [caption, '取消']);
  for (const button of buttons) {
    assert(button.classList.contains('table-action-button'));
    assert.equal(button.querySelector('svg').getAttribute('stroke'), 'currentColor');
    assert.equal(button.title, button.textContent);
  }
  const minus = 'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM8 12h8';
  assert.equal(checkIcon(buttons[0], caption), adding ? minus + 'M12 8v8' : 'M3.5 12l5.5 5.5L20.5 6');
  assert.equal(checkIcon(buttons[1], '取消'), minus);
}

test('native status controls announce the next action and expose the current pressed state', () => {
  const h = harness();
  const button = h.f.makeStatusToggle(true, '静态路由状态');
  assert.equal(button.tagName, 'button');
  assert.equal(button.type, 'button');
  assert.equal(button.getAttribute('role'), 'button');
  assert.equal(button.tabIndex, 0);
  for (const enabled of [true, false, true]) {
    h.f.setStatusToggle(button, enabled);
    const action = enabled ? '停用' : '启用';
    assert.equal(button.querySelector('svg'), null);
    assert.equal(button.querySelector('.row-icon-label').textContent, action);
    assert.equal(button.getAttribute('aria-label'), `${action} 静态路由状态`);
    assert.equal(button.title, action);
    assert.equal(button.value, enabled ? 'enabled' : 'disabled');
    assert.equal(button.getAttribute('aria-pressed'), String(enabled));
    assert.equal(button.classList.contains('table-status-toggle'), true);
    assert.equal(button.classList.contains('is-disabled'), !enabled);
    assert.equal(button.disabled, false, 'A disabled rule must still have an operable enable button.');
  }
  assert.match(css, /button\.table-status-toggle\[aria-pressed=true\]\s*\{\s*--track:var\(--banner-color\);--thumb-offset:8px/);
});

test('row icons share geometry, preserve accessible labels and expose focus and action colors', () => {
  const rules = [...css.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/([^{}]+)\{([^{}]*)\}/g)]
    .map(([, selector, body]) => ({ selectors: selector.split(',').map(value => value.trim()), body }));
  const style = selector => rules.filter(rule => rule.selectors.includes(selector)).map(rule => rule.body).join(';');
  const shared = style('.data-table button.table-action-button[data-row-icon]');
  for (const property of ['width', 'height']) assert.match(shared, new RegExp(`(?:^|;)\\s*${property}:\\s*34px`));
  assert.match(shared, /background:\s*transparent/);
  assert.match(shared, /color:\s*#717981/);
  assert.match(style('.data-table button.table-action-button[data-row-icon] svg'), /width:20px;height:20px/);
  assert.match(css, /\[data-row-icon="加入列表"\][^{]+\{color:#2479c4\}/);
  assert.match(style('.data-table button.table-action-button[data-row-icon="取消"]'), /color:#657483/);
  assert.match(style('.row-icon-label'), /clip-path:\s*inset\(50%\)/);
  assert.doesNotMatch(style('.row-icon-label'), /display:\s*none|visibility:\s*hidden/);
  assert.match(style('.data-table button[data-row-icon="删除"]'), /color:\s*#e55733/);
  assert.match(style('.data-table button.table-status-toggle[aria-pressed]'), /--thumb-offset:-8px/);
  assert.match(style('.data-table button[data-row-icon="立即更新"]'), /color:\s*#3279aa/);
  assert.match(style('.table-action-button:focus-visible'), /outline:\s*2px solid currentColor/);
});

test('DNS subscription refresh icon keeps a contextual name and native keyboard activation', async () => {
  const h = harness({ view: 'dns' });
  let refreshes = 0;
  const refresh = h.f.dnsSubscriptionButton('立即更新', 'refresh', 'test-list', () => { refreshes++; });
  checkIcon(refresh, '立即更新');
  assert.equal(refresh.getAttribute('aria-label'), '立即更新订阅 test-list');
  for (const [index, key] of ['Enter', ' '].entries()) {
    await refresh.activateKey(key);
    assert.equal(refreshes, index + 1);
  }
});

test('DNS rule, override and subscription editors expose labeled check and cancel buttons', async () => {
  const h = harness({ view: 'dns' });
  for (const append of [h.f.appendDnsRule, h.f.appendDnsOverride]) {
    const entry = append();
    checkEditorIcons(entry.tr, '加入列表');
    await entry.tr.querySelectorAll('button')[1].click();
    assert.equal(entry.tr.parent, null);
  }
  h.state.dnsSubscriptions = {};
  for (const list of ['blacklist', 'whitelist']) {
    const row = { name: 'deny', url: 'https://lists.example.org/deny.txt' };
    const tr = new Node('tr');
    const cells = [new Node('td'), new Node('td')];
    tr.append(...cells);
    const controls = new Map([[row, { tr }]]);
    h.state.dnsSubscriptions[list] = { writable: true, rows: [row], controls };
    const editor = h.f.dnsSubscriptionControl(list, 'editor');
    const actions = new Node('td');
    actions.append(h.f.dnsSubscriptionControl(list, 'stage'), h.f.dnsSubscriptionControl(list, 'cancel'));
    editor.append(actions);
    h.f.openDnsSubscriptionEditor(list);
    assert.equal(editor.hidden, false);
    checkEditorIcons(editor, '保存订阅', true);
    h.f.closeDnsSubscriptionEditor(list);
    assert.equal(editor.hidden, true);
    h.f.openDnsSubscriptionEditor(list, row);
    assert.equal(tr.children[0], actions);
    assert.equal(h.f.dnsSubscriptionControl(list, 'name').value, row.name);
    assert.equal(h.f.dnsSubscriptionControl(list, 'name').focused, true);
    checkEditorIcons(tr, '保存订阅');
    h.f.closeDnsSubscriptionEditor(list);
    assert.deepEqual(tr.children, cells);
    assert.equal(editor.children[0], actions);
  }
  assert.equal(h.calls.posts.length, 0);
});

test('DHCP service deletion preserves unsaved changes and cancellation of a new service stays local', async () => {
  const h = harness({ view: 'dhcp' });
  const baseline = dhcpFixture();
  h.state.config.dhcp = copy(baseline);
  const saved = h.f.appendDhcpServer(baseline.servers[1]);
  assert.equal(saved.panel.querySelector('.dhcp-cancel-add'), null);
  assert.equal(saved.panel.querySelector('.table-delete-toggle').textContent, '删除服务');
  const draft = h.f.appendDhcpServer();
  draft.ipaddr.value = '192.0.2.99';
  const sibling = h.f.appendDhcpServer();
  sibling.ipaddr.value = '192.0.2.100';
  h.f.markDirty('dhcp');
  await assertDraftGuard(h, saved, false);
  assert.equal(draft.ipaddr.value, '192.0.2.99');
  assert.equal(draft.panel.querySelectorAll('.table-delete-toggle').length, 0);
  const controls = draft.panel.querySelectorAll('.dhcp-cancel-add');
  assert.equal(controls.length, 1);
  const [cancel] = controls;
  assert.equal(cancel.tagName, 'button');
  assert.equal(cancel.type, 'button');
  assert.equal(cancel.textContent, '取消添加');
  assert.equal(cancel.hasAttribute('data-row-icon'), false);
  assert.equal(cancel.querySelector('svg,img,i,.row-icon'), null);
  await cancel.click(); await h.drain();
  assert.equal(draft.panel.parent, null);
  assert.equal(h.state.dhcpServerRows.length, 2);
  assert.equal(h.state.dhcpServerRows[0], saved);
  assert.equal(h.state.dhcpServerRows[1], sibling);
  assert(sibling.panel.parent);
  assert.equal(sibling.ipaddr.value, '192.0.2.100');
  assert.equal(h.state.dirty.has('dhcp'), true);
  assert.deepEqual(h.state.config.dhcp, baseline);
  assert.deepEqual(h.calls.reads, []);
  assert.deepEqual(h.calls.reloads, []);
  assert.equal(h.calls.dialogs.length, 0);
  assert.equal(h.calls.posts.length, 0);
});

for (const view of ['arp', 'nat']) {
  test(`${view} clean saved toggle immediately writes only the target and reloads`, async () => {
    const h = harness({ view });
    const arp = view === 'arp';
    const baseline = arp ? arpFixture() : natFixture();
    h.state.config[view] = copy(baseline);
    h.state.arpAvailable = true;
    const toggle = arp ? h.f.appendArpRow(baseline.entries[0], true).toggle : h.f.appendNatRule(baseline.rules[0]).status;
    await toggle.activateKey(' '); await h.drain();
    const expected = arp ? { entries: copy(baseline.entries) } : copy(baseline);
    expected[arp ? 'entries' : 'rules'][0].enabled = false;
    assert.deepEqual(h.calls.posts, [{ action: view, method: 'POST', body: expected }]);
    assert.deepEqual(h.state.config[view], baseline);
    assert.deepEqual(h.calls.reloads, [view]);
  });
}

for (const spec of deleteRenderers) {
  test(`${spec.label} persisted deletion confirms then posts only the saved baseline change`, async () => {
    const { label, name, handler = name, view, configKey, rows, baseline: makeBaseline, render, expected } = spec;
    const h = harness({ view });
    const baseline = makeBaseline();
    h.state.config[configKey] = copy(baseline);
    const entry = render(h, copy(baseline));
    let assertDnsDraft;
    if (view === 'dns') {
      const isRule = rows === 'dnsRows';
      const sibling = isRule ? h.f.appendDnsRule(copy(baseline.rules[1])) : h.f.appendDnsOverride(copy(baseline.overrides[1]));
      const field = isRule ? sibling.domain : sibling.ip;
      const value = isRule ? 'draft.example.org' : '192.0.2.40';
      field.value = value;
      h.f.markDirty('dns');
      assertDnsDraft = () => {
        assert.equal(h.state[rows][0], sibling);
        assert.equal(field.value, value);
        assert.equal(h.state.dirty.has(view), true);
        assert.equal(h.state.dnsDirty.has('settings'), true);
      };
    }
    const rowCount = countRows(h, rows);
    const container = entry.panel || entry.row || entry.tr;
    const buttons = container.querySelectorAll('button').filter(button =>
      /^(?:删除|删除服务)$/.test(button.textContent));
    assert.equal(buttons.length, 1, `${name} must render exactly one delete control.`);
    const remove = buttons[0];
    if (label !== 'DHCP service') checkIcon(remove, '删除');
    assert.equal(remove.type, 'button');
    assert(remove.classList.contains('table-delete-toggle'), `${name} must use the shared delete/status styling.`);
    const clicking = remove.click();
    assert.equal(h.calls.dialogs.length, 1);
    assert.equal(h.calls.dialogs[0].danger, true);
    assert.match(h.calls.dialogs[0].description, /确认后将立即提交这一项的删除/);
    assert.equal(countRows(h, rows), rowCount, 'The row remains while confirmation is open.');
    assert.equal(h.calls.posts.length, 0);
    h.confirm(false);
    await clicking; await h.drain();
    assert.equal(countRows(h, rows), rowCount);
    assert.equal(h.calls.posts.length, 0);
    assert.deepEqual(h.state.config[configKey], baseline);
    assert.equal(h.state.dirty.has(view), view === 'dns');

    const confirming = remove.click();
    assert.equal(h.calls.dialogs.length, 2);
    assert.equal(countRows(h, rows), rowCount);
    const loaded = h.state.config[configKey];
    h.confirm(true);
    await confirming; await h.drain();
    assert.equal(h.calls.posts.length, 1, 'A confirmed persisted-row deletion must submit immediately.');
    const action = view === 'static-routes' ? 'routes' : view.startsWith('dhcp') ? 'dhcp' : view;
    assert.equal(h.calls.posts[0].action, action);
    const payload = expected(baseline);
    assert.deepEqual(h.calls.posts[0].body, action === 'dhcp' ? expectedDhcpWrite(payload) : payload,
      'The POST must be rebuilt from the saved baseline, excluding only the stable target.');
    assert.deepEqual(loaded, baseline, 'Preparing the target-only request must not mutate the loaded baseline.');
    if (view === 'dns') {
      assert.deepEqual(h.calls.reads, ['dns']);
      assert.deepEqual(h.calls.reloads, []);
      assert.deepEqual(h.state.config.dns, { ...baseline, rules: payload.rules, overrides: payload.overrides });
      assert.equal(countRows(h, rows), rowCount - 1);
      assert.equal(container.parent, null);
      assertDnsDraft();
    } else {
      assert.deepEqual(h.calls.reloads, [view], 'Re-read authoritative configuration after the write.');
      assert.equal(h.state.dirty.has(view), false);
    }
    assert.equal(h.state.pending, null);
    assert.equal(h.state.writing, false);
    assert.match(productionFunction(handler), /confirmImmediateDelete\(/,
      `${name} must use the shared immediate-delete confirmation path.`);
  });
}

test('all nine production persisted-row delete builders use the shared immediate confirmation gate', () => {
  const deleteButton = /element\('button',\s*'[^']*table-delete-toggle[^']*',\s*(?:[^\n?]+\?\s*)?'删除(?:服务)?'(?:\s*:\s*'取消')?\)/g;
  const literals = [...app.matchAll(deleteButton)];
  assert.equal(literals.length, 9, 'Review new destructive renderers instead of silently leaving them untested.');
  const rendererNames = [...app.matchAll(/^  (?:async )?function (\w+)\(/gm)]
    .map(match => match[1]).filter(name =>
      [...productionFunction(name).matchAll(deleteButton)].length > 0);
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
    test(`${kind} ${enabled ? 'disable' : 'enable'} posts one full baseline payload`, async () => {
      const view = kind === 'route' ? 'static-routes' : kind === 'lease' ? 'dhcp-static' : 'dhcp-blacklist';
      const h = harness({ view });
      const baseline = kind === 'route' ? routeFixture() : dhcpFixture();
      const saved = kind === 'route' ? baseline.routes[0] :
        kind === 'lease' ? baseline.leases[0] : baseline.blacklist[kind][0];
      if (kind === 'route') saved.enabled = enabled; else saved.disabled = !enabled;
      if (kind === 'ipv4' || kind === 'ipv6') saved.time_group = '夜间';
      h.state.config[view] = copy(baseline);
      const expected = kind === 'route' ? { routes: copy(baseline.routes) } : copy(baseline);
      if (kind === 'route') expected.routes[0].enabled = !enabled;
      else if (kind === 'lease') expected.leases[0].disabled = enabled;
      else expected.blacklist[kind][0].disabled = enabled;
      const row = kind === 'route' ? h.f.appendRoute(saved, true) :
        kind === 'lease' ? h.f.appendLease(saved) : h.f.appendBlacklistRow(kind, saved);
      await row.enabled.click(); await h.drain();
      assert.equal(h.calls.posts.length, 1);
      assert.equal(h.calls.posts[0].action, kind === 'route' ? 'routes' : 'dhcp');
      assert.deepEqual(h.calls.posts[0].body, kind === 'route' ? expected : expectedDhcpWrite(expected));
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

test('DDNS status icon immediately POSTs the full services payload from the saved baseline', async () => {
  const h = harness({ view: 'ddns' });
  const baseline = ddnsConfig();
  h.state.config.ddns = copy(baseline);
  h.state.ddnsProviders = copy(baseline.providers);
  const row = h.f.appendDdnsRow(copy(baseline.services[0]));
  row.service.name = 'different-rendered-name'; // Verify POST uses the authoritative service data.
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
  await row.toggle.activateKey(' ');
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

test('DDNS table has explicit record type and update result columns and distinct action icons', () => {
  assert.deepEqual(headers('ddns-body'), ['序号', '名称', '服务商', '域名', '记录类型',
    '地址来源接口', 'MAC 地址', '更新结果', '操作']);
  const h = harness({ view: 'ddns' });
  h.state.ddnsProviders = ddnsConfig().providers;
  const row = h.f.appendDdnsRow(ddnsEntry());
  const buttons = row.tr.children.at(-1).querySelectorAll('button');
  assert.deepEqual(buttons, [row.edit, row.toggle, row.remove]);
  assert.notEqual(checkIcon(row.edit, '编辑'), checkIcon(row.remove, '删除'));
  assert.equal(row.toggle.getAttribute('aria-pressed'), 'false');
  assert.equal(row.toggle.querySelector('.row-icon-label').textContent, '启用');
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

test('DHCP generated IDs cannot lock out edits to either collection near the request limit', async () => {
  for (const view of ['dhcp-static', 'dhcp-blacklist']) {
    const h = harness({ view });
    const saved = dhcpFixture();
    const mac = i => '02:00:00:00:01:' + i.toString(16).padStart(2, '0');
    saved.leases = Array.from({ length: 64 }, (_, i) => ({ ...saved.leases[0], id: 'r3g_lease_' + String(i).padStart(16, '0'),
      name: 'desk-' + i, mac: mac(i), ip: `192.168.8.${i + 10}`, netmask: '' }));
    for (const family of ['ipv4', 'ipv6']) saved.blacklist[family] = Array.from({ length: 64 }, (_, i) =>
      ({ mac: mac(i), disabled: false, time_group: 'Evening' }));
    h.state.config[view] = saved;
    const change = copy(saved);
    const [edited, retained] = view === 'dhcp-static' ? ['leases', 'blacklist'] : ['blacklist', 'leases'];
    (edited === 'leases' ? change.leases : change.blacklist.ipv4).pop();
    assert(Buffer.byteLength(JSON.stringify(change)) > 16384);
    assert.equal(await h.f.commitImmediateToggle(view, change, 'saved'), true);
    assert.equal(h.calls.posts.length, 1);
    const body = h.calls.posts[0].body;
    assert(Buffer.byteLength(JSON.stringify(body)) <= 16384);
    assert.deepEqual(body[edited], change[edited]);
    assert.equal(Object.hasOwn(body, retained), false);
    assert.equal(Object.hasOwn(change, retained), true);
  }
});

test('long static reservations omit unchanged server data only when still over budget', async () => {
  const view = 'dhcp-static', h = harness({ view }), data = dhcpFixture();
  data.servers[1].disabled = false;
  for (const [i, server] of data.servers.entries()) {
    server.name = 'pool'.padEnd(31, 'a') + i;
    server.dns = ['192.168.100.251', '192.168.100.252', '192.168.100.253', '192.168.100.254'];
    server.ipaddr = server.gateway = `192.168.${100 + i}.1`;
  }
  data.leases = Array.from({ length: 64 }, (_, i) => ({ id: 'r3g_lease_' + String(i).padStart(22, '0'),
    mac: '02:00:00:00:02:' + i.toString(16).padStart(2, '0'), ip: `192.168.100.${i + 100}`,
    name: 'l'.repeat(63), dns: ['192.168.100.251', '192.168.100.252'], netmask: '255.255.255.0', disabled: false }));
  const size = () => Buffer.byteLength(JSON.stringify({ ...data, blacklist: undefined }));
  while (size() > 16448 && data.leases[0].name) for (const lease of data.leases) lease.name = lease.name.slice(1);
  assert(size() > 16384);
  h.state.config[view] = data;
  const changed = copy(data);
  changed.leases[0].disabled = true;
  assert.equal(await h.f.commitImmediateToggle(view, changed, 'saved'), true);
  assert.equal(Object.hasOwn(h.calls.posts[0].body, 'servers'), false);
  assert.deepEqual(h.calls.posts[0].body.leases, changed.leases);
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

function headers(bodyId) {
  const table = [...html.matchAll(/<table\b[^>]*>[\s\S]*?<\/table>/g)]
    .map(match => match[0]).find(table => table.includes(`id="${bodyId}"`));
  assert(table, `Missing table for ${bodyId}.`);
  return [...table.matchAll(/<th\b([^>]*)>([^<]+)<\/th>/g)].map(([, attrs, label]) => {
    assert.match(attrs, /\bscope="col"/);
    return label;
  });
}

for (const view of ['static-routes', 'dhcp-static']) {
  const route = view === 'static-routes';
  const fixture = route ? routeFixture : dhcpFixture;
  const field = route ? 'target' : 'name';
  const draft = route ? '203.0.113.0' : 'draft-host';
  const key = route ? 'routes' : 'leases';
  const action = route ? 'routes' : 'dhcp';
  const rows = route ? 'routeRows' : 'leaseRows';
  const add = h => route ? h.f.appendRoute({}, false, true) : h.f.appendLease({}, true);
  const save = h => h.f.saveConfiguration({ preventDefault() {} }, view);

  test(`${view} edits in place, restores cancelled values and posts staged fields only on form save`, async () => {
    const h = harness({ view });
    const baseline = fixture();
    h.state.config[view] = copy(baseline);
    if (route) {
      h.f.renderStaticRoutes(copy(baseline));
      const columns = h.$('routes-editor').querySelectorAll('th');
      assert(columns.every(th => th.scope === 'col'));
      assert.deepEqual(columns.map(th => th.textContent), ['序号', '名称', '地址族', '目标地址', '子网掩码 / 前缀长度', '网关', '优先级', '接口', '操作']);
      assert.deepEqual(columns.map(th => th.className), ['col-sequence', 'col-name', 'col-family', 'col-target',
        'col-mask', 'col-gateway', 'col-metric', 'col-interface', 'col-actions']);
    } else {
      assert.deepEqual(headers('leases-body'), ['序号', '名称', '主机名', 'MAC 地址', 'IPv4 地址', '子网掩码', '首选 DNS', '备选 DNS', '操作']);
      copy(baseline.leases).forEach(item => h.f.appendLease(item));
    }
    const [entry, other] = h.state[rows];
    const { row } = entry;
    const body = row.parent;
    const edit = row.querySelector('.table-edit-toggle');
    assert.equal(row.children.length, 8, 'The extracted row contains data/action cells; sequence decoration is isolated above.');
    assert.equal(row.querySelectorAll('input,select').length, 0);
    assert.deepEqual(row.children[7].querySelectorAll('button').map(button => button.textContent), ['停用', '编辑', '删除']);
    checkIcon(edit, '编辑');
    await edit.activateKey('Enter');
    assert.equal(body.children[0], row);
    assert.equal(h.state.inlineEditors[view], entry);
    assert.equal(entry[route ? 'name' : 'displayName'].focused, true);
    assert.equal(row.children.length, 8);
    const controls = row.querySelectorAll('input,select');
    assert.equal(controls.length, 7);
    assert(controls.every(control => control.getAttribute('aria-label') && control.getAttribute('data-inline-field') === ''));
    const [update, cancel] = row.querySelectorAll('button');
    checkEditorIcons(row, '更新条目');
    assert.deepEqual([update.textContent, cancel.textContent], ['更新条目', '取消']);
    assert.equal(update.type, 'button');
    assert.equal(cancel.type, 'button');
    await other.row.querySelector('.table-edit-toggle').click();
    assert.equal(h.state.inlineEditors[view], entry);
    assert.equal(body.querySelectorAll('.inline-entry-editor').length, 1);
    entry[field].value = draft;
    await save(h);
    assert.equal(h.calls.posts.length, 0, 'Saving while an editor is open must be blocked.');
    await cancel.click();
    assert.equal(entry[field].value, baseline[key][0][field]);
    assert.equal(h.state.dirty.has(view), false);
    assert.equal(edit.focused, true);
    await edit.click();
    entry[field].value = 'invalid value';
    await row.querySelector('.table-edit-toggle').click();
    assert.equal(h.state.inlineEditors[view], entry);
    assert.equal(h.calls.flashes.at(-1)[1], 'error');
    assert.equal(h.state.dirty.has(view), false);
    entry[field].value = draft;
    await row.querySelector('.table-edit-toggle').click();
    assert.equal(h.state.inlineEditors[view], undefined, JSON.stringify(h.calls.flashes));
    assert.equal(body.children[0], row);
    assert.equal(row.children[route ? 2 : 1].textContent, draft);
    assert.equal(h.state.dirty.has(view), true);
    assert.equal(h.calls.posts.length, 0);
    assert.deepEqual(h.state.config[view], baseline);
    await save(h);
    const expected = route ? { routes: copy(baseline.routes) } : copy(baseline);
    if (!route) expected.leases.forEach(item => { item.netmask = ''; });
    expected[key][0][field] = draft;
    assert.deepEqual(h.calls.posts, [{ action, method: 'POST', body: route ? expected : expectedDhcpWrite(expected) }]);
    assert.deepEqual(h.calls.reloads, [view]);
    assert.deepEqual(h.state.config[view], baseline);
    assert.equal(h.state.dirty.has(view), false);
  });

  test(`${view} cancels a new row locally and protects it from immediate writes while the editor is active`, async () => {
    const h = harness({ view });
    const baseline = fixture();
    h.state.config[view] = copy(baseline);
    const saved = route ? h.f.appendRoute(copy(baseline.routes[0]), true) : h.f.appendLease(copy(baseline.leases[0]));
    const body = saved.row.parent;
    const first = add(h);
    checkEditorIcons(first.row, '加入列表');
    await assertDraftGuard(h, saved, true);
    assert.equal(body.children[0], first.row);
    assert.equal(h.state[rows].length, 1);
    await first.row.querySelectorAll('button')[1].click();
    assert.equal(first.row.parent, null);
    assert.equal(h.$(route ? 'add-route' : 'add-lease').focused, true);
    assert.equal(h.state.dirty.has(view), false);
    const next = add(h);
    next[field].value = draft;
    if (route) { next.mask.value = '255.255.255.0'; next.metric.value = '3'; }
    else { next.ip.value = '192.168.8.33'; next.mac.value = '02:00:00:00:00:33'; }
    const stage = next.row.querySelector('.table-edit-toggle');
    assert.equal(stage.textContent, '加入列表');
    await stage.click();
    assert.equal(h.state[rows][1], next, JSON.stringify(h.calls.flashes));
    assert.equal(body.children[1], next.row);
    assert.equal(h.state.dirty.has(view), true);
    assert.equal(h.calls.posts.length, 0);
    if (route) await assertDraftGuard(h, saved, false);
    assert.equal(h.state[rows][1], next);
    assert.equal(next[field].value, draft);
  });
}

test('DHCP blacklist rows preserve custom names and edit name, MAC and time group through the row editor', async () => {
  for (const family of ['ipv4', 'ipv6']) {
    assert.deepEqual(headers(`blacklist-${family}-body`), ['序号', '名称', 'MAC 地址', '时间分组', '操作']);
    const h = harness({ view: 'dhcp-blacklist' });
    const baseline = dhcpFixture();
    h.state.config['dhcp-blacklist'] = copy(baseline);
    const saved = baseline.blacklist[family][0];
    h.state.dhcpClientNames.set(saved.mac, 'actual-client');
    const row = h.f.appendBlacklistRow(family, saved);
    assert.equal(row.row.children.length, 4, 'A standalone 状态 column must not be generated.');
    assert.equal(row.row.children[0].children[0].textContent, saved.name);
    assert.equal(row.row.children[1].textContent, saved.mac);
    assert.equal(row.row.children[2].textContent, '全天');
    assert.equal(row.row.querySelector('input,select'), null);
    assert.equal(row.name.value, saved.name, 'Observed client names must not replace the persisted display label.');
    const actions = row.row.children[3];
    const edit = actions.querySelector('.table-edit-toggle');
    assert.equal(actions.querySelector('.table-status-toggle'), row.enabled);
    assert(actions.querySelector('.table-delete-toggle'));
    await edit.click();
    assert.equal(row.row.children[0].querySelector('input'), row.name);
    assert.equal(row.row.children[1].querySelector('input'), row.mac);
    assert.equal(row.row.children[2].querySelector('select'), row.timeGroup);
    assert.deepEqual(row.timeGroup.options.map(item => item.textContent), ['全天', '夜间', '新建…']);
    assert.equal(row.timeGroup.options.at(-1).value, '\u0001create', 'The create option is not a saved time-group name.');
    row.timeGroup.value = '夜间';
    assert.equal(row.name.focused, true);
    row.name.value = '草稿名称';
    row.mac.value = '02:00:00:00:00:99';
    await row.mac.emit('input');
    assert.equal(row.name.value, '草稿名称', 'Editing the identity must not erase a custom name draft.');
    await row.row.querySelector('[data-row-icon="取消"]').click();
    assert.equal(row.row.querySelector('input,select'), null);
    assert.equal(row.row.children[1].textContent, saved.mac);
    assert.equal(row.row.children[2].textContent, '全天');
    assert.equal(row.timeGroup.value, '');
    assert.equal(row.name.value, saved.name);
    assert.equal(row.row.children[0].textContent, saved.name);
    assert.deepEqual(h.calls.posts, []);
    assert.equal(h.state.dirty.has('dhcp-blacklist'), false);
  }
  assert.match(productionFunction('renderDhcpBlacklist'),
    /replaceTableHeader\(table,\s*\['序号',\s*'名称',\s*'MAC 地址',\s*'时间分组',\s*'操作'\]\)/);
});

test('device-name cells truncate at grapheme boundaries and clear full-name metadata on update', () => {
  const h = harness();
  const grapheme = '👩‍💻';
  const full = grapheme.repeat(21);
  const td = h.f.deviceNameCell(full, 'arp-device-name');
  const label = td.children[0];
  assert(td.classList.contains('arp-device-name'));
  assert.equal(label.textContent, grapheme.repeat(19) + '…');
  assert.equal(label.title, full);
  assert.equal(label.getAttribute('aria-label'), full);
  h.f.displayDeviceName(label, grapheme.repeat(20));
  assert.equal(label.textContent, grapheme.repeat(20));
  assert.equal(label.hasAttribute('title'), false);
  assert.equal(label.hasAttribute('aria-label'), false);
  h.f.displayDeviceName(label, null);
  assert.equal(label.textContent, '—');
});

for (const family of ['ipv4', 'ipv6']) {
  test(`${family} blacklist validates a new row in place, and posts only after it joins the list and is saved`, async () => {
    const view = 'dhcp-blacklist';
    const h = harness({ view });
    const baseline = dhcpFixture();
    h.state.config[view] = copy(baseline);
    for (const group of ['ipv4', 'ipv6']) {
      baseline.blacklist[group].forEach(item => h.f.appendBlacklistRow(group, item));
    }
    const [saved, sibling] = h.state.blacklistRows[family];
    const body = h.$(`blacklist-${family}-body`);
    const draft = h.f.appendBlacklistRow(family, {}, true);
    const activeButtons = draft.row.querySelectorAll('button');
    checkEditorIcons(draft.row, '加入列表');
    await assertDraftGuard(h, saved, true);
    assert.deepEqual(body.children, [draft.row, saved.row, sibling.row]);
    assert.equal(h.state.inlineEditors[view], draft);
    assert.equal(draft.name.focused, true);
    assert.deepEqual(activeButtons.map(button => button.textContent), ['加入列表', '取消']);
    assert.deepEqual(h.state.blacklistRows[family], [saved, sibling]);
    await activeButtons[0].click();
    assert.match(h.calls.flashes.at(-1)[0], /有效的单播客户端 MAC/);
    draft.mac.value = saved.mac.value;
    await activeButtons[0].click();
    assert.match(h.calls.flashes.at(-1)[0], /重复 MAC/);
    await activeButtons[1].click();
    assert.equal(draft.row.parent, null);
    assert.equal(h.$(`add-blacklist-${family}`).focused, true);
    assert.equal(h.state.dirty.has(view), false);

    const next = h.f.appendBlacklistRow(family, {}, true);
    next.mac.value = '02:00:00:00:00:99';
    const save = () => h.f.saveConfiguration({ preventDefault() {} }, view);
    await save();
    assert.equal(h.calls.posts.length, 0, 'Saving while an editor is open must be blocked.');
    await next.row.querySelector('.table-edit-toggle').click();
    assert.deepEqual(body.children, [saved.row, sibling.row, next.row]);
    assert.equal(h.state.inlineEditors[view], undefined);
    assert.equal(h.state.dirty.has(view), true);
    assert.equal(h.calls.posts.length, 0);
    const payload = copy(baseline);
    payload.blacklist[family].push({ name: '', mac: next.mac.value, disabled: false });
    await save();
    assert.deepEqual(h.calls.posts, [{ action: 'dhcp', method: 'POST', body: expectedDhcpWrite(payload) }]);
    assert.deepEqual(h.calls.reloads, [view]);
  });
}

for (const view of ['dhcp-static', 'dhcp-blacklist']) {
  test(`${view} unverified toggle keeps both the saved status and the local draft without a retry`, async () => {
    const h = harness({ view, error: Object.assign(new Error('timed out'), { code: 'TIMEOUT' }) });
    const baseline = dhcpFixture();
    h.state.config[view] = copy(baseline);
    const lease = view === 'dhcp-static';
    const target = lease ? h.f.appendLease(baseline.leases[0]) : h.f.appendBlacklistRow('ipv4', baseline.blacklist.ipv4[0]);
    const draft = lease ? h.f.appendLease(baseline.leases[1]) : h.f.appendBlacklistRow('ipv4', baseline.blacklist.ipv4[1]);
    await draft.row.querySelector('.table-edit-toggle').click();
    draft.mac.value = '02:00:00:00:00:99';
    await draft.row.querySelector('.table-edit-toggle').click();
    assert.equal(h.state.dirty.has(view), true);
    await target.enabled.click(); await h.drain();
    assert.equal(h.calls.posts.length, 1);
    assert.deepEqual(h.calls.reloads, []);
    assert.deepEqual(h.state.config[view], baseline);
    assert.equal(target.enabled.getAttribute('aria-pressed'), 'true');
    assert.equal(draft.mac.value, '02:00:00:00:00:99');
    assert.equal(h.state.dirty.has(view), true);
    assert.equal(h.state.ready.has(view), false);
    assert.equal(h.state.writing, false);
  });

  for (const operation of ['toggle', 'delete']) {
    test(`${view} ${operation} writes only the saved target, preserves a staged sibling and carries both into Save`, async () => {
      const h = harness({ view });
      const baseline = dhcpFixture();
      h.state.config[view] = copy(baseline);
      const isLease = view === 'dhcp-static';
      let target, draft;
      const staged = isLease ? 'draft-host' : '02:00:00:00:00:99';
      if (isLease) {
        [target, draft] = baseline.leases.map(item => h.f.appendLease(item));
        await draft.row.querySelector('.table-edit-toggle').click();
        draft.name.value = staged;
        await draft.row.querySelector('.table-edit-toggle').click();
      } else {
        for (const family of ['ipv4', 'ipv6']) {
          baseline.blacklist[family].forEach(item => h.f.appendBlacklistRow(family, item));
        }
        [target] = h.state.blacklistRows.ipv4;
        draft = h.f.appendBlacklistRow('ipv6', {}, true);
        draft.mac.value = staged;
        await draft.row.querySelector('.table-edit-toggle').click();
      }
      assert.equal(h.state.dirty.has(view), true);
      const getDraft = () => isLease ? draft.name.value : draft.mac.value;
      const targetButton = target.row.querySelector(operation === 'toggle' ? '.table-status-toggle' : '.table-delete-toggle');
      const clicking = targetButton.click();
      if (operation === 'delete') {
        assert.equal(h.calls.dialogs.length, 1);
        assert.equal(h.calls.posts.length, 0);
        assert.equal(getDraft(), staged);
        h.confirm(true);
      } else assert.equal(h.calls.dialogs.length, 0);
      await clicking; await h.drain();

      const expected = copy(baseline);
      const targetList = isLease ? expected.leases : expected.blacklist.ipv4;
      if (operation === 'toggle') targetList[0].disabled = true;
      else targetList.shift();
      assert.deepEqual(h.calls.posts, [{ action: 'dhcp', method: 'POST', body: expectedDhcpWrite(expected) }]);
      assert.deepEqual(h.state.config[view], expected);
      assert.deepEqual(h.calls.reloads, []);
      assert.equal(h.state.dirty.has(view), true);
      assert.equal(getDraft(), staged);
      assert(draft.row.parent);
      if (operation === 'toggle') assert.equal(target.enabled.getAttribute('aria-pressed'), 'false');
      else assert.equal(target.row.parent, null);

      if (isLease) {
        expected.leases.find(item => item.id === draft.id).name = staged;
        expected.leases.forEach(item => { item.netmask = ''; });
      } else expected.blacklist.ipv6.push({ name: '', mac: staged, disabled: false });
      await h.f.saveConfiguration({ preventDefault() {} }, view);
      assert.equal(h.calls.posts.length, 2);
      assert.deepEqual(h.calls.posts[1], { action: 'dhcp', method: 'POST', body: expectedDhcpWrite(expected) });
      assert.deepEqual(h.calls.reloads, [view]);
      assert.equal(h.state.dirty.has(view), false);
    });
  }
}

test('ARP reuses editor cells, restores the row on cancel and protects drafts from immediate writes', async () => {
  const h = harness({ view: 'arp' });
  const baseline = arpFixture();
  h.state.config.arp = copy(baseline);
  h.state.config.vlan = { ports: [{ id: 'lan1', enabled: true, ipaddr: '192.168.8.1', netmask: '255.255.255.0' }] };
  h.state.arpAvailable = true;
  const editor = h.$('arp-entry-editor');
  editor.hidden = true;
  const cells = ['arp-entry-name', 'arp-entry-ip', 'arp-entry-mac', 'arp-entry-interface', 'arp-binding-type', 'arp-entry-save']
    .map(id => { const td = new Node('td'); td.append(h.$(id)); return td; });
  cells.at(-1).append(h.$('arp-entry-cancel'));
  editor.append(...cells);
  h.f.bindArpControls();
  const saved = h.f.appendArpRow(copy(baseline.entries[0]), true);
  const sibling = h.f.appendArpRow(copy(baseline.entries[1]), true);
  await saved.tr.querySelector('.table-edit-toggle').activateKey('Enter');
  assert.equal(h.state.arpEditing, saved);
  assert.equal(editor.children.length, 0);
  cells.forEach((td, index) => assert.equal(saved.tr.children[index], td));
  assert.equal(h.$('arp-entry-name').focused, true);
  assert.equal(h.$('arp-entry-ip').value, baseline.entries[0].ip);
  checkEditorIcons(saved.tr, '更新条目');
  h.$('arp-entry-name').value = 'draft-name';
  await assertDraftGuard(h, sibling, true);
  assert.equal(h.$('arp-entry-name').value, 'draft-name');
  await h.$('arp-entry-cancel').click();
  checkEditorIcons(editor, '加入列表');
  cells.forEach((td, index) => assert.equal(editor.children[index], td));
  assert.equal(saved.tr.children[0].textContent, baseline.entries[0].name);
  assert.equal(h.calls.posts.length, 0);
  assert.equal(h.state.dirty.has('arp'), false);
  assert.equal(saved.tr.querySelector('.table-edit-toggle').focused, true);
  await saved.tr.querySelector('.table-edit-toggle').click();
  h.$('arp-entry-name').value = 'staged-name';
  await h.$('arp-entry-save').click();
  assert.equal(h.state.arpEditing, null);
  assert.equal(h.state.dirty.has('arp'), true);
  await assertDraftGuard(h, sibling, false);
  assert.equal(saved.entry.name, 'staged-name');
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
  assert.deepEqual(headers('arp-bindings-body'), ['序号', '名称', 'IPv4 地址', 'MAC 地址', '接口', '绑定类型', '操作']);
  assert.equal(arp.tr.children.length, 6, 'ARP must not add a standalone status column.');
  const actions = arp.tr.children[5].children[0];
  assert.deepEqual(actions.children.map(node => node.textContent), ['停用', '编辑', '删除'],
    'ARP status, edit and delete controls must share the final operation cell.');
  assert(actions.children[0].classList.contains('table-status-toggle'));
  assert.equal(actions.children[0].getAttribute('aria-label'), '停用 ARP 绑定 192.168.8.11');
  assert.equal(actions.children[0].getAttribute('aria-pressed'), 'true');
  ['编辑', '删除'].forEach((label, index) => checkIcon(actions.children[index + 1], label));
  assert(actions.children[2].classList.contains('table-delete-toggle'));
});
