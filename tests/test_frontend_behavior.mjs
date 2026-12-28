// SPDX-License-Identifier: GPL-2.0-only
// Node built-ins only. The DOM, clock, timers and transport below are isolated
// test doubles: no browser, real network, CGI, device or wall-clock wait runs.
// These are behavior/source regressions, not browser layout or hardware validation.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const html = fs.readFileSync(new URL('../package/r3g-ui/files/www/index.html', import.meta.url), 'utf8');
const source = fs.readFileSync(new URL('../package/r3g-ui/files/www/assets/app.js', import.meta.url), 'utf8');
const css = fs.readFileSync(new URL('../package/r3g-ui/files/www/assets/app.css', import.meta.url), 'utf8');
const configSource = fs.readFileSync(new URL('../package/r3g-ui/src/config.c', import.meta.url), 'utf8');
const startup = /\r?\n  createCharts\(\);\r?\n  bindEvents\(\);\r?\n  void bootstrap\(\);(?=\r?\n\}\)\(\);)/;
assert(startup.test(source), 'Locate the explicit startup tail; never accidentally bootstrap the real app');
const isolated = source.replace(startup, `
   globalThis.app = { state, api, bootstrap, bindEvents, finishDialog, askConfirm,
      loadConfiguration, saveConfiguration, savePassword, login, logout, reboot,
        navigate, syncWriteAccess, resetSessionState, showAuth, renderDhcpServers, collectDhcpServers,
      renderDhcpStatic, collectDhcpStatic, renderDhcpBlacklist, collectDhcpBlacklist, appendBlacklistRow,
        renderDhcpClients, collectDhcpClients, changeDhcpClient, refreshStatus, renderStatus,
        renderDeviceTraffic, renderIPv6Traffic,
      renderVlan, collectVlan, renderIPv6, collectIPv6, renderRouteTables, renderStaticRoutes, collectRoutes,
     renderWifi, collectWifi, collectNetwork, validConfig, sampleTraffic, createCharts, renderLogs,
        renderDdns, collectDdns, appendDdnsRow, exportDdnsTemplate, importDdnsFile,
          renderDns, collectDns, validDnsListUrl, validDnsListDomain, renderNat, collectNat, collectNtp, collectArp,
        renderArp, renderWol,
    demoData, hasDemoStore: () => Boolean(demoStore) };`);
const copy = value => JSON.parse(JSON.stringify(value));
const escapedCSS = value => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
function cSourceFunction(name) {
  const declarations = [...configSource.matchAll(new RegExp(
    `(?:^|\\n)[ \\t]*static\\s+[^\\n;{}]*\\b${name}\\s*\\(`, 'g'
  ))];
  assert(declarations.length, `Missing C function ${name}`);
  const declaration = declarations.at(-1);
  const start = declaration.index + declaration[0].indexOf('static');
  const skipQuoted = index => {
    const quote = configSource[index++];
    while (index < configSource.length) {
      if (configSource[index] === '\\') { index += 2; continue; }
      if (configSource[index++] === quote) break;
    }
    return index;
  };
  let cursor = configSource.indexOf('(', start) + 1;
  let parens = 1;
  while (cursor < configSource.length && parens) {
    if (configSource[cursor] === '"' || configSource[cursor] === "'") {
      cursor = skipQuoted(cursor);
      continue;
    }
    if (configSource.startsWith('//', cursor)) {
      cursor = configSource.indexOf('\n', cursor + 2);
      if (cursor < 0) cursor = configSource.length;
      continue;
    }
    if (configSource.startsWith('/*', cursor)) {
      const end = configSource.indexOf('*/', cursor + 2);
      cursor = end < 0 ? configSource.length : end + 2;
      continue;
    }
    if (configSource[cursor] === '(') parens++;
    else if (configSource[cursor] === ')') parens--;
    cursor++;
  }
  while (/\s/.test(configSource[cursor] || '')) cursor++;
  assert.equal(configSource[cursor], '{', `Missing body for C function ${name}`);
  let depth = 0;
  const bodyStart = cursor;
  while (cursor < configSource.length) {
    if (configSource[cursor] === '"' || configSource[cursor] === "'") {
      cursor = skipQuoted(cursor);
      continue;
    }
    if (configSource.startsWith('//', cursor)) {
      cursor = configSource.indexOf('\n', cursor + 2);
      if (cursor < 0) cursor = configSource.length;
      continue;
    }
    if (configSource.startsWith('/*', cursor)) {
      const end = configSource.indexOf('*/', cursor + 2);
      cursor = end < 0 ? configSource.length : end + 2;
      continue;
    }
    if (configSource[cursor] === '{') depth++;
    else if (configSource[cursor] === '}' && --depth === 0)
      return configSource.slice(start, cursor + 1);
    cursor++;
  }
  assert.fail(`Unclosed C function ${name}`);
}
const decode = value => value.replace(/&(?:amp|lt|gt|quot|#39);/g,
  entity => ({ '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#39;': "'" })[entity]);

class Events {
  listeners = new Map();
  addEventListener(name, callback, options = {}) {
    const list = this.listeners.get(name) || [];
    list.push({ callback, once: Boolean(options.once) });
    this.listeners.set(name, list);
  }
  removeEventListener(name, callback) {
    this.listeners.set(name, (this.listeners.get(name) || []).filter(item => item.callback !== callback));
  }
  async emit(name, attributes = {}) {
    const event = { target: this, isTrusted: false, defaultPrevented: false,
      preventDefault() { this.defaultPrevented = true; }, ...attributes };
    if (this.disabled && ['click', 'keydown'].includes(name)) return event;
    for (const entry of [...(this.listeners.get(name) || [])]) {
      if (entry.once) this.removeEventListener(name, entry.callback);
      await entry.callback(event);
    }
    return event;
  }
}

class Node extends Events {
  constructor(tagName, owner) {
    super();
    this.tagName = tagName;
    this.owner = owner;
    this.children = [];
    this.attributes = new Map();
    this.dataset = {};
    this.className = '';
    this.id = '';
    this.value = '';
    this.type = '';
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.open = false;
    const names = () => new Set(this.className.split(/\s+/).filter(Boolean));
    this.classList = {
      contains: name => names().has(name),
      add: name => { const next = names(); next.add(name); this.className = [...next].join(' '); },
      remove: name => { const next = names(); next.delete(name); this.className = [...next].join(' '); },
      toggle: (name, force) => {
        const active = force === undefined ? !names().has(name) : Boolean(force);
        this.classList[active ? 'add' : 'remove'](name);
        return active;
      }
    };
  }
  setAttribute(name, value = '') {
    name = String(name).toLowerCase();
    value = String(value);
    this.attributes.set(name, value);
    if (['id', 'type', 'value'].includes(name)) this[name] = value;
    if (name === 'class') this.className = value;
    if (['hidden', 'disabled', 'checked', 'required', 'open'].includes(name)) this[name] = true;
    if (name.startsWith('data-')) this.dataset[name.slice(5).replace(/-([a-z])/g, (_, char) => char.toUpperCase())] = value;
  }
  getAttribute(name) {
    name = String(name).toLowerCase();
    if (name.startsWith('data-')) {
      const value = this.dataset[name.slice(5).replace(/-([a-z])/g, (_, char) => char.toUpperCase())];
      return value === undefined ? null : String(value);
    }
    if (name === 'class') return this.className || (this.attributes.has(name) ? '' : null);
    if (['id', 'type'].includes(name)) return this[name] || (this.attributes.has(name) ? '' : null);
    return this.attributes.get(name) ?? null;
  }
  hasAttribute(name) { return this.getAttribute(name) !== null; }
  removeAttribute(name) {
    name = String(name).toLowerCase();
    this.attributes.delete(name);
    if (name.startsWith('data-')) delete this.dataset[name.slice(5).replace(/-([a-z])/g, (_, char) => char.toUpperCase())];
    else if (['hidden', 'disabled', 'checked', 'required', 'open'].includes(name)) this[name] = false;
    else if (name === 'class') this.className = '';
    else if (['id', 'type'].includes(name)) this[name] = '';
  }
  get textContent() { return this.tagName === '#text' ? this.value : this.children.map(node => node.textContent).join(''); }
  set textContent(value) {
    if (this.tagName === '#text') this.value = String(value);
    else this.replaceChildren(this.owner.createTextNode(String(value)));
  }
  get options() { return this.children.filter(node => node.tagName === 'option'); }
  append(...nodes) {
    for (let node of nodes) {
      if (typeof node !== 'object') node = this.owner.createTextNode(String(node));
      if (node.parent) node.remove();
      node.parent = this;
      this.children.push(node);
      if (this.tagName === 'select' && node.tagName === 'option' && this.options.length === 1) this.value = node.value;
    }
  }
  prepend(...nodes) {
    const reference = this.children[0] || null;
    for (const node of nodes) this.insertBefore(node, reference);
  }
  insertBefore(node, reference) {
    if (typeof node !== 'object') node = this.owner.createTextNode(String(node));
    if (node.parent) node.remove();
    const index = reference ? this.children.indexOf(reference) : -1;
    node.parent = this;
    if (index < 0) this.children.push(node);
    else this.children.splice(index, 0, node);
  }
  replaceChildren(...nodes) { this.children.forEach(node => { node.parent = null; }); this.children = []; this.append(...nodes); }
  remove() { if (this.parent) this.parent.children = this.parent.children.filter(node => node !== this); this.parent = null; }
  closest(selector) {
    for (let node = this; node; node = node.parent) if (node.matches(selector)) return node;
    return null;
  }
  matches(selector) {
    const parts = selector.trim().split(/\s+/);
    if (parts.length > 1) {
      if (!this.matches(parts.at(-1))) return false;
      let ancestor = this.parent;
      for (let index = parts.length - 2; index >= 0; index--) {
        while (ancestor && !ancestor.matches(parts[index])) ancestor = ancestor.parent;
        if (!ancestor) return false;
        ancestor = ancestor.parent;
      }
      return true;
    }
    const parsed = /^(\w+)?(?:\.([\w-]+))?(?:\[([\w-]+)(?:=["']?([^"'\]]+)["']?)?\])?$/.exec(selector.trim());
    assert(parsed, 'Unsupported test selector: ' + selector);
    const [, tag, className, attribute, value] = parsed;
    const attributeMatches = !attribute || (value === undefined ? this.hasAttribute(attribute) : this.getAttribute(attribute) === value);
    return (!tag || this.tagName === tag) && (!className || this.classList.contains(className)) &&
      attributeMatches;
  }
  querySelectorAll(selector) {
    const matches = [];
    const selectors = selector.split(',');
    const visit = node => {
      for (const child of node.children) {
        if (child.tagName !== '#text' && selectors.some(part => child.matches(part))) matches.push(child);
        visit(child);
      }
    };
    visit(this);
    return matches;
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  focus() { this.owner.activeElement = this; }
  blur() {
    if (this.owner.activeElement !== this) return;
    this.owner.activeElement = this.owner.body;
    void this.emit('blur');
  }
  click() {
    if (this.tagName === 'a' && this.download) this.owner.downloads.push({ href: this.href, download: this.download });
    return this.emit('click');
  }
  showModal() { this.open = true; }
  close() { this.open = false; void this.emit('close'); }
}

function documentFixture() {
  const document = new Node('#document', null);
  document.owner = document;
  document.hidden = false;
  document.downloads = [];
  document.createElement = name => new Node(name, document);
  document.createElementNS = (_, name) => document.createElement(name);
  document.createTextNode = value => { const node = new Node('#text', document); node.value = value; return node; };
  document.getElementById = id => {
    const node = document.querySelectorAll('[id]').find(item => item.id === id);
    assert(node, 'Missing HTML fixture ID: ' + id);
    return node;
  };
  const stack = [document];
  const voids = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);
  const pattern = /<!--[\s\S]*?-->|<![^>]*>|<\/[a-z][\w:-]*\s*>|<([a-z][\w:-]*)\b((?:"[^"]*"|'[^']*'|[^'">])*)>/gi;
  let previous = 0;
  for (const match of html.matchAll(pattern)) {
    if (match.index > previous) stack.at(-1).append(document.createTextNode(decode(html.slice(previous, match.index))));
    previous = match.index + match[0].length;
    if (match[0].startsWith('<!')) continue;
    if (match[0].startsWith('</')) {
      const name = match[0].slice(2, -1).trim().toLowerCase();
      assert.equal(stack.at(-1).tagName, name, 'HTML test fixture has mismatched nesting');
      stack.pop();
      continue;
    }
    const node = document.createElement(match[1].toLowerCase());
    for (const attribute of match[2].matchAll(/([^\s=/'">]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s'"=<>`]+)))?/g)) {
      node.setAttribute(attribute[1].toLowerCase(), decode(attribute[2] ?? attribute[3] ?? attribute[4] ?? ''));
    }
    stack.at(-1).append(node);
    if (!voids.has(node.tagName) && !match[0].endsWith('/>')) stack.push(node);
  }
  assert.equal(stack.length, 1, 'HTML test fixture must close every non-void tag');
  document.body = document.querySelector('body');
  return document;
}

const DEVICE = {
  network: { wan: { proto: 'dhcp', username: '', password_set: false, ipaddr: '', netmask: '', gateway: '',
    macaddr: '02:11:22:33:44:50', dns: ['1.1.1.1'], peerdns: true },
    lan: { ipaddr: '192.168.8.1', netmask: '255.255.255.0', macaddr: '02:11:22:33:44:51' } },
  vlan: { ports: [
    { id: 'lan1', enabled: true, vid: 1, ipaddr: '192.168.8.1', netmask: '255.255.255.0', macaddr: '02:11:22:33:44:51' },
    { id: 'lan2', enabled: true, vid: 3, ipaddr: '192.168.9.1', netmask: '255.255.255.0', macaddr: '02:11:22:33:44:52' },
    { id: 'wan', enabled: true, vid: 2, ipaddr: '', netmask: '', macaddr: '02:11:22:33:44:53' }
  ] },
  ipv6: { wan: { enabled: true, interface: 'wan6', mode: 'dhcpv6', prefix: 'auto', duid: 'default',
    ipaddr: '', prefixlen: '', gateway: '', dns: [] },
    lan: { enabled: false, mode: 'stateful', type: 'auto', interface: 'lan', prefix: 'auto', ipaddr: '', ra_bind: 'lan', dns: [] } },
  routes: {
    ipv4: [{ protocol: 'static', target: '192.168.20.0', mask: '255.255.255.0',
      distance: '1', metric: '0', gateway: '192.168.8.2', interface: 'lan' }],
    ipv6: [],
    routes: [{ id: 'route_lan', family: 'ipv4', protocol: 'static', target: '192.168.20.0',
      mask: '255.255.255.0', distance: '—', metric: 0, gateway: '192.168.8.2', interface: 'lan', enabled: true }]
  },
  dhcp: { start: 100, limit: 100, leasetime: '12h', disabled: false,
    leases: [{ id: 'nas', name: 'Fixture-NAS', mac: '02:11:22:33:44:54', ip: '192.168.8.20',
      netmask: '', disabled: false, dns: [] }],
    servers: [{ id: 'lan_server', interface: 'lan', ipaddr: '192.168.8.1', netmask: '255.255.255.0',
      gateway: '192.168.8.1', dns: ['192.168.8.1'], start: 100, limit: 100, leasetime: '12h', disabled: false }],
    blacklist: {
      ipv4: [{ mac: '02:11:22:33:44:62', disabled: false }],
      ipv6: [{ mac: '02:11:22:33:44:63', disabled: true }]
    } },
  wifi: { radios: [{ id: 'radio0', band: '2.4 GHz', channel: '6', htmode: 'HT20', country: 'CN', disabled: false,
    interfaces: [{ id: 'ap0', ssid: 'Fixture-WiFi', encryption: 'psk2', key_set: true, disabled: false,
      removable: true }] }] },
  firewall: { enabled: true, flow_offloading: true, flow_offloading_hw: false, wan_input: 'DROP', wan_forward: 'REJECT' },
  system: { hostname: 'device-fixture', timezone: 'CST-8', zonename: 'Asia/Shanghai', description: '' }
};
const DHCP_STATIC_DNS_DEVICE = {
  ...copy(DEVICE.dhcp),
  leases: [
    { id: 'dns_three', name: 'Dns-Three', mac: '02:11:22:33:44:70', ip: '192.168.8.20', netmask: '',
      disabled: false, dns: ['1.1.1.1', '8.8.8.8', '2001:4860:4860::8888'] },
    { id: 'dns_one', name: 'Dns-One', mac: '02:11:22:33:44:71', ip: '192.168.8.21', netmask: '255.255.255.128',
      disabled: false, dns: ['223.5.5.5'] },
    { id: 'dns_empty', name: 'Dns-Empty', mac: '02:11:22:33:44:72', ip: '192.168.8.22', netmask: '',
      disabled: false, dns: [] }
  ]
};
const preserveOmittedDhcpDns = (baseline, wire) => {
  const next = copy(wire);
  for (const lease of next.leases) {
    if (Object.hasOwn(lease, 'dns')) continue;
    const previous = baseline.leases.find(item => item.id === lease.id);
    assert(previous, 'Only a known saved lease can keep DNS by omitting the field.');
    lease.dns = copy(previous.dns);
  }
  return next;
};
const withoutLegacyDhcpDns = (data, ids = ['dns_three']) => {
  const wire = copy(data);
  for (const lease of wire.leases) if (ids.includes(lease.id)) delete lease.dns;
  return wire;
};
const NTP_DEVICE = {
  available: true, reason: '', enabled: true, use_dhcp: true, enable_server: false, interface: '',
  servers: ['ntp.tencent.com'], dhcp_interface: [],
  capability: { available: true, reason: '', implementation: 'busybox-ntpd', max_servers: 4, server_mode_lan_only: true }
};
const ARP_DEVICE = {
  available: true, reason: '', interfaces: ['lan', 'r3g_lan2'],
  entries: [{ id: 'arp_nas', name: 'Fixture-NAS', ip: '192.168.8.20',
    mac: '02:11:22:33:44:54', interface: 'lan', mode: 'normal', enabled: true }]
};
const ARP_TOGGLE_DEVICE = {
  ...copy(ARP_DEVICE),
  entries: [
    copy(ARP_DEVICE.entries[0]),
    { id: 'arp_lan2', name: 'LAN2-NAS', ip: '192.168.9.10', mac: '02:11:22:33:44:79',
      interface: 'r3g_lan2', mode: 'normal', enabled: true }
  ]
};
const WIFI_DUAL_DEVICE = {
  combined: [],
  radios: [
    { id: 'radio2g', band: '2.4 GHz', channel: '6', htmode: 'HT20', country: 'CN', disabled: false,
      interfaces: [
        { id: 'ap2g_main', ssid: 'Main-2G', encryption: 'psk2', key_set: true, disabled: false,
          removable: true, macfilter: 'disable', maclist: [] },
        { id: 'ap2g_guest', ssid: 'Guest-2G', encryption: 'psk2', key_set: true, disabled: false,
          removable: true, macfilter: 'disable', maclist: [] }
      ] },
    { id: 'radio5g', band: '5 GHz', channel: '36', htmode: 'VHT80', country: 'CN', disabled: false,
      interfaces: [
        { id: 'ap5g_main', ssid: 'Main-5G', encryption: 'psk2', key_set: true, disabled: false,
          removable: true, macfilter: 'disable', maclist: [] },
        { id: 'ap5g_guest', ssid: 'Guest-5G', encryption: 'psk2', key_set: true, disabled: false,
          removable: true, macfilter: 'disable', maclist: [] }
      ] }
  ]
};
const WIFI_SAVED_PAIR_DEVICE = {
  ...copy(WIFI_DUAL_DEVICE),
  combined: [{
    id: 'r3g_pair_main', interface_2g: 'ap2g_main', interface_5g: 'ap5g_main',
    ssid: 'Main', encryption: 'psk2', key_set: true, disabled: false, removable: true
  }]
};
const WIFI_FOUR_PAIR_DEVICE = {
  combined: [],
  radios: WIFI_DUAL_DEVICE.radios.map(radio => ({
    ...copy(radio),
    interfaces: [
      ...copy(radio.interfaces),
      ...[3, 4].map(number => ({
        id: radio.id === 'radio2g' ? `ap2g_pair${number}` : `ap5g_pair${number}`,
        ssid: `${radio.id === 'radio2g' ? '2G' : '5G'}-Pair-${number}`,
        encryption: 'psk2', key_set: true, disabled: false, removable: true,
        macfilter: 'disable', maclist: []
      }))
    ]
  }))
};
const DNS_SETTINGS = {
  enabled: true, primary: '1.1.1.1', secondary: '8.8.8.8', block_aaaa: false,
  mode: 'multi', force_proxy: false, serve_expired: false, dualstack: false, intercept: false,
  upstream_port: 6053, cache_size: 1500, rules: [], overrides: [],
  blacklist_domains: [], whitelist_domains: []
};
const DNS_DEVICE = { ...DNS_SETTINGS, blacklist_urls: [], whitelist_urls: [] };
const DNS_SUBSCRIPTION_DEVICE = { ...DNS_SETTINGS, blacklist_subscriptions: [], whitelist_subscriptions: [] };
const dnsSubscription = (name, path, metadata = {}) => ({ name, url: `https://lists.example.org/${path}`,
  enabled: true, count: null, updated_at: null, ...metadata });
const dnsSubscriptionPayload = ({ name, url, enabled }) => ({ name, url, enabled });
const DDNS_PROVIDERS = [
  ['cloudflare', 'Cloudflare', true, true],
  ['3322', '3322', false, false],
  ['oray', '花生壳', false, false],
  ['dnspod', 'DNSPod', false, false],
  ['aliyun', '阿里云', false, false],
  ['custom', '自定义', true, false]
].map(([id, label, available, ipv6]) => ({
  id, label, service: ({
    cloudflare: 'cloudflare.com-v4', '3322': '3322.org', oray: 'oray.com',
    dnspod: 'dnspod.cn', aliyun: '', custom: ''
  })[id], available, ipv6, reason: available ? '' : 'Synthetic unavailable provider.'
}));
const ddnsDevice = services => ({
  available: true, reason: '', max_services: 8, interfaces: ['wan', 'wan6'],
  providers: copy(DDNS_PROVIDERS), services: copy(services)
});
const DDNS_SERVICE = {
  id: 'fixture_ddns', name: 'Home-DDNS', provider: 'custom', domain: 'home.example.test',
  lookup_host: 'home.example.test', ip_source: 'network', interface: 'wan', ip_network: 'wan',
  use_ipv6: false, enabled: false, credentials_set: false, username_set: false,
  password_set: false, token_id_set: false, token_key_set: false,
  token_set: false, update_url_set: false
};
const jsonResponse = data => ({ ok: true, status: 200, text: async () => JSON.stringify({ ok: true, data }) });
const pending = overrides => ({ pending: true, token: 'test-transaction', seconds: 90, lan_ip: '192.168.8.1', activated: true, phase: 'active', ...overrides });

function harness({ demo = true, fetchImpl, fallbackConfirm = false } = {}) {
  const document = documentFixture();
  const window = new Events();
  const timers = new Map();
  const requests = [];
  const confirmations = [];
  const scrollCalls = [];
  const generatedBlobs = [];
  const revokedURLs = [];
  class TestURL extends URL {
    static createObjectURL(blob) {
      generatedBlobs.push(blob);
      return 'blob:r3g-test-' + generatedBlobs.length;
    }
    static revokeObjectURL(value) { revokedURLs.push(value); }
  }
  const clock = { now: 1800000000000, monotonic: 10000 };
  let timerID = 0;
  class ClockDate extends Date {
    constructor(...args) { super(...(args.length ? args : [clock.now])); }
    static now() { return clock.now; }
  }
  window.location = { search: demo ? '?demo=1' : '', protocol: 'https:', hostname: '192.168.8.1' };
  window.setTimeout = (callback, delay) => { assert.equal(typeof callback, 'function'); timers.set(++timerID, { callback, delay }); return timerID; };
  window.clearTimeout = id => timers.delete(id);
  window.confirm = message => { confirmations.push(message); return fallbackConfirm; };
  window.scrollTo = (...args) => { scrollCalls.push(args); };
  const context = vm.createContext({ window, document, navigator: { onLine: true }, Date: ClockDate,
    URL: TestURL, URLSearchParams, TextEncoder, AbortController, Blob, performance: { now: () => clock.monotonic },
    fetch: async (url, options) => {
      const action = new URL(url, 'https://router.invalid').searchParams.get('action');
      requests.push({ action, ...options, body: options.body ? JSON.parse(options.body) : undefined });
      if (fetchImpl) return fetchImpl(action, options, requests);
      throw new Error('No real network is permitted by the test');
    } });
  vm.runInContext(isolated, context, { filename: 'isolated-app.js', timeout: 1000 });
  const app = context.app;
  app.bindEvents();
  app.state.session = { authenticated: true, csrf: 'initial-test-csrf', timeout: 900 };
  return { app, document, window, context, requests, timers, confirmations, scrollCalls, generatedBlobs, revokedURLs,
    $: id => document.getElementById(id),
    now: () => clock.now,
    advance: ms => { clock.now += ms; clock.monotonic += ms; } };
}

const event = () => ({ preventDefault() {} });
async function load(h, key) {
  h.app.state.view = key;
  h.$('app-shell').hidden = false;
  h.$('view-' + key).hidden = false;
  if (h.window.location.search === '?demo=1' && ['dhcp', 'dhcp-static', 'dhcp-blacklist'].includes(key)) {
    const data = h.app.demoData().dhcp;
    data.leases = data.leases.map(lease => ({ disabled: false, dns: [], ...lease }));
  }
  await h.app.loadConfiguration(key);
  assert(h.app.state.ready.has(key), 'Fixture configuration must load: ' + key + ': ' + h.$('notice-text').textContent);
}
async function confirm(h, operation) {
  assert(h.app.state.dialogOpen, 'An explicit confirmation is required');
  assert.equal(h.document.activeElement, h.$('dialog-cancel'), 'Safe cancel control receives focus');
  h.app.finishDialog(true);
  await operation;
}
async function settle() { for (let index = 0; index < 24; index++) await Promise.resolve(); }
const posts = h => h.requests.filter(request => request.method === 'POST');
const dnsAction = (h, list, action, index = 0) => {
  const selector = `[data-dns-subscription-action="${action}"]`;
  const button = h.$(`dns-${list}-subscriptions`).querySelectorAll(selector)[index];
  assert(button, `Missing ${list} ${action} button at row ${index + 1}`);
  return button;
};
async function stageDnsSubscription(h, list, { name, url }, index) {
  if (index === undefined) await h.$(`dns-add-${list}-subscription`).emit('click');
  else await dnsAction(h, list, 'edit', index).emit('click');
  h.$(`dns-${list}-subscription-name`).value = name;
  h.$(`dns-${list}-subscription-url`).value = url;
  await h.$(`dns-${list}-subscription-stage`).emit('click');
}
const dnsHarness = (fixture, refreshMetadata) => {
  let current = copy(fixture);
  return harness({ demo: false, fetchImpl: (action, options) => {
    if (action === 'dns' && options.method === 'GET') return jsonResponse(copy(current));
    if (action === 'dns' && options.method === 'POST') {
      const payload = JSON.parse(options.body);
      for (const list of ['blacklist', 'whitelist']) {
        const key = `${list}_subscriptions`;
        if (Array.isArray(payload[key])) payload[key] = payload[key].map(item => ({
          count: null, updated_at: null, ...current[key].find(entry => entry.url === item.url), ...item
        }));
      }
      current = { ...current, ...payload };
      return jsonResponse({ applied: true });
    }
    if (action === 'dns.refresh' && options.method === 'POST') {
      const { list, url } = JSON.parse(options.body);
      const key = `${list}_subscriptions`;
      const item = current[key].find(entry => entry.url === url);
      Object.assign(item, refreshMetadata);
      return jsonResponse({ updated: true });
    }
    return defaultDeviceFetch(action, options);
  } });
};
function assertNoApplyUI(h) {
  for (const id of ['apply-banner', 'confirm-apply', 'revert-apply', 'apply-seconds'])
    assert.equal(h.document.querySelector(`[id="${id}"]`), null, `Direct-save UI must not deploy #${id}.`);
  for (const field of ['pending', 'pendingUnknown', 'pendingToken', 'pendingTimer'])
    assert.equal(Object.hasOwn(h.app.state, field), false, `Direct saves must not create ${field} metadata.`);
  assert.equal(h.requests.some(request => request.action.startsWith('apply.')), false,
    'Direct-save frontend must not poll, confirm or revert device transactions.');
}
const defaultDeviceFetch = (action, options) => jsonResponse(options.method === 'POST'
  ? { applied: true }
  : copy(DEVICE[action]));
const wifiRemovalHarness = fixture => {
  let current = copy(fixture);
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action !== 'wifi') return defaultDeviceFetch(action, options);
    if (options.method === 'GET') return jsonResponse(copy(current));
    const payload = JSON.parse(options.body);
    if (Array.isArray(payload.remove_interfaces)) {
      const ids = new Set(payload.remove_interfaces);
      current.combined = current.combined.filter(pair =>
        !ids.has(pair.interface_2g) || !ids.has(pair.interface_5g));
      current.radios = current.radios.map(radio => ({
        ...radio, interfaces: radio.interfaces.filter(iface => !ids.has(iface.id))
      }));
    } else if (Array.isArray(payload.remove_combined)) {
      const ids = new Set(payload.remove_combined);
      const removed = current.combined.filter(pair => ids.has(pair.id));
      const removedInterfaces = new Set(removed.flatMap(pair => [pair.interface_2g, pair.interface_5g]));
      current.combined = current.combined.filter(pair => !ids.has(pair.id));
      current.radios = current.radios.map(radio => ({
        ...radio, interfaces: radio.interfaces.filter(iface => !removedInterfaces.has(iface.id))
      }));
    }
    return jsonResponse({ applied: true });
  } });
  return { ...h, wifiState: () => copy(current) };
};

// Client fixtures deliberately carry two DHCP services, both blacklist
// families, and an existing per-host DNS override so that quick operations
// cannot accidentally submit only the fields visible in the client table.
const CLIENT_DHCP = copy(DEVICE.dhcp);
CLIENT_DHCP.leases[0].dns = ['9.9.9.9', '2001:4860:4860::8888'];
CLIENT_DHCP.leases.push({ id: 'offline_reservation', name: 'Reserved-Only', mac: '02:11:22:33:44:56',
  ip: '192.168.8.22', netmask: '', disabled: false, dns: ['1.1.1.1'] });
CLIENT_DHCP.servers.push({ ...copy(DEVICE.dhcp.servers[0]), id: 'lan2_server', interface: 'r3g_lan2',
  ipaddr: '192.168.9.1', gateway: '192.168.9.1', dns: ['8.8.8.8', '1.0.0.1'], start: 20, limit: 40 });
const CLIENT_STATUS = {
  hostname: 'device-fixture', clients: [
    { name: 'Dynamic-Client', ip: '192.168.8.21', mac: '02:11:22:33:44:55', expires: 1800003600, interface: 'lan', status: 'dynamic' },
    { name: 'Fixture-NAS', ip: '192.168.8.20', mac: '02:11:22:33:44:54', expires: 1800007200, interface: 'lan', status: 'static' },
    { name: 'Reserved-Only', ip: '192.168.8.22', mac: '02:11:22:33:44:56', expires: null, interface: 'lan', status: 'static' },
    { name: 'Unknown-Interface', ip: '192.168.8.23', mac: '02:11:22:33:44:57', expires: 1800000300, interface: '', status: 'dynamic' }
  ]
};
const CLIENT_TOGGLE_DHCP = copy(CLIENT_DHCP);
CLIENT_TOGGLE_DHCP.blacklist.ipv4.push({ mac: '02:11:22:33:44:55', disabled: false });
CLIENT_TOGGLE_DHCP.blacklist.ipv4.push({ mac: '02:11:22:33:44:57', disabled: true });
const clientFetch = (action, options) => {
  if (options.method === 'GET' && action === 'dhcp') return jsonResponse(copy(CLIENT_DHCP));
  if (options.method === 'GET' && action === 'status') return jsonResponse(copy(CLIENT_STATUS));
  // DHCP-client loading also snapshots ARP capability and VLAN-derived LAN
  // interfaces. Always resolve these GETs: a thrown mock transport is
  // correctly retried forever by the production read-retry policy.
  if (options.method === 'GET' && action === 'arp') return jsonResponse(copy(ARP_DEVICE));
  if (options.method === 'GET' && action === 'vlan') return jsonResponse(copy(DEVICE.vlan));
  return defaultDeviceFetch(action, options);
};
const clientToggleFetch = (action, options) => {
  if (options.method === 'GET' && action === 'dhcp') return jsonResponse(copy(CLIENT_TOGGLE_DHCP));
  if (options.method === 'GET' && action === 'status') return jsonResponse(copy(CLIENT_STATUS));
  if (options.method === 'GET' && action === 'arp') return jsonResponse(copy(ARP_DEVICE));
  if (options.method === 'GET' && action === 'vlan') return jsonResponse(copy(DEVICE.vlan));
  return defaultDeviceFetch(action, options);
};
const arpClientHarness = (arp = ARP_DEVICE, status = CLIENT_STATUS, { failArpPost = false } = {}) => {
  let currentArp = copy(arp);
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action === 'arp' && options.method === 'GET') return jsonResponse(copy(currentArp));
    if (action === 'arp' && options.method === 'POST') {
      if (failArpPost) return {
        ok: false, status: 504,
        text: async () => JSON.stringify({ ok: false, error: { code: 'TIMEOUT', message: 'Synthetic timeout double.' } })
      };
      currentArp = { ...currentArp, entries: copy(JSON.parse(options.body).entries) };
      return jsonResponse({ applied: true });
    }
    if (action === 'vlan' && options.method === 'GET') return jsonResponse(copy(DEVICE.vlan));
    if (action === 'dhcp' && options.method === 'GET') return jsonResponse(copy(CLIENT_DHCP));
    if (action === 'status' && options.method === 'GET') return jsonResponse(copy(status));
    return defaultDeviceFetch(action, options);
  } });
  return { ...h, arpState: () => copy(currentArp) };
};
const clientEntry = (h, ip = '192.168.8.21') => {
  const entry = h.app.state.dhcpClientRows.find(entry => entry.client.ip === ip);
  assert(entry, `Missing client row for ${ip}`);
  return entry;
};
const arpEntryRow = (h, id = 'arp_nas') => {
  const row = h.app.state.arpRows.find(row => row.entry.id === id);
  assert(row, `Missing ARP binding row for ${id}`);
  return row;
};
const wifiInterface = (h, id) => {
  const radio = h.app.state.wifiRows.find(row =>
    row.interfaces.some(iface => iface.original.id === id));
  const iface = radio && radio.interfaces.find(item => item.original.id === id);
  assert(radio && iface, `Missing Wi-Fi interface ${id}`);
  return { radio, iface };
};
const wifiRemoveButton = (radio, iface) => {
  const heading = radio.panel.querySelectorAll('.wifi-interface-heading')
    .find(node => node.textContent.includes(iface.original.id));
  assert(heading, `Missing displayed slot heading for ${iface.original.id}`);
  const button = heading.querySelectorAll('button').find(item =>
    item.dataset.wifiAction === 'remove' || /删除|移除/.test(item.textContent));
  assert(button, `Missing removal control in the selected ${iface.original.id} heading`);
  return button;
};
const staticLeaseDnsInputs = row => {
  assert.equal(row.row.children.length, 7, 'DHCP static rows must match the seven visible table columns.');
  const preferred = row.row.children[4].querySelector('input');
  const alternate = row.row.children[5].querySelector('input');
  assert(preferred, 'Preferred DNS must have a dedicated input cell.');
  assert(alternate, 'Alternate DNS must have a separate input cell.');
  assert.equal(row.dnsPrimary, preferred, 'The row model exposes its preferred DNS input as dnsPrimary.');
  assert.equal(row.dnsAlternate, alternate, 'The row model exposes its backup DNS input as dnsAlternate.');
  return { preferred, alternate };
};
const staticLeaseMask = row => {
  const mask = row.row.children[3].querySelector('input');
  assert(mask, 'Each DHCP static row must have a dedicated subnet-mask input.');
  assert.equal(row.netmask, mask, 'The row model exposes its subnet mask input as netmask.');
  return mask;
};
const staticLeaseRow = (h, id) => {
  const row = h.app.state.leaseRows.find(item => item.id === id);
  assert(row, `Missing static DHCP lease ${id}`);
  return row;
};
const rowButton = (row, label) => {
  const button = row.querySelectorAll('button').find(node => node.textContent === label || node.getAttribute('aria-label') === label);
  assert(button, `Missing row action: ${label}`);
  assert.equal(button.type, 'button');
  return button;
};
const visibleTableRows = table => table.querySelectorAll('tbody tr')
  .filter(row => !row.hidden && !row.parent.hidden);
const expectSameRows = (table, savedRows) => {
  const visible = visibleTableRows(table);
  assert.equal(visible.length, savedRows.length);
  savedRows.forEach((row, i) => assert(visible[i] === row, `Row ${i + 1} must retain its original tr and position`));
};
const rowDataText = row => row.children.filter(node => node.tagName === 'td').slice(0, -1)
  .map(node => node.textContent);
const expectReadOnlyRow = row => {
  assert.equal(row.tagName, 'tr');
  assert.equal(row.querySelectorAll('input, select, textarea').length, 0);
  rowButton(row, '编辑');
};
const openTopAddRow = async (button, table, savedRows) => {
  await button.emit('click');
  const visible = visibleTableRows(table);
  const editor = visible[0];
  assert(editor, 'Add must open a visible row in the table.');
  assert.equal(editor.tagName, 'tr');
  expectSameRows(table, [editor, ...savedRows]);
  rowButton(editor, '加入列表');
  rowButton(editor, '取消');
  return editor;
};
const arpRowControls = row => {
  assert.equal(row.tr.children.length, 6, 'ARP bindings have five data cells and one action cell.');
  const actions = row.tr.children[5].querySelector('.arp-row-actions');
  assert(actions, 'The final ARP cell must contain the shared row-action group.');
  const toggle = actions.querySelector('.table-status-toggle');
  const edit = actions.querySelector('[data-arp-action="edit"]');
  const remove = actions.querySelector('.table-delete-toggle');
  assert(toggle, 'The enable/disable toggle must live beside edit/delete in the action cell.');
  assert(edit, 'The relocated toggle must not replace the edit action.');
  assert(remove, 'The relocated toggle must not replace the confirmed delete action.');
  assert.equal(actions.querySelectorAll('button').length, 3);
  assert.deepEqual(actions.querySelectorAll('button'), [toggle, edit, remove],
    'The action cell order is config toggle, edit, then delete.');
  assert.equal(row.tr.querySelectorAll('button').length, 3,
    'No ARP toggle may remain in a separate data/status cell.');
  assert(row.tr.children.slice(0, 5).every(cell => cell.querySelectorAll('button').length === 0));
  for (const button of [toggle, edit, remove]) assert.equal(button.type, 'button');
  return { toggle, edit, remove };
};

test('demo-only static guidance changes in memory, leaving device guidance intact', () => {
  const demo = harness();
  const device = harness({ demo: false });
  for (const node of demo.document.querySelectorAll('[data-demo-text]')) assert.equal(node.textContent, node.dataset.demoText);
  assert.match(demo.$('network-form').querySelector('.save-bar').textContent, /本页内存/);
  const networkGuidance = device.$('network-form').querySelector('.save-bar p').textContent;
  assert.match(networkGuidance, /保存.*立即应用.*短暂断开.*管理连接/);
  assert.doesNotMatch(networkGuidance, /本页内存|演示/);
  assert.match(demo.$('view-reboot').textContent, /不会重启设备/);
  assert.match(demo.$('reconnect-button').textContent, /本地演示/);
  assert.equal(demo.$('demo-banner').hidden, false);
  assert.equal(device.$('demo-banner').hidden, true);
  assert.equal(device.app.hasDemoStore(), false);
  assert.equal(demo.requests.length + device.requests.length, 0);
});

test('demo DHCP add/save is immediate, local-only, and reports only page-memory changes', async () => {
  const h = harness();
  await load(h, 'dhcp-static');
  const table = h.$('leases-body').parent;
  const savedRows = visibleTableRows(table);
  const before = h.app.collectDhcpStatic().leases.length;
  const editor = await openTopAddRow(h.$('add-lease'), table, savedRows);
  const [name, mac, ip] = editor.querySelectorAll('input');
  name.value = 'Test-NAS'; mac.value = '02:11:22:33:44:55'; ip.value = '192.168.8.20';
  await rowButton(editor, '加入列表').emit('click');
  assert(h.app.state.dirty.has('dhcp-static'));
  assert.match(h.$('dhcp-static-form').querySelector('.save-bar').textContent, /本页内存/);
  await h.app.saveConfiguration(event(), 'dhcp-static');
  assert.equal(h.app.state.dialogOpen, false);
  assert.equal(h.requests.length, 0, 'Demo saves never contact the device.');
  assertNoApplyUI(h);
  assert.equal(h.app.state.config.dhcp.leases.length, before + 1);
  assert.equal(h.app.state.dirty.has('dhcp-static'), false);
  assert.match(h.$('notice-text').textContent, /演示配置.*本页内存.*未写入真实设备/);
  assert.doesNotMatch(h.$('notice-text').textContent, /配置已成功写入设备/);
  assert.equal(h.requests.length, 0);
});

test('all immediate demo saves retain explicit local-only success messages', async () => {
  for (const key of ['firewall', 'system']) {
    const h = harness();
    await load(h, key);
    if (key === 'system') h.$('system-hostname').value = 'Demo-Router';
    else h.$('flow-hardware').checked = true;
    await h.app.saveConfiguration(event(), key);
    assert.equal(h.app.state.dialogOpen, false);
    assert.match(h.$('notice-text').textContent, /演示.*本页内存.*未写入真实设备/);
    assert.equal(h.requests.length, 0);
  }
});

test('demo LAN changes save immediately without real management links or pending UI', async () => {
  const h = harness();
  await load(h, 'network');
  h.$('lan-ipaddr').value = '192.168.9.1';
  await h.app.saveConfiguration(event(), 'network');
  assert.equal(h.app.state.dialogOpen, false);
  assertNoApplyUI(h);
  assert.equal(h.$('notice-text').querySelectorAll('a').length, 0, 'A local demo must not link to a real management address.');
  assert.equal(h.window.location.hostname, '192.168.8.1');
  assert.equal((await h.app.api('network')).lan.ipaddr, '192.168.9.1');
  assert.match(h.$('notice-text').textContent, /演示配置.*本页内存.*未写入真实设备/);
  assert.equal(h.requests.length, 0);
});

test('demo IPv6 status keeps the sample learned route separate from editable static routes', async () => {
  const h = harness();
  const before = await h.app.api('routes');
  assert.deepEqual(copy(before.ipv6), [{ protocol: 'ra', target: '2001:db8:1234:5678::', mask: '64',
    distance: '1', metric: '1024', gateway: 'fe80::a2b3:4cff:fe5d:6e7f', interface: 'wan6' }]);
  assert(!before.routes.some(route => route.family === 'ipv6'));
  const route = { family: 'ipv6', target: '2001:db8:42::', mask: '64', gateway: 'fe80::1', metric: 1, interface: 'lan', enabled: true };
  await h.app.api('routes', { method: 'POST', body: { routes: [route] } });
  const after = await h.app.api('routes');
  assert.deepEqual(copy(after.ipv6.map(row => row.protocol)), ['ra', 'static']);
  assert.equal(after.routes[0].target, route.target);
  await h.app.api('routes', { method: 'POST', body: { routes: [] } });
  assert.deepEqual(copy((await h.app.api('routes')).ipv6), copy(before.ipv6));
  assert.equal(h.requests.length, 0);
});

test('demo Wi-Fi save updates only page memory without a pending/revert transaction', async () => {
  const h = harness();
  await load(h, 'wifi');
  const original = (await h.app.api('wifi')).radios[0].interfaces[0].ssid;
  const iface = h.app.state.wifiRows[0].interfaces[0];
  iface.ssid.value = 'Local-Demo-Only';
  iface.key.value = 'local-test-wifi-secret';
  await h.app.saveConfiguration(event(), 'wifi');
  assert.equal(h.app.state.dialogOpen, false);
  assert.equal(iface.key.value, '', 'Dynamic data-secret fields must also clear after submission');
  assert.doesNotMatch(JSON.stringify(h.app.demoData()), /local-test-wifi-secret/);
  assert.equal((await h.app.api('wifi')).radios[0].interfaces[0].ssid, 'Local-Demo-Only');
  assertNoApplyUI(h);
  assert.notEqual((await h.app.api('wifi')).radios[0].interfaces[0].ssid, original);
  assert.match(h.$('notice-text').textContent, /演示配置.*本页内存.*未写入真实设备/);
  assert.equal(h.requests.length, 0);
});

test('demo configuration saves do not create an expiry rollback transaction', async () => {
  const h = harness();
  await load(h, 'network');
  h.$('lan-ipaddr').value = '192.168.9.1';
  await h.app.saveConfiguration(event(), 'network');
  h.advance(90001);
  assertNoApplyUI(h);
  assert.equal(h.app.state.config.network.lan.ipaddr, '192.168.9.1');
  assert.match(h.$('notice-text').textContent, /演示配置.*本页内存.*未写入真实设备/);
  assert.equal(h.requests.length, 0);
});

test('demo password flow rotates only its local session, accepts byte-valid UTF-8 and clears inputs', async () => {
  const h = harness();
  await load(h, 'system');
  h.$('system-description').value = 'unsaved system description';
  await h.$('system-form').emit('input');
  h.$('password-current').value = 'not-a-real-password';
  h.$('password-new').value = h.$('password-confirm').value = '演示密码'; // 4 characters, 12 UTF-8 bytes.
  const previousCSRF = h.app.state.session.csrf;
  const saving = h.app.savePassword(event());
  assert.match(h.$('dialog-summary').textContent, /演示.*不保存或校验真实设备密码/);
  await confirm(h, saving);
  assert.notEqual(h.app.state.session.csrf, previousCSRF);
  assert.equal(h.$('system-description').value, 'unsaved system description');
  assert(h.app.state.dirty.has('system'));
  for (const node of h.$('password-form').querySelectorAll('[data-secret]')) assert.equal(node.value, '');
  assert.doesNotMatch(JSON.stringify(h.app.demoData()), /not-a-real-password|演示密码/);
  assert.match(h.$('notice-text').textContent, /模拟.*未更改任何真实设备密码/);
  assert.equal(h.requests.length, 0);
});

test('demo reboot is explicit, cancelable and never sends a request; reconnect opens demo login', async () => {
  const h = harness();
  h.app.state.view = 'reboot';
  h.$('reboot-ack').checked = true;
  const cancelled = h.app.reboot(event());
  assert.match(h.$('dialog-summary').textContent, /不会中断真实网络/);
  h.app.finishDialog(false);
  await cancelled;
  assert.equal(h.app.state.rebooting, false);
  await confirm(h, h.app.reboot(event()));
  assert.equal(h.app.state.rebooting, true);
  assert.equal(h.$('reconnect-button').hidden, false);
  assert.match(h.$('reboot-result').textContent, /模拟重启.*未向真实设备发送重启命令/);
  await h.$('reconnect-button').emit('click');
  assert.equal(h.$('app-shell').hidden, true);
  assert.match(h.$('auth-heading').textContent, /本地演示/);
  assert.match(h.$('auth-description').textContent, /不会设置或验证设备密码/);
  h.$('auth-password').value = 'arbitrary-demo-input';
  await h.$('auth-form').emit('submit');
  assert.equal(h.$('app-shell').hidden, false);
  assert.equal(h.$('auth-password').value, '');
  assert.equal(h.requests.length, 0);
});

test('demo logout remains local-only, while dirty page switch discards directly', async () => {
  const h = harness();
  await load(h, 'dhcp');
  await h.$('dhcp-form').emit('input');
  assert(h.app.state.dirty.has('dhcp'));
  const navigating = h.app.navigate('network');
  assert.equal(h.app.state.dialogOpen, false, 'Dirty page switches discard without a prompt.');
  await navigating;
  assert.equal(h.app.state.view, 'network');
  assert.equal(h.$('view-network').hidden, false);
  const leaving = h.app.logout();
  assert.equal(h.app.state.dialogOpen, false, 'Logout does not need a configuration-change confirmation.');
  await leaving;
  assert.match(h.$('auth-message').textContent, /演示会话.*未操作真实设备/);
  assert.equal(h.requests.length, 0);
});

test('navigation resets scroll synchronously after switching views and re-clicking the current page', async () => {
  let complete;
  const response = new Promise(resolve => { complete = resolve; });
  const h = harness({ demo: false, fetchImpl: (action, options) =>
    action === 'network' ? response : defaultDeviceFetch(action, options) });
  h.window.scrollTo = (...args) => {
    h.scrollCalls.push(args);
    assert.equal(h.app.state.view, 'network', 'Scroll reset runs after the destination view is selected.');
    assert.equal(h.$('view-network').hidden, false, 'Scroll reset runs after the destination DOM is shown.');
  };
  const switching = h.document.querySelector('[data-view="network"]').emit('click');
  assert.deepEqual(h.scrollCalls, [[0, 0]], 'The reset must happen before the awaited page response.');
  complete(jsonResponse(copy(DEVICE.network)));
  await switching;
  await settle();
  assert.equal(h.app.state.ready.has('network'), true);

  const demo = harness();
  await load(demo, 'network');
  demo.$('lan-ipaddr').value = '192.168.9.1';
  await demo.$('network-form').emit('input');
  assert(demo.app.state.dirty.has('network'));
  const beforeRequests = demo.requests.length;
  demo.scrollCalls.length = 0;
  await demo.document.querySelector('[data-view="network"]').emit('click');
  assert.deepEqual(demo.scrollCalls, [[0, 0]], 'A current-page click still returns to the top.');
  assert.equal(demo.app.state.dirty.has('network'), true, 'A current-page click must not discard the draft.');
  assert.equal(demo.$('lan-ipaddr').value, '192.168.9.1');
  assert.equal(demo.requests.length, beforeRequests, 'A current-page click must not reload the page.');
});

test('rejected navigation never resets scroll for writes, unauthenticated sessions or reboot state', async () => {
  for (const blocked of ['writing', 'auth', 'reboot']) {
    const h = harness();
    h.app.state.view = 'overview';
    h.scrollCalls.length = 0;
    if (blocked === 'writing') h.app.state.writing = true;
    if (blocked === 'auth') h.app.state.session = { authenticated: false, csrf: '', timeout: 900 };
    if (blocked === 'reboot') h.app.state.rebooting = true;
    await h.app.navigate('network');
    assert.deepEqual(h.scrollCalls, [], blocked + ' navigation must not move the scroll position.');
    assert.equal(h.app.state.view, 'overview');
  }
});

test('navigation remains compatible with a window that has no scrollTo method', async () => {
  const h = harness();
  delete h.window.scrollTo;
  await h.app.navigate('network');
  assert.equal(h.app.state.view, 'network');
  assert.equal(h.$('view-network').hidden, false);
});

const navGroups = [
  ['status', 'overview', 'traffic'],
  ['network', 'network', 'ipv6'],
  ['dhcp', 'dhcp', 'dhcp-static'],
  ['nat', 'nat', 'nat'],
  ['security', 'firewall', 'arp'],
  ['apps', 'dns', 'ddns'],
  ['system', 'system', 'logs']
];

function expectNavGroup(h, group, expanded) {
  const toggle = h.$(`${group}-nav-toggle`);
  const items = h.$(`${group}-nav-items`);
  assert.equal(toggle.getAttribute('aria-controls'), items.id);
  assert.equal(toggle.getAttribute('aria-expanded'), String(expanded), group);
  assert.equal(items.hidden, !expanded, group);
}

for (const [group, firstView, secondView] of navGroups) {
  test(`navigation group ${group} opens its first page, collapses without navigating and opens on direct entry`, async () => {
    const h = harness();
    const toggle = h.$(`${group}-nav-toggle`);
    const items = h.$(`${group}-nav-items`);
    const [first, second] = items.querySelectorAll('[data-view]');
    assert.equal(first.dataset.view, firstView);
    assert.equal(second.dataset.view, secondView);
    assert.equal(h.$('sidebar').querySelectorAll('.nav-group-toggle').length, navGroups.length);
    expectNavGroup(h, group, group === 'status');

    // Wi-Fi stands alone, so every group starts closed for the click under test.
    await h.app.navigate('wifi');
    expectNavGroup(h, group, false);
    toggle.focus();
    await toggle.click();
    assert.equal(h.app.state.view, firstView);
    assert.equal(h.$(`view-${firstView}`).hidden, false);
    assert.equal(first.getAttribute('aria-current'), 'page');
    assert.equal(h.document.activeElement, toggle, 'Opening a group keeps keyboard focus in the sidebar.');
    assert(toggle.classList.contains('has-current'));
    for (const [other] of navGroups) expectNavGroup(h, other, other === group);

    const viewEpoch = h.app.state.viewEpoch;
    const scrollCount = h.scrollCalls.length;
    await toggle.click();
    expectNavGroup(h, group, false);
    assert.equal(h.app.state.view, firstView);
    assert.equal(h.app.state.viewEpoch, viewEpoch);
    assert.equal(h.scrollCalls.length, scrollCount);
    assert.equal(h.$(`view-${firstView}`).hidden, false);
    assert.equal(first.getAttribute('aria-current'), 'page');

    await h.app.navigate('wifi');
    await h.app.navigate(secondView, group === 'nat' ? { natSubview: 'ports' } : {});
    assert.equal(h.app.state.view, secondView);
    assert.equal(h.$(`view-${secondView}`).hidden, false);
    assert.equal(second.getAttribute('aria-current'), 'page');
    assert.equal(first.getAttribute('aria-current'), null);
    assert.equal(h.document.activeElement, h.$('page-title'));
    for (const [other] of navGroups) expectNavGroup(h, other, other === group);
    assert.equal(h.requests.length, 0);
  });
}

test('NAT navigation selects one panel and reopens on rules after collapsing on another subpage', async () => {
  const h = harness();
  const toggle = h.$('nat-nav-toggle');
  const check = (subview, title, canSave) => {
    assert.equal(h.app.state.view, 'nat');
    assert.equal(h.app.state.natSubview, subview);
    assert.equal(h.$('page-title').textContent, title);
    assert.equal(h.$('breadcrumb-page').textContent, title);
    assert.equal(h.$('nat-save-bar').hidden, !canSave);
    for (const panel of h.$('view-nat').querySelectorAll('[data-nat-panel]')) {
      assert.equal(panel.hidden, panel.dataset.natPanel !== subview);
    }
    for (const link of h.$('nat-nav-items').querySelectorAll('[data-nat-subview]')) {
      assert.equal(link.getAttribute('aria-current'), link.dataset.natSubview === subview ? 'page' : null);
    }
  };
  await toggle.click();
  check('rules', 'NAT规则', false);
  for (const [id, subview, title, canSave] of [
    ['nat-nav-port-mapping', 'ports', '端口映射', true],
    ['nat-nav-dmz', 'dmz', 'DMZ主机', true],
    ['nat-nav-upnp', 'upnp', 'UPnP', false]
  ]) {
    await h.$(id).click();
    check(subview, title, canSave);
  }
  await toggle.click();
  expectNavGroup(h, 'nat', false);
  check('upnp', 'UPnP', false);
  await toggle.click();
  expectNavGroup(h, 'nat', true);
  check('rules', 'NAT规则', false);
});

test('mobile menu stays open for group toggles and closes on child or direct page navigation', async () => {
  const h = harness();
  const menu = h.$('menu-toggle');
  const group = h.$('status-nav-toggle');
  const expectMenu = open => {
    assert.equal(menu.getAttribute('aria-controls'), 'sidebar');
    assert.equal(menu.getAttribute('aria-expanded'), String(open));
    assert.equal(h.$('app-shell').classList.contains('nav-open'), open);
  };
  expectMenu(false);
  await menu.click();
  expectMenu(true);
  await menu.click();
  expectMenu(false);
  await menu.click();
  await group.click();
  expectNavGroup(h, 'status', false);
  expectMenu(true);
  await group.click();
  expectNavGroup(h, 'status', true);
  expectMenu(true);
  await h.$('status-nav-items').querySelector('[data-view="overview"]').click();
  assert.equal(h.app.state.view, 'overview');
  expectMenu(false);
  assert.equal(h.document.activeElement, h.$('page-title'));
  await menu.click();
  await h.$('view-overview').querySelector('[data-go="dhcp-static"]').click();
  await settle();
  assert.equal(h.app.state.view, 'dhcp-static');
  expectNavGroup(h, 'dhcp', true);
  expectNavGroup(h, 'status', false);
  expectMenu(false);
  await menu.click();
  await h.$('nat-nav-toggle').click();
  assert.equal(h.app.state.natSubview, 'rules');
  expectMenu(true);
  await h.$('nat-nav-dmz').click();
  assert.equal(h.app.state.natSubview, 'dmz');
  expectNavGroup(h, 'nat', true);
  expectMenu(false);
  assert.equal(h.document.activeElement, h.$('page-title'));
});

test('NTP preset and custom payloads use returned configuration without claiming reachability', async () => {
  const h = harness({ demo: false, fetchImpl: (action, options) =>
    action === 'ntp' ? jsonResponse(copy(NTP_DEVICE)) : defaultDeviceFetch(action, options) });
  await load(h, 'system');
  assert.equal(h.app.state.ntpPreset, 'ntp.tencent.com');
  assert.equal(h.$('ntp-server-preset').value, 'ntp.tencent.com');
  assert.equal(h.document.querySelector('[id="ntp-mode"]'), null);
  assert.doesNotMatch(h.$('view-system').textContent, /配置方式/);
  assert.equal(h.$('ntp-custom-server').hidden, true);
  assert.match(h.$('ntp-capability-notice').textContent, /^$/);
  assert.deepEqual(copy(h.app.collectNtp().servers), ['ntp.tencent.com']);

  h.$('ntp-server-preset').value = 'custom';
  await h.$('ntp-server-preset').emit('change');
  assert.equal(h.app.state.ntpPreset, 'custom');
  assert.equal(h.$('ntp-server').disabled, false);
  h.$('ntp-server').value = 'time.example.net';
  const payload = h.app.collectNtp();
  assert.deepEqual(copy(payload.servers), ['time.example.net']);
  assert.equal(Object.hasOwn(payload, 'available'), false, 'Capability metadata is not a writable NTP field.');
  assert.equal(Object.hasOwn(payload, 'capability'), false);
  assert.equal(h.app.state.dirty.has('system'), true);
  assert.equal(h.requests.filter(request => request.method === 'POST').length, 0);

  // The custom input is nested in the production built-in section.  Checking
  // ancestors makes this regression truthful about effective browser visibility
  // instead of accepting an input whose own hidden property happens to be false.
  let visible = true;
  for (let node = h.$('ntp-server'); node; node = node.parent) visible &&= !node.hidden;
  assert.equal(visible, true, 'Selecting custom must leave the custom address usable.');
});

test('DNS mode changes immediately enable only the controls supported by the selected mode', async () => {
  const h = harness({ demo: false, fetchImpl: (action, options) =>
    action === 'dns' ? jsonResponse(copy(DNS_DEVICE)) : defaultDeviceFetch(action, options) });
  await load(h, 'dns');
  const usable = node => {
    for (let current = node; current; current = current.parent) if (current.hidden) return false;
    return !node.disabled;
  };
  const mode = h.$('dns-mode');
  const setMode = async value => { mode.value = value; await mode.emit('change'); };

  assert.equal(h.$('dns-primary-row').hidden, false);
  assert.equal(h.$('dns-secondary-row').hidden, false);
  assert.equal(usable(h.$('dns-primary')), true,
    'Initial rendering from a returned enabled mode must leave the primary field editable.');
  assert.equal(usable(h.$('dns-secondary')), true);
  assert.match(h.$('dns-mode-help').textContent, /保存时会检查 SmartDNS 是否可用/);
  assert.equal(h.document.querySelector('[id="dns-upstream-port"]'), null, 'The fixed service port has no editable field.');

  await setMode('udp');
  assert.equal(usable(h.$('dns-primary')), true, 'The native DNS server stays editable in UDP mode.');
  assert.equal(usable(h.$('dns-secondary')), true);
  assert.equal(usable(h.$('dns-force-proxy')), false, 'Proxy-only controls must not be active in UDP mode.');
  assert.equal(usable(h.$('dns-serve-expired')), false, 'Expired-cache controls require SmartDNS.');
  assert.equal(usable(h.$('dns-dualstack')), false);
  assert.equal(usable(h.$('dns-intercept')), false);
  assert.equal(h.$('dns-primary-label').textContent, '首选DNS');
  assert.match(h.$('dns-primary-help').textContent, /IPv4 或 IPv6/);

  await setMode('multi');
  assert.equal(usable(h.$('dns-primary')), true);
  assert.equal(usable(h.$('dns-secondary')), true);
  assert.equal(usable(h.$('dns-serve-expired')), true);
  assert.equal(usable(h.$('dns-dualstack')), true);
  assert.equal(usable(h.$('dns-intercept')), true);
  assert.equal(usable(h.$('dns-force-proxy')), false, 'Multi-upstream mode must not expose forced proxy control.');
  assert.match(h.$('dns-mode-help').textContent, /多个上游查询.*1–4 个 IPv4 或 IPv6 地址/);
  assert.equal(h.$('dns-primary').type, 'text');
  assert.match(h.$('dns-primary').placeholder, /223\.5\.5\.5/);
  assert.equal(h.$('dns-primary-label').textContent, '上游DNS1');
  assert.equal(h.$('dns-secondary-label').textContent, '上游DNS2');
  assert.equal(h.$('dns-upstream-3-label').textContent, '上游DNS3');
  assert.equal(h.$('dns-upstream-4-label').textContent, '上游DNS4');

  await setMode('doh');
  assert.equal(usable(h.$('dns-force-proxy')), true, 'DoH may use an explicitly optional proxy.');
  assert.equal(h.$('dns-primary-label').textContent, '上游DoH1');
  assert.equal(h.$('dns-secondary-label').textContent, '上游DoH2');
  assert.equal(h.$('dns-upstream-3-label').textContent, '上游DoH3');
  assert.equal(h.$('dns-upstream-4-label').textContent, '上游DoH4');
  assert.match(h.$('dns-primary').placeholder, /^https:\/\//);
  assert.match(h.$('dns-primary-help').textContent, /HTTPS.*URL/);
  await setMode('proxy');
  assert.equal(usable(h.$('dns-serve-expired')), true);
  assert.equal(h.$('dns-force-proxy').checked, true, 'Proxy mode enforces its required proxy setting.');
  assert.equal(h.$('dns-force-proxy-row').hidden, false);
  assert.equal(h.$('dns-force-proxy').disabled, true,
    'The required proxy toggle is fixed on in proxy mode rather than user-editable.');
  assert.match(h.$('dns-mode-help').textContent, /通过已配置的代理查询.*1–2 个上游 DNS/);

  h.$('dns-enabled').checked = false;
  await h.$('dns-enabled').emit('change');
  assert.equal(usable(h.$('dns-primary')), false);
  assert.equal(usable(h.$('dns-secondary')), false);
  assert.equal(usable(h.$('dns-mode')), false);
  assert.equal(h.$('dns-force-proxy-row').hidden, true);
  assert.equal(h.$('dns-serve-expired-row').hidden, true);
  assert.equal(usable(h.$('dns-intercept')), false);
  assert.equal(posts(h).length, 0, 'Changing DNS modes updates local controls only.');
});

for (const [type, body] of [['rule', 'rules'], ['override', 'overrides']]) {
  test(`DNS new ${type} offers join and cancel and preserves saved entries`, async () => {
    const old = type === 'rule' ? { domain: 'old.example', mode: 'forward', target: 'default' } :
      { domain: 'old.example', ip: '192.0.2.1' };
    const h = dnsHarness({ ...DNS_DEVICE, [body]: [old] });
    await load(h, 'dns');
    const table = h.$(`dns-${body}-body`);
    const saved = table.children[0];
    const add = h.$(`dns-add-${type}`);
    await add.emit('click');
    const row = table.children[1];
    const actions = row.querySelectorAll('button').filter(button => !button.hidden);
    assert.deepEqual(actions.map(button => button.textContent), ['加入列表', '取消']);
    await actions[0].emit('click');
    assert.equal(table.children.length, 2);
    await actions[1].emit('click');
    assert.equal(table.children.length, 1);
    assert(table.children[0] === saved);
    assert.equal(h.app.state.dirty.has('dns'), false);
    await add.emit('click');
    const next = table.children[1];
    const [domain, ip] = next.querySelectorAll('input');
    domain.value = 'new.example';
    if (ip) ip.value = '192.0.2.2';
    await h.app.saveConfiguration(event(), 'dns');
    assert.equal(posts(h).length, 0);
    await next.querySelectorAll('button').find(button => button.textContent === '加入列表').emit('click');
    assert.equal(h.app.state.dirty.has('dns'), true);
    assert.equal(posts(h).length, 0);
    await h.app.saveConfiguration(event(), 'dns');
    assert.deepEqual(posts(h)[0].body[body], [old, { ...old, domain: 'new.example', ...(ip ? { ip: ip.value } : {}) }]);
  });
}

test('DNS domain overrides validate and submit the current {domain,ip} API shape without inventing lookup results', async () => {
  const h = dnsHarness(DNS_DEVICE);
  await load(h, 'dns');
  const add = h.$('dns-add-override');
  await add.emit('click');
  const row = h.$('dns-overrides-body').children.find(item => item.tagName === 'tr' &&
    item.querySelectorAll('input').length >= 2);
  assert(row, 'Adding a DNS override must create editable domain and address fields.');
  const [domain, address] = row.querySelectorAll('input');
  domain.value = 'nas.example.test';
  address.value = '192.168.8.20';
  const expectedOverride = { domain: 'nas.example.test', ip: '192.168.8.20' };
  assert.deepEqual(copy(h.app.collectDns().overrides), [expectedOverride]);

  for (const invalid of [
    ['-bad.example.test', '192.168.8.20'],
    ['nas.example.test', 'not-an-ip'],
    ['nas.example.test', '300.0.0.1']
  ]) {
    domain.value = invalid[0];
    address.value = invalid[1];
    assert.throws(() => h.app.collectDns(), /域名|地址|单播/i,
      'An invalid domain or non-unicast address must block DNS configuration collection.');
  }
  domain.value = expectedOverride.domain;
  address.value = expectedOverride.ip;
  await row.querySelectorAll('button').find(button => button.textContent === '加入列表').emit('click');
  const expected = copy(h.app.collectDns());
  await h.app.saveConfiguration(event(), 'dns');
  assert.equal(posts(h).length, 1);
  assert.equal(posts(h)[0].action, 'dns');
  assert.deepEqual(copy(posts(h)[0].body), expected);
  assert.deepEqual(copy(posts(h)[0].body.overrides), [expectedOverride]);
  assert.deepEqual(Object.keys(posts(h)[0].body.overrides[0]).sort(), ['domain', 'ip'],
    'The current frontend/backend contract uses ip; address remains an unresolved request/schema mismatch.');
  assert.doesNotMatch(h.$('notice-text').textContent, /解析结果|查询成功|响应地址/,
    'Saving a static mapping must not claim a fabricated DNS lookup or client response.');
  assert.equal(h.requests.filter(request => request.method === 'GET' && request.action === 'dns').length, 2);
});

test('SmartDNS list validation enforces URL syntax, manual domain limits and domain duplicates', () => {
  const h = harness({ demo: false });
  const { validDnsListUrl: url, validDnsListDomain: domain } = h.app;
  for (const value of ['https://sub.example.com/list%20a?q=a+b&v=%2F', 'https://EXAMPLE.COM',
    'https://example.com/' + 'a'.repeat(492)]) assert.equal(url(value), true, value);
  for (const value of ['http://example.com/a', 'HTTPS://example.com/a', 'https://example.com:443/a',
    'https://user@example.com/a', 'https://192.0.2.10/a', 'https://foo.home.arpa/a', 'https://foo.local/a',
    'https://a.123/a', 'https://example.com/a#fragment', 'https://example.com/a%zz', 'https://example.com/a%0',
    'https://example.com/a b', 'https://example.com/' + 'a'.repeat(493)]) assert.equal(url(value), false, value);
  for (const value of ['EXAMPLE.com', 'xn--bcher-kva.example', 'host-1', '123.example']) assert.equal(domain(value), true, value);
  for (const value of ['123.456', '12345', 'example.com.', '*.example.com', '-bad.example',
    'bücher.example', 'bad_name.example', 'a'.repeat(64) + '.com']) assert.equal(domain(value), false, value);

  h.app.renderDns(copy(DNS_DEVICE));
  const domains = h.$('dns-whitelist-domains');
  domains.value = 'Example.com\nexample.COM';
  assert.throws(() => h.app.collectDns(), /域名第 2 行重复/);
  assert.equal(h.$('dns-panel-lists').hidden, false, 'Invalid manual domains reveal their tab.');
  assert.equal(h.document.activeElement, domains);
  domains.value = Array.from({ length: 65 }, (_, i) => `d${i}.example`).join('\n');
  assert.throws(() => h.app.collectDns(), /最多 64 条/);
});

test('SmartDNS tabs preserve legacy subscription URLs and AAAA priority in the saved payload', async () => {
  const blacklist = ['https://example.com/Block', 'https://example.com/alternate'];
  const whitelist = ['https://example.com/Allow'];
  const h = dnsHarness({ ...DNS_DEVICE, blacklist_urls: blacklist, whitelist_urls: whitelist });
  await load(h, 'dns');
  assert.equal(h.$('dns-cache-size').value, '1500');
  assert.equal(h.$('dns-panel-settings').hidden, false);
  assert.equal(h.$('dns-panel-lists').hidden, true);
  await h.$('dns-tab-lists').emit('click');
  assert.equal(h.$('dns-tab-lists').getAttribute('aria-selected'), 'true');
  assert.equal(h.$('dns-panel-settings').hidden, true);
  for (const [list, urls] of [['blacklist', blacklist], ['whitelist', whitelist]]) {
    const table = h.$(`dns-${list}-subscriptions`);
    for (const url of urls) assert(table.textContent.includes(url), `${list} must display the legacy URL`);
    const add = h.$(`dns-add-${list}-subscription`);
    assert(add.disabled || add.hidden, 'Legacy URLs must be read-only');
    for (const button of table.querySelectorAll('[data-dns-subscription-action]')) assert(button.disabled || button.hidden);
  }
  h.$('dns-blacklist-domains').value = 'Block.Example';
  h.$('dns-whitelist-domains').value = 'Allow.Example';
  await h.$('dns-tab-settings').emit('click');
  h.$('dns-dualstack').checked = true;
  h.$('dns-intercept').checked = true;
  h.$('dns-block-aaaa').checked = true;
  await h.$('dns-block-aaaa').emit('change');
  assert.match(h.$('dns-dualstack-help').textContent, /AAAA 过滤.*保存后暂停双栈优选.*保留本项设置/);
  assert.equal(h.$('dns-dualstack').checked, true);
  h.$('dns-mode').value = 'udp';
  await h.$('dns-mode').emit('change');
  assert.equal(h.app.collectDns().intercept, false);
  h.$('dns-mode').value = 'multi';
  await h.$('dns-mode').emit('change');
  await h.app.saveConfiguration(event(), 'dns');
  assert.equal(posts(h).length, 1);
  const { body } = posts(h)[0];
  assert.equal(Object.hasOwn(body, 'upstream_port'), false);
  assert.deepEqual([body.block_aaaa, body.dualstack, body.intercept], [true, true, true]);
  assert.deepEqual(body.blacklist_urls, blacklist);
  assert.deepEqual(body.whitelist_urls, whitelist);
  assert.equal(Object.hasOwn(body, 'blacklist_subscriptions'), false);
  assert.equal(Object.hasOwn(body, 'whitelist_subscriptions'), false);
  assert.deepEqual(body.blacklist_domains, []);
  assert.deepEqual(body.whitelist_domains, []);
  await h.$('dns-tab-lists').emit('click');
  await h.$('dns-save-domains').emit('click');
  assert.deepEqual(posts(h)[1].body.blacklist_domains, ['block.example']);
  assert.deepEqual(posts(h)[1].body.whitelist_domains, ['allow.example']);
});

for (const list of ['blacklist', 'whitelist']) {
  test(`DNS subscription ${list} edits the second tr in place and cancel restores the original row`, async () => {
    const subscriptions = ['First', 'Second', 'Third'].map((name, i) =>
      dnsSubscription(name, `${list}-${i}.txt`, { count: i + 10, updated_at: 1800000000 + i }));
    const key = `${list}_subscriptions`;
    const h = dnsHarness({ ...DNS_SUBSCRIPTION_DEVICE, [key]: subscriptions });
    await load(h, 'dns');
    await h.$('dns-tab-lists').emit('click');
    const table = h.$(`dns-${list}-subscriptions`).parent;
    const savedRows = visibleTableRows(table);
    assert.equal(savedRows.length, 3);
    const original = savedRows.map(rowDataText);
    const second = savedRows[1];
    await dnsAction(h, list, 'edit', 1).emit('click');
    expectSameRows(table, savedRows);
    const name = h.$(`dns-${list}-subscription-name`);
    const url = h.$(`dns-${list}-subscription-url`);
    assert(name.closest('tr') === second && url.closest('tr') === second);
    assert.equal(name.value, subscriptions[1].name);
    assert.equal(url.value, subscriptions[1].url);
    name.value = 'Discarded name';
    url.value = 'https://lists.example.org/discard.txt';
    for (const index of [0, 2]) {
      assert.deepEqual(rowDataText(savedRows[index]), original[index]);
      assert.equal(savedRows[index].querySelectorAll('input').length, 0);
    }
    const cancel = h.$(`dns-${list}-subscription-cancel`);
    assert(cancel.closest('tr') === second);
    await cancel.emit('click');
    expectSameRows(table, savedRows);
    assert.deepEqual(savedRows.map(rowDataText), original);
    assert.equal(second.querySelectorAll('input').length, 0);
    assert(dnsAction(h, list, 'edit', 1).closest('tr') === second);
    assert.deepEqual(copy(h.app.collectDns()[key]), subscriptions.map(dnsSubscriptionPayload));
    assert.equal(h.app.state.dirty.has('dns'), false);
    assert.equal(posts(h).length, 0);
  });
}

test('DNS subscription forms immediately save each add, rename, disable and confirmed removal', async () => {
  const saved = dnsSubscription('Block', 'Block.txt', { count: 12, updated_at: 1800000000 });
  const removed = dnsSubscription('Remove me', 'remove.txt');
  const allow = dnsSubscription('Allow', 'allow.txt');
  const added = dnsSubscription('Case-sensitive path', 'block.txt');
  const h = dnsHarness({ ...DNS_SUBSCRIPTION_DEVICE, blacklist_subscriptions: [saved, removed] });
  await load(h, 'dns');
  await h.$('dns-tab-lists').emit('click');
  await h.$('dns-add-whitelist-subscription').emit('click');
  h.$('dns-whitelist-subscription-name').value = 'Discarded name';
  h.$('dns-whitelist-subscription-url').value = 'https://lists.example.org/discard.txt';
  await h.$('dns-whitelist-subscription-cancel').emit('click');
  assert.deepEqual(copy(h.app.collectDns().whitelist_subscriptions), []);
  await stageDnsSubscription(h, 'whitelist', allow);
  await stageDnsSubscription(h, 'blacklist', added);
  await stageDnsSubscription(h, 'blacklist', { ...saved, name: 'Renamed block' }, 0);
  await dnsAction(h, 'blacklist', 'toggle').emit('click');
  const deleting = dnsAction(h, 'blacklist', 'delete', 1).emit('click');
  if (h.app.state.dialogOpen) h.app.finishDialog(true);
  await deleting;
  await settle();
  assert.deepEqual(posts(h).map(request => request.action), Array(5).fill('dns'));
  assert.equal(h.app.state.dirty.has('dns'), false);
  assert.deepEqual(copy(h.app.state.config.dns.blacklist_subscriptions).map(item => item.url), [saved.url, added.url]);
  h.$('dns-blacklist-domains').value = 'Ads.Example';
  await h.$('dns-save-domains').emit('click');
  assert.equal(posts(h).length, 6);
  const { body } = posts(h)[5];
  assert.deepEqual(body.blacklist_subscriptions, [dnsSubscriptionPayload({ ...saved, name: 'Renamed block', enabled: false }),
    dnsSubscriptionPayload(added)]);
  assert.deepEqual(body.whitelist_subscriptions, [dnsSubscriptionPayload(allow)]);
  assert.deepEqual(body.blacklist_domains, ['ads.example']);
  assert.equal(Object.hasOwn(body, 'blacklist_urls'), false);
  assert.equal(Object.hasOwn(body, 'whitelist_urls'), false);
});

test('DNS subscription editor rejects duplicate and invalid URLs and caps each list at four entries', async () => {
  const saved = dnsSubscription('Block', 'Block.txt');
  const h = dnsHarness({ ...DNS_SUBSCRIPTION_DEVICE, blacklist_subscriptions: [saved] });
  await load(h, 'dns');
  await h.$('dns-tab-lists').emit('click');
  for (const candidate of [{ name: 'Bad address', url: 'http://lists.example.org/invalid.txt' },
    { ...saved, name: 'Same address' }]) {
    await stageDnsSubscription(h, 'blacklist', candidate);
    assert.equal(h.$('dns-blacklist-subscription-editor').hidden, false);
    assert.equal(posts(h).length, 0);
    await h.$('dns-blacklist-subscription-cancel').emit('click');
    assert.deepEqual(copy(h.app.collectDns().blacklist_subscriptions), [dnsSubscriptionPayload(saved)]);
  }
  for (const i of [2, 3, 4]) await stageDnsSubscription(h, 'blacklist', dnsSubscription(`Block ${i}`, `${i}.txt`));
  assert.equal(h.app.collectDns().blacklist_subscriptions.length, 4);
  assert.equal(h.$('dns-add-blacklist-subscription').disabled, true);
  assert.equal(h.$('dns-add-whitelist-subscription').disabled, false);
  assert.equal(posts(h).length, 3);
});

test('DNS refresh updates saved subscription metadata while preserving unsaved DNS fields and rows', async () => {
  const saved = dnsSubscription('Block', 'block.txt', { count: 12, updated_at: 1799000000 });
  const disabled = dnsSubscription('Disabled', 'disabled.txt', { enabled: false });
  const draft = dnsSubscription('Draft', 'new.txt');
  const refreshed = { count: 47, updated_at: 1800000000 };
  const displayTime = seconds => new Date(seconds * 1000).toLocaleString('zh-CN', { hour12: false });
  const h = dnsHarness({ ...DNS_SUBSCRIPTION_DEVICE, blacklist_subscriptions: [saved, disabled] }, refreshed);
  await load(h, 'dns');
  await h.$('dns-tab-lists').emit('click');
  const body = h.$('dns-blacklist-subscriptions');
  assert.deepEqual(rowDataText(body.children[0]), [saved.name, saved.url, String(saved.count), displayTime(saved.updated_at)]);
  const expectRefreshBlocked = async (list, index) => {
    const refresh = dnsAction(h, list, 'refresh', index);
    assert.equal(refresh.disabled, true);
    const requestCount = h.requests.length;
    await refresh.emit('click');
    assert.equal(h.requests.length, requestCount);
  };
  await expectRefreshBlocked('blacklist', 1);
  await h.$('dns-add-whitelist-subscription').emit('click');
  h.$('dns-whitelist-subscription-name').value = draft.name;
  h.$('dns-whitelist-subscription-url').value = draft.url;
  h.$('dns-blacklist-domains').value = 'draft.example';
  await h.$('dns-form').emit('input', { target: h.$('dns-blacklist-domains') });
  h.$('dns-primary').value = '9.9.9.9';
  const before = copy(h.app.collectDns());
  const refresh = dnsAction(h, 'blacklist', 'refresh').emit('click');
  if (h.app.state.dialogOpen) h.app.finishDialog(true);
  await refresh;
  await settle();
  assert.deepEqual(h.requests.map(({ action, method }) => [action, method]),
    [['dns', 'GET'], ['dns.refresh', 'POST'], ['dns', 'GET']]);
  assert.deepEqual(posts(h)[0].body, { list: 'blacklist', url: saved.url });
  assert.deepEqual(rowDataText(body.children[0]), [saved.name, saved.url, String(refreshed.count), displayTime(refreshed.updated_at)],
    'The row must display the freshly read domain count and update time');
  assert.deepEqual(copy(h.app.collectDns()), before);
  assert.equal(h.app.state.dirty.has('dns'), true);
  h.$('dns-mode').value = 'udp';
  await h.$('dns-mode').emit('change');
  assert.equal(dnsAction(h, 'blacklist', 'refresh').disabled, false);
  assert.equal(h.$('dns-whitelist-subscription-url').value, draft.url);
});

test('Demo DNS cannot refresh subscriptions or send them to the router', async () => {
  const h = harness();
  const block = dnsSubscription('Demo block', 'demo.txt');
  const dns = h.app.demoData().dns;
  Object.assign(dns, { enabled: true, mode: 'multi', blacklist_subscriptions: [block], whitelist_subscriptions: [] });
  await load(h, 'dns');
  await h.$('dns-tab-lists').emit('click');
  const refresh = dnsAction(h, 'blacklist', 'refresh');
  assert.equal(refresh.disabled, true);
  await refresh.emit('click');
  assert.equal(h.requests.length, 0);
  assert.equal(h.app.state.dirty.has('dns'), false);
});

test('DDNS empty list has no result polling; populated rows remain unknown without exact backend result evidence', async () => {
  const h = harness({ demo: false, fetchImpl: (action, options) =>
    action === 'ddns' ? jsonResponse(ddnsDevice([])) : defaultDeviceFetch(action, options) });
  await h.app.navigate('ddns');
  assert.deepEqual(h.requests.map(request => [request.action, request.method]), [['ddns', 'GET']]);
  assert.equal(h.$('ddns-body').children[0].children[0].colSpan, 10);
  assert.equal(h.$('ddns-body').querySelectorAll('button').length, 0);
  for (const request of h.requests)
    assert.doesNotMatch(request.action, /status|result|update/i,
      'An empty services list must not start update-result or status requests.');
  assert.equal([...h.timers.values()].some(timer => timer.action && /ddns/i.test(timer.action)), false,
    'No DDNS-specific status/update timer may be scheduled for an empty list.');

  const ipv6 = { ...DDNS_SERVICE, id: 'fixture_ddns_v6', name: 'Home-IPv6', provider: 'cloudflare',
    domain: 'home@example.test', use_ipv6: true, interface: 'wan6', ip_network: 'wan6' };
  const populated = harness({ demo: false, fetchImpl: (action, options) =>
    action === 'ddns' ? jsonResponse(ddnsDevice([DDNS_SERVICE, ipv6])) : defaultDeviceFetch(action, options) });
  await populated.app.navigate('ddns');
  const rows = populated.$('ddns-body').children;
  assert.equal(rows.length, 2);
  for (const [index, [recordType, iface]] of [['A（IPv4）', 'wan'], ['AAAA（IPv6）', 'wan6']].entries()) {
    const cells = rows[index].children;
    assert.equal(cells.length, 10);
    assert.equal(cells[5].textContent, recordType);
    assert.equal(cells[6].textContent, iface);
    assert.match(cells[8].textContent, /未知|未提供运行证据/);
    assert.doesNotMatch(cells[8].textContent, /成功|已更新|在线/);
  }
  assert.deepEqual(populated.requests.map(request => [request.action, request.method]), [['ddns', 'GET']]);
  assert.equal(populated.app.state.ddnsRows[0].service.id, DDNS_SERVICE.id);
  await populated.app.state.ddnsRows[1].edit.emit('click');
  const { family } = populated.app.state.ddnsEditor;
  assert.equal(family.getAttribute('aria-label'), 'DDNS 记录类型');
  assert.equal(family.value, 'ipv6');
  assert.deepEqual(Array.from(family.options, option => [option.value, option.textContent]),
    [['ipv4', 'A（IPv4）'], ['ipv6', 'AAAA（IPv6）']]);
  assert.equal(posts(populated).length, 0);
});

test('DDNS status toggle and confirmed removal immediately use the saved services baseline', async () => {
  const saved = { ...copy(DDNS_SERVICE), enabled: true, update_url_set: true };
  let current = ddnsDevice([saved]);
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action !== 'ddns') return defaultDeviceFetch(action, options);
    if (options.method === 'POST') {
      const submitted = JSON.parse(options.body).services;
      current = {
        ...current,
        services: submitted.map(item => ({
          ...(current.services.find(service => service.id === item.id) || {}),
          ...item
        }))
      };
      return jsonResponse({ applied: true });
    }
    return jsonResponse(copy(current));
  } });
  await h.app.navigate('ddns');
  const { edit, toggle, remove: deleteButton } = h.app.state.ddnsRows[0];
  for (const [button, action] of [[edit, '编辑'], [toggle, '停用'], [deleteButton, '删除']]) {
    const label = button.querySelector('.row-icon-label');
    assert.equal(label.textContent, action);
    if (button === toggle) {
      assert.equal(button.classList.contains('table-status-toggle'), true);
      assert.equal(button.querySelector('svg'), null);
      assert.equal(button.getAttribute('aria-label'), '停用 DDNS 条目状态');
      assert.equal(button.getAttribute('aria-pressed'), 'true');
      assert.match(button.title, /状态/);
    } else {
      assert.equal(button.querySelector('svg').getAttribute('aria-hidden'), 'true');
      assert.ok(button.querySelector('svg path').getAttribute('d'));
      assert.equal(button.getAttribute('aria-label'), `${action} DDNS 条目 ${saved.name}`);
      assert.equal(button.title, action);
    }
  }
  h.app.state.dirty.add('network');
  await h.app.state.ddnsRows[0].toggle.emit('click');
  await settle();
  const disabled = {
    id: saved.id, name: saved.name, provider: saved.provider, domain: saved.domain,
    lookup_host: saved.lookup_host, ip_source: saved.ip_source, interface: saved.interface,
    ip_network: saved.ip_network, use_ipv6: saved.use_ipv6, enabled: false
  };
  assert.equal(posts(h).length, 1, 'A saved DDNS status action immediately POSTs once.');
  assert.equal(posts(h)[0].action, 'ddns');
  assert.deepEqual(copy(posts(h)[0].body), { services: [disabled] },
    'The full service identity is retained while only enabled changes; secrets are not submitted.');
  assert.equal(current.services[0].enabled, false);
  assert.equal(h.app.state.ddnsRows[0].toggle.getAttribute('aria-label'), '启用 DDNS 条目状态');
  assert.equal(h.app.state.ddnsRows[0].toggle.getAttribute('aria-pressed'), 'false');
  assert.equal(h.app.state.dirty.has('network'), true);

  const remove = h.app.state.ddnsRows[0].remove;
  const cancelled = remove.emit('click');
  assert(h.app.state.dialogOpen);
  h.app.finishDialog(false);
  await cancelled;
  await settle();
  assert.equal(posts(h).length, 1, 'Canceling DDNS deletion never POSTs.');
  const deleting = h.app.state.ddnsRows[0].remove.emit('click');
  assert(h.app.state.dialogOpen);
  h.app.finishDialog(true);
  await deleting;
  await settle();
  assert.equal(posts(h).length, 2, 'Confirmed saved DDNS deletion immediately POSTs.');
  assert.deepEqual(copy(posts(h)[1].body), { services: [] });
  assert.deepEqual(current.services, []);
  assert.equal(h.app.state.dirty.has('network'), true);
  assert.equal(posts(h).some(request => request.action === 'network'), false);
  assertNoApplyUI(h);
});

test('DDNS browser-local import/export is bounded, secret-free, schema-checked, draft-only and network-free', async () => {
  const h = harness({ demo: false, fetchImpl: (action, options) =>
    action === 'ddns' ? jsonResponse(ddnsDevice([])) : defaultDeviceFetch(action, options) });
  assert.equal(h.app.validConfig('ddns', ddnsDevice([])), true,
    'Synthetic DDNS capability fixture must satisfy the implemented GET schema.');
  await h.app.navigate('ddns');
  assert.equal(h.$('ddns-import').disabled, false);
  assert.equal(h.$('ddns-export').disabled, true, 'There is nothing to export before an entry is imported or created.');
  assert.equal(h.$('ddns-import-file').type, 'file');
  assert.equal(h.$('ddns-import-file').hasAttribute('accept'), true);

  const importedService = {
    name: 'Office-DDNS', provider: 'custom', domain: 'office.example.test',
    lookup_host: 'office.example.test', use_ipv6: false
  };
  const template = { format: 'r3g-lite-ddns-template', version: 1, services: [importedService] };
  const selectedFiles = [ { size: 1024, text: async () => JSON.stringify(template) } ];
  h.$('ddns-import-file').files = selectedFiles;
  await h.app.importDdnsFile(selectedFiles[0]);
  assert.equal(h.app.state.ddnsDraft.length, 1);
  assert.equal(h.app.state.ddnsDraft[0].enabled, false);
  assert.equal(h.app.state.ddnsDraft[0].interface, 'wan');
  assert.equal(h.app.state.dirty.has('ddns'), true);
  assert.equal(posts(h).length, 0, 'Import only stages a local draft.');

  assert.equal(h.$('ddns-export').disabled, false);
  await h.$('ddns-export').emit('click');
  assert.equal(h.generatedBlobs.length, 1);
  assert.equal(h.document.downloads.length, 1);
  assert.match(h.document.downloads[0].download, /\.json$/);
  const exportedText = await h.generatedBlobs[0].text();
  assert(Buffer.byteLength(exportedText, 'utf8') <= 16384);
  const exported = JSON.parse(exportedText);
  assert.deepEqual(Object.keys(exported).sort(), ['format', 'services', 'version']);
  assert.deepEqual(exported.services, [importedService]);
  for (const secret of ['username', 'password', 'token', 'update_url', 'secret'])
    assert.equal(exportedText.toLowerCase().includes(secret), false, `Export must omit ${secret}.`);
  assert.equal(posts(h).length, 0);
  assert.deepEqual(h.requests.map(request => [request.action, request.method]), [['ddns', 'GET']]);

  for (const invalid of [
    { ...template, extra: true },
    { ...template, services: [{ ...importedService, password: 'private' }] },
    { ...template, services: [{ ...importedService, unknown: true }] },
    { ...template, services: Array.from({ length: 9 }, (_, index) => ({
      ...importedService, name: 'Office-' + index, domain: `office${index}.example.test`
    })) }
  ]) {
    const before = copy(h.app.state.ddnsDraft);
    const invalidFile = { size: 1024, text: async () => JSON.stringify(invalid) };
    await h.app.importDdnsFile(invalidFile);
    assert.deepEqual(copy(h.app.state.ddnsDraft), before, 'Invalid import must leave the current draft untouched.');
    assert.equal(posts(h).length, 0);
  }
  const beforeOversize = copy(h.app.state.ddnsDraft);
  const oversizedFile = { size: 16385, text: async () => { assert.fail('Oversized file must not be read.'); } };
  await h.app.importDdnsFile(oversizedFile);
  assert.deepEqual(copy(h.app.state.ddnsDraft), beforeOversize);
  assert.equal(posts(h).length, 0);
  assert.doesNotMatch(JSON.stringify(h.requests), /cloud|https?:|fetch/i,
    'Import/export must not contact cloud services or issue network requests.');
});

test('WOL omits IPv4 while retaining online tri-state and one real wake action in five-column rows', () => {
  const h = harness({ demo: false });
  h.app.state.view = 'wol';
  h.app.state.wolReady = true;
  h.app.renderWol({ available: true, devices: [
    { id: 'online', name: 'Online-NAS', ip: '192.168.8.20', mac: '02:11:22:33:44:54', interface: 'lan', online: true },
    { id: 'offline', name: 'Offline-TV', ip: '192.168.8.21', mac: '02:11:22:33:44:55', interface: 'lan', online: false },
    { id: 'unknown', name: 'Unknown-Host', ip: '192.168.8.22', mac: '02:11:22:33:44:56', interface: 'lan', online: null }
  ] });
  assert.deepEqual(h.$('wol-devices-table').querySelectorAll('thead th').map(node => node.textContent),
    ['设备名称', 'MAC 地址', '接口', '在线状态', '操作']);
  const rows = h.$('wol-devices-body').children;
  assert.equal(rows.length, 3);
  assert.deepEqual(rows.map(row => row.children[3].textContent), ['在线', '离线', '未知']);
  for (const row of rows) {
    assert.equal(row.children.length, 5);
    assert.equal(row.children[4].querySelectorAll('button').length, 1,
      'Each static target must retain an actual wake button in its action cell.');
    assert.equal(row.children[4].querySelector('button').disabled, false);
    assert(!row.children.some(cell => cell.textContent.includes('192.168.8.')),
      'IPv4 may remain in the API but must not be shown as a WOL table column or cell.');
  }
  assert.equal(h.app.state.wolAvailable, true);
  assert.equal(h.requests.length, 0, 'Rendering observations must not send a wake request.');
  h.app.renderWol({ available: true, devices: [] });
  assert.equal(h.$('wol-devices-body').children.length, 1);
  assert.equal(h.$('wol-devices-body').children[0].children[0].colSpan, 5,
    'The empty WOL state spans the five visible columns after IPv4 removal.');
});

test('WOL row action posts that row MAC without changing the manual target or selection', async () => {
  const h = harness({ demo: false, fetchImpl: (action, options, requests) =>
    action === 'wol' && options.method === 'POST'
      ? jsonResponse({ sent: requests.filter(request => request.method === 'POST').length !== 2 })
      : action === 'wol' ? jsonResponse({ available: true, known_devices: [
        { id: 'row-one', name: 'NAS', mac: '02:11:22:33:44:54', interface: 'lan', online: true }
      ] }) : defaultDeviceFetch(action, options) });
  await h.app.navigate('wol');
  const manual = h.$('wol-mac');
  manual.value = '02:AA:BB:CC:DD:EE';
  h.app.state.wolSelectedMac = '02:AA:BB:CC:DD:EE';
  const rowButton = h.$('wol-devices-body').querySelector('[data-wol-action="wake"]');
  await rowButton.emit('click');
  assert.deepEqual(copy(posts(h).map(request => request.body)), [{ mac: '02:11:22:33:44:54' }]);
  assert.equal(posts(h)[0].headers['X-CSRF-Token'], 'initial-test-csrf');
  assert.equal(manual.value, '02:AA:BB:CC:DD:EE');
  assert.equal(h.app.state.wolSelectedMac, '02:AA:BB:CC:DD:EE');
  assert.equal(posts(h).length, 1, 'The row action sends exactly one POST.');

  await rowButton.emit('click');
  assert.match(h.$('notice-text').textContent, /未自动重试|不会自动重试/);
  assert.equal(posts(h).length, 2, 'An unconfirmed send produces no additional POST.');

  const form = h.$('wol-form');
  manual.value = 'ff:ff:ff:ff:ff:ff';
  await manual.emit('input');
  assert.equal((await form.emit('submit')).defaultPrevented, true);
  assert.equal(posts(h).length, 2, 'Invalid manual MACs produce no POST.');
  manual.value = '02:AA:BB:CC:DD:EE';
  await manual.emit('input');
  await form.emit('submit');
  assert.deepEqual(posts(h)[2].body, { mac: '02:AA:BB:CC:DD:EE' });
});

test('live status uses 3-second polling and DHCP keeps 5 seconds with a collapsed initial menu', async () => {
  const h = harness({ demo: false, fetchImpl: clientFetch });
  const toggle = h.$('dhcp-nav-toggle');
  assert.equal(toggle.getAttribute('aria-expanded'), 'false');
  assert.equal(h.$('dhcp-nav-items').hidden, true);
  await toggle.emit('click');
  assert.equal(toggle.getAttribute('aria-expanded'), 'true');
  assert.equal(h.$('dhcp-nav-items').hidden, false);
  const statusReads = () => h.requests.filter(request => request.action === 'status').length;
  for (const [view, delay] of Object.entries({ overview: 3000, traffic: 3000, 'dhcp-clients': 5000, 'dhcp-blacklist': 5000 })) {
    await h.app.navigate(view, { initial: view === 'overview' });
    const id = h.app.state.statusTimer;
    const timer = h.timers.get(id);
    assert.equal(timer?.delay, delay, view);
    const before = statusReads();
    h.advance(delay);
    await timer.callback();
    assert.equal(statusReads(), before + 1, view);
    assert.equal(h.timers.has(id), false);
    assert.equal(h.timers.get(h.app.state.statusTimer).delay, delay);
  }
  const timer = h.timers.get(h.app.state.statusTimer);
  const before = statusReads();
  h.document.hidden = true;
  await timer.callback();
  assert.equal(statusReads(), before, 'A timer that races with visibility changes makes no request.');
  assert.equal(h.app.state.statusTimer, null);
});

for (const [view, tab, bodyId, failed] of [
  ['overview', null, 'clients-body', false],
  ['traffic', 'ipv4', 'traffic-ipv4-body', false],
  ['traffic', 'ipv6', 'traffic-ipv6-body', false],
  ['traffic', 'ipv4', 'traffic-ipv4-body', true]
]) {
  test(`live status preserves page and table scroll on ${view}${tab ? ' ' + tab : ''} ${failed ? 'read failure' : 'refresh'}`, async () => {
    const status = name => ({
      clients: [{ ...CLIENT_STATUS.clients[0], name }],
      device_traffic_status: { status: 'available' },
      device_traffic: [{ name, ip: '192.168.8.21', online: true }],
      device_traffic_ipv6_status: { identity_status: 'available', conntrack_status: 'available' },
      device_traffic_ipv6: [{ name, ip: '2001:db8::21', online: true, evidence: 'fixture' }]
    });
    let pollResponse;
    const h = harness({ demo: false, fetchImpl: (action, options) => action === 'status'
      ? pollResponse || jsonResponse(status('Before-poll')) : defaultDeviceFetch(action, options) });
    h.$('app-shell').hidden = false;
    await h.app.navigate(view, { initial: view === 'overview' });
    if (tab) await h.$('traffic-tab-' + tab).emit('click');

    const page = h.document.scrollingElement = h.document.querySelector('html');
    const body = h.$(bodyId);
    const table = body.closest('.table-scroll');
    assert(table, 'The rendered table has a scroll container.');
    assert.match(body.textContent, /Before-poll/);
    const setScroll = (node, left, top) => { node.scrollLeft = left; node.scrollTop = top; };
    const getScroll = node => [node.scrollLeft, node.scrollTop];
    const shifts = new Set();
    const shiftOnReplace = (target, scroller, left, top) => {
      const replace = target.replaceChildren.bind(target);
      target.replaceChildren = (...nodes) => {
        replace(...nodes);
        setScroll(scroller, left, top);
        shifts.add(scroller);
      };
    };
    // Simulate layout moving the table scroll when rows are replaced and the
    // page scroll when the connection banner is updated later in the render.
    shiftOnReplace(body, table, 2, 0);
    shiftOnReplace(h.$('connection-banner'), page, 0, 29);
    setScroll(page, 12, 140);
    setScroll(table, 9, 37);

    let respond;
    pollResponse = new Promise(resolve => { respond = resolve; });
    const timer = h.timers.get(h.app.state.statusTimer);
    assert.equal(timer?.delay, 3000);
    const priorReads = h.requests.length;
    h.advance(timer.delay);
    const refreshing = timer.callback();
    assert.equal(h.requests.length, priorReads + 1);
    assert.equal(h.requests.at(-1).action, 'status');
    assert.match(body.textContent, /Before-poll/);

    // Scroll again while the response is pending. The new positions must win.
    setScroll(page, 47, 281);
    setScroll(table, 101, 73);
    respond(failed ? {
      ok: false, status: 400,
      text: async () => JSON.stringify({ ok: false, error: { code: 'FIXTURE_STATUS_UNAVAILABLE', message: 'fixture read failed' } })
    } : jsonResponse(status('After-poll')));
    await refreshing;

    assert(shifts.has(page) && shifts.has(table), 'Both scroll positions changed during the render.');
    assert.deepEqual(getScroll(page), [47, 281], 'Restore both page coordinates captured when the response arrived.');
    assert.deepEqual(getScroll(table), [101, 73], 'Restore both table coordinates captured when the response arrived.');
    assert.match(body.textContent, failed ? /Before-poll/ : /After-poll/);
    assert.equal(h.$('connection-banner').hidden, !failed);
    if (failed) assert.match(h.$('connection-banner').textContent, /fixture read failed/);
    assert.equal(h.timers.get(h.app.state.statusTimer)?.delay, 3000);
  });
}

test('ARP rows use only VLAN-derived LAN interfaces and keep six columns with all binding actions together', async () => {
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action === 'arp') return jsonResponse(copy(ARP_DEVICE));
    if (action === 'vlan') return jsonResponse(copy(DEVICE.vlan));
    return defaultDeviceFetch(action, options);
  } });
  const headers = () => h.$('arp-bindings-table').querySelectorAll('thead th').map(node => node.textContent);
  assert.deepEqual(headers(), ['设备名称', 'IPv4 地址', 'MAC 地址', '接口', '绑定类型', '操作']);
  assert.equal(h.$('arp-bindings-body').getAttribute('data-empty-colspan'), '6');
  assert.equal(h.$('arp-bindings-body').children[0].children[0].getAttribute('colspan'), '6');
  await h.app.navigate('arp');
  assert.deepEqual(copy(h.app.state.arpInterfaces), ['lan', 'r3g_lan2']);
  assert.equal(h.app.state.arpAvailable, true);
  assert.deepEqual(copy(h.$('arp-entry-interface').options.map(option => option.value)), ['lan', 'r3g_lan2']);
  assert.deepEqual(headers(), ['设备名称', 'IPv4 地址', 'MAC 地址', '接口', '绑定类型', '操作']);
  assert(!headers().includes('状态') && !headers().includes('在线状态'),
    'An ARP enable flag is configuration, not an online-status column.');
  assert.equal(h.app.state.arpRows.length, 1);
  const row = arpEntryRow(h);
  assert.deepEqual(row.tr.children.slice(0, 5).map(cell => cell.textContent),
    ['Fixture-NAS', '192.168.8.20', '02:11:22:33:44:54', 'LAN1（lan）', '普通']);
  const { toggle, edit, remove } = arpRowControls(row);
  assert.equal(toggle.textContent, '停用',
    'The action label offers the opposite configuration action while aria-pressed reflects enabled=true.');
  assert.equal(toggle.getAttribute('aria-pressed'), 'true');
  assert.doesNotMatch(toggle.getAttribute('aria-label') || '', /在线|离线|可达/,
    'The control label must describe binding configuration, not observed reachability.');
  assert.equal(edit.textContent, '编辑');
  assert.equal(remove.textContent, '删除');
  assert.deepEqual(copy(h.app.collectArp()), { entries: copy(ARP_DEVICE.entries) });
  h.app.renderArp({ ...copy(ARP_DEVICE), entries: [] });
  assert.equal(h.$('arp-bindings-body').children[0].children[0].colSpan, 6);
  h.app.renderArp({ available: false, reason: 'Synthetic unavailable capability.', interfaces: [], entries: [] });
  assert.equal(h.$('arp-bindings-body').children[0].children[0].colSpan, 6);
  assert.equal(h.$('arp-bindings-body').querySelectorAll('button').length, 0);
  assert.equal(posts(h).length, 0, 'Moving the toggle and rendering empty states must never write configuration.');
});

test('ARP action-cell toggles immediately save only config enabled flags, not observed online state', async () => {
  const status = { clients: ARP_TOGGLE_DEVICE.entries.map(entry => ({
    name: entry.name, ip: entry.ip, mac: entry.mac, interface: entry.interface,
    expires: null, status: 'static', online: entry.id === 'arp_lan2'
  })) };
  const h = arpClientHarness(ARP_TOGGLE_DEVICE, status);
  h.app.state.status = copy(status);
  await h.app.navigate('arp');
  assert(h.app.state.ready.has('arp'), 'Saved ARP entries must load before their row controls are active.');
  assert.deepEqual(h.app.state.status.clients.map(client => client.online), [false, true],
    'The status fixture deliberately disagrees across rows with the ARP config toggle.');
  for (const entry of ARP_TOGGLE_DEVICE.entries) {
    const { toggle } = arpRowControls(arpEntryRow(h, entry.id));
    assert.equal(toggle.textContent, entry.enabled ? '停用' : '启用');
    assert.equal(toggle.getAttribute('aria-pressed'), String(entry.enabled));
    assert.equal(toggle.classList.contains('is-disabled'), !entry.enabled,
      'The blue enable action style follows a disabled config, not online observation.');
    assert.doesNotMatch(toggle.getAttribute('aria-label') || '', /在线|离线|可达/);
  }
  assert(!h.$('arp-bindings-body').textContent.includes('在线'));
  assert.equal(posts(h).length, 0);
  const expected = copy(ARP_TOGGLE_DEVICE.entries);
  for (const [index, [id, enabled]] of [
    ['arp_nas', false], ['arp_lan2', false], ['arp_nas', true]
  ].entries()) {
    await arpRowControls(arpEntryRow(h, id)).toggle.emit('click');
    await settle();
    expected.find(entry => entry.id === id).enabled = enabled;
    assert.equal(h.app.state.dialogOpen, false, 'Changing a binding enable flag is not a delete confirmation.');
    assert.equal(posts(h).length, index + 1, 'A saved ARP status action immediately POSTs once.');
    assert.deepEqual(copy(h.app.collectArp()), { entries: expected },
      'The reloaded ARP baseline must retain each enabled boolean and every sibling field.');
    assert.deepEqual(copy(posts(h).at(-1).body), { entries: expected },
      'Each targeted toggle serializes only its changed stable row over the last server baseline.');
    assert.deepEqual(h.arpState().entries, expected);
    const rowToggle = arpRowControls(arpEntryRow(h, id)).toggle;
    assert.equal(rowToggle.textContent, enabled ? '停用' : '启用');
    assert.equal(rowToggle.getAttribute('aria-pressed'), String(enabled));
    assert.equal(rowToggle.classList.contains('is-disabled'), !enabled);
    assert.equal(rowToggle.title.includes('不代表邻居可达状态'), true);
    assert.equal(h.app.state.dirty.has('arp'), false);
  }
  assertNoApplyUI(h);
});

test('ARP action toggle posts disabled and re-enabled bindings without changing identity or sibling fields', async () => {
  const h = arpClientHarness(ARP_TOGGLE_DEVICE);
  await h.app.navigate('arp');
  const original = copy(ARP_TOGGLE_DEVICE.entries);
  const changedId = 'arp_lan2';
  await arpRowControls(arpEntryRow(h, changedId)).toggle.emit('click');
  await settle();
  assert.equal(arpEntryRow(h, changedId).entry.enabled, false);
  const disabled = copy(original);
  disabled.find(entry => entry.id === changedId).enabled = false;
  assert.deepEqual(copy(h.app.collectArp()), { entries: disabled });
  assert.equal(posts(h).length, 1);
  assert.equal(posts(h)[0].action, 'arp');
  assert.deepEqual(copy(posts(h)[0].body), { entries: disabled },
    'Saving disabled state preserves the selected ID/MAC and every unrelated binding field.');
  assert.deepEqual(h.arpState().entries, disabled);
  assert.deepEqual(copy(h.app.collectArp()), { entries: disabled },
    'Readback retains the disabled configuration as an editable managed ARP entry.');
  assert.equal(arpRowControls(arpEntryRow(h, changedId)).toggle.getAttribute('aria-pressed'), 'false');

  await arpRowControls(arpEntryRow(h, changedId)).toggle.emit('click');
  await settle();
  assert.equal(arpEntryRow(h, changedId).entry.enabled, true);
  const enabledAgain = copy(original);
  assert.deepEqual(copy(h.app.collectArp()), { entries: enabledAgain });
  assert.equal(posts(h).length, 2);
  assert.equal(posts(h)[1].action, 'arp');
  assert.deepEqual(copy(posts(h)[1].body), { entries: enabledAgain },
    'Re-enabling restores active neighbor mode without changing stable IDs, MACs, names, IPs, interfaces or mode.');
  assert.deepEqual(h.arpState().entries, enabledAgain);
  assertNoApplyUI(h);
});

test('ARP per-binding status actions immediately POST off and on while preserving stable identity and siblings', async () => {
  const h = arpClientHarness(ARP_TOGGLE_DEVICE);
  await h.app.navigate('arp');
  const baseline = copy(ARP_TOGGLE_DEVICE.entries);
  const id = 'arp_lan2';

  await arpRowControls(arpEntryRow(h, id)).toggle.emit('click');
  await settle();
  const disabled = copy(baseline);
  disabled.find(entry => entry.id === id).enabled = false;
  assert.deepEqual(copy(h.app.collectArp()), { entries: disabled });
  assert.equal(posts(h).length, 1);
  assert.equal(posts(h)[0].action, 'arp');
  assert.deepEqual(copy(posts(h)[0].body), { entries: disabled },
    'Disabling one binding preserves its ID/MAC plus all other fields and unchanged sibling entries.');
  assert.deepEqual(h.arpState().entries, disabled);
  assert.deepEqual(copy(h.app.collectArp()), { entries: disabled },
    'Reload must display the persistent disabled row even though backend stores it outside netifd neighbors.');
  assert.equal(arpRowControls(arpEntryRow(h, id)).toggle.getAttribute('aria-pressed'), 'false');

  await arpRowControls(arpEntryRow(h, id)).toggle.emit('click');
  await settle();
  assert.deepEqual(copy(h.app.collectArp()), { entries: baseline });
  assert.equal(posts(h).length, 2);
  assert.deepEqual(copy(posts(h)[1].body), { entries: baseline },
    'Re-enabling the binding restores active neighbor state without changing ID/MAC or related fields.');
  assert.deepEqual(h.arpState().entries, baseline);
  assertNoApplyUI(h);
});

test('demo ARP row toggle immediately updates page memory without a device POST or bottom Save', async () => {
  const h = harness();
  await load(h, 'arp');
  assert.equal(h.app.state.arpRows.length, 1);
  const original = copy(h.app.demoData().arp.entries);
  await h.app.state.arpRows[0].toggle.emit('click');
  await settle();
  const expected = copy(h.app.collectArp());
  assert.equal(expected.entries[0].enabled, false);
  assert.equal(posts(h).length, 0);
  assert.deepEqual(copy(h.app.demoData().arp.entries), expected.entries);
  assert.deepEqual(copy(h.app.demoData().arp.entries[0]), { ...original[0], enabled: false });
  assert.equal(h.app.state.dirty.has('arp'), false);
  assert.deepEqual(copy(h.app.demoData().arp.entries), expected.entries);
  assert.match(h.$('notice-text').textContent, /演示.*本页内存.*未写入真实设备/);
  assert.equal(h.requests.length, 0);
});

test('ARP Add opens the inline editor and cancel leaves the saved table rows unchanged', async () => {
  const h = arpClientHarness(ARP_TOGGLE_DEVICE);
  await load(h, 'arp');
  const table = h.$('arp-bindings-table');
  const savedRows = visibleTableRows(table);
  savedRows.forEach(expectReadOnlyRow);
  const editor = await openTopAddRow(h.$('arp-add-binding'), table, savedRows);
  assert.equal(editor, h.$('arp-entry-editor'));
  assert.notEqual(editor.parent, h.$('arp-bindings-body'));
  h.$('arp-entry-name').value = 'Discarded ARP name';
  await rowButton(editor, '取消').emit('click');
  expectSameRows(table, savedRows);
  assert.deepEqual(copy(h.app.collectArp()), { entries: ARP_TOGGLE_DEVICE.entries });
  assert.equal(h.app.state.dirty.has('arp'), false);
  assert.equal(posts(h).length, 0);
});

test('ARP Edit stays in place and protects the staged draft until Save enables other row actions', async () => {
  const h = arpClientHarness(ARP_TOGGLE_DEVICE);
  await h.app.navigate('arp');
  assert(h.app.state.ready.has('arp'));
  h.app.state.dirty.add('network');
  const edited = arpEntryRow(h, 'arp_lan2');
  const table = h.$('arp-bindings-table');
  const savedRows = visibleTableRows(table);
  assert.equal(savedRows[1], edited.tr);
  savedRows.forEach(expectReadOnlyRow);
  const originalCells = rowDataText(edited.tr);
  const unsaved = copy(ARP_TOGGLE_DEVICE.entries);
  unsaved[1].name = 'LAN2-Draft';
  await arpRowControls(edited).edit.emit('click');
  expectSameRows(table, savedRows);
  assert.equal(h.$('arp-entry-name').closest('tr'), edited.tr);
  assert.equal(h.$('arp-entry-interface').value, 'r3g_lan2');
  h.$('arp-entry-name').value = 'Discard-Me';
  await rowButton(edited.tr, '取消').emit('click');
  expectSameRows(table, savedRows);
  expectReadOnlyRow(edited.tr);
  assert.deepEqual(rowDataText(edited.tr), originalCells);
  assert.equal(h.app.state.dirty.has('arp'), false);

  await arpRowControls(edited).edit.emit('click');
  assert.equal(h.$('arp-entry-name').value, ARP_TOGGLE_DEVICE.entries[1].name);
  h.$('arp-entry-name').value = 'LAN2-Draft';
  await rowButton(edited.tr, '更新条目').emit('click');
  expectSameRows(table, savedRows);
  expectReadOnlyRow(edited.tr);
  assert.deepEqual(rowDataText(edited.tr), ['LAN2-Draft', ...originalCells.slice(1)]);
  assert.deepEqual(copy(h.app.collectArp()), { entries: unsaved },
    'Editing an enabled binding must preserve enabled=true and all sibling data.');
  assert.equal(h.app.state.dirty.has('arp'), true);
  assert.equal(posts(h).length, 0);

  await arpRowControls(arpEntryRow(h)).toggle.emit('click');
  await settle();
  await arpRowControls(arpEntryRow(h)).remove.emit('click');
  assert.equal(h.app.state.dialogOpen, false);
  assert.equal(posts(h).length, 0);
  assert.deepEqual(copy(h.app.collectArp()), { entries: unsaved });
  assert.deepEqual(h.arpState().entries, ARP_TOGGLE_DEVICE.entries);
  assert.equal(h.app.state.dirty.has('arp'), true);
  await h.$('arp-form').emit('submit');
  assert.deepEqual(posts(h).map(request => request.body), [{ entries: unsaved }]);
  const expected = copy(unsaved);
  expected[0].enabled = false;
  await arpRowControls(arpEntryRow(h)).toggle.emit('click');
  await settle();
  assert.equal(posts(h).length, 2);
  assert.equal(posts(h)[1].action, 'arp');
  assert.deepEqual(copy(posts(h)[1].body), { entries: expected });
  assert.equal(h.app.state.dirty.has('arp'), false);
  assert.equal(h.app.state.dirty.has('network'), true,
    'The row action must not clear an unrelated network draft.');
  assert.equal(posts(h).some(request => request.action === 'network'), false);
  assert.deepEqual(h.arpState().entries, expected);
});

test('ARP confirmed row delete immediately saves the exact baseline without leaking other drafts', async () => {
  const h = arpClientHarness(ARP_TOGGLE_DEVICE);
  await h.app.navigate('arp');
  assert(h.app.state.ready.has('arp'));
  const changed = arpEntryRow(h, 'arp_lan2');
  await arpRowControls(changed).edit.emit('click');
  assert.equal(h.$('arp-entry-name').value, 'LAN2-NAS');
  assert.equal(h.$('arp-entry-mac').value, '02:11:22:33:44:79');
  h.$('arp-entry-name').value = 'LAN2-Renamed';
  await h.$('arp-entry-save').emit('click');
  assert.equal(h.$('arp-entry-editor').hidden, true);
  const edited = copy(ARP_TOGGLE_DEVICE.entries);
  edited[1].name = 'LAN2-Renamed';
  assert.deepEqual(copy(h.app.collectArp()), { entries: edited });
  assert.deepEqual(copy(h.app.state.config.arp.entries), ARP_TOGGLE_DEVICE.entries,
    'Editing the row must not mutate the loaded saved baseline.');
  assert.equal(posts(h).length, 0, 'Updating the row only stages the edit.');
  await h.$('arp-form').emit('submit');
  assert.equal(posts(h).length, 1, 'Explicit Save first establishes the renamed row as server baseline.');
  assert.deepEqual(copy(posts(h)[0].body), { entries: edited });
  assert.deepEqual(h.arpState().entries, edited);

  h.app.state.dirty.add('network');
  const target = arpEntryRow(h);
  await arpRowControls(target).remove.emit('click');
  assert.equal(h.app.state.dialogOpen, true);
  assert.equal(posts(h).length, 1, 'Opening delete confirmation must not write before confirmation.');
  h.app.finishDialog(false);
  await settle();
  assert.equal(posts(h).length, 1, 'Cancel must never POST or alter saved configuration.');
  await arpRowControls(target).remove.emit('click');
  assert.equal(h.app.state.dialogOpen, true);
  h.app.finishDialog(true);
  await settle();
  assert.equal(posts(h).length, 2, 'The confirmed delete immediately saves one complete ARP payload.');
  assert.equal(posts(h)[1].action, 'arp');
  assert.deepEqual(copy(posts(h)[1].body), { entries: [edited[1]] },
    'Deletion is based on the last saved baseline, not the unrelated unsaved rename.');
  assert.deepEqual(h.arpState().entries, [edited[1]]);
  assert.equal(h.app.state.dirty.has('network'), true);

  await arpRowControls(arpEntryRow(h, 'arp_lan2')).remove.emit('click');
  assert.equal(h.app.state.dialogOpen, true);
  h.app.finishDialog(true);
  await settle();
  assert.equal(h.app.state.arpRows.length, 0);
  assert.equal(h.$('arp-bindings-body').children[0].children[0].colSpan, 6,
    'Removing the final binding must use the same six-column empty state.');
  assert.deepEqual(copy(h.app.collectArp()), { entries: [] });
  assert.equal(posts(h).length, 3, 'Confirming deletion of the last row immediately saves the empty binding list.');
  assert.deepEqual(copy(posts(h)[2].body), { entries: [] });
  assert.deepEqual(h.arpState().entries, []);
  assert.equal(posts(h).some(request => request.action === 'network'), false);
  assertNoApplyUI(h);
});

test('ARP entries can mix LAN1 and dedicated LAN2, with each IP constrained to its selected VLAN subnet', async () => {
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action === 'arp') return jsonResponse(copy(ARP_DEVICE));
    if (action === 'vlan') return jsonResponse(copy(DEVICE.vlan));
    return defaultDeviceFetch(action, options);
  } });
  await h.app.navigate('arp');

  await h.$('arp-add-binding').emit('click');
  h.$('arp-entry-name').value = 'LAN2-NAS';
  h.$('arp-entry-ip').value = '192.168.9.20';
  h.$('arp-entry-mac').value = '02:11:22:33:44:70';
  h.$('arp-entry-interface').value = 'r3g_lan2';
  await h.$('arp-entry-save').emit('click');
  assert.equal(h.app.state.arpRows.length, 2,
    'A valid dedicated LAN2 entry must coexist with the existing LAN1 entry.');
  assert.deepEqual(copy(h.app.collectArp().entries.map(entry => [entry.interface, entry.ip])), [
    ['lan', '192.168.8.20'], ['r3g_lan2', '192.168.9.20']
  ]);

  await h.$('arp-add-binding').emit('click');
  h.$('arp-entry-name').value = 'Wrong-LAN1-Subnet';
  h.$('arp-entry-ip').value = '192.168.9.30';
  h.$('arp-entry-mac').value = '02:11:22:33:44:71';
  h.$('arp-entry-interface').value = 'lan';
  await h.$('arp-entry-save').emit('click');
  assert.equal(h.app.state.arpRows.length, 2, 'LAN1 must reject an address from the dedicated LAN2 subnet.');

  h.$('arp-entry-name').value = 'Wrong-LAN2-Subnet';
  h.$('arp-entry-ip').value = '192.168.8.30';
  h.$('arp-entry-mac').value = '02:11:22:33:44:72';
  h.$('arp-entry-interface').value = 'r3g_lan2';
  await h.$('arp-entry-save').emit('click');
  assert.equal(h.app.state.arpRows.length, 2, 'LAN2 must reject an address from the LAN1 subnet.');
  await h.$('arp-entry-cancel').emit('click');
  assert.deepEqual(copy(h.app.collectArp().entries.map(entry => entry.interface)), ['lan', 'r3g_lan2']);
  assert.equal(posts(h).length, 0, 'Staging mixed entries must not submit the ARP configuration.');
});

test('ARP frontend suppresses shared-VID LAN2 and never offers WAN as a binding interface', async () => {
  const vlan = copy(DEVICE.vlan);
  vlan.ports.find(port => port.id === 'lan2').vid = vlan.ports.find(port => port.id === 'lan1').vid;
  const arp = { ...copy(ARP_DEVICE), interfaces: ['lan'] };
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action === 'arp') return jsonResponse(copy(arp));
    if (action === 'vlan') return jsonResponse(copy(vlan));
    return defaultDeviceFetch(action, options);
  } });
  await h.app.navigate('arp');
  assert.deepEqual(copy(h.app.state.arpInterfaces), ['lan']);
  assert.deepEqual(copy(h.$('arp-entry-interface').options.map(option => option.value)), ['lan']);
  assert(!h.app.state.arpInterfaces.includes('wan'));
  assert(!h.$('arp-entry-interface').options.some(option => option.value === 'wan'));
  assert.equal(posts(h).length, 0);
});

test('device dirty page switch discards without a dialog or POST and loads the destination view', async () => {
  const h = harness({ demo: false, fetchImpl: defaultDeviceFetch });
  await load(h, 'dhcp');
  h.app.state.dhcpServerRows[0].leasetime.value = '2h';
  await h.$('dhcp-form').emit('input');
  assert(h.app.state.dirty.has('dhcp'));
  const beforePosts = posts(h).length;
  const navigating = h.app.navigate('network');
  assert.equal(h.app.state.dialogOpen, false);
  await navigating;
  assert.equal(h.app.state.view, 'network');
  assert.equal(h.$('view-network').hidden, false);
  assert.equal(h.app.state.dirty.has('dhcp'), false);
  assert.equal(posts(h).length, beforePosts, 'Discarding a dirty page must never POST.');
  assert.equal(h.requests.filter(request => request.method === 'POST').some(request =>
    ['apply.confirm', 'apply.revert'].includes(request.action)), false);
});

test('configuration save never falls back to a pre-save confirmation dialog', async () => {
  const h = harness({ demo: false, fetchImpl: defaultDeviceFetch });
  await load(h, 'dhcp');
  h.$('action-dialog').showModal = undefined;
  h.app.state.dhcpServerRows[0].leasetime.value = '2h';
  await h.app.saveConfiguration(event(), 'dhcp');
  assert.equal(h.confirmations.length, 0);
  assert.equal(h.app.state.dialogOpen, false);
  assert.equal(posts(h).length, 1);
  assert.equal(posts(h)[0].action, 'dhcp');
  assert.equal(h.app.state.writing, false);
});

test('device DHCP save posts exactly once with the complete payload and commits without pending UI', async () => {
  const h = harness({ demo: false, fetchImpl: defaultDeviceFetch });
  await load(h, 'dhcp');
  h.app.state.dhcpServerRows[0].leasetime.value = '2h';
  const expected = copy(h.app.collectDhcpServers());
  await h.app.saveConfiguration(event(), 'dhcp');
  assert.equal(h.app.state.dialogOpen, false, 'Configuration save has no pre-save confirmation.');
  assert.equal(posts(h).length, 1);
  assert.equal(posts(h)[0].action, 'dhcp');
  assert.deepEqual(copy(posts(h)[0].body), expected, 'Save submits the complete DHCP payload.');
  assert.equal(posts(h)[0].headers['X-CSRF-Token'], 'initial-test-csrf');
  assertNoApplyUI(h);
  assert.equal(h.requests.some(request => ['apply.confirm', 'apply.revert'].includes(request.action)), false);
  assert.doesNotMatch(h.$('notice-text').textContent, /演示/);
  assert.equal(h.app.hasDemoStore(), false);
});

test('legacy pending success responses never create controls, trigger confirmation or produce a success notice', async () => {
  for (const result of [pending(), pending({ foreign: true }), pending({ recovering: true })]) {
    const h = harness({ demo: false, fetchImpl: (action, options) =>
      options.method === 'POST' ? jsonResponse(result) : defaultDeviceFetch(action, options) });
    await load(h, 'network');
    await h.app.saveConfiguration(event(), 'network');
    assert.equal(h.app.state.ready.has('network'), false);
    assert.equal(h.app.state.config.network, undefined);
    assert.doesNotMatch(h.$('notice').className, /notice-success/);
    await h.app.saveConfiguration(event(), 'network');
    assert.equal(posts(h).length, 1);
    assertNoApplyUI(h);
  }
});

test('device LAN changes expose only a manual credential-free link and never auto-confirm or redirect', async () => {
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action === 'network' && options.method === 'GET') return jsonResponse(copy(DEVICE.network));
    if (action === 'network' && options.method === 'POST') return jsonResponse({ applied: true });
    throw new Error('Unexpected request: ' + action);
  } });
  await load(h, 'network');
  h.$('lan-ipaddr').value = '192.168.9.1';
  await h.app.saveConfiguration(event(), 'network');
  assert.equal(h.app.state.dialogOpen, false);
  assertNoApplyUI(h);
  assert.deepEqual(posts(h).map(request => request.action), ['network']);
  assert.equal(h.window.location.hostname, '192.168.8.1');
  assert.equal(h.app.hasDemoStore(), false);
});

test('independent IPv6 action returns enabled and posts enabled, WAN and LAN together', async () => {
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    assert.equal(action, 'ipv6', 'IPv6 fields must use their dedicated API action.');
    if (options.method === 'GET') return jsonResponse(copy(DEVICE.ipv6));
    return jsonResponse({ applied: true });
  } });
  await load(h, 'ipv6');
  assert.equal(h.$('ipv6-form').getAttribute('data-config'), 'ipv6');
  assert.equal(h.$('ipv6-wan-enabled').checked, true);
  assert.equal(h.$('ipv6-lan-enabled').checked, false);
  h.$('ipv6-wan-enabled').checked = false;
  h.$('ipv6-lan-enabled').checked = true;
  const payload = h.app.collectIPv6();
  assert.deepEqual(Object.keys(payload).sort(), ['lan', 'wan']);
  assert.equal(payload.wan.enabled, false);
  assert.equal(payload.lan.enabled, true);
  await h.app.saveConfiguration(event(), 'ipv6');
  assert.equal(h.app.state.dialogOpen, false);
  assert.equal(posts(h).length, 1);
  assert.equal(posts(h)[0].action, 'ipv6');
  assert.deepEqual(Object.keys(posts(h)[0].body).sort(), ['lan', 'wan']);
  assert.equal(posts(h)[0].body.wan.enabled, false);
  assert.equal(posts(h)[0].body.lan.enabled, true);
  assertNoApplyUI(h);
});

const isVisible = node => {
  for (let current = node; current; current = current.parent) if (current.hidden) return false;
  return true;
};

for (const [id, view, side, addresses] of [
  ['wan-dns', 'network', 'wan', ['1.1.1.1', '2001:4860:4860::8888', '9.9.9.9', '8.8.8.8']],
  ['ipv6-wan-dns', 'ipv6', 'wan', ['2001:db8::1', '2001:db8::2', '2001:db8::3', '2001:db8::4']],
  ['ipv6-lan-dns', 'ipv6', 'lan', ['2001:db8::5', '2001:db8::6', '2001:db8::7', '2001:db8::8']]
]) test(`${id} edits 1–4 individual addresses and posts them in order`, async () => {
  let saved = copy(DEVICE[view]);
  saved[side].dns = addresses.slice(0, 2);
  if (view === 'ipv6') saved[side].enabled = true;
  const h = interfaceHarness(view, saved);
  await load(h, view);
  await h.$(view === 'network' ? 'tab-wan' : `ipv6-tab-${side}`).emit('click');
  if (view === 'network') {
    const peerDns = h.$('wan-peerdns');
    peerDns.checked = false;
    await peerDns.emit('change');
  }

  const root = () => h.$(id).closest('[data-dns-address-list]');
  const inputs = () => root().querySelectorAll('input');
  const available = selector => root().querySelectorAll(selector).filter(node => !node.disabled && isVisible(node));
  assert.deepEqual(inputs().map(input => input.value), addresses.slice(0, 2));
  assert.equal(inputs()[0], h.$(id));
  const remove = available('[data-dns-remove]').at(-1);
  assert(remove, 'A visible remove button is available for an additional DNS row.');
  assert.equal(remove.type, 'button');
  await remove.emit('click');
  assert.deepEqual(inputs().map(input => input.value), [addresses[0]]);
  assert.equal(inputs()[0], h.$(id));
  assert.equal(available('[data-dns-remove]').length, 0);
  for (const address of addresses.slice(1)) {
    const count = inputs().length;
    const add = available('[data-dns-add]')[0];
    assert(add, 'A DNS row can be added until the list reaches four addresses.');
    assert.equal(add.type, 'button');
    await add.emit('click');
    assert.equal(inputs().length, count + 1);
    inputs().at(-1).value = address;
    await inputs().at(-1).emit('input');
  }
  assert.equal(available('[data-dns-add]').length, 0);
  assert.equal(posts(h).length, 0);
  if (view === 'ipv6') {
    const last = inputs().at(-1);
    last.value = '1.1.1.1';
    assert.throws(() => h.app.collectIPv6(), /单播 IPv6/);
    last.value = addresses.at(-1);
  }
  await h.$(`${view}-form`).emit('submit');
  assert.equal(posts(h).length, 1);
  assert.equal(posts(h)[0].action, view);
  assert.deepEqual(posts(h)[0].body[side].dns, addresses);
  assert.equal(h.app.state.ready.has(view), true);
  assert.deepEqual(copy(h.app.state.config[view][side].dns), addresses);
  assert.deepEqual(inputs().map(input => input.value), addresses, 'All saved values survive the authoritative reread.');
  if (view === 'ipv6') {
    const toggle = h.$(`ipv6-${side}-enabled`);
    const focusedDns = inputs().at(-1);
    focusedDns.focus();
    assert.equal(h.document.activeElement, focusedDns);
    toggle.checked = false;
    await toggle.emit('change');
    assert.notEqual(h.document.activeElement, focusedDns, 'Disabled DNS inputs relinquish focus.');
    assert.equal(available('[data-dns-add], [data-dns-remove]').length, 0);
    assert(inputs().every(input => input.disabled), 'Disabling IPv6 prevents editing its DNS addresses.');
    await h.$('ipv6-form').emit('submit');
    assert.equal(posts(h).length, 2);
    assert.equal(posts(h)[1].body[side].enabled, false);
    assert.deepEqual(posts(h)[1].body[side].dns, addresses);
    assert.deepEqual(inputs().map(input => input.value), addresses);
  }
});

function interfaceHarness(view, saved) {
  return harness({ demo: false, fetchImpl: (action, options) => {
    if (action !== view) return defaultDeviceFetch(action, options);
    if (options.method === 'POST') {
      saved = JSON.parse(options.body);
      if (view === 'network') {
        saved.wan.password_set = false;
        delete saved.wan.password;
        delete saved.wan.password_clear;
      }
      return jsonResponse({ applied: true });
    }
    return jsonResponse(copy(saved));
  } });
}

test('WAN MTU and PPPoE redial render, validate and post their API fields', async () => {
  const saved = copy(DEVICE.network);
  Object.assign(saved.wan, { mtu: null, redial_enabled: false, redial_time: '04:30' });
  const h = interfaceHarness('network', saved);
  await load(h, 'network');
  await h.$('tab-wan').emit('click');
  const mtu = h.$('wan-mtu'), proto = h.$('wan-proto');
  const enabled = h.$('wan-redial-enabled'), time = h.$('wan-redial-time');
  assert(mtu.type === 'number' || mtu.getAttribute('inputmode') === 'numeric');
  assert.equal(mtu.value, '1500');
  assert.equal(h.app.collectNetwork().wan.mtu, null);
  assert.equal(isVisible(enabled), false);
  assert.equal(isVisible(time), false);
  assert.equal(enabled.checked, false);
  assert.equal(time.value, '04:30');
  proto.value = 'pppoe';
  await proto.emit('change');
  h.$('wan-username').value = 'provider-user';
  assert.equal(mtu.value, '1492');
  assert.equal(h.app.collectNetwork().wan.mtu, null);
  assert.equal(isVisible(enabled), true);
  enabled.checked = true;
  await enabled.emit('change');
  assert.equal(isVisible(time), true);
  assert.equal(time.disabled, false);
  time.value = '06:07';
  mtu.value = '1492.5';
  await mtu.emit('input');
  await h.$('network-form').emit('submit');
  assert.equal(posts(h).length, 0);
  mtu.value = '1450';
  await mtu.emit('input');
  for (const protocol of ['dhcp', 'static', 'pppoe']) {
    proto.value = protocol;
    await proto.emit('change');
    assert.equal(mtu.value, '1450', `The custom MTU survives switching to ${protocol}.`);
  }
  mtu.value = '1492';
  await mtu.emit('input');
  time.value = '';
  await h.$('network-form').emit('submit');
  assert.equal(posts(h).length, 0, 'An enabled daily redial needs a time.');
  time.value = '06:07';
  await h.$('network-form').emit('submit');
  assert.equal(posts(h).length, 1);
  assert.equal(posts(h)[0].body.wan.mtu, 1492);
  assert.equal(posts(h)[0].body.wan.redial_enabled, true);
  assert.equal(posts(h)[0].body.wan.redial_time, '06:07');
  assert.equal(mtu.value, '1492');
  assert.equal(enabled.checked, true);
  assert.equal(time.value, '06:07');
  mtu.value = '';
  await mtu.emit('input');
  await h.$('network-form').emit('submit');
  assert.equal(posts(h).length, 2);
  assert.equal(posts(h)[1].body.wan.mtu, null);
  assert.equal(mtu.value, '1492', 'Saving an empty override restores the PPPoE default.');
  for (const protocol of ['dhcp', 'static']) {
    proto.value = protocol;
    await proto.emit('change');
    assert.equal(mtu.value, '1500');
    assert.equal(isVisible(enabled), false);
    assert.equal(isVisible(time), false);
  }
});

test('PPPoE redial picker supports apply, Escape and disabling the schedule', async () => {
  const saved = copy(DEVICE.network);
  Object.assign(saved.wan, { proto: 'pppoe', username: 'provider-user', mtu: null,
    redial_enabled: true, redial_time: '04:30' });
  const h = interfaceHarness('network', saved);
  await load(h, 'network');
  await h.$('tab-wan').emit('click');
  const [time, picker, options, hour, minute, apply, enabled] =
    ['time', 'picker', 'options', 'hour', 'minute', 'apply', 'enabled'].map(id => h.$('wan-redial-' + id));
  const choices = count => Array.from({ length: count }, (_, n) => String(n).padStart(2, '0'));
  assert.deepEqual(hour.options.map(option => option.value), choices(24));
  assert.deepEqual(minute.options.map(option => option.value), choices(60));
  assert.equal(options.hidden, true);
  await picker.emit('click');
  assert.equal(options.hidden, false);
  assert.equal(picker.getAttribute('aria-expanded'), 'true');
  assert.equal(h.document.activeElement, hour);
  assert.deepEqual([hour.value, minute.value], ['04', '30']);
  hour.value = '23';
  minute.value = '59';
  await apply.emit('click');
  assert.equal(time.value, '23:59');
  assert.equal(h.document.activeElement, time);
  assert.equal(options.hidden, true);
  assert.equal(picker.getAttribute('aria-expanded'), 'false');
  await picker.emit('click');
  assert.deepEqual([hour.value, minute.value], ['23', '59']);
  hour.value = '00';
  assert.equal((await options.emit('keydown', { key: 'Escape', target: hour })).defaultPrevented, true);
  assert.equal(options.hidden, true);
  assert.equal(h.document.activeElement, picker);
  assert.equal(time.value, '23:59');
  await picker.emit('click');
  enabled.checked = false;
  await enabled.emit('change');
  assert.equal(options.hidden, true);
  assert.equal(picker.getAttribute('aria-expanded'), 'false');
  for (const control of [time, picker, hour, minute, apply]) assert.equal(control.disabled, true);
  enabled.checked = true;
  await enabled.emit('change');
  await h.$('network-form').emit('submit');
  assert.equal(posts(h).length, 1);
  assert.equal(posts(h)[0].body.wan.redial_enabled, true);
  assert.equal(posts(h)[0].body.wan.redial_time, '23:59');
});

test('legacy network configuration omits unchanged unsupported WAN options', async () => {
  const h = harness({ demo: false, fetchImpl: defaultDeviceFetch });
  await load(h, 'network');
  await h.$('network-form').emit('submit');
  assert.equal(posts(h).length, 1);
  for (const key of ['mtu', 'redial_enabled', 'redial_time'])
    assert.equal(Object.hasOwn(posts(h)[0].body.wan, key), false, `${key} is absent from the legacy API.`);
});

test('WAN/LAN MAC clone fields remain separate and reject invalid or identical unicast values', async () => {
  const h = harness({ demo: false, fetchImpl: defaultDeviceFetch });
  await load(h, 'network');
  let payload = h.app.collectNetwork();
  assert.equal(payload.wan.macaddr, DEVICE.network.wan.macaddr);
  assert.equal(payload.lan.macaddr, DEVICE.network.lan.macaddr);
  h.$('wan-macaddr').value = '02:11:22:33:44:60';
  h.$('lan-macaddr').value = '02:11:22:33:44:61';
  payload = h.app.collectNetwork();
  assert.equal(payload.wan.macaddr, '02:11:22:33:44:60');
  assert.equal(payload.lan.macaddr, '02:11:22:33:44:61');
  h.$('lan-macaddr').value = h.$('wan-macaddr').value;
  assert.throws(() => h.app.collectNetwork(), /WAN 与 LAN MAC 地址相同/);
  h.$('lan-macaddr').value = '02:11:22:33:44:61';
  h.$('wan-macaddr').value = '01:11:22:33:44:60';
  assert.throws(() => h.app.collectNetwork(), /单播 MAC/);
  assert.deepEqual(posts(h), []);
});

test('R3G v1 VLAN editor only serializes lan1, lan2 and wan', async () => {
  const h = harness({ demo: false, fetchImpl: defaultDeviceFetch });
  await load(h, 'vlan');
  assert.deepEqual(copy(h.app.state.vlanRows.map(row => row.id).sort()), ['lan1', 'lan2', 'wan']);
  const vlanTabs = h.$('vlan-port-tabs').querySelectorAll('[role=tab]');
  assert.deepEqual(copy(vlanTabs.map(tab => tab.id)), ['vlan-tab-wan', 'vlan-tab-lan1', 'vlan-tab-lan2'],
    'Tomato-style VLAN tabs must begin with WAN, then LAN 1 and LAN 2.');
  assert.equal(vlanTabs[0].getAttribute('aria-selected'), 'true');
  assert.equal(h.$('vlan-panel-wan').hidden, false);
  assert.equal(h.$('vlan-panel-lan1').hidden, true);
  assert.equal(h.$('vlan-panel-lan2').hidden, true);
  await vlanTabs[1].emit('click');
  assert.equal(vlanTabs[1].getAttribute('aria-selected'), 'true');
  assert.equal(h.$('vlan-panel-lan1').hidden, false);
  assert.equal(h.$('vlan-panel-wan').hidden, true);
  let payload = h.app.collectVlan();
  assert.deepEqual(copy(payload.ports.map(port => port.id).sort()), ['lan1', 'lan2', 'wan']);
  assert.deepEqual(Object.keys(payload.ports[0]).sort(), ['enabled', 'id', 'ipaddr', 'macaddr', 'netmask', 'vid']);
  h.app.state.vlanRows[1].vid.value = '4095';
  assert.throws(() => h.app.collectVlan(), /1–4094/);
  assert.deepEqual(posts(h), []);
});

test('independent IPv6 editor changes WAN fields without altering LAN fields', async () => {
  const h = harness({ demo: false, fetchImpl: defaultDeviceFetch });
  await load(h, 'ipv6');
  const originalLan = copy(DEVICE.ipv6.lan);
  h.$('ipv6-wan-mode').value = 'static';
  h.$('ipv6-wan-ipaddr').value = '2001:db8::2';
  h.$('ipv6-wan-prefixlen').value = '64';
  h.$('ipv6-wan-gateway').value = '2001:db8::1';
  h.$('ipv6-wan-dns').value = '2001:4860:4860::8888';
  const payload = h.app.collectIPv6();
  assert.equal(payload.wan.enabled, DEVICE.ipv6.wan.enabled);
  assert.equal(payload.lan.enabled, DEVICE.ipv6.lan.enabled);
  assert.equal(payload.wan.mode, 'static');
  assert.deepEqual(copy(payload.lan), originalLan);
  h.$('ipv6-lan-mode').value = 'stateless';
  const lanEdit = h.app.collectIPv6();
  assert.equal(lanEdit.lan.mode, 'stateless');
  assert.equal(lanEdit.wan.mode, 'static');
  assert.equal(lanEdit.wan.enabled, DEVICE.ipv6.wan.enabled);
  assert.equal(lanEdit.lan.enabled, DEVICE.ipv6.lan.enabled);
  assert.deepEqual(posts(h), []);
});

test('IPv6 WAN and LAN/RA are one accessible tabbed editor with one unchanged save action', async () => {
  const h = harness({ demo: false, fetchImpl: defaultDeviceFetch });
  await load(h, 'ipv6');
  const form = h.$('ipv6-form');
  assert.equal(form.getAttribute('data-config'), 'ipv6');
  assert.equal(h.document.querySelectorAll('[id="ipv6-form"]').length, 1);
  const tabs = h.$('ipv6-config-tabs').querySelectorAll('[role=tab]');
  assert.deepEqual(tabs.map(tab => tab.dataset.ipv6Tab), ['wan', 'lan']);
  assert.equal(tabs[0].getAttribute('aria-selected'), 'true');
  assert.equal(h.$('ipv6-wan-panel').hidden, false);
  assert.equal(h.$('ipv6-lan-panel').hidden, true);
  for (const tab of tabs) {
    assert.equal(tab.tagName, 'button');
    assert.equal(tab.type, 'button');
    assert.equal(tab.getAttribute('aria-controls'), `ipv6-${tab.dataset.ipv6Tab}-panel`);
    const panel = h.$(tab.getAttribute('aria-controls'));
    assert.equal(panel.getAttribute('role'), 'tabpanel');
    assert.equal(panel.getAttribute('aria-labelledby'), tab.id);
    let owner = panel;
    while (owner && owner !== form) owner = owner.parent;
    assert.equal(owner === form, true, 'Both IPv6 panels stay within the same configuration form.');
  }
  for (const id of ['ipv6-wan-enabled', 'ipv6-wan-mode', 'ipv6-lan-enabled', 'ipv6-lan-mode', 'ipv6-lan-type']) {
    const control = h.$(id);
    assert(['input', 'select'].includes(control.tagName));
    let owner = control;
    while (owner && owner !== h.$('ipv6-wan-panel') && owner !== h.$('ipv6-lan-panel')) owner = owner.parent;
    assert.equal(owner === (id.includes('-wan-') ? h.$('ipv6-wan-panel') : h.$('ipv6-lan-panel')), true,
      `${id} must remain inside its corresponding horizontal-tab panel.`);
    assert.equal(h.document.querySelectorAll(`label[for="${id}"]`).length, 1,
      `${id} must retain a unique accessible native label.`);
  }
  await tabs[1].emit('click');
  assert.equal(tabs[1].getAttribute('aria-selected'), 'true');
  assert.equal(h.$('ipv6-lan-panel').hidden, false);
  assert.equal(h.$('ipv6-wan-panel').hidden, true);
  h.$('ipv6-lan-mode').value = 'stateless';
  const payload = copy(h.app.collectIPv6());
  assert.equal(payload.lan.mode, 'stateless');
  assert.equal(Object.keys(payload).length, 2, 'The editor retains the same WAN+LAN API payload.');
  assert.deepEqual(posts(h), []);
  await h.app.saveConfiguration(event(), 'ipv6');
  assert.equal(posts(h).length, 1);
  assert.equal(posts(h)[0].action, 'ipv6');
  assert.deepEqual(copy(posts(h)[0].body), payload);
});

test('route GET rows become family-explicit static POST rows without GET-only fields', async () => {
  const h = harness({ demo: false, fetchImpl: defaultDeviceFetch });
  assert.equal(Boolean(h.app.validConfig('routes', copy(DEVICE.routes))), true,
    'The documented GET ipv4/ipv6 arrays must be accepted without a contract-external routes property.');
  await h.app.navigate('routes');
  await h.app.navigate('static-routes');
  assert.deepEqual(copy(h.app.state.routeInterfaces), [
    ['wan', 'WAN（wan）'], ['lan', 'LAN 1（lan）'], ['r3g_lan2', 'LAN 2（r3g_lan2）']
  ], 'Route interface choices must follow the enabled VLAN WAN/LAN1/LAN2 ports.');
  await h.app.navigate('routes');
  assert.equal(h.requests.find(request => request.method !== 'POST')?.action, 'routes',
    'The IPv4/IPv6 route-table view must keep using the routes GET action.');
  await h.$('routes-tab-ipv6').emit('click');
  assert.equal(h.$('routes-tab-ipv6').getAttribute('aria-selected'), 'true');
  assert.equal(h.$('routes-ipv6-panel').hidden, false);
  assert.equal(h.$('routes-ipv4-panel').hidden, true);
  await h.$('routes-tab-ipv4').emit('click');
  assert.equal(h.$('routes-tab-ipv4').getAttribute('aria-selected'), 'true');
  assert.equal(h.$('routes-ipv4-panel').hidden, false);
  await h.app.navigate('static-routes');
  assert.equal(h.app.state.view, 'static-routes');
  assert.equal(h.$('view-static-routes').hidden, false);
  assert.equal(h.$('routes-form').getAttribute('data-config'), 'routes');
  assert.equal(h.requests.filter(request => request.method !== 'POST').at(-1).action, 'routes',
    'The separate static-route submenu must reuse the routes GET action.');
  let payload = h.app.collectRoutes();
  assert.deepEqual(Object.keys(payload), ['routes']);
  assert.deepEqual(Object.keys(payload.routes[0]).filter(key => key !== 'id').sort(),
    ['enabled', 'family', 'gateway', 'interface', 'mask', 'metric', 'target']);
  assert.equal(payload.routes[0].id, 'route_lan', 'Existing managed routes retain their stable editor identifier.');
  assert.equal(payload.routes[0].family, 'ipv4');
  const routeRow = h.app.state.routeRows[0];
  expectReadOnlyRow(routeRow.row);
  assert.equal(routeRow.row.children.length, 7, 'Static routes have six data fields plus 操作.');
  const routeActions = routeRow.row.children[6];
  const routeDelete = routeActions.querySelector('.table-delete-toggle');
  assert.deepEqual(routeActions.querySelectorAll('button'), [routeRow.enabled, rowButton(routeActions, '编辑'), routeDelete],
    'The static-route enabled toggle, edit and delete share the final 操作 cell.');
  assert.equal(routeRow.row.children.slice(0, 6).some(cell =>
    cell.querySelectorAll('.table-status-toggle').length > 0), false);
  await rowButton(routeRow.row, '编辑').emit('click');
  const interfaceSelect = routeRow.row.children[5].querySelector('select');
  assert(interfaceSelect);
  assert.equal(interfaceSelect.tagName, 'select', 'Static route interface must be a VLAN-backed selector.');
  assert.deepEqual(copy(interfaceSelect.options.map(option => [option.value, option.textContent])), [
    ['wan', 'WAN（wan）'], ['lan', 'LAN 1（lan）'], ['r3g_lan2', 'LAN 2（r3g_lan2）']
  ]);
  interfaceSelect.value = 'r3g_lan2';
  await rowButton(routeRow.row, '更新条目').emit('click');
  assert.equal(h.app.collectRoutes().routes[0].interface, 'r3g_lan2',
    'The API interface field stays unchanged and identifies the separate LAN2 network.');
  const table = h.$('routes-editor').querySelector('table');
  const editor = await openTopAddRow(h.$('add-route'), table, [routeRow.row]);
  const [family, iface] = editor.querySelectorAll('select');
  const [target, mask, gateway, metric] = editor.querySelectorAll('input');
  family.value = 'ipv6'; iface.value = 'wan'; target.value = '2001:db8:1::';
  mask.value = '64'; gateway.value = '2001:db8::1'; metric.value = '10';
  await rowButton(editor, '加入列表').emit('click');
  payload = h.app.collectRoutes();
  const added = payload.routes.find(route => !route.id);
  assert.equal(added?.family, 'ipv6');
  assert.equal(added.enabled, true);
  assert.deepEqual(Object.keys(added).sort(),
    ['enabled', 'family', 'gateway', 'interface', 'mask', 'metric', 'target']);
  assert.equal(posts(h).length, 0);
  await h.app.saveConfiguration(event(), 'static-routes');
  assert.equal(h.app.state.dialogOpen, false);
  assert.equal(posts(h).length, 1);
  assert.equal(posts(h)[0].action, 'routes', 'Static route edits must keep using the routes POST action.');
  assertNoApplyUI(h);
});

test('saved static-route actions protect drafts and write only the loaded baseline', async () => {
  let current = copy(DEVICE.routes);
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action !== 'routes') return defaultDeviceFetch(action, options);
    if (options.method === 'POST') {
      current.routes = copy(JSON.parse(options.body).routes);
      return jsonResponse({ applied: true });
    }
    return jsonResponse(copy(current));
  } });
  await h.app.navigate('static-routes');
  h.app.state.dirty.add('network');
  const original = copy(DEVICE.routes.routes[0]);
  const expectedRow = {
    id: original.id, family: original.family, target: original.target, mask: original.mask,
    gateway: original.gateway, metric: original.metric, interface: original.interface, enabled: false
  };
  const stageMetric = async value => {
    const { row } = h.app.state.routeRows[0];
    await rowButton(row, '编辑').emit('click');
    row.children[4].querySelector('input').value = value;
    await rowButton(row, '更新条目').emit('click');
    assert.equal(h.app.collectRoutes().routes[0].metric, Number(value));
  };
  await stageMetric('15');
  assert.equal(posts(h).length, 0);
  await h.app.state.routeRows[0].enabled.emit('click');
  await settle();
  assert.equal(posts(h).length, 0);
  assert.equal(h.app.collectRoutes().routes[0].metric, 15);
  assert.equal(h.app.state.dirty.has('static-routes'), true);
  await h.app.loadConfiguration('static-routes');
  await h.app.state.routeRows[0].enabled.emit('click');
  await settle();
  assert.equal(posts(h).length, 1, 'A saved route status click immediately POSTs once.');
  assert.equal(posts(h)[0].action, 'routes');
  assert.deepEqual(copy(posts(h)[0].body), { routes: [expectedRow] },
    'The route payload changes only the selected stable ID and omits GET-only runtime fields.');
  assert.deepEqual(current.routes, [expectedRow]);

  await stageMetric('20');
  await h.app.state.routeRows[0].row.querySelector('.table-delete-toggle').emit('click');
  assert.equal(h.app.state.dialogOpen, false);
  assert.equal(posts(h).length, 1);
  assert.equal(h.app.collectRoutes().routes[0].metric, 20);
  await h.app.loadConfiguration('static-routes');
  const remove = h.app.state.routeRows[0].row.querySelector('.table-delete-toggle');
  const cancelled = remove.emit('click');
  assert(h.app.state.dialogOpen);
  h.app.finishDialog(false);
  await cancelled;
  await settle();
  assert.equal(posts(h).length, 1, 'Canceling a route deletion never writes.');
  const deleting = h.app.state.routeRows[0].row.querySelector('.table-delete-toggle').emit('click');
  assert(h.app.state.dialogOpen);
  h.app.finishDialog(true);
  await deleting;
  await settle();
  assert.equal(posts(h).length, 2, 'Confirmed route deletion immediately POSTs without bottom Save.');
  assert.deepEqual(copy(posts(h)[1].body), { routes: [] });
  assert.deepEqual(current.routes, []);
  assert.equal(h.$('routes-editor').querySelector('.route-empty').children[0].colSpan, 7);
  assert.equal(h.app.state.dirty.has('network'), true);
  assert.equal(posts(h).some(request => request.action === 'network'), false);
  assertNoApplyUI(h);
});

test('static route Edit stays on the second row and preserves IPv6 and LAN2 across cancel, update and Save', async () => {
  const ipv6Route = { id: 'route_ipv6', family: 'ipv6', target: '2001:db8:1::', mask: '64',
    gateway: '2001:db8::1', metric: 20, interface: 'r3g_lan2', enabled: true };
  const device = { ...copy(DEVICE.routes), routes: [...copy(DEVICE.routes.routes), ipv6Route] };
  const h = harness({ demo: false, fetchImpl: (action, options) =>
    action === 'routes' && options.method === 'GET' ? jsonResponse(copy(device)) : defaultDeviceFetch(action, options) });
  await h.app.navigate('static-routes');
  const table = h.$('routes-editor').querySelector('table');
  const savedRows = visibleTableRows(table);
  assert.equal(savedRows.length, 2);
  const [, second] = savedRows;
  savedRows.forEach(expectReadOnlyRow);
  const originalCells = rowDataText(second);
  const baseline = copy(h.app.collectRoutes());
  assert.deepEqual(baseline.routes[1], ipv6Route);

  const add = await openTopAddRow(h.$('add-route'), table, savedRows);
  add.children[1].querySelector('input').value = '192.0.2.0';
  await rowButton(add, '取消').emit('click');
  expectSameRows(table, savedRows);
  assert.deepEqual(copy(h.app.collectRoutes()), baseline);

  const edit = async () => {
    await rowButton(second, '编辑').emit('click');
    expectSameRows(table, savedRows);
    assert.equal(second.children[0].querySelector('select').value, 'ipv6');
    assert.equal(second.children[5].querySelector('select').value, 'r3g_lan2');
    return second.children[4].querySelector('input');
  };
  (await edit()).value = '30';
  await rowButton(second, '取消').emit('click');
  expectSameRows(table, savedRows);
  expectReadOnlyRow(second);
  assert.deepEqual(rowDataText(second), originalCells);
  assert.deepEqual(copy(h.app.collectRoutes()), baseline);
  assert.equal(h.app.state.dirty.has('static-routes'), false);

  (await edit()).value = '40';
  await rowButton(second, '更新条目').emit('click');
  expectSameRows(table, savedRows);
  expectReadOnlyRow(second);
  const draft = { routes: [baseline.routes[0], { ...ipv6Route, metric: 40 }] };
  assert.deepEqual(copy(h.app.collectRoutes()), draft);
  assert.equal(h.app.state.config['static-routes'].routes[1].metric, 20);
  assert.equal(h.app.state.dirty.has('static-routes'), true);
  assert.equal(posts(h).length, 0);
  await h.$('routes-form').emit('submit');
  assert.deepEqual(posts(h).map(({ action, body }) => [action, body]), [['routes', draft]]);
});

test('DNAT groups three actions in the final cell and stages reflection changes only on update', async () => {
  const h = harness({ demo: false });
  h.app.state.view = 'nat';
  h.app.state.ready.add('nat');
  h.app.state.natSubview = 'ports';
  const rule = {
    id: 'http_mapping', name: 'HTTP', enabled: true, protocol: 'tcp',
    src_zone: 'wan', src_port: '8080', dest_zone: 'lan', dest_ip: '192.168.8.20',
    dest_port: '80', reflection: false
  };
  const data = {
    rules: [rule], dmz: { enabled: false, host: '' },
    upnp: { supported: false, installed: false, status: 'unsupported', reason: 'Fixture unavailable.' }
  };
  h.app.renderNat(copy(data));
  assert.deepEqual(h.$('nat-rules-body').parent.querySelectorAll('thead th').map(node => node.textContent),
    ['名称', '协议', 'WAN 端口', 'LAN IPv4 地址', 'LAN 端口', '回环', '操作']);
  const row = h.app.state.natRows[0];
  assert.equal(row.tr.children.length, 7);
  const operation = row.tr.children[6];
  const edit = operation.querySelector('.table-edit-toggle');
  const remove = operation.querySelector('.table-delete-toggle');
  const buttons = operation.querySelectorAll('button');
  assert.equal(buttons.length, 3);
  assert(buttons[0] === row.status && buttons[1] === edit && buttons[2] === remove);
  assert.equal(row.tr.children.slice(0, 6).some(cell =>
    cell.querySelectorAll('.table-status-toggle').length > 0), false);
  assert.equal(row.tr.children[5].textContent, '停用');
  await edit.emit('click');
  assert.equal(row.tr.children.length, 7);
  assert(row.tr.children[5].children[0] === row.reflection);
  assert.equal(row.reflection.type, 'checkbox');
  assert.equal(row.reflection.getAttribute('aria-label'), '启用回环');
  row.reflection.checked = true;
  await row.tr.children[6].querySelectorAll('button')[1].emit('click');
  assert.deepEqual(copy(h.app.collectNat().rules[0]), rule);
  await edit.emit('click');
  assert.equal(row.reflection.checked, false);
  row.reflection.checked = true;
  await row.tr.children[6].querySelector('.table-edit-toggle').emit('click');
  assert.equal(row.tr.children[5].textContent, '启用');
  assert.deepEqual(copy(h.app.collectNat().rules[0]), { ...rule, reflection: true });
  h.app.renderNat({ ...copy(data), rules: [] });
  assert.equal(h.$('nat-rules-body').children[0].children[0].colSpan, 7,
    'The empty port-mapping row spans the same seven visible columns.');
  assert.equal(posts(h).length, 0);
});

test('saved port-mapping actions protect drafts and preserve sibling rules and DMZ', async () => {
  const first = {
    id: 'http_mapping', name: 'HTTP', enabled: true, protocol: 'tcp',
    src_zone: 'wan', src_port: '8080', dest_zone: 'lan', dest_ip: '192.168.8.20',
    dest_port: '80', reflection: false
  };
  const sibling = {
    id: 'dns_mapping', name: 'DNS', enabled: true, protocol: 'udp',
    src_zone: 'wan', src_port: '5300', dest_zone: 'lan', dest_ip: '192.168.8.22',
    dest_port: '53', reflection: true
  };
  const dmz = { enabled: false, host: '' };
  let current = {
    rules: [copy(first), copy(sibling)], dmz: copy(dmz),
    upnp: { supported: false, installed: false, status: 'unsupported', reason: 'Fixture unavailable.' }
  };
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action !== 'nat') return defaultDeviceFetch(action, options);
    if (options.method === 'POST') {
      const body = JSON.parse(options.body);
      current = { ...current, rules: copy(body.rules), dmz: copy(body.dmz) };
      return jsonResponse({ applied: true });
    }
    return jsonResponse(copy(current));
  } });
  await h.app.navigate('nat');
  h.app.state.dirty.add('network');
  const draft = h.app.state.natRows[1];
  await draft.tr.querySelector('.table-edit-toggle').emit('click');
  draft.name.value = 'Edited mapping';
  await draft.tr.querySelector('.table-edit-toggle').emit('click');
  assert.equal(h.app.collectNat().rules[1].name, 'Edited mapping');
  await h.app.state.natRows[0].status.emit('click');
  await settle();
  await h.app.state.natRows[0].tr.querySelector('.table-delete-toggle').emit('click');
  assert.equal(h.app.state.dialogOpen, false);
  assert.equal(h.app.state.dirty.has('nat'), true);
  assert.equal(h.app.collectNat().rules[1].name, 'Edited mapping');
  assert.equal(posts(h).length, 0);
  await h.app.loadConfiguration('nat');
  await h.app.state.natRows[0].status.emit('click');
  await settle();
  const disabledFirst = { ...copy(first), enabled: false };
  assert.equal(posts(h).length, 1, 'A saved port-mapping status action immediately POSTs once.');
  assert.equal(posts(h)[0].action, 'nat');
  assert.deepEqual(copy(posts(h)[0].body), {
    rules: [disabledFirst, sibling], dmz
  }, 'The complete saved mapping set and DMZ are retained, with only the target enabled flag changed.');
  assert.equal(Object.hasOwn(posts(h)[0].body, 'upnp'), false,
    'Unsupported UPnP state is never invented as writable configuration.');

  const remove = h.app.state.natRows.find(row => row.rule.id === first.id).tr.querySelector('.table-delete-toggle');
  const cancelled = remove.emit('click');
  assert(h.app.state.dialogOpen);
  h.app.finishDialog(false);
  await cancelled;
  await settle();
  assert.equal(posts(h).length, 1, 'Canceling port-mapping deletion does not POST.');
  const stale = remove.emit('click');
  assert(h.app.state.dialogOpen);
  await h.app.loadConfiguration('nat');
  h.app.finishDialog(true);
  await stale;
  await settle();
  assert.equal(posts(h).length, 1, 'A confirmation targeting the previous baseline does not POST.');
  const deleting = h.app.state.natRows.find(row => row.rule.id === first.id).tr
    .querySelector('.table-delete-toggle').emit('click');
  assert(h.app.state.dialogOpen);
  h.app.finishDialog(true);
  await deleting;
  await settle();
  assert.equal(posts(h).length, 2, 'Confirmed saved port-mapping deletion immediately POSTs.');
  assert.deepEqual(copy(posts(h)[1].body), { rules: [sibling], dmz });
  assert.deepEqual(current.rules, [sibling]);
  assert.equal(h.app.state.dirty.has('network'), true);
  assert.equal(posts(h).some(request => request.action === 'network'), false);
  assertNoApplyUI(h);
});

test('readonly route tables separate target/mask for IPv4 and target/prefix for IPv6 without changing API rows', () => {
  const h = harness({ demo: false });
  const data = copy(DEVICE.routes);
  data.ipv6 = [{ protocol: 'kernel', target: '2001:db8:1234::', mask: '64', distance: '0',
    metric: '256', gateway: 'fe80::1', interface: 'wan6' }];
  const original = copy(data);
  h.app.renderRouteTables(data);
  for (const [family, headings] of [
    ['ipv4', ['协议', '目标地址', '子网掩码', '距离', '优先级', '网关', '接口']],
    ['ipv6', ['协议', '目标地址', '前缀长度', '距离', '优先级', '网关', '接口']]
  ]) {
    const body = h.$('routes-' + family + '-body');
    assert.deepEqual(body.parent.querySelectorAll('thead th').map(node => node.textContent), headings);
    const row = body.children[0];
    assert.equal(row.children.length, 7);
    assert.deepEqual(row.children.map(node => node.textContent),
      ['protocol', 'target', 'mask', 'distance', 'metric', 'gateway', 'interface'].map(key => data[family][0][key]));
    assert.equal(row.children[1].textContent, data[family][0].target);
    assert.equal(row.children[2].textContent, data[family][0].mask);
    assert.equal(row.querySelectorAll('input,select,button').length, 0, 'Runtime tables remain read-only.');
  }
  assert.deepEqual(copy(data), original, 'Presentation changes must not rename or mutate API target/mask fields.');
  h.app.renderRouteTables({ ipv4: [], ipv6: [] });
  for (const family of ['ipv4', 'ipv6']) {
    const [row] = h.$('routes-' + family + '-body').children;
    assert.equal(row.children.length, 1);
    assert.equal(row.children[0].colSpan, 7);
    assert.match(row.textContent, new RegExp(family === 'ipv4' ? 'IPv4' : 'IPv6'));
  }
  assert.equal(h.requests.length, 0);
});

test('DHCP service navigation groups exactly four working children with real static and dynamic header cells', async () => {
  const initial = documentFixture();
  const expectedHeaders = [
    ['view-dhcp-static', ['设备名称', 'MAC 地址', 'IPv4 地址', '子网掩码', '首选 DNS', '备选 DNS', '操作']],
    ['dhcp-blacklist-ipv4-panel', ['设备名称', 'MAC 地址', '操作']],
    ['dhcp-blacklist-ipv6-panel', ['设备名称', 'MAC 地址', '操作']],
    ['view-dhcp-clients', ['分配类型', '设备名称', 'IPv4 地址', 'MAC 地址', '剩余租期', '接口', '操作']]
  ];
  for (const [id, labels] of expectedHeaders) {
    assert.deepEqual(initial.getElementById(id).querySelectorAll('thead th').map(node => node.textContent), labels,
      `${id} must not depend on pseudo-cells or script-invented missing headings.`);
  }
  const h = harness({ demo: false, fetchImpl: clientFetch });
  const group = h.document.querySelector('[aria-labelledby="dhcp-nav-label"]');
  assert(group, 'DHCP服务 needs a real labeled navigation group.');
  assert.equal(group.getAttribute('role'), 'group');
  assert.equal(h.$('dhcp-nav-label').textContent, 'DHCP服务');
  const children = group.querySelectorAll('[data-view]');
  assert.deepEqual(children.map(button => button.dataset.view), ['dhcp', 'dhcp-static', 'dhcp-blacklist', 'dhcp-clients']);
  const labels = ['DHCP服务器', 'DHCP静态分配', 'DHCP黑名单', 'DHCP客户端'];
  for (const [index, button] of children.entries()) {
    assert(button.textContent.includes(labels[index]));
    await button.emit('click');
    await settle();
    assert.equal(h.app.state.view, button.dataset.view);
    assert.equal(h.$('page-title').textContent, labels[index]);
    assert.equal(h.$('view-' + button.dataset.view).hidden, false);
    assert.equal(h.$(button.dataset.view + '-form').getAttribute('data-config'), 'dhcp');
  }
  for (const [id, labels] of expectedHeaders)
    assert.deepEqual(h.$(id).querySelectorAll('thead th').map(node => node.textContent), labels);
  assert.equal(posts(h).length, 0, 'Opening each group child must only read device state.');
});

test('DHCP client table uses returned status, expiry and interface with static, blacklist and ARP actions', async () => {
  const h = arpClientHarness();
  await h.app.navigate('dhcp-clients');
  assert.deepEqual(h.requests.map(request => [request.action, request.method]), [
    ['dhcp', 'GET'], ['status', 'GET'], ['vlan', 'GET'], ['arp', 'GET']
  ]);
  assert.equal(h.$('page-title').textContent, 'DHCP客户端');
  assert.equal(h.$('dhcp-clients-count').textContent, '4');
  assert.deepEqual(copy(h.app.collectDhcpClients()), CLIENT_DHCP);
  assert.equal(h.$('dhcp-clients-form').querySelector('button[type="submit"]'), null);
  const dynamic = clientEntry(h);
  const activeStatic = clientEntry(h, '192.168.8.20');
  const reserved = clientEntry(h, '192.168.8.22');
  const unknown = clientEntry(h, '192.168.8.23');
  assert.deepEqual(dynamic.row.children.slice(0, 6).map(cell => cell.textContent),
    ['动态', 'Dynamic-Client', '192.168.8.21', '02:11:22:33:44:55', '1 时 0 分', 'lan']);
  assert.equal(activeStatic.row.children[0].textContent, '静态');
  assert.equal(activeStatic.row.children[4].textContent, '2 时 0 分', 'An active static lease retains runtime expiry.');
  assert.equal(reserved.row.children[0].textContent, '静态');
  assert.equal(reserved.row.children[4].textContent, '—', 'Reservation-only rows are not permanent or online leases.');
  assert.equal(unknown.row.children[5].textContent, '—', 'An absent interface must never be inferred from the address.');
  for (const entry of h.app.state.dhcpClientRows) {
    assert.equal(entry.row.children.length, 7);
    assert.equal(entry.row.querySelectorAll('button').length, 3);
    assert.equal(entry.staticButton.type, 'button');
    assert.equal(entry.blacklistButton.type, 'button');
    assert.equal(entry.arpButton.type, 'button');
    assert.equal(entry.blacklistButton.textContent, '加入黑名单');
    const bound = ARP_DEVICE.entries.some(item =>
      item.interface === entry.client.interface && item.ip === entry.client.ip &&
      item.mac.toUpperCase() === entry.client.mac.toUpperCase());
    assert.equal(entry.arpButton.textContent, bound ? '移除ARP绑定' : '加入ARP绑定');
    assert.equal(entry.arpButton.getAttribute('aria-label'), `${entry.arpButton.textContent}：${entry.client.name || entry.client.ip || entry.client.mac}`);
    assert.equal(entry.staticButton.disabled, false);
    assert.equal(entry.blacklistButton.disabled, false);
  }
  assert.equal(dynamic.staticButton.textContent, '加入静态分配');
  assert.equal(activeStatic.staticButton.textContent, '移除静态分配');
  assert.deepEqual(activeStatic.row.querySelectorAll('button'),
    [activeStatic.staticButton, activeStatic.blacklistButton, activeStatic.arpButton],
    'Static, blacklist and ARP actions keep a stable DOM order even when labels differ.');
  assert.deepEqual(dynamic.row.querySelectorAll('button'),
    [dynamic.staticButton, dynamic.blacklistButton, dynamic.arpButton],
    'The add-static action keeps the same first slot on dynamic rows.');
  assert.match(h.$('dhcp-clients-help').textContent, /租约与静态分配.*不能据此判断设备是否在线/);
  const warning = h.$('dhcp-clients-warning');
  assert.match(warning.textContent, /黑名单.*只更改本机 IPv4 DHCP 规则.*不会封禁普通流量/);
  assert.match(warning.dataset.demoText, /不添加 IPv6 或 DUID 规则/);
  assert.equal(h.app.state.dirty.has('dhcp-clients'), false);
  assert.equal(posts(h).length, 0);
  assert.equal(h.app.hasDemoStore(), false);
});

test('DHCP client action trio stays in one non-wrapping row and all table actions share bordered geometry', async () => {
  const h = harness({ demo: false, fetchImpl: clientFetch });
  await h.app.navigate('dhcp-clients');
  const entry = clientEntry(h);
  const controls = entry.row.querySelector('.client-quick-actions');
  assert(controls);
  assert.deepEqual(controls.querySelectorAll('button'), [
    entry.staticButton, entry.blacklistButton, entry.arpButton
  ]);
  assert.match(css, /\.client-quick-actions\s*\{[^}]*display\s*:\s*grid[^}]*grid-template-columns\s*:\s*84px\s+74px\s+88px[^}]*gap\s*:\s*7px[^}]*white-space\s*:\s*nowrap/i);
  assert.match(css, /\.dhcp-clients-table[^{}]*(?:client-actions-column|client-actions)[^{}]*\{[^}]*width\s*:\s*280px/i);
  assert.match(css, /\.client-quick-actions \.table-action-button\s*\{[^}]*white-space\s*:\s*nowrap/i);

  const geometry = /\.table-action-button,\s*\.table-status-toggle,\s*\.table-delete-toggle\s*\{([^}]*)\}/g;
  const blocks = [...css.matchAll(geometry)].map(match => match[1]);
  assert(blocks.length);
  const block = blocks.at(-1);
  for (const declaration of [
    /height\s*:\s*34px/i, /min-height\s*:\s*34px/i, /padding\s*:\s*7px\s+10px/i,
    /border\s*:\s*1px\s+solid/i, /font-size\s*:\s*12px/i
  ]) assert.match(block, declaration, `Shared action-button geometry must include ${declaration}.`);
  assert.match(css, /\.table-delete-toggle\s*\{[^}]*color\s*:\s*var\(--red\)/i,
    'Delete remains visibly red while sharing the edit-button border geometry.');
  for (const group of ['.arp-row-actions', '.nat-row-actions', '.ddns-row-actions'])
    assert.match(css, new RegExp(escapedCSS(group) + '[^{]*\\{[^}]*gap\\s*:\\s*7px', 'i'),
      `${group} must keep a visible gap between bordered actions.`);
  assert.equal(posts(h).length, 0);
});

test('DHCP client ARP quick action directly saves a normal binding, preserves other entries and refreshes its label', async () => {
  const h = arpClientHarness();
  await h.app.navigate('arp');
  assert.equal(h.app.state.arpRows.length, ARP_DEVICE.entries.length);
  await h.app.navigate('dhcp-clients');

  for (const row of h.app.state.dhcpClientRows) {
    assert(row.arpButton, 'Every DHCP client row must expose an ARP action, even if safety guards disable it.');
    const bound = ARP_DEVICE.entries.some(item => item.interface === row.client.interface &&
      item.ip === row.client.ip && item.mac.toUpperCase() === row.client.mac.toUpperCase());
    assert.equal(row.arpButton.textContent, bound ? '移除ARP绑定' : '加入ARP绑定');
  }
  const client = clientEntry(h);
  assert.equal(client.arpButton.disabled, false);
  const before = copy(h.app.collectArp().entries);
  await client.arpButton.emit('click');
  await settle();
  assert.equal(h.app.state.dialogOpen, false, 'Adding a safe client binding does not require confirmation.');
  assert.equal(posts(h).length, 1, 'The ARP quick action directly submits exactly one configuration write.');
  assert.equal(posts(h)[0].action, 'arp');
  const saved = copy(posts(h)[0].body.entries);
  assert.equal(saved.length, before.length + 1);
  assert.deepEqual(saved[0], before[0], 'Unrelated existing ARP entries must be retained.');
  const added = saved.find(item => item.ip === '192.168.8.21');
  assert(added, 'The client IPv4 address must be staged as the ARP binding IP.');
  assert.deepEqual(
    { name: added.name, ip: added.ip, mac: added.mac, interface: added.interface, mode: added.mode, enabled: added.enabled },
    { name: 'Dynamic-Client', ip: '192.168.8.21', mac: '02:11:22:33:44:55',
      interface: 'lan', mode: 'normal', enabled: true }
  );
  assert.deepEqual(copy(h.arpState().entries), saved,
    'The synthetic device double returns the persisted post-save configuration on the following GET.');
  await h.app.navigate('dhcp-clients');
  const refreshed = clientEntry(h);
  assert.equal(refreshed.arpButton.textContent, '移除ARP绑定',
    'A matching interface/IP/MAC binding changes the action after ARP config and status reload.');
  assert.equal(posts(h).length, 1);
});

test('DHCP client ARP removal requires confirmation, preserves siblings and returns to add after reload', async () => {
  const h = arpClientHarness();
  await h.app.navigate('arp');
  const before = copy(h.app.collectArp().entries);
  await h.app.navigate('dhcp-clients');
  h.app.state.dirty.add('network');
  const client = clientEntry(h, '192.168.8.20');
  assert.equal(client.arpButton.textContent, '移除ARP绑定',
    'The exact existing interface/IP/MAC match is a removal action even if its name differs.');
  const noWrite = client.arpButton.emit('click');
  await settle();
  assert.equal(h.app.state.dialogOpen, true, 'Removing a binding is destructive and requires confirmation.');
  assert.equal(posts(h).length, 0, 'No removal is POSTed before user confirmation.');
  assert.match(h.$('dialog-description').textContent, /ARP/);
  h.app.finishDialog(true);
  await noWrite;
  await settle();
  assert.equal(posts(h).length, 1);
  assert.equal(posts(h)[0].action, 'arp');
  assert.deepEqual(copy(posts(h)[0].body.entries), [],
    'Confirmed removal submits the exact complete ARP list and preserves unrelated siblings (none here).');
  assert.deepEqual(copy(h.arpState().entries), []);
  await h.app.navigate('dhcp-clients');
  assert.equal(clientEntry(h, '192.168.8.20').arpButton.textContent, '加入ARP绑定');
  assert.equal(posts(h).length, 1);
  assert.equal(h.app.state.dirty.has('network'), true,
    'Immediate ARP removal must not clear an unrelated page draft.');
  assert.equal(posts(h).some(request => request.action === 'network'), false);
  assert.deepEqual(before, ARP_DEVICE.entries);
});

test('DHCP client ARP mapping follows each verified LAN interface and preserves mixed-port rows', async () => {
  const status = copy(CLIENT_STATUS);
  status.clients.push({
    name: 'LAN2-Client', ip: '192.168.9.20', mac: '02:11:22:33:44:78',
    expires: 1800003600, interface: 'r3g_lan2', status: 'dynamic'
  });
  const arp = { ...copy(ARP_DEVICE), entries: [
    ...copy(ARP_DEVICE.entries),
    { id: 'arp_lan2', name: 'LAN2-NAS', ip: '192.168.9.10', mac: '02:11:22:33:44:79',
      interface: 'r3g_lan2', mode: 'normal', enabled: true }
  ] };
  const h = arpClientHarness(arp, status);
  await h.app.navigate('arp');
  const rows = h.app.state.arpRows;
  assert.deepEqual(copy(rows.map(row => row.entry.interface)), ['lan', 'r3g_lan2']);
  await rows[0].tr.querySelector('[data-arp-action="edit"]').emit('click');
  assert.equal(h.$('arp-entry-interface').value, 'lan',
    'Editing a LAN1 entry selects its own LAN1 binding interface.');
  await h.$('arp-entry-cancel').emit('click');
  await rows[1].tr.querySelector('[data-arp-action="edit"]').emit('click');
  assert.equal(h.$('arp-entry-interface').value, 'r3g_lan2',
    'Editing a LAN2 entry independently selects the dedicated LAN2 interface.');
  await h.$('arp-entry-cancel').emit('click');
  await h.app.navigate('dhcp-clients');
  const lan2 = clientEntry(h, '192.168.9.20');
  assert.equal(lan2.arpButton.disabled, false);
  await lan2.arpButton.emit('click');
  await settle();
  assert.equal(posts(h).length, 1);
  const entries = copy(posts(h)[0].body.entries);
  assert.deepEqual(entries.map(item => [item.ip, item.interface]), [
    ['192.168.8.20', 'lan'], ['192.168.9.10', 'r3g_lan2'], ['192.168.9.20', 'r3g_lan2']
  ], 'The client LAN2 interface selects its subnet/interface and retains mixed-port siblings.');
});

test('DHCP client ARP action refuses interface inference and blocks conflict, capacity and unavailable states', async () => {
  const capacityEntries = [
    copy(ARP_DEVICE.entries[0]),
    ...Array.from({ length: 63 }, (_, index) => ({
      id: 'arp_capacity_' + index, name: 'Capacity-' + index,
      ip: '192.168.8.' + (30 + index),
      mac: '02:aa:bb:cc:dd:' + index.toString(16).padStart(2, '0'),
      interface: 'lan', mode: 'normal', enabled: true
    }))
  ];
  const unknownStatus = copy(CLIENT_STATUS);
  unknownStatus.clients.find(client => client.ip === '192.168.8.21').interface = 'not_a_lan_interface';
  const cases = [
    ['ip-conflict', { ...copy(ARP_DEVICE), entries: [...copy(ARP_DEVICE.entries), {
      id: 'arp_conflicting_ip', name: 'Different-Device', ip: '192.168.8.21',
      mac: '02:11:22:33:44:99', interface: 'lan', mode: 'normal', enabled: true
    }] }, CLIENT_STATUS, '192.168.8.21'],
    ['unknown-interface', ARP_DEVICE, unknownStatus, '192.168.8.21'],
    ['capacity', { ...copy(ARP_DEVICE), entries: capacityEntries }, CLIENT_STATUS, '192.168.8.21'],
    ['unavailable', { available: false, reason: 'fixture unavailable', interfaces: [], entries: [] },
      CLIENT_STATUS, '192.168.8.21']
  ];

  for (const [name, arp, status, clientIP] of cases) {
    const h = arpClientHarness(arp, status);
    await h.app.navigate('arp');
    await h.app.navigate('dhcp-clients');
    const client = clientEntry(h, clientIP);
    assert(client.arpButton, `${name}: the ARP quick-action slot must remain present.`);
    const before = h.app.state.arpRows.length;
    const click = client.arpButton.emit('click');
    await settle();
    if (name === 'ip-conflict') {
      assert.equal(h.app.state.dialogOpen, true, `${name}: conflict must produce an explicit modal.`);
      assert.equal(posts(h).length, 0, `${name}: conflict must not POST.`);
      h.app.finishDialog(false);
      await click;
    } else {
      assert.equal(client.arpButton.disabled, true, `${name}: unsafe eligibility must disable the action.`);
      assert.equal(h.app.state.dialogOpen, false);
    }
    assert.equal(h.app.state.arpRows.length, before, `${name}: unsafe action must not mutate the current list.`);
    assert.equal(posts(h).length, 0, `${name}: blocked staging must not POST.`);
  }
});

test('DHCP client ARP write timeout is never retried automatically', async () => {
  const h = arpClientHarness(ARP_DEVICE, CLIENT_STATUS, { failArpPost: true });
  await h.app.navigate('arp');
  await h.app.navigate('dhcp-clients');
  await clientEntry(h).arpButton.emit('click');
  await settle();
  assert.equal(posts(h).filter(request => request.action === 'arp').length, 1);
  await settle();
  assert.equal(posts(h).filter(request => request.action === 'arp').length, 1,
    'An uncertain ARP write is not automatically resubmitted.');
  assert.match(h.$('notice-text').textContent, /没有自动重试|不会自动重试/);
});

test('DHCP client quick additions immediately submit complete DHCP configuration and wait for applied state', async () => {
  let current = copy(CLIENT_DHCP);
  let complete;
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action !== 'dhcp') return clientFetch(action, options);
    if (options.method === 'GET') return jsonResponse(copy(current));
    return new Promise(resolve => { complete = () => {
      current = preserveOmittedDhcpDns(current, JSON.parse(options.body));
      if (!current.leases.at(-1).id) current.leases.at(-1).id = 'new_lease';
      resolve(jsonResponse({ applied: true }));
    }; });
  } });
  await load(h, 'dhcp-clients');
  const before = copy(current);
  const entry = clientEntry(h);
  const addingStatic = entry.staticButton.emit('click');
  assert.equal(h.app.state.dialogOpen, false);
  assert.equal(posts(h).length, 1);
  assert.deepEqual(copy(h.app.collectDhcpClients()), before);
  assert.equal(entry.staticButton.textContent, '加入静态分配');
  assert.equal(entry.staticButton.disabled, true);
  await entry.staticButton.emit('click');
  await entry.blacklistButton.emit('click');
  assert.equal(posts(h).length, 1);
  const first = copy(posts(h)[0].body);
  assert.deepEqual(first.leases.slice(0, -1), withoutLegacyDhcpDns(before, ['nas']).leases);
  assert.deepEqual(first.leases.at(-1), { id: '', name: 'Dynamic-Client', mac: '02:11:22:33:44:55',
    ip: '192.168.8.21', netmask: '', disabled: false, dns: [] });
  assert.deepEqual(first.blacklist, before.blacklist);
  complete();
  await addingStatic;
  assert.equal(clientEntry(h).staticButton.textContent, '移除静态分配');
  const addingBlacklist = clientEntry(h).blacklistButton.emit('click');
  assert.equal(posts(h).length, 2);
  assert.equal(clientEntry(h).blacklistButton.textContent, '加入黑名单');
  const second = copy(posts(h)[1].body);
  assert.deepEqual(second.leases, withoutLegacyDhcpDns(current, ['nas']).leases);
  assert.deepEqual(second.servers, before.servers);
  assert.deepEqual(second.blacklist.ipv6, before.blacklist.ipv6);
  assert.deepEqual(second.blacklist.ipv4, [...before.blacklist.ipv4, { mac: '02:11:22:33:44:55', disabled: false }]);
  complete();
  await addingBlacklist;
  assert.equal(h.app.state.dialogOpen, false);
  assert.deepEqual(posts(h).map(request => request.action), ['dhcp', 'dhcp']);
  for (const post of posts(h)) assert.equal(post.headers['X-CSRF-Token'], 'initial-test-csrf');
  assertNoApplyUI(h);
  assert.deepEqual(copy(h.app.collectDhcpClients()), current);
  assert.equal(h.app.state.dirty.has('dhcp-clients'), false);
  assert.equal(clientEntry(h).blacklistButton.textContent, '移除黑名单');
});

test('DHCP client confirmed static removal immediately POSTs only the baseline target and preserves siblings', async () => {
  let current = copy(CLIENT_DHCP);
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action === 'status' && options.method === 'GET') return jsonResponse(copy(CLIENT_STATUS));
    if (action === 'vlan' && options.method === 'GET') return jsonResponse(copy(DEVICE.vlan));
    if (action === 'arp' && options.method === 'GET') return jsonResponse(copy(ARP_DEVICE));
    if (action !== 'dhcp') return defaultDeviceFetch(action, options);
    if (options.method === 'POST') {
      current = preserveOmittedDhcpDns(current, JSON.parse(options.body));
      return jsonResponse({ applied: true });
    }
    return jsonResponse(copy(current));
  } });
  await load(h, 'dhcp-clients');
  h.app.state.dirty.add('network');
  await clientEntry(h).staticButton.emit('click');
  assert.equal(posts(h).length, 1);
  const original = copy(current);
  const cancelled = clientEntry(h, '192.168.8.20').staticButton.emit('click');
  assert(h.app.state.dialogOpen);
  assert.match(h.$('dialog-description').textContent, /确认后将立即提交这一项的删除.*无需在页底再次保存/);
  h.app.finishDialog(false);
  await cancelled;
  assert.deepEqual(current, original);
  assert.equal(posts(h).length, 1);
  const removing = clientEntry(h, '192.168.8.20').staticButton.emit('click');
  assert(h.app.state.dialogOpen);
  h.app.finishDialog(true);
  await removing;
  await settle();
  const expected = { ...copy(original), leases: original.leases.filter(lease => lease.id !== 'nas') };
  assert.equal(posts(h).length, 2);
  assert.equal(posts(h)[1].action, 'dhcp');
  assert.deepEqual(copy(posts(h)[1].body), expected,
    'Only the targeted MAC/IP reservation is removed; the earlier saved addition survives.');
  assert.deepEqual(current, expected);
  assert.deepEqual(copy(h.app.state.config['dhcp-clients']), expected);
  assert.equal(h.app.state.dirty.has('dhcp-clients'), false);
  assert.equal(h.app.state.dirty.has('network'), true);
  assert.equal(posts(h).some(request => request.action === 'network'), false);
  assertNoApplyUI(h);
});

test('external static clients retain static/remove wording but cannot invent an editable reservation to remove', async () => {
  const status = copy(CLIENT_STATUS);
  status.clients.push({ name: 'External-Static', ip: '192.168.8.40', mac: '02:11:22:33:44:70',
    expires: null, interface: 'lan', status: 'static' });
  const h = harness({ demo: false, fetchImpl: (action, options) =>
    action === 'status' ? jsonResponse(status) : clientFetch(action, options) });
  await load(h, 'dhcp-clients');
  const entry = clientEntry(h, '192.168.8.40');
  const original = copy(h.app.collectDhcpClients());
  assert.equal(entry.row.children[0].textContent, '静态');
  assert.equal(entry.staticButton.textContent, '移除静态分配');
  assert.equal(entry.staticButton.disabled, true);
  assert.match(entry.staticButton.title, /外部|未受.*管理|不支持|复杂|当前配置中没有/);
  await h.app.changeDhcpClient(entry, 'remove-static');
  assert.deepEqual(copy(h.app.collectDhcpClients()), original);
  assert.equal(h.app.state.dialogOpen, false, 'An unsupported external record must not open a fake removal dialog.');
  assert.equal(h.app.state.dirty.has('dhcp-clients'), false);
  assert.equal(posts(h).length, 0);
});

test('DHCP client add actions reactivate saved reservation identity/DNS and blacklist entries without duplication', async () => {
  const dhcp = copy(CLIENT_DHCP);
  const reservation = { id: 'disabled_client', name: 'Existing-Name', mac: '02:11:22:33:44:55',
    ip: '192.168.8.21', netmask: '', disabled: true, dns: ['8.8.8.8', '2001:4860:4860::8844'] };
  dhcp.leases.push(reservation);
  dhcp.blacklist.ipv4.push({ mac: reservation.mac.toLowerCase(), disabled: true });
  let current = copy(dhcp);
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action !== 'dhcp') return clientFetch(action, options);
    if (options.method === 'GET') return jsonResponse(copy(current));
    current = preserveOmittedDhcpDns(current, JSON.parse(options.body));
    return jsonResponse({ applied: true });
  } });
  await load(h, 'dhcp-clients');
  await clientEntry(h).staticButton.emit('click');
  await clientEntry(h).blacklistButton.emit('click');
  const saved = copy(h.app.collectDhcpClients());
  assert.equal(saved.leases.length, dhcp.leases.length);
  assert.deepEqual(saved.leases.at(-1), { ...reservation, disabled: false });
  assert.deepEqual(saved.blacklist.ipv4, [...dhcp.blacklist.ipv4.slice(0, -1),
    { ...dhcp.blacklist.ipv4.at(-1), disabled: false }]);
  assert.deepEqual(saved.servers, dhcp.servers);
  assert.deepEqual(saved.blacklist.ipv6, dhcp.blacklist.ipv6);
  assert.equal(clientEntry(h).blacklistButton.disabled, false);
  assert.equal(clientEntry(h).blacklistButton.textContent, '移除黑名单');
  assert.equal(h.app.state.dirty.has('dhcp-clients'), false);
  assert.equal(posts(h).length, 2);
  assert.deepEqual(copy(posts(h)[1].body), withoutLegacyDhcpDns(saved, ['nas', 'disabled_client']));
});

test('DHCP client quick-static guards reject duplicate MAC/IP, invalid address or nonunicast MAC without writing', async () => {
  const cases = [
    ['MAC conflict', { mac: '02:11:22:33:44:54' }],
    ['IP conflict', { ip: '192.168.8.20' }],
    ['router address', { ip: '192.168.8.1' }],
    ['network address', { ip: '192.168.8.0' }],
    ['broadcast address', { ip: '192.168.8.255' }],
    ['outside LAN1', { ip: '192.168.9.21', interface: 'r3g_lan2' }],
    ['IPv6 address', { ip: '2001:db8::21' }],
    ['multicast MAC', { mac: '01:11:22:33:44:55' }]
  ];
  const h = harness({ demo: false, fetchImpl: clientFetch });
  await load(h, 'dhcp-clients');
  const original = copy(h.app.collectDhcpClients());
  for (const [name, attributes] of cases) {
    const client = { ...CLIENT_STATUS.clients[0], ...attributes };
    h.app.state.status = { clients: [client] };
    h.app.renderDhcpClients(h.app.state.status);
    const [entry] = h.app.state.dhcpClientRows;
    assert.equal(entry.staticButton.disabled, true, name);
    await h.app.changeDhcpClient(entry, 'add-static');
    assert.deepEqual(copy(h.app.collectDhcpClients()), original, name);
    assert.equal(h.app.state.dirty.has('dhcp-clients'), false, name);
  }
  assert.equal(posts(h).length, 0);
});

test('DHCP client quick operations enforce independent 64-entry reservation and blacklist limits', async () => {
  const mac = index => '02:22:33:44:' + Math.floor(index / 256).toString(16).padStart(2, '0') + ':' +
    (index % 256).toString(16).padStart(2, '0');
  const h = harness({ demo: false, fetchImpl: clientFetch });
  await load(h, 'dhcp-clients');
  const original = copy(CLIENT_DHCP);
  h.app.state.config['dhcp-clients'] = { ...copy(original), leases: Array.from({ length: 64 }, (_, index) => ({
    id: 'full_' + index, name: 'Host-' + index, mac: mac(index), ip: '192.168.8.' + (index + 100),
    netmask: '', disabled: false, dns: [] })) };
  h.app.renderDhcpClients(h.app.state.status);
  assert.equal(clientEntry(h).staticButton.disabled, true);
  assert.equal(clientEntry(h).blacklistButton.disabled, false, 'A full reservation table cannot also block a free blacklist slot.');
  const fullLeases = copy(h.app.collectDhcpClients());
  await h.app.changeDhcpClient(clientEntry(h), 'add-static');
  assert.deepEqual(copy(h.app.collectDhcpClients()), fullLeases);
  assert.match(h.$('notice-text').textContent, /64 条/);
  h.app.state.config['dhcp-clients'] = { ...copy(original), blacklist: { ...copy(original.blacklist),
    ipv4: Array.from({ length: 64 }, (_, index) => ({ mac: mac(index), disabled: false })) } };
  h.app.renderDhcpClients(h.app.state.status);
  assert.equal(clientEntry(h).staticButton.disabled, false);
  assert.equal(clientEntry(h).blacklistButton.disabled, true);
  const fullBlacklist = copy(h.app.collectDhcpClients());
  await h.app.changeDhcpClient(clientEntry(h), 'blacklist');
  assert.deepEqual(copy(h.app.collectDhcpClients()), fullBlacklist);
  assert.match(h.$('notice-text').textContent, /64 个/);
  assert.equal(h.app.state.dirty.has('dhcp-clients'), false);
  assert.equal(posts(h).length, 0);
});

test('DHCP client status refresh preserves saved configuration and a failed read disables actions', async () => {
  let failStatus = false;
  let refreshed = copy(CLIENT_STATUS);
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action === 'status') {
      if (failStatus) return {
        ok: false, status: 400,
        text: async () => JSON.stringify({
          ok: false, error: { code: 'FIXTURE_STATUS_UNAVAILABLE', message: 'fixture telemetry unavailable' }
        })
      };
      return jsonResponse(copy(refreshed));
    }
    return clientFetch(action, options);
  } });
  await load(h, 'dhcp-clients');
  const saved = copy(h.app.collectDhcpClients());
  refreshed.clients[0].expires = 1800001800;
  await h.app.refreshStatus();
  assert.deepEqual(copy(h.app.collectDhcpClients()), saved);
  assert.equal(clientEntry(h).row.children[4].textContent, '30 分 0 秒');
  assert.equal(clientEntry(h).row.children[0].textContent, '动态');
  assert.doesNotMatch(clientEntry(h).row.textContent, /草稿/);
  assert.equal(h.app.state.dirty.has('dhcp-clients'), false);
  const lastGood = copy(h.app.state.status);
  failStatus = true;
  await h.app.refreshStatus();
  assert.deepEqual(copy(h.app.state.status), lastGood);
  assert.deepEqual(copy(h.app.collectDhcpClients()), saved);
  assert(h.app.state.statusError);
  assert.equal(clientEntry(h).staticButton.disabled, true);
  assert.equal(clientEntry(h).blacklistButton.disabled, true);
  await h.app.changeDhcpClient(clientEntry(h), 'blacklist');
  assert.deepEqual(copy(h.app.collectDhcpClients()), saved);
  failStatus = false;
  await h.app.refreshStatus();
  assert.equal(h.app.state.statusError, '');
  assert.equal(clientEntry(h).blacklistButton.disabled, false);
  assert.equal(h.app.hasDemoStore(), false);
  assert.equal(posts(h).length, 0);
});

test('DHCP client initial reads fail closed for incomplete DHCP or invalid status data', async () => {
  const missingServers = copy(CLIENT_DHCP); delete missingServers.servers;
  for (const [dhcp, status] of [
    [missingServers, copy(CLIENT_STATUS)],
    [copy(CLIENT_DHCP), {}],
    [copy(CLIENT_DHCP), { clients: [{ ip: '192.168.8.21' }] }],
    [copy(CLIENT_DHCP), { clients: Array(4097).fill(CLIENT_STATUS.clients[0]) }]
  ]) {
    const h = harness({ demo: false, fetchImpl: action => jsonResponse(copy(action === 'dhcp' ? dhcp : status)) });
    h.app.state.view = 'dhcp-clients';
    await h.app.loadConfiguration('dhcp-clients');
    assert.equal(h.app.state.ready.has('dhcp-clients'), false);
    assert(h.$('view-dhcp-clients').classList.contains('is-unavailable'));
    assert.equal(h.app.state.dhcpClientRows.length, 0);
    assert.equal(h.$('dhcp-clients-form').querySelector('button[type="submit"]'), null);
    assert.equal(h.app.hasDemoStore(), false);
    assert.equal(posts(h).length, 0);
  }
});

test('DHCP client table bounds display to 256 rows, renders unknown expiry safely and retains seven-column empty state', async () => {
  const h = harness({ demo: false, fetchImpl: clientFetch });
  await load(h, 'dhcp-clients');
  const clients = Array.from({ length: 257 }, (_, index) => ({
    ...copy(CLIENT_STATUS.clients[0]), name: index ? 'Host-' + index : '<img src=x onerror=alert(1)>',
    expires: index === 0 ? undefined : null, interface: index ? null : '<script>bad</script>'
  }));
  h.app.renderDhcpClients({ clients });
  assert.equal(h.app.state.dhcpClientRows.length, 256);
  assert.equal(h.$('dhcp-clients-count').textContent, '前 256 / 257');
  assert.equal(h.$('dhcp-clients-body').querySelectorAll('img,script').length, 0);
  const [deviceName] = h.app.state.dhcpClientRows[0].row.children[1].children;
  assert.equal(deviceName.tagName, 'span');
  assert.equal(deviceName.classList.contains('table-device-name'), true);
  assert.equal(deviceName.textContent, clients[0].name.slice(0, 19) + '…');
  assert.equal(deviceName.title, clients[0].name);
  assert.equal(deviceName.getAttribute('aria-label'), clients[0].name);
  assert.equal(h.app.state.dhcpClientRows[0].row.children[5].textContent, clients[0].interface);
  assert.equal(h.app.state.dhcpClientRows[1].row.children[4].textContent, '—');
  assert.equal(h.app.state.dhcpClientRows[1].row.children[5].textContent, '—');
  for (const expires of ['invalid-expiry', Infinity]) {
    h.app.renderDhcpClients({ clients: [{ ...CLIENT_STATUS.clients[0], expires }] });
    assert.equal(h.app.state.dhcpClientRows.length, 0, 'Invalid expiry must reject the telemetry, not produce a plausible row.');
    assert.equal(h.$('dhcp-clients-count').textContent, '—');
    assert.equal(h.$('dhcp-clients-body').children[0].children[0].colSpan, 7);
  }
  h.app.renderDhcpClients({ clients: [] });
  const [empty] = h.$('dhcp-clients-body').children;
  assert.equal(empty.children.length, 1);
  assert.equal(empty.children[0].colSpan, 7);
  assert.equal(h.$('dhcp-clients-count').textContent, '0');
  assert.equal(posts(h).length, 0);
});

test('DHCP client removal confirmations cannot mutate a newer session or a newly selected view', async () => {
  for (const transition of ['session', 'navigation']) {
    const h = harness({ demo: false, fetchImpl: clientFetch });
    await load(h, 'dhcp-clients');
    const original = copy(h.app.collectDhcpClients());
    const removing = clientEntry(h, '192.168.8.20').staticButton.emit('click');
    assert(h.app.state.dialogOpen);
    if (transition === 'session') {
      h.app.showAuth({ authenticated: false, needs_password: false });
      await removing;
      assert.equal(h.app.state.config['dhcp-clients'], undefined);
      assert.equal(h.app.state.dhcpClientRows.length, 0);
      assert.equal(h.app.state.session.authenticated, false);
    } else {
      await h.app.navigate('network');
      h.app.finishDialog(true);
      await removing;
      assert.equal(h.app.state.view, 'network');
      assert.deepEqual(copy(h.app.collectDhcpClients()), original);
    }
    assert.equal(h.app.state.dirty.has('dhcp-clients'), false);
    assert.equal(posts(h).length, 0);
  }
});

test('late DHCP client load/status responses cannot overwrite another view or repopulate a reset session', async () => {
  for (const transition of ['navigation', 'session']) {
    let complete;
    const response = new Promise(resolve => { complete = resolve; });
    const h = harness({ demo: false, fetchImpl: (action, options) =>
      action === 'status' ? response : clientFetch(action, options) });
    const loading = h.app.navigate('dhcp-clients');
    if (transition === 'navigation') await h.app.navigate('network');
    else h.app.showAuth({ authenticated: false, needs_password: false });
    complete(jsonResponse(copy(CLIENT_STATUS)));
    await loading;
    assert.equal(h.app.state.ready.has('dhcp-clients'), false);
    assert.equal(h.app.state.config['dhcp-clients'], undefined);
    assert.equal(h.app.state.status, null);
    assert.equal(h.app.hasDemoStore(), false);
    assert.equal(posts(h).length, 0);
    if (transition === 'navigation') assert.equal(h.app.state.view, 'network');
    else assert.equal(h.app.state.session.authenticated, false);
  }
});

test('uncertain DHCP client apply keeps the saved label and sends no retry on online or visibility events', async () => {
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (options.method === 'POST') throw new Error('fixture lost apply response');
    return clientFetch(action, options);
  } });
  await load(h, 'dhcp-clients');
  await clientEntry(h).blacklistButton.emit('click');
  assert.equal(posts(h).length, 1);
  assert.equal(clientEntry(h).blacklistButton.textContent, '加入黑名单');
  await h.window.emit('online');
  await h.document.emit('visibilitychange');
  await settle();
  assert.deepEqual(posts(h).map(request => request.action), ['dhcp']);
  assert.equal(h.requests.some(request => ['apply.confirm', 'apply.revert'].includes(request.action)), false);
  assert.match(h.$('notice-text').textContent, /不会自动重试|不会自动重发/);
  assert.equal(h.app.hasDemoStore(), false);
});

test('DHCP client rejects an unconfirmed apply without switching the action label', async () => {
  const h = harness({ demo: false, fetchImpl: (action, options) =>
    options.method === 'POST' ? jsonResponse({ applied: false }) : clientFetch(action, options) });
  await load(h, 'dhcp-clients');
  await clientEntry(h).staticButton.emit('click');
  assert.equal(posts(h).length, 1);
  assert.deepEqual(copy(h.app.collectDhcpClients()), CLIENT_DHCP);
  assert.equal(clientEntry(h).staticButton.textContent, '加入静态分配');
  assert.equal(clientEntry(h).row.children[0].textContent, '动态');
  assert.match(h.$('notice-text').textContent, /无法核实配置已保存/);
});

test('demo DHCP client quick edits immediately update page memory and never use the network', async () => {
  const h = harness();
  await load(h, 'dhcp-clients');
  const original = copy(await h.app.api('dhcp'));
  const entry = h.app.state.dhcpClientRows.find(entry => entry.client.status === 'dynamic');
  assert(entry, 'Demo client samples need a dynamic lease for the local-only flow.');
  const ip = entry.client.ip;
  await entry.staticButton.emit('click');
  await clientEntry(h, ip).blacklistButton.emit('click');
  assert.match(h.$('notice-text').textContent, /本页内存.*未写入真实设备/);
  assert.equal(h.app.state.dialogOpen, false);
  assertNoApplyUI(h);
  const saved = copy(await h.app.api('dhcp'));
  assert.deepEqual(saved, copy(h.app.collectDhcpClients()));
  assert.ok(saved.leases.find(lease => lease.ip === ip)?.id);
  assert.equal(saved.blacklist.ipv4.length, original.blacklist.ipv4.length + 1);
  for (const button of ['staticButton', 'blacklistButton']) {
    const removing = clientEntry(h, ip)[button].emit('click');
    assert.equal(h.app.state.dialogOpen, true);
    h.app.finishDialog(true);
    await removing;
  }
  assert.deepEqual(copy(await h.app.api('dhcp')), original);
  assert.equal(h.requests.length, 0);
});

test('DHCP server rename keeps its id and disabling retains four ordered DNS addresses', async () => {
  const h = interfaceHarness('dhcp', copy(DEVICE.dhcp));
  await load(h, 'dhcp');
  const [row] = h.app.state.dhcpServerRows;
  assert.equal(row.enabled.checked, true);
  assert.equal(row.id.value, 'DHCP_1');
  row.id.value = 'Office_1';
  await row.id.emit('input');
  assert.equal(row.tab.textContent, 'Office_1');
  const list = row.dns.closest('[data-dns-address-list]');
  const inputs = () => list.querySelectorAll('input');
  const add = list.querySelector('[data-dns-add]');
  const addresses = ['192.168.8.1', '1.1.1.1', '8.8.8.8', '9.9.9.9'];
  assert.deepEqual(inputs().map(input => input.value), [addresses[0], '']);
  inputs()[1].value = addresses[0];
  assert.throws(() => h.app.collectDhcpServers(), /重复/);
  inputs()[1].value = '2001:db8::1';
  assert.throws(() => h.app.collectDhcpServers(), /IPv4/);
  inputs()[1].value = addresses[1];
  for (let index = 2; index < addresses.length; index++) {
    assert.equal(add.disabled, false);
    await add.emit('click');
    assert.equal(inputs().length, index + 1);
    inputs()[index].value = addresses[index];
  }
  assert.equal(add.disabled, true);
  await add.emit('click');
  assert.equal(inputs().length, 4);
  row.enabled.checked = false;
  await row.enabled.emit('change');
  assert.equal(posts(h).length, 0);
  await h.$('dhcp-form').emit('submit');
  assert.equal(posts(h).length, 1);
  const server = { ...DEVICE.dhcp.servers[0], name: 'Office_1', disabled: true, dns: addresses };
  assert.deepEqual(posts(h)[0].body, { ...DEVICE.dhcp, disabled: true, servers: [server] });
  const [reloaded] = h.app.state.dhcpServerRows;
  assert.equal(reloaded.id.value, server.name);
  assert.equal(reloaded.enabled.checked, false);
  const savedList = reloaded.dns.closest('[data-dns-address-list]');
  assert.deepEqual(savedList.querySelectorAll('input').map(input => input.value), addresses);
  assert.equal(savedList.querySelector('[data-dns-add]').disabled, true);
  reloaded.enabled.checked = true;
  await reloaded.enabled.emit('change');
  assert.deepEqual(copy(h.app.collectDhcpServers()), { ...DEVICE.dhcp, servers: [{ ...server, disabled: false }] });
});

test('new DHCP_2 starts disabled with two blank DNS fields and no assigned id', async () => {
  const h = harness({ demo: false, fetchImpl: defaultDeviceFetch });
  await load(h, 'dhcp');
  await h.$('add-dhcp-server').emit('click');
  const [first, second] = h.app.state.dhcpServerRows;
  assert.equal(second.id.value, 'DHCP_2');
  assert.equal(second.tab.textContent, 'DHCP_2');
  assert.equal(second.enabled.checked, false);
  const list = second.dns.closest('[data-dns-address-list]');
  assert.deepEqual(list.querySelectorAll('input').map(input => input.value), ['', '']);
  await first.tab.emit('click');
  assert(list.querySelectorAll('input,button').every(control => control.disabled));
  await second.tab.emit('click');
  assert(list.querySelectorAll('input,button').every(control => !control.disabled));
  second.interface.value = 'r3g_lan2';
  second.ipaddr.value = '192.168.9.1';
  second.netmask.value = '255.255.255.0';
  second.enabled.checked = true;
  await second.enabled.emit('change');
  second.start.value = '10';
  second.limit.value = '50';
  await h.$('dhcp-form').emit('submit');
  assert.equal(posts(h).length, 1);
  assert.deepEqual(posts(h)[0].body.servers, [DEVICE.dhcp.servers[0], {
    id: '', name: 'DHCP_2', interface: 'r3g_lan2', ipaddr: '192.168.9.1', netmask: '255.255.255.0',
    gateway: '', dns: [], start: 10, limit: 50, leasetime: '12h', disabled: false
  }]);
});

for (const keepDraft of [false, true]) {
  test(`DHCP server cancel-add ${keepDraft ? 'preserves a saved-instance draft' : 'clears dirty when no draft remains'} and focuses the remaining tab`, async () => {
    const h = harness({ demo: false, fetchImpl: defaultDeviceFetch });
    await h.app.navigate('dhcp');
    const form = h.$('dhcp-form');
    const saveBar = form.querySelector('.save-bar');
    const [saved] = h.app.state.dhcpServerRows;
    if (keepDraft) {
      saved.leasetime.value = '24h';
      await form.emit('input', { target: saved.leasetime });
    }
    const expected = copy(h.app.collectDhcpServers());
    assert.equal(expected.servers[0].leasetime, keepDraft ? '24h' : DEVICE.dhcp.servers[0].leasetime);
    assert.equal(h.app.state.dirty.has('dhcp'), keepDraft);
    const add = h.$('add-dhcp-server');
    await add.click();
    const [, draft] = h.app.state.dhcpServerRows;
    assert.equal(h.document.activeElement, draft.id);
    assert.equal(h.app.state.dirty.has('dhcp'), true);
    assert.equal(saveBar.classList.contains('has-changes'), true);
    draft.id.value = 'Discard-Me';
    const cancel = draft.panel.querySelector('.dhcp-cancel-add');
    assert.equal(cancel.textContent, '取消添加');
    cancel.focus();
    await cancel.click();
    assert.equal(h.app.state.dhcpServerRows.length, 1);
    assert.equal(h.app.state.dhcpActiveServer, saved);
    assert.equal(h.$('dhcp-server-tabs').querySelectorAll('[role="tab"]').length, 1);
    assert.equal(saved.tab.getAttribute('aria-selected'), 'true');
    assert.equal(saved.panel.hidden, false);
    assert.equal(h.document.activeElement, saved.tab);
    assert.equal(h.app.state.dirty.has('dhcp'), keepDraft);
    assert.equal(saveBar.classList.contains('has-changes'), keepDraft);
    assert.deepEqual(copy(h.app.collectDhcpServers()), expected);
    assert.equal(posts(h).length, 0);
  });
}

test('DHCP server tabs keep the selected instance across reads and Save', async () => {
  const second = { ...copy(DEVICE.dhcp.servers[0]), id: 'lan2_server', interface: 'r3g_lan2',
    ipaddr: '192.168.9.1', gateway: '192.168.9.1', dns: ['192.168.9.1'] };
  let saved = { ...copy(DEVICE.dhcp), servers: [...copy(DEVICE.dhcp.servers), second] };
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action === 'dhcp' && options.method === 'POST') {
      saved = JSON.parse(options.body);
      return jsonResponse({ applied: true });
    }
    if (action === 'dhcp') return jsonResponse(copy(saved));
    return defaultDeviceFetch(action, options);
  } });
  await load(h, 'dhcp');
  const container = h.$('dhcp-server-tabs');
  assert.deepEqual(copy(h.app.state.dhcpInterfaces.map(([iface]) => iface)), ['lan', 'r3g_lan2'],
    'DHCP interfaces must come from enabled VLAN LAN1/LAN2 ports, not invented endpoints.');
  assert.deepEqual(copy(h.app.state.dhcpServerRows[0].interface.options.map(option => option.value)), ['lan', 'r3g_lan2']);
  const serverPayload = h.app.collectDhcpServers();
  assert.deepEqual(copy(serverPayload.leases), DEVICE.dhcp.leases,
    'A DHCP server edit retains static leases in the full payload.');
  assert.deepEqual(copy(serverPayload.blacklist), DEVICE.dhcp.blacklist,
    'A DHCP server edit retains both blacklist families in the full payload.');
  const tabs = container.querySelectorAll('[role=tab]');
  assert.equal(tabs.length, 2);
  const panels = tabs.map(tab => {
    const panelId = tab.getAttribute('aria-controls');
    assert(panelId, 'Every DHCP server tab must identify its tab panel.');
    const panel = h.$(panelId);
    assert.equal(panel.getAttribute('role'), 'tabpanel');
    assert.equal(panel.getAttribute('aria-labelledby'), tab.id);
    return panel;
  });
  assert.equal(tabs[0].getAttribute('aria-selected'), 'true');
  assert.equal(panels[0].hidden, false);
  assert.equal(panels[1].hidden, true);
  await tabs[1].emit('click');
  assert.equal(tabs[0].getAttribute('aria-selected'), 'false');
  assert.equal(tabs[1].getAttribute('aria-selected'), 'true');
  assert.equal(panels[0].hidden, true);
  assert.equal(panels[1].hidden, false);
  assert.equal(h.requests.find(request => request.method !== 'POST')?.action, 'dhcp');
  const selectedTab = () => container.querySelectorAll('[role=tab]').find(tab => tab.getAttribute('aria-selected') === 'true');
  const keepSecond = () => {
    const active = selectedTab();
    assert.equal(active?.textContent, 'lan2_server');
    assert.equal(h.$(active.getAttribute('aria-controls')).hidden, false);
  };
  await h.app.loadConfiguration('dhcp');
  keepSecond();
  h.app.state.dhcpServerRows[1].leasetime.value = '2h';
  await h.$('dhcp-form').emit('submit');
  keepSecond();
  assert.equal(posts(h).length, 1);
  assert.deepEqual(copy(saved), { ...copy(DEVICE.dhcp), servers: [copy(DEVICE.dhcp.servers[0]), { ...second, leasetime: '2h' }] });
});

test('shared LAN1/LAN2 VID exposes only one DHCP and route logical interface', async () => {
  const shared = copy(DEVICE.vlan);
  shared.ports[1].vid = shared.ports[0].vid;
  shared.ports[1].ipaddr = shared.ports[0].ipaddr;
  shared.ports[1].netmask = shared.ports[0].netmask;
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action === 'vlan') return jsonResponse(shared);
    return defaultDeviceFetch(action, options);
  } });
  await h.app.navigate('dhcp');
  assert.deepEqual(copy(h.app.state.dhcpInterfaces), [['lan', 'LAN 1（lan）']],
    'Shared VID means LAN2 is a physical member of LAN1, not a second routed DHCP endpoint.');
  assert.deepEqual(copy(h.app.state.routeInterfaces), [['wan', 'WAN（wan）'], ['lan', 'LAN 1（lan）']]);
  const dhcpIface = h.app.state.dhcpServerRows[0].interface;
  assert.deepEqual(copy(dhcpIface.options.map(option => option.value)), ['lan']);
  await h.app.navigate('static-routes');
  assert.deepEqual(copy(h.app.state.routeInterfaces), [['wan', 'WAN（wan）'], ['lan', 'LAN 1（lan）']]);
  const route = h.app.state.routeRows[0];
  assert.equal(h.app.collectRoutes().routes[0].interface, 'lan');
  await rowButton(route.row, '编辑').emit('click');
  assert.deepEqual(copy(route.row.children[5].querySelector('select').options.map(option => option.value)), ['wan', 'lan']);
});

test('separate DHCP static page reads and directly saves through dhcp without a pending window', async () => {
  const h = harness({ demo: false, fetchImpl: defaultDeviceFetch });
  await h.app.navigate('dhcp-static');
  assert.equal(h.app.state.view, 'dhcp-static');
  assert.equal(h.$('dhcp-static-form').getAttribute('data-config'), 'dhcp');
  assert.equal(h.requests.find(request => request.method !== 'POST')?.action, 'dhcp');
  assert.deepEqual(h.$('leases-body').parent.querySelectorAll('thead th').map(cell => cell.textContent),
    ['设备名称', 'MAC 地址', 'IPv4 地址', '子网掩码', '首选 DNS', '备选 DNS', '操作']);
  h.app.renderDhcpStatic({ ...copy(DEVICE.dhcp), leases: [] });
  assert.equal(h.$('leases-body').children[0].children[0].colSpan, 7,
    'The empty static table spans all seven columns after adding the per-lease subnet mask.');
  h.app.renderDhcpStatic(copy(DEVICE.dhcp));
  const originalRow = h.app.state.leaseRows[0];
  expectReadOnlyRow(originalRow.row);
  const actionCell = originalRow.row.children[6];
  const toggle = actionCell.querySelector('.table-status-toggle');
  const remove = actionCell.querySelector('.table-delete-toggle');
  assert(toggle && remove, 'The per-lease enable toggle and confirmed delete must share 操作.');
  assert.deepEqual(actionCell.querySelectorAll('button'), [toggle, rowButton(actionCell, '编辑'), remove],
    'The lease config toggle, edit and delete share the final 操作 cell.');
  assert.equal(originalRow.row.querySelectorAll('.table-status-toggle').length, 1);
  assert.equal(originalRow.row.children[0].querySelectorAll('button').length, 0,
    'Enabled configuration must not be presented as a separate status column.');
  const minimum = /\.dhcp-static-lease-table\s*\{[^}]*min-width:\s*(\d+)px/i.exec(css);
  assert(Number(minimum?.[1]) > 0, 'The static-lease table has a minimum width for narrow viewports.');
  const before = h.app.collectDhcpStatic();
  assert.deepEqual(copy(before.servers), DEVICE.dhcp.servers,
    'Static lease page must retain DHCP server instances in the full payload.');
  assert.deepEqual(copy(before.blacklist), DEVICE.dhcp.blacklist,
    'Static lease page must retain blacklist families in the full payload.');
  const table = h.$('leases-body').parent;
  const editor = await openTopAddRow(h.$('add-lease'), table, [originalRow.row]);
  const [name, mac, ip] = editor.querySelectorAll('input');
  name.value = 'Test-NAS'; mac.value = '02:11:22:33:44:55'; ip.value = '192.168.8.21';
  await rowButton(editor, '加入列表').emit('click');
  assert.equal(h.app.collectDhcpStatic().leases.length, before.leases.length + 1);
  assert.equal(posts(h).length, 0);
  await h.app.saveConfiguration(event(), 'dhcp-static');
  assert.equal(h.app.state.dialogOpen, false);
  assert.equal(posts(h).length, 1);
  assert.equal(posts(h)[0].action, 'dhcp', 'Static lease edits must keep using the dhcp POST action.');
  assertNoApplyUI(h);
});

test('DHCP static DNS fields accept one IPv4 address each and require correction when editing a legacy lease', async () => {
  const h = harness({ demo: false, fetchImpl: (action, options) =>
    action === 'dhcp' && options.method === 'GET'
      ? jsonResponse(copy(DHCP_STATIC_DNS_DEVICE)) : defaultDeviceFetch(action, options) });
  await h.app.navigate('dhcp-static');
  assert.deepEqual(h.$('leases-body').parent.querySelectorAll('thead th').map(cell => cell.textContent),
    ['设备名称', 'MAC 地址', 'IPv4 地址', '子网掩码', '首选 DNS', '备选 DNS', '操作']);
  const edit = async id => {
    const lease = staticLeaseRow(h, id);
    await rowButton(lease.row, '编辑').emit('click');
    return { lease, mask: staticLeaseMask(lease), ...staticLeaseDnsInputs(lease) };
  };
  const setFields = async (id, initial, values) => {
    const { lease, preferred, alternate, mask } = await edit(id);
    assert.deepEqual([preferred.value, alternate.value, mask.value], initial);
    [preferred.value, alternate.value, mask.value] = values;
    await rowButton(lease.row, '更新条目').emit('click');
    expectReadOnlyRow(lease.row);
  };
  const legacy = staticLeaseRow(h, 'dns_three');
  expectReadOnlyRow(legacy.row);
  for (const value of DHCP_STATIC_DNS_DEVICE.leases[0].dns) {
    assert(legacy.row.children.slice(4, 6).some(cell => cell.textContent.includes(value)), `Missing old DNS ${value}.`);
  }
  await setFields('dns_one', ['223.5.5.5', '', '255.255.255.128'], ['', '', '255.255.255.128']);
  await setFields('dns_empty', ['', '', ''], ['223.5.5.5', '', '']);
  let payload = h.app.collectDhcpStatic();
  const dnsById = new Map(payload.leases.map(lease => [lease.id, lease.dns]));
  assert.deepEqual(copy(dnsById.get('dns_three')), DHCP_STATIC_DNS_DEVICE.leases[0].dns);
  assert.deepEqual(copy(dnsById.get('dns_one')), [],
    'Omitting both DNS fields submits an empty override and does not invent a default.');
  assert.deepEqual(copy(dnsById.get('dns_empty')), ['223.5.5.5'],
    'Only a preferred DNS address serializes once, without copying it into backup.');
  const leaseById = new Map(payload.leases.map(lease => [lease.id, lease]));
  assert.equal(leaseById.get('dns_one').netmask, '255.255.255.128');
  assert.equal(leaseById.get('dns_empty').netmask, '',
    'The API receives an explicit empty mask for inheritance, never a silent server-mask default.');

  const { lease: three, preferred: threePrimary, alternate: threeAlternate, mask: threeMask } = await edit('dns_three');
  assert.deepEqual([threePrimary.maxLength, threeAlternate.maxLength], [15, 15]);
  const tryUpdate = () => rowButton(three.row, '更新条目').emit('click');
  const rejectsUpdate = async message => {
    await tryUpdate();
    assert.equal(three.row.children[4].querySelector('input'), threePrimary, message);
    assert.equal(posts(h).length, 0);
  };
  three.name.value = 'Dns-Three-Renamed';
  await rejectsUpdate('Editing only the name must leave the legacy DNS editor open for an explicit change.');
  for (const [primary, alternate] of [
    ['224.0.0.1', ''],
    ['127.0.0.1', ''],
    ['0.0.0.0', ''],
    ['1.1.1.1, 8.8.8.8', ''],
    ['4.2.2.1', '4.2.2.1'],
    ['', '8.8.8.8'],
    ['1.1.1.1', '8.8.8.8, 9.9.9.9'],
    ['2001:4860:4860::8888', ''],
    ['1.1.1.1', '2606:4700:4700::1111']
  ]) {
    threePrimary.value = primary;
    threeAlternate.value = alternate;
    await rejectsUpdate(`Static DHCP DNS must reject invalid, non-unicast, duplicate, or over-limit values: ${primary} / ${alternate}`);
  }

  for (const invalidMask of ['255.255.0.0', '255.0.255.0', '255.255.255.1', '255.255.255.256']) {
    threePrimary.value = '1.1.1.1';
    threeAlternate.value = '';
    threeMask.value = invalidMask;
    await rejectsUpdate(`Unsafe per-lease mask must be rejected: ${invalidMask}`);
  }
  threeMask.value = '255.255.255.128';
  threePrimary.value = '1.1.1.1';
  threeAlternate.value = '';
  three.ip.value = '192.168.8.200';
  await rejectsUpdate('A narrower mask whose network does not contain both the lease and LAN1 server must be rejected.');
  three.ip.value = '192.168.8.20';
  assert.equal(posts(h).length, 0, 'Collecting or rejecting values must not save without the explicit button.');

  threePrimary.value = '4.2.2.1';
  threeAlternate.value = '8.8.4.4';
  threeMask.value = '255.255.255.0';
  await tryUpdate();
  expectReadOnlyRow(three.row);
  payload = h.app.collectDhcpStatic();
  const updated = payload.leases.find(lease => lease.id === 'dns_three');
  assert.equal(updated.netmask, '255.255.255.0');
  assert.deepEqual(copy(updated.dns), ['4.2.2.1', '8.8.4.4']);
  await h.app.saveConfiguration(event(), 'dhcp-static');
  assert.equal(posts(h).length, 1);
  assert.equal(posts(h)[0].action, 'dhcp');
  assert.deepEqual(copy(posts(h)[0].body), copy(payload));
});

test('DHCP static legacy DNS stays on cancel and can be explicitly cleared', async () => {
  const initial = copy(DHCP_STATIC_DNS_DEVICE);
  initial.leases[0].dns = ['2001:4860:4860::8888'];
  const h = harness({ demo: false, fetchImpl: (action, options) =>
    action === 'dhcp' && options.method === 'GET' ? jsonResponse(copy(initial)) : defaultDeviceFetch(action, options) });
  await h.app.navigate('dhcp-static');
  const legacy = staticLeaseRow(h, 'dns_three');
  await rowButton(legacy.row, '编辑').emit('click');
  let { preferred, alternate } = staticLeaseDnsInputs(legacy);
  preferred.value = alternate.value = '';
  await rowButton(legacy.row, '取消').emit('click');
  assert.match(legacy.row.children[4].textContent, /2001:4860:4860::8888/);
  assert.deepEqual(copy(h.app.collectDhcpStatic()), initial);
  assert.equal(h.app.state.dirty.has('dhcp-static'), false);

  await rowButton(legacy.row, '编辑').emit('click');
  ({ preferred, alternate } = staticLeaseDnsInputs(legacy));
  preferred.value = alternate.value = '';
  await rowButton(legacy.row, '更新条目').emit('click');
  expectReadOnlyRow(legacy.row);
  assert.equal(posts(h).length, 0);
  await h.$('dhcp-static-form').emit('submit');
  assert.equal(posts(h).length, 1);
  assert.deepEqual(posts(h)[0].body.leases[0].dns, [], 'An explicit clear sends an empty array.');
});

test('DHCP static saved status changes preserve both legacy DNS and a staged sibling edit', async () => {
  let current = copy(DHCP_STATIC_DNS_DEVICE);
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action !== 'dhcp') return defaultDeviceFetch(action, options);
    if (options.method === 'POST') {
      current = preserveOmittedDhcpDns(current, JSON.parse(options.body));
      return jsonResponse({ applied: true });
    }
    return jsonResponse(copy(current));
  } });
  await h.app.navigate('dhcp-static');
  h.app.state.dirty.add('network');
  const target = staticLeaseRow(h, 'dns_three');
  const sibling = staticLeaseRow(h, 'dns_one');
  await rowButton(sibling.row, '编辑').emit('click');
  sibling.name.value = 'Dns-One-Renamed';
  await rowButton(sibling.row, '更新条目').emit('click');
  assert.equal(h.app.collectDhcpStatic().leases[1].name, 'Dns-One-Renamed');
  assert.equal(posts(h).length, 0);
  const actionCell = target.row.children[6];
  assert.equal(actionCell.querySelector('.table-status-toggle'), target.enabled);
  assert.equal(actionCell.querySelectorAll('.table-status-toggle').length, 1);
  assert.equal(target.row.children[0].querySelectorAll('button').length, 0);
  const originalDns = DHCP_STATIC_DNS_DEVICE.leases[0].dns;

  await target.enabled.emit('click');
  await settle();
  assert.equal(posts(h).length, 1, 'An existing saved lease retains its immediate status-toggle behavior.');
  assert.equal(posts(h)[0].action, 'dhcp');
  const disabled = copy(DHCP_STATIC_DNS_DEVICE);
  disabled.leases[0].disabled = true;
  assert.deepEqual(copy(posts(h)[0].body), withoutLegacyDhcpDns(disabled));
  assert.deepEqual(current, disabled);
  assert.equal(h.app.state.dirty.has('dhcp-static'), true);
  const expected = copy(disabled);
  expected.leases[1].name = 'Dns-One-Renamed';
  assert.deepEqual(copy(h.app.collectDhcpStatic()), expected);
  await h.app.saveConfiguration(event(), 'dhcp-static');
  assert.equal(posts(h).length, 2);
  assert.equal(posts(h)[1].action, 'dhcp');
  assert.deepEqual(copy(posts(h)[1].body), withoutLegacyDhcpDns(expected),
    'The staged sibling edit and the immediately saved status coexist in the final payload.');
  assert.deepEqual(current.leases.map(lease => lease.dns), [
    originalDns, ['223.5.5.5'], []
  ]);
  assert.equal(h.app.state.dirty.has('network'), true);
  assert.equal(posts(h).some(request => request.action === 'network'), false);
  assertNoApplyUI(h);
});

test('DHCP static confirmed deletion keeps a staged sibling mask edit for the next Save', async () => {
  let current = copy(DHCP_STATIC_DNS_DEVICE);
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action !== 'dhcp') return defaultDeviceFetch(action, options);
    if (options.method === 'POST') {
      current = copy(JSON.parse(options.body));
      return jsonResponse({ applied: true });
    }
    return jsonResponse(copy(current));
  } });
  await h.app.navigate('dhcp-static');
  h.app.state.dirty.add('network');
  const removed = staticLeaseRow(h, 'dns_three');
  const sibling = staticLeaseRow(h, 'dns_one');
  await rowButton(sibling.row, '编辑').emit('click');
  staticLeaseMask(sibling).value = '';
  await rowButton(sibling.row, '更新条目').emit('click');
  assert.equal(h.app.collectDhcpStatic().leases.find(lease => lease.id === 'dns_one').netmask, '');
  await removed.row.children[6].querySelector('.table-delete-toggle').emit('click');
  assert(h.app.state.dialogOpen);
  assert.equal(posts(h).length, 0);
  h.app.finishDialog(true);
  await settle();
  assert.equal(posts(h).length, 1,
    'Confirmed static-lease deletion immediately submits without bottom Save.');
  const expected = copy(DHCP_STATIC_DNS_DEVICE);
  expected.leases = expected.leases.filter(lease => lease.id !== 'dns_three');
  assert.deepEqual(copy(posts(h)[0].body), expected,
    'Deletion is constructed from the loaded baseline; unsaved sibling mask edits do not leak.');
  assert.equal(posts(h)[0].body.leases.find(lease => lease.id === 'dns_one').netmask,
    '255.255.255.128');
  assert.deepEqual(current.leases.map(lease => [lease.id, lease.netmask]), [
    ['dns_one', '255.255.255.128'], ['dns_empty', '']
  ]);
  assert.equal(h.app.state.dirty.has('dhcp-static'), true);
  assert.equal(h.app.collectDhcpStatic().leases.find(lease => lease.id === 'dns_one').netmask, '');
  await h.app.saveConfiguration(event(), 'dhcp-static');
  assert.equal(posts(h).length, 2);
  expected.leases[0].netmask = '';
  assert.deepEqual(copy(posts(h)[1].body), expected);
  assert.equal(h.app.state.dirty.has('network'), true);
  assert.equal(posts(h).some(request => request.action === 'network'), false);
  assertNoApplyUI(h);
});

test('DHCP static Edit stays on the second row and preserves its mask and DNS across cancel, update and Save', async () => {
  const h = harness({ demo: false, fetchImpl: (action, options) =>
    action === 'dhcp' && options.method === 'GET' ? jsonResponse(copy(DHCP_STATIC_DNS_DEVICE)) : defaultDeviceFetch(action, options) });
  await h.app.navigate('dhcp-static');
  const table = h.$('leases-body').parent;
  const savedRows = visibleTableRows(table);
  const second = staticLeaseRow(h, 'dns_one');
  assert.equal(savedRows[1], second.row);
  savedRows.forEach(expectReadOnlyRow);
  const originalCells = rowDataText(second.row);
  const baseline = copy(h.app.collectDhcpStatic());

  const add = await openTopAddRow(h.$('add-lease'), table, savedRows);
  add.querySelector('input').value = 'Discard-Me';
  await rowButton(add, '取消').emit('click');
  expectSameRows(table, savedRows);
  assert.deepEqual(copy(h.app.collectDhcpStatic()), baseline);

  const edit = async () => {
    await rowButton(second.row, '编辑').emit('click');
    expectSameRows(table, savedRows);
    assert.equal(staticLeaseMask(second).value, '255.255.255.128');
    const { preferred, alternate } = staticLeaseDnsInputs(second);
    assert.equal(preferred.value, '223.5.5.5');
    assert.equal(alternate.value, '');
  };
  await edit();
  second.name.value = 'Discard-Me';
  await rowButton(second.row, '取消').emit('click');
  expectSameRows(table, savedRows);
  expectReadOnlyRow(second.row);
  assert.deepEqual(rowDataText(second.row), originalCells);
  assert.deepEqual(copy(h.app.collectDhcpStatic()), baseline);
  assert.equal(h.app.state.dirty.has('dhcp-static'), false);

  await edit();
  second.name.value = 'Second-Renamed';
  await rowButton(second.row, '更新条目').emit('click');
  expectSameRows(table, savedRows);
  expectReadOnlyRow(second.row);
  assert.deepEqual(rowDataText(second.row), ['Second-Renamed', ...originalCells.slice(1)]);
  const draft = copy(baseline);
  draft.leases[1].name = 'Second-Renamed';
  assert.deepEqual(copy(h.app.collectDhcpStatic()), draft);
  assert.equal(h.app.state.config['dhcp-static'].leases[1].name, 'Dns-One');
  assert.equal(h.app.state.dirty.has('dhcp-static'), true);
  assert.equal(posts(h).length, 0);
  await h.$('dhcp-static-form').emit('submit');
  assert.deepEqual(posts(h).map(({ action, body }) => [action, body]), [['dhcp', withoutLegacyDhcpDns(draft)]]);
});

test('separate DHCP blacklist tabs immediately save only the selected rule status and preserve DHCP siblings', async () => {
  let dhcp = copy(DEVICE.dhcp);
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action === 'status' && options.method === 'GET') return jsonResponse(copy(CLIENT_STATUS));
    if (action !== 'dhcp') return defaultDeviceFetch(action, options);
    if (options.method === 'POST') {
      dhcp = JSON.parse(options.body);
      return jsonResponse({ applied: true });
    }
    return jsonResponse(copy(dhcp));
  } });
  await h.app.navigate('dhcp-blacklist');
  assert.equal(h.app.state.view, 'dhcp-blacklist');
  assert.equal(h.$('dhcp-blacklist-form').getAttribute('data-config'), 'dhcp');
  assert.deepEqual(h.requests.filter(request => request.method !== 'POST').map(request => request.action),
    ['dhcp', 'status'], 'Blacklist names read DHCP config and best-effort status data.');
  assert.equal(h.$('page-title').textContent, 'DHCP黑名单');
  const ipv4Tab = h.$('dhcp-blacklist-tab-ipv4');
  const ipv6Tab = h.$('dhcp-blacklist-tab-ipv6');
  assert.equal(ipv4Tab.textContent, 'IPv4 DHCP');
  assert.equal(ipv6Tab.textContent, 'IPv6 DHCPv6');
  assert.equal(ipv4Tab.getAttribute('aria-selected'), 'true');
  assert.equal(h.$('dhcp-blacklist-ipv4-panel').hidden, false);
  assert.equal(h.$('dhcp-blacklist-ipv6-panel').hidden, true);
  await ipv6Tab.emit('click');
  assert.equal(ipv6Tab.getAttribute('aria-selected'), 'true');
  assert.equal(h.$('dhcp-blacklist-ipv6-panel').hidden, false);
  assert.equal(h.$('dhcp-blacklist-ipv4-panel').hidden, true);

  const ipv4Rule = h.app.state.blacklistRows.ipv4[0];
  const ipv6Rule = h.app.state.blacklistRows.ipv6[0];
  for (const [rule, enabled] of [[ipv4Rule, true], [ipv6Rule, false]]) {
    assert.equal(rule.row.children.length, 3, 'Each blacklist row has name, MAC and operation cells only.');
    const buttons = rule.row.children[2].querySelectorAll('button');
    assert.equal(buttons.length, 3);
    for (const action of [rule.enabled, rowButton(rule.row, '编辑'), rowButton(rule.row, '删除')])
      assert(buttons.includes(action), 'The blacklist config toggle, edit and delete all belong in 操作.');
    assert.equal(rule.row.children.slice(0, 2).some(cell => cell.querySelectorAll('button').length > 0), false);
    assert.equal(rule.enabled.tagName, 'button');
    assert.equal(rule.enabled.type, 'button');
    assert(rule.enabled.classList.contains('table-status-toggle'));
    assert.match(rule.enabled.getAttribute('aria-label'), enabled ? /^停用/ : /^启用/);
    assert.equal(rule.enabled.getAttribute('aria-pressed'), String(enabled));
    assert.equal(rule.enabled.classList.contains('is-disabled'), !enabled);
    assert.equal(rule.enabled.querySelectorAll('option').length, 0);
  }
  assert.equal(ipv4Rule.enabled.value, 'enabled');
  assert.equal(ipv6Rule.enabled.value, 'disabled');
  const full = h.app.collectDhcpBlacklist();
  assert.deepEqual(copy(full.servers), DEVICE.dhcp.servers);
  assert.deepEqual(copy(full.leases), DEVICE.dhcp.leases);
  assert.deepEqual(copy(full.blacklist), DEVICE.dhcp.blacklist);
  h.app.state.dirty.add('network');
  await ipv4Tab.emit('click');
  await ipv4Rule.enabled.emit('click');
  await settle();
  assert.equal(h.app.state.dialogOpen, false);
  assert.equal(posts(h).length, 1);
  assert.equal(posts(h)[0].action, 'dhcp', 'A status click immediately uses the existing dhcp POST action.');
  const first = copy(DEVICE.dhcp);
  first.blacklist.ipv4[0].disabled = true;
  assert.deepEqual(copy(posts(h)[0].body), first, 'Only the selected IPv4 rule may change in the full baseline payload.');
  await ipv6Tab.emit('click');
  await h.app.state.blacklistRows.ipv6[0].enabled.emit('click');
  await settle();
  assert.equal(posts(h).length, 2);
  const second = copy(first);
  second.blacklist.ipv6[0].disabled = false;
  assert.deepEqual(copy(posts(h)[1].body), second, 'IPv6 status uses the reread baseline and preserves the prior IPv4 state.');
  assert.equal(ipv6Tab.getAttribute('aria-selected'), 'true');
  assertNoApplyUI(h);
  assert.equal(h.requests.some(request => ['apply.confirm', 'apply.revert'].includes(request.action)), false);
  assert.equal(h.$('dhcp-blacklist-form').querySelector('button[type="submit"]').textContent, '保存');
  assert.match(h.app.state.blacklistRows.ipv4[0].enabled.getAttribute('aria-label'), /^启用/);
  assert.match(h.app.state.blacklistRows.ipv6[0].enabled.getAttribute('aria-label'), /^停用/);
  assert.deepEqual(copy(posts(h)[0].body.servers), DEVICE.dhcp.servers);
  assert.deepEqual(copy(posts(h)[0].body.leases), DEVICE.dhcp.leases);
  assert.deepEqual(copy(posts(h)[0].body.blacklist.ipv4),
    [{ mac: '02:11:22:33:44:62', disabled: true }],
    'A disabled rule remains in the full payload instead of being deleted.');
  assert.deepEqual(copy(posts(h)[1].body.blacklist.ipv6),
    [{ mac: '02:11:22:33:44:63', disabled: false }]);
  assert.equal(h.app.state.dirty.has('network'), true);
  assert.equal(posts(h).some(request => request.action === 'network'), false);
});

test('DHCP blacklist additions use two top-row icons, wait for Save, and survive saved-rule deletion', async () => {
  let saved = copy(DEVICE.dhcp);
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action === 'status') return jsonResponse(copy(CLIENT_STATUS));
    if (action !== 'dhcp') return defaultDeviceFetch(action, options);
    if (options.method === 'POST') {
      saved = JSON.parse(options.body);
      return jsonResponse({ applied: true });
    }
    return jsonResponse(copy(saved));
  } });
  await h.app.navigate('dhcp-blacklist');
  const tab = h.$('dhcp-blacklist-tab-ipv6');
  const panel = h.$('dhcp-blacklist-ipv6-panel');
  await tab.emit('click');
  await h.app.loadConfiguration('dhcp-blacklist');
  assert.equal(tab.getAttribute('aria-selected'), 'true');
  assert.equal(panel.hidden, false);
  const table = panel.querySelector('table');
  const originalRows = visibleTableRows(table);
  const open = async () => {
    const editor = await openTopAddRow(h.$('add-blacklist-ipv6'), table, originalRows);
    const add = rowButton(editor, '加入列表');
    const cancel = rowButton(editor, '取消');
    assert.deepEqual(editor.querySelectorAll('button'), [add, cancel]);
    for (const button of [add, cancel]) {
      assert.equal(button.querySelector('svg')?.getAttribute('aria-hidden'), 'true');
      assert(button.querySelector('svg path')?.getAttribute('d'));
    }
    return { editor, add, cancel };
  };
  const first = await open();
  first.editor.querySelector('input').value = '02:11:22:33:44:55';
  await first.cancel.emit('click');
  expectSameRows(table, originalRows);
  assert.equal(h.app.state.dirty.has('dhcp-blacklist'), false);

  const second = await open();
  const mac = second.editor.querySelector('input');
  for (const value of ['01:11:22:33:44:55', DEVICE.dhcp.blacklist.ipv6[0].mac]) {
    mac.value = value;
    await second.add.emit('click');
    assert.equal(visibleTableRows(table)[0], second.editor, 'Invalid and duplicate MACs must leave the editor open.');
    assert.deepEqual(copy(h.app.collectDhcpBlacklist()), DEVICE.dhcp);
  }
  mac.value = '02:11:22:33:44:55';
  await second.add.emit('click');
  const staged = { mac: mac.value, disabled: false };
  assert.equal(posts(h).length, 0);
  assert.equal(h.app.state.dirty.has('dhcp-blacklist'), true);
  assert.deepEqual(copy(h.app.collectDhcpBlacklist().blacklist.ipv6), [...DEVICE.dhcp.blacklist.ipv6, staged]);

  const remove = originalRows[0].querySelector('.table-delete-toggle');
  const removal = remove.emit('click');
  assert(h.app.state.dialogOpen);
  h.app.finishDialog(true);
  await removal;
  await settle();
  const baseline = copy(DEVICE.dhcp);
  baseline.blacklist.ipv6 = [];
  assert.equal(posts(h).length, 1);
  assert.deepEqual(copy(posts(h)[0].body), baseline);
  assert.equal(h.app.state.dirty.has('dhcp-blacklist'), true);
  assert.deepEqual(copy(h.app.collectDhcpBlacklist().blacklist.ipv6), [staged]);
  assert.equal(tab.getAttribute('aria-selected'), 'true');

  await h.$('dhcp-blacklist-form').emit('submit');
  assert.equal(posts(h).length, 2);
  baseline.blacklist.ipv6 = [staged];
  assert.deepEqual(copy(posts(h)[1].body), baseline);
  assert.equal(h.app.state.dirty.has('dhcp-blacklist'), false);
  assert.equal(tab.getAttribute('aria-selected'), 'true');
});

test('DHCP blacklist names are derived from status without entering the {mac,disabled} API or changing empty colSpan', async () => {
  const h = harness({ demo: false, fetchImpl: clientFetch });
  await h.app.navigate('dhcp-blacklist');
  const data = copy(CLIENT_DHCP);
  data.blacklist.ipv4 = [
    { mac: '02:11:22:33:44:55', disabled: false },
    { mac: '02:11:22:33:44:62', disabled: false }
  ];
  h.app.state.status = copy(CLIENT_STATUS);
  // The actual status renderer owns the production name map; invoke it rather
  // than inventing a test-only helper or mutating blacklist API rows.
  h.app.renderStatus(h.app.state.status);
  h.app.renderDhcpBlacklist(data);
  for (const [id, labels] of [
    ['dhcp-blacklist-ipv4-panel', ['设备名称', 'MAC 地址', '操作']],
    ['dhcp-blacklist-ipv6-panel', ['设备名称', 'MAC 地址', '操作']]
  ]) assert.deepEqual(h.$(id).querySelectorAll('thead th').map(node => node.textContent), labels);
  const table = h.$('dhcp-blacklist-ipv4-panel').querySelector('table');
  const [known, unknown] = visibleTableRows(table);
  for (const row of [known, unknown]) expectReadOnlyRow(row);
  assert.deepEqual(rowDataText(known), ['Dynamic-Client', '02:11:22:33:44:55']);
  assert.deepEqual(rowDataText(unknown), ['—', '02:11:22:33:44:62']);
  const edit = async () => {
    await rowButton(known, '编辑').emit('click');
    const [editor, unchanged] = visibleTableRows(table);
    assert.equal(unchanged, unknown, 'Editing must leave the other row in place.');
    const inputs = editor.querySelectorAll('input');
    assert.equal(inputs.length, 1, 'The device name remains derived while editing the MAC.');
    assert.equal(inputs[0].value, '02:11:22:33:44:55');
    inputs[0].value = '02:11:22:33:44:57';
    await inputs[0].emit('input');
    return editor;
  };
  await rowButton(await edit(), '取消').emit('click');
  expectSameRows(table, [known, unknown]);
  expectReadOnlyRow(known);
  assert.deepEqual(rowDataText(known), ['Dynamic-Client', '02:11:22:33:44:55']);
  assert.equal(h.app.state.dirty.has('dhcp-blacklist'), false);
  const editor = await edit();
  const editedMac = editor.querySelector('input');
  const update = rowButton(editor, '更新条目');
  editedMac.value = data.blacklist.ipv4[1].mac;
  await update.emit('click');
  assert.equal(visibleTableRows(table)[0], editor, 'A duplicate MAC keeps the editor open.');
  assert.equal(h.app.state.dirty.has('dhcp-blacklist'), false);
  editedMac.value = '02:11:22:33:44:57';
  await update.emit('click');
  const [updated] = visibleTableRows(table);
  expectReadOnlyRow(updated);
  assert.deepEqual(rowDataText(updated), ['Unknown-Interface', '02:11:22:33:44:57']);
  assert.equal(h.app.state.dirty.has('dhcp-blacklist'), true);
  const payload = h.app.collectDhcpBlacklist();
  assert.deepEqual(copy(payload.servers), CLIENT_DHCP.servers);
  assert.deepEqual(copy(payload.leases), CLIENT_DHCP.leases);
  assert.deepEqual(copy(payload.blacklist.ipv4), [
    { mac: '02:11:22:33:44:57', disabled: false }, data.blacklist.ipv4[1]
  ]);
  for (const family of ['ipv4', 'ipv6']) {
    for (const entry of payload.blacklist[family])
      assert.deepEqual(Object.keys(entry).sort(), ['disabled', 'mac'],
        'Device names are presentation-only and cannot be sent to the CGI.');
  }
  const empty = copy(data);
  empty.blacklist.ipv4 = [];
  empty.blacklist.ipv6 = [];
  h.app.renderDhcpBlacklist(empty);
  for (const family of ['ipv4', 'ipv6']) {
    const [row] = h.$('blacklist-' + family + '-body').children;
    assert.equal(row.children[0].colSpan, 3);
  }
  assert.equal(posts(h).length, 0);
});

test('DHCP client blacklist removal saves after confirmation and reactivation saves immediately', async () => {
  let current = copy(CLIENT_TOGGLE_DHCP);
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action === 'status' && options.method === 'GET') return jsonResponse(copy(CLIENT_STATUS));
    if (action === 'vlan' && options.method === 'GET') return jsonResponse(copy(DEVICE.vlan));
    if (action === 'arp' && options.method === 'GET') return jsonResponse(copy(ARP_DEVICE));
    if (action !== 'dhcp') return defaultDeviceFetch(action, options);
    if (options.method === 'POST') {
      current = preserveOmittedDhcpDns(current, JSON.parse(options.body));
      return jsonResponse({ applied: true });
    }
    return jsonResponse(copy(current));
  } });
  await h.app.navigate('dhcp-clients');
  const active = clientEntry(h, '192.168.8.21');
  const disabled = clientEntry(h, '192.168.8.23');
  assert.equal(active.blacklistButton.textContent, '移除黑名单');
  assert.equal(active.blacklistButton.getAttribute('data-dhcp-client-action'), 'remove-blacklist');
  assert.equal(disabled.blacklistButton.textContent, '加入黑名单',
    'A disabled rule is not effective and must be offered as an add/re-enable action.');
  assert.equal(disabled.blacklistButton.getAttribute('data-dhcp-client-action'), 'blacklist');
  const before = copy(current);
  h.app.state.dirty.add('network');
  assert.equal(active.blacklistButton.disabled, false);
  const cancelled = active.blacklistButton.emit('click');
  assert(h.app.state.dialogOpen, 'Removing an effective blacklist rule requires confirmation.');
  assert.match(h.$('dialog-title').textContent, /删除|移除/);
  assert.match(h.$('dialog-description').textContent, /确认后将立即提交这一项的删除/);
  assert.equal(posts(h).length, 0);
  h.app.finishDialog(false);
  await cancelled;
  assert.equal(h.app.state.dirty.has('dhcp-clients'), false);
  assert.deepEqual(current, before);

  const activeForRemoval = clientEntry(h, '192.168.8.21');
  const removing = activeForRemoval.blacklistButton.emit('click');
  assert(h.app.state.dialogOpen);
  h.app.finishDialog(true);
  await removing;
  await settle();
  const expected = copy(before);
  expected.blacklist.ipv4 = expected.blacklist.ipv4.filter(rule =>
    rule.mac.toUpperCase() !== '02:11:22:33:44:55');
  assert.equal(posts(h).length, 1,
    'The second confirmation immediately submits one exact complete DHCP baseline.');
  assert.equal(posts(h)[0].action, 'dhcp');
  assert.deepEqual(copy(posts(h)[0].body), withoutLegacyDhcpDns(expected, ['nas']),
    'The immediate remove drops only the selected blacklist MAC.');
  assert.deepEqual(current, expected);
  assert.deepEqual(copy(h.app.state.config['dhcp-clients']), expected);
  assert.equal(h.app.state.dirty.has('dhcp-clients'), false);
  assert.equal(h.app.state.dirty.has('network'), true,
    'The immediate blacklist removal does not clear an unrelated page draft.');
  assert.equal(posts(h).some(request => request.action === 'network'), false);
  assert.equal(clientEntry(h, '192.168.8.21').blacklistButton.textContent, '加入黑名单');

  await clientEntry(h, '192.168.8.23').blacklistButton.emit('click');
  const saved = copy(h.app.collectDhcpClients());
  assert.deepEqual(saved.blacklist.ipv4.find(rule => rule.mac === '02:11:22:33:44:57'),
    { mac: '02:11:22:33:44:57', disabled: false },
    'Adding a disabled existing rule reenables it without duplicating the MAC.');
  assert.deepEqual(saved.servers, expected.servers);
  assert.deepEqual(saved.leases, expected.leases);
  assert.deepEqual(saved.blacklist.ipv6, expected.blacklist.ipv6);
  assert.equal(posts(h).length, 2);
  assert.deepEqual(copy(posts(h)[1].body), withoutLegacyDhcpDns(saved, ['nas']));
});

test('device uncertain configuration writes never retry or turn into demo on online/visibility events', async () => {
  for (const key of ['dhcp', 'network']) {
    const h = harness({ demo: false, fetchImpl: (action, options) => {
      if (options.method === 'POST') throw new Error('simulated lost write response');
      return defaultDeviceFetch(action, options);
    } });
    await load(h, key);
    await h.app.saveConfiguration(event(), key);
    assert.equal(h.app.state.dialogOpen, false);
    await h.window.emit('online');
    await h.document.emit('visibilitychange');
    await settle();
    assert.deepEqual(posts(h).map(request => request.action), [key]);
    assert.equal(h.app.hasDemoStore(), false);
    assert.match(h.$('notice-text').textContent, /不会自动重试|不会自动重发/);
  }
});

test('device password rotation adopts the returned CSRF for the next explicit write without discarding inputs', async () => {
  const h = harness({ demo: false, fetchImpl: (action, options) => action === 'password'
    ? jsonResponse({ authenticated: true, csrf: 'rotated-test-csrf', timeout: 1800 })
    : action === 'ntp' && options.method === 'GET' ? jsonResponse(copy(NTP_DEVICE))
      : defaultDeviceFetch(action, options) });
  await load(h, 'system');
  h.$('system-description').value = 'unsaved description';
  await h.$('system-form').emit('input');
  h.$('password-current').value = 'old-fixture-password';
  h.$('password-new').value = h.$('password-confirm').value = 'valid-new-password';
  await confirm(h, h.app.savePassword(event()));
  assert.equal(h.app.state.session.csrf, 'rotated-test-csrf');
  assert.match(h.$('session-timeout').textContent, /30 分钟/);
  assert.equal(h.$('system-description').value, 'unsaved description');
  assert(h.app.state.dirty.has('system'));
  for (const input of h.$('password-form').querySelectorAll('[data-secret]')) assert.equal(input.value, '');
   await h.app.saveConfiguration(event(), 'system');
   assert.equal(h.app.state.dialogOpen, false);
  assert.deepEqual(posts(h).map(request => request.action), ['password', 'system']);
  assert.equal(posts(h)[1].headers['X-CSRF-Token'], 'rotated-test-csrf');
  assert.equal(posts(h)[1].credentials, 'same-origin');
  assert.equal(h.app.hasDemoStore(), false);
});

test('incomplete password-session responses return to login without using stale credentials or resubmitting', async () => {
  const h = harness({ demo: false, fetchImpl: () => jsonResponse({}) });
  h.$('password-current').value = 'old-fixture-password';
  h.$('password-new').value = h.$('password-confirm').value = 'valid-new-password';
  await confirm(h, h.app.savePassword(event()));
  assert.equal(h.$('app-shell').hidden, true);
  assert.equal(h.app.state.session.authenticated, false);
  assert.match(h.$('auth-message').textContent, /新会话响应不完整.*勿重复改密/);
  assert.deepEqual(posts(h).map(request => request.action), ['password']);
  assert.equal(h.app.hasDemoStore(), false);
});

test('failed authentication, password and reboot requests are never automatically resubmitted', async () => {
  for (const action of ['login', 'password', 'reboot']) {
    const h = harness({ demo: false, fetchImpl: () => { throw new Error('simulated connection loss'); } });
    if (action === 'login') {
      h.app.showAuth({ authenticated: false, needs_password: false });
      h.$('auth-password').value = 'fixture-password';
      await h.app.login(event());
      assert.equal(h.$('auth-password').value, '');
    } else if (action === 'password') {
      h.$('password-current').value = 'old-fixture-password';
      h.$('password-new').value = h.$('password-confirm').value = 'valid-new-password';
      await confirm(h, h.app.savePassword(event()));
      assert.equal(h.$('password-new').value, '');
    } else {
      h.app.state.view = 'reboot'; h.$('reboot-ack').checked = true;
      await confirm(h, h.app.reboot(event()));
      assert.equal(h.app.state.rebooting, true);
      assert.match(h.$('reboot-result').textContent, /未收到设备确认.*可能正在重启.*勿反复发送重启命令/);
    }
    await h.window.emit('online');
    await h.document.emit('visibilitychange');
    await settle();
    assert.deepEqual(posts(h).map(request => request.action), [action]);
    assert.equal(h.app.hasDemoStore(), false);
  }
});

test('late configuration and password completions cannot clear secrets entered by a newer session', async () => {
  for (const key of ['network', 'password']) {
    let complete;
    const response = new Promise(resolve => { complete = resolve; });
    const h = harness({ demo: false, fetchImpl: (action, options) => options.method === 'POST' ? response : defaultDeviceFetch(action, options) });
    let saving;
    if (key === 'network') { await load(h, key); saving = h.app.saveConfiguration(event(), key); }
    else {
      h.$('password-current').value = 'old-fixture-password';
      h.$('password-new').value = h.$('password-confirm').value = 'valid-new-password';
      saving = h.app.savePassword(event());
    }
    h.app.finishDialog(true);
    await settle();
    assert.equal(posts(h).length, 1);
    h.app.showAuth({ authenticated: false, needs_password: false });
    h.$('wan-password').value = 'new-session-wan-input';
    h.$('password-new').value = 'new-session-admin-input';
    complete(jsonResponse(key === 'network' ? pending() : { authenticated: true, csrf: 'obsolete-csrf' }));
    await saving;
    assert.equal(h.$('wan-password').value, 'new-session-wan-input');
    assert.equal(h.$('password-new').value, 'new-session-admin-input');
    assert.equal(h.app.state.session.authenticated, false);
    assertNoApplyUI(h);
    assert.equal(h.app.state.legacyPending, false, 'An old session response cannot block the replacement session.');
    assert.equal(h.$('notice').hidden, true);
  }
});

test('an in-flight direct save cannot apply after the administrator session changes', async () => {
  const h = harness({ demo: false, fetchImpl: defaultDeviceFetch });
  await load(h, 'network');
  const saving = h.app.saveConfiguration(event(), 'network');
  h.app.showAuth({ authenticated: false, needs_password: false });
  h.$('wan-password').value = 'new-session-input';
  await saving;
  assert.equal(h.$('wan-password').value, 'new-session-input');
  assert.equal(posts(h).length, 1, 'The direct save was sent once before the session changed.');
});

test('DHCP add, read-size and submit guards all enforce the same 64-lease limit', async () => {
  const h = harness();
  await load(h, 'dhcp-static');
  const leases = Array.from({ length: 64 }, (_, index) => ({ id: 'lease_' + index, name: 'Host-' + index,
    mac: '02:11:22:33:44:' + index.toString(16).padStart(2, '0'), ip: '192.168.8.' + (index + 10) }));
  h.app.renderDhcpStatic({ ...copy(DEVICE.dhcp), leases });
  assert.equal(h.app.collectDhcpStatic().leases.length, 64);
  await h.$('add-lease').emit('click');
  assert.equal(h.app.state.leaseRows.length, 64);
  assert.match(h.$('notice-text').textContent, /64 条/);
  assert.equal(h.app.validConfig('dhcp', { ...DEVICE.dhcp, leases: [...leases, leases[0]] }), false);
  h.app.state.leaseRows.push(h.app.state.leaseRows[0]);
  assert.throws(() => h.app.collectDhcpStatic(), /64 条/);
  assert.equal(h.requests.length, 0);
});

test('DHCP GET schema requires independent servers and IPv4/IPv6 MAC blacklist arrays', async t => {
  const h = harness({ demo: false, fetchImpl: defaultDeviceFetch });
  await load(h, 'dhcp');
  const data = copy(DEVICE.dhcp);
  assert.equal(h.app.validConfig('dhcp', data), true);
  const missingLeaseMask = copy(data);
  delete missingLeaseMask.leases[0].netmask;
  assert.equal(h.app.validConfig('dhcp', missingLeaseMask), false,
    'A DHCP GET lease must include its explicit netmask field, even when it inherits.');
  for (const netmask of [null, 123, {}]) {
    const invalidLeaseMaskType = copy(data);
    invalidLeaseMaskType.leases[0].netmask = netmask;
    assert.equal(h.app.validConfig('dhcp', invalidLeaseMaskType), false,
      `A DHCP GET lease netmask must be a string: ${String(netmask)}.`);
  }
  for (const netmask of ['not-a-mask', '255.255.0.255', '255.255.255.1', '255.255.255.256',
    '255.255.255.254', '255.255.255.255']) {
    const invalidLeaseMask = copy(data);
    invalidLeaseMask.leases[0].netmask = netmask;
    assert.equal(h.app.validConfig('dhcp', invalidLeaseMask), false,
      `A DHCP GET lease must reject malformed, non-contiguous, or /31-and-wider masks: ${netmask}.`);
  }
  const maskForPrefix = prefix => Array.from({ length: 4 }, (_, octet) => {
    const bits = Math.max(0, Math.min(8, prefix - octet * 8));
    return bits === 0 ? 0 : 256 - (1 << (8 - bits));
  }).join('.');
  for (const netmask of ['', ...Array.from({ length: 30 }, (_, index) => maskForPrefix(index + 1))]) {
    const validLeaseMask = copy(data);
    validLeaseMask.leases[0].netmask = netmask;
    assert.equal(h.app.validConfig('dhcp', validLeaseMask), true,
      `A DHCP GET lease must accept inheritance or a contiguous /1–/30 mask: ${netmask || '(inherit)'}.`);
  }
  const second = { ...copy(data.servers[0]), id: 'lan2_server', interface: 'r3g_lan2', ipaddr: '192.168.9.1',
    netmask: '255.255.255.0', gateway: '192.168.9.1', dns: ['192.168.9.1'], start: 20, limit: 40 };
  const multiple = { ...copy(data), servers: [...copy(data.servers), second],
    blacklist: {
      ipv4: [{ mac: '02:11:22:33:44:60', disabled: false }],
      ipv6: [{ mac: '02:11:22:33:44:61', disabled: true }]
    } };
  assert.equal(Boolean(h.app.validConfig('dhcp', multiple)), true);
  const incompleteServer = copy(multiple); delete incompleteServer.servers[1].gateway;
  assert.equal(Boolean(h.app.validConfig('dhcp', incompleteServer)), false);
  const missingServers = copy(data); delete missingServers.servers;
  assert.equal(Boolean(h.app.validConfig('dhcp', missingServers)), false);
  const missingBlacklist = copy(data); delete missingBlacklist.blacklist;
  assert.equal(Boolean(h.app.validConfig('dhcp', missingBlacklist)), false);
  const invalidBlacklist = copy(data); invalidBlacklist.blacklist.ipv6 = [{ duid: 'not-a-mac-entry' }];
  assert.equal(Boolean(h.app.validConfig('dhcp', invalidBlacklist)), false);
  const invalidDisabled = copy(data); invalidDisabled.blacklist.ipv4[0].disabled = 'disabled';
  assert.equal(Boolean(h.app.validConfig('dhcp', invalidDisabled)), false);
  const serverPayload = h.app.collectDhcpServers();
  await load(h, 'dhcp-static');
  const staticPayload = h.app.collectDhcpStatic();
  assert.deepEqual(copy(serverPayload.servers), data.servers);
  assert.deepEqual(copy(staticPayload.blacklist), data.blacklist);
  assert.deepEqual(copy(staticPayload.leases), data.leases);
});

test('failed or oversized configuration reads leave editing unavailable rather than seed demo data', async () => {
  for (const data of [{}, { ...copy(DEVICE.dhcp), leases: Array(65).fill({}) }]) {
    const h = harness({ demo: false, fetchImpl: () => jsonResponse(data) });
    h.app.state.view = 'dhcp-static';
    await h.app.loadConfiguration('dhcp-static');
    assert.equal(h.app.state.ready.has('dhcp-static'), false);
    assert(h.$('view-dhcp-static').classList.contains('is-unavailable'));
    assert.equal(h.app.state.leaseRows.length, 0);
    assert.equal(h.app.hasDemoStore(), false);
    assert.equal(posts(h).length, 0);
  }
});

test('Wi-Fi rendering keeps untrusted values as text, never fills secrets and requires open-network acknowledgement', async () => {
  const h = harness();
  await load(h, 'wifi');
  const data = copy(DEVICE.wifi);
  data.radios[0].interfaces[0].ssid = '\"><img src=x>';
  h.app.renderWifi(data);
  const iface = h.app.state.wifiRows[0].interfaces[0];
  assert.equal(iface.ssid.value, '\"><img src=x>');
  assert.equal(h.$('wifi-radios').querySelectorAll('img').length, 0);
  assert.equal(iface.key.value, '');
  iface.encryption.value = 'none';
  await iface.encryption.emit('change');
  assert.equal(iface.key.disabled, true);
  assert.throws(() => h.app.collectWifi(), /明确确认.*安全风险/);
  iface.ack.checked = true;
  assert.equal(h.app.collectWifi().radios[0].interfaces[0].encryption, 'none');
  assert.equal(h.requests.length, 0);
});

test('Wi-Fi can enable and save a new dual-band pair without duplicating its individual AP entries', async () => {
  const h = harness({ demo: false, fetchImpl: (action, options) =>
    action === 'wifi' && options.method === 'GET'
      ? jsonResponse(copy(WIFI_DUAL_DEVICE)) : defaultDeviceFetch(action, options) });
  await load(h, 'wifi');
  const enable = h.app.state.wifiCombinedEnable;
  assert(enable, 'The dual-band enable control must be rendered for a valid two-radio fixture.');
  enable.checked = true;
  await enable.emit('change');

  assert.equal(h.app.state.wifiCombinedRows.length, 1,
    'Enabling an empty dual-band section should create one available 2.4/5 GHz pair.');
  const pair = h.app.state.wifiCombinedRows[0];
  assert.equal(pair.two.value, 'ap2g_main');
  assert.equal(pair.five.value, 'ap5g_main');
  pair.ssid.value = 'Unified-Home';
  await pair.ssid.emit('input');
  pair.key.value = 'fixture-wifi-password';
  await pair.key.emit('input');

  const expected = copy(h.app.collectWifi());
  assert.equal(expected.combined.length, 1);
  assert.deepEqual(
    [expected.combined[0].interface_2g, expected.combined[0].interface_5g],
    ['ap2g_main', 'ap5g_main']
  );
  assert.equal(expected.combined[0].ssid, 'Unified-Home');
  const paired = new Set([expected.combined[0].interface_2g, expected.combined[0].interface_5g]);
  const individualIds = expected.radios.flatMap(radio => radio.interfaces.map(iface => iface.id));
  assert.deepEqual(individualIds.sort(), ['ap2g_guest', 'ap5g_guest']);
  assert(individualIds.every(id => !paired.has(id)),
    'An AP owned by combined[] must not also be submitted in radios[].interfaces[].');

  await h.app.saveConfiguration(event(), 'wifi');
  assert.equal(posts(h).length, 1);
  assert.equal(posts(h)[0].action, 'wifi');
  assert.deepEqual(copy(posts(h)[0].body), expected);
  assert.deepEqual(h.requests.map(request => [request.action, request.method]), [
    ['wifi', 'GET'], ['wifi', 'POST'], ['wifi', 'GET']
  ]);
  assert.equal(h.requests.filter(request => request.method === 'POST').length, 1);
});

test('Wi-Fi dual-band mode hides independent radios, pairs four 2.4/5 GHz APs and rejects a fifth', async () => {
  const h = harness({ demo: false, fetchImpl: (action, options) => action === 'wifi' && options.method === 'GET'
    ? jsonResponse(copy(WIFI_FOUR_PAIR_DEVICE)) : defaultDeviceFetch(action, options) });
  await load(h, 'wifi');
  const tabs = h.$('wifi-radios').querySelector('.wifi-band-tabs');
  const panels = h.$('wifi-radios').querySelector('.wifi-band-panels');
  assert(tabs && panels, 'Independent 2.4 GHz and 5 GHz settings must have accessible radio tabs and panels.');
  assert.equal(tabs.hidden, false);
  assert.equal(panels.hidden, false);
  assert.equal(h.app.state.wifiCombinedRows.length, 0);
  assert.equal(h.$('wifi-combined-slot').querySelectorAll('.wifi-combined-panel').length, 1,
    'The combined-SSID section remains visible as the separate mode control.');

  const enable = h.app.state.wifiCombinedEnable;
  assert(enable && !enable.checked);
  enable.checked = true;
  await enable.emit('change');
  assert.equal(h.app.state.wifiCombinedRows.length, 1,
    'Checking the combined-mode control starts the first paired SSID.');
  assert.equal(h.$('wifi-radios').hidden, true,
    'Combined mode hides the wrapper containing both independent settings tabs and panels.');
  assert.equal(h.$('wifi-combined-slot').querySelectorAll('.wifi-combined-entry').length, 1,
    'Combined mode exposes an editable list of paired SSIDs.');

  for (let count = 1; count < 4; count++) {
    assert.equal(h.app.state.wifiCombinedAdd.disabled, false,
      `Pair ${count + 1} should be addable while both radios still have an unpaired AP.`);
    await h.app.state.wifiCombinedAdd.emit('click');
    assert.equal(h.app.state.wifiCombinedRows.length, count + 1);
  }
  assert.equal(h.app.state.wifiCombinedRows.length, 4);
  assert.equal(h.app.state.wifiCombinedAdd.disabled, true,
    'The add action is disabled at the four-pair capacity.');
  await h.app.state.wifiCombinedAdd.emit('click');
  assert.equal(h.app.state.wifiCombinedRows.length, 4,
    'A fifth paired SSID is rejected and cannot exceed the four-entry limit.');
  assert.equal(h.$('wifi-combined-slot').querySelectorAll('.wifi-combined-entry').length, 4);

  const pairs = h.app.state.wifiCombinedRows;
  const pairedPasswords = new Map();
  assert.equal(new Set(pairs.map(pair => pair.two.value)).size, 4,
    'Each combined entry maps to a distinct 2.4 GHz AP.');
  assert.equal(new Set(pairs.map(pair => pair.five.value)).size, 4,
    'Each combined entry maps to a distinct 5 GHz AP.');
  for (const pair of pairs) {
    const two = h.app.state.wifiRows.find(radio => /2\.4/.test(radio.original.band))
      .interfaces.find(iface => iface.original.id === pair.two.value);
    const five = h.app.state.wifiRows.find(radio => /5/.test(radio.original.band))
      .interfaces.find(iface => iface.original.id === pair.five.value);
    assert(two && five, 'Every pair must reference one existing AP from each physical band.');
    assert.notEqual(pair.two.value, pair.five.value);
    assert.equal(two.original.key_set, true);
    assert.equal(five.original.key_set, true);
    assert.equal(two.key.value, '', 'Existing per-band Wi-Fi passwords must never be read into the editor.');
    assert.equal(five.key.value, '', 'Existing per-band Wi-Fi passwords must never be read into the editor.');
    const secret = `fixture-paired-secret-${pairs.indexOf(pair)}-123`;
    pair.key.value = secret;
    await pair.key.emit('input');
    pairedPasswords.set(pair.two.value, secret);
    pairedPasswords.set(pair.five.value, secret);
  }
  const submittedDraft = h.app.collectWifi();
  assert.equal(submittedDraft.combined.length, 4);
  assert.equal(submittedDraft.radios.flatMap(radio => radio.interfaces).length, 0,
    'A paired AP appears only in combined[], never a second time in individual radios[].');
  assert(submittedDraft.combined.every((pair, index) => pair.key === `fixture-paired-secret-${index}-123`),
    'Each pair uses the explicit new key rather than a fabricated readback of its former per-band secrets.');
  assert.equal(posts(h).length, 0, 'Changing mode and building pairs stays a page draft until explicit 保存.');

  const currentEnable = h.app.state.wifiCombinedEnable;
  currentEnable.checked = false;
  await currentEnable.emit('change');
  assert.equal(h.app.state.wifiCombinedRows.length, 4,
    'Switching modes off must retain the combined draft rather than deleting its pair configuration.');
  assert.equal(h.app.state.wifiCombinedActive, false);
  assert.equal(h.$('wifi-radios').hidden, false,
    'Unchecking combined mode restores independent radio tabs and panels.');
  assert.equal(h.app.state.wifiCombinedRows.every(pair => pair.key.value ===
    pairedPasswords.get(pair.two.value)), true,
    'Mode switching must not clear explicitly entered paired password drafts.');
  assert(h.app.state.wifiRows.some(radio => radio.tab.getAttribute('aria-selected') === 'true'),
    'At least the selected independent band is restored as the active panel.');
  assert.equal(h.app.state.wifiRows.flatMap(radio => radio.interfaces).length, 8);
  const restored = h.app.collectWifi();
  assert.equal(restored.combined.length, 0);
  assert.equal(restored.radios.flatMap(radio => radio.interfaces).length, 8);
  for (const iface of restored.radios.flatMap(radio => radio.interfaces))
    assert.equal(iface.key, '',
      'Switching back does not copy the combined secret over the existing independent saved configuration.');
  assert(h.app.state.wifiRows.flatMap(radio => radio.interfaces).every(iface => iface.original.key_set),
    'Every AP still records that the device has a saved key after switching modes.');
  const reenabled = h.app.state.wifiCombinedEnable;
  reenabled.checked = true;
  await reenabled.emit('change');
  assert.equal(h.app.state.wifiCombinedActive, true);
  assert.equal(h.app.state.wifiCombinedRows.length, 4);
  assert.equal(h.$('wifi-radios').hidden, true);
  assert(h.app.state.wifiCombinedRows.every(pair => pair.key.value === pairedPasswords.get(pair.two.value)),
    'Re-enabling the mode retains all pair mappings and password drafts.');
  assert.equal(posts(h).length, 0);
});

test('turning off Wi-Fi dual-band preserves unrelated staged SSID edits', async () => {
  const h = harness({ demo: false, fetchImpl: (action, options) =>
    action === 'wifi' && options.method === 'GET'
      ? jsonResponse(copy(WIFI_DUAL_DEVICE)) : defaultDeviceFetch(action, options) });
  await load(h, 'wifi');
  const enable = h.app.state.wifiCombinedEnable;
  enable.checked = true;
  await enable.emit('change');
  const pair = h.app.state.wifiCombinedRows[0];
  pair.ssid.value = 'Unified-Staged';
  await pair.ssid.emit('input');
  pair.key.value = 'fixture-unified-password-123';
  await pair.key.emit('input');

  const unrelated = [
    h.app.state.wifiRows[0].interfaces.find(iface => iface.original.id === 'ap2g_guest'),
    h.app.state.wifiRows[1].interfaces.find(iface => iface.original.id === 'ap5g_guest')
  ];
  unrelated[0].ssid.value = 'Guest-2G-Staged';
  await unrelated[0].ssid.emit('input');
  unrelated[1].ssid.value = 'Guest-5G-Staged';
  await unrelated[1].ssid.emit('input');

  const disable = h.app.state.wifiCombinedEnable;
  disable.checked = false;
  await disable.emit('change');
  assert.equal(h.app.state.wifiCombinedRows.length, 1,
    'Turning the mode off hides rather than deletes the paired configuration draft.');
  assert.equal(h.app.state.wifiCombinedActive, false);
  assert.equal(unrelated[0].ssid.value, 'Guest-2G-Staged');
  assert.equal(unrelated[1].ssid.value, 'Guest-5G-Staged');
  assert.equal(pair.key.value, 'fixture-unified-password-123',
    'The combined SSID password draft must survive switching the mode off.');
  assert.equal(posts(h).length, 0, 'Turning combined mode off only changes the local page draft.');

  const payload = h.app.collectWifi();
  assert.equal(payload.combined.length, 0);
  const byId = new Map(payload.radios.flatMap(radio => radio.interfaces.map(iface => [iface.id, iface])));
  assert.equal(byId.get('ap2g_main').ssid, 'Main-2G',
    'Switching off restores the independently saved 2.4 GHz SSID instead of overwriting it.');
  assert.equal(byId.get('ap5g_main').ssid, 'Main-5G',
    'Switching off restores the independently saved 5 GHz SSID instead of overwriting it.');
  assert.equal(byId.get('ap2g_main').key, '');
  assert.equal(byId.get('ap5g_main').key, '',
    'Saved per-band passwords remain undisclosed and are not replaced by the combined-mode draft.');
  assert.equal(h.app.state.wifiRows[0].interfaces.find(iface => iface.original.id === 'ap2g_main').original.key_set, true);
  assert.equal(h.app.state.wifiRows[1].interfaces.find(iface => iface.original.id === 'ap5g_main').original.key_set, true);
  assert.equal(byId.get('ap2g_guest').ssid, 'Guest-2G-Staged');
  assert.equal(byId.get('ap5g_guest').ssid, 'Guest-5G-Staged');
  assert.equal(byId.get('ap2g_guest').key, '',
    'Unrelated saved AP password is not read or replaced while other SSID settings are edited.');
  assert.equal(byId.get('ap5g_guest').key, '');

  await h.app.saveConfiguration(event(), 'wifi');
  assert.equal(posts(h).length, 1);
  assert.deepEqual(copy(posts(h)[0].body), copy(payload));
});

test('Wi-Fi saved standalone removal confirms, posts only its ID, verifies apply, reloads and preserves siblings', async () => {
  const cancelledHarness = wifiRemovalHarness(WIFI_DUAL_DEVICE);
  await load(cancelledHarness, 'wifi');
  const cancelledRadio = cancelledHarness.app.state.wifiRows.find(row => row.original.id === 'radio2g');
  const cancelledTarget = cancelledRadio.interfaces.find(iface => iface.original.id === 'ap2g_guest');
  assert.equal(cancelledTarget.original.removable, true);
  assert.equal(cancelledTarget.remove.disabled, false);
  assert.equal(cancelledTarget.saved.id, 'ap2g_guest',
    'Saved AP removal must revalidate the stable ID from its last-read snapshot.');
  assert.equal(typeof cancelledHarness.$('action-dialog').showModal, 'function');
  const cancelled = cancelledTarget.remove.emit('click');
  await cancelled;
  assert.equal(cancelledHarness.app.state.dialogOpen, true,
    'A removable saved AP must ask for confirmation before any POST.');
  assert.equal(posts(cancelledHarness).length, 0);
  cancelledHarness.app.finishDialog(false);
  await cancelled;
  await settle();
  assert.equal(posts(cancelledHarness).length, 0, 'Cancelling saved AP removal sends no request.');
  assert(cancelledRadio.interfaces.some(iface => iface.original.id === 'ap2g_guest'));

  cancelledRadio.channel.value = '11';
  await cancelledRadio.channel.emit('change');
  const dirtyTarget = cancelledRadio.interfaces.find(iface => iface.original.id === 'ap2g_guest');
  assert.equal(dirtyTarget.remove.disabled, true,
    'A saved AP removal is refused while another Wi-Fi draft is dirty.');
  await dirtyTarget.remove.emit('click');
  assert.equal(cancelledHarness.app.state.dialogOpen, false);
  assert.equal(posts(cancelledHarness).length, 0,
    'Dirty Wi-Fi state must not open or send an immediate saved-AP removal.');

  const h = wifiRemovalHarness(WIFI_DUAL_DEVICE);
  await load(h, 'wifi');
  const radio = h.app.state.wifiRows.find(row => row.original.id === 'radio2g');
  const target = radio.interfaces.find(iface => iface.original.id === 'ap2g_guest');
  const baseline = h.wifiState();
  const removing = target.remove.emit('click');
  assert.equal(h.app.state.dialogOpen, true);
  h.app.finishDialog(true);
  await removing;
  await settle();

  assert.deepEqual(posts(h).map(request => request.action), ['wifi']);
  assert.deepEqual(posts(h)[0].body, { remove_interfaces: ['ap2g_guest'] },
    'Standalone AP deletion must submit only the exact stable interface ID.');
  assert.deepEqual(h.requests.map(request => [request.action, request.method]), [
    ['wifi', 'GET'], ['wifi', 'POST'], ['wifi', 'GET']
  ], 'A confirmed deletion must verify applied:true and reload the Wi-Fi baseline.');
  const after = h.wifiState();
  assert.equal(after.radios.flatMap(item => item.interfaces).some(iface => iface.id === 'ap2g_guest'), false);
  assert.deepEqual(after.radios.find(item => item.id === 'radio2g').interfaces
    .find(iface => iface.id === 'ap2g_main'), baseline.radios[0].interfaces[0],
  'The sibling AP remains unchanged.');
  assert.deepEqual(after.radios.map(item => [item.id, item.channel, item.country]),
    baseline.radios.map(item => [item.id, item.channel, item.country]),
  'Other radio configuration is not included in or altered by the removal.');
  assert.deepEqual(after.combined, baseline.combined);
  assert.equal(h.app.state.config.wifi.radios.flatMap(item => item.interfaces)
    .some(iface => iface.id === 'ap2g_guest'), false,
  'The post-save reload, not a local omission, confirms the removed AP is gone.');
  assert.equal(h.app.state.dirty.has('wifi'), false);
  assertNoApplyUI(h);
});

test('Wi-Fi saved combined removal confirms, deletes the exact pair AP sections, and honors false capability', async () => {
  const h = wifiRemovalHarness(WIFI_SAVED_PAIR_DEVICE);
  await load(h, 'wifi');
  const pair = h.app.state.wifiCombinedRows[0];
  assert.equal(pair.original.removable, true);
  assert.equal(pair.remove.disabled, false);
  const baseline = h.wifiState();
  const removing = pair.remove.emit('click');
  assert.equal(h.app.state.dialogOpen, true);
  assert.match(h.$('dialog-title').textContent, /删除/,
    'Saved pair confirmation must describe deleting the SSID, not merely unpairing it.');
  assert.match(h.$('dialog-description').textContent, /(?:删除|移除).*(?:两频|两个 AP|2\.4 GHz).*(?:SSID|AP)/i,
    'Confirmation must explain that the selected saved SSID/AP sections on both bands are deleted.');
  assert.doesNotMatch(h.$('dialog-description').textContent, /解除配对|保留.*(?:AP|SSID)|不会删除/,
    'Saved-pair confirmation must not promise unpair-only behavior or preservation of the deleted APs.');
  h.app.finishDialog(true);
  await removing;
  await settle();

  assert.deepEqual(posts(h)[0].body, { remove_combined: ['r3g_pair_main'] },
    'Combined AP deletion must submit only the exact stable pair ID, never radio edits.');
  assert.deepEqual(h.requests.map(request => [request.action, request.method]), [
    ['wifi', 'GET'], ['wifi', 'POST'], ['wifi', 'GET']
  ]);
  const after = h.wifiState();
  assert.deepEqual(after.combined, [], 'The selected pair record is removed.');
  assert.equal(after.radios.flatMap(radio => radio.interfaces)
    .some(iface => ['ap2g_main', 'ap5g_main'].includes(iface.id)), false,
  'Combined removal deletes both exact member AP sections.');
  assert.deepEqual(after.radios.map(radio => ({
    id: radio.id, channel: radio.channel, country: radio.country,
    interfaces: radio.interfaces.filter(iface => !['ap2g_main', 'ap5g_main'].includes(iface.id))
  })), baseline.radios.map(radio => ({
    id: radio.id, channel: radio.channel, country: radio.country,
    interfaces: radio.interfaces.filter(iface => !['ap2g_main', 'ap5g_main'].includes(iface.id))
  })),
  'Unrelated APs and radio configuration remain unchanged.');
  assert.equal(h.app.state.wifiRows.flatMap(row => row.interfaces)
    .filter(iface => ['ap2g_main', 'ap5g_main'].includes(iface.original.id)).length, 0);
  assert.equal(h.app.state.wifiCombinedRows.length, 0);
  assert.equal(h.app.state.dirty.has('wifi'), false);
  assertNoApplyUI(h);

  const unavailable = copy(WIFI_SAVED_PAIR_DEVICE);
  unavailable.combined[0].removable = false;
  const blocked = wifiRemovalHarness(unavailable);
  await load(blocked, 'wifi');
  const blockedPair = blocked.app.state.wifiCombinedRows[0];
  assert.equal(blockedPair.remove.disabled, true,
    'A pair without removable:true must remain fail-closed and visibly unavailable.');
  await blockedPair.remove.emit('click');
  assert.equal(blocked.app.state.dialogOpen, false);
  assert.equal(posts(blocked).length, 0);
});

test('Wi-Fi saved combined removal refuses dirty drafts before and during confirmation', async () => {
  const dirtyBefore = wifiRemovalHarness(WIFI_SAVED_PAIR_DEVICE);
  await load(dirtyBefore, 'wifi');
  const beforePair = dirtyBefore.app.state.wifiCombinedRows[0];
  beforePair.ssid.value = 'Unsaved-Pair-Edit';
  await beforePair.ssid.emit('input');
  assert.equal(dirtyBefore.app.state.dirty.has('wifi'), true);
  assert.equal(beforePair.remove.disabled, true,
    'A saved pair removal is disabled while another Wi-Fi edit is dirty.');
  await beforePair.remove.emit('click');
  assert.equal(dirtyBefore.app.state.dialogOpen, false);
  assert.equal(posts(dirtyBefore).length, 0,
    'Dirty Wi-Fi state cannot open confirmation or send a removal request.');

  const dirtyDuring = wifiRemovalHarness(WIFI_SAVED_PAIR_DEVICE);
  await load(dirtyDuring, 'wifi');
  const duringPair = dirtyDuring.app.state.wifiCombinedRows[0];
  const removing = duringPair.remove.emit('click');
  assert.equal(dirtyDuring.app.state.dialogOpen, true);
  assert.equal(posts(dirtyDuring).length, 0,
    'The confirmation gate does not write before confirmation.');
  dirtyDuring.app.state.dirty.add('wifi');
  dirtyDuring.app.finishDialog(true);
  await removing;
  await settle();
  assert.equal(posts(dirtyDuring).length, 0,
    'A draft that becomes dirty while confirmation is open invalidates the immediate delete.');
  assert.deepEqual(dirtyDuring.wifiState(), WIFI_SAVED_PAIR_DEVICE,
    'Refusing the stale-baseline removal leaves both pair members and unrelated configuration intact.');
});

test('Wi-Fi saved AP capability false stays unavailable while unsaved removal remains local-only', async () => {
  const unavailable = copy(WIFI_DUAL_DEVICE);
  unavailable.radios[0].interfaces.find(iface => iface.id === 'ap2g_guest').removable = false;
  const h = wifiRemovalHarness(unavailable);
  await load(h, 'wifi');
  const radio = h.app.state.wifiRows.find(row => row.original.id === 'radio2g');
  const saved = radio.interfaces.find(iface => iface.original.id === 'ap2g_guest');
  assert.equal(saved.remove.disabled, true);
  await saved.remove.emit('click');
  assert.equal(h.app.state.dialogOpen, false);
  assert.equal(posts(h).length, 0);
  const beforeRemoval = copy(h.app.collectWifi());

  await radio.add.emit('click');
  const unsaved = radio.interfaces.at(-1);
  assert.equal(unsaved.isNew, true);
  assert.equal(unsaved.remove.disabled, false);
  const removing = unsaved.remove.emit('click');
  assert.equal(h.app.state.dialogOpen, true);
  h.app.finishDialog(true);
  await removing;
  await settle();
  assert.equal(radio.interfaces.some(iface => iface.isNew), false);
  assert.deepEqual(copy(h.app.collectWifi()), beforeRemoval,
    'Unsaved AP removal changes only the local draft and preserves all saved AP capability state.');
  assert.equal(posts(h).length, 0, 'Unsaved AP removal never sends a device deletion request.');
});

test('Wi-Fi new combined-pair removal confirms locally, preserves APs and sibling draft, and compacts ordinals', async () => {
  const h = wifiRemovalHarness(WIFI_FOUR_PAIR_DEVICE);
  await load(h, 'wifi');
  h.app.state.wifiCombinedEnable.checked = true;
  await h.app.state.wifiCombinedEnable.emit('change');
  await h.app.state.wifiCombinedAdd.emit('click');
  const [removed, survivor] = h.app.state.wifiCombinedRows;
  assert.equal(removed.isNew, true);
  assert.equal(survivor.isNew, true);
  removed.ssid.value = 'Remove-Combined-Draft';
  removed.key.value = 'remove-pair-secret-123';
  await removed.ssid.emit('input');
  await removed.key.emit('input');
  survivor.ssid.value = 'Keep-Combined-Draft';
  survivor.key.value = 'keep-pair-secret-456';
  await survivor.ssid.emit('input');
  await survivor.key.emit('input');

  const apModels = h.app.state.wifiRows.flatMap(radio => radio.interfaces);
  const apSnapshot = apModels.map(iface => ({
    id: iface.original.id, ssid: iface.ssid.value, encryption: iface.encryption.value,
    keySet: iface.original.key_set, macfilter: iface.macfilter.value, maclist: iface.maclist.value
  }));
  const ordinalText = () => h.$('wifi-combined-slot').querySelectorAll('.wifi-combined-entry')
    .map(entry => entry.querySelector('.wifi-interface-heading').querySelector('strong').textContent);
  assert.deepEqual(ordinalText(), ['双频网络 1', '双频网络 2']);

  const cancelled = removed.remove.emit('click');
  assert.equal(h.app.state.dialogOpen, true,
    'Removing an unsaved dual-band pair must require confirmation before changing its draft.');
  assert.equal(posts(h).length, 0, 'Local pair removal must never POST.');
  h.app.finishDialog(false);
  await cancelled;
  await settle();
  assert.equal(h.app.state.wifiCombinedRows.length, 2,
    'Cancel leaves both local pair drafts in place.');
  assert.strictEqual(h.app.state.wifiCombinedRows[0], removed);
  assert.strictEqual(h.app.state.wifiCombinedRows[1], survivor,
    'Cancel preserves both original pair model objects and their underlying AP assignments.');
  assert.deepEqual(ordinalText(), ['双频网络 1', '双频网络 2']);
  assert.equal(removed.ssid.value, 'Remove-Combined-Draft');
  assert.equal(removed.key.value, 'remove-pair-secret-123');

  const removing = removed.remove.emit('click');
  assert.equal(h.app.state.dialogOpen, true);
  assert.equal(posts(h).length, 0);
  h.app.finishDialog(true);
  await removing;
  await settle();

  assert.equal(h.app.state.wifiCombinedRows.length, 1,
    'Exactly one unsaved pair remains after local removal.');
  assert.equal(h.app.state.wifiCombinedRows[0].original.id, survivor.original.id,
    'The surviving pair keeps its stable ID.');
  assert.notEqual(h.app.state.wifiCombinedRows[0].original.id, removed.original.id,
    'Only the selected unsaved pair ID is removed.');
  assert.equal(survivor.ssid.value, 'Keep-Combined-Draft');
  assert.equal(survivor.key.value, 'keep-pair-secret-456');
  assert.deepEqual(ordinalText(), ['双频网络 1'],
    'The remaining visible pair receives the compact one-based ordinal.');
  assert.deepEqual(h.app.state.wifiRows.flatMap(radio => radio.interfaces), apModels,
    'Pair removal leaves every underlying AP editor model and its identity in place.');
  assert.deepEqual(apModels.map(iface => ({
    id: iface.original.id, ssid: iface.ssid.value, encryption: iface.encryption.value,
    keySet: iface.original.key_set, macfilter: iface.macfilter.value, maclist: iface.maclist.value
  })), apSnapshot);
  assert.equal(posts(h).length, 0);
});

test('Wi-Fi saved deletion C source contract validates then deletes only exact targets (static source only)', () => {
  const prepare = cSourceFunction('prepare_wifi');
  const removeInterfaces = cSourceFunction('wifi_remove_interfaces');
  const removeCombined = cSourceFunction('wifi_remove_combined');
  const combinedSections = cSourceFunction('wifi_combined_sections');
  const removableGet = cSourceFunction('wifi_ap_removable_get');
  const deleteFields = cSourceFunction('wifi_ap_delete_fields_valid');
  const getWifi = cSourceFunction('get_wifi');
  const combinedGet = cSourceFunction('wifi_combined_get');

  assert.match(removableGet,
    /if\s*\(managed\s*&&\s*managed->type\s*!=\s*UCI_TYPE_STRING\)/);
  assert.match(removableGet,
    /if\s*\(managed\s*&&\s*strcmp\(managed->v\.string,\s*"1"\)\)/,
    'A present ownership marker must be exactly string "1"; absence alone is not a rejection.');
  assert.match(removableGet,
    /named_section\(ctx,\s*iface->package,\s*device,\s*"wifi-device"\)/);
  assert.match(removableGet,
    /strcmp\(radio_band\(ctx,\s*radio\),\s*"2g"\)[\s\S]*?strcmp\(radio_band\(ctx,\s*radio\),\s*"5g"\)[\s\S]*?lan_ap\(ctx,\s*iface,\s*device\)/);
  assert.match(removableGet, /wifi_ap_delete_fields_valid\(ctx,\s*iface,\s*&local\)/,
    'GET reports removable only after verified radio/LAN binding and strict deletion-field validation.');
  assert.match(deleteFields,
    /if\s*\(managed\)\s*\{[\s\S]*?managed->type\s*!=\s*UCI_TYPE_STRING\s*\|\|\s*strcmp\(managed->v\.string,\s*"1"\)/,
    'An absent r3g_managed marker is allowed; a present malformed or non-"1" marker is rejected.');
  assert.match(deleteFields, /wifi_ap_native_fields_valid\(ctx,\s*iface,\s*e\)/);
  assert.match(deleteFields, /if\s*\(!known\s*\|\|\s*o->type\s*!=\s*UCI_TYPE_STRING\)/,
    'Unknown options and malformed scalar option types fail closed.');
  assert.doesNotMatch(deleteFields, /if\s*\(!managed\)|!managed\s*\|\|/,
    'Unpaired factory/existing APs are not required to carry r3g_managed=1.');

  assert.match(prepare,
    /topkeys\[\]\s*=\s*\{\s*"radios",\s*"combined",\s*"remove_interfaces",\s*"remove_combined",\s*NULL\s*\}/);
  const removalDispatchStart = prepare.indexOf('bool has_interfaces');
  const normalRadioStart = prepare.indexOf('if (!json_object_object_get_ex(body, "radios"');
  assert(removalDispatchStart >= 0 && normalRadioStart > removalDispatchStart);
  const removalDispatch = prepare.slice(removalDispatchStart, normalRadioStart);
  assert.match(removalDispatch, /if\s*\(has_interfaces\s*\|\|\s*has_combined\)/);
  assert.match(removalDispatch,
    /json_object_object_length\(body\)\s*!=\s*1\s*\|\|\s*\(has_interfaces\s*&&\s*has_combined\)/,
    'Removal payloads are pure and mutually exclusive; radios/combined edits cannot ride along.');
  assert.match(removalDispatch,
    /return has_interfaces\s*\?\s*wifi_remove_interfaces[\s\S]*?wifi_remove_combined/);

  assert.match(removeInterfaces,
    /json_type_array[\s\S]*?json_object_array_length\(array\)\)\s*\|\|\s*count\s*>\s*8/);
  assert.match(removeInterfaces, /Duplicate Wi-Fi interface IDs are not allowed/);
  assert.match(removeInterfaces, /named_section\(ctx,\s*p,\s*id,\s*"wifi-iface"\)/);
  assert.match(removeInterfaces,
    /strcmp\(radio_band\(ctx,\s*radio\),\s*"2g"\)[\s\S]*?strcmp\(radio_band\(ctx,\s*radio\),\s*"5g"\)[\s\S]*?lan_ap\(ctx,\s*iface,\s*device\)/,
    'Standalone removal resolves a named AP on a verified 2.4/5 GHz radio and checks LAN binding.');
  assert.match(removeInterfaces,
    /return fail\(e,\s*409,\s*"wifi_pair_requires_combined_delete"/,
    'A pair member sent to remove_interfaces is rejected with 409 and must use its pair ID.');
  assert.match(removeInterfaces, /wifi_ap_removable_get\(ctx,\s*iface,\s*&removable,\s*e\)/);
  assert.match(removeInterfaces, /!removable\s*\|\|\s*!wifi_ap_delete_fields_valid\(ctx,\s*iface,\s*e\)/);
  assert.match(removeInterfaces, /delete_section\(ctx,\s*targets\[i\],\s*e\)/);
  assert.doesNotMatch(removeInterfaces, /wifi_combined_sections|wifi_combined_apply|delete_option\s*\(/,
    'The standalone route deletes only validated unpaired AP sections; it does not unpair or rewrite siblings.');
  const singleValidationLoop = removeInterfaces.indexOf('for (size_t i = 0; i < count; i++)');
  const singleMutationLoop = removeInterfaces.lastIndexOf('for (size_t i = 0; i < count; i++)');
  assert(singleValidationLoop >= 0 && singleMutationLoop > singleValidationLoop);
  assert(removeInterfaces.indexOf('targets[i] = iface') < singleMutationLoop &&
    removeInterfaces.indexOf('delete_section(ctx, targets[i], e)') > singleMutationLoop,
  'Every standalone target is validated and collected before any section deletion.');

  assert.match(combinedSections,
    /strcmp\(option\(ctx,\s*iface,\s*"r3g_combined_id",\s*""\),\s*combined_id\)/);
  assert.match(combinedSections, /multiple 2\.4 GHz APs/);
  assert.match(combinedSections, /multiple 5 GHz APs/);
  assert.match(combinedSections,
    /combined wireless pair must contain exactly one existing AP on each band/);
  assert.match(combinedSections, /wifi_security_options\(ctx,\s*\*ap_2g/);
  assert.match(combinedSections, /wifi_security_options\(ctx,\s*\*ap_5g/);

  assert.match(removeCombined,
    /json_object_array_length\(array\)\)\s*\|\|\s*count\s*>\s*4/);
  assert.match(removeCombined, /strncmp\(ids\[i\],\s*"r3g_pair_",\s*9\)/);
  assert.match(removeCombined, /Duplicate combined Wi-Fi pair IDs are not allowed/);
  assert.match(removeCombined,
    /wifi_combined_sections\(ctx,\s*p,\s*ids\[i\],\s*&ap_2g\[i\],\s*&ap_5g\[i\],\s*e\)/,
    'Each stable pair ID must resolve to its exact validated two-member 2.4/5 GHz pair.');
  assert.match(removeCombined,
    /wifi_ap_removable_get\(ctx,\s*ap_2g\[i\],\s*&removable_2g,\s*e\)[\s\S]*?wifi_ap_removable_get\(ctx,\s*ap_5g\[i\],\s*&removable_5g,\s*e\)/);
  assert.match(removeCombined,
    /!removable_2g\s*\|\|\s*!removable_5g[\s\S]*?wifi_ap_delete_fields_valid\(ctx,\s*ap_2g\[i\],\s*e\)[\s\S]*?wifi_ap_delete_fields_valid\(ctx,\s*ap_5g\[i\],\s*e\)/,
    'Both member APs must pass removable capability and native-field allowlist checks.');
  assert.match(removeCombined,
    /ap_2g\[i\]\s*==\s*ap_2g\[j\][\s\S]*?ap_5g\[i\]\s*==\s*ap_5g\[j\]/,
    'Overlapping member pointers across requested pair IDs are rejected before mutation.');
  const pairValidationLoop = removeCombined.indexOf('for (size_t i = 0; i < count; i++)');
  const pairMutationLoop = removeCombined.lastIndexOf('for (size_t i = 0; i < count; i++)');
  assert(pairValidationLoop >= 0 && pairMutationLoop > pairValidationLoop);
  const pairMutation = removeCombined.slice(pairMutationLoop);
  assert.equal((pairMutation.match(/delete_section\(ctx,/g) || []).length, 2,
    'Each pair deletion removes exactly the resolved 2.4 GHz and 5 GHz wifi-iface sections.');
  assert.match(pairMutation,
    /delete_section\(ctx,\s*ap_2g\[i\],\s*e\)[\s\S]*?delete_section\(ctx,\s*ap_5g\[i\],\s*e\)/);
  assert.doesNotMatch(removeCombined, /delete_option\s*\(|wifi_combined_apply|uci_foreach_element/,
    'Combined deletion is not unpairing and does not sweep/rewrite siblings or radio settings.');

  assert.match(getWifi,
    /wifi_ap_removable_get\(ctx,\s*iface,\s*&removable,\s*e\)[\s\S]*?add_bool\(i,\s*"removable",\s*removable\)/);
  assert.match(combinedGet,
    /add_bool\(item,\s*"removable",\s*removable_2g\s*&&\s*removable_5g\)/);
});

test('device traffic samples never invent history across counter resets or long polling gaps', () => {
  const h = harness({ demo: false });
  h.app.createCharts();
  const status = (rx, tx) => ({ wan: { device: 'eth0.2' }, interfaces: [{ name: 'eth0.2', rx_bytes: rx, tx_bytes: tx }] });
  h.app.sampleTraffic(status(1000000, 2000000));
  assert.equal(h.app.state.traffic.samples.length, 0);
  h.advance(5000); h.app.sampleTraffic(status(2000000, 2500000));
  assert.equal(h.app.state.traffic.samples.length, 1);
  assert.equal(h.app.state.traffic.rates.get('eth0.2').rx, 1600000);
  h.advance(5000); h.app.sampleTraffic(status(1, 2));
  assert.equal(h.app.state.traffic.rates.get('eth0.2'), null);
  h.advance(20000); h.app.sampleTraffic(status(1000001, 500002));
  assert.equal(h.app.state.traffic.rates.get('eth0.2'), null);
  assert.equal(h.app.state.traffic.samples.length, 1);
  assert.equal(h.app.hasDemoStore(), false);
  assert.equal(h.requests.length, 0);
});

test('IPv4 and IPv6 device-traffic tabs switch only to their matching family panels', async () => {
  const h = harness({ demo: false });
  h.app.renderDeviceTraffic([{ name: 'IPv4-fixture', ip: '192.0.2.10', online: true }]);
  h.app.renderIPv6Traffic({
    device_traffic_ipv6_available: true,
    device_traffic_ipv6: [{
      ip: '2001:db8::10', online: true, evidence: 'odhcpd_ipv6leases+nf_conntrack',
      identity_source: 'odhcpd_ipv6leases.ipv6-addr', tcp_connections: 1, udp_connections: 0
    }],
    device_traffic_ipv6_status: { identity_status: 'available', conntrack_status: 'available' }
  });
  const familyTab = family => h.document.querySelectorAll('[role=tab]').find(tab =>
    tab.getAttribute('data-traffic-tab') === family ||
    tab.getAttribute('data-traffic-family-tab') === family ||
    tab.textContent.toUpperCase().includes(family.toUpperCase()));
  for (const family of ['ipv4', 'ipv6']) {
    const tab = familyTab(family);
    assert(tab, `The device traffic view must expose an interactive ${family.toUpperCase()} tab.`);
    const panelId = tab.getAttribute('aria-controls');
    assert(panelId, `${family.toUpperCase()} traffic tab needs a matching panel.`);
    const panel = h.$(panelId);
    assert.equal(panel.getAttribute('role'), 'tabpanel');
    assert.equal(panel.getAttribute('aria-labelledby'), tab.id);
    assert.equal(panel.querySelectorAll('table').length, 1,
      `${family.toUpperCase()} initialization must reuse the pre-rendered table, not create a duplicate.`);
    assert.equal(panel.querySelectorAll('tbody').length, 1,
      `${family.toUpperCase()} initialization must reuse the pre-rendered tbody, not create a duplicate.`);
    const table = panel.querySelector('table');
    const body = panel.querySelector('tbody');
    assert.equal(table.id, `traffic-${family}-table`);
    assert.equal(body.id, `traffic-${family}-body`);
    assert.equal(h.$(`traffic-${family}-count`).textContent, '当前在线设备:1个');
    assert.deepEqual(table.querySelectorAll('thead th').map(node => node.textContent), [
      '设备名称', family === 'ipv4' ? 'IPv4 地址' : 'IPv6 地址', 'MAC 地址', '上行速率',
      '下行速率', 'TCP/UDP 连接数', '今日流量', '在线时长'
    ]);
    const rows = body.children;
    assert.equal(rows.length, 1);
    assert(rows[0].textContent.includes(family === 'ipv4' ? '192.0.2.10' : '2001:db8::10'),
      `${family.toUpperCase()} table must render the matching family-specific backend row; got ${rows[0].textContent}.`);
    await tab.emit('click');
    assert.equal(tab.getAttribute('aria-selected'), 'true');
    assert.equal(panel.hidden, false);
    const other = familyTab(family === 'ipv4' ? 'ipv6' : 'ipv4');
    assert.equal(other.getAttribute('aria-selected'), 'false');
    assert.equal(h.$(other.getAttribute('aria-controls')).hidden, true);
  }
  assert.equal(posts(h).length, 0, 'Switching the address-family tabs is presentation-only.');
  h.app.renderDeviceTraffic([{ online: false }, { online: true }, { online: true }]);
  assert.equal(h.$('traffic-ipv4-count').textContent, '当前在线设备:2个');
  assert.equal(h.$('traffic-ipv6-count').textContent, '当前在线设备:1个');
  h.app.renderDeviceTraffic([]);
  assert.equal(h.$('traffic-ipv4-count').textContent, '当前在线设备:0个');
  h.app.renderIPv6Traffic({ device_traffic_ipv6_available: true, device_traffic_ipv6: [],
    device_traffic_ipv6_status: { identity_status: 'available', conntrack_status: 'available' } });
  assert.equal(h.$('traffic-ipv6-count').textContent, '当前在线设备:0个');
});

test('IPv6 traffic renderer distinguishes unavailable identity and rejects lease-less remote peers', () => {
  const h = harness({ demo: false });
  h.app.renderIPv6Traffic({
    device_traffic_ipv6_available: false,
    device_traffic_ipv6_reason: 'no_enabled_supported_LAN_DHCPv6_server',
    device_traffic_ipv6: [],
    device_traffic_ipv6_status: {
      identity_source: 'odhcpd_ipv6leases', identity_status: 'no_safe_interface',
      identity_reason: 'no_enabled_supported_LAN_DHCPv6_server',
      conntrack_status: 'available', conntrack_reason: 'source_read_success'
    }
  });
  assert.equal(h.$('traffic-ipv6-count').textContent, '—',
    'An unavailable local identity source must not masquerade as an empty online-device count.');
  assert.match(h.$('traffic-ipv6-body').textContent, /DHCPv6|本地 IPv6|安全|远端/i);
  assert.equal(h.$('traffic-ipv6-body').children[0].children[0].colSpan, 8);

  h.app.renderIPv6Traffic({
    device_traffic_ipv6_available: true,
    device_traffic_ipv6_reason: '',
    device_traffic_ipv6: [
    { online: true, ip: '2001:db8::beef' },
    { online: true, evidence: 'odhcpd_ipv6leases+nf_conntrack',
      identity_source: 'odhcpd_ipv6leases.ipv6-addr', ip: '2001:db8::1234' }
    ],
    device_traffic_ipv6_status: { identity_status: 'available', conntrack_status: 'available' }
  });
  assert.equal(h.$('traffic-ipv6-body').children.length, 1,
    'Rows without exact local DHCPv6 identity evidence are rejected even if marked online.');
  assert.match(h.$('traffic-ipv6-body').textContent, /2001:db8::1234/);
  assert.doesNotMatch(h.$('traffic-ipv6-body').textContent, /2001:db8::beef/);
  assert.equal(posts(h).length, 0);
});

test('demo-only status supplies three valid explicit IPv6 traffic rows including one full-length address', async () => {
  const demo = harness({ demo: true });
  const status = await demo.app.api('status');
  assert.equal(demo.app.hasDemoStore(), true);
  assert(Array.isArray(status.device_traffic_ipv6));
  assert(status.device_traffic_ipv6.length >= 3);
  const isIPv6 = value => typeof value === 'string' &&
    /^[0-9a-f:]+$/i.test(value) && value.includes(':') && value.length <= 39;
  assert(status.device_traffic_ipv6.every(row => row.demo === true && row.online === true && isIPv6(row.ip)),
    'Each demo IPv6 row must be explicitly demo-only, online, and have a valid IPv6 address.');
  assert(status.device_traffic_ipv6.some(row => row.ip.split(':').every(group => group.length === 4)),
    'Demo data must include a full-length IPv6 address to exercise table sizing.');
  demo.app.renderIPv6Traffic(status.device_traffic_ipv6, status);
  assert.equal(demo.$('traffic-ipv6-body').children.length, status.device_traffic_ipv6.length);
  assert(status.device_traffic_ipv6.every(row => demo.$('traffic-ipv6-body').textContent.includes(row.ip)));
  assert.equal(demo.requests.length, 0, 'Demo status is served from local page memory only.');

  const real = harness({ demo: false, fetchImpl: action => action === 'status'
    ? jsonResponse({ clients: [], device_traffic: [], interfaces: [] }) : defaultDeviceFetch(action) });
  const realStatus = await real.app.api('status');
  assert.equal(Object.hasOwn(realStatus, 'device_traffic_ipv6'), false,
    'Demo-only rows must not leak into real status fixtures or device responses.');
});
