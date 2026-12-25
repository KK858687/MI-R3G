// SPDX-License-Identifier: GPL-2.0-only
// Node built-ins only. The DOM, clock, timers and transport below are isolated
// test doubles: no browser, real network, CGI, device or wall-clock wait runs.
// These are behavior regressions, not browser layout or hardware validation.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const html = fs.readFileSync(new URL('../package/r3g-ui/files/www/index.html', import.meta.url), 'utf8');
const source = fs.readFileSync(new URL('../package/r3g-ui/files/www/assets/app.js', import.meta.url), 'utf8');
const startup = /\r?\n  createCharts\(\);\r?\n  bindEvents\(\);\r?\n  void bootstrap\(\);(?=\r?\n\}\)\(\);)/;
assert(startup.test(source), 'Locate the explicit startup tail; never accidentally bootstrap the real app');
const isolated = source.replace(startup, `
   globalThis.app = { state, api, bootstrap, bindEvents, finishDialog, askConfirm,
      loadConfiguration, saveConfiguration, savePassword, login, logout, reboot,
       navigate, refreshCurrent, syncWriteAccess, resetSessionState, showAuth, renderDhcpServers, collectDhcpServers,
      renderDhcpStatic, collectDhcpStatic, renderDhcpBlacklist, collectDhcpBlacklist, appendBlacklistRow,
      renderDhcpClients, collectDhcpClients, changeDhcpClient, refreshStatus, renderStatus,
     renderVlan, collectVlan, renderIPv6, collectIPv6, renderRouteTables, renderStaticRoutes, collectRoutes, appendRoute,
     renderWifi, collectWifi, collectNetwork, validConfig, sampleTraffic, createCharts, renderLogs,
     renderDdns, collectDdns, appendDdnsRow, renderDns, collectDns,
    demoData, hasDemoStore: () => Boolean(demoStore) };`);
const copy = value => JSON.parse(JSON.stringify(value));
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
    value = String(value);
    this.attributes.set(name, value);
    if (['id', 'type', 'value'].includes(name)) this[name] = value;
    if (name === 'class') this.className = value;
    if (['hidden', 'disabled', 'checked', 'open'].includes(name)) this[name] = true;
    if (name.startsWith('data-')) this.dataset[name.slice(5).replace(/-([a-z])/g, (_, char) => char.toUpperCase())] = value;
  }
  getAttribute(name) {
    if (name.startsWith('data-')) {
      const value = this.dataset[name.slice(5).replace(/-([a-z])/g, (_, char) => char.toUpperCase())];
      return value === undefined ? null : String(value);
    }
    if (name === 'class') return this.className || null;
    if (['id', 'type'].includes(name)) return this[name] || null;
    return this.attributes.get(name) ?? null;
  }
  hasAttribute(name) { return this.getAttribute(name) !== null; }
  removeAttribute(name) {
    this.attributes.delete(name);
    if (['hidden', 'disabled', 'checked', 'open'].includes(name)) this[name] = false;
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
  click() { return this.emit('click'); }
  showModal() { this.open = true; }
  close() { this.open = false; void this.emit('close'); }
}

function documentFixture() {
  const document = new Node('#document', null);
  document.owner = document;
  document.hidden = false;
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
    if (!voids.has(node.tagName)) stack.push(node);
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
    leases: [{ id: 'nas', name: 'Fixture-NAS', mac: '02:11:22:33:44:54', ip: '192.168.8.20', disabled: false, dns: [] }],
    servers: [{ id: 'lan_server', interface: 'lan', ipaddr: '192.168.8.1', netmask: '255.255.255.0',
      gateway: '192.168.8.1', dns: ['192.168.8.1'], start: 100, limit: 100, leasetime: '12h', disabled: false }],
    blacklist: {
      ipv4: [{ mac: '02:11:22:33:44:62', disabled: false }],
      ipv6: [{ mac: '02:11:22:33:44:63', disabled: true }]
    } },
  wifi: { radios: [{ id: 'radio0', band: '2.4 GHz', channel: '6', htmode: 'HT20', country: 'CN', disabled: false,
    interfaces: [{ id: 'ap0', ssid: 'Fixture-WiFi', encryption: 'psk2', key_set: true, disabled: false }] }] },
  firewall: { enabled: true, flow_offloading: true, flow_offloading_hw: false, wan_input: 'DROP', wan_forward: 'REJECT' },
  system: { hostname: 'device-fixture', timezone: 'CST-8', zonename: 'Asia/Shanghai', description: '' }
};
const jsonResponse = data => ({ ok: true, status: 200, text: async () => JSON.stringify({ ok: true, data }) });
const pending = overrides => ({ pending: true, token: 'test-transaction', seconds: 90, lan_ip: '192.168.8.1', activated: true, phase: 'active', ...overrides });

function harness({ demo = true, fetchImpl, fallbackConfirm = false } = {}) {
  const document = documentFixture();
  const window = new Events();
  const timers = new Map();
  const requests = [];
  const confirmations = [];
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
  const context = vm.createContext({ window, document, navigator: { onLine: true }, Date: ClockDate,
    URL, URLSearchParams, TextEncoder, AbortController, performance: { now: () => clock.monotonic },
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
  return { app, document, window, context, requests, timers, confirmations,
    $: id => document.getElementById(id),
    now: () => clock.now,
    advance: ms => { clock.now += ms; clock.monotonic += ms; } };
}

const event = () => ({ preventDefault() {} });
async function load(h, key) {
  h.app.state.view = key;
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

// Client fixtures deliberately carry two DHCP services, both blacklist
// families, and an existing per-host DNS override so that quick operations
// cannot accidentally submit only the fields visible in the client table.
const CLIENT_DHCP = copy(DEVICE.dhcp);
CLIENT_DHCP.leases[0].dns = ['9.9.9.9', '2001:4860:4860::8888'];
CLIENT_DHCP.leases.push({ id: 'offline_reservation', name: 'Reserved-Only', mac: '02:11:22:33:44:56',
  ip: '192.168.8.22', disabled: false, dns: ['1.1.1.1'] });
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
  return defaultDeviceFetch(action, options);
};
const clientToggleFetch = (action, options) => {
  if (options.method === 'GET' && action === 'dhcp') return jsonResponse(copy(CLIENT_TOGGLE_DHCP));
  if (options.method === 'GET' && action === 'status') return jsonResponse(copy(CLIENT_STATUS));
  return defaultDeviceFetch(action, options);
};
const clientEntry = (h, ip = '192.168.8.21') => {
  const entry = h.app.state.dhcpClientRows.find(entry => entry.client.ip === ip);
  assert(entry, `Missing client row for ${ip}`);
  return entry;
};

test('demo-only static guidance changes in memory, leaving device guidance intact', () => {
  const demo = harness();
  const device = harness({ demo: false });
  for (const node of demo.document.querySelectorAll('[data-demo-text]')) assert.equal(node.textContent, node.dataset.demoText);
  assert.match(demo.$('network-form').querySelector('.save-bar').textContent, /本页内存/);
  assert.match(device.$('network-form').querySelector('.save-bar').textContent, /保存.*设备|提交设备/);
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
  const before = h.app.state.leaseRows.length;
  await h.$('add-lease').emit('click');
  const row = h.app.state.leaseRows.at(-1);
  row.name.value = 'Test-NAS'; row.mac.value = '02:11:22:33:44:55'; row.ip.value = '192.168.8.20';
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

test('demo refresh and logout remain local-only, while dirty page switch discards directly', async () => {
  const h = harness();
  await load(h, 'dhcp');
  await h.$('dhcp-form').emit('input');
  const refreshing = h.app.refreshCurrent();
  assert.equal(h.app.state.dialogOpen, false, 'Refreshing a dirty page is not a destructive operation and needs no dialog.');
  h.app.finishDialog(false); await refreshing;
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
  const interfaceSelect = h.app.state.routeRows[0].interface;
  assert.equal(interfaceSelect.tagName, 'select', 'Static route interface must be a VLAN-backed selector.');
  assert.deepEqual(copy(interfaceSelect.options.map(option => [option.value, option.textContent])), [
    ['wan', 'WAN（wan）'], ['lan', 'LAN 1（lan）'], ['r3g_lan2', 'LAN 2（r3g_lan2）']
  ]);
  interfaceSelect.value = 'r3g_lan2';
  assert.equal(h.app.collectRoutes().routes[0].interface, 'r3g_lan2',
    'The API interface field stays unchanged and identifies the separate LAN2 network.');
  h.app.appendRoute({ family: 'ipv6', target: '2001:db8:1::', mask: '64',
    gateway: '2001:db8::1', metric: 10, interface: 'wan' });
  payload = h.app.collectRoutes();
  assert.equal(payload.routes[1].family, 'ipv6');
  assert.equal(payload.routes[1].enabled, true);
  assert.deepEqual(Object.keys(payload.routes[1]).sort(),
    ['enabled', 'family', 'gateway', 'interface', 'mask', 'metric', 'target']);
  assert.equal(Object.hasOwn(payload.routes[1], 'protocol'), false);
  assert.equal(Object.hasOwn(payload.routes[1], 'distance'), false);
  await h.app.saveConfiguration(event(), 'static-routes');
  assert.equal(h.app.state.dialogOpen, false);
  assert.equal(posts(h).length, 1);
  assert.equal(posts(h)[0].action, 'routes', 'Static route edits must keep using the routes POST action.');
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
    ['view-dhcp-static', ['状态', '设备名称', 'MAC 地址', 'IPv4 地址', 'DNS 覆盖', '操作']],
    ['dhcp-blacklist-ipv4-panel', ['状态', '客户端 MAC 地址', '设备名称', '操作']],
    ['dhcp-blacklist-ipv6-panel', ['状态', '客户端 MAC 地址', '设备名称', '操作']],
    ['view-dhcp-clients', ['状态', '设备名称', 'IPv4 地址', 'MAC 地址', '租约剩余', '接口', '操作']]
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
    assert.equal(h.app.state.view, button.dataset.view);
    assert.equal(h.$('page-title').textContent, labels[index]);
    assert.equal(h.$('view-' + button.dataset.view).hidden, false);
    assert.equal(h.$(button.dataset.view + '-form').getAttribute('data-config'), 'dhcp');
  }
  for (const [id, labels] of expectedHeaders)
    assert.deepEqual(h.$(id).querySelectorAll('thead th').map(node => node.textContent), labels);
  assert.equal(posts(h).length, 0, 'Opening each group child must only read device state.');
});

test('DHCP client table uses returned status, expiry and interface with two explicit draft-only actions', async () => {
  const h = harness({ demo: false, fetchImpl: clientFetch });
  await h.app.navigate('dhcp-clients');
  assert.deepEqual(h.requests.map(request => [request.action, request.method]), [['dhcp', 'GET'], ['status', 'GET']]);
  assert.equal(h.$('page-title').textContent, 'DHCP客户端');
  assert.equal(h.$('dhcp-clients-count').textContent, '4');
  assert.deepEqual(copy(h.app.collectDhcpClients()), CLIENT_DHCP);
  assert.notEqual(h.app.state.dhcpClientDraft, h.app.state.config['dhcp-clients']);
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
    assert.equal(entry.row.querySelectorAll('button').length, 2);
    assert.equal(entry.staticButton.type, 'button');
    assert.equal(entry.blacklistButton.type, 'button');
    assert.equal(entry.blacklistButton.textContent, '加入黑名单');
    assert.equal(entry.staticButton.disabled, false);
    assert.equal(entry.blacklistButton.disabled, false);
  }
  assert.equal(dynamic.staticButton.textContent, '加入静态分配');
  assert.equal(activeStatic.staticButton.textContent, '移除静态分配');
  assert.deepEqual(activeStatic.row.querySelectorAll('button'), [activeStatic.staticButton, activeStatic.blacklistButton],
    'Static and blacklist actions keep a stable DOM order even when the static action is destructive.');
  assert.deepEqual(dynamic.row.querySelectorAll('button'), [dynamic.staticButton, dynamic.blacklistButton],
    'The add-static action keeps the same first slot on dynamic rows.');
  assert.match(h.$('dhcp-clients-help').textContent, /不代表客户端在线/);
  assert.match(h.$('dhcp-clients-warning').textContent, /IPv4 DHCP.*不是全流量封禁.*不会添加 IPv6 或 DUID/);
  assert.equal(h.app.state.dirty.has('dhcp-clients'), false);
  assert.equal(posts(h).length, 0);
  assert.equal(h.app.hasDemoStore(), false);
});

test('DHCP client quick additions remain draft-only until 保存 sends one complete direct dhcp POST', async () => {
  const h = harness({ demo: false, fetchImpl: clientFetch });
  await load(h, 'dhcp-clients');
  const before = copy(h.app.state.config['dhcp-clients']);
  await clientEntry(h).staticButton.emit('click');
  assert.equal(h.app.state.dialogOpen, false);
  assert(h.app.state.dirty.has('dhcp-clients'));
  assert.equal(posts(h).length, 0);
  let draft = copy(h.app.collectDhcpClients());
  assert.deepEqual(draft.leases.slice(0, -1), before.leases, 'Unrelated leases retain IDs, disabled flags and DNS overrides.');
  assert.deepEqual(draft.leases.at(-1), { id: '', name: 'Dynamic-Client', mac: '02:11:22:33:44:55',
    ip: '192.168.8.21', disabled: false, dns: [] });
  await clientEntry(h).blacklistButton.emit('click');
  draft = copy(h.app.collectDhcpClients());
  assert.deepEqual(draft.servers, before.servers, 'All service instances and service DNS must survive client edits.');
  assert.deepEqual(draft.blacklist.ipv6, before.blacklist.ipv6, 'IPv4 quick blocking must not alter IPv6 rules.');
  assert.deepEqual(draft.blacklist.ipv4, [...before.blacklist.ipv4, { mac: '02:11:22:33:44:55', disabled: false }]);
  assert.deepEqual(copy(h.app.state.config['dhcp-clients']), before, 'Quick actions cannot mutate the loaded configuration snapshot.');
  assert.equal(posts(h).length, 0, 'Neither quick action may POST.');
  assert.match(clientEntry(h).row.textContent, /草稿/);
  const saving = h.$('dhcp-clients-form').emit('submit');
  assert.equal(posts(h).length, 1, '保存 sends the direct POST immediately, without a pre-save dialog.');
  await saving;
  assert.equal(h.app.state.dialogOpen, false);
  assert.deepEqual(posts(h).map(request => request.action), ['dhcp']);
  assert.deepEqual(copy(posts(h)[0].body), draft, 'The only submitted body is the complete validated DHCP draft.');
  assert.equal(posts(h)[0].headers['X-CSRF-Token'], 'initial-test-csrf');
  assertNoApplyUI(h);
  assert.deepEqual(copy(h.app.collectDhcpClients()), CLIENT_DHCP,
    'The post-save GET replaces the draft with returned device data, not invented persistence.');
  assert.equal(h.app.state.dirty.has('dhcp-clients'), false);
  assert.equal(clientEntry(h).staticButton.disabled, false);
  assert.equal(clientEntry(h).blacklistButton.disabled, false);
});

test('DHCP client static removal is cancelable, requires confirmation and changes only the exact reservation in the draft', async () => {
  const h = harness({ demo: false, fetchImpl: clientFetch });
  await load(h, 'dhcp-clients');
  const original = copy(h.app.collectDhcpClients());
  const cancelled = clientEntry(h, '192.168.8.20').staticButton.emit('click');
  assert(h.app.state.dialogOpen);
  assert.match(h.$('dialog-description').textContent, /只修改当前表单输入.*不会立即发送设备请求/);
  assert.deepEqual(copy(h.app.collectDhcpClients()), original);
  h.app.finishDialog(false);
  await cancelled;
  assert.deepEqual(copy(h.app.collectDhcpClients()), original);
  assert.equal(h.app.state.dirty.has('dhcp-clients'), false);
  assert.equal(posts(h).length, 0);
  await confirm(h, clientEntry(h, '192.168.8.20').staticButton.emit('click'));
  const removed = copy(h.app.collectDhcpClients());
  assert.deepEqual(removed, { ...original, leases: original.leases.filter(lease => lease.id !== 'nas') });
  assert.deepEqual(copy(h.app.state.config['dhcp-clients']), original);
  assert(h.app.state.dirty.has('dhcp-clients'));
  assert.equal(posts(h).length, 0);
  // Undoing an unsubmitted removal must restore the original ID/name/DNS,
  // rather than replace it with a lossy synthetic reservation.
  await clientEntry(h, '192.168.8.20').staticButton.emit('click');
  const restored = copy(h.app.collectDhcpClients());
  assert.deepEqual(restored.leases.find(lease => lease.id === 'nas'), original.leases[0]);
  assert.equal(restored.leases.length, original.leases.length);
  assert.equal(posts(h).length, 0);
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

test('DHCP client reactivation preserves reservation identity/DNS and reenables disabled IPv4 blacklist entries without duplication', async () => {
  const dhcp = copy(CLIENT_DHCP);
  const reservation = { id: 'disabled_client', name: 'Existing-Name', mac: '02:11:22:33:44:55',
    ip: '192.168.8.21', disabled: true, dns: ['8.8.8.8', '2001:4860:4860::8844'] };
  dhcp.leases.push(reservation);
  dhcp.blacklist.ipv4.push({ mac: reservation.mac.toLowerCase(), disabled: true });
  const h = harness({ demo: false, fetchImpl: (action, options) =>
    action === 'dhcp' && options.method === 'GET' ? jsonResponse(copy(dhcp)) : clientFetch(action, options) });
  await load(h, 'dhcp-clients');
  await clientEntry(h).staticButton.emit('click');
  await clientEntry(h).blacklistButton.emit('click');
  const draft = copy(h.app.collectDhcpClients());
  assert.equal(draft.leases.length, dhcp.leases.length);
  assert.deepEqual(draft.leases.at(-1), { ...reservation, disabled: false });
  assert.deepEqual(draft.blacklist.ipv4, [...dhcp.blacklist.ipv4.slice(0, -1),
    { ...dhcp.blacklist.ipv4.at(-1), disabled: false }]);
  assert.deepEqual(draft.servers, dhcp.servers);
  assert.deepEqual(draft.blacklist.ipv6, dhcp.blacklist.ipv6);
  assert.equal(clientEntry(h).blacklistButton.disabled, false);
  assert.equal(clientEntry(h).blacklistButton.textContent, '移除黑名单');
  const snapshot = copy(draft);
  const removing = clientEntry(h).blacklistButton.emit('click');
  await confirm(h, removing);
  const afterRemoval = copy(h.app.collectDhcpClients());
  assert.equal(afterRemoval.blacklist.ipv4.some(rule => rule.mac === reservation.mac), false,
    'The effective rule can be removed only through the confirmed draft operation.');
  assert.deepEqual(afterRemoval.servers, snapshot.servers);
  assert.deepEqual(afterRemoval.leases, snapshot.leases);
  assert.equal(posts(h).length, 0);
});

test('DHCP client quick-static guards reject duplicate MAC/IP, invalid address or nonunicast MAC without dirtying the draft', async () => {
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
  h.app.state.dhcpClientDraft = { ...copy(original), leases: Array.from({ length: 64 }, (_, index) => ({
    id: 'full_' + index, name: 'Host-' + index, mac: mac(index), ip: '192.168.8.' + (index + 100),
    disabled: false, dns: [] })) };
  h.app.renderDhcpClients(h.app.state.status);
  assert.equal(clientEntry(h).staticButton.disabled, true);
  assert.equal(clientEntry(h).blacklistButton.disabled, false, 'A full reservation table cannot also block a free blacklist slot.');
  const fullLeases = copy(h.app.collectDhcpClients());
  await h.app.changeDhcpClient(clientEntry(h), 'add-static');
  assert.deepEqual(copy(h.app.collectDhcpClients()), fullLeases);
  assert.match(h.$('notice-text').textContent, /64 条/);
  h.app.state.dhcpClientDraft = { ...copy(original), blacklist: { ...copy(original.blacklist),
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

test('DHCP client status refresh preserves drafts and a failed read disables actions without replacing real data with demos', async () => {
  let failStatus = false;
  let refreshed = copy(CLIENT_STATUS);
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (action === 'status') {
      if (failStatus) throw new Error('fixture telemetry unavailable');
      return jsonResponse(copy(refreshed));
    }
    return clientFetch(action, options);
  } });
  await load(h, 'dhcp-clients');
  await clientEntry(h).staticButton.emit('click');
  const draft = copy(h.app.collectDhcpClients());
  refreshed.clients[0].expires = 1800001800;
  await h.app.refreshStatus();
  assert.deepEqual(copy(h.app.collectDhcpClients()), draft);
  assert.equal(clientEntry(h).row.children[4].textContent, '30 分 0 秒');
  assert.equal(clientEntry(h).row.children[0].textContent, '动态', 'A draft cannot relabel device-returned allocation status.');
  assert.match(clientEntry(h).row.textContent, /草稿/);
  assert(h.app.state.dirty.has('dhcp-clients'));
  const lastGood = copy(h.app.state.status);
  failStatus = true;
  await h.app.refreshStatus();
  assert.deepEqual(copy(h.app.state.status), lastGood);
  assert.deepEqual(copy(h.app.collectDhcpClients()), draft);
  assert(h.app.state.statusError);
  assert.equal(clientEntry(h).staticButton.disabled, true);
  assert.equal(clientEntry(h).blacklistButton.disabled, true);
  await h.app.changeDhcpClient(clientEntry(h), 'blacklist');
  assert.deepEqual(copy(h.app.collectDhcpClients()), draft);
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
    assert.equal(h.app.state.dhcpClientDraft, null);
    assert.equal(h.$('dhcp-clients-form').querySelector('button[type="submit"]').disabled, true);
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
  assert.equal(h.app.state.dhcpClientRows[0].row.children[1].textContent, clients[0].name);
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
      assert.equal(h.app.state.dhcpClientDraft, null);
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
    assert.equal(h.app.state.dhcpClientDraft, null);
    assert.equal(h.app.state.status, null);
    assert.equal(h.app.hasDemoStore(), false);
    assert.equal(posts(h).length, 0);
    if (transition === 'navigation') assert.equal(h.app.state.view, 'network');
    else assert.equal(h.app.state.session.authenticated, false);
  }
});

test('uncertain DHCP client apply sends no retry and never submits the draft on online or visibility events', async () => {
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (options.method === 'POST') throw new Error('fixture lost apply response');
    return clientFetch(action, options);
  } });
  await load(h, 'dhcp-clients');
  await clientEntry(h).blacklistButton.emit('click');
  assert.equal(posts(h).length, 0);
  await h.app.saveConfiguration(event(), 'dhcp-clients');
  await h.window.emit('online');
  await h.document.emit('visibilitychange');
  await settle();
  assert.deepEqual(posts(h).map(request => request.action), ['dhcp']);
  assert.equal(h.requests.some(request => ['apply.confirm', 'apply.revert'].includes(request.action)), false);
  assert.match(h.$('notice-text').textContent, /不会自动重试|不会自动重发/);
  assert.equal(h.app.hasDemoStore(), false);
});

test('demo DHCP client quick edits remain draft-only until direct save, then update page memory without pending UI', async () => {
  const h = harness();
  await load(h, 'dhcp-clients');
  const original = copy(await h.app.api('dhcp'));
  const entry = h.app.state.dhcpClientRows.find(entry => entry.client.status === 'dynamic');
  assert(entry, 'Demo client samples need a dynamic lease for the local-only flow.');
  const ip = entry.client.ip;
  await entry.staticButton.emit('click');
  await clientEntry(h, ip).blacklistButton.emit('click');
  assert.deepEqual(copy(await h.app.api('dhcp')), original, 'Quick buttons only update a draft, even in demo.');
  assert.match(h.$('notice-text').textContent, /本页演示草稿.*未操作真实设备/);
  const draft = copy(h.app.collectDhcpClients());
  await h.app.saveConfiguration(event(), 'dhcp-clients');
  assert.equal(h.app.state.dialogOpen, false);
  assertNoApplyUI(h);
  const saved = copy(await h.app.api('dhcp'));
  const normalized = copy(saved);
  for (const expected of draft.leases) {
    const actual = normalized.leases.find(lease => lease.mac === expected.mac && lease.ip === expected.ip);
    assert(actual, `Saved demo lease is missing ${expected.mac}/${expected.ip}.`);
    if (!expected.id) {
      assert(actual.id, 'A newly created demo lease must receive a stable generated ID.');
      actual.id = '';
    }
  }
  assert.deepEqual(normalized, draft,
    'Demo persistence may assign a device-side ID only to a newly created reservation.');
  assert.notDeepEqual(copy(await h.app.api('dhcp')), original);
  assert.equal(h.requests.length, 0);
});

test('DHCP server instances render as horizontal tabs with one active panel per instance', async () => {
  const second = { ...copy(DEVICE.dhcp.servers[0]), id: 'lan2_server', interface: 'r3g_lan2',
    ipaddr: '192.168.9.1', gateway: '192.168.9.1', dns: ['192.168.9.1'] };
  const h = harness({ demo: false, fetchImpl: (action, options) => {
    if (options.method === 'POST') return jsonResponse({ applied: true });
    if (action === 'dhcp') return jsonResponse({ ...copy(DEVICE.dhcp), servers: [...copy(DEVICE.dhcp.servers), second] });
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
  assert.deepEqual(copy(route.interface.options.map(option => option.value)), ['wan', 'lan']);
  assert.equal(h.app.collectRoutes().routes[0].interface, 'lan');
});

test('separate DHCP static page reads and directly saves through dhcp without a pending window', async () => {
  const h = harness({ demo: false, fetchImpl: defaultDeviceFetch });
  await h.app.navigate('dhcp-static');
  assert.equal(h.app.state.view, 'dhcp-static');
  assert.equal(h.$('dhcp-static-form').getAttribute('data-config'), 'dhcp');
  assert.equal(h.requests.find(request => request.method !== 'POST')?.action, 'dhcp');
  const before = h.app.collectDhcpStatic();
  assert.deepEqual(copy(before.servers), DEVICE.dhcp.servers,
    'Static lease page must retain DHCP server instances in the full payload.');
  assert.deepEqual(copy(before.blacklist), DEVICE.dhcp.blacklist,
    'Static lease page must retain blacklist families in the full payload.');
  await h.$('add-lease').emit('click');
  const row = h.app.state.leaseRows.at(-1);
  row.name.value = 'Test-NAS';
  row.mac.value = '02:11:22:33:44:55';
  row.ip.value = '192.168.8.21';
  await h.app.saveConfiguration(event(), 'dhcp-static');
  assert.equal(h.app.state.dialogOpen, false);
  assert.equal(posts(h).length, 1);
  assert.equal(posts(h)[0].action, 'dhcp', 'Static lease edits must keep using the dhcp POST action.');
  assertNoApplyUI(h);
});

test('separate DHCP blacklist tabs immediately save only the selected rule status and preserve DHCP siblings', async () => {
  let dhcp = copy(DEVICE.dhcp);
  const h = harness({ demo: false, fetchImpl: (action, options) => {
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
    assert.equal(rule.enabled.tagName, 'button');
    assert.equal(rule.enabled.type, 'button');
    assert(rule.enabled.classList.contains('table-status-toggle'));
    assert.equal(rule.enabled.textContent, enabled ? '启用' : '停用');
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
  assertNoApplyUI(h);
  assert.equal(h.requests.some(request => ['apply.confirm', 'apply.revert'].includes(request.action)), false);
  assert.equal(h.$('dhcp-blacklist-form').querySelector('button[type="submit"]').textContent, '保存');
  assert.equal(h.app.state.blacklistRows.ipv4[0].enabled.textContent, '停用');
  assert.equal(h.app.state.blacklistRows.ipv6[0].enabled.textContent, '启用');
  assert.deepEqual(copy(posts(h)[0].body.servers), DEVICE.dhcp.servers);
  assert.deepEqual(copy(posts(h)[0].body.leases), DEVICE.dhcp.leases);
  assert.deepEqual(copy(posts(h)[0].body.blacklist.ipv4),
    [{ mac: '02:11:22:33:44:62', disabled: true }],
    'A disabled rule remains in the full payload instead of being deleted.');
  assert.deepEqual(copy(posts(h)[1].body.blacklist.ipv6),
    [{ mac: '02:11:22:33:44:63', disabled: false }]);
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
    ['dhcp-blacklist-ipv4-panel', ['状态', '客户端 MAC 地址', '设备名称', '操作']],
    ['dhcp-blacklist-ipv6-panel', ['状态', '客户端 MAC 地址', '设备名称', '操作']]
  ]) assert.deepEqual(h.$(id).querySelectorAll('thead th').map(node => node.textContent), labels);
  const known = h.app.state.blacklistRows.ipv4.find(row => row.mac.value === '02:11:22:33:44:55');
  const unknown = h.app.state.blacklistRows.ipv4.find(row => row.mac.value === '02:11:22:33:44:62');
  assert(known && unknown);
  assert.equal(known.row.children.length, 4);
  assert.equal(known.row.children[1].children[0], known.mac, 'The editable MAC occupies the second real cell.');
  assert.equal(known.row.children[2], known.name, 'The derived device name occupies the third real cell.');
  assert.equal(known.row.children[2].textContent, 'Dynamic-Client');
  assert.equal(unknown.row.children[2].textContent, '—', 'Unknown MACs must have a safe derived-name fallback.');
  known.mac.value = '02:11:22:33:44:57';
  await known.mac.emit('input');
  assert.equal(known.row.children[2].textContent, 'Unknown-Interface',
    'Changing an editable MAC updates only the derived display name.');
  const payload = h.app.collectDhcpBlacklist();
  assert.deepEqual(copy(payload.servers), CLIENT_DHCP.servers);
  assert.deepEqual(copy(payload.leases), CLIENT_DHCP.leases);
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
    assert.equal(row.children[0].colSpan, 4);
  }
  assert.equal(posts(h).length, 0);
});

test('DHCP client blacklist quick action toggles the effective draft rule, confirms removal, and preserves full DHCP payload', async () => {
  const h = harness({ demo: false, fetchImpl: clientToggleFetch });
  await h.app.navigate('dhcp-clients');
  const active = clientEntry(h, '192.168.8.21');
  const disabled = clientEntry(h, '192.168.8.23');
  assert.equal(active.blacklistButton.textContent, '移除黑名单');
  assert.equal(active.blacklistButton.getAttribute('data-dhcp-client-action'), 'remove-blacklist');
  assert.equal(disabled.blacklistButton.textContent, '加入黑名单',
    'A disabled rule is not effective and must be offered as an add/re-enable action.');
  assert.equal(disabled.blacklistButton.getAttribute('data-dhcp-client-action'), 'blacklist');
  const before = copy(h.app.collectDhcpClients());

  const cancelled = active.blacklistButton.emit('click');
  assert(h.app.state.dialogOpen, 'Removing an effective blacklist rule requires confirmation.');
  assert.match(h.$('dialog-title').textContent, /删除|移除/);
  assert.match(h.$('dialog-description').textContent, /只修改当前表单输入.*不会立即发送设备请求/);
  assert.deepEqual(copy(h.app.collectDhcpClients()), before);
  assert.equal(posts(h).length, 0);
  h.app.finishDialog(false);
  await cancelled;
  assert.deepEqual(copy(h.app.collectDhcpClients()), before);
  assert.equal(h.app.state.dirty.has('dhcp-clients'), false);

  const removing = clientEntry(h, '192.168.8.21').blacklistButton.emit('click');
  await confirm(h, removing);
  let draft = copy(h.app.collectDhcpClients());
  assert(!draft.blacklist.ipv4.some(rule => rule.mac === '02:11:22:33:44:55' && !rule.disabled),
    'Confirmed removal must make the draft rule ineffective.');
  assert.equal(draft.blacklist.ipv4.some(rule => rule.mac === '02:11:22:33:44:55'), false,
    'The quick remove may drop only the selected IPv4 rule; it must not rewrite other rules.');
  assert(h.app.state.dirty.has('dhcp-clients'));
  assert.equal(posts(h).length, 0, 'Removal confirmation changes only the draft.');
  assert.equal(clientEntry(h, '192.168.8.21').blacklistButton.textContent, '加入黑名单');

  await clientEntry(h, '192.168.8.23').blacklistButton.emit('click');
  draft = copy(h.app.collectDhcpClients());
  assert.deepEqual(draft.blacklist.ipv4.find(rule => rule.mac === '02:11:22:33:44:57'),
    { mac: '02:11:22:33:44:57', disabled: false },
    'Adding a disabled existing rule reenables it without duplicating the MAC.');
  assert.deepEqual(draft.servers, before.servers);
  assert.deepEqual(draft.leases, before.leases);
  assert.deepEqual(draft.blacklist.ipv6, before.blacklist.ipv6);
  assert.equal(posts(h).length, 0);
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
    ? jsonResponse({ authenticated: true, csrf: 'rotated-test-csrf', timeout: 1800 }) : defaultDeviceFetch(action, options) });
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
      assert.match(h.$('reboot-result').textContent, /可能已开始重启/);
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
