// SPDX-License-Identifier: GPL-2.0-only
// Execute the actual app closure against a small DOM/event boundary. No browser,
// CGI, real HTTP or app timers are started; layout is not simulated or asserted.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const html = fs.readFileSync(new URL('../package/r3g-ui/files/www/index.html', import.meta.url), 'utf8');
const source = fs.readFileSync(new URL('../package/r3g-ui/files/www/assets/app.js', import.meta.url), 'utf8');
const copy = value => JSON.parse(JSON.stringify(value));
const event = () => ({ preventDefault() {} });
const turn = () => new Promise(resolve => setImmediate(resolve));
const deferred = () => {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
};
const reply = (data, status = 200) => ({ ok: status < 400, status, text: async () => JSON.stringify({ ok: status < 400, ...(status < 400 ? { data } : { error: data }) }) });

class Node {
  constructor(tagName, document) {
    Object.assign(this, { tagName, ownerDocument: document, parentNode: null, children: [], attributes: new Map(), dataset: {},
      listeners: new Map(), className: '', id: '', _text: '', _value: null, disabled: false, checked: false, hidden: false, open: false });
    this.classList = {
      contains: name => this.className.split(/\s+/).includes(name),
      add: (...names) => { this.className = [...new Set([...this.className.split(/\s+/).filter(Boolean), ...names])].join(' '); },
      remove: (...names) => { this.className = this.className.split(/\s+/).filter(name => !names.includes(name)).join(' '); },
      toggle: (name, force) => {
        const enable = force === undefined ? !this.classList.contains(name) : force;
        this.classList[enable ? 'add' : 'remove'](name);
        return enable;
      }
    };
  }
  get textContent() { return this._text + this.children.map(child => child.textContent).join(''); }
  set textContent(value) { this.replaceChildren(); this._text = String(value); }
  get options() { return this.children.filter(child => child.tagName === 'option'); }
  get value() { return this._value ?? (this.tagName === 'select' ? this.options[0]?.value || '' : this.tagName === 'option' ? this.textContent : ''); }
  set value(value) { this._value = String(value); }
  append(...children) {
    for (const child of children) {
      if (child.parentNode) child.remove();
      child.parentNode = this;
      this.children.push(child);
    }
  }
  insertBefore(child, reference) {
    if (child.parentNode) child.remove();
    const index = reference ? this.children.indexOf(reference) : -1;
    child.parentNode = this;
    if (index < 0) this.children.push(child);
    else this.children.splice(index, 0, child);
  }
  replaceChildren(...children) {
    this.children.forEach(child => { child.parentNode = null; });
    this.children = []; this._text = ''; this.append(...children);
  }
  remove() {
    if (this.parentNode) this.parentNode.children = this.parentNode.children.filter(child => child !== this);
    this.parentNode = null;
  }
  setAttribute(name, value) {
    name = String(name).toLowerCase();
    value = String(value); this.attributes.set(name, value);
    if (name.startsWith('data-')) this.dataset[name.slice(5).replace(/-([a-z])/g, (_, letter) => letter.toUpperCase())] = value;
    else if (['hidden', 'disabled', 'checked', 'required', 'open'].includes(name)) this[name] = true;
    else if (name === 'class') this.className = value;
    else if (['id', 'type', 'value'].includes(name)) this[name] = value;
    else if (name === 'tabindex') this.tabIndex = Number(value);
  }
  getAttribute(name) {
    name = String(name).toLowerCase();
    if (name.startsWith('data-')) return this.dataset[name.slice(5).replace(/-([a-z])/g, (_, letter) => letter.toUpperCase())] ?? null;
    if (name === 'class') return this.className || (this.attributes.has(name) ? '' : null);
    if (['id', 'type'].includes(name)) return this[name] || (this.attributes.has(name) ? '' : null);
    return this.attributes.get(name) ?? null;
  }
  hasAttribute(name) { return this.getAttribute(name) !== null; }
  removeAttribute(name) {
    name = String(name).toLowerCase();
    this.attributes.delete(name);
    if (name.startsWith('data-')) delete this.dataset[name.slice(5).replace(/-([a-z])/g, (_, letter) => letter.toUpperCase())];
    else if (['hidden', 'disabled', 'checked', 'required', 'open'].includes(name)) this[name] = false;
    else if (name === 'class') this.className = '';
    else if (['id', 'type'].includes(name)) this[name] = '';
  }
  matches(selector) {
    const parts = selector.trim().split(/\s+/);
    if (parts.length > 1) {
      if (!this.matches(parts.at(-1))) return false;
      let ancestor = this.parentNode;
      for (let i = parts.length - 2; i >= 0; i--) {
        while (ancestor && !ancestor.matches(parts[i])) ancestor = ancestor.parentNode;
        if (!ancestor) return false;
        ancestor = ancestor.parentNode;
      }
      return true;
    }
    const match = /^(?:([\w-]+))?(?:\.([\w-]+))?(?:\[([\w-]+)(?:=["']?([^\]"']*)["']?)?\])?$/.exec(selector.trim());
    assert(match, 'Unsupported test DOM selector: ' + selector);
    return (!match[1] || this.tagName === match[1]) && (!match[2] || this.classList.contains(match[2])) &&
      (!match[3] || (match[4] === undefined ? this.getAttribute(match[3]) !== null : this.getAttribute(match[3]) === match[4]));
  }
  querySelectorAll(selector) {
    const found = [], choices = selector.split(',');
    const visit = node => node.children.forEach(child => {
      if (child.tagName !== '#text' && choices.some(choice => child.matches(choice))) found.push(child);
      visit(child);
    });
    visit(this); return found;
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  focus() { if (!this.disabled) this.ownerDocument.activeElement = this; }
  addEventListener(name, fn, options = {}) {
    if (!this.listeners.has(name)) this.listeners.set(name, []);
    this.listeners.get(name).push({ fn, once: options.once });
  }
  removeEventListener(name, fn) { this.listeners.set(name, (this.listeners.get(name) || []).filter(entry => entry.fn !== fn)); }
  async emit(type, props = {}) {
    const dispatched = { type, target: this, bubbles: true, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, ...props };
    if (type === 'click' && this.disabled) return dispatched;
    const work = [];
    let node = this;
    while (node) {
      dispatched.currentTarget = node;
      for (const listener of [...node.listeners.get(type) || []]) {
        if (listener.once) node.removeEventListener(type, listener.fn);
        work.push(listener.fn(dispatched));
      }
      node = dispatched.bubbles ? node.parentNode : null;
    }
    await Promise.all(work); return dispatched;
  }
}

function documentOf(source) {
  const document = new Node('#document');
  document.ownerDocument = document; document.hidden = false;
  document.createElement = name => new Node(name, document);
  document.createElementNS = (_, name) => document.createElement(name);
  document.createTextNode = value => { const node = document.createElement('#text'); node.textContent = value; return node; };
  document.getElementById = id => document.querySelectorAll('[id]').find(node => node.id === id) || null;
  const stack = [document], voids = new Set(['meta', 'link', 'input', 'br', 'hr', 'img']);
  for (const [token] of source.matchAll(/<!--[\s\S]*?-->|<![^>]*>|<\/?[^>]+>|[^<]+/g)) {
    if (token.startsWith('<!')) continue;
    if (token.startsWith('</')) { stack.pop(); continue; }
    if (!token.startsWith('<')) { stack.at(-1).append(document.createTextNode(token)); continue; }
    const [, name, attrs] = /^<([\w-]+)([\s\S]*?)>$/.exec(token);
    const node = document.createElement(name);
    for (const attr of attrs.matchAll(/([^\s=/'">]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s'"=<>`]+)))?/g)) {
      node.setAttribute(attr[1], attr[2] ?? attr[3] ?? attr[4] ?? '');
    }
    stack.at(-1).append(node);
    if (name === 'body') document.body = node;
    if (!voids.has(name)) stack.push(node);
  }
  return document;
}

function harness({ demo = false, fetchImpl, modal = false } = {}) {
  const document = documentOf(html), calls = [], timers = new Map(), confirmations = [];
  let now = 1800000000000, serial = 0;
  class Clock extends Date { constructor(...args) { super(...(args.length ? args : [now])); } static now() { return now; } }
  const window = new Node('#window', document);
  Object.assign(window, { location: { search: demo ? '?demo=1' : '', protocol: 'https:', hostname: '192.168.8.1' },
    setTimeout: (fn, delay) => { const id = ++serial; timers.set(id, { fn, delay }); return id; },
    clearTimeout: id => timers.delete(id),
    confirm: message => { confirmations.push(message); return true; }
  });
  if (modal) {
    const dialog = document.getElementById('action-dialog');
    dialog.showModal = () => { dialog.open = true; };
    dialog.close = () => { dialog.open = false; };
  }
  const context = vm.createContext({ document, window, navigator: { onLine: true }, Date: Clock,
    URL, URLSearchParams, TextEncoder, AbortController, performance: { now: () => now - 1800000000000 },
    fetch: async (url, options) => {
      const call = { action: new URL(url, 'https://router.invalid').searchParams.get('action'), method: options.method,
        body: options.body ? JSON.parse(options.body) : undefined, options };
      calls.push(call);
      assert(fetchImpl, 'Unexpected device fetch in a frontend test');
      return fetchImpl(call);
    }
  });
  const names = ['state', 'ApiError', 'bindEvents', 'api', 'bootstrap', 'showAuth', 'login', 'navigate', 'loadConfiguration',
    'renderNetwork', 'collectNetwork', 'renderIPv6', 'collectIPv6', 'renderRouteTables', 'renderWifi', 'collectWifi',
    'renderDhcpServers', 'collectDhcpServers', 'renderDhcpStatic', 'collectDhcpStatic',
    'renderDhcpBlacklist', 'collectDhcpBlacklist', 'renderStaticRoutes', 'collectRoutes', 'appendLease',
    'renderSystem', 'collectSystem', 'renderFirewall', 'renderStatus', 'formatLocalTime', 'validConfig', 'validAdminPassword',
    'syncWriteAccess', 'writeBlocked', 'saveConfiguration', 'savePassword',
    'reboot', 'demoData', 'finishDialog'];
  const startup = '  createCharts();\n  bindEvents();\n  void bootstrap();';
  assert(source.includes(startup), 'Update the test-only bootstrap boundary if startup changes');
  vm.runInContext(source.replace(startup, '  globalThis.frontend = { ' + names.join(', ') + ' };'), context, { timeout: 1000, filename: 'assets/app.js' });
  const f = context.frontend, $ = id => { const node = document.getElementById(id); assert(node, 'Missing DOM fixture #' + id); return node; };
  f.bindEvents();
  f.state.session = { authenticated: true, csrf: 'test-old-csrf', timeout: 900 };
  return { f, $, document, window, calls, confirmations, timers, advance: ms => { now += ms; } };
}

function ready(h, key) {
  const action = ({ 'static-routes': 'routes', 'dhcp-static': 'dhcp', 'dhcp-blacklist': 'dhcp' })[key] || key;
  const data = copy(h.f.demoData()[action]);
  if (action === 'dhcp') {
    data.leases = data.leases.map(lease => ({ disabled: false, dns: [], ...lease }));
    h.f.state.dhcpInterfaces = [['lan', 'LAN 1（lan）'], ['r3g_lan2', 'LAN 2（r3g_lan2）']];
  }
  h.f.state.view = key; h.f.state.config[key] = data; h.f.state.config[action] = data;
  if (key === 'dhcp') {
    h.f.state.dhcpInterfaces = [['lan', 'LAN 1（lan）'], ['r3g_lan2', 'LAN 2（r3g_lan2）']];
    h.f.renderDhcpServers(data);
  }
  else if (key === 'dhcp-static') h.f.renderDhcpStatic(data);
  else if (key === 'dhcp-blacklist') h.f.renderDhcpBlacklist(data);
  else if (key === 'static-routes') h.f.renderStaticRoutes(data);
  else if (key === 'routes') h.f.renderRouteTables(data);
  else if (key === 'ipv6') h.f.renderIPv6(data);
  else h.f['render' + key[0].toUpperCase() + key.slice(1)](data);
  h.f.state.ready.add(key); h.f.syncWriteAccess();
  return data;
}
const pending = (extra = {}) => ({ pending: true, token: 'test-token-a', seconds: 90, lan_ip: '192.168.8.1', activated: true, phase: 'active', ...extra });

function assertNoApplyUI(h) {
  for (const id of ['apply-banner', 'confirm-apply', 'revert-apply', 'apply-seconds'])
    assert.equal(h.document.getElementById(id), null, `Direct-save UI must not deploy #${id}.`);
  for (const field of ['pending', 'pendingUnknown', 'pendingToken', 'pendingTimer'])
    assert.equal(Object.hasOwn(h.f.state, field), false, `Direct saves must not create ${field} metadata.`);
  assert.equal(h.calls.some(call => call.action.startsWith('apply.')), false,
    'Direct-save frontend must never poll, confirm or revert device transactions.');
}

test('minimal DOM attribute presence distinguishes empty values, absence and removal', () => {
  const document = documentOf('<div></div>'), node = document.createElement('input');
  for (const name of ['class', 'id', 'type', 'data-ntp-bound', 'aria-current']) {
    assert.equal(node.hasAttribute(name), false, name);
    assert.equal(node.getAttribute(name), null, name);
    node.setAttribute(name.toUpperCase(), '');
    assert.equal(node.hasAttribute(name), true, 'An empty content attribute is still present: ' + name);
    assert.equal(node.getAttribute(name), '', name);
    node.removeAttribute(name.toUpperCase());
    assert.equal(node.hasAttribute(name), false, name);
    assert.equal(node.getAttribute(name), null, name);
  }
  node.setAttribute('data-ntp-bound', '1');
  assert.equal(node.dataset.ntpBound, '1');
  node.removeAttribute('data-ntp-bound');
  assert.equal(Object.hasOwn(node.dataset, 'ntpBound'), false);
  node.setAttribute('disabled', '');
  assert.equal(node.disabled, true);
  node.removeAttribute('disabled');
  assert.equal(node.disabled, false);
  node.setAttribute('value', 'original');
  node.value = 'edited';
  assert.equal(node.getAttribute('value'), 'original', 'The live input value is not its content attribute.');
});

test('direct-save frontend has no pending controls, countdown, transaction metadata or polling', () => {
  const h = harness();
  assertNoApplyUI(h);
  assert.equal(h.calls.length, 0);
});

test('a pre-existing legacy transaction error blocks later writes without exposing confirmation controls', async () => {
  for (const code of ['apply_pending', 'apply_recovering']) {
    const h = harness({ fetchImpl: () => reply({ code, message: 'Fixture pre-existing transaction.' }, 409) });
    ready(h, 'network');
    await h.f.saveConfiguration(event(), 'network');
    assert.equal(h.f.state.legacyPending, true);
    assert(h.f.writeBlocked());
    await h.f.saveConfiguration(event(), 'network');
    assert.equal(h.calls.length, 1, 'An old transaction error must not cause a write retry or status/confirm request.');
    assert.equal(h.calls[0].method, 'POST');
    assertNoApplyUI(h);
  }
});

test('legacy pending success envelopes are rejected rather than installed, confirmed or retried', async () => {
  for (const data of [pending(), pending({ foreign: true }), pending({ recovering: true, phase: 'restoring' })]) {
    const h = harness({ fetchImpl: () => reply(data) });
    ready(h, 'network');
    await h.f.saveConfiguration(event(), 'network');
    assert.equal(h.f.state.ready.has('network'), false);
    assert.equal(h.f.state.config.network, undefined);
    assert.doesNotMatch(h.$('notice').className, /notice-success/);
    await h.f.saveConfiguration(event(), 'network');
    assert.equal(h.calls.length, 1);
    assertNoApplyUI(h);
  }
});

test('configuration saves require a literal applied:true result and never manufacture a success', async () => {
  for (const data of [{}, { applied: false }, { applied: 'true' }, { applied: true, pending: true }]) {
    const h = harness({ fetchImpl: () => reply(data) });
    ready(h, 'system');
    await h.f.saveConfiguration(event(), 'system');
    assert.equal(h.f.state.ready.has('system'), false);
    assert.doesNotMatch(h.$('notice').className, /notice-success/);
    assert.equal(h.calls.length, 1, 'An unconfirmed save must not trigger a success refresh or write replay.');
    assertNoApplyUI(h);
  }
});

test('a second save click cannot duplicate an in-flight direct POST', async () => {
  const response = deferred();
  const h = harness({ fetchImpl: call => call.method === 'POST' ? response.promise : reply(copy(h.f.demoData().network)) });
  ready(h, 'network');
  const first = h.f.saveConfiguration(event(), 'network');
  await h.f.saveConfiguration(event(), 'network');
  assert.equal(h.calls.length, 1);
  assert.equal(h.f.state.writing, true);
  response.resolve(reply({ applied: true }));
  await first;
  assert.equal(h.calls.filter(call => call.method === 'POST').length, 1);
  assert.equal(h.f.state.writing, false);
  assertNoApplyUI(h);
});

test('a cancelled older login cannot erase or unlock a newer setup submission', async () => {
  const first = deferred(), second = deferred();
  const h = harness({ fetchImpl: () => h.calls.length === 1 ? first.promise : second.promise });
  h.f.showAuth({ authenticated: false, needs_password: false });
  h.$('auth-password').value = 'old-attempt';
  const older = h.f.login(event());
  h.f.showAuth({ authenticated: false, needs_password: true });
  h.$('auth-password').value = h.$('auth-confirm').value = '新的管理员密码';
  const newer = h.f.login(event());
  assert.equal(h.calls.length, 2, 'Session reset must release the old busy flag');
  first.reject(new Error('older request finished late'));
  await older;
  assert.equal(h.$('auth-password').value, '新的管理员密码');
  assert.equal(h.$('auth-confirm').value, '新的管理员密码');
  assert.equal(h.$('auth-submit').textContent, '正在设置…');
  assert.equal(h.$('auth-submit').disabled, true);
  assert.equal(h.f.state.authBusy, true);
  second.resolve(reply({ code: 'invalid_password', message: 'fixture rejection' }, 400));
  await newer;
  assert.equal(h.$('auth-password').value, '');
  assert.equal(h.f.state.authBusy, false);
});

test('out-of-order configuration responses never overwrite the newly selected view', async () => {
  const network = deferred();
  const h = harness({ fetchImpl: call => call.action === 'network' ? network.promise
    : reply(call.action === 'vlan' ? copy(h.f.demoData().vlan) : copy(h.f.demoData().dhcp)) });
  const older = h.f.navigate('network');
  const newer = h.f.navigate('dhcp');
  await newer;
  const data = copy(h.f.demoData().network); data.lan.ipaddr = '192.168.20.1';
  network.resolve(reply(data)); await older;
  assert.equal(h.f.state.view, 'dhcp');
  assert.equal(h.f.state.config.network, undefined);
  assert.equal(h.f.state.ready.has('network'), false);
  assert.equal(h.$('page-title').textContent, 'DHCP服务器');
  assert.equal(h.$('view-loading').hidden, true);
  assert.equal(h.f.state.ready.has('dhcp'), true);
});

test('password success installs rotated CSRF while preserving unsaved system inputs', async () => {
  const session = { authenticated: true, csrf: 'test-rotated-csrf', timeout: 900 };
  const h = harness({ fetchImpl: call => reply(call.action === 'password' ? session : {}) });
  ready(h, 'system');
  h.$('system-description').value = '未保存的备注'; h.f.state.dirty.add('system');
  h.$('password-current').value = 'old-admin-password';
  h.$('password-new').value = h.$('password-confirm').value = '四个汉字';
  await h.$('password-form').emit('submit');
  assert.equal(h.f.validAdminPassword('四个汉字'), true, 'Password policy is UTF-8 bytes, not character count');
  assert.equal(h.f.state.session.csrf, session.csrf);
  assert.equal(h.$('password-new').value, '');
  assert.equal(h.$('system-description').value, '未保存的备注');
  assert.equal(h.f.state.dirty.has('system'), true);
  await h.f.api('system', { method: 'POST', body: {} });
  assert.equal(h.calls[1].options.headers['X-CSRF-Token'], session.csrf);
  assert.match(h.$('notice-text').textContent, /会话凭据已更新/);
});

test('an incomplete password rotation response requires login instead of reusing old CSRF', async () => {
  const h = harness({ fetchImpl: () => reply({}) });
  h.$('password-current').value = 'old-admin-password';
  h.$('password-new').value = h.$('password-confirm').value = 'new-admin-password';
  await h.f.savePassword(event());
  assert.equal(h.f.state.session.authenticated, false);
  assert.equal(h.$('app-shell').hidden, true);
  assert.match(h.$('auth-message').textContent, /勿重复改密/);
  assert.equal(h.calls.length, 1);
});

test('network collection matches DNS limits and never clears hidden PPP credentials', async () => {
  const h = harness(); ready(h, 'network');
  h.$('wan-proto').value = 'pppoe'; h.$('wan-username').value = 'provider-user';
  h.$('wan-password-clear').checked = true; await h.$('wan-password-clear').emit('change');
  assert.equal(h.f.collectNetwork().wan.password_clear, true);
  h.$('wan-proto').value = 'dhcp'; await h.$('wan-proto').emit('change');
  assert.equal(h.$('wan-password-clear').disabled, true);
  assert.equal(h.f.collectNetwork().wan.password_clear, false);
  for (const dns of ['1.1.1.1,1.1.1.1', '1.1.1.1,8.8.8.8,9.9.9.9,223.5.5.5']) {
    h.$('wan-dns').value = dns;
    assert.throws(() => h.f.collectNetwork(), /最多 3 个/);
  }
  h.$('wan-dns').value = '1.1.1.1,2001:db8::1';
  assert.equal(h.f.collectNetwork().wan.dns.length, 2);
  h.$('lan-netmask').value = '255.255.255.254';
  assert.throws(() => h.f.collectNetwork(), /\/30/);
  assert.equal(h.$('network-lan').hidden, false, 'Validation should expose the field on its tab');
});

test('DHCP lease limits, duration, and hostname validation match the CGI contract', async () => {
  const h = harness(); ready(h, 'dhcp');
  const serverLease = h.f.state.dhcpServerRows[0].leasetime;
  for (const duration of ['infinite', '30s', '1w', '31d', '0h', '43201m']) {
    serverLease.value = duration;
    assert.throws(() => h.f.collectDhcpServers(), /30 天/);
  }
  for (const duration of ['30m', '720h', '30d', '43200m']) {
    serverLease.value = duration;
    assert.equal(h.f.collectDhcpServers().servers[0].leasetime, duration);
  }
  ready(h, 'dhcp-static');
  h.f.state.leaseRows[0].name.value = '中文名称';
  assert.throws(() => h.f.collectDhcpStatic(), /英文字母/);
  h.f.state.leaseRows[0].name.value = 'NAS-1';
  while (h.f.state.leaseRows.length < 64) h.f.appendLease();
  await h.$('add-lease').emit('click');
  assert.equal(h.f.state.leaseRows.length, 64);
  assert.match(h.$('notice-text').textContent, /64 条/);
  assert.equal(h.calls.length, 0);
});

test('Wi-Fi payloads omit read-only fields, enforce open-network acknowledgement and key bytes', async () => {
  const h = harness(); ready(h, 'wifi');
  let payload = h.f.collectWifi();
  assert.deepEqual(Object.keys(payload.radios[0]).sort(), ['channel', 'country', 'disabled', 'id', 'interfaces']);
  assert.deepEqual(Object.keys(payload.radios[0].interfaces[0]).sort(),
    ['disabled', 'encryption', 'id', 'key', 'macfilter', 'maclist', 'ssid']);
  const wifiResponse = copy(h.f.demoData().wifi);
  assert.equal(h.f.validConfig('wifi', wifiResponse), true);
  delete wifiResponse.radios[0].interfaces[0].removable;
  assert.equal(h.f.validConfig('wifi', wifiResponse), false,
    'Wi-Fi GET must report whether each AP can be removed before enabling removal actions.');
  const iface = h.f.state.wifiRows[0].interfaces[0];
  iface.key.value = 'bad\npassword';
  assert.throws(() => h.f.collectWifi(), /无线密码/);
  iface.encryption.value = 'none'; await iface.encryption.emit('change');
  assert.equal(iface.key.value, ''); assert.equal(iface.key.disabled, true);
  assert.throws(() => h.f.collectWifi(), /开放无线网络/);
  iface.ack.checked = true;
  payload = h.f.collectWifi();
  assert.equal(payload.radios[0].interfaces[0].key, '');
  assert.equal(payload.radios[0].interfaces[0].encryption, 'none');
});

test('demo DHCP save/add and ordinary configuration saves are immediate local-only actions', async () => {
  for (const key of ['dhcp', 'dhcp-static', 'firewall', 'system']) {
    const h = harness({ demo: true }); ready(h, key);
    if (key === 'dhcp') h.f.state.dhcpServerRows[0].leasetime.value = '2h';
    if (key === 'dhcp-static') {
      await h.$('add-lease').emit('click');
      const lease = h.f.state.leaseRows.at(-1);
      lease.name.value = 'NAS-2'; lease.mac.value = '24:5E:BE:82:41:A2'; lease.ip.value = '192.168.8.12';
    }
    await h.$(key + '-form').emit('submit');
    assert.equal(h.$(key + '-form').querySelector('button[type="submit"]').textContent, '保存');
    assert.equal(h.$('action-dialog').open, false, 'Configuration saves do not open a pre-save dialog.');
    assert.match(h.$('notice-text').textContent, /演示配置.*本页内存.*未写入真实设备/);
    assert.doesNotMatch(h.$('notice-text').textContent, /成功写入设备/);
    assert.equal(h.confirmations.length, 0, 'Demo configuration saves do not use the old pre-save confirmation.');
    assert.equal(h.calls.length, 0, 'Demo must never contact a device');
    if (key === 'dhcp' || key === 'dhcp-static') {
      assertNoApplyUI(h);
      assert.equal(h.f.demoData().dhcp.leases.length, key === 'dhcp-static' ? 2 : 1);
      if (key === 'dhcp') assert.equal(h.f.demoData().dhcp.leasetime, '2h');
    }
  }
});

test('demo network/Wi-Fi saves never claim to control a real device and create no pending UI', async () => {
  for (const key of ['network', 'wifi']) {
    const h = harness({ demo: true }); ready(h, key);
    if (key === 'network') h.$('lan-ipaddr').value = '192.168.9.1';
    else h.f.state.wifiRows[0].interfaces[0].ssid.value = 'Demo-Changed';
    await h.$(key + '-form').emit('submit');
    assert.match(h.$('notice-text').textContent, /演示配置.*(?:真实设备未受影响|未写入真实设备)/);
    assertNoApplyUI(h);
    assert.equal(h.calls.length, 0);
  }
});

test('demo password, reboot and logout notices explicitly exclude real-device effects', async () => {
  const h = harness({ demo: true });
  h.$('password-current').value = 'old-demo-password';
  h.$('password-new').value = h.$('password-confirm').value = 'new-demo-password';
  await h.$('password-form').emit('submit');
  assert.match(h.$('notice-text').textContent, /已模拟更改.*未更改任何真实设备密码/);
  h.$('reboot-ack').checked = true;
  await h.$('reboot-form').emit('submit');
  assert.match(h.$('reboot-result').textContent, /已模拟重启.*未向真实设备发送重启命令/);
  assert.equal(h.$('header-state').textContent, '模拟重启');
  const loggedOut = harness({ demo: true });
  await loggedOut.$('logout-button').emit('click');
  assert.match(loggedOut.$('auth-message').textContent, /演示会话.*未操作真实设备/);
  assert.equal(h.calls.length + loggedOut.calls.length, 0);
});

test('unknown configuration write results never trigger another POST', async () => {
  const h = harness({ fetchImpl: call => call.method === 'POST'
    ? { ok: true, status: 200, text: async () => 'not-json' } : reply({ pending: false }) });
  ready(h, 'network');
  await h.f.saveConfiguration(event(), 'network');
  assert.equal(h.calls.filter(call => call.method === 'POST').length, 1);
  assert.equal(h.calls.filter(call => call.action === 'apply.status').length, 0);
  assert.match(h.$('notice-text').textContent, /不会自动重试/);
});

test('real DHCP writes commit immediately instead of creating a pending transaction', async () => {
  const h = harness({ fetchImpl: call => reply(call.method === 'POST' ? { applied: true } : copy(h.f.demoData()[call.action])) });
  ready(h, 'dhcp');
  await h.f.saveConfiguration(event(), 'dhcp');
  assertNoApplyUI(h);
  assert.doesNotMatch(h.$('notice-text').textContent, /演示/);
  assert.equal(h.calls.filter(call => call.method === 'POST').length, 1);
  assert.equal(h.calls.some(call => ['apply.confirm', 'apply.revert'].includes(call.action)), false);
});

test('tab keyboard navigation updates selection, panels, tab stops and focus together', async () => {
  const h = harness(); ready(h, 'network');
  await h.$('tab-wan').emit('keydown', { key: 'ArrowRight' });
  assert.equal(h.document.activeElement, h.$('tab-lan'));
  assert.equal(h.$('tab-lan').getAttribute('aria-selected'), 'true');
  assert.equal(h.$('tab-lan').tabIndex, 0);
  assert.equal(h.$('tab-wan').tabIndex, -1);
  assert.equal(h.$('network-lan').hidden, false);
  assert.equal(h.$('network-wan').hidden, true);
  await h.$('tab-lan').emit('keydown', { key: 'End' });
  assert.equal(h.document.activeElement, h.$('tab-lan'));
  await h.$('tab-lan').emit('keydown', { key: 'Home' });
  assert.equal(h.document.activeElement, h.$('tab-wan'));
  ready(h, 'ipv6');
  assert.equal(h.$('ipv6-form').getAttribute('data-config'), 'ipv6');
  assert.equal(h.f.collectIPv6().wan.enabled, true);
  assert.equal(h.f.collectIPv6().lan.enabled, true);
});

test('status formats Unix seconds and never labels boot-enabled firewall as running', () => {
  const h = harness();
  assert.equal(h.f.formatLocalTime(1800000000), new Date(1800000000000).toLocaleString('zh-CN', { hour12: false }));
  assert.equal(h.f.formatLocalTime(null), '—');
  assert.equal(h.f.formatLocalTime(1e100), '—');
  h.f.renderFirewall({ enabled: true });
  assert.match(h.$('firewall-enabled').textContent, /开机启用/);
  assert.match(h.$('firewall-enabled').textContent, /不代表当前运行状态/);
});

test('configuration save posts immediately and a later session reset ignores its completion', async () => {
  let complete;
  const response = new Promise(resolve => { complete = resolve; });
  const h = harness({ modal: true, fetchImpl: call => call.method === 'POST'
    ? response : reply(copy(h.f.demoData()[call.action])) });
  ready(h, 'network');
  h.$('lan-ipaddr').value = '192.168.9.1';
  const saving = h.f.saveConfiguration(event(), 'network');
  assert.equal(h.$('action-dialog').open, false, 'No pre-save confirmation is shown.');
  assert.equal(h.calls.filter(call => call.method === 'POST').length, 1, 'Save posts immediately.');
  h.f.showAuth({ authenticated: false, needs_password: false });
  h.$('auth-password').value = 'next-session-input';
  complete(reply(pending()));
  await saving; await turn();
  assert.equal(h.calls.filter(call => call.method === 'POST').length, 1);
  assert.equal(h.$('action-dialog').open, false);
  assert.equal(h.$('auth-password').value, 'next-session-input');
  assertNoApplyUI(h);
  assert.equal(h.f.state.legacyPending, false, 'A completion from the old session cannot block the new session.');
});
