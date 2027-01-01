// SPDX-License-Identifier: GPL-2.0-only
// Execute the actual app closure against a small DOM/event boundary. No browser,
// CGI, real HTTP or app timers are started; layout is not simulated or asserted.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const html = fs.readFileSync(new URL('../package/r3g-ui/files/www/index.html', import.meta.url), 'utf8');
const source = fs.readFileSync(new URL('../package/r3g-ui/files/www/assets/app.js', import.meta.url), 'utf8');
const adminScript = new vm.Script(fs.readFileSync(new URL('../package/r3g-ui/files/www/assets/admin-pages.js', import.meta.url), 'utf8'),
  { filename: 'assets/admin-pages.js' });
let frontendScript;
const copy = value => JSON.parse(JSON.stringify(value));
const event = () => ({ preventDefault() {} });
const turn = () => new Promise(resolve => setImmediate(resolve));
const deferred = () => {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
};
const reply = (data, status = 200) => ({ ok: status < 400, status, text: async () => JSON.stringify({ ok: status < 400, ...(status < 400 ? { data } : { error: data }) }) });
const upstream = (address, id) => ({ id, address, type: 'udp', port: '', group: '', saved_outlet: '',
  enabled: true, use_proxy: false, excluded: false, editable: true });
function saveDnsResponse(saved, body) {
  const next = { ...saved, ...copy(body) };
  if (Object.hasOwn(body, 'overrides')) next.overrides_status = 'managed-smartdns-include';
  if (body.upstreams) {
    next.upstreams = copy(saved.upstreams);
    for (const change of body.upstreams) {
      const index = next.upstreams.findIndex(row => row.id === change.id);
      if (change.remove) next.upstreams.splice(index, 1);
      else if (index >= 0) Object.assign(next.upstreams[index], change);
      else next.upstreams.push({ ...upstream(change.address, 'added_' + next.upstreams.length), ...change, id: 'added_' + next.upstreams.length });
    }
  }
  return next;
}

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
  prepend(child) { this.insertBefore(child, this.children[0]); }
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
  closest(selector) {
    for (let node = this; node; node = node.parentNode) if (node.matches(selector)) return node;
    return null;
  }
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
  blur() {
    if (this.ownerDocument.activeElement !== this) return;
    this.ownerDocument.activeElement = this.ownerDocument.body;
    void this.emit('blur', { bubbles: false });
  }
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
  // Traverse the live tree without parsing a selector on every ID lookup.
  // Do not cache nodes: row editors move, disappear and reuse generated IDs.
  const findId = (root, id) => {
    for (const child of root.children) {
      if (child.id === id) return child;
      const found = findId(child, id);
      if (found) return found;
    }
    return null;
  };
  document.getElementById = id => findId(document, id);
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

function harness({ demo = false, fetchImpl, modal = false, dns = false } = {}) {
  // The minimal parser needs explicit closing tags for inline SVG in the navigation.
  const document = documentOf(dns ? html.replace(/<(path|circle|rect)\b([^>]*?)\/>/g, '<$1$2></$1>') : html);
  const calls = [], timers = new Map(), confirmations = [];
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
    'renderDhcpServers', 'collectDhcpServers', 'renderDhcpStatic', 'collectDhcpStatic', 'renderDns',
    'renderDhcpBlacklist', 'collectDhcpBlacklist', 'renderStaticRoutes', 'collectRoutes', 'appendLease',
    'renderSystem', 'collectSystem', 'renderFirewall', 'renderStatus', 'formatLocalTime', 'validConfig', 'validAdminPassword',
    'syncWriteAccess', 'writeBlocked', 'saveConfiguration', 'savePassword', 'configSummary',
    'reboot', 'demoData', 'finishDialog'];
  const startup = '  createCharts();\n  bindEvents();\n  void bootstrap();';
  assert(source.includes(startup), 'Update the test-only bootstrap boundary if startup changes');
  frontendScript ||= new vm.Script(source.replace(startup, '  globalThis.frontend = { ' + names.join(', ') + ' };'), { filename: 'assets/app.js' });
  adminScript.runInContext(context, { timeout: 1000 });
  frontendScript.runInContext(context, { timeout: 1000 });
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
  await h.$('wan-proto').emit('change');
  h.$('wan-password-clear').checked = true; await h.$('wan-password-clear').emit('change');
  assert.equal(h.f.collectNetwork().wan.password_clear, true);
  h.$('wan-proto').value = 'dhcp'; await h.$('wan-proto').emit('change');
  assert.equal(h.$('wan-password-clear').disabled, true);
  assert.equal(h.f.collectNetwork().wan.password_clear, false);
  const primary = h.$('wan-dns');
  const dns = primary.closest('[data-dns-address-list]');
  const inputs = () => dns.querySelectorAll('input');
  primary.value = '1.1.1.1,8.8.8.8';
  assert.throws(() => h.f.collectNetwork(), /DNS/);
  primary.value = '1.1.1.1';
  if (inputs().length === 1) await dns.querySelector('[data-dns-add]').emit('click');
  const second = inputs()[1];
  second.value = '1.1.1.1';
  assert.throws(() => h.f.collectNetwork(), /DNS/);
  second.value = '2001:db8::1';
  for (const input of inputs().slice(2)) input.value = '';
  assert.deepEqual(copy(h.f.collectNetwork().wan.dns), ['1.1.1.1', '2001:db8::1']);
  h.$('wan-peerdns').checked = false;
  primary.value = second.value = '';
  assert.throws(() => h.f.collectNetwork(), /至少一个自定义 DNS/);
  primary.value = '1.1.1.1';
  h.$('lan-netmask').value = '255.255.255.254';
  assert.throws(() => h.f.collectNetwork(), /\/30/);
  assert.equal(h.$('network-lan').hidden, false, 'Validation should expose the field on its tab');
});

test('PPPoE picker changes only count on confirmation and the summary never displays credentials', async () => {
  const h = harness({ dns: true });
  ready(h, 'network');
  h.$('wan-proto').value = 'pppoe';
  await h.$('wan-proto').emit('change');
  h.$('wan-redial-enabled').checked = true;
  await h.$('wan-redial-enabled').emit('change');
  h.f.state.dirty.clear();
  const clock = h.$('wan-redial-time');
  clock.value = '04:30';
  assert.equal(h.$('wan-redial-picker').disabled, false);
  await h.$('wan-redial-picker').emit('click');
  assert.equal(h.$('wan-redial-options').hidden, false);
  h.$('wan-redial-hour').value = '07';
  await h.$('wan-redial-hour').emit('change');
  h.$('wan-redial-minute').value = '25';
  await h.$('wan-redial-minute').emit('input');
  assert.equal(h.f.state.dirty.has('network'), false);
  assert.equal(clock.value, '04:30');
  assert.equal(h.$('wan-redial-apply').disabled, false);
  await h.$('wan-redial-apply').emit('click');
  assert.equal(clock.value, '07:25');
  assert.equal(h.f.state.dirty.has('network'), true);
  const payload = { lan: {}, wan: { proto: 'pppoe', mtu: null, redial_enabled: true, redial_time: clock.value, password: 'dummy-example' } };
  const summary = h.f.configSummary('network', payload).join(' ');
  assert.match(summary, /MTU：自动（1492）.*定时重拨：每日 07:25.*更新宽带密码/);
  assert.doesNotMatch(summary, /dummy-example/);
  payload.wan.proto = 'dhcp';
  assert.doesNotMatch(h.f.configSummary('network', payload).join(' '), /重拨|密码|dummy-example/);
});

test('fixed53 uses per-row UDP/HTTPS choices without enabling retired service modes', async () => {
  const h = harness(); ready(h, 'dns');
  for (const id of ['dns-enabled', 'dns-mode']) {
    assert.equal(h.$(id).disabled, true);
    assert.equal(h.$(id).closest('.form-row').hidden, true);
  }
  for (const id of ['dns-primary', 'dns-secondary', 'dns-upstream-3', 'dns-upstream-4']) {
    assert.equal(h.$(id).disabled, false);
    const protocol = h.$(id + '-outlet');
    assert(protocol.options.some(option => option.value === 'udp'));
    assert(protocol.options.some(option => option.value === 'https'));
    assert.equal(protocol.getAttribute('aria-label'), '上游协议（非DNS提供者或WAN绑定）');
    assert.equal(protocol.options.some(option => ['wan', 'wan2'].includes(option.value)), false);
  }
  assert.match(h.$('dns-routing').textContent, /SmartDNS 固定 53.*未验证/);
  assert.equal(h.calls.length, 0);
});

test('DNS subscriptions save immediately while the list footer saves only custom domain edits', async () => {
  const lists = ['blacklist', 'whitelist'];
  let saved;
  const h = harness({ dns: true, modal: true, fetchImpl: ({ action, method, body }) => {
    assert.equal(action, 'dns');
    if (method === 'GET') return reply(copy(saved));
    assert.equal(method, 'POST');
    assert([...h.timers.values()].some(timer => timer.delay === 90000));
    saved = saveDnsResponse(saved, body);
    for (const list of lists) {
      const key = list + '_subscriptions';
      saved[key] = saved[key].map(row => ({ count: null, updated_at: null, ...row }));
      saved[list + '_urls'] = saved[key].filter(row => row.enabled).map(row => row.url);
    }
    return reply({ applied: true });
  } });
  const existing = { name: 'Keep', enabled: true, url: 'https://example.org/keep.txt' };
  saved = { ...copy(h.f.demoData().dns), upstream_source: 'configured', transport: 'udp',
    upstreams: [upstream('223.5.5.5', 'first'), upstream('1.1.1.1', 'second')], blacklist_domains: ['saved.example.com'],
    whitelist_subscriptions: [{ ...existing, count: 12, updated_at: 1800000000 }], whitelist_urls: [existing.url] };
  h.f.state.view = 'dns';
  await h.f.loadConfiguration('dns');
  assert(h.f.state.ready.has('dns'), h.$('notice-text').textContent);
  const primary = h.$('dns-primary');
  primary.value = '9.9.9.9';
  await primary.emit('input');
  await h.$('dns-tab-lists').emit('click');
  const domains = h.$('dns-blacklist-domains');
  domains.value = 'custom.example.com';
  await domains.emit('input');
  const posts = () => h.calls.filter(call => call.method === 'POST');
  const whitelistDraft = h.$('dns-whitelist-subscription-name');
  await h.$('dns-add-whitelist-subscription').emit('click');
  whitelistDraft.value = 'Unsaved whitelist';

  async function verifyWrite(number, domainsExpected) {
    await turn();
    assert.equal(posts().length, number, `Expected DNS POST #${number}: ${h.$('notice-text').textContent}`);
    const posted = posts().at(-1).body;
    const expectedKeys = number <= 4 ? ['blacklist_subscriptions'] : number <= 8 ? ['whitelist_subscriptions']
      : number === 9 ? ['blacklist_domains', 'whitelist_domains'] : ['upstreams'];
    assert.deepEqual(Object.keys(posted).sort(), expectedKeys.sort(),
      'Each immediate action writes only its owned saved section, never sibling drafts or service metadata.');
    if (posted.whitelist_subscriptions) assert.deepEqual(posted.whitelist_subscriptions[0], existing);
    for (const rows of Object.values(posted).filter(Array.isArray)) for (const row of rows) {
      if (row && typeof row === 'object') assert(!Object.hasOwn(row, 'count') && !Object.hasOwn(row, 'updated_at'));
    }
    assert.equal(saved.upstreams[0].address, number === 10 ? '9.9.9.9' : '223.5.5.5', 'Only settings Save may change the upstream.');
    assert.deepEqual(saved.blacklist_domains, domainsExpected);
    assert.equal(primary.value, '9.9.9.9', 'Other actions preserve unsaved settings in the editor.');
    assert.equal(domains.value, 'custom.example.com');
  }

  for (const list of lists) {
    if (list === 'whitelist') {
      assert.equal(whitelistDraft.value, 'Unsaved whitelist');
      await h.$('dns-whitelist-subscription-cancel').emit('click');
    }
    const key = list + '_subscriptions';
    const index = saved[key].length;
    const start = posts().length;
    const action = name => {
      const control = h.$(`dns-${list}-subscriptions`).querySelectorAll(`[data-dns-subscription-action="${name}"]`)[index];
      assert(control, `${list} ${name}`);
      return control;
    };
    const stage = h.$(`dns-${list}-subscription-stage`);
    const name = h.$(`dns-${list}-subscription-name`);
    await h.$(`dns-add-${list}-subscription`).emit('click');
    assert.equal(stage.disabled, false, `${list}: ${h.$('notice-text').textContent}`);
    name.value = 'Subscription';
    h.$(`dns-${list}-subscription-url`).value = `https://example.com/${list}.txt`;
    assert.equal(posts().length, start);
    await stage.emit('click');
    await verifyWrite(start + 1, ['saved.example.com']);
    assert.equal(saved[key][index].enabled, true);
    assert.equal(saved[key][index].name, 'Subscription');

    await action('edit').emit('click');
    name.value = 'Renamed';
    await stage.emit('click');
    await verifyWrite(start + 2, ['saved.example.com']);
    assert.equal(saved[key][index].name, 'Renamed');

    await action('toggle').emit('click');
    await verifyWrite(start + 3, ['saved.example.com']);
    assert.equal(saved[key][index].enabled, false);

    const cancelling = action('delete').emit('click');
    assert(h.f.state.dialogOpen);
    h.f.finishDialog(false);
    await cancelling;
    await verifyWrite(start + 3, ['saved.example.com']);
    const deleting = action('delete').emit('click');
    assert(h.f.state.dialogOpen);
    h.f.finishDialog(true);
    await deleting;
    await verifyWrite(start + 4, ['saved.example.com']);
    assert.equal(saved[key].length, index);
  }

  await h.$('dns-save-domains').emit('click');
  await verifyWrite(9, ['custom.example.com']);
  assert.deepEqual(lists.map(list => saved[list + '_subscriptions'].length), [0, 1]);

  await h.$('dns-add-whitelist-subscription').emit('click');
  whitelistDraft.value = 'Another unsaved name';
  domains.value = '*invalid-domain';
  await domains.emit('input');
  await h.$('dns-tab-settings').emit('click');
  await h.$('dns-form').emit('submit', { submitter: h.$('dns-save-settings') });
  assert.equal(posts().length, 10);
  assert.equal(saved.upstreams[0].address, '9.9.9.9');
  assert.deepEqual(saved.blacklist_domains, ['custom.example.com']);
  assert.equal(domains.value, '*invalid-domain');
  assert.equal(whitelistDraft.value, 'Another unsaved name');
  assert.equal(h.$('dns-panel-settings').querySelector('.save-bar').classList.contains('has-changes'), false);
  assert.equal(h.$('dns-panel-lists').querySelector('.save-bar').classList.contains('has-changes'), true);
});

test('DNS refresh posts only the selected subscription and retains other edits', async () => {
  const row = (name, count) => ({ name, count, enabled: true, url: `https://example.com/${name}.txt`, updated_at: 1700000000 });
  const first = row('First', 5);
  const second = row('Second', 10);
  let saved;
  const h = harness({ dns: true, fetchImpl: ({ action, method, body }) => {
    if (method === 'GET' && action === 'dns') return reply(copy(saved));
    assert.equal(action, 'dns.refresh');
    assert.equal(method, 'POST');
    assert.deepEqual(body, { list: 'blacklist', url: first.url });
    assert([...h.timers.values()].some(timer => timer.delay === 130000));
    saved.blacklist_subscriptions[0].count = 23;
    saved.blacklist_subscriptions[0].updated_at++;
    return reply({ updated: true });
  } });
  saved = { ...copy(h.f.demoData().dns), enabled: true, mode: 'multi', blacklist_subscriptions: [first, second] };
  h.f.state.view = 'dns';
  await h.f.loadConfiguration('dns');
  assert(h.f.state.ready.has('dns'));
  h.$('dns-mode').value = 'udp';
  await h.$('dns-mode').emit('change');
  await h.$('dns-tab-lists').emit('click');
  h.$('dns-blacklist-domains').value = 'draft.example.com';
  const table = h.$('dns-blacklist-subscriptions');
  await table.querySelectorAll('[data-dns-subscription-action="edit"]')[1].emit('click');
  const name = h.$('dns-blacklist-subscription-name');
  name.value = 'Unsaved name';
  const button = table.querySelector('[data-dns-subscription-action="refresh"]');
  assert.equal(button.disabled, false);
  await button.emit('click');
  assert.deepEqual(h.calls.map(call => [call.action, call.method]), [['dns', 'GET'], ['dns.refresh', 'POST'], ['dns', 'GET']]);
  assert.match(table.textContent, /23/);
  assert.equal(name.value, 'Unsaved name');
  assert.equal(h.$('dns-mode').value, 'udp');
  assert.equal(h.$('dns-blacklist-domains').value, 'draft.example.com');
});

test('DNS preserves drafts and prevents repeated writes when the save cannot be verified', async () => {
  let saved;
  let posted = false;
  const h = harness({ dns: true, fetchImpl: ({ action, method }) => {
    assert.equal(action, 'dns');
    if (method === 'GET') return reply(posted ? {} : copy(saved));
    assert.equal(method, 'POST');
    posted = true;
    return reply({ applied: true });
  } });
  saved = copy(h.f.demoData().dns);
  h.f.state.view = 'dns';
  await h.f.loadConfiguration('dns');
  assert(h.f.state.ready.has('dns'));
  await h.$('dns-tab-lists').emit('click');
  const draft = h.$('dns-blacklist-domains');
  draft.value = 'draft.example.com';
  await draft.emit('input');
  const save = h.$('dns-save-domains');
  await save.emit('click');
  assert.deepEqual(h.calls.map(call => call.method), ['GET', 'POST', 'GET']);
  assert.equal(draft.value, 'draft.example.com');
  assert.equal(h.f.state.ready.has('dns'), false);
  assert.equal(save.disabled, true);
  await save.emit('click');
  assert.equal(h.calls.filter(call => call.method === 'POST').length, 1);
});

test('DNS confirmed removal of a saved forward rule or override keeps other drafts', async () => {
  const rules = [{ domain: 'forward.example.com', mode: 'forward', target: 'default' }];
  const overrides = [{ domain: 'override.example.com', ip: '192.0.2.10' }];
  let saved;
  const h = harness({ dns: true, modal: true, fetchImpl: ({ action, method, body }) => {
    assert.equal(action, 'dns');
    if (method === 'GET') {
      const delays = [...h.timers.values()].map(timer => timer.delay);
      assert(delays.includes(h.calls.length === 1 ? 12000 : 3000));
      if (h.calls.length > 1) assert(delays.includes(8000));
      return reply(copy(saved));
    }
    assert.equal(method, 'POST');
    assert([...h.timers.values()].some(timer => timer.delay === 90000));
    assert.equal(Object.hasOwn(body, 'blacklist_domains'), false, 'Deleting a record must not submit list drafts.');
    assert.equal(Object.hasOwn(body, 'upstreams'), false);
    saved = saveDnsResponse(saved, body);
    return reply({ applied: true });
  } });
  saved = { ...copy(h.f.demoData().dns), upstream_source: 'configured', transport: 'udp', upstreams: [upstream('1.1.1.1', 'first')],
    blacklist_domains: [], rules, overrides };
  h.f.state.view = 'dns';
  await h.f.loadConfiguration('dns');
  assert(h.f.state.ready.has('dns'), h.$('notice-text').textContent);
  const primary = h.$('dns-primary');
  const domains = h.$('dns-blacklist-domains');
  primary.value = '9.9.9.9';
  domains.value = 'draft.example.com';
  await primary.emit('input');
  await domains.emit('input');
  for (const [id, field] of [['dns-rules-body', 'rules'], ['dns-overrides-body', 'overrides']]) {
    const removal = h.$(id).querySelector('button').emit('click');
    assert(h.f.state.dialogOpen);
    h.f.finishDialog(true);
    await removal;
    await turn();
    assert.deepEqual(saved[field], []);
    assert.equal(h.$(id).querySelectorAll('button').length, 0);
    assert.equal(primary.value, '9.9.9.9');
    assert.equal(domains.value, 'draft.example.com');
  }
  assert.deepEqual(h.calls.map(call => call.method), ['GET', 'POST', 'GET', 'POST', 'GET']);
});

test('lease icon buttons retain action names and editing reuses the selected row', async () => {
  const h = harness(); ready(h, 'dhcp-static');
  const { row, name, displayName } = h.f.state.leaseRows[0];
  const original = name.value;
  const buttons = row.querySelectorAll('button');
  const [toggle, ...icons] = buttons;
  assert.equal(toggle.classList.contains('table-status-toggle'), true);
  assert.equal(toggle.getAttribute('aria-pressed'), 'true');
  assert.equal(toggle.getAttribute('aria-label'), '停用 静态租约状态');
  assert.equal(toggle.querySelector('.row-icon-label').textContent, '停用');
  assert.equal(toggle.querySelector('svg'), null);
  assert.deepEqual(icons.map(b => b.dataset.rowIcon), ['编辑', '删除']);
  for (const button of icons) {
    assert.equal(button.querySelector('svg').getAttribute('aria-hidden'), 'true');
    assert.ok(button.querySelector('svg path').getAttribute('d'));
    assert.equal(button.querySelector('.row-icon-label').textContent, button.dataset.rowIcon);
    assert.ok((button.getAttribute('aria-label') || button.textContent).includes(button.dataset.rowIcon));
  }
  await buttons[1].emit('click');
  assert.ok(row.querySelector('input') === displayName, 'The separate editable Chinese name is the first input; hostname is retained separately.');
  name.value = 'cancelled';
  await row.querySelectorAll('button').find(button => button.textContent === '取消').emit('click');
  assert.equal(name.value, original);
  assert.equal(row.querySelector('input'), null);
  assert.equal(h.calls.length, 0);
});

test('DHCP lease limits, duration, and hostname validation match the CGI contract', async () => {
  const h = harness({ demo: true, dns: true }); ready(h, 'dhcp');
  const serverLease = h.f.state.dhcpServerRows[0].leasetime;
  for (const duration of ['infinite', '30s', '1w', '31d', '0h', '43201m']) {
    serverLease.value = duration;
    assert.throws(() => h.f.collectDhcpServers(), /30 天/);
  }
  for (const duration of ['30m', '720h', '30d', '43200m']) {
    serverLease.value = duration;
    assert.equal(h.f.collectDhcpServers().servers[0].leasetime, duration);
  }
  const data = ready(h, 'dhcp-static');
  const { row } = h.f.state.leaseRows[0];
  await row.querySelector('[data-row-icon="编辑"]').emit('click');
  h.f.state.leaseRows[0].name.value = '中文名称';
  await row.querySelector('[data-row-icon="更新条目"]').emit('click');
  assert.match(h.$('notice-text').textContent, /英文字母/);
  await row.querySelector('[data-row-icon="取消"]').emit('click');
  const full = { ...data, leases: Array.from({ length: 64 }, (_, i) => ({ ...data.leases[0],
    id: `lease_${i}`, ip: `192.168.8.${i + 20}`, mac: '02:11:22:33:44:' + i.toString(16).padStart(2, '0') })) };
  h.f.renderDhcpStatic(full);
  await h.$('add-lease').emit('click');
  assert.equal(h.f.state.leaseRows.length, 64);
  assert.equal(h.f.state.inlineEditors['dhcp-static'], undefined);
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
    const h = harness({ demo: true, dns: true }); ready(h, key);
    if (key === 'dhcp') h.f.state.dhcpServerRows[0].leasetime.value = '2h';
    if (key === 'dhcp-static') {
      await h.$('add-lease').emit('click');
      const lease = h.f.state.inlineEditors['dhcp-static'];
      assert.equal(h.f.state.leaseRows.length, 1);
      lease.name.value = 'NAS-2'; lease.mac.value = '24:5E:BE:82:41:A2'; lease.ip.value = '192.168.8.12';
      await lease.row.querySelector('[data-row-icon="加入列表"]').emit('click');
      assert.equal(h.f.state.leaseRows.length, 2, h.$('notice-text').textContent);
      assert.equal(h.f.demoData().dhcp.leases.length, 1, 'Adding a lease stages it until the form is saved.');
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
  assert.doesNotMatch(h.$('firewall-enabled').textContent, /正在运行|运行中/);
  assert.match(html, /id="firewall-enabled"[^]*?开机设置不反映当前运行状态。/);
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
