// SPDX-License-Identifier: GPL-2.0-only
// Exercise the IPv6 editor with the real markup and handlers in an isolated VM.
// The application startup, browser timers and network are kept outside the fixture.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { runInNewContext } from 'node:vm';

const read = file => readFileSync(new URL('../package/r3g-ui/files/www/' + file, import.meta.url), 'utf8');
const html = read('index.html');
const source = read('assets/app.js');
const startup = /\r?\n  createCharts\(\);\r?\n  bindEvents\(\);\r?\n  void bootstrap\(\);(?=\r?\n\}\)\(\);)/;
assert.match(source, startup, 'Locate the application startup before constructing the isolated fixture.');
const script = source.replace(startup, '\n  globalThis.editor = { state, bindEvents, loadConfiguration };');
const decode = value => value.replace(/&(?:amp|lt|gt|quot|#39);/g,
  entity => ({ '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#39;': "'" })[entity]);
const dataKey = name => name.slice(5).replace(/-([a-z])/g, (_, letter) => letter.toUpperCase());

class Events {
  listeners = {};
  addEventListener(name, callback) { (this.listeners[name] ??= []).push(callback); }
  async emit(name, props = {}) {
    const event = { target: this, defaultPrevented: false,
      preventDefault() { this.defaultPrevented = true; }, ...props };
    if (this.disabled && ['click', 'keydown'].includes(name)) return event;
    for (let node = this; node; node = ['input', 'change', 'click', 'keydown'].includes(name) ? node.parent : null) {
      event.currentTarget = node;
      for (const listener of node.listeners[name] ?? []) await listener(event);
    }
    return event;
  }
}

class Element extends Events {
  attrs = new Map();
  children = [];
  dataset = {};
  className = '';
  id = '';
  type = '';
  hidden = false;
  disabled = false;
  checked = false;
  tabIndex = -1;
  parent = null;
  selectedValue = '';
  classList = {
    contains: name => this.className.split(/\s+/).includes(name),
    toggle: (name, force = !this.classList.contains(name)) => {
      const names = new Set(this.className.split(/\s+/).filter(Boolean));
      if (force) names.add(name); else names.delete(name);
      this.className = [...names].join(' ');
      return force;
    },
    add: name => this.classList.toggle(name, true),
    remove: name => this.classList.toggle(name, false)
  };
  constructor(tagName, document) { super(); this.tagName = tagName; this.document = document; }
  get parentNode() { return this.parent; }
  get parentElement() { return this.parent; }
  get options() { return this.children.filter(node => node.tagName === 'option'); }
  get value() { return this.selectedValue; }
  set value(value) {
    value = String(value);
    this.selectedValue = this.tagName === 'select' && !this.options.some(option => option.value === value) ? '' : value;
  }
  setAttribute(name, value = '') {
    value = String(value);
    this.attrs.set(name, value);
    if (name.startsWith('data-')) this.dataset[dataKey(name)] = value;
    if (['id', 'type', 'value', 'placeholder'].includes(name)) this[name] = value;
    if (['checked', 'disabled', 'hidden'].includes(name)) this[name] = true;
    if (name === 'class') this.className = value;
    if (name === 'tabindex') this.tabIndex = Number(value);
  }
  getAttribute(name) {
    if (name.startsWith('data-')) return this.dataset[dataKey(name)] ?? null;
    return this.attrs.get(name) ?? null;
  }
  hasAttribute(name) { return this.getAttribute(name) !== null; }
  removeAttribute(name) {
    this.attrs.delete(name);
    if (name.startsWith('data-')) delete this.dataset[dataKey(name)];
    if (['checked', 'disabled', 'hidden'].includes(name)) this[name] = false;
  }
  get textContent() { return this.tagName === '#text' ? this.value : this.children.map(node => node.textContent).join(''); }
  set textContent(value) { this.replaceChildren(this.document.createTextNode(value)); }
  append(...nodes) {
    for (const node of nodes) {
      node.remove();
      node.parent = this;
      this.children.push(node);
      if (this.tagName === 'select' && node.tagName === 'option' && this.options.length === 1) this.value = node.value;
    }
  }
  replaceChildren(...nodes) { this.children.slice().forEach(node => node.remove()); this.append(...nodes); }
  remove() { if (this.parent) this.parent.children.splice(this.parent.children.indexOf(this), 1); this.parent = null; }
  contains(node) { return Boolean(node && (node === this || this.children.some(child => child.contains(node)))); }
  matches(selector) {
    const parts = selector.trim().split(/\s+/);
    if (parts.length > 1) return this.matches(parts.pop()) && Boolean(this.parent?.closest(parts.join(' ')));
    const match = /^(\w+)?(?:#([\w-]+))?(?:\.([\w-]+))?(?:\[([\w-]+)(?:=["']?([^"'\]]+)["']?)?\])?$/.exec(parts[0]);
    assert(match, 'Unsupported selector in IPv6 fixture: ' + selector);
    const [, tag, id, className, attr, value] = match;
    return (!tag || this.tagName === tag) && (!id || this.id === id) && (!className || this.classList.contains(className)) &&
      (!attr || (value === undefined ? this.hasAttribute(attr) : this.getAttribute(attr) === value));
  }
  closest(selector) {
    for (let node = this; node; node = node.parent) if (node.matches(selector)) return node;
    return null;
  }
  querySelectorAll(selector) {
    const parts = selector.split(',');
    const matches = [];
    const visit = node => {
      for (const child of node.children) {
        if (child.tagName !== '#text' && parts.some(part => child.matches(part))) matches.push(child);
        visit(child);
      }
    };
    visit(this);
    return matches;
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] ?? null; }
  focus() { if (!this.disabled) this.document.activeElement = this; }
  blur() { if (this.document.activeElement === this) this.document.activeElement = this.document.body; }
}

function documentFixture() {
  const document = new Element('#document');
  const ids = new Map();
  document.createElement = name => new Element(name, document);
  document.createElementNS = (_, name) => document.createElement(name);
  document.createTextNode = value => Object.assign(document.createElement('#text'), { value });
  document.getElementById = id => {
    const cached = ids.get(id);
    if (cached?.id === id) {
      for (let node = cached; node; node = node.parent) if (node === document) return cached;
    }
    const found = document.querySelector('#' + id);
    if (found) ids.set(id, found);
    return found;
  };
  const stack = [document];
  const voidTags = new Set('area base br col embed hr img input link meta param source track wbr'.split(' '));
  const tags = /<!--[\s\S]*?-->|<![^>]*>|<\/([a-z][\w:-]*)\s*>|<([a-z][\w:-]*)\b((?:"[^"]*"|'[^']*'|[^'">])*)>/gi;
  let previous = 0;
  for (const match of html.matchAll(tags)) {
    if (match.index > previous) stack.at(-1).append(document.createTextNode(decode(html.slice(previous, match.index))));
    previous = match.index + match[0].length;
    const [, end, tag, attributes] = match;
    if (end) { assert.equal(stack.pop().tagName, end); continue; }
    if (!tag) continue;
    const node = document.createElement(tag);
    for (const [, name, quoted, single, bare] of attributes.matchAll(/([^\s=/'">]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s'"=<>`]+)))?/g))
      node.setAttribute(name, decode(quoted ?? single ?? bare ?? ''));
    if (node.id) ids.set(node.id, node);
    stack.at(-1).append(node);
    if (!voidTags.has(tag) && !match[0].endsWith('/>')) stack.push(node);
  }
  assert.equal(stack.length, 1);
  document.body = document.querySelector('body');
  document.activeElement = document.body;
  return document;
}

const wan = { enabled: true, interface: 'wan6', mode: 'dhcpv6', prefix: 'auto', duid: 'default',
  ipaddr: '', prefixlen: '', gateway: '', dns: ['2001:db8::53'] };
const lan = { enabled: true, mode: 'stateful', type: 'auto', interface: 'lan', prefix: 'auto',
  ipaddr: '', ra_bind: 'lan', dns: ['2001:db8:1::53'], uplink: 'wan' };
const wan2 = { enabled: false, interface: 'wan2v6', mode: 'dhcpv6', prefix: '60', duid: 'default',
  ipaddr: '', prefixlen: '', gateway: '', dns: [] };
const single = { wan, lan, wan2_available: false };
const dual = { wan, wan2, lan, wan2_available: true };

function harness(initial) {
  const document = documentFixture();
  const window = Object.assign(new Events(), { location: { search: '', protocol: 'https:', hostname: 'router.invalid' },
    setTimeout() { return 1; }, clearTimeout() {} });
  let current = structuredClone(initial);
  const requests = [];
  const ok = data => ({ ok: true, status: 200, text: async () => JSON.stringify({ ok: true, data }) });
  const context = { window, document, navigator: { onLine: true }, URL, URLSearchParams, TextEncoder, AbortController,
    fetch: async (url, options) => {
      const action = new URL(url, 'https://router.invalid').searchParams.get('action');
      const { method } = options;
      const body = options.body ? JSON.parse(options.body) : undefined;
      requests.push({ action, method, body, csrf: options.headers['X-CSRF-Token'] });
      assert.equal(action, 'ipv6', 'The fake transport serves only IPv6 settings.');
      if (method === 'GET') return ok(current);
      assert.equal(method, 'POST');
      current = { ...body, wan2_available: current.wan2_available };
      return ok({ applied: true });
    } };
  runInNewContext(script, context, { filename: 'isolated-ipv6.js', timeout: 1000 });
  const { state, bindEvents, loadConfiguration } = context.editor;
  bindEvents();
  state.session = { authenticated: true, csrf: 'ipv6-fixture-csrf', timeout: 900 };
  state.view = 'ipv6';
  const $ = id => {
    const node = document.getElementById(id);
    assert(node, `Missing #${id}`);
    return node;
  };
  $('app-shell').hidden = false;
  $('view-ipv6').hidden = false;
  const form = $('ipv6-form');
  const tab = name => $('ipv6-tab-' + name);
  const tabs = () => $('ipv6-config-tabs').querySelectorAll('[role="tab"]');
  const selected = name => {
    const ids = predicate => tabs().filter(predicate).map(node => node.id);
    assert.deepEqual(ids(node => node.getAttribute('aria-selected') === 'true'), [tab(name).id]);
    assert.deepEqual(ids(node => node.tabIndex === 0), [tab(name).id]);
    assert.deepEqual(ids(node => !$(node.getAttribute('aria-controls')).hidden), [tab(name).id]);
  };
  return { $, document, form, requests, selected, state, tab, tabs,
    visible: () => tabs().filter(node => !node.hidden).map(node => node.id),
    posts: () => requests.filter(request => request.method === 'POST'),
    async load(next) {
      if (next) current = structuredClone(next);
      await loadConfiguration('ipv6');
      assert(state.ready.has('ipv6'), $('notice-text').textContent);
    },
    async press(from, key, to) {
      tab(from).focus();
      const event = await tab(from).emit('keydown', { key });
      assert.equal(event.defaultPrevented, true);
      assert.equal(document.activeElement.id, tab(to).id);
      selected(to);
    },
    change(id, value) {
      const node = $(id);
      assert.equal(node.disabled, false, `#${id} must be editable in this state`);
      if (typeof value === 'boolean') node.checked = value; else node.value = value;
      return node.emit('change');
    },
    submit: () => form.emit('submit', { submitter: form.querySelector('button[type="submit"]') })
  };
}

test('IPv6 tabs follow WAN, WAN2, LAN and the keyboard can reach WAN2 while its IPv6 is disabled', async () => {
  const h = harness(dual);
  await h.load();
  assert.deepEqual(h.visible(), ['ipv6-tab-wan', 'ipv6-tab-wan2', 'ipv6-tab-lan']);
  assert.equal(h.$('ipv6-wan2-enabled').checked, false);
  assert.equal(h.$('ipv6-wan2-prefix').value, '60');
  assert.equal(h.$('ipv6-wan2-prefix').disabled, true);
  assert.equal(h.form.querySelectorAll('button[type="submit"]').length, 1);
  for (const tab of h.tabs()) {
    assert.equal(tab.type, 'button');
    const panel = h.$(tab.getAttribute('aria-controls'));
    assert.equal(panel.getAttribute('role'), 'tabpanel');
    assert.equal(panel.getAttribute('aria-labelledby'), tab.id);
    assert.equal(panel.closest('form')?.id, h.form.id);
  }
  h.selected('wan');
  await h.press('wan', 'ArrowRight', 'wan2');
  await h.press('wan2', 'ArrowRight', 'lan');
  await h.press('lan', 'ArrowRight', 'wan');
  await h.press('wan', 'ArrowLeft', 'lan');
  await h.press('lan', 'ArrowLeft', 'wan2');
  await h.press('wan2', 'Home', 'wan');
  await h.press('wan', 'End', 'lan');
  await h.tab('wan2').emit('click');
  h.selected('wan2');
  assert.deepEqual(h.posts(), []);
});

test('IPv6 keeps each draft across tabs and saves WAN2 DHCPv6 with the LAN binding in one POST', async () => {
  const h = harness(dual);
  await h.load();
  await h.change('ipv6-wan-prefix', '62');
  await h.tab('wan2').emit('click');
  await h.change('ipv6-wan2-enabled', true);
  await h.change('ipv6-wan2-mode', 'static');
  await h.change('ipv6-wan2-ipaddr', '2001:db8:2::20');
  await h.change('ipv6-wan2-prefixlen', '64');
  await h.change('ipv6-wan2-gateway', 'fe80::2');
  await h.change('ipv6-wan2-mode', 'dhcpv6');
  await h.change('ipv6-wan2-prefix', '64');
  await h.change('ipv6-wan2-duid', 'random');
  await h.change('ipv6-wan2-dns', '2001:db8:2::53');
  assert.equal(h.$('ipv6-wan2-ipaddr').disabled, true);
  assert.equal(h.$('ipv6-wan2-ipaddr').closest('.ipv6-wan2-static').hidden, true);
  await h.tab('lan').emit('click');
  await h.change('ipv6-lan-uplink', 'wan2');
  await h.change('ipv6-lan-mode', 'stateless');
  await h.tab('wan').emit('click');
  assert.equal(h.$('ipv6-wan-prefix').value, '62');
  await h.tab('wan2').emit('click');
  assert.equal(h.$('ipv6-wan2-enabled').checked, true);
  assert.equal(h.$('ipv6-wan2-prefix').value, '64');
  await h.tab('lan').emit('click');
  assert.equal(h.$('ipv6-lan-uplink').value, 'wan2');
  assert.equal(h.state.dirty.has('ipv6'), true);
  assert.deepEqual(h.posts(), []);
  await h.submit();
  assert.deepEqual(h.posts(), [{ action: 'ipv6', method: 'POST', csrf: 'ipv6-fixture-csrf', body: {
    wan: { ...wan, prefix: '62' },
    wan2: { ...wan2, enabled: true, prefix: '64', duid: 'random', dns: ['2001:db8:2::53'] },
    lan: { ...lan, mode: 'stateless', uplink: 'wan2' }
  } }]);
  assert.deepEqual(h.requests.map(request => request.method), ['GET', 'POST', 'GET']);
  assert.equal(h.$('ipv6-lan-uplink').value, 'wan2');
  assert.equal(h.$('ipv6-wan2-enabled').checked, true);
  assert.equal(h.$('ipv6-wan2-ipaddr').value, '');
  assert.equal(h.state.dirty.has('ipv6'), false);
});

test('WAN2 static IPv6 validates its address, prefix length and gateway and saves the complete profile', async () => {
  const staticProfile = { ...wan2, enabled: true, mode: 'static', ipaddr: '2001:db8:2::20', prefixlen: '64',
    gateway: 'fe80::2', dns: ['2001:db8:2::53', '2001:db8:2::54'] };
  const h = harness({ ...dual, wan2: staticProfile });
  await h.load();
  await h.tab('wan2').emit('click');
  const field = name => h.$('ipv6-wan2-' + name);
  assert.equal(field('interface').value, 'wan2v6');
  assert.equal(field('interface').hasAttribute('readonly'), true);
  assert.equal(field('mode').value, 'static');
  assert.equal(field('prefix').disabled, true);
  assert.equal(field('duid').disabled, true);
  for (const name of ['ipaddr', 'prefixlen', 'gateway']) {
    assert.equal(field(name).value, staticProfile[name]);
    assert.equal(field(name).disabled, false);
    assert.equal(field(name).closest('.ipv6-wan2-static').hidden, false);
  }
  const dnsList = field('dns').closest('[data-dns-address-list]');
  assert.deepEqual(dnsList.querySelectorAll('input').map(input => input.value), staticProfile.dns);
  for (const [name, invalid, error] of [
    ['ipaddr', '', /静态 WAN2 IPv6 地址/], ['ipaddr', 'ff02::1', /静态 WAN2 IPv6 地址/],
    ['prefixlen', '0', /静态 WAN2 IPv6 前缀长度/], ['prefixlen', '129', /静态 WAN2 IPv6 前缀长度/],
    ['gateway', '192.0.2.1', /WAN2 IPv6 网关/]
  ]) {
    await h.change('ipv6-wan2-' + name, invalid);
    await h.submit();
    assert.deepEqual(h.posts(), [], `Invalid WAN2 ${name} must be rejected before POST.`);
    assert.match(h.$('notice-text').textContent, error);
    await h.change('ipv6-wan2-' + name, staticProfile[name]);
  }
  await h.change('ipv6-wan2-ipaddr', '2001:db8:2::21');
  await h.submit();
  assert.deepEqual(h.posts().map(request => request.body), [{ wan,
    wan2: { ...staticProfile, ipaddr: '2001:db8:2::21' }, lan }]);
});

test('WAN2 relay requires the matching LAN binding and relay type and rejects simultaneous WAN1 relay', async () => {
  const h = harness(dual);
  await h.load();
  await h.tab('wan2').emit('click');
  await h.change('ipv6-wan2-enabled', true);
  await h.change('ipv6-wan2-mode', 'relay');
  assert.equal(h.$('ipv6-wan2-prefix').disabled, true);
  await h.change('ipv6-wan2-duid', 'random');
  await h.tab('lan').emit('click');
  await h.change('ipv6-lan-type', 'relay');
  const reject = async message => {
    await h.submit();
    assert.deepEqual(h.posts(), [], message);
    assert.match(h.$('notice-text').textContent, /中继/, message);
  };
  await reject('WAN2 relay cannot serve LAN bound to WAN1.');
  await h.change('ipv6-lan-uplink', 'wan2');
  await h.change('ipv6-lan-type', 'auto');
  await reject('WAN2 relay cannot serve a LAN using automatic prefix assignment.');
  await h.change('ipv6-lan-type', 'relay');
  await h.tab('wan2').emit('click');
  await h.change('ipv6-wan2-mode', 'dhcpv6');
  await reject('A LAN in relay mode requires the bound WAN2 profile in relay mode.');
  await h.tab('wan2').emit('click');
  await h.change('ipv6-wan2-mode', 'relay');
  await h.tab('wan').emit('click');
  await h.change('ipv6-wan-mode', 'relay');
  await reject('WAN1 and WAN2 cannot both serve as relay uplinks.');
  await h.tab('wan').emit('click');
  await h.change('ipv6-wan-mode', 'dhcpv6');
  await h.tab('lan').emit('click');
  await h.submit();
  assert.deepEqual(h.posts().map(request => request.body), [{ wan,
    wan2: { ...wan2, enabled: true, mode: 'relay', duid: 'random' }, lan: { ...lan, uplink: 'wan2', type: 'relay' } }]);
  assert.equal(h.$('ipv6-wan2-mode').value, 'relay');
  assert.equal(h.$('ipv6-lan-type').value, 'relay');
  assert.equal(h.$('ipv6-lan-uplink').value, 'wan2');
});

test('IPv6 reload without WAN2 hides its tab, restores WAN and omits the stale profile from later saves', async () => {
  const h = harness(single);
  await h.load();
  assert.deepEqual(h.visible(), ['ipv6-tab-wan', 'ipv6-tab-lan']);
  await h.press('wan', 'ArrowRight', 'lan');
  await h.press('lan', 'ArrowRight', 'wan');
  await h.load({ ...dual, wan2: { ...wan2, enabled: true }, lan: { ...lan, uplink: 'wan2' } });
  await h.press('wan', 'ArrowRight', 'wan2');
  h.$('ipv6-wan2-enabled').focus();
  await h.load(single);
  assert.deepEqual(h.visible(), ['ipv6-tab-wan', 'ipv6-tab-lan']);
  h.selected('wan');
  const focusAfterReload = h.document.activeElement.id;
  await h.press('wan', 'End', 'lan');
  const uplink = h.$('ipv6-lan-uplink');
  assert.equal(uplink.value, 'wan');
  assert(uplink.disabled || !uplink.options.some(option => option.value === 'wan2' && !option.disabled && !option.hidden),
    'WAN2 must be unavailable as a LAN uplink after the profile disappears.');
  await h.submit();
  assert.deepEqual(h.posts().map(request => request.body), [{ wan, lan }]);
  assert.equal(focusAfterReload, h.tab('wan').id, 'Focus must leave the hidden WAN2 panel after a reload.');
});

test('An active LAN must return to WAN before WAN2 IPv6 can be disabled', async () => {
  const h = harness({ ...dual, wan2: { ...wan2, enabled: true }, lan: { ...lan, uplink: 'wan2' } });
  await h.load();
  await h.tab('wan2').emit('click');
  await h.change('ipv6-wan2-enabled', false);
  assert.deepEqual(h.visible(), ['ipv6-tab-wan', 'ipv6-tab-wan2', 'ipv6-tab-lan']);
  await h.submit();
  assert.deepEqual(h.posts(), [], 'An invalid LAN uplink must be blocked before sending a write.');
  await h.tab('lan').emit('click');
  assert.equal(h.$('ipv6-lan-uplink').value, 'wan2', 'Turning off WAN2 must preserve the explicit LAN draft.');
  await h.change('ipv6-lan-uplink', 'wan');
  await h.submit();
  assert.deepEqual(h.posts().map(request => request.body), [{ wan, wan2, lan }]);
});
