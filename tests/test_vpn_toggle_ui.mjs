// SPDX-License-Identifier: GPL-2.0-only
// Save-dependent VPN switch behavior. Isolated DOM/model; no startup, network,
// CGI, helper process, router or device services are executed.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const source = readFileSync(new URL('../package/r3g-ui/files/www/assets/app.js', import.meta.url), 'utf8');
const boot = /  createCharts\(\);\s+bindEvents\(\);\s+void bootstrap\(\);/;
assert(boot.test(source), 'Never bootstrap production code in unit tests.');
const copy = value => value === undefined ? undefined : JSON.parse(JSON.stringify(value));
const protocols = ['frp', 'pptp', 'l2tp', 'ikev2', 'wireguard', 'ipsec'];
const roles = ['server', 'client'];
const secret = 'test-only-token_123456';
const privateKey = Buffer.alloc(32, 5).toString('base64');
const publicKey = Buffer.alloc(32, 251).toString('base64');

function fixture(protocol, role) {
  const fields = role === 'server' ? { allow_wan: true } : { host: 'vpn.example.org' };
  if (protocol === 'frp') Object.assign(fields, { port: 7000, remote_port: 6000 },
    role === 'client' ? { local_ip: '192.168.8.33', local_port: 80 } : {});
  else if (protocol === 'wireguard') Object.assign(fields, { port: 51820, local_ip: '172.17.0.1', peer_ip: '172.17.0.2', peer_key: publicKey },
    role === 'client' ? { outlet: 'auto' } : {});
  else if (['ikev2', 'ipsec'].includes(protocol)) {
    Object.assign(fields, { local_id: 'branch.example.org', remote_id: 'office.example.org' });
    if (protocol === 'ikev2' || role === 'server') fields.local_subnet = '192.168.8.0/24';
    if (protocol === 'ikev2' || role === 'client') fields.remote_subnet = '10.0.0.0/8';
    else fields.peer_ip = '192.168.9.1';
  } else Object.assign(fields, { username: 'fixture_user' }, role === 'server' ? { local_ip: '10.5.0.1', peer_ip: '10.5.0.2' } : {});
  return { ...fields, secret: protocol === 'wireguard' ? privateKey : secret };
}

function harness({ demo = true } = {}) {
  let document;
  class Node {
    constructor(tagName = 'div') {
      Object.assign(this, { tagName, id: '', value: '', type: '', checked: false, hidden: false, disabled: false,
        children: [], attributes: new Map(), dataset: {}, events: new Map(), className: '' });
      this.classList = { toggle() {}, add() {}, remove() {} };
    }
    get textContent() { return this.tagName === '#text' ? this.value : this.children.map(node => node.textContent).join(''); }
    set textContent(value) { if (this.tagName === '#text') this.value = String(value); else this.replaceChildren(Object.assign(new Node('#text'), { value: String(value) })); }
    get options() { return this.children.filter(node => node.tagName === 'option'); }
    setAttribute(key, value = '') {
      value = String(value); this.attributes.set(key, value);
      if (['id', 'type', 'value'].includes(key)) this[key] = value;
      if (key === 'class') this.className = value;
      if (key.startsWith('data-')) this.dataset[key.slice(5).replace(/-([a-z])/g, (_, letter) => letter.toUpperCase())] = value;
    }
    getAttribute(key) {
      if (key.startsWith('data-')) return this.dataset[key.slice(5).replace(/-([a-z])/g, (_, letter) => letter.toUpperCase())] ?? null;
      return ['id', 'type'].includes(key) ? this[key] || null : this.attributes.get(key) ?? null;
    }
    hasAttribute(key) { return this.getAttribute(key) !== null; }
    removeAttribute(key) { this.attributes.delete(key); }
    append(...nodes) { for (const node of nodes) { node.remove(); node.parent = this; this.children.push(node); } }
    replaceChildren(...nodes) { for (const node of this.children) node.parent = null; this.children = []; this.append(...nodes); }
    remove() { if (this.parent) this.parent.children = this.parent.children.filter(node => node !== this); this.parent = null; }
    matches(selector) {
      const parsed = /^(\w+)?(?:\.([\w-]+))?(?:\[([\w-]+)(?:="([^"]*)")?\])?$/.exec(selector.trim());
      assert(parsed, 'Unsupported isolated DOM selector: ' + selector);
      const [, tag, className, attr, value] = parsed;
      return (!tag || this.tagName === tag) && (!className || this.className.split(/\s+/).includes(className)) &&
        (!attr || (value === undefined ? this.hasAttribute(attr) : this.getAttribute(attr) === value));
    }
    querySelectorAll(selector) {
      return this.children.flatMap(node => [...(selector.split(',').some(part => node.matches(part)) ? [node] : []), ...node.querySelectorAll(selector)]);
    }
    querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
    closest(selector) { for (let node = this; node; node = node.parent) if (node.matches(selector)) return node; return null; }
    addEventListener(name, callback) { this.events.set(name, [...(this.events.get(name) || []), callback]); }
    async emit(name) { if (this.disabled) return; for (const callback of this.events.get(name) || []) await callback({ target: this, preventDefault() {} }); }
    focus() { document.activeElement = this; }
  }
  document = new Node('#document');
  document.getElementById = id => document.querySelectorAll('[id]').find(node => node.id === id) || null;
  document.createElement = tag => new Node(tag);
  document.createTextNode = text => Object.assign(new Node('#text'), { value: String(text) });
  const create = (tag, id, parent = document, className = '') => {
    const node = new Node(tag); node.setAttribute('id', id); node.className = className; parent.append(node); return node;
  };
  create('div', 'notice').append(create('div', 'notice-text'));
  create('div', 'view-loading');
  for (const protocol of protocols) {
    const view = 'vpn-' + protocol;
    const root = create('section', 'view-' + view, document, 'view');
    create('div', view + '-warning', root, 'notice').textContent = '协议安全提示';
    for (const role of roles) {
      const tab = create('button', view + '-tab-' + role, root); tab.setAttribute('data-vpn-tab', role);
      create('section', view + '-' + role, root);
    }
  }
  const context = vm.createContext({ URLSearchParams, TextEncoder, AbortController, document,
    navigator: { onLine: true }, window: { location: { search: demo ? '?demo=1' : '', protocol: 'https:' },
      setTimeout() { return 1; }, clearTimeout() {} },
    fetch() { assert.fail('This test must never access a real network.'); } });
  vm.runInContext(source.replace(boot, `
    syncWriteAccess = () => { if (state.vpn) syncVpnControls(); };
    globalThis.ui = { state, demoData, demoVpn, vpnFields, vpnIssue, validVpn, wireguardApi: api,
      renderVpn, loadVpn, saveVpn, closeVpn, syncVpnControls, vpnHasDraft, syncVpnDraft,
      setApi: callback => { api = callback; }, setConfirm: callback => { askConfirm = callback; } };`), context, { timeout: 2000 });
  const ui = context.ui;
  ui.state.session = { authenticated: true, csrf: 'fixture-token' };
  const calls = [], confirms = [], store = ui.demoData();
  let intercept = value => value, postError, readError;
  ui.setApi(async (action, options = {}) => {
    const method = options.method || 'GET';
    const call = { action, method, body: copy(options.body), writing: ui.state.writing }; calls.push(call);
    if (method === 'POST' && postError) throw postError;
    if (method === 'GET' && readError) throw readError;
    return intercept(ui.demoVpn(store, action, method, options.body || {}), call);
  });
  let confirmResult = true;
  ui.setConfirm(async options => { confirms.push(copy(options)); return confirmResult; });
  const $ = id => { const node = document.getElementById(id); assert(node, 'Missing isolated DOM ID: ' + id); return node; };
  let protocol, role;
  const prefix = () => 'vpn-' + protocol + '-' + role;
  const form = () => $(prefix() + '-form');
  return { ui, $, store, calls, confirms, document, form,
    posts: () => calls.filter(call => call.method === 'POST'),
    raw: (name, method = 'GET', payload = {}) => ui.demoVpn(store, 'vpn.' + name, method, payload),
    intercept: callback => { intercept = callback; },
    failPost: error => { postError = error; }, failRead: error => { readError = error; },
    confirm: value => { confirmResult = value; },
    async open(name = 'frp', selected = 'server') {
      protocol = name; role = selected; ui.state.view = 'vpn-' + protocol;
      await ui.loadVpn(ui.state.view, role); calls.length = 0;
    },
    fill(fields) {
      for (const [key, value] of Object.entries(fields)) {
        if (key === 'allow_wan') continue;
        const input = $(prefix() + '-' + key);
        input[typeof value === 'boolean' ? 'checked' : 'value'] = typeof value === 'boolean' ? value : String(value);
      }
      ui.syncVpnDraft(ui.state.vpn, form());
    },
    field: key => $(prefix() + '-' + key), toggle: () => $(prefix()).querySelector('.vpn-toggle'),
    submit: () => form().emit('submit'),
    async switchTo(enabled) { const toggle = $(prefix()).querySelector('.vpn-toggle'); if (toggle.disabled) return; toggle.checked = enabled; await toggle.emit('change'); },
    message: () => $('notice-text').textContent
  };
}

function wireguardSavedData(outlet = 'auto') {
  const profile = role => {
    const { secret: omitted, ...fields } = fixture('wireguard', role);
    return { ...fields, ...(role === 'client' ? { outlet } : {}), enabled: false, has_secret: true, running: false };
  };
  return { available: true, reason: '', server: profile('server'), client: profile('client') };
}

function assertWireguardControls(h) {
  const root = h.$('view-vpn-wireguard');
  assert.equal(root.querySelector('form'), null);
  assert.equal(root.querySelector('.vpn-toggle'), null);
  assert.equal(root.querySelector('.vpn-primary'), null);
  assert.equal(root.querySelector('input,select'), null);
  for (const role of roles) {
    assert.equal(h.$('vpn-wireguard-tab-' + role).disabled, true);
    assert.equal(h.$('vpn-wireguard-' + role).children.length, 0);
  }
  assert.equal(root.textContent.includes(privateKey), false);
  assert.equal(h.message().includes(privateKey), false);
}

async function assertWireguardRefusal(h, role, data) {
  const before = JSON.stringify(h.store);
  const vpn = h.ui.state.vpn;
  const stateBefore = JSON.stringify(vpn);
  const dirtyBefore = [...h.ui.state.dirty];
  const savedBefore = JSON.stringify(data);
  await assert.rejects(h.ui.wireguardApi('vpn.wireguard'), { code: 'UNSUPPORTED', status: 501 });
  for (const enabled of [false, true]) {
    for (const body of [{ role, enabled, ...fixture('wireguard', role) }, { role, enabled }]) {
      await assert.rejects(h.ui.wireguardApi('vpn.wireguard', { method: 'POST', body }),
        { code: 'UNSUPPORTED', status: 501 });
      assert.equal(await h.ui.saveVpn({ view: 'vpn-wireguard', role, data }, null, body), false);
      assert.match(h.message(), /本构建暂未提供 WireGuard/);
    }
  }
  assert.equal(h.ui.state.vpn, vpn);
  assert.equal(JSON.stringify(vpn), stateBefore, 'Forced WG saves must not change page state.');
  assert.deepEqual([...h.ui.state.dirty], dirtyBefore);
  assert.equal(JSON.stringify(data), savedBefore, 'Forced WG saves must not alter the supplied saved profile.');
  assert.equal(JSON.stringify(h.store), before, 'Rejected WG operations must not change saved memory.');
  assert.equal(JSON.stringify(h.store).includes(privateKey), false);
  assert.equal(h.calls.length, 0, 'No load, save or readback may reach the model API.');
  assert.equal(h.posts().length, 0);
  assert.equal(h.confirms.length, 0);
  assert.equal(h.ui.state.writing, false);
  assertWireguardControls(h);
}

for (const protocol of protocols) for (const role of roles) {
  if (protocol === 'wireguard') {
    test(`wireguard/${role}: disabled UI refuses exact 501 API reads and writes without controls or mutation`, async () => {
      for (const demo of [false, true]) {
        const h = harness({ demo });
        const before = JSON.stringify(h.store);
        h.ui.state.view = 'vpn-wireguard';
        await h.ui.loadVpn('vpn-wireguard', role);
        assert.equal(h.ui.state.vpn.role, role);
        assert.equal(h.ui.state.vpn.data, null);
        assert.equal(h.ui.state.vpn.dirty, false);
        assert.equal(h.ui.state.dirty.has('vpn-wireguard'), false);
        assert.equal(JSON.stringify(h.store), before, 'WG loading must not read or create a demo profile.');
        assertWireguardControls(h);
        await assertWireguardRefusal(h, role, wireguardSavedData());
      }
    });
  } else {
  test(`${protocol}/${role}: first-row switch is draft-only; one Save submits enabled and all configuration`, async () => {
    const h = harness({ demo: false }); await h.open(protocol, role);
    assert.equal(h.toggle().tagName, 'input'); assert.equal(h.toggle().type, 'checkbox');
    assert.equal(h.toggle().getAttribute('role'), 'switch'); assert.equal(h.toggle().checked, false);
    assert.equal(h.toggle().closest('label').className, 'check-line');
    assert.equal(h.toggle().closest('.form-row'), h.form().children[0].children[0]);
    assert.match(h.form().children[0].children[0].querySelector('label').textContent, /^开启 .+(?:服务|客户端)$/);
    assert.equal(h.toggle().closest('.panel-heading'), null);
    assert.equal(h.form().querySelector('.save-bar').querySelector('.vpn-toggle'), null);
    assert.equal(h.form().querySelector('button[type="submit"]').textContent, '保存');
    assert.equal(h.$('vpn-' + protocol + '-' + role).querySelector('[id="vpn-' + protocol + '-' + role + '-allow_wan"]'), null);
    const fields = fixture(protocol, role); h.fill(fields);
    await h.switchTo(true);
    assert.equal(h.calls.length, 0, 'Changing the switch must not read or write.');
    assert.equal(h.confirms.length, 0, 'No enable-only confirmation.');
    assert.equal(h.ui.state.vpn.data[role].enabled, false);
    assert.equal(h.ui.state.vpn.dirty, true);
    assert(h.ui.state.dirty.has('vpn-' + protocol));
    assert.match(h.$('vpn-' + protocol + '-' + role).querySelector('.vpn-state').textContent, /已停用/);
    h.ui.syncVpnControls(); assert.equal(h.toggle().checked, true, 'Write-access refresh retains the draft.');
    await h.submit();
    assert.deepEqual(h.posts().map(call => call.body), [{ role, enabled: true, ...fields }]);
    assert.deepEqual(h.calls.map(call => call.method), ['POST', 'GET']);
    assert.equal(h.ui.state.vpn.data[role].enabled, true);
    assert.equal(h.ui.state.vpn.data[role].running, false);
    assert.equal(h.ui.state.vpn.dirty, false);
    assert.equal(h.field('secret').value, '');
    assert(!JSON.stringify(h.store).includes(protocol === 'wireguard' ? privateKey : secret));
    const changed = protocol === 'frp' ? { remote_port: 6001 } : protocol === 'wireguard' ? { port: 51821 } :
      ['ikev2', 'ipsec'].includes(protocol) ? { remote_id: 'other.example.org' } : { username: 'changed_user' };
    h.fill(changed); await h.switchTo(false);
    assert.equal(h.posts().length, 1, 'Turning off is also only a draft.');
    assert.equal(h.ui.state.vpn.data[role].enabled, true);
    await h.submit();
    const { secret: omitted, ...savedFields } = fields;
    assert.deepEqual(h.posts()[1].body, { role, enabled: false, ...savedFields, ...changed });
    assert.equal(h.ui.state.vpn.data[role].enabled, false);
    assert.equal(h.toggle().checked, false);
    assert(h.calls.every(call => call.writing), 'Write and readback stay locked.');
    assert.equal(h.ui.state.writing, false);
  });
  }
}

test('Saving an unchecked valid profile stores it without enabling; empty/invalid disabled profiles still fail validation', async () => {
  const h = harness(); await h.open();
  await h.submit(); assert.equal(h.posts().length, 0);
  h.fill(fixture('frp', 'server')); await h.submit();
  assert.equal(h.posts().length, 1); assert.equal(h.posts()[0].body.enabled, false);
  assert.equal(h.ui.state.vpn.data.server.has_secret, true);
  assert.equal(h.ui.state.vpn.data.server.enabled, false);
  assert.equal(h.confirms.length, 0);
  assert.match(h.message(), /演示不启动进程/);
});

test('Reload, role switch and leaving discard unsaved switch/input drafts without POST', async () => {
  const h = harness(); await h.open(); h.fill(fixture('frp', 'server')); await h.switchTo(true);
  assert.equal(h.posts().length, 0);
  await h.open(); assert.equal(h.toggle().checked, false); assert.equal(h.field('secret').value, '');
  h.fill(fixture('frp', 'server')); await h.switchTo(true);
  h.ui.state.vpn.role = 'client'; h.ui.renderVpn();
  assert.equal(h.$('vpn-frp-client-enabled').checked, false);
  assert.equal(h.posts().length, 0);
  h.ui.closeVpn(); assert.equal(h.ui.state.vpn, null);
  assert.equal(h.ui.state.dirty.has('vpn-frp'), false);
  assert.equal(h.posts().length, 0);
});

test('Only enabled-server Save confirms WAN exposure; cancel preserves drafts and sends no POST', async () => {
  const h = harness(); await h.open(); h.fill(fixture('frp', 'server')); await h.switchTo(true);
  h.confirm(false); await h.submit();
  assert.equal(h.posts().length, 0); assert.equal(h.toggle().checked, true);
  assert.equal(h.ui.state.vpn.data.server.enabled, false); assert.equal(h.field('secret').value, secret);
  assert.match(h.confirms[0].title, /WAN1.*FRP/);
  assert.match(h.confirms[0].description, /所选 WAN.*入站访问/);
  assert(!JSON.stringify(h.confirms).includes(secret));
  h.confirm(true); await h.submit();
  assert.equal(h.posts().length, 1); assert.equal(h.posts()[0].body.enabled, true);
});

test('Missing-profile two-field compatibility API remains available but is never used by the UI', async () => {
  const h = harness(); await h.open();
  assert.throws(() => h.raw('frp', 'POST', { role: 'server', enabled: true }), { code: 'vpn_profile_required' });
  h.raw('frp', 'POST', { role: 'server', enabled: false, ...fixture('frp', 'server') });
  h.raw('frp', 'POST', { role: 'server', enabled: true });
  assert.equal(h.raw('frp').server.enabled, true);
  h.raw('frp', 'POST', { role: 'server', enabled: false });
  assert.equal(h.raw('frp').server.enabled, false);
  assert.equal(h.posts().length, 0);
});

test('Role/IPsec mutual exclusion remains intact without immediate UI writes', async () => {
  const h = harness();
  h.raw('frp', 'POST', { role: 'server', enabled: true, ...fixture('frp', 'server') });
  await h.open('frp', 'client'); assert.equal(h.toggle().disabled, true);
  assert.equal(h.form().querySelector('button[type="submit"]').disabled, false);
  for (const protocol of ['ikev2', 'ipsec']) for (const role of roles)
    h.raw(protocol, 'POST', { role, enabled: false, ...fixture(protocol, role) });
  h.raw('ikev2', 'POST', { role: 'server', enabled: true });
  for (const role of roles) assert.throws(() => h.raw('ipsec', 'POST', { role, enabled: true, ...fixture('ipsec', role) }), { code: 'vpn_protocol_conflict' });
});

test('WG disabled stale WAN2 profiles cannot restore controls, migrate memory or submit writes', async () => {
  for (const demo of [false, true]) {
    const h = harness({ demo });
    h.store.multiwan.enabled = true;
    h.store['vpn.wireguard'] = wireguardSavedData('wan2');
    h.store.multiwan.enabled = false;
    const before = JSON.stringify(h.store);
    h.ui.state.view = 'vpn-wireguard';
    await h.ui.loadVpn('vpn-wireguard', 'client');
    assert.equal(h.ui.state.vpn.data, null);
    assertWireguardControls(h);
    for (const role of roles) {
      const stale = { view: 'vpn-wireguard', role, data: h.store['vpn.wireguard'], dirty: true };
      h.ui.state.vpn = stale;
      h.ui.state.dirty.add('vpn-wireguard');
      h.ui.renderVpn();
      h.ui.syncVpnControls();
      assert.equal(stale.dirty, false);
      assert.equal(h.ui.state.dirty.has('vpn-wireguard'), false);
      assertWireguardControls(h);
      await assertWireguardRefusal(h, role, stale.data);
    }
    assert.equal(h.store['vpn.wireguard'].client.outlet, 'wan2', 'Disabled WG must not silently migrate a stale outlet.');
    assert.equal(JSON.stringify(h.store), before);
  }
});

test('Legacy false WAN access remains readable; explicit full Save migrates it without forcing enabled', async () => {
  const h = harness();
  h.raw('frp', 'POST', { role: 'server', enabled: false, ...fixture('frp', 'server') });
  // Seed an old stored profile, not a new POST: current full writes normalize
  // server WAN access to true, so they cannot create this historical state.
  h.store['vpn.frp'].server.allow_wan = false;
  await h.open(); assert(h.ui.validVpn('vpn-frp', h.ui.state.vpn.data));
  assert.equal(h.ui.state.vpn.data.server.allow_wan, false);
  await h.submit();
  assert.equal(h.posts()[0].body.allow_wan, true); assert.equal(h.posts()[0].body.enabled, false);
  assert.equal(h.ui.state.vpn.data.server.enabled, false);
});

for (const failure of ['GET failure', 'malformed GET', 'enabled mismatch', 'parameter mismatch', 'POST failure']) {
  test(`${failure}: one full Save, verified state only, no automatic POST retry`, async () => {
    const h = harness({ demo: false }); await h.open(); h.fill(fixture('frp', 'server')); await h.switchTo(true);
    if (failure === 'GET failure') h.failRead(new Error('read lost'));
    if (failure === 'malformed GET') h.intercept((value, call) => call.method === 'GET' ? {} : value);
    if (failure === 'enabled mismatch') h.intercept((value, call) => call.method === 'GET' ? { ...value, server: { ...value.server, enabled: false } } : value);
    if (failure === 'parameter mismatch') h.intercept((value, call) => call.method === 'GET' ? { ...value, server: { ...value.server, port: 7001 } } : value);
    if (failure === 'POST failure') h.failPost(Object.assign(new Error('write lost'), { code: 'NETWORK_ERROR' }));
    await h.submit();
    assert.equal(h.posts().length, 1); assert.equal(h.posts()[0].body.port, 7000);
    assert.equal(h.calls.at(-1).method, 'GET');
    assert.doesNotMatch(h.message(), /配置和启停设置已回读/);
    if (['GET failure', 'malformed GET'].includes(failure)) {
      assert.equal(h.ui.state.vpn.unverified, true); assert.equal(h.toggle().disabled, true);
      assert.equal(h.ui.state.vpn.data.server.enabled, false);
      assert.match(h.$('vpn-frp-server').querySelector('.vpn-state').textContent, /未核实/);
    }
    assert.equal(h.ui.state.writing, false); assert.equal(h.field('secret').value, '');
  });
}

test('Saved status does not change while full Save waits for GET, and the model never starts a process', async () => {
  const h = harness(); await h.open(); h.fill(fixture('frp', 'server')); await h.switchTo(true);
  let resolve;
  h.intercept((value, call) => call.method === 'GET' ? new Promise(done => { resolve = () => done(value); }) : value);
  const operation = h.submit();
  for (let i = 0; i < 8 && !resolve; i++) await Promise.resolve();
  assert(resolve); assert.equal(h.ui.state.writing, true);
  assert.equal(h.ui.state.vpn.data.server.enabled, false);
  assert.match(h.$('vpn-frp-server').querySelector('.vpn-state').textContent, /已停用/);
  assert.equal(h.toggle().checked, true, 'The switch represents the submitted draft, not optimistic saved state.');
  assert.equal(h.toggle().disabled, true);
  resolve(); await operation;
  assert.equal(h.ui.state.vpn.data.server.enabled, true); assert.equal(h.ui.state.vpn.data.server.running, false);
  assert.match(h.message(), /演示不启动进程/);
});
