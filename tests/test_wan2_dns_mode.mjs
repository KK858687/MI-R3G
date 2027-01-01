// SPDX-License-Identifier: GPL-2.0-only
// Isolated WAN2 DOM/demo behavior. No startup, fetch, CGI, services or device.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const read = file => readFileSync(new URL('../package/r3g-ui/files/www/' + file, import.meta.url), 'utf8');
const source = read('assets/app.js'), html = read('index.html');
const boot = /  createCharts\(\);\s+bindEvents\(\);\s+void bootstrap\(\);/;
assert(boot.test(source), 'Never bootstrap the application in this unit test.');
const roles = source.match(/\/\/ Confirmation and selection checkboxes[^\n]*\n([\s\S]*?)    const traffic = initTrafficView\(\);/)[1];
const copy = value => value === undefined ? undefined : JSON.parse(JSON.stringify(value));
const camel = key => key.replace(/-([a-z])/g, (_, letter) => letter.toUpperCase());

function harness() {
  const fields = new Map();
  let activeElement;
  class Node {
    constructor(tag = 'div') {
      Object.assign(this, { tagName: tag, id: '', value: '', checked: false, disabled: false,
        hidden: false, dataset: {}, children: [], attributes: new Map(), events: new Map(), textContent: '' });
      this.classList = { toggle() {}, add() {}, remove() {} };
    }
    setAttribute(key, value = '') {
      this.attributes.set(key, String(value));
      if (key.startsWith('data-')) this.dataset[camel(key.slice(5))] = String(value);
      if (['id', 'type', 'value'].includes(key)) this[key] = String(value);
      if (['disabled', 'hidden', 'checked'].includes(key)) this[key] = true;
    }
    getAttribute(key) { return key.startsWith('data-') ? this.dataset[camel(key.slice(5))] ?? null : this.attributes.get(key) ?? null; }
    hasAttribute(key) { return this.getAttribute(key) !== null; }
    removeAttribute(key) { this.attributes.delete(key); }
    append(...nodes) { for (const node of nodes) { node.remove(); node.parent = this; this.children.push(node); } }
    replaceChildren(...nodes) { this.children.forEach(node => { node.parent = null; }); this.children = []; this.append(...nodes); }
    remove() { if (this.parent) this.parent.children = this.parent.children.filter(node => node !== this); this.parent = null; }
    matches(selector) {
      const match = /^(\w+)?(?:\.([\w-]+))?(?:\[([\w-]+)(?:="([^"]*)")?\])?$/.exec(selector.trim());
      assert(match, 'Unsupported isolated DOM selector: ' + selector);
      return (!match[1] || this.tagName === match[1]) &&
        (!match[2] || (this.getAttribute('class') || '').split(/\s+/).includes(match[2])) && (!match[3] ||
        (match[4] === undefined ? this.hasAttribute(match[3]) : this.getAttribute(match[3]) === match[4]));
    }
    querySelectorAll(selector) {
      return this.children.flatMap(node => [...(selector.split(',').some(part => node.matches(part)) ? [node] : []), ...node.querySelectorAll(selector)]);
    }
    querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
    closest(selector) { for (let node = this; node; node = node.parent) if (node.matches(selector)) return node; return null; }
    addEventListener(name, callback) { this.events.set(name, [...(this.events.get(name) || []), callback]); }
    async emit(name, target = this) {
      for (const callback of this.events.get(name) || []) await callback({ target, preventDefault() {} });
      if (this.parent) await this.parent.emit(name, target);
    }
    focus() { activeElement = this; }
    blur() { if (activeElement === this) activeElement = null; }
  }
  for (const tag of html.matchAll(/<([a-z][\w-]*)\b([^>]*\bid="[^"]+"[^>]*)>/g)) {
    const node = new Node(tag[1]);
    for (const attr of tag[2].matchAll(/([^\s=/'">]+)(?:="([^"]*)")?/g)) node.setAttribute(attr[1], attr[2] || '');
    fields.set(node.id, node);
  }
  const $ = id => { assert(fields.has(id), 'Missing HTML ID ' + id); return fields.get(id); };
  const form = $('network-multiwan-fields');
  form.append($('multiwan-proto'));
  for (const key of ['mtu', 'macaddr', 'dns', 'peerdns']) {
    const row = new Node(); row.setAttribute('data-multiwan-optional', key);
    row.setAttribute('class', 'form-row');
    row.append($('multiwan-' + key)); form.append(row);
  }
  for (const [proto, keys] of [['pppoe', ['username', 'password']], ['static', ['ipaddr', 'netmask', 'gateway']]]) {
    for (const key of keys) {
      const row = new Node(); row.setAttribute('data-multiwan-proto', proto);
      row.setAttribute('class', 'form-row');
      const control = new Node(); control.setAttribute('class', 'field-control');
      control.append($('multiwan-' + key));
      if (key === 'password') control.append($('multiwan-password-clear'));
      row.append(control); form.append(row);
    }
  }
  const list = new Node(); list.setAttribute('data-dns-address-list', '');
  const firstRow = new Node(), add = new Node('button'); add.setAttribute('data-dns-add', '');
  const dnsRow = $('multiwan-dns').parent;
  firstRow.append($('multiwan-dns'), add); list.append(firstRow); dnsRow.append(list);
  $('multiwan-form').append(...['mode', 'primary', 'weight1', 'weight2'].map(key => $('multiwan-' + key)));
  const document = {
    getElementById: $, querySelector: selector => fields.get(selector.match(/^\[id="([^"]+)"\]$/)?.[1]) || null,
    querySelectorAll: selector => selector === '[data-network-tab]' ? ['tab-wan', 'tab-wan2', 'tab-lan'].map($) : [],
    createElement: tag => new Node(tag), createTextNode: text => Object.assign(new Node('#text'), { textContent: text }),
    get activeElement() { return activeElement; }
  };
  const context = vm.createContext({ document, URLSearchParams, TextEncoder, AbortController,
    navigator: { onLine: true }, window: { location: { search: '?demo=1', protocol: 'https:' }, setTimeout() { return 1; }, clearTimeout() {} },
    fetch() { assert.fail('No network transport is authorized in this test.'); } });
  vm.runInContext(source.replace(boot, `
    // Scope the write-access test double to this WAN2 form only.
    syncWriteAccess = () => syncMultiwanControls();
    askConfirm = async () => true;
    globalThis.ui = { state, api, demoData, demoRequest, validMultiwan, multiwanIssue,
      collectMultiwan, multiwanChanged, renderMultiwan, syncMultiwanControls, bindMultiwan,
      saveMultiwan, dnsAddressInputs, addDnsAddressInput, renderWAN2Redial, reportMultiwanReadback,
      dnsRouting, renderDnsRouting, setApi: callback => { api = callback; },
      bindSwitchRoles: () => { ${roles} } };`), context, { timeout: 1500 });
  const ui = context.ui, calls = [];
  ui.state.session = { authenticated: true };
  ui.state.view = 'network';
  ui.state.ready.add('network');
  ui.bindMultiwan(); ui.bindSwitchRoles();
  let intercept = value => value;
  const realApi = ui.api;
  ui.setApi(async (action, options = {}) => {
    const call = { action, method: options.method || 'GET', body: copy(options.body) };
    calls.push(call);
    return intercept(await realApi(action, options), call);
  });
  const inputs = () => ui.dnsAddressInputs('multiwan-dns');
  return { ui, $, calls, document, list, inputs, values: () => Array.from(inputs(), input => input.value),
    posts: () => calls.filter(call => call.method === 'POST'),
    intercept: fn => { intercept = fn; },
    edit: async (key, value) => { const node = $('multiwan-' + key); node[node.type === 'checkbox' ? 'checked' : 'value'] = value; await node.emit('change'); },
    load: async (proto = 'dhcp', overrides = {}) => {
      const request = { enabled: true, port: 'lan2', proto, mode: 'failover', primary: 'wan', weight1: 1, weight2: 1,
        peerdns: proto !== 'static', dns: ['1.1.1.1'] };
      if (proto === 'static') Object.assign(request, { ipaddr: '10.23.4.2', netmask: '255.255.255.0', gateway: '10.23.4.1' });
      if (proto === 'pppoe') Object.assign(request, { username: 'fixture-account', password: 'fixture-password' });
      await ui.demoRequest('multiwan', 'POST', request);
      Object.assign(ui.demoData().multiwan, overrides);
      ui.state.config.network = await ui.demoRequest('network', 'GET');
      ui.renderWAN2Redial(ui.state.config.network.wan);
      ui.state.multiwan = { data: await ui.demoRequest('multiwan', 'GET'), loading: false };
      ui.renderMultiwan();
      calls.length = 0;
      return ui.state.multiwan.data;
    }
  };
}

test('WAN2 IPv6 and DNS mode use the same native switch roles as WAN', () => {
  const { $ } = harness();
  for (const [first, second] of [['ipv6-wan-enabled', 'ipv6-wan2-enabled'], ['wan-peerdns', 'multiwan-peerdns']]) {
    assert.equal($(first).getAttribute('role'), 'switch');
    assert.equal($(second).getAttribute('role'), 'switch');
    assert.equal($(second).type, 'checkbox');
  }
  assert.match(html, /data-multiwan-optional="peerdns"[^]*?id="multiwan-peerdns"/);
  assert.match(html, /静态 IPv4 不会下发 DNS/);
  assert.doesNotMatch(html, /WAN2 不接收运营商下发的 DNS|目前仅保存 WAN2 的地址/);
});

test('WAN2 password fixture matches class tokens and resolves the real nested form-row ancestor', () => {
  const { $ } = harness(), input = $('multiwan-password');
  assert(input.matches('input[data-secret]'));
  assert.equal(input.parent.getAttribute('class'), 'field-control');
  const row = input.closest('.form-row');
  assert(row && row !== input.parent);
  assert.equal(row.getAttribute('data-multiwan-proto'), 'pppoe');
  assert.equal(input.closest('.form'), null, 'Class matching must not accept partial class names.');
  assert.equal(input.closest('.unrelated'), null, 'closest must not fabricate an ancestor.');
});

for (const proto of ['dhcp', 'pppoe', 'static']) {
  test(`${proto}: manual DNS persists, unchanged fields are omitted, automatic is protocol-aware`, async () => {
    const h = harness(), { ui, $ } = h;
    const saved = await h.load(proto);
    assert(ui.validMultiwan(saved));
    assert.equal($('multiwan-peerdns').parent.hidden, false);
    assert.equal($('multiwan-peerdns').disabled, proto === 'static');
    assert.equal(h.inputs().length, 2);
    assert.equal(h.inputs()[0].disabled, proto !== 'static');
    if (proto !== 'static') await h.edit('peerdns', false);
    h.inputs()[1].value = '9.9.9.9';
    await h.inputs()[1].emit('input');
    if (proto === 'pppoe') await h.edit('password', 'unsaved-fixture-secret');
    const body = copy(ui.collectMultiwan(saved, 'network'));
    assert.deepEqual(body.dns, ['1.1.1.1', '9.9.9.9']);
    assert.equal(body.peerdns, proto === 'static' ? undefined : false);
    assert.equal(await ui.saveMultiwan('network'), true);
    assert.deepEqual(h.posts()[0].body, body);
    assert.equal(ui.state.multiwan.data.peerdns, false);
    assert.equal($('multiwan-password').value, '', 'Readback must clear WAN2 password drafts through the real form-row.');
    assert.deepEqual(h.values(), ['1.1.1.1', '9.9.9.9']);
    const unchanged = ui.collectMultiwan(ui.state.multiwan.data, 'network');
    assert.equal(Object.hasOwn(unchanged, 'peerdns'), false);
    assert.equal(Object.hasOwn(unchanged, 'dns'), false);
    assert.equal(ui.multiwanChanged(unchanged, ui.state.multiwan.data), false);
    await ui.saveMultiwan('network');
    assert.equal(h.posts().length, 1);
    if (proto !== 'static') {
      await h.edit('peerdns', true);
      assert.deepEqual(h.values(), ['1.1.1.1', '9.9.9.9']);
      assert(h.inputs().every(input => input.disabled));
      assert.equal(await ui.saveMultiwan('network'), true);
      assert.equal(h.posts().at(-1).body.peerdns, true);
      assert.equal(Object.hasOwn(h.posts().at(-1).body, 'dns'), false);
      await h.edit('peerdns', false);
      assert.deepEqual(h.values(), ['1.1.1.1', '9.9.9.9']);
    } else {
      assert(ui.multiwanIssue({ ...ui.state.multiwan.data, peerdns: true }, saved));
      await assert.rejects(ui.demoRequest('multiwan', 'POST', { ...body, peerdns: true }), /静态/);
    }
  });

  test(`${proto}: DNS clear/minimum, policy omission, legacy empty configurations`, async () => {
    const h = harness(), { ui, $ } = h;
    await h.load(proto, { peerdns: false });
    for (const input of h.inputs()) input.value = '';
    await ui.saveMultiwan('network');
    assert.equal(h.posts().length, 0);
    assert.match($('notice-text').children[0].textContent, /至少一个/);
    if (proto !== 'static') {
      await h.edit('peerdns', true);
      assert.equal(await ui.saveMultiwan('network'), true);
      assert.deepEqual(h.posts()[0].body.dns, []);
      assert.equal(h.posts()[0].body.peerdns, true);
      assert.deepEqual(h.values(), ['', '']);
    }
    await h.load(proto, { peerdns: false, dns: [] });
    assert(ui.validMultiwan(ui.state.multiwan.data), 'Read old empty/manual values without invalidating the page.');
    $('wan2-default-route').checked = true;
    assert.equal(await ui.saveMultiwan('network'), true, 'Unrelated edits preserve old empty DNS.');
    assert.equal(Object.hasOwn(h.posts()[0].body, 'peerdns'), false);
    assert.equal(Object.hasOwn(h.posts()[0].body, 'dns'), false);
    ui.state.view = 'multiwan';
    $('multiwan-mode').value = 'balance'; $('multiwan-weight1').value = '3'; $('multiwan-weight2').value = '2';
    const policy = ui.collectMultiwan(ui.state.multiwan.data, 'multiwan');
    assert.equal(Object.hasOwn(policy, 'peerdns'), false);
    assert.equal(Object.hasOwn(policy, 'dns'), false);
    assert.equal(await ui.saveMultiwan('multiwan'), true);
    assert.equal(ui.state.multiwan.data.peerdns, false);
    assert.deepEqual(copy(ui.state.multiwan.data.dns), []);
  });
}

test('Static protocol change sets manual once; returning to DHCP/PPPoE keeps the draft', async () => {
  const h = harness(), { ui, $ } = h;
  await h.load();
  await h.edit('proto', 'static');
  assert.equal($('multiwan-peerdns').checked, false);
  assert.equal($('multiwan-peerdns').disabled, true);
  assert(h.inputs().every(input => !input.disabled));
  h.inputs()[1].value = '8.8.8.8';
  await h.edit('proto', 'pppoe');
  assert.equal($('multiwan-peerdns').checked, false);
  assert.equal($('multiwan-peerdns').disabled, false);
  await h.edit('peerdns', true);
  ui.syncMultiwanControls();
  assert.equal($('multiwan-peerdns').checked, true);
  assert.deepEqual(h.values(), ['1.1.1.1', '8.8.8.8']);
  await h.edit('peerdns', false);
  assert.deepEqual(h.values(), ['1.1.1.1', '8.8.8.8']);
});

test('Old responses hide/disable unsupported DNS mode and never submit a fabricated capability', async () => {
  const h = harness(), { ui, $ } = h;
  await h.load();
  delete ui.state.multiwan.data.peerdns;
  ui.renderMultiwan();
  assert(ui.validMultiwan(ui.state.multiwan.data));
  assert.equal($('multiwan-peerdns').parent.hidden, true);
  assert.equal($('multiwan-peerdns').disabled, true);
  $('multiwan-peerdns').checked = true;
  h.inputs()[0].value = '9.9.9.9';
  const body = ui.collectMultiwan(ui.state.multiwan.data, 'network');
  assert.equal(Object.hasOwn(body, 'peerdns'), false);
  assert.deepEqual(copy(body.dns), ['9.9.9.9']);
  ui.syncMultiwanControls();
  assert.equal(h.inputs()[0].disabled, false);
  assert.match($('multiwan-dns-note').textContent, /未提供 DNS 获取方式/);
  assert.equal($('multiwan-dns-note').hidden, false);
});

test('Optional mode is strictly boolean; new defaults are automatic, legacy false is preserved', async () => {
  const h = harness(), { ui } = h;
  assert.equal((await ui.demoRequest('multiwan', 'GET')).peerdns, true);
  await ui.demoRequest('multiwan', 'POST', { enabled: true, port: 'lan2', proto: 'dhcp',
    mode: 'failover', primary: 'wan', weight1: 1, weight2: 1 });
  assert.equal((await ui.demoRequest('multiwan', 'GET')).peerdns, true);
  const saved = await h.load();
  for (const value of [null, 0, 1, 'true', 'false', [], {}]) assert.equal(ui.validMultiwan({ ...saved, peerdns: value }), false);
  ui.demoData().multiwan.peerdns = false;
  const body = copy(ui.collectMultiwan(saved, 'network'));
  await ui.demoRequest('multiwan', 'POST', { ...body, primary: 'wan2' });
  assert.equal((await ui.demoRequest('multiwan', 'GET')).peerdns, false);
  await ui.demoRequest('multiwan', 'POST', { enabled: false });
  assert.equal((await ui.demoRequest('multiwan', 'GET')).peerdns, true);
});

test('Automatic mode retains an edited DNS draft and readback must include the submitted capability', async () => {
  const h = harness(), { ui } = h;
  await h.load('dhcp', { peerdns: false });
  h.inputs()[1].value = '9.9.9.9';
  await h.edit('peerdns', true);
  assert.deepEqual(h.values(), ['1.1.1.1', '9.9.9.9']);
  assert(h.inputs().every(input => input.disabled));
  assert.equal(await ui.saveMultiwan('network'), true);
  assert.equal(h.posts()[0].body.peerdns, true);
  assert.deepEqual(h.posts()[0].body.dns, ['1.1.1.1', '9.9.9.9']);
  const expected = { ...copy(ui.state.multiwan.data), peerdns: false };
  const old = copy(expected); delete old.peerdns;
  assert(ui.validMultiwan(old));
  assert.equal(ui.reportMultiwanReadback(expected, old), false, 'Capability loss is not a successful mode readback.');
});

test('Four DNS rows, locks and verification preserve drafts; mismatched mode cannot pass readback', async () => {
  const h = harness(), { ui, $ } = h;
  await h.load('dhcp', { peerdns: false });
  h.inputs()[1].value = '9.9.9.9';
  ui.addDnsAddressInput('multiwan-dns', '8.8.8.8');
  ui.addDnsAddressInput('multiwan-dns', '10.0.0.53');
  assert.equal(ui.addDnsAddressInput('multiwan-dns', '8.8.4.4'), null);
  assert.equal(h.inputs().length, 4);
  assert.equal(h.list.querySelector('[data-dns-add]').disabled, true);
  const draft = h.values();
  for (const lock of ['writing', 'verifying']) {
    if (lock === 'writing') ui.state.writing = true; else ui.state.multiwan.verifying = true;
    ui.syncMultiwanControls();
    assert.equal($('multiwan-peerdns').disabled, true);
    assert(h.inputs().every(input => input.disabled));
    assert.deepEqual(h.values(), draft);
    ui.state.writing = false; ui.state.multiwan.verifying = false;
  }
  ui.syncMultiwanControls();
  assert(h.inputs().every(input => !input.disabled));
  assert.equal(await ui.saveMultiwan('network'), true);
  await h.edit('peerdns', true);
  h.intercept((value, call) => call.action === 'multiwan' && call.method === 'GET' ? { ...value, peerdns: false } : value);
  assert.equal(await ui.saveMultiwan('network'), false);
  assert.match($('notice-text').children[0].textContent, /回读.*不一致/);
  assert.equal(h.posts().length, 2, 'Never retry a write to repair the readback.');
  assert.equal($('multiwan-peerdns').checked, false);
  assert.deepEqual(h.values(), draft);
});
