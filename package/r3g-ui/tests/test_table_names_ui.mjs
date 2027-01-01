// SPDX-License-Identifier: GPL-2.0-only
// Isolated DOM/model checks only. No bootstrap, network, CGI or device writes.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import vm from 'node:vm';
import { dnsUpstream } from '../../../tests/dns_fixed53_fixture.mjs';

export const HTML = readFileSync(new URL('../files/www/index.html', import.meta.url), 'utf8');
export const APP = readFileSync(new URL('../files/www/assets/app.js', import.meta.url), 'utf8');
const ADMIN = readFileSync(new URL('../files/www/assets/admin-pages.js', import.meta.url), 'utf8');
export const copy = value => JSON.parse(JSON.stringify(value));
const boot = /\n  createCharts\(\);\n  bindEvents\(\);\n  void bootstrap\(\);(?=\n\}\)\(\);)/;
assert.match(APP, boot, 'Production bootstrap must never run in these tests.');

class Element {
  constructor(tag, owner) {
    Object.assign(this, { tagName: tag, owner, _children: [], parent: null, attributes: new Map(), dataset: {},
      events: new Map(), className: '', id: '', type: '', value: '', checked: false, disabled: false, hidden: false,
      colSpan: 1, scrollTop: 0, scrollLeft: 0, files: [] });
    this.classList = {
      contains: name => this.className.split(/\s+/).includes(name),
      add: name => { if (!this.classList.contains(name)) this.className = (this.className + ' ' + name).trim(); },
      remove: name => { this.className = this.className.split(/\s+/).filter(item => item !== name).join(' '); },
      toggle: (name, force = !this.classList.contains(name)) => { this.classList[force ? 'add' : 'remove'](name); return force; }
    };
  }
  get children() { return this._children.filter(node => node.tagName !== '#text'); }
  get parentNode() { return this.parent; }
  get parentElement() { return this.parent; }
  get value() { return this._value ?? ''; }
  set value(value) { this._value = String(value); delete this._selectedIndex; }
  get options() { return this.children.filter(node => node.tagName === 'option'); }
  get selectedIndex() { return this._selectedIndex ?? this.options.findIndex(node => node.value === this.value); }
  set selectedIndex(index) {
    this.value = this.options[index]?.value ?? '';
    this._selectedIndex = index >= 0 && index < this.options.length ? index : -1;
  }
  get textContent() { return (this._text || '') + this._children.map(node => node.textContent).join(''); }
  set textContent(value) { this.replaceChildren(); this._text = String(value); }
  setAttribute(name, value = '') {
    value = String(value); this.attributes.set(name, value);
    if (['id', 'type', 'value'].includes(name)) this[name] = value;
    if (name === 'class') this.className = value;
    if (name === 'colspan') this.colSpan = Number(value);
    if (['checked', 'disabled', 'hidden', 'open'].includes(name)) this[name] = true;
    if (name.startsWith('data-')) this.dataset[name.slice(5).replace(/-([a-z])/g, (_, char) => char.toUpperCase())] = value;
  }
  getAttribute(name) {
    if (name.startsWith('data-')) return this.dataset[name.slice(5).replace(/-([a-z])/g, (_, char) => char.toUpperCase())] ?? null;
    if (name === 'class') return this.className || null;
    if (['id', 'type'].includes(name)) return this[name] || null;
    return this.attributes.get(name) ?? null;
  }
  hasAttribute(name) { return this.getAttribute(name) !== null; }
  removeAttribute(name) { this.attributes.delete(name); }
  append(...nodes) {
    for (let node of nodes) {
      if (typeof node !== 'object') node = this.owner.createTextNode(node);
      node.remove(); node.parent = this; this._children.push(node);
      if (this.tagName === 'select' && this.options.length === 1) this.value = node.value;
    }
  }
  prepend(...nodes) { const old = [...this._children]; this.replaceChildren(...nodes, ...old); }
  replaceChildren(...nodes) { this._children.forEach(node => { node.parent = null; }); this._children = []; this._text = ''; this.append(...nodes); }
  remove() { if (this.parent) this.parent._children = this.parent._children.filter(node => node !== this); this.parent = null; }
  insertBefore(node, before) {
    node.remove(); const index = this._children.indexOf(before);
    if (index < 0) this.append(node); else { node.parent = this; this._children.splice(index, 0, node); }
  }
  matches(selector) {
    const parts = selector.trim().split(/\s+(?![^\[]*\])/);
    if (parts.length > 1) {
      if (!this.matches(parts.pop())) return false;
      for (let parent = this.parent; parent; parent = parent.parent) if (parent.matches(parts.join(' '))) return true;
      return false;
    }
    const tag = /^[\w-]+/.exec(selector)?.[0];
    if (tag && this.tagName !== tag) return false;
    const tail = selector.slice(tag?.length || 0);
    for (const match of tail.matchAll(/([.#])([\w-]+)|\[([\w-]+)(?:=["']?([^\]"']*)["']?)?\]/g)) {
      if (match[1] === '.' && !this.classList.contains(match[2]) || match[1] === '#' && this.id !== match[2]) return false;
      if (match[3] && (this.getAttribute(match[3]) === null || match[4] !== undefined && this.getAttribute(match[3]) !== match[4])) return false;
    }
    assert(!/[:>+~]/.test(tail.replace(/\[[^\]]*\]/g, '')), 'Unsupported isolated selector ' + selector);
    return true;
  }
  querySelectorAll(selector) {
    const found = [], parts = selector.split(',');
    const walk = parent => { for (const child of parent.children) { if (parts.some(part => child.matches(part))) found.push(child); walk(child); } };
    walk(this); return found;
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  closest(selector) { for (let node = this; node; node = node.parent) if (node.matches(selector)) return node; return null; }
  contains(node) { for (; node; node = node.parent) if (node === this) return true; return false; }
  addEventListener(name, callback) { this.events.set(name, [...this.events.get(name) || [], callback]); }
  async emit(name) {
    if (this.disabled && ['click', 'input', 'change'].includes(name)) return;
    const event = { target: this, preventDefault() {}, stopPropagation() { this.stopped = true; } };
    for (let node = this; node; node = ['input', 'change'].includes(name) && !event.stopped ? node.parent : null)
      for (const callback of node.events.get(name) || []) await callback(event);
  }
  focus() { this.owner.activeElement = this; }
  showModal() { this.open = true; }
  close() { this.open = false; }
  click() { if (this.tagName === 'a') this.owner.downloads.push(this.download); else return this.emit('click'); }
}
export function makeDocument() {
  const document = new Element('document', null); document.owner = document; document.downloads = [];
  document.createElement = tag => new Element(tag, document);
  document.createElementNS = (_, tag) => document.createElement(tag);
  document.createTextNode = value => { const node = document.createElement('#text'); node._text = String(value); return node; };
  const ids = new Map(), query = document.querySelector.bind(document);
  document.getElementById = id => {
    const saved = ids.get(id); if (saved && document.contains(saved)) return saved;
    const found = query('[id="' + id + '"]'); if (found) ids.set(id, found); return found;
  };
  document.querySelector = selector => {
    const match = /^\[id="([^"]+)"\]$/.exec(selector);
    return match ? document.getElementById(match[1]) : query(selector);
  };
  const decode = text => text.replace(/&(?:amp|lt|gt|quot|#39);/g, value => ({ '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#39;': "'" })[value]);
  const stack = [document], voids = new Set(['input', 'link', 'meta', 'br', 'hr', 'img', 'col']);
  for (const token of HTML.matchAll(/<!--[\s\S]*?-->|<![^>]*>|<\/?[\w-]+(?:(?:"[^"]*")|(?:'[^']*')|[^'">])*\/?>|[^<]+/g)) {
    const value = token[0];
    if (value.startsWith('<!')) continue;
    if (!value.startsWith('<')) { stack.at(-1).append(decode(value)); continue; }
    const tag = /^<\/?([\w-]+)/.exec(value)[1];
    if (value.startsWith('</')) { assert.equal(stack.at(-1).tagName, tag); stack.pop(); continue; }
    const node = document.createElement(tag);
    for (const attr of value.slice(tag.length + 1, -1).matchAll(/([\w-]+)(?:="([^"]*)")?/g)) node.setAttribute(attr[1], decode(attr[2] || ''));
    stack.at(-1).append(node); if (!voids.has(tag) && !value.endsWith('/>')) stack.push(node);
  }
  assert.equal(stack.length, 1); document.body = document.querySelector('body'); return document;
}

const exports = `globalThis.ui = { state, CONFIG_VIEWS, PAGES, validConfig, validRecordName, api, demoData, demoRequest,
  syncRecordTable, syncRecordTables, recordNameInput, renderStaticRoutes, appendRoute, collectRoutes, toggleStaticRouteStatus,
  renderDhcpStatic, appendLease, collectDhcpStatic, renderDhcpBlacklist, appendBlacklistRow, collectDhcpBlacklist,
  renderDns, collectDns, collectDnsDomains, dnsSettingsMatch, routeTable, renderNat, appendNatRule,
  renderAddressGroups, renderUpnpStatus, renderUpnpSettings, renderArp, renderWol, renderDdnsTable,
  renderSecurityRules, openSecurityEditor, stageSecurityRule, collectSecurityRules, saveGroupDialog, bindSecurityRules,
  renderStatus, renderTrafficFamily, syncDnsControls, openDnsSubscriptionEditor, clearArpEditor,
  navigate, resetSessionState, syncWriteAccess, writeBlocked, bindEvents,
  setApi: value => { api = value; }, setConfirm: value => { askConfirm = value; },
  interceptImmediate: value => { commitImmediateToggle = value; },
  admin: () => adminPages, setConfigLoader: value => { loadConfiguration = value; } };`;
const script = new vm.Script(APP.replace(boot, `\n  scheduleStatus = () => {}; scheduleLogs = () => {};\n  ${exports}`), { filename: 'app.js' });
export function createUi(options = {}) {
  const document = makeDocument(), urls = [], revoked = [], timers = new Map(); let serial = 0;
  const window = { location: { search: options.demo === false ? '' : '?demo=1', protocol: 'https:', hostname: 'router.invalid', reload() {} },
    addEventListener() {}, scrollTo() {}, confirm: () => true,
    setTimeout: callback => { const id = ++serial; timers.set(id, callback); return id; }, clearTimeout: id => timers.delete(id) };
  const URLBoundary = class extends URL {};
  URLBoundary.createObjectURL = blob => { urls.push(blob); return 'blob:fixture-' + urls.length; };
  URLBoundary.revokeObjectURL = url => revoked.push(url);
  const context = vm.createContext({ window, document, navigator: { onLine: true }, URLSearchParams, URL: URLBoundary,
    TextEncoder, AbortController, Blob, performance: { now: () => 1 },
    fetch: options.fetch || (() => assert.fail('No real network is permitted.')) });
  vm.runInContext(ADMIN, context, { filename: 'admin-pages.js' }); script.runInContext(context, { timeout: 2000 });
  const ui = context.ui; ui.state.session = { authenticated: true, csrf: 'test-csrf' };
  if (options.api) ui.setApi(options.api);
  const $ = id => { const node = document.getElementById(id); assert(node, 'Missing fixture node ' + id); return node; };
  return { ui, $, document, urls, revoked, timers, window, bind: () => ui.bindEvents() };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  test('all static record headers have one first-column sequence and stable semantic roles; detail tables stay untouched', () => {
    const document = makeDocument();
    for (const table of document.querySelectorAll('.data-table')) {
      const headings = table.querySelector('thead').querySelectorAll('th');
      assert.equal(headings[0].textContent, '序号'); assert.equal(headings.filter(th => th.textContent === '序号').length, 1);
      assert(headings.every(th => /(?:^|\s)col-/.test(th.className)), table.className);
    }
    for (const table of document.querySelectorAll('.detail-table')) {
      assert.equal(table.querySelectorAll('.col-sequence').length, 0);
      assert(table.querySelectorAll('th').every(th => th.getAttribute('scope') === 'row'));
    }
  });

  test('read-only lists are numbered continuously without editable names and the numbering pass is idempotent', () => {
    const h = createUi(), data = h.ui.demoData().routes, body = h.$('routes-ipv4-body');
    h.ui.routeTable(body, [...data.ipv4, ...data.ipv4], 'ipv4');
    assert.deepEqual(body.children.map(row => row.children[0].textContent), ['1', '2']);
    h.ui.syncRecordTable(body); assert.equal(body.children[0].children.length, 8);
    assert.equal(body.querySelectorAll('input').length, 0); body.children[0].remove(); h.ui.syncRecordTable(body);
    assert.equal(body.children[0].children[0].textContent, '1');
    h.ui.routeTable(body, [], 'ipv4'); assert.equal(body.children[0].children[0].colSpan, 8);
    const headings = body.parent.querySelectorAll('th'); assert.equal(headings[1].className, 'col-protocol');
  });

  test('separate editor and record tbody sections share one visible sequence without counting hidden or colspan placeholders', () => {
    const h = createUi(), table = h.$('dns-blacklist-subscriptions').parent;
    const editor = h.$('dns-blacklist-subscription-editor'), data = h.$('dns-blacklist-subscriptions');
    data.replaceChildren();
    for (let index = 0; index < 2; index++) {
      const tr = h.document.createElement('tr');
      for (const value of ['订阅名称', 'https://example.org/' + index, '1', '未知', '操作']) {
        const td = h.document.createElement('td'); td.textContent = value; tr.append(td);
      }
      data.append(tr);
    }
    h.ui.syncRecordTable(data); assert.equal(editor.children[0].textContent, '—'); assert.deepEqual(data.children.map(row => row.children[0].textContent), ['1', '2']);
    editor.hidden = false; h.ui.syncRecordTable(data); assert.equal(editor.children[0].textContent, '1'); assert.deepEqual(data.children.map(row => row.children[0].textContent), ['2', '3']);
    editor.hidden = true; h.ui.syncRecordTables(table); assert.deepEqual(data.children.map(row => row.children[0].textContent), ['1', '2']);
    assert.equal(data.children[0].children[1].textContent, '订阅名称', 'Never reinterpret a data cell as a preexisting sequence.');
  });

  test('routes roundtrip an independent Chinese name and edit in the original numbered row', async () => {
    const h = createUi(), { ui } = h, data = copy(ui.demoData().routes);
    ui.state.view = 'static-routes'; ui.state.config['static-routes'] = data; ui.state.ready.add('static-routes'); ui.state.routeInterfaces = [['lan', '主 LAN']];
    ui.renderStaticRoutes(data); const row = ui.state.routeRows[0]; row.name.value = '办公网段';
    assert.equal(ui.collectRoutes().routes[0].name, '办公网段');
    await row.row.querySelector('.table-edit-toggle').emit('click');
    assert.equal(h.$('routes-editor').querySelector('tbody').children[0], row.row);
    assert.equal(row.row.children[1].className, 'col-name'); assert(row.row.children[1].contains(row.name));
    const actions = row.row.querySelector('.config-row-actions'); row.name.value = '取消中文草稿'; await actions.children[1].emit('click');
    assert.equal(row.name.value, '办公网段'); assert.equal(row.row.children[0].textContent, '1');
    row.name.value = '中'.repeat(22); assert.throws(() => ui.collectRoutes(), /64/);
  });

  test('DHCP Chinese display_name is independent of the preserved ASCII hostname; blacklist name is truly editable', async () => {
    const h = createUi(), { ui } = h, data = copy(ui.demoData().dhcp);
    ui.state.view = 'dhcp-static'; ui.state.config['dhcp-static'] = data; ui.state.ready.add('dhcp-static');
    ui.renderDhcpStatic(data); const row = ui.state.leaseRows[0]; row.displayName.value = '办公室打印机';
    const payload = copy(ui.collectDhcpStatic()); assert.equal(payload.leases[0].display_name, '办公室打印机'); assert.equal(payload.leases[0].name, 'Home-NAS');
    row.name.value = '中文不是主机名'; assert.throws(() => ui.collectDhcpStatic(), /主机名/); row.name.value = 'Home-NAS';
    await row.row.querySelector('.table-edit-toggle').emit('click'); assert(row.row.children[1].contains(row.displayName));
    assert.equal(row.row.children.length, 9); assert.equal(row.row.children[2].className, 'col-hostname');
    data.blacklist.ipv4 = [{ name: '访客手机', mac: '02:11:22:33:44:55', disabled: false }];
    ui.state.view = 'dhcp-blacklist'; ui.state.config['dhcp-blacklist'] = data; ui.state.ready.add('dhcp-blacklist');
    ui.state.timeGroupNames = []; ui.renderDhcpBlacklist(data);
    const blocked = ui.state.blacklistRows.ipv4[0]; blocked.name.value = '自定义中文';
    assert.equal(ui.collectDhcpBlacklist().blacklist.ipv4[0].name, '自定义中文');
    assert.equal(blocked.row.children[0].textContent, '1'); blocked.name.value = '\u0085'; assert.throws(() => ui.collectDhcpBlacklist(), /64/);
  });

  test('DNS names render and collect; independent readback rejects renamed or unmigrated records', () => {
    const h = createUi(), { ui } = h, data = copy(ui.demoData().dns);
    Object.assign(data, { upstreams: [dnsUpstream('1.1.1.1')],
      rules: [{ name: '办公解析', domain: 'office.example.org', mode: 'forward', target: 'default' }],
      overrides: [{ name: '家庭服务', domain: 'home.example.org', ip: '192.168.8.20' }] });
    ui.state.view = 'dns'; ui.state.config.dns = data; ui.state.ready.add('dns'); ui.renderDns(data);
    assert.equal(h.$('dns-rules-body').children[0].children.length, 6); assert.equal(h.$('dns-overrides-body').children[0].children.length, 5);
    ui.state.dnsRows[0].name.value = '中文转发'; ui.state.dnsOverrides[0].name.value = '中文覆盖';
    const payload = copy(ui.collectDns()); assert.equal(payload.rules[0].name, '中文转发'); assert.equal(payload.overrides[0].name, '中文覆盖');
    assert.equal(data.overrides[0].name, '家庭服务', 'Collecting edited names must not mutate the saved baseline.');
    const readback = { ...data, ...payload, overrides_status: 'managed-smartdns-include' };
    assert.equal(ui.dnsSettingsMatch(payload, readback), true);
    assert.equal(ui.dnsSettingsMatch(payload, { ...readback, rules: [{ ...payload.rules[0], name: '' }] }), false);
    assert.equal(ui.dnsSettingsMatch(payload, { ...readback, overrides_status: 'stored-dhcp-records-not-migrated' }), false);
    for (const value of ['中'.repeat(22), '\u0000', '\u0085', '\ud800']) assert.equal(ui.validConfig('dns', { ...data, rules: [{ ...data.rules[0], name: value }] }), false);
  });

  test('demo omission preserves names by route ID, DHCP identity and DNS domain rather than overwriting native identities', async () => {
    const { ui } = createUi(), store = ui.demoData();
    const routes = copy(store.routes.routes); delete routes[0].name;
    await ui.demoRequest('routes', 'POST', { routes }); assert.equal(store.routes.routes[0].name, '示例静态路由');
    const dhcp = copy(store.dhcp); delete dhcp.leases[0].display_name;
    await ui.demoRequest('dhcp', 'POST', dhcp); assert.equal(store.dhcp.leases[0].display_name, '家庭存储'); assert.equal(store.dhcp.leases[0].name, 'Home-NAS');
    Object.assign(store.dns, { overrides: [{ name: '内网服务', domain: 'home.example.org', ip: '192.168.8.20' }] });
    await ui.demoRequest('dns', 'POST', { overrides: [{ domain: 'HOME.EXAMPLE.ORG', ip: '192.168.8.21' }] }); assert.equal(store.dns.overrides[0].name, '内网服务');
  });

  test('demo DNS override names follow domain identity across reordered omissions, explicit names and new domains', async () => {
    const { ui } = createUi(), store = ui.demoData();
    const upstreams = [dnsUpstream('192.0.2.53', { group: 'office', saved_outlet: 'wan2', excluded: true }),
      dnsUpstream('tls.example.org', { id: 'native_tls', type: 'tls', editable: false, port: '853' })];
    Object.assign(store.dns, { upstreams: copy(upstreams), groups: ['default', 'office'], upstream_source: 'configured', transport: 'mixed', overrides: [
      { name: '服务甲', domain: 'a.example.org', ip: '192.168.8.20' },
      { name: '服务乙', domain: 'b.example.org', ip: '192.168.8.21' },
      { name: '应清空', domain: 'clear.example.org', ip: '192.168.8.22' }
    ] });
    const payload = { overrides: [
      { domain: 'b.example.org', ip: '192.168.8.31' },
      { name: '', domain: 'clear.example.org', ip: '192.168.8.32' },
      { name: '显式改名', domain: 'a.example.org', ip: '192.168.8.30' },
      { domain: 'new.example.org', ip: '192.168.8.33' }
    ] };
    const before = copy(payload);
    await ui.demoRequest('dns', 'POST', payload);
    assert.deepEqual(copy(store.dns.overrides), [
      { name: '服务乙', domain: 'b.example.org', ip: '192.168.8.31' },
      { name: '', domain: 'clear.example.org', ip: '192.168.8.32' },
      { name: '显式改名', domain: 'a.example.org', ip: '192.168.8.30' },
      { name: '', domain: 'new.example.org', ip: '192.168.8.33' }
    ]);
    assert.deepEqual(copy(store.dns.upstreams), upstreams, 'Override-only writes preserve native upstream IDs and metadata.');
    assert.deepEqual(payload, before, 'Inherited presentation metadata must not mutate the caller payload.');
    await ui.demoRequest('dns', 'POST', { overrides: [{ domain: 'a.example.org', ip: '192.168.8.40' },
      { domain: 'b.example.org', ip: '192.168.8.41' }] });
    assert.deepEqual(copy(store.dns.overrides).map(row => row.name), ['显式改名', '服务乙']);
  });

  test('demo DNS name inheritance leaves malformed override rows rejected without changing saved configuration', async () => {
    const { ui } = createUi(), store = ui.demoData(), before = copy(store.dns);
    for (const row of [null, [], 'home.example.org', {}, { domain: 42, ip: '192.168.8.20' }]) {
      await assert.rejects(ui.demoRequest('dns', 'POST', { overrides: [row] }));
      assert.deepEqual(copy(store.dns), before);
    }
  });

  test('immediate route/DHCP/blacklist actions preserve stored names and exclude unrelated unsaved name drafts', async () => {
    const h = createUi(), { ui } = h, calls = []; ui.interceptImmediate(async (view, payload) => { calls.push({ view, payload: copy(payload) }); });
    const routes = copy(ui.demoData().routes); ui.state.view = 'static-routes'; ui.state.ready.add('static-routes'); ui.state.config['static-routes'] = routes;
    ui.state.routeInterfaces = [['lan', '主 LAN']]; ui.renderStaticRoutes(routes); ui.state.routeRows[0].name.value = '未提交路由名称';
    await ui.toggleStaticRouteStatus(ui.state.routeRows[0]); assert.equal(calls[0].payload.routes[0].name, '示例静态路由');
    const dhcp = copy(ui.demoData().dhcp); ui.state.view = 'dhcp-static'; ui.state.ready.add('dhcp-static'); ui.state.config['dhcp-static'] = dhcp;
    ui.renderDhcpStatic(dhcp); ui.state.leaseRows[0].displayName.value = '未提交设备名称'; await ui.state.leaseRows[0].enabled.emit('click');
    assert.equal(calls[1].payload.leases[0].display_name, '家庭存储'); assert.equal(calls[1].payload.leases[0].name, 'Home-NAS');
    dhcp.blacklist.ipv4 = [{ name: '已保存黑名单', mac: '02:11:22:33:44:55', disabled: false }]; ui.state.view = 'dhcp-blacklist';
    ui.state.ready.add('dhcp-blacklist'); ui.state.config['dhcp-blacklist'] = dhcp; ui.state.timeGroupNames = []; ui.renderDhcpBlacklist(dhcp);
    await ui.state.blacklistRows.ipv4[0].enabled.emit('click'); assert.equal(calls[2].payload.blacklist.ipv4[0].name, '已保存黑名单');
  });

  test('WAN2 NAT header insertion remains aligned with protocol and ports across repeated numbered renders', () => {
    const h = createUi(), { ui } = h, data = copy(ui.demoData().nat); data.wan2_available = true;
    ui.state.view = 'nat'; ui.state.natSubview = 'ports'; ui.state.ready.add('nat'); ui.state.config.nat = data;
    for (let index = 0; index < 3; index++) {
      ui.renderNat(data); const headings = h.$('nat-rule-head').children;
      assert.deepEqual(headings.map(th => th.textContent), ['序号', '名称', '协议', '进接口', 'WAN 端口', 'LAN IPv4 地址', 'LAN 端口', '回环', '操作']);
      assert.equal(headings[3].className, 'nat-inlet-column col-ingress');
    }
  });

  test('security editors expose safe create-group sentinels for source and time without ever collecting them as references', () => {
    const h = createUi(), { ui } = h, key = 'connection-limits';
    ui.state.view = key; ui.state.config[key] = { available: true, reason: '', rules: [] }; ui.state.ready.add(key);
    ui.bindSecurityRules(key); ui.renderSecurityRules(key, ui.state.config[key], { time: [], ipv4: [], ipv6: [], mac: [] }); ui.openSecurityEditor(key);
    assert.equal(h.$(key + '-time-group').value, '');
    for (const field of ['group', 'time-group']) { const options = h.$(key + '-' + field).options; assert.equal(options.at(-1).value, '\u0001create'); assert.equal(options.at(-1).textContent, '新建…'); }
    h.$(key + '-name').value = '规则'; h.$(key + '-group').value = '\u0001create'; ui.stageSecurityRule(key);
    assert.equal(ui.state.security.rules.length, 0); assert(ui.state.security.editor);
    assert.equal(h.$(key + '-editor').children.length, 9); assert.equal(h.$(key + '-editor').children[1].className, 'col-name');
  });

  test('security inline rows do not repeat visible column labels and retain explicit accessible names', () => {
    const h = createUi();
    for (const key of ['connection-limits', 'mac-access']) {
      const editor = h.$(key + '-editor');
      assert.equal(editor.querySelectorAll('th').length, 0);
      for (const field of editor.querySelectorAll('input,select,textarea')) {
        if (field.type === 'checkbox') continue;
        assert(field.getAttribute('aria-label'), field.id + ' retains its accessible name');
        const label = field.closest('label');
        assert(!label._children.some(node => node.tagName === '#text' && node.textContent.trim()), field.id + ' has no repeated visible heading');
        assert(label.children.filter(node => node.tagName === 'span').every(node => node.hidden));
      }
    }
  });

  test('source/time group popup uses local drafts, saves once, independently rereads and selects only a verified name', async () => {
    for (const target of ['ipv6-groups', 'time-groups', 'mac-groups']) {
      const h = createUi(), { ui } = h, key = target === 'mac-groups' ? 'mac-access' : 'connection-limits';
      ui.state.view = key; ui.state.config[key] = { available: true, reason: '', rules: [] }; ui.state.ready.add(key);
      ui.bindSecurityRules(key); ui.renderSecurityRules(key, ui.state.config[key], { time: [], ipv4: [], ipv6: [], mac: [] });
      if (target === 'ipv6-groups') ui.state.security.tab = 'ipv6'; ui.openSecurityEditor(key);
      const select = h.$(key + (target === 'time-groups' ? '-time-group' : '-group'));
      const name = h.$(key + '-name'); name.value = '保留规则草稿'; select.value = '\u0001create'; await select.emit('change');
      assert.equal(ui.state.groupDialog.target, target); assert.equal(select.value, ''); assert.equal(h.$('group-dialog').open, true);
      h.$(target + '-name').value = '中文分组';
      if (target !== 'time-groups') h.$(target + '-addresses').value = target === 'mac-groups' ? '02:11:22:33:44:55' : '2001:db8::/64';
      let stored = [], calls = [];
      ui.setApi(async (action, request = {}) => {
        calls.push(request.method || 'GET');
        if (request.method === 'POST') { stored = copy(request.body.groups); return { applied: true }; }
        return { groups: copy(stored) };
      });
      await ui.saveGroupDialog(); assert.deepEqual(calls, ['GET', 'POST', 'GET']); assert.equal(ui.state.groupDialog, null);
      assert.equal(select.value, '中文分组'); assert.equal(name.value, '保留规则草稿'); assert.equal(ui.state.security.rules.length, 0);
      assert.equal(select.options.at(-1).value, '\u0001create');
    }
  });

  test('group readback failure leaves the editor uncertain and never repeats a committed POST', async () => {
    const h = createUi(), { ui } = h, key = 'mac-access'; ui.state.view = key; ui.state.ready.add(key);
    ui.state.config[key] = { available: true, reason: '', rules: [] }; ui.bindSecurityRules(key);
    ui.renderSecurityRules(key, ui.state.config[key], { time: [], ipv4: [], ipv6: [], mac: [] }); ui.openSecurityEditor(key);
    const select = h.$(key + '-group'); select.value = '\u0001create'; await select.emit('change');
    h.$('mac-groups-name').value = '未核实分组'; h.$('mac-groups-addresses').value = '02:11:22:33:44:55';
    const calls = []; ui.setApi(async (action, request = {}) => { calls.push(request.method || 'GET'); return request.method === 'POST' ? { applied: true } : { groups: [] }; });
    await ui.saveGroupDialog(); assert.equal(ui.state.groupDialog.uncertain, true); assert.equal(select.value, '');
    assert.equal(h.$('mac-groups-stage').disabled, true); await ui.saveGroupDialog(); assert.deepEqual(calls, ['GET', 'POST', 'GET']);
  });

  test('DNS and connection.limits alone accept 64 KiB UTF-8 JSON; ordinary and refresh actions remain 16 KiB', async () => {
    const requests = [], h = createUi({ demo: false, fetch: async (url, request) => {
      requests.push({ url, ...request }); return { ok: true, status: 200, text: async () => JSON.stringify({ ok: true, data: { fixture: true } }) };
    } });
    const payload = maximum => {
      const empty = Buffer.byteLength(JSON.stringify({ value: '' })), size = maximum - empty;
      return { value: '中'.repeat(Math.floor(size / 3)) + 'x'.repeat(size % 3) };
    };
    for (const action of ['dns', 'connection.limits', 'network', 'mac.access', 'dns.refresh']) {
      const maximum = ['dns', 'connection.limits'].includes(action) ? 65536 : 16384;
      await h.ui.api(action, { method: 'POST', body: payload(maximum) }); assert.equal(Buffer.byteLength(requests.at(-1).body), maximum);
      await assert.rejects(h.ui.api(action, { method: 'POST', body: payload(maximum + 1) }), error => error.code === 'BODY_TOO_LARGE');
    }
    assert.equal(requests.length, 5); assert(requests.every(request => request.headers['X-CSRF-Token'] === 'test-csrf'));
  });

  test('bound connection-limit form performs the dedicated locked POST, config GET and reference GET verification', async () => {
    const requests = [], data = { available: true, reason: '', rules: [{ name: '办公终端', enabled: true, source_type: 'ipv4',
      addresses: ['192.168.8.2'], group: '', tcp_limit: 10, udp_limit: 20, outlet: 'all', schedule: { mode: 'group', name: '' } }] };
    const h = createUi({ api: async (action, request = {}) => {
      requests.push({ action, method: request.method || 'GET', body: request.body ? copy(request.body) : undefined });
      if (action === 'connection.limits') {
        if (request.method === 'POST') { data.rules = copy(request.body.rules); return { applied: true }; }
        return copy(data);
      }
      assert(['ip.groups', 'ipv6.groups', 'mac.groups', 'time.groups'].includes(action)); return { groups: [] };
    } });
    h.bind(); const { ui } = h, key = 'connection-limits'; ui.state.view = key; ui.state.ready.add(key); ui.state.config[key] = copy(data);
    ui.renderSecurityRules(key, data, { time: [], ipv4: [], ipv6: [], mac: [] });
    const input = h.$(key + '-body').querySelector('input'); input.value = '123'; await input.emit('input');
    await h.$(key + '-form').emit('submit');
    assert.deepEqual(requests.map(request => request.action + '/' + request.method), ['connection.limits/POST', 'connection.limits/GET',
      'time.groups/GET', 'mac.groups/GET', 'ip.groups/GET', 'ipv6.groups/GET']);
    assert.equal(ui.state.config[key].rules[0].tcp_limit, 123); assert.equal(ui.state.dirty.has(key), false); assert.equal(ui.state.writing, false);
    assert.match(h.$('notice-text').textContent, /保存并回读核实/);
  });
}
