// SPDX-License-Identifier: GPL-2.0-only
// Isolated DOM/transport contracts only: no browser, network, CGI, firmware write or hardware is exercised.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const html = readFileSync(new URL('../package/r3g-ui/files/www/index.html', import.meta.url), 'utf8');
const source = readFileSync(new URL('../package/r3g-ui/files/www/assets/admin-pages.js', import.meta.url), 'utf8');
const pageMarkup = html.slice(html.indexOf('<section id="view-maintenance"'), html.indexOf('<section id="view-logs"'));
const BOARD = 'xiaomi,mi-router-3g', HASH = 'ab'.repeat(32), TOKEN = 'c'.repeat(64);
const id = number => number.toString(16).padStart(32, '0');
const copy = value => JSON.parse(JSON.stringify(value));
const entry = (number, username, extra = {}) => ({ id: id(number), name: '', username, password_set: true, start: null, expires: null, ...extra });
const requiredFiles = ['/etc/config/network', '/etc/config/wireless', '/etc/config/system', '/etc/config/dhcp', '/etc/config/firewall'];
const backupPaths = [...requiredFiles, '/etc/config/smartdns', '/etc/config/ddns', '/etc/config/upnpd', '/etc/config/mwan3',
  ...['nat-policies', 'mac-groups', 'ipv6-groups', 'time-groups', 'connection-limits', 'mac-access'].map(name => '/etc/r3g-ui/' + name + '.json'),
  ...['frp', 'pptp', 'l2tp', 'ikev2', 'ipsec', 'wireguard'].flatMap(protocol => ['server', 'client'].map(role => '/etc/r3g-ui/vpn-' + protocol + '-' + role + '.json')),
  '/etc/r3g-ui/vpn-accounts.json'];
const backup = { backup: { format: 'r3g-lite-settings-v1', board: BOARD,
  files: Object.fromEntries(backupPaths.map(path => [path, requiredFiles.includes(path) ? 'config isolated_fixture\n' : null])) } };
backup.backup.files['/etc/r3g-ui/vpn-accounts.json'] = '{"accounts":[]}';
const deferred = () => { let resolve, reject; const promise = new Promise((yes, no) => { resolve = yes; reject = no; }); return { promise, resolve, reject }; };

class Element {
  constructor(tag, owner) {
    this.tagName = tag.toLowerCase(); this.owner = owner; this.children = []; this.parent = null;
    this.attrs = new Map(); this.dataset = {}; this.listeners = new Map(); this.className = '';
    this.type = ''; this._value = ''; this.files = []; this.checked = false; this.disabled = false; this.hidden = false;
  }
  get value() { return this._value; }
  set value(value) { this._value = String(value); if (this.type === 'file' && this._value === '') this.files = []; }
  setAttribute(name, value = '') {
    this.attrs.set(name, String(value));
    if (['id', 'type', 'value'].includes(name)) this[name] = String(value);
    if (name === 'class') this.className = String(value);
    if (['checked', 'disabled', 'hidden'].includes(name)) this[name] = true;
    if (name.startsWith('data-')) this.dataset[name.slice(5).replace(/-([a-z])/g, (_, char) => char.toUpperCase())] = String(value);
  }
  getAttribute(name) {
    if (name.startsWith('data-')) return this.dataset[name.slice(5).replace(/-([a-z])/g, (_, char) => char.toUpperCase())] ?? null;
    return ['id', 'type'].includes(name) ? this[name] || null : this.attrs.get(name) ?? null;
  }
  append(...values) {
    for (let value of values) {
      if (typeof value === 'string') { const text = new Element('#text', this.owner); text._text = value; value = text; }
      value.remove(); value.parent = this; this.children.push(value);
    }
  }
  replaceChildren(...values) { this.children.forEach(child => { child.parent = null; }); this.children = []; this._text = ''; this.append(...values); }
  remove() { if (this.parent) { this.parent.children = this.parent.children.filter(child => child !== this); this.parent = null; } }
  set textContent(value) { this.replaceChildren(); this._text = String(value); }
  get textContent() { return (this._text || '') + this.children.map(child => child.textContent).join(''); }
  matches(selector) {
    const match = /^(?:([\w-]+)|#([\w-]+))?(?:\[([\w-]+)(?:="([^"]*)")?\])?$/.exec(selector.trim());
    assert(match, 'Unsupported isolated selector: ' + selector);
    return (!match[1] || this.tagName === match[1]) && (!match[2] || this.id === match[2]) &&
      (!match[3] || (this.getAttribute(match[3]) !== null && (match[4] === undefined || this.getAttribute(match[3]) === match[4])));
  }
  querySelectorAll(selector) {
    const parts = selector.split(','), found = [];
    const walk = parent => { for (const child of parent.children) { if (parts.some(part => child.matches(part))) found.push(child); walk(child); } };
    walk(this); return found;
  }
  addEventListener(type, callback) { this.listeners.set(type, [...(this.listeners.get(type) || []), callback]); }
  async emit(type) {
    if (this.disabled && ['click', 'change', 'input'].includes(type)) return;
    const event = { target: this, preventDefault() {} };
    for (const callback of this.listeners.get(type) || []) await callback(event);
  }
  click() { if (this.tagName === 'a') this.owner.downloads.push({ href: this.href, filename: this.download }); else return this.emit('click'); }
  focus() { this.owner.focused = this; }
}
class Document {
  constructor() { this.body = new Element('body', this); this.downloads = []; }
  createElement(tag) { return new Element(tag, this); }
  getElementById(value) { return this.body.querySelectorAll('#' + value)[0] || null; }
  querySelectorAll(selector) { return this.body.querySelectorAll(selector); }
}
function parseMarkup(document, text) {
  const stack = [document.body], voidTags = new Set(['input', 'br', 'hr', 'img', 'meta', 'link']);
  for (const token of text.matchAll(/<\/?[\w-]+(?:"[^"]*"|'[^']*'|[^'">])*\/?\s*>|[^<]+/g)) {
    const value = token[0];
    if (!value.startsWith('<')) { stack.at(-1).append(value); continue; }
    const tag = /^<\/?([\w-]+)/.exec(value)[1];
    if (value.startsWith('</')) { assert.equal(stack.at(-1).tagName, tag); stack.pop(); continue; }
    const element = document.createElement(tag);
    const attributes = value.slice(value.indexOf(tag) + tag.length, value.lastIndexOf('>'));
    for (const attribute of attributes.matchAll(/([\w-]+)(?:="([^"]*)")?/g)) element.setAttribute(attribute[1], attribute[2] || '');
    stack.at(-1).append(element);
    if (!voidTags.has(tag) && !value.endsWith('/>')) stack.push(element);
  }
  assert.equal(stack.length, 1);
}

function harness(options = {}) {
  const document = new Document(); parseMarkup(document, pageMarkup);
  const state = { epoch: 1, writing: false, dialogOpen: false, session: { authenticated: true, csrf: 'csrf-isolated' },
    ready: new Set(), dirty: new Set(), controllers: new Set() };
  let store = copy(options.accounts || [entry(1, '中文账号'), entry(2, 'second')]);
  let maintenanceData = { available: true, board: BOARD, backup_available: true, restore_available: true, firmware_available: true, job: null, stage: null };
  let serial = 100, pages, reloads = 0, confirmAnswer = true;
  const requests = [], rawRequests = [], errors = [], notices = [], confirmations = [], urls = [], revoked = [], timeouts = [];
  const $ = value => document.getElementById(value);
  async function defaultApi(action, request) {
    const method = request.method || 'GET';
    if (action === 'vpn.accounts' && method === 'GET') return { available: true, integrated: false, accounts: copy(store) };
    if (action === 'vpn.accounts' && method === 'POST') {
      store = request.body.accounts.map(account => ({ id: account.id || id(serial++), name: account.name ?? '', username: account.username, start: account.start, expires: account.expires, password_set: true }));
      return { applied: true, accounts: copy(store) };
    }
    if (action === 'vpn.accounts.reveal') return { id: request.body.id, password: 'a' };
    if (action === 'maintenance') return copy(maintenanceData);
    if (action === 'maintenance.backup') return copy(backup);
    if (action === 'maintenance.cancel') return { cancelled: true };
    if (action === 'maintenance.commit') { maintenanceData.job = { state: 'queued', owned: true }; return { queued: true }; }
    throw new Error('Unexpected test API action: ' + action);
  }
  const ctx = {
    state, $, all: (selector, root = document) => root.querySelectorAll(selector), demo: Boolean(options.demo),
    secureTransport: () => options.secure !== false, online: () => options.online !== false,
    clearSecrets: root => root.querySelectorAll('[data-secret]').forEach(input => { input.value = ''; }),
    flash: (message, kind) => notices.push({ message, kind }),
    handleError: (error, context) => errors.push({ message: error.message, code: error.code, context }),
    askConfirm: async configuration => { confirmations.push(configuration); return confirmAnswer; },
    modeText: (device, demo) => options.demo ? demo : device,
    writeBlocked: () => !state.session.authenticated ? '请先登录。' : options.secure === false ? '请使用 HTTPS。' : options.online === false ? '当前离线。' :
      state.writing || state.dialogOpen ? '已有操作。' : '',
    syncWriteAccess: () => pages?.sync(),
    api: async (action, request = {}) => {
      requests.push({ action, method: request.method || 'GET', body: request.body ? copy(request.body) : undefined });
      return options.api ? options.api(action, request, defaultApi) : defaultApi(action, request);
    }
  };
  const rawFetch = async (url, request) => {
    rawRequests.push({ url, ...request, registered: [...state.controllers].some(controller => controller.signal === request.signal), writing: state.writing });
    if (options.fetch) return options.fetch(url, request);
    return { ok: true, status: 200, text: async () => JSON.stringify({ ok: true, data: { kind: request.headers['X-R3G-Upload-Kind'], token: TOKEN,
      sha256: HASH, size: request.body.size, validated: true, board: BOARD, ...options.stage } }) };
  };
  const window = { location: { reload: () => { reloads++; } }, setTimeout: (callback, delay) => { timeouts.push(delay); return setTimeout(callback, delay); }, clearTimeout };
  const context = vm.createContext({ window, document, TextEncoder, AbortController, Blob, Date, fetch: rawFetch,
    URL: { createObjectURL: blob => { const url = 'blob:isolated-' + urls.length; urls.push({ url, blob }); return url; }, revokeObjectURL: url => revoked.push(url) } });
  vm.runInContext(source, context, { filename: 'admin-pages.js' });
  pages = window.R3GAdminPages.create(ctx);
  return { pages, state, $, document, ctx, requests, rawRequests, errors, notices, confirmations, urls, revoked, timeouts,
    get store() { return copy(store); }, set store(value) { store = copy(value); }, set maintenance(value) { maintenanceData = copy(value); },
    set confirm(value) { confirmAnswer = value; }, get reloads() { return reloads; } };
}
const accountRows = h => h.$('vpn-accounts-body').children.filter(row => row.dataset.accountId !== undefined);
const control = (row, name) => row.querySelectorAll('[data-account-field="' + name + '"]')[0];
const action = (row, name) => row.querySelectorAll('[data-account-action="' + name + '"]')[0];
async function change(input, value) { input.value = value; await input.emit('input'); }
async function newDraft(h, username = '新增中文', password = 'a') {
  await h.$('vpn-accounts-add').emit('click');
  const row = accountRows(h).at(-1); await change(control(row, 'username'), username); await change(control(row, 'password'), password); return row;
}
function selected(h, kind, file = {}) {
  const input = h.$('maintenance-' + kind + '-file');
  const value = { size: kind === 'backup' ? 200 : 4096, name: kind === 'backup' ? 'settings.json' : 'sysupgrade.bin', text: async () => JSON.stringify(backup), ...file };
  input.files = [value]; input._value = 'C:\\fakepath\\' + value.name; return { input, file: value };
}
async function staged(h, kind = 'firmware') { await h.pages.enter('maintenance'); const picked = selected(h, kind); await picked.input.emit('change'); return picked; }
async function acknowledge(h, kind = 'firmware') {
  await change(h.$('maintenance-' + kind + '-confirm'), kind === 'firmware' ? 'UPGRADE R3G V1' : 'RESTORE R3G V1');
  h.$('maintenance-' + kind + '-ack').checked = true; await h.$('maintenance-' + kind + '-ack').emit('input');
}

test('admin HTML keeps navigation order, seven inline columns and separate custom name/login metadata', () => {
  assert.match(html, /<script src="assets\/admin-pages\.js" defer><\/script>\s*<script src="assets\/app\.js" defer>/);
  const system = html.slice(html.indexOf('<div id="system-nav-items"'), html.indexOf('</div>', html.indexOf('<div id="system-nav-items"')));
  assert.match(system, /data-view="system"[\s\S]*data-view="maintenance"[\s\S]*data-view="logs"/);
  const vpn = html.slice(html.indexOf('<div id="vpn-nav-items"'), html.indexOf('</div>', html.indexOf('<div id="vpn-nav-items"')));
  assert.match(vpn, /data-view="vpn-accounts"/);
  const header = /<table class="data-table route-editor-table vpn-accounts-table"><thead><tr>([\s\S]*?)<\/tr><\/thead>/.exec(pageMarkup);
  assert(header); assert.deepEqual([...header[1].matchAll(/<th[^>]*>([^<]*)<\/th>/g)].map(match => match[1]), ['序号', '名称', '账号', '密码', '开始', '到期', '操作']);
  assert.match(header[1], /class="col-name"/); assert.match(header[1], /class="col-username"/);
  assert.match(pageMarkup, /尚未绑定各 VPN 协议/); assert.match(pageMarkup, /不支持 R3G v2/);
  assert.match(pageMarkup, /不含管理员密码、NAND 原始内容或校准分区/);
  assert.match(pageMarkup, /最多 32 个账号/); assert.match(pageMarkup, /短密码/);
  assert.doesNotMatch(source, /localStorage|sessionStorage|indexedDB|document\.cookie|console\./);
  const h = harness(); assert.deepEqual(Object.keys(h.pages).sort(), ['enter', 'leave', 'reset', 'sync']);
});

test('account GET exposes metadata and sequential row numbers without revealing any password', async () => {
  const h = harness({ accounts: [entry(1, '中文账号', { start: 4000000000 }), entry(2, 'second', { expires: 1 })] });
  await h.pages.enter('vpn-accounts');
  const rows = accountRows(h); assert.equal(rows.length, 2);
  assert.deepEqual(rows.map(row => row.children[0].textContent), ['1', '2']);
  assert.match(rows[0].textContent, /中文账号/); assert.match(rows[0].textContent, /未开始（元数据）/);
  assert.match(rows[1].textContent, /已到期（元数据）/);
  assert.equal(h.requests.filter(request => request.action === 'vpn.accounts.reveal').length, 0);
  assert(rows.every(row => control(row, 'password').value === '' && control(row, 'password').type === 'password'));
});

test('Chinese account plus one-character weak password saves immediately and rereads a server stable ID', async () => {
  const h = harness(); await h.pages.enter('vpn-accounts');
  const row = await newDraft(h, '张三', 'a'); assert.equal(row.children.length, 7); assert.equal(h.confirmations.length, 0);
  await change(control(row, 'name'), '同事备注');
  assert.equal(h.requests.filter(request => request.method === 'POST').length, 0, 'adding a draft must not write');
  await action(row, 'save').emit('click');
  const posted = h.requests.find(request => request.method === 'POST');
  assert.equal(posted.action, 'vpn.accounts'); assert.equal(posted.body.accounts.length, 3);
  assert.deepEqual(posted.body.accounts.slice(0, 2).map(account => account.id), [id(1), id(2)]);
  assert(posted.body.accounts.slice(0, 2).every(account => !('password' in account)));
  assert.deepEqual(posted.body.accounts[2], { name: '同事备注', username: '张三', password: 'a', start: null, expires: null });
  assert.equal(h.requests.at(-1).method, 'GET'); assert.equal(accountRows(h).at(-1).dataset.accountId, id(100));
  assert.equal(h.state.writing, false); assert.equal(h.state.dirty.has('vpn-accounts'), false);
  assert(accountRows(h).every(item => control(item, 'password').value === ''));
});

test('a newly typed password can be shown/hidden locally without issuing a reveal request', async () => {
  const h = harness({ accounts: [] }); await h.pages.enter('vpn-accounts'); const row = await newDraft(h, '测试', 'x');
  assert.equal(action(row, 'reveal').disabled, false); await action(row, 'reveal').emit('click'); assert.equal(control(row, 'password').type, 'text');
  await action(row, 'reveal').emit('click'); assert.equal(control(row, 'password').type, 'password');
  assert.equal(h.requests.filter(request => request.method === 'POST').length, 0);
});

test('editing replaces the original inline row and preserves unrelated stable IDs and passwords', async () => {
  const h = harness(); await h.pages.enter('vpn-accounts'); const row = accountRows(h)[0];
  await action(row, 'edit').emit('click'); assert.equal(accountRows(h)[0], row); assert.equal(accountRows(h).length, 2);
  await change(control(row, 'name'), '办公室中文');
  await action(row, 'save').emit('click');
  const posted = h.requests.find(request => request.method === 'POST').body.accounts;
  assert.equal(posted[0].id, id(1)); assert.equal(posted[0].name, '办公室中文'); assert.equal(posted[0].username, '中文账号'); assert(!('password' in posted[0]));
  assert.deepEqual(posted[1], { id: id(2), name: '', username: 'second', start: null, expires: null });
});

test('UTF-8 limits are bytes, permit short/weak secrets, and reject controls without a request', async () => {
  const h = harness({ accounts: [] }); await h.pages.enter('vpn-accounts');
  const row = await newDraft(h, '中'.repeat(21) + 'a', '中'.repeat(42) + 'ab');
  await action(row, 'save').emit('click'); assert.equal(h.store.length, 1);
  const other = await newDraft(h, '文'.repeat(22), 'a'); await action(other, 'save').emit('click');
  const posts = () => h.requests.filter(request => request.method === 'POST'); assert.equal(posts().length, 1);
  await change(control(other, 'username'), 'ok'); await change(control(other, 'password'), '中'.repeat(43)); await action(other, 'save').emit('click');
  assert.equal(posts().length, 1);
  await change(control(other, 'password'), 'a\n'); await action(other, 'save').emit('click'); assert.equal(posts().length, 1);
  await change(control(other, 'password'), 'a'); await change(control(other, 'username'), '名\u0085'); await action(other, 'save').emit('click'); assert.equal(posts().length, 1);
  assert(h.errors.every(error => error.code === 'VALIDATION'));
});

test('the 32-account ceiling and malformed/duplicate stable IDs fail closed', async () => {
  const h = harness({ accounts: Array.from({ length: 32 }, (_, index) => entry(index + 1, '账号' + index)) });
  await h.pages.enter('vpn-accounts'); assert.equal(h.$('vpn-accounts-add').disabled, true); assert.equal(accountRows(h).length, 32);
  const invalid = harness({ accounts: [entry(1, 'one'), entry(1, 'two')] }); await invalid.pages.enter('vpn-accounts');
  assert.equal(invalid.$('vpn-accounts-add').disabled, true); assert.equal(invalid.errors.length, 1);
});

test('datetime-local empty values roundtrip as null, ordered times as integer metadata', async () => {
  const h = harness({ accounts: [] }); await h.pages.enter('vpn-accounts'); const row = await newDraft(h);
  await change(control(row, 'start'), '2027-01-02T03:04:05'); await change(control(row, 'expires'), '2027-01-01T03:04:05');
  await action(row, 'save').emit('click'); assert.equal(h.requests.filter(request => request.method === 'POST').length, 0);
  await change(control(row, 'expires'), ''); await action(row, 'save').emit('click');
  const posted = h.requests.find(request => request.method === 'POST').body.accounts[0];
  assert.equal(posted.start, new Date('2027-01-02T03:04:05').getTime() / 1000); assert.equal(posted.expires, null);
});

test('failed saves retain the inline draft and password; manual reread is required, never an automatic write retry', async () => {
  let fail = true;
  const h = harness({ api: (name, request, defaults) => {
    if (name === 'vpn.accounts' && request.method === 'POST' && fail) { fail = false; throw Object.assign(new Error('isolated failure'), { code: 'NETWORK_ERROR' }); }
    return defaults(name, request);
  } });
  await h.pages.enter('vpn-accounts'); const row = await newDraft(h, '不丢草稿', 'x'); await action(row, 'save').emit('click');
  assert.equal(control(row, 'username').value, '不丢草稿'); assert.equal(control(row, 'password').value, 'x');
  assert.equal(action(row, 'save').disabled, true); assert.equal(h.state.writing, false);
  assert.equal(h.requests.filter(request => request.method === 'POST').length, 1);
  await h.$('vpn-accounts-refresh').emit('click'); const preserved = accountRows(h).at(-1);
  assert.equal(control(preserved, 'password').value, 'x'); assert.equal(control(preserved, 'username').value, '不丢草稿');
  assert.equal(action(preserved, 'save').disabled, false); assert.equal(h.requests.filter(request => request.method === 'POST').length, 1);
});

test('manual reread never drops a failed draft when other writers have filled all 32 stored slots', async () => {
  const h = harness({ accounts: [], api: (name, request, defaults) => {
    if (name === 'vpn.accounts' && request.method === 'POST') throw Object.assign(new Error('lost response'), { code: 'NETWORK_ERROR' });
    return defaults(name, request);
  } });
  await h.pages.enter('vpn-accounts'); const row = await newDraft(h, '保留草稿', 'x'); await action(row, 'save').emit('click');
  h.store = Array.from({ length: 32 }, (_, index) => entry(index + 1, '已保存' + index)); await h.$('vpn-accounts-refresh').emit('click');
  const draft = accountRows(h).at(-1); assert.equal(control(draft, 'username').value, '保留草稿'); assert.equal(control(draft, 'password').value, 'x');
  assert.equal(h.store.length, 32); assert.equal(action(draft, 'save').disabled, true); assert.equal(action(draft, 'cancel').disabled, false);
});

test('a mismatched stable ID in independent readback is not reported as a successful save', async () => {
  let afterPost = false;
  const h = harness({ accounts: [], api: async (name, request, defaults) => {
    if (name === 'vpn.accounts' && request.method === 'POST') { afterPost = true; return defaults(name, request); }
    if (name === 'vpn.accounts' && afterPost) return { available: true, integrated: false, accounts: [entry(999, 'same-name')] };
    return defaults(name, request);
  } });
  await h.pages.enter('vpn-accounts'); const row = await newDraft(h, 'same-name', 'x'); await action(row, 'save').emit('click');
  assert.equal(control(row, 'password').value, 'x'); assert.equal(action(row, 'save').disabled, true);
  assert.equal(h.notices.filter(notice => notice.kind === 'success').length, 0); assert.match(h.errors.at(-1).message, /回读不一致/);
});

test('reveal is single-ID, explicit, hideable and editable in the original row; only changed secret is posted', async () => {
  const h = harness(); await h.pages.enter('vpn-accounts'); let row = accountRows(h)[0];
  await action(row, 'reveal').emit('click'); assert.equal(control(row, 'password').value, 'a'); assert.equal(control(row, 'password').type, 'text');
  assert.deepEqual(h.requests.find(request => request.action === 'vpn.accounts.reveal').body, { id: id(1) });
  await action(row, 'reveal').emit('click'); assert.equal(control(row, 'password').type, 'password');
  await action(row, 'edit').emit('click'); assert.equal(accountRows(h)[0], row); assert.equal(control(row, 'password').value, 'a');
  await action(row, 'reveal').emit('click'); assert.equal(control(row, 'password').type, 'text');
  assert.equal(h.requests.filter(request => request.action === 'vpn.accounts.reveal').length, 1);
  await change(control(row, 'password'), 'b'); await action(row, 'save').emit('click');
  const posted = h.requests.find(request => request.action === 'vpn.accounts' && request.method === 'POST').body.accounts;
  assert.equal(posted[0].password, 'b'); assert(!('password' in posted[1]));
  assert(!h.notices.some(notice => notice.message === 'a' || notice.message === 'b'));
});

test('leaving and logout reset clear revealed/draft passwords and suppress a late reveal response', async () => {
  const h = harness(); await h.pages.enter('vpn-accounts'); const row = accountRows(h)[0]; await action(row, 'reveal').emit('click');
  const secret = control(row, 'password'); h.pages.leave('vpn-accounts'); assert.equal(secret.value, ''); assert.equal(secret.type, 'password');
  await h.pages.enter('vpn-accounts'); const draft = await newDraft(h, 'draft', 'short'); const input = control(draft, 'password'); h.pages.reset(); assert.equal(input.value, '');
  const wait = deferred();
  const late = harness({ api: (name, request, defaults) => name === 'vpn.accounts.reveal' ? wait.promise : defaults(name, request) });
  await late.pages.enter('vpn-accounts'); const oldRow = accountRows(late)[0], oldInput = control(oldRow, 'password');
  const pending = action(oldRow, 'reveal').emit('click'); assert.equal(late.state.writing, true);
  late.pages.reset(); late.state.epoch++; const response = { id: id(1), password: 'do-not-restore' }; wait.resolve(response); await pending;
  assert.equal(oldInput.value, ''); assert.equal(response.password, ''); assert.equal(late.state.writing, false);
});

test('deletion requires confirmation and submits the latest full list minus only the selected stable ID', async () => {
  const h = harness(); await h.pages.enter('vpn-accounts'); h.confirm = false;
  await action(accountRows(h)[0], 'delete').emit('click'); assert.equal(h.requests.filter(request => request.method === 'POST').length, 0);
  h.confirm = true; await action(accountRows(h)[0], 'delete').emit('click');
  const posted = h.requests.find(request => request.method === 'POST').body.accounts;
  assert.deepEqual(posted, [{ id: id(2), name: '', username: 'second', start: null, expires: null }]); assert.equal(h.store.length, 1);
});

test('demo never fetches/uploads files or simulates successful device maintenance', async () => {
  const h = harness({ demo: true }); await h.pages.enter('maintenance');
  for (const key of ['maintenance-backup', 'maintenance-backup-file', 'maintenance-firmware-file', 'maintenance-backup-commit', 'maintenance-firmware-commit']) assert.equal(h.$(key).disabled, true);
  const { input } = selected(h, 'firmware'); await input.emit('change'); await h.$('maintenance-firmware-form').emit('submit');
  assert.equal(h.rawRequests.length, 0); assert.equal(h.requests.length, 0); assert.match(h.$('maintenance-status').textContent, /不会上传任何文件或模拟真实成功/);
  await h.pages.enter('vpn-accounts'); assert.equal(h.$('vpn-accounts-add').disabled, true); assert.equal(h.requests.length, 0);
});

test('backup downloads the exact project JSON through a revoked Blob URL and a CSRF JSON request', async () => {
  const h = harness(); await h.pages.enter('maintenance'); await h.$('maintenance-backup').emit('click');
  assert.deepEqual(h.requests.find(request => request.action === 'maintenance.backup').body, {});
  assert.equal(h.confirmations.length, 1); assert.equal(h.document.downloads.length, 1); assert.equal(h.urls.length, 1);
  assert.deepEqual(h.revoked, [h.urls[0].url]); assert.deepEqual(JSON.parse(await h.urls[0].blob.text()), backup);
  assert.equal(h.document.downloads[0].filename, 'r3g-v1-settings.json');
});

test('backup preserves the envelope and complete fixed backend whitelist, including optional null files', () => {
  const backend = readFileSync(new URL('../package/r3g-ui/src/maintenance.c', import.meta.url), 'utf8');
  const declaration = /static const struct m_file m_files\[\] = \{([\s\S]*?)\n\};/.exec(backend);
  assert(declaration); assert.deepEqual([...declaration[1].matchAll(/\{"([^\"]+)"/g)].map(match => match[1]), backupPaths);
  assert.match(backend, /const char \*const outer\[\] = \{"backup"\}/);
});

test('firmware stage uses bounded raw authenticated upload, registered cancellation and no automatic commit', async () => {
  const h = harness(); const picked = await staged(h);
  assert.equal(h.rawRequests.length, 1); const request = h.rawRequests[0];
  assert.equal(request.url, '/cgi-bin/r3g-api?action=maintenance.upload'); assert.equal(request.method, 'POST');
  assert.equal(request.credentials, 'same-origin'); assert.equal(request.redirect, 'error'); assert.equal(request.cache, 'no-store');
  assert.equal(request.headers['Content-Type'], 'application/octet-stream'); assert.equal(request.headers['X-R3G-Upload-Kind'], 'firmware');
  assert.equal(request.headers['X-R3G-Request'], '1'); assert.equal(request.headers['X-CSRF-Token'], 'csrf-isolated');
  assert.equal(request.body, picked.file); assert.equal(request.registered, true); assert.equal(request.writing, true);
  assert.equal(h.timeouts.at(-1), 120000); assert.equal(h.state.controllers.size, 0);
  assert.equal(h.$('maintenance-firmware-stage').hidden, false); assert.equal(h.$('maintenance-firmware-hash').textContent, HASH);
  assert.equal(h.$('maintenance-firmware-board').textContent, BOARD); assert.equal(h.$('maintenance-firmware-keep').checked, true);
  assert.equal(h.$('maintenance-firmware-commit').disabled, true); assert.equal(picked.input.value, '');
  assert.equal(h.requests.filter(request => request.action === 'maintenance.commit').length, 0);
});

test('the actual backend stage may omit board, deriving display from the checked capability response, and enforces allow_keep', async () => {
  const h = harness({ stage: { board: undefined, allow_keep: false } }); await staged(h); await acknowledge(h);
  assert.equal(h.$('maintenance-firmware-board').textContent, BOARD); assert.equal(h.$('maintenance-firmware-keep').checked, true);
  assert.equal(h.$('maintenance-firmware-commit').disabled, true); await h.$('maintenance-firmware-form').emit('submit');
  assert.equal(h.requests.filter(request => request.action === 'maintenance.commit').length, 0);
  h.$('maintenance-firmware-keep').checked = false; await h.$('maintenance-firmware-keep').emit('input');
  assert.equal(h.$('maintenance-firmware-commit').disabled, false); await h.$('maintenance-firmware-form').emit('submit');
  assert.equal(h.requests.find(request => request.action === 'maintenance.commit').body.keep, false);
});

test('backup restore accepts only the project format/board before any raw upload; size limits fail locally', async () => {
  for (const value of [{ backup: { ...backup.backup, format: 'tar' } }, { backup: { ...backup.backup, board: 'xiaomi,mi-router-3g-v2' } },
    { backup: { ...backup.backup, files: { '/etc/shadow': 'no' } } }, backup.backup]) {
    const h = harness(); await h.pages.enter('maintenance'); const picked = selected(h, 'backup', { text: async () => JSON.stringify(value) });
    await picked.input.emit('change'); assert.equal(h.rawRequests.length, 0); assert.equal(h.state.writing, false); assert.equal(picked.input.value, '');
  }
  for (const [kind, size] of [['backup', 2097153], ['firmware', 67108865], ['firmware', 0]]) {
    const h = harness(); await h.pages.enter('maintenance'); const picked = selected(h, kind, { size }); await picked.input.emit('change'); assert.equal(h.rawRequests.length, 0);
  }
  const good = harness(); await staged(good, 'backup'); assert.equal(good.rawRequests[0].headers['X-R3G-Upload-Kind'], 'backup');
});

test('expected SHA mismatch is not retryable and cannot be bypassed by clearing the expected input', async () => {
  const h = harness(); await h.pages.enter('maintenance'); await change(h.$('maintenance-firmware-sha'), '12'.repeat(32));
  await selected(h, 'firmware').input.emit('change'); await acknowledge(h); assert.equal(h.$('maintenance-firmware-commit').disabled, true);
  await change(h.$('maintenance-firmware-sha'), ''); assert.equal(h.$('maintenance-firmware-commit').disabled, true);
  await h.$('maintenance-firmware-form').emit('submit'); assert.equal(h.requests.filter(request => request.action === 'maintenance.commit').length, 0);
  assert.equal(h.rawRequests.length, 1); assert.equal(h.$('maintenance-firmware-cancel').disabled, false);
});

test('invalid stage kind, board, size or validation flag cannot be committed even with the exact confirmation', async () => {
  for (const stage of [{ kind: 'backup' }, { board: 'xiaomi,mi-router-3g-v2' }, { size: 4095 }, { size: null }, { validated: false }, { sha256: 'not-a-hash' }]) {
    const h = harness({ stage }); await staged(h); await acknowledge(h); await h.$('maintenance-firmware-form').emit('submit');
    assert.equal(h.$('maintenance-firmware-commit').disabled, true); assert.equal(h.requests.filter(request => request.action === 'maintenance.commit').length, 0);
    assert.equal(h.$('maintenance-firmware-cancel').disabled, false); assert(!h.$('maintenance-firmware-size').textContent.includes('NaN'));
  }
});

test('commit requires exact phrase, risk check, confirmation, hash binding and firmware-only keep', async () => {
  const h = harness(); await staged(h); await change(h.$('maintenance-firmware-confirm'), 'UPGRADE R3G V1 ');
  await h.$('maintenance-firmware-form').emit('submit'); assert.equal(h.confirmations.length, 0);
  await change(h.$('maintenance-firmware-confirm'), 'UPGRADE R3G V1'); await h.$('maintenance-firmware-form').emit('submit'); assert.equal(h.confirmations.length, 0);
  await acknowledge(h); h.confirm = false; await h.$('maintenance-firmware-form').emit('submit'); assert.equal(h.requests.filter(request => request.action === 'maintenance.commit').length, 0);
  h.confirm = true; await h.$('maintenance-firmware-form').emit('submit');
  assert.deepEqual(h.requests.find(request => request.action === 'maintenance.commit').body, { token: TOKEN, sha256: HASH, confirm: 'UPGRADE R3G V1', keep: true });
  assert.equal(h.state.maintenanceQueued, true); assert.equal(h.$('maintenance-queued').hidden, false); assert.equal(h.$('maintenance-firmware-stage').hidden, true);
  assert.equal(h.$('maintenance-backup').disabled, true); assert.equal(h.$('maintenance-firmware-file').disabled, true);
  assert.equal(h.reloads, 0); assert(h.notices.every(notice => notice.kind !== 'success')); assert.match(h.$('maintenance-status').textContent, /尚未确认恢复 \/ 刷写成功/);
  await h.$('maintenance-firmware-form').emit('submit'); assert.equal(h.requests.filter(request => request.action === 'maintenance.commit').length, 1);
  await h.$('maintenance-reconnect').emit('click'); assert.equal(h.reloads, 1);
  const restore = harness(); await staged(restore, 'backup'); await acknowledge(restore, 'backup'); await restore.$('maintenance-backup-form').emit('submit');
  assert.deepEqual(restore.requests.find(request => request.action === 'maintenance.commit').body, { token: TOKEN, sha256: HASH, confirm: 'RESTORE R3G V1' });
});

test('cancel is explicit token-only and leaving clears all stage, file, confirmation and secret views without POST', async () => {
  const h = harness(); await staged(h); await acknowledge(h); await h.$('maintenance-firmware-cancel').emit('click');
  assert.deepEqual(h.requests.find(request => request.action === 'maintenance.cancel').body, { token: TOKEN }); assert.equal(h.$('maintenance-firmware-stage').hidden, true);
  await selected(h, 'firmware').input.emit('change'); await acknowledge(h); h.$('maintenance-firmware-keep').checked = false;
  const posts = h.requests.filter(request => request.method === 'POST').length;
  h.pages.leave('maintenance'); assert.equal(h.$('maintenance-firmware-stage').hidden, true); assert.equal(h.$('maintenance-firmware-file').value, '');
  assert.equal(h.$('maintenance-firmware-confirm').value, ''); assert.equal(h.$('maintenance-firmware-hash').textContent, '—');
  assert.equal(h.$('maintenance-firmware-ack').checked, false); assert.equal(h.$('maintenance-firmware-keep').checked, true);
  assert.equal(h.requests.filter(request => request.method === 'POST').length, posts, 'leave must not cancel or retry a device write');
});

test('non-queued maintenance response stays uncertain; explicit failed/idle reread is needed, never a blind automatic retry', async () => {
  const h = harness({ api: (name, request, defaults) => name === 'maintenance.commit' ? { applied: true } : defaults(name, request) });
  await staged(h); await acknowledge(h); await h.$('maintenance-firmware-form').emit('submit');
  assert.equal(h.state.maintenanceUncertain, true); assert.equal(h.state.maintenanceQueued, false);
  assert.equal(h.$('maintenance-firmware-commit').disabled, true); assert.equal(h.$('maintenance-backup').disabled, true);
  assert.equal(h.requests.filter(request => request.action === 'maintenance.commit').length, 1);
  h.maintenance = { available: true, board: BOARD, capabilities: { backup: true, restore: true, upgrade: true }, status: 'failed', queued: false };
  await h.$('maintenance-refresh').emit('click'); assert.equal(h.state.maintenanceUncertain, false); assert.match(h.$('maintenance-status').textContent, /报告上次维护操作失败/);
  assert.equal(h.requests.filter(request => request.action === 'maintenance.commit').length, 1);
});

test('backend job states keep queued writes blocked and failed rereads clear stale committable stages', async () => {
  for (const state of ['queued', 'executing', 'reboot_queued']) {
    const h = harness(); h.maintenance = { available: true, board: BOARD, backup_available: true, firmware_available: true, restore_available: true, stage: null, job: { state, owned: true } };
    await h.pages.enter('maintenance'); assert.equal(h.state.maintenanceQueued, true); assert.equal(h.$('maintenance-firmware-file').disabled, true);
    assert.equal(h.$('maintenance-backup').disabled, true); assert.equal(h.$('maintenance-queued').hidden, false);
  }
  const h = harness(); await staged(h); await acknowledge(h);
  h.maintenance = { available: true, board: BOARD, backup_available: true, firmware_available: true, restore_available: true, stage: null, job: { state: 'failed', code: 'WRITE_FAILED' } };
  await h.$('maintenance-refresh').emit('click'); assert.equal(h.state.maintenanceQueued, false); assert.equal(h.$('maintenance-firmware-stage').hidden, true);
  assert.equal(h.$('maintenance-firmware-commit').disabled, true);
  const other = harness(); other.maintenance = { available: true, board: BOARD, firmware_available: true, stage: { owned: false, state: 'staged' }, job: null };
  await other.pages.enter('maintenance'); assert.equal(other.$('maintenance-firmware-file').disabled, true); assert.match(other.$('maintenance-status').textContent, /另一管理员会话/);
});

test('manual status reread never keeps a stale, changed or expired stage committable', async () => {
  for (const change of [null, { token: 'changed-token' }, { expires_in: 0 }, { sha256: '00'.repeat(32) }]) {
    const h = harness(); await staged(h); await acknowledge(h);
    h.maintenance = { available: true, board: BOARD, firmware_available: true, restore_available: true, backup_available: true, job: null,
      stage: change === null ? null : { token: TOKEN, state: 'staged', owned: true, kind: 'firmware', validated: true, size: 4096, sha256: HASH, expires_in: 300, ...change } };
    await h.$('maintenance-refresh').emit('click'); assert.equal(h.$('maintenance-firmware-stage').hidden, true);
    assert.equal(h.$('maintenance-firmware-commit').disabled, true); assert.equal(h.requests.filter(request => request.action === 'maintenance.commit').length, 0);
  }
});

test('upload failure is single-attempt, cancelled with the session, and never changes to real success on HTTP status alone', async () => {
  const h = harness({ fetch: async () => ({ ok: false, status: 503, text: async () => JSON.stringify({ ok: false, error: { code: 'BUSY' } }) }) });
  await staged(h); assert.equal(h.rawRequests.length, 1); assert.equal(h.state.maintenanceUncertain, true); assert.equal(h.state.controllers.size, 0);
  assert.equal(h.$('maintenance-firmware-file').disabled, true); assert.equal(h.$('maintenance-firmware-stage').hidden, true);
  const late = harness({ fetch: (_url, request) => new Promise((_resolve, reject) => request.signal.addEventListener('abort', () => reject(Object.assign(new Error('abort'), { name: 'AbortError' })), { once: true })) });
  await late.pages.enter('maintenance'); const picked = selected(late, 'firmware'); const pending = picked.input.emit('change');
  assert.equal(late.state.writing, true); late.pages.reset(); await pending;
  assert.equal(late.rawRequests[0].signal.aborted, true); assert.equal(late.state.controllers.size, 0); assert.equal(late.$('maintenance-firmware-stage').hidden, true);
});

test('unsupported capabilities, wrong board, HTTP, offline and absent CSRF do not send a raw file', async () => {
  for (const options of [{ secure: false }, { online: false }]) {
    const h = harness(options); await h.pages.enter('maintenance'); await selected(h, 'firmware').input.emit('change'); assert.equal(h.rawRequests.length, 0);
  }
  for (const data of [{ available: true, board: BOARD, capabilities: {} }, { available: true, board: BOARD, upgrade: true, capabilities: { upgrade: false } },
    { available: true, board: 'xiaomi,mi-router-3g-v2', capabilities: { upgrade: true } }]) {
    const h = harness(); h.maintenance = data; await h.pages.enter('maintenance'); assert.equal(h.$('maintenance-firmware-file').disabled, true);
    await selected(h, 'firmware').input.emit('change'); assert.equal(h.rawRequests.length, 0);
  }
  const missing = harness(); missing.state.session.csrf = ''; await staged(missing); assert.equal(missing.rawRequests.length, 0);
  assert.equal(missing.errors.at(-1).code, 'UPLOAD_AUTH');
});
