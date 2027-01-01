// SPDX-License-Identifier: GPL-2.0-only
// Actual module/app closures with a small DOM and explicit in-memory HTTP boundary.
// Not a browser, CGI, scheduler, target build, firmware or hardware test.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const read = file => readFileSync(new URL('../package/r3g-ui/files/www/' + file, import.meta.url), 'utf8');
const html = read('index.html'), source = read('assets/reboot-schedule.js'), appSource = read('assets/app.js'), css = read('assets/app.css');
const markup = html.slice(html.indexOf('<section id="view-reboot"'), html.indexOf('<footer class="main-footer"'));
const boot = /\r?\n  createCharts\(\);\r?\n  bindEvents\(\);\r?\n  void bootstrap\(\);(?=\r?\n\}\)\(\);)/;
assert.match(appSource, boot, 'Only explicit app startup may be removed; never bootstrap the host application.');
const appScript = new vm.Script(appSource.replace(boot, `
  updateConnection = () => {}; // Unrelated page rendering is outside this module boundary.
  globalThis.rebootApp = { state, api, requireApplied, readAfterWrite, writeBlocked, authError };
`), { filename: 'isolated-reboot-app.js' });
const moduleScript = new vm.Script(source, { filename: 'reboot-schedule.js' });
const copy = value => JSON.parse(JSON.stringify(value));
const config = patch => ({ enabled: false, mode: 'daily', time: '03:00', date: '', weekdays: [], ...patch });
const response = patch => ({ ...config(), available: true, timezone: 'CST-8', local_time: '2026-12-31 12:00:00',
  clock_trusted: true, next_at: null, state: 'disabled', ...patch });
const reply = data => ({ ok: true, status: 200, text: async () => JSON.stringify({ ok: true, data }) });
const rejected = (code, status = 400, message = 'isolated rejection') => ({ ok: false, status,
  text: async () => JSON.stringify({ ok: false, error: { code, message } }) });
const deferred = () => { let resolve, reject; const promise = new Promise((yes, no) => { resolve = yes; reject = no; }); return { promise, resolve, reject }; };
const flush = async () => { for (let count = 0; count < 16; count++) await Promise.resolve(); };

class Element {
  constructor(tag, document) {
    this.tagName = tag; this.document = document; this.children = []; this.parent = null;
    this.attrs = new Map(); this.listeners = new Map(); this.value = ''; this.checked = false;
    this.disabled = false; this.hidden = false; this.className = ''; this._text = '';
    this.classList = { toggle: (name, enabled) => {
      const names = new Set(this.className.split(/\s+/).filter(Boolean));
      if (enabled) names.add(name); else names.delete(name); this.className = [...names].join(' ');
    } };
  }
  setAttribute(name, value = '') {
    this.attrs.set(name, String(value));
    if (['id', 'type', 'value'].includes(name)) this[name] = String(value);
    if (name === 'class') this.className = String(value);
    if (['hidden', 'checked', 'disabled'].includes(name)) this[name] = true;
  }
  getAttribute(name) { return this.attrs.get(name) ?? null; }
  removeAttribute(name) { this.attrs.delete(name); }
  get textContent() { return this._text + this.children.map(child => child.textContent).join(''); }
  set textContent(value) { this._text = String(value); this.children = []; }
  append(child) { this.children.push(child); child.parent = this; }
  matches(selector) {
    const match = /^(?:([\w-]+)|#([\w-]+))?(?:\[([\w-]+)(?:="([^"]*)")?\])?$/.exec(selector.trim());
    assert(match, 'Unsupported isolated selector: ' + selector);
    return (!match[1] || match[1] === this.tagName) && (!match[2] || match[2] === this.id) &&
      (!match[3] || this.attrs.has(match[3]) && (match[4] === undefined || this.getAttribute(match[3]) === match[4]));
  }
  querySelectorAll(selector) {
    const parts = selector.split(','), found = [];
    const visit = parent => { for (const child of parent.children) { if (parts.some(part => child.matches(part))) found.push(child); visit(child); } };
    visit(this); return found;
  }
  addEventListener(type, callback) { this.listeners.set(type, [...(this.listeners.get(type) || []), callback]); }
  removeEventListener(type, callback) { this.listeners.set(type, (this.listeners.get(type) || []).filter(value => value !== callback)); }
  async emit(type, force = false) {
    if (!force && this.disabled && ['click', 'input', 'change'].includes(type)) return;
    const event = { target: this, preventDefault() {} };
    for (const callback of this.listeners.get(type) || []) await callback(event);
  }
  focus() { this.document.focused = this; }
}
function parse(text) {
  const document = { body: null, focused: null };
  document.body = new Element('body', document);
  document.getElementById = id => document.body.querySelectorAll('#' + id)[0] || null;
  document.querySelectorAll = selector => document.body.querySelectorAll(selector);
  const stack = [document.body], voids = new Set(['input', 'br', 'hr', 'img', 'link', 'meta']);
  for (const token of text.matchAll(/<\/?[\w-]+(?:"[^"]*"|'[^']*'|[^'">])*\/?\s*>|[^<]+/g)) {
    const value = token[0];
    if (!value.startsWith('<')) { const node = new Element('#text', document); node._text = value; stack.at(-1).append(node); continue; }
    const tag = /^<\/?([\w-]+)/.exec(value)[1];
    if (value.startsWith('</')) { assert.equal(stack.at(-1).tagName, tag); stack.pop(); continue; }
    const node = new Element(tag, document);
    for (const attr of value.slice(value.indexOf(tag) + tag.length, value.lastIndexOf('>')).matchAll(/([\w-]+)(?:="([^"]*)")?/g)) node.setAttribute(attr[1], attr[2] || '');
    stack.at(-1).append(node);
    if (!voids.has(tag)) stack.push(node);
  }
  assert.equal(stack.length, 1, 'Actual reboot HTML must have balanced elements.');
  for (const select of document.querySelectorAll('select')) {
    const options = select.querySelectorAll('option'); select.value = (options.find(option => option.attrs.has('selected')) || options[0])?.value || '';
  }
  return document;
}
function harness(options = {}) {
  const document = parse(markup), timers = new Map(), requests = [], order = [], errors = [];
  let serial = 0, handler = options.handler, store = response(options.data), apiCalls = 0, schedule;
  const window = { location: { search: options.demo ? '?demo=1' : '', protocol: options.secure === false ? 'http:' : 'https:' },
    setTimeout(callback, delay) { const id = ++serial; timers.set(id, { callback, delay }); return id; },
    clearTimeout(id) { timers.delete(id); } };
  const navigator = { onLine: options.online !== false };
  const normal = async request => {
    if (request.method === 'POST') {
      store = { ...store, ...copy(request.body), state: request.body.enabled ? 'armed' : 'disabled' };
      return reply({ applied: true });
    }
    return reply(copy(store));
  };
  const context = vm.createContext({ window, document, navigator, URLSearchParams, TextEncoder, AbortController,
    fetch: async (url, init) => {
      assert.equal(url, '/cgi-bin/r3g-api?action=reboot.schedule', 'Never call immediate reboot or other device actions.');
      const request = { method: init.method, body: init.body ? JSON.parse(init.body) : undefined, headers: copy(init.headers), signal: init.signal };
      requests.push(request); order.push(init.method);
      return handler ? handler(request, normal) : normal(request);
    } });
  appScript.runInContext(context, { timeout: 1500 }); moduleScript.runInContext(context, { timeout: 1500 });
  const app = context.rebootApp, state = app.state;
  state.session = { authenticated: true, csrf: 'isolated-csrf' }; state.view = 'reboot'; state.viewEpoch = 1;
  schedule = window.R3GRebootSchedule.create({ state, $: id => document.getElementById(id),
    all: (selector, root = document) => root.querySelectorAll(selector), demo: Boolean(options.demo), online: () => navigator.onLine,
    api: (...args) => { apiCalls++; return app.api(...args); },
    readAfterWrite: (...args) => { order.push('readAfterWrite'); return app.readAfterWrite(...args); },
    requireApplied: result => { order.push('requireApplied'); app.requireApplied(result); },
    writeBlocked: app.writeBlocked, authError: app.authError,
    syncWriteAccess: () => schedule?.sync(), scheduleStatus() {}, scheduleLogs() {},
    handleError: (error, where) => errors.push({ code: error.code, message: error.message, where }) });
  const node = suffix => { const value = document.getElementById('reboot-schedule-' + suffix); assert(value, suffix); return value; };
  return { schedule, app, state, window, navigator, document, context, requests, order, timers, errors, node,
    get store() { return store; }, set store(value) { store = value; }, get apiCalls() { return apiCalls; },
    setHandler(callback) { handler = callback; },
    enter: () => schedule.enter(), save: () => node('form').emit('submit'),
    async edit(suffix, value) { const input = node(suffix); if (input.type === 'checkbox') input.checked = value; else input.value = value; await input.emit('change'); },
    fireTimer(delay) { const found = [...timers].find(([, value]) => value.delay === delay); assert(found, 'Expected pending timer ' + delay); timers.delete(found[0]); found[1].callback(); }
  };
}
const posts = h => h.requests.filter(request => request.method === 'POST');
const payload = h => copy(posts(h).at(-1)?.body);
const status = h => h.node('status').textContent;
async function active(patch = {}, options = {}) { const h = harness({ data: patch, ...options }); await h.enter(); return h; }

test('existing reboot form remains separate, schedule is a normal panel with a default-hidden native switch', () => {
  const h = harness();
  assert.match(markup, /<form id="reboot-form">[^]*?<input id="reboot-ack"[^>]*required>[^]*?<button id="reboot-submit"[^>]*type="submit"/);
  assert.equal(h.node('enabled').checked, false); assert.equal(h.node('enabled').getAttribute('role'), 'switch');
  assert.equal(h.node('enabled').getAttribute('aria-controls'), 'reboot-schedule-options');
  assert.equal(h.node('enabled').getAttribute('aria-expanded'), 'false'); assert(h.node('options').hidden);
  assert.equal(h.node('mode').value, 'daily'); assert.equal(h.node('time').value, '03:00');
  assert.equal(h.node('time').type, 'time'); assert.equal(h.node('time').getAttribute('step'), '60');
  assert.equal(h.node('date').type, 'date'); assert.equal(h.node('date').getAttribute('min'), '2024-01-01');
  assert.equal(h.node('date').getAttribute('max'), '2099-12-31'); assert(h.node('save').disabled);
  assert.equal(h.requests.length, 0);
});

test('minimal app bridge loads before app, mounts, enters/leaves, resets and syncs without changing immediate reboot', () => {
  assert(html.indexOf('assets/reboot-schedule.js') < html.indexOf('assets/app.js'));
  for (const call of ['rebootSchedule?.reset()', 'rebootSchedule?.sync()', 'rebootSchedule?.leave(previous)', "view === 'reboot'"])
    assert(appSource.includes(call), call);
  assert.match(appSource, /R3GRebootSchedule\.create\(\{[^]*?requireApplied, readAfterWrite, writeBlocked, online/);
  assert.match(appSource, /\$\('reboot-form'\)\.addEventListener\('submit', reboot\)/);
  assert.match(appSource, /await api\('reboot', \{ method: 'POST', body: \{\}, timeout: 15000 \}\)/);
  assert.match(css, /\.time-group-weekdays\{[^}]*flex-wrap:wrap/);
  assert.match(css, /\.reboot-schedule-panel input:is\(\[type=time\],\[type=date\]\)\{[^}]*min-width:0;max-width:100%/);
  assert.match(css, /#reboot-schedule-save-bar\{flex-wrap:wrap\}/);
});

test('valid default GET opens saving but leaves the switch off and options hidden', async () => {
  const h = await active(); assert.equal(h.requests.length, 1); assert.equal(h.requests[0].method, 'GET');
  assert.equal(h.node('save').disabled, false); assert(h.node('options').hidden); assert.equal(h.node('enabled').checked, false);
  assert.equal(h.node('timezone').textContent, 'CST-8'); assert.match(h.node('local-time').textContent, /2026-12-31 12:00:00/);
  assert.match(h.node('state').textContent, /已停用/); assert.equal(h.state.writing, false);
});

test('native switch and three mode controls change drafts only and preserve hidden valid date/weekdays', async () => {
  const h = await active(); await h.edit('enabled', true);
  assert.equal(h.node('enabled').getAttribute('aria-expanded'), 'true'); assert.equal(h.node('options').hidden, false);
  assert(h.node('date-row').hidden); assert(h.node('weekdays-row').hidden);
  await h.edit('mode', 'once'); await h.edit('date', '2028-02-29');
  assert.equal(h.node('date-row').hidden, false); assert(h.node('weekdays-row').hidden);
  await h.edit('mode', 'weekly'); await h.edit('day-1', true); await h.edit('day-0', true);
  assert(h.node('date-row').hidden); assert.equal(h.node('weekdays-row').hidden, false);
  assert.equal(h.node('date').value, '2028-02-29');
  await h.edit('enabled', false); assert(h.node('options').hidden); assert.equal(h.node('enabled').getAttribute('aria-expanded'), 'false');
  assert(h.node('day-1').checked); assert(h.node('day-0').checked);
  await h.edit('enabled', true); await h.edit('mode', 'daily');
  assert(h.node('date-row').hidden); assert(h.node('weekdays-row').hidden);
  assert.equal(posts(h).length, 0); assert(h.state.dirty.has('reboot.schedule'));
});

for (const mode of ['once', 'weekly', 'daily']) test(`${mode}: explicit Save posts only canonical writable fields then requireApplied and exact GET`, async () => {
  const h = await active(); await h.edit('enabled', true); await h.edit('mode', mode); await h.edit('time', '23:59');
  h.node('date').value = '2028-02-29'; h.node('day-1').checked = true; h.node('day-0').checked = true;
  await h.save();
  assert.deepEqual(payload(h), config({ enabled: true, mode, time: '23:59', date: mode === 'once' ? '2028-02-29' : '', weekdays: mode === 'weekly' ? [0, 1] : [] }));
  assert.deepEqual(h.order, ['GET', 'POST', 'requireApplied', 'readAfterWrite', 'GET']);
  assert.equal(posts(h)[0].headers['X-CSRF-Token'], 'isolated-csrf'); assert.equal(posts(h)[0].headers['X-R3G-Request'], '1');
  assert.equal(h.state.writing, false); assert.equal(h.node('save').disabled, false); assert.equal(h.state.dirty.has('reboot.schedule'), false);
  assert.match(status(h), /精确回读/); assert.equal(h.node('date').value, '2028-02-29'); assert(h.node('day-1').checked);
});

for (const mode of ['once', 'weekly', 'daily']) test(`${mode}: disabling explicitly saves a valid draft without clearing hidden fields`, async () => {
  const data = { enabled: true, mode, time: '04:05', date: mode === 'once' ? '2027-01-01' : '', weekdays: mode === 'weekly' ? [1, 3, 6] : [], state: 'armed' };
  const h = await active(data); await h.edit('enabled', false); assert.equal(posts(h).length, 0); await h.save();
  assert.deepEqual(payload(h), config({ enabled: false, mode, time: '04:05', date: data.date, weekdays: data.weekdays }));
  assert(h.node('options').hidden); assert.match(h.node('state').textContent, /已停用/);
  if (mode === 'once') assert.equal(h.node('date').value, '2027-01-01');
  if (mode === 'weekly') assert(h.node('day-3').checked);
});

for (const value of ['', '3:00', '24:00', '12:60', '03:00:00', ' 03:00', '03:00Z']) test(`strict minute time rejects ${JSON.stringify(value)} before POST`, async () => {
  const h = await active(); await h.edit('enabled', true); await h.edit('time', value); await h.save();
  assert.equal(posts(h).length, 0); assert.equal(h.node('time').getAttribute('aria-invalid'), 'true'); assert.equal(h.document.focused, h.node('time'));
});
for (const value of ['', '2023-12-31', '2100-01-01', '2027-02-29', '2028-04-31', '2028-00-01', '2028-13-01', '2028-02-00', '2028-2-01', '2028-01-01T00:00:00Z'])
  test(`strict router-local date rejects ${JSON.stringify(value)} before POST`, async () => {
    const h = await active(); await h.edit('enabled', true); await h.edit('mode', 'once'); await h.edit('date', value); await h.save();
    assert.equal(posts(h).length, 0); assert.equal(h.node('date').getAttribute('aria-invalid'), 'true');
  });

test('front end does not compare once date against browser now or convert to UTC; server decides future validity', async () => {
  const h = await active(); await h.edit('enabled', true); await h.edit('mode', 'once'); await h.edit('date', '2024-01-01');
  h.setHandler(request => request.method === 'POST' ? rejected('schedule_past') : reply(h.store));
  await h.save(); assert.equal(payload(h).date, '2024-01-01'); assert.match(status(h), /草稿已保留/);
  assert.doesNotMatch(source, /\bnew Date\b|Date\.(?:now|UTC)|toISOString|toLocaleString|Intl\./);
});

test('weekly selection requires unique native Monday–Sunday values, Sunday is zero', async () => {
  const h = await active(); await h.edit('enabled', true); await h.edit('mode', 'weekly'); await h.save();
  assert.equal(posts(h).length, 0); assert.match(status(h), /至少选择一天/);
  await h.edit('day-1', true); await h.edit('day-0', true); h.node('day-0').value = '1'; await h.save();
  assert.equal(posts(h).length, 0); assert.match(status(h), /重复/);
  h.node('day-0').value = '7'; await h.save(); assert.equal(posts(h).length, 0);
  h.node('day-0').value = '0'; await h.save(); assert.deepEqual(payload(h).weekdays, [0, 1]);
  const days = [...markup.matchAll(/id="reboot-schedule-day-([0-6])"/g)].map(match => Number(match[1]));
  assert.deepEqual(days, [1, 2, 3, 4, 5, 6, 0]);
});

test('disabled once/weekly still require valid selected-mode drafts rather than silently erasing them', async () => {
  for (const mode of ['once', 'weekly']) {
    const h = await active(); await h.edit('enabled', true); await h.edit('mode', mode); await h.edit('enabled', false); await h.save();
    assert.equal(posts(h).length, 0); assert.match(status(h), /停用时也须保留有效草稿/); assert.equal(h.document.focused, h.node('enabled'));
  }
});

for (const patch of [{ enabled: 1 }, { mode: 'cron' }, { time: '3:00' }, { mode: 'once', date: '' },
  { mode: 'once', date: '2100-01-01' }, { mode: 'weekly', weekdays: [] }, { mode: 'weekly', weekdays: [1, 1] },
  { mode: 'weekly', weekdays: [7] }, { mode: 'weekly', weekdays: ['1'] }, { date: '2027-01-01' }, { weekdays: [1] },
  { available: undefined }, { available: 'true' }, { clock_trusted: undefined }, { clock_trusted: 1 },
  { local_time: '2026-02-30 12:00:00' }, { local_time: '' }, { next_at: 1.5 }, { next_at: -1 }, { state: 4 }, { timezone: 'CST-8\nspoof' }])
  test(`malformed GET cannot open saving: ${JSON.stringify(patch)}`, async () => {
    const h = await active(patch); assert(h.node('save').disabled); assert(h.node('enabled').disabled); assert.match(status(h), /禁止保存/);
  });

test('unavailable/unsupported firmware has no immediate-reboot fallback and no write retry', async () => {
  const unavailable = await active({ available: false, state: 'unavailable' });
  assert(unavailable.node('save').disabled); await unavailable.save(); assert.equal(posts(unavailable).length, 0);
  const h = await active({}, { handler: () => rejected('unknown_action', 404) });
  assert.equal(h.requests.length, 1); assert(h.node('save').disabled); await h.save(); assert.equal(posts(h).length, 0);
});

test('clock_untrusted can save a legal future draft, but clearly says it cannot trigger', async () => {
  const h = await active({ clock_trusted: false, local_time: '', state: 'clock_untrusted' });
  assert.equal(h.node('save').disabled, false); await h.edit('enabled', true); await h.edit('mode', 'once'); await h.edit('date', '2028-01-01');
  h.setHandler(async (request, normal) => request.method === 'POST' ? normal(request) : reply({ ...h.store, state: 'clock_untrusted' }));
  await h.save(); assert.equal(posts(h).length, 1); assert.match(h.node('clock').textContent, /不会/); assert.match(status(h), /时钟不可信.*不会触发/);
  assert.equal(h.node('status').className, 'notice notice-warning');
});

test('known status enum stays device-reported, and unknown state never becomes a success or enabled status', async () => {
  for (const state of ['disabled', 'armed', 'clock_untrusted', 'expired', 'busy', 'unavailable']) {
    const h = await active({ state }); assert.match(h.node('state').textContent, /设备报告/);
  }
  const h = await active({ state: '<unknown-state>' }); assert.match(h.node('state').textContent, /状态未知.*<unknown-state>/);
  h.setHandler((request, normal) => request.method === 'POST' ? normal(request) : reply({ ...h.store, state: '<unknown-state>' }));
  await h.save(); assert.equal(h.node('status').className, 'notice notice-warning'); assert.match(status(h), /状态未知.*不能确认计划待命/);
  assert.doesNotMatch(status(h), /已启用|保存成功|已正常运行/);
});

test('readonly metadata, including POSIX timezone and Unix next_at, is shown verbatim but never posted', async () => {
  const h = await active({ timezone: 'EST5EDT,M3.2.0,M11.1.0', local_time: '2026-12-31 00:00:00', next_at: 1800000000, extra_readonly: 'fixture' });
  assert.equal(h.node('timezone').textContent, 'EST5EDT,M3.2.0,M11.1.0'); assert.match(h.node('next').textContent, /1800000000.*未转换为浏览器本地时间/);
  await h.save(); assert.deepEqual(Object.keys(payload(h)).sort(), ['date', 'enabled', 'mode', 'time', 'weekdays']);
});

test('unavailable or untrusted metadata cannot present a contradictory armed state as normal', async () => {
  const unavailable = await active({ available: false, state: 'armed' });
  assert.match(unavailable.node('state').textContent, /不可用/); assert.doesNotMatch(unavailable.node('state').textContent, /计划待命；/);
  const untrusted = await active({ clock_trusted: false, state: 'armed' });
  assert.match(untrusted.node('state').textContent, /不会触发/); assert.doesNotMatch(untrusted.node('state').textContent, /计划待命；/);
});

test('manual GET shows saved fields separately from the preserved draft, and uncertain writes invalidate old runtime status', async () => {
  const h = await active({ enabled: true, state: 'armed', time: '02:03' }); await h.edit('time', '04:05');
  h.setHandler(() => rejected('invalid_schedule', 422)); await h.save();
  assert.match(h.node('state').textContent, /状态未核实/); assert.match(h.node('next').textContent, /未核实/);
  h.setHandler((request, normal) => normal(request)); await h.node('refresh').emit('click');
  assert.match(h.node('saved').textContent, /读取时配置（不代表运行状态）.*02:03/); assert.equal(h.node('time').value, '04:05');
});

for (const result of [{}, { applied: false }, { pending: true, applied: true }]) test(`requireApplied rejects ${JSON.stringify(result)} and no readback or write retry follows`, async () => {
  const h = await active(); await h.edit('enabled', true); await h.edit('time', '04:01');
  h.setHandler(() => reply(result)); await h.save();
  assert.equal(posts(h).length, 1); assert.deepEqual(h.order, ['GET', 'POST', 'requireApplied']);
  assert.equal(h.node('time').value, '04:01'); assert(h.node('enabled').checked); assert(h.node('save').disabled); assert.match(status(h), /草稿已保留.*不会自动重发/);
  if (result.pending) assert(h.state.legacyPending);
});

for (const patch of [{ enabled: false }, { mode: 'weekly', weekdays: [1] }, { time: '04:02' }, { available: false }, { clock_trusted: undefined }])
  test(`applied response plus mismatched/invalid readback preserves the draft: ${JSON.stringify(patch)}`, async () => {
    const h = await active(); await h.edit('enabled', true); await h.edit('time', '04:01');
    h.setHandler((request, normal) => request.method === 'POST' ? normal(request) : reply({ ...h.store, ...patch }));
    await h.save(); assert.equal(posts(h).length, 1); assert.match(status(h), /设备已确认写入.*回读未核实/);
    assert.equal(h.node('time').value, '04:01'); assert(h.node('enabled').checked); assert(h.node('save').disabled);
    await h.save(); assert.equal(posts(h).length, 1, 'Uncertain result blocks duplicate write until explicit GET.');
  });

test('once exact readback includes the local date rather than trusting applied:true or matching time alone', async () => {
  const h = await active(); await h.edit('enabled', true); await h.edit('mode', 'once'); await h.edit('date', '2028-02-29');
  h.setHandler((request, normal) => request.method === 'POST' ? normal(request) : reply({ ...h.store, date: '2028-03-01' }));
  await h.save(); assert.equal(payload(h).date, '2028-02-29'); assert.equal(h.node('date').value, '2028-02-29'); assert.match(status(h), /回读未核实/);
});

test('calendar endpoints, leap day and midnight are valid local fields without timezone conversion', async () => {
  for (const date of ['2024-01-01', '2024-02-29', '2099-12-31']) {
    const h = await active(); await h.edit('enabled', true); await h.edit('mode', 'once'); await h.edit('date', date); await h.edit('time', '00:00');
    await h.save(); assert.equal(payload(h).date, date); assert.equal(payload(h).time, '00:00'); assert.match(status(h), /精确回读/);
  }
});

test('weekly exact readback also checks every weekday rather than only its count', async () => {
  const h = await active(); await h.edit('enabled', true); await h.edit('mode', 'weekly'); await h.edit('day-1', true);
  h.setHandler((request, normal) => request.method === 'POST' ? normal(request) : reply({ ...h.store, weekdays: [2] }));
  await h.save(); assert.match(status(h), /回读未核实/); assert(h.node('day-1').checked); assert.equal(h.node('day-2').checked, false);
});

test('weekday readback accepts only the exact unique set, independent of backend JSON ordering', async () => {
  const h = await active(); await h.edit('enabled', true); await h.edit('mode', 'weekly'); await h.edit('day-0', true); await h.edit('day-1', true);
  h.setHandler((request, normal) => request.method === 'POST' ? normal(request) : reply({ ...h.store, weekdays: [1, 0] }));
  await h.save(); assert.deepEqual(payload(h).weekdays, [0, 1]); assert.match(status(h), /配置已保存并精确回读/); assert.equal(h.node('save').disabled, false);
});

test('invalid mode never posts, and an omitted state cannot be promoted to success', async () => {
  const h = await active(); await h.edit('enabled', true); await h.edit('mode', 'cron'); await h.save();
  assert.equal(posts(h).length, 0); assert.equal(h.node('mode').getAttribute('aria-invalid'), 'true');
  await h.edit('mode', 'daily');
  h.setHandler((request, normal) => request.method === 'POST' ? normal(request) : reply({ ...h.store, state: undefined }));
  await h.save(); assert.match(h.node('state').textContent, /状态未知（未提供）/); assert.equal(h.node('status').className, 'notice notice-warning');
});

for (const failure of ['network', 'validation', 'auth']) test(`${failure}: the real app POST transport sends once and retains the draft`, async () => {
  const h = await active(); await h.edit('enabled', true); await h.edit('time', '05:06');
  h.setHandler(() => {
    if (failure === 'network') throw new Error('fixture disconnect');
    return rejected(failure === 'auth' ? 'UNAUTHORIZED' : 'invalid_schedule', failure === 'auth' ? 401 : 422);
  });
  await h.save(); assert.equal(posts(h).length, 1); assert.equal(h.node('time').value, '05:06'); assert(h.node('save').disabled);
  assert.match(status(h), /草稿已保留/); assert.equal(h.timers.size, 0); assert.equal(h.state.writing, false);
  assert.equal(h.errors.length, failure === 'auth' ? 1 : 0);
});

test('real app POST timeout is never automatically retried', async () => {
  const h = await active(); await h.edit('enabled', true);
  h.setHandler(request => new Promise((resolve, reject) => request.signal.addEventListener('abort', () => reject(Object.assign(new Error('timeout'), { name: 'AbortError' })), { once: true })));
  const pending = h.save(); await flush(); h.fireTimer(12000); await pending;
  assert.equal(posts(h).length, 1); assert.match(status(h), /草稿已保留/); assert.equal(h.state.writing, false);
});

test('readback uses existing bounded cancellable GET retries; it does not leave an indefinite global write lock', async () => {
  const h = await active(); await h.edit('enabled', true);
  h.setHandler((request, normal) => request.method === 'POST' ? normal(request) : rejected('temporary_gateway', 503));
  const pending = h.save(); await flush(); assert(h.state.writing); assert([...h.timers.values()].some(timer => timer.delay === 250));
  h.fireTimer(8000); await pending;
  assert.equal(posts(h).length, 1); assert.equal(h.state.writing, false); assert(h.node('save').disabled); assert.match(status(h), /回读未核实/);
  assert.equal(h.timers.size, 0);
});

test('explicit refresh after uncertainty reads only, preserves draft fields and permits a deliberate later save', async () => {
  const h = await active(); await h.edit('enabled', true); await h.edit('time', '06:07');
  h.setHandler(() => rejected('invalid_schedule', 422)); await h.save();
  h.setHandler((request, normal) => normal(request)); await h.node('refresh').emit('click');
  assert.equal(posts(h).length, 1); assert.equal(h.node('time').value, '06:07'); assert(h.node('enabled').checked);
  assert.equal(h.node('save').disabled, false); assert.match(status(h), /草稿原样保留/);
  await h.save(); assert.equal(posts(h).length, 2); assert.match(status(h), /精确回读/);
});

for (const guard of ['maintenanceQueued', 'maintenanceUncertain', 'writing', 'dialogOpen', 'legacyPending', 'rebooting', 'macCloneBusy'])
  test(`existing global ${guard} guard disables schedule writes, even a forced submit cannot bypass it`, async () => {
    const h = await active(); h.state[guard] = true; h.schedule.sync(); assert(h.node('save').disabled); assert(h.node('enabled').disabled);
    await h.save(); assert.equal(posts(h).length, 0);
  });
for (const guard of ['https', 'offline', 'session']) test(`${guard} boundary uses the app's existing write guard`, async () => {
  const h = await active();
  if (guard === 'https') h.window.location.protocol = 'http:';
  if (guard === 'offline') h.navigator.onLine = false;
  if (guard === 'session') h.state.session = null;
  h.schedule.sync(); assert(h.node('save').disabled); await h.save(); assert.equal(posts(h).length, 0);
});

test('save holds the shared write guard through POST and readback and blocks a duplicate submit', async () => {
  const post = deferred(), get = deferred(); const h = await active(); await h.edit('enabled', true);
  h.setHandler(request => request.method === 'POST' ? post.promise : get.promise);
  const pending = h.save(); await flush(); assert(h.state.writing); assert(h.app.writeBlocked()); await h.save(); assert.equal(posts(h).length, 1);
  post.resolve(reply({ applied: true })); await flush(); assert(h.state.writing); assert(h.node('save').disabled);
  get.resolve(reply(response({ enabled: true, state: 'armed' }))); await pending; assert.equal(h.state.writing, false);
});

test('leaving aborts reads, detaches listeners and rejects stale page-epoch results', async () => {
  const pending = deferred(), h = harness({ handler: () => pending.promise });
  const entered = h.enter(); await flush(); const signal = h.requests[0].signal;
  h.schedule.leave('reboot'); h.state.view = 'overview'; h.state.viewEpoch++;
  assert(signal.aborted); assert.equal(h.node('form').listeners.get('submit').length, 0);
  const before = status(h); pending.resolve(reply(response({ enabled: true, state: 'armed' }))); await entered;
  assert.equal(status(h), before); assert.equal(h.node('enabled').checked, false); assert.equal(h.state.controllers.size, 0);
});

test('leaving during a pending initial GET cancels its existing read-retry backoff immediately', async () => {
  const h = harness({ handler: () => rejected('temporary_gateway', 503) });
  const entered = h.enter(); await flush(); assert([...h.timers.values()].some(timer => timer.delay === 250));
  h.schedule.leave('reboot'); h.state.view = 'overview'; h.state.viewEpoch++;
  await entered; assert.equal(h.timers.size, 0); assert.equal(h.requests.length, 1); assert.equal(h.state.controllers.size, 0);
});

test('an old readback cannot repaint a different page or leak shared busy after leaving', async () => {
  const get = deferred(), h = await active(); await h.edit('enabled', true);
  h.setHandler((request, normal) => request.method === 'POST' ? normal(request) : get.promise);
  const saving = h.save(); await flush(); h.schedule.leave('reboot'); h.state.view = 'overview'; h.state.viewEpoch++;
  const before = status(h); get.resolve(reply(response({ enabled: true, state: 'armed' }))); await saving;
  assert.equal(status(h), before); assert.equal(h.state.writing, false); assert.equal(h.state.controllers.size, 0);
});

test('reset clears drafts and late writes cannot unlock or repaint a new session', async () => {
  const pending = deferred(), h = await active(); await h.edit('enabled', true); await h.edit('mode', 'once'); await h.edit('date', '2028-02-29');
  h.setHandler(() => pending.promise); const saving = h.save(); await flush();
  h.state.epoch++; h.schedule.reset(); h.state.writing = true;
  const before = status(h); pending.resolve(reply({ applied: true })); await saving;
  assert.equal(status(h), before); assert.equal(h.node('enabled').checked, false); assert(h.node('options').hidden);
  assert.equal(h.node('date').value, ''); assert.equal(h.state.writing, true); assert.equal(h.node('form').listeners.get('submit').length, 0);
  assert.equal(h.state.controllers.size, 0);
});

test('reentry binds once, refresh preserves a failed draft, other views cannot submit it', async () => {
  const h = await active(); await h.edit('enabled', true); await h.edit('time', '07:08');
  h.setHandler(() => rejected('invalid_schedule', 422)); await h.save();
  h.schedule.leave('reboot'); h.state.view = 'overview'; h.state.viewEpoch++; await h.save(); assert.equal(posts(h).length, 1);
  h.setHandler((request, normal) => normal(request)); h.state.view = 'reboot'; h.state.viewEpoch++; await h.enter(); await h.enter();
  assert.equal(h.node('form').listeners.get('submit').length, 1); assert.equal(h.node('time').value, '07:08');
  await h.save(); assert.equal(posts(h).length, 2);
});

test('Demo GET/save/reentry/reset are page-memory only with no CGI, browser storage, automatic timer or reboot', async () => {
  const h = await active({}, { demo: true, handler: () => assert.fail('Demo must never reach HTTP transport.') });
  assert(h.node('options').hidden); await h.edit('enabled', true); await h.edit('mode', 'weekly'); await h.edit('day-2', true); await h.edit('time', '08:09');
  await h.save(); assert.match(status(h), /模拟配置.*本页内存.*不触发重启/); assert.match(h.node('state').textContent, /不代表设备能力/);
  h.schedule.leave('reboot'); h.state.viewEpoch++; await h.enter(); assert.equal(h.node('time').value, '08:09'); assert(h.node('day-2').checked);
  h.state.epoch++; h.schedule.reset(); await h.enter(); assert.equal(h.node('time').value, '08:09', 'Only page reload destroys the Demo memory store.');
  assert.equal(h.apiCalls, 0); assert.equal(h.requests.length, 0); assert.equal(h.timers.size, 0);
  assert.doesNotMatch(source, /setTimeout|setInterval|localStorage|sessionStorage|indexedDB|\bfetch\s*\(|api\(['"]reboot['"]/);
  const otherPage = await active({}, { demo: true }); assert.equal(otherPage.node('enabled').checked, false); assert.equal(otherPage.node('time').value, '03:00');
});
