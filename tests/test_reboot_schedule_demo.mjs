// SPDX-License-Identifier: GPL-2.0-only
// Runs the production module and app guards with explicit DOM/HTTP-memory boundaries.
// No browser, CGI, scheduler, target, firmware or hardware execution.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const root = new URL('../', import.meta.url);
const read = file => readFileSync(new URL(file, root), 'utf8');
const ui = 'package/r3g-ui/files/www/';
const html = read(ui + 'index.html'), css = read(ui + 'assets/app.css');
const source = read(ui + 'assets/reboot-schedule.js'), app = read(ui + 'assets/app.js');
const markup = html.slice(html.indexOf('<form id="reboot-schedule-form"'), html.indexOf('</form>', html.indexOf('<form id="reboot-schedule-form"')) + 7);
const boot = /\r?\n  createCharts\(\);\r?\n  bindEvents\(\);\r?\n  void bootstrap\(\);(?=\r?\n\}\)\(\);)/;
assert.match(app, boot);
const appScript = new vm.Script(app.replace(boot, `
  updateConnection = () => {};
  globalThis.demoTestApp = { state, api, requireApplied, readAfterWrite, writeBlocked, authError, online };
`), { filename: 'isolated-real-app.js' });
const script = new vm.Script(source, { filename: 'reboot-schedule.js' });
const copy = value => JSON.parse(JSON.stringify(value));
const ids = ['once', 'weekly', 'daily', 'disabled', 'clock_untrusted', 'expired', 'busy'];
const days = [1, 2, 3, 4, 5, 6, 0];
const config = patch => ({ enabled: false, mode: 'daily', time: '03:00', date: '', weekdays: [], ...patch });
const response = patch => ({ ...config(), available: true, timezone: 'CST-8', local_time: '2026-12-31 12:00:00',
  clock_trusted: true, next_at: null, state: 'disabled', ...patch });
const reply = value => ({ ok: true, status: 200, text: async () => JSON.stringify({ ok: true, data: value }) });

class Element {
  constructor(tag, document) {
    this.tagName = tag; this.document = document; this.children = []; this.attrs = new Map(); this.listeners = new Map();
    this.value = ''; this.checked = false; this.disabled = false; this.hidden = false; this.className = ''; this._text = '';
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
  append(child) { this.children.push(child); }
  matches(selector) {
    const match = /^(?:([\w-]+)|#([\w-]+))?(?:\[([\w-]+)(?:="([^"]*)")?\])?$/.exec(selector.trim());
    assert(match, selector);
    return (!match[1] || match[1] === this.tagName) && (!match[2] || match[2] === this.id) &&
      (!match[3] || this.attrs.has(match[3]) && (match[4] === undefined || this.getAttribute(match[3]) === match[4]));
  }
  querySelectorAll(selector) {
    const found = [], parts = selector.split(',');
    const visit = parent => { for (const child of parent.children) { if (parts.some(part => child.matches(part))) found.push(child); visit(child); } };
    visit(this); return found;
  }
  addEventListener(type, callback) { this.listeners.set(type, [...(this.listeners.get(type) || []), callback]); }
  removeEventListener(type, callback) { this.listeners.set(type, (this.listeners.get(type) || []).filter(value => value !== callback)); }
  async emit(type, force = false) {
    if (!force && this.disabled && ['click', 'input', 'change'].includes(type)) return;
    for (const callback of this.listeners.get(type) || []) await callback({ target: this, preventDefault() {} });
  }
  focus() { this.document.focused = this; }
}
function parse(text) {
  const document = { focused: null };
  document.body = new Element('body', document);
  document.getElementById = id => document.body.querySelectorAll('#' + id)[0] || null;
  document.querySelectorAll = selector => document.body.querySelectorAll(selector);
  const stack = [document.body], voids = new Set(['input', 'br']);
  for (const token of text.matchAll(/<\/?[\w-]+(?:"[^"]*"|'[^']*'|[^'">])*\/?\s*>|[^<]+/g)) {
    const value = token[0];
    if (!value.startsWith('<')) { const textNode = new Element('#text', document); textNode._text = value; stack.at(-1).append(textNode); continue; }
    const tag = /^<\/?([\w-]+)/.exec(value)[1];
    if (value.startsWith('</')) { assert.equal(stack.pop().tagName, tag); continue; }
    const node = new Element(tag, document);
    for (const attr of value.slice(value.indexOf(tag) + tag.length, value.lastIndexOf('>')).matchAll(/([\w-]+)(?:="([^"]*)")?/g)) node.setAttribute(attr[1], attr[2] || '');
    stack.at(-1).append(node); if (!voids.has(tag)) stack.push(node);
  }
  assert.equal(stack.length, 1);
  for (const select of document.querySelectorAll('select')) {
    const options = select.querySelectorAll('option'); select.value = (options.find(option => option.attrs.has('selected')) || options[0]).value;
  }
  return document;
}
function harness(options = {}) {
  const document = parse(options.omitExamples ? markup.replace(/\s*<div id="reboot-schedule-demo-examples"[^]*?<\/div>/, '') : markup);
  const requests = [], calls = [], timers = new Map(); let count = 0, schedule, store = response(options.data);
  const window = { location: { search: options.query ?? (options.demo === false ? '' : '?demo=1'), protocol: 'https:' },
    setTimeout(callback, delay) { const id = ++count; timers.set(id, { callback, delay }); return id; }, clearTimeout(id) { timers.delete(id); } };
  const navigator = { onLine: true };
  const context = vm.createContext({ window, document, navigator, URLSearchParams, TextEncoder, AbortController,
    fetch: async (url, init) => {
      assert.equal(url, '/cgi-bin/r3g-api?action=reboot.schedule');
      const request = { method: init.method, body: init.body ? JSON.parse(init.body) : undefined }; requests.push(request);
      if (request.method === 'POST') { store = { ...store, ...request.body }; return reply({ applied: true }); }
      return reply(store);
    } });
  appScript.runInContext(context, { timeout: 1500 });
  const realApp = context.demoTestApp, state = realApp.state;
  state.session = { authenticated: true, csrf: 'isolated-csrf' }; state.view = 'reboot'; state.viewEpoch = 1;
  const ctx = { state, $: id => document.getElementById(id), all: (selector, node = document) => node.querySelectorAll(selector),
    demo: options.demo !== false, online: realApp.online,
    api: (...args) => { calls.push('api'); return realApp.api(...args); },
    readAfterWrite: (...args) => { calls.push('readAfterWrite'); return realApp.readAfterWrite(...args); },
    requireApplied: result => { calls.push('requireApplied'); realApp.requireApplied(result); },
    writeBlocked: realApp.writeBlocked, authError: realApp.authError, syncWriteAccess: () => schedule?.sync(),
    scheduleStatus: () => calls.push('scheduleStatus'), scheduleLogs: () => calls.push('scheduleLogs'), handleError() {} };
  const api = ctx.api;
  (options.mutateSource ? new vm.Script(options.mutateSource(source), { filename: 'negative-snapshot-mutation.js' }) : script).runInContext(context, { timeout: 1500 });
  schedule = window.R3GRebootSchedule.create(ctx);
  const node = suffix => { const found = document.getElementById('reboot-schedule-' + suffix); assert(found, suffix); return found; };
  return { document, window, navigator, state, ctx, api, schedule, requests, calls, timers, realApp, node,
    async enter() { await schedule.enter(); }, save: () => node('form').emit('submit'),
    sample: (id, force = false) => node('demo-' + id).emit('click', force),
    async edit(suffix, value) { const input = node(suffix); if (input.type === 'checkbox') input.checked = value; else input.value = value; await input.emit('change'); } };
}
async function active(options = {}) { const h = harness(options); await h.enter(); return h; }
const draft = h => config({ enabled: h.node('enabled').checked, mode: h.node('mode').value, time: h.node('time').value,
  date: h.node('mode').value === 'once' ? h.node('date').value : '',
  weekdays: h.node('mode').value === 'weekly' ? days.filter(day => h.node('day-' + day).checked).sort((a, b) => a - b) : [] });
const text = (h, suffix) => h.node(suffix).textContent;
const sampleConfig = {
  once: config({ enabled: true, mode: 'once', date: '2027-01-01', time: '03:30' }),
  weekly: config({ enabled: true, mode: 'weekly', time: '04:15', weekdays: [1, 3, 5] }),
  daily: config({ enabled: true }), disabled: config(), clock_untrusted: config({ enabled: true }),
  expired: config({ enabled: true, mode: 'once', date: '2026-12-30', time: '06:00' }), busy: config({ enabled: true })
};

test('Demo controls stay in the schedule form and do not share or replace the immediate-reboot action', () => {
  assert.match(markup, /^<form id="reboot-schedule-form"[^]*?<article class="panel reboot-schedule-panel">/);
  assert.equal((markup.match(/id="reboot-schedule-demo-examples"/g) || []).length, 1);
  assert.doesNotMatch(markup, /id="reboot-form"|id="reboot-submit"|onclick=/);
  assert.match(html, /<form id="reboot-form">[^]*?<input id="reboot-ack"[^>]*required>[^]*?<button id="reboot-submit"[^>]*type="submit"/);
  assert.match(app, /\$\('reboot-form'\)\.addEventListener\('submit', reboot\)/);
  assert.match(app, /await api\('reboot', \{ method: 'POST', body: \{\}, timeout: 15000 \}\)/);
  assert(html.indexOf('assets/reboot-schedule.js') < html.indexOf('assets/app.js'));
  assert.doesNotMatch(source, /ctx\.api\s*=/);
  assert.match(source, /window\.R3GRebootSchedule = Object\.freeze\(\{ create \}\)/);
});

test('production HTML defaults examples hidden, all sample buttons disabled, schedule off and children hidden', () => {
  const document = parse(markup), get = suffix => document.getElementById('reboot-schedule-' + suffix);
  assert(get('demo-examples').hidden); ids.forEach(id => { assert(get('demo-' + id).disabled); assert.equal(get('demo-' + id).type, 'button'); });
  assert.equal(get('enabled').checked, false); assert(get('options').hidden);
  assert.match(css, /\.reboot-schedule-demo-examples\{[^}]*flex-wrap:wrap[^}]*min-width:0;max-width:100%/);
  assert.match(css, /\.reboot-schedule-demo-examples\[hidden\]\{display:none\}/);
});

test('Demo starts disabled, no sample is silently applied, and public API exposes no simulation mutator', async () => {
  const h = await active(); assert.equal(h.node('demo-examples').hidden, false); ids.forEach(id => assert.equal(h.node('demo-' + id).disabled, false));
  assert(h.node('options').hidden); assert.deepEqual(draft(h), config());
  assert.deepEqual(Object.keys(h.schedule).sort(), ['enter', 'leave', 'reset', 'sync']);
  assert.match(text(h, 'state'), /模拟快照：计划已停用.*不代表设备能力/);
  assert.match(text(h, 'clock'), /未验证真实时钟同步/); assert.match(text(h, 'local-time'), /2026-12-31 12:00:00/);
  assert.deepEqual(h.calls, []); assert.equal(h.requests.length, 0); assert.equal(h.timers.size, 0);
});

for (const id of ids) test(`${id}: sample fills only a draft; reading/status/next summary and device transport remain unchanged`, async () => {
  const h = await active(), saved = text(h, 'saved'), state = text(h, 'state'), next = text(h, 'next');
  await h.sample(id); assert.deepEqual(draft(h), sampleConfig[id]);
  assert.equal(text(h, 'saved'), saved); assert.equal(text(h, 'state'), state); assert.equal(text(h, 'next'), next);
  assert.match(text(h, 'status'), /草稿未保存，点保存生效到本页模拟/); assert.match(text(h, 'draft-note'), /草稿未保存，点保存生效到本页模拟/);
  assert(h.state.dirty.has('reboot.schedule')); assert.equal(h.node('options').hidden, !sampleConfig[id].enabled);
  assert.equal(h.node('date-row').hidden, sampleConfig[id].mode !== 'once'); assert.equal(h.node('weekdays-row').hidden, sampleConfig[id].mode !== 'weekly');
  assert.equal(h.state.writing, false); assert.deepEqual(h.calls, []); assert.equal(h.requests.length, 0); assert.equal(h.ctx.api, h.api);
});

for (const [id, local, unix] of [['once', '2027-01-01 03:30:00', '1798745400'], ['weekly', '2027-01-01 04:15:00', '1798748100'], ['daily', '2027-01-01 03:00:00', '1798743600']])
  test(`${id}: explicit save uses requireApplied, exact parsed GET and a clearly fixed simulated next snapshot`, async () => {
    const h = await active(); await h.sample(id); await h.save();
    assert.match(text(h, 'status'), /模拟配置已保存并精确回读到本页内存.*不触发重启/); assert.match(text(h, 'state'), /模拟快照：计划待命.*不代表设备能力/);
    assert(text(h, 'next').includes(local)); assert(text(h, 'next').includes(unix)); assert.match(text(h, 'next'), /固定示例，非实时计算/);
    assert.equal(h.state.dirty.has('reboot.schedule'), false); assert.doesNotMatch(text(h, 'draft-note'), /草稿未保存/);
    assert.deepEqual(h.calls, ['requireApplied', 'scheduleStatus', 'scheduleLogs']); assert.equal(h.requests.length, 0); assert.equal(h.timers.size, 0);
    await h.node('refresh').emit('click'); assert(text(h, 'next').includes(local)); assert.deepEqual(draft(h), sampleConfig[id]);
  });

for (const [id, message] of [['clock_untrusted', /模拟时钟不可信.*不会触发/], ['expired', /模拟快照：一次计划已过期.*不会补执行/], ['busy', /模拟快照：当前正忙/]])
  test(`${id}: scenario becomes a parsed saved snapshot only through the common save feedback warning path`, async () => {
    const h = await active(); await h.sample('daily'); await h.save(); const saved = text(h, 'saved');
    await h.sample(id); assert.equal(text(h, 'saved'), saved); assert.match(text(h, 'state'), /计划待命/);
    await h.save(); assert.equal(h.node('status').className, 'notice notice-warning'); assert.match(text(h, 'status'), message);
    assert.match(text(h, 'state'), /模拟快照/); assert.match(text(h, 'next'), /模拟快照未给出下次计划时间/);
    if (id === 'clock_untrusted') assert.match(text(h, 'clock'), /模拟时钟未同步.*不会触发/);
    await h.node('refresh').emit('click'); assert.doesNotMatch(text(h, 'state'), /模拟快照：计划待命/);
    h.state.epoch++; h.schedule.reset(); await h.enter(); await h.save(); assert.match(text(h, 'status'), message);
    assert.equal(h.requests.length, 0); assert.equal(h.ctx.api, h.api);
  });

test('stop sample remains an unsaved draft until Save, then hides controls and clears fixed next', async () => {
  const h = await active(); await h.sample('once'); await h.save(); await h.sample('disabled');
  assert.match(text(h, 'state'), /计划待命/); assert.match(text(h, 'next'), /2027-01-01/); assert(h.node('options').hidden);
  await h.save(); assert.match(text(h, 'state'), /模拟快照：计划已停用/); assert.match(text(h, 'next'), /未给出下次/); assert.equal(h.node('date').value, '2027-01-01');
});

test('native mode, date/time and weekday edits preserve hidden drafts without sending or treating an edited sample as the old fixed snapshot', async () => {
  const h = await active(); await h.sample('once'); await h.edit('date', '2028-02-29'); await h.sample('weekly');
  await h.edit('day-0', true); await h.edit('day-3', false); await h.edit('mode', 'daily');
  assert.equal(h.node('date').value, '2028-02-29'); assert(h.node('day-0').checked); assert.equal(h.node('day-3').checked, false);
  await h.edit('mode', 'weekly'); assert.deepEqual(draft(h).weekdays, [0, 1, 5]);
  await h.save(); assert.match(text(h, 'saved'), /周日.*周一.*周五/); assert.match(text(h, 'next'), /未给出下次/);
  assert.equal(h.requests.length, 0); assert.equal(h.node('time').type, 'time'); assert.equal(h.node('date').type, 'date');
});

test('weekly zero days still fails validation and does not alter stored snapshot', async () => {
  const h = await active(); await h.sample('weekly'); for (const day of [1, 3, 5]) await h.edit('day-' + day, false);
  await h.save(); assert.match(text(h, 'status'), /至少选择一天/); assert.deepEqual(h.calls, []);
  assert.match(text(h, 'saved'), /开关=关/); assert.match(text(h, 'state'), /计划已停用/); assert(h.state.dirty.has('reboot.schedule'));
});

test('correcting the weekly group through Sunday clears the stale Monday error before and after save', async () => {
  const h = await active(); await h.sample('weekly');
  for (const day of [1, 3, 5]) await h.edit('day-' + day, false);
  await h.save();
  assert.equal(h.node('day-1').getAttribute('aria-invalid'), 'true');
  assert.match(text(h, 'status'), /每周至少选择一天/);
  await h.edit('day-0', true);
  for (const day of days) assert.equal(h.node('day-' + day).getAttribute('aria-invalid'), null);
  await h.save();
  assert.match(text(h, 'saved'), /周日/); assert.match(text(h, 'status'), /模拟配置已保存并精确回读/);
  for (const day of days) assert.equal(h.node('day-' + day).getAttribute('aria-invalid'), null);
  assert.equal(h.requests.length, 0);
});

test('native invalid date/time drafts still fail before any simulated save', async () => {
  const h = await active(); await h.sample('once'); await h.edit('date', '2027-02-29'); await h.save();
  assert.match(text(h, 'status'), /有效路由器本地日期/); assert.deepEqual(h.calls, []);
  await h.edit('date', '2027-01-01'); await h.edit('time', '24:00'); await h.save();
  assert.match(text(h, 'status'), /有效的 24 小时时间/); assert.deepEqual(h.calls, []);
});

test('refresh preserves an unsaved sample and keeps the saved reading different until explicit save', async () => {
  const h = await active(); await h.sample('once'); await h.save(); await h.sample('weekly'); await h.node('refresh').emit('click');
  assert.deepEqual(draft(h), sampleConfig.weekly); assert.match(text(h, 'saved'), /一次.*03:30/); assert.match(text(h, 'status'), /模拟配置.*草稿原样保留/);
  await h.save(); assert.match(text(h, 'saved'), /每周.*04:15/); assert.match(text(h, 'next'), /2027-01-01 04:15:00/);
});

for (const guard of ['maintenanceQueued', 'maintenanceUncertain', 'writing', 'dialogOpen', 'legacyPending', 'rebooting', 'macCloneBusy'])
  test(`${guard}: disabled or forced sample clicks cannot bypass the real app write guard`, async () => {
    const h = await active(); h.state[guard] = true; h.schedule.sync();
    for (const id of ids) { assert(h.node('demo-' + id).disabled); await h.sample(id, true); }
    assert.deepEqual(draft(h), config()); assert.equal(h.state.dirty.size, 0); assert.equal(h.requests.length, 0);
  });

for (const guard of ['auth', 'context', 'epoch', 'viewEpoch', 'other-view'])
  test(`${guard}: hidden/disabled forced clicks recheck live context and bound epoch before touching the draft`, async () => {
    const h = await active();
    if (guard === 'auth') h.state.session = null;
    if (guard === 'context') h.ctx.demo = false;
    if (guard === 'epoch') h.state.epoch++;
    if (guard === 'viewEpoch') h.state.viewEpoch++;
    if (guard === 'other-view') h.state.view = 'overview';
    h.schedule.sync(); assert(h.node('demo-weekly').disabled); await h.sample('weekly', true);
    assert.deepEqual(draft(h), config()); assert.equal(h.state.dirty.size, 0); assert.equal(h.requests.length, 0);
  });

test('local Demo follows the app offline exemption without any network, while real mode remains blocked offline', async () => {
  const h = await active(); h.navigator.onLine = false; h.schedule.sync();
  assert.equal(h.realApp.writeBlocked(), ''); await h.sample('weekly'); await h.save();
  assert.match(text(h, 'saved'), /每周.*04:15/); assert.equal(h.requests.length, 0);
  const real = await active({ demo: false }); real.navigator.onLine = false; real.schedule.sync();
  assert(real.realApp.writeBlocked()); assert(real.node('save').disabled); await real.sample('weekly', true);
  assert.deepEqual(draft(real), config()); assert.equal(real.requests.length, 1);
});

test('samples are blocked during initial reading and throughout the shared save/readback lock', async () => {
  const h = harness(), entering = h.enter(); const before = draft(h); assert(h.node('demo-once').disabled);
  const blocked = h.sample('once', true); assert.deepEqual(draft(h), before); await Promise.all([entering, blocked]);
  await h.sample('weekly'); const saving = h.save(); assert(h.state.writing); assert(h.node('save').disabled);
  const selected = draft(h), pending = ids.map(id => h.sample(id, true));
  assert.deepEqual(draft(h), selected); ids.forEach(id => assert(h.node('demo-' + id).disabled));
  await Promise.all([saving, ...pending]); assert.equal(h.state.writing, false); assert.match(text(h, 'saved'), /每周.*04:15/);
});

test('leave removes sample listeners, reentry binds once, captured stale handler cannot modify the new page', async () => {
  const h = await active(), stale = h.node('demo-once').listeners.get('click')[0];
  h.schedule.leave('reboot'); ids.forEach(id => assert.equal(h.node('demo-' + id).listeners.get('click').length, 0));
  await h.sample('weekly', true); assert.deepEqual(draft(h), config()); h.state.viewEpoch++; await h.enter(); await h.enter();
  ids.forEach(id => assert.equal(h.node('demo-' + id).listeners.get('click').length, 1)); stale(); assert.deepEqual(draft(h), config());
  await h.sample('weekly'); assert.deepEqual(draft(h), sampleConfig.weekly);
});

test('real mode cannot be switched to Demo by un-hiding/forcing buttons, context/query mutations, sync or reentry', async () => {
  const h = await active({ demo: false }); assert(h.node('demo-examples').hidden); assert.equal(h.requests.length, 1);
  h.node('demo-examples').hidden = false; h.ctx.demo = true; h.window.location.search = '?demo=1'; h.schedule.sync();
  for (const id of ids) { assert(h.node('demo-' + id).disabled); await h.sample(id, true); }
  assert(h.node('demo-examples').hidden); assert.deepEqual(draft(h), config()); assert.equal(h.state.dirty.size, 0);
  h.schedule.leave('reboot'); h.state.viewEpoch++; await h.enter(); assert.equal(h.requests.length, 2);
  assert.equal(h.ctx.api, h.api); assert.doesNotMatch(text(h, 'state'), /模拟/);
});

test('passing demo:true on a non-Demo page alone never exposes examples or avoids real GET', async () => {
  const h = await active({ demo: true, query: '' }); assert(h.node('demo-examples').hidden); assert.equal(h.requests.length, 1);
  await h.sample('once', true); assert.deepEqual(draft(h), config()); assert.equal(h.ctx.api, h.api);
});

test('module tolerates a legacy/fake DOM without the optional Demo row', async () => {
  const h = await active({ omitExamples: true }); await h.edit('enabled', true); await h.edit('time', '05:06'); await h.save();
  assert.match(text(h, 'saved'), /05:06/); assert.equal(h.requests.length, 0);
});

test('page-memory scenarios survive leave/reset but a new page starts disabled; no timers, storage or transport is added', async () => {
  const h = await active(); await h.sample('clock_untrusted'); await h.save(); h.schedule.leave('reboot'); h.state.viewEpoch++; await h.enter();
  assert.match(text(h, 'state'), /模拟快照：路由器时钟不可信/); h.state.epoch++; h.schedule.reset(); await h.enter();
  assert.match(text(h, 'state'), /模拟快照：路由器时钟不可信/); const other = await active(); assert.deepEqual(draft(other), config());
  assert.equal(h.requests.length, 0); assert.equal(h.timers.size, 0); assert.equal(h.ctx.api, h.api);
  assert.doesNotMatch(source, /setTimeout|setInterval|localStorage|sessionStorage|indexedDB|\bfetch\s*\(|\bnew Date\b|Date\.(?:now|UTC)|toISOString|toLocaleString|Intl\./);
});

for (const mutation of ['state', 'next']) test(`negative ${mutation} snapshot mutation is rejected by the real parser/readback path, never painted as validated`, async () => {
  const h = await active({ mutateSource: text => {
    const find = mutation === 'state' ? "state: 'clock_untrusted', clock_trusted: false" : "demo_next_local: '2027-01-01 03:30:00'";
    assert(text.includes(find)); return text.replace(find, mutation === 'state' ? 'state: 17, clock_trusted: false' : "demo_next_local: '2027-02-30 03:30:00'");
  } });
  await h.sample(mutation === 'state' ? 'clock_untrusted' : 'once'); await h.save();
  assert.equal(h.node('status').className, 'notice notice-warning'); assert.match(text(h, 'status'), /模拟保存未获完整确认.*草稿已保留/);
  assert.match(text(h, 'state'), /模拟保存后的计划状态未核实/); assert(h.node('save').disabled); ids.forEach(id => assert(h.node('demo-' + id).disabled));
  assert.equal(h.calls.filter(call => call === 'requireApplied').length, 1); assert.equal(h.requests.length, 0);
});
