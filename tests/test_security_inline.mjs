// SPDX-License-Identifier: GPL-2.0-only
// Isolated DOM/source and pure-function tests. No browser layout, real network,
// production CGI, UCI, nftables or router hardware is exercised here.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const source = readFileSync(new URL('../package/r3g-ui/files/www/assets/app.js', import.meta.url), 'utf8');
const html = readFileSync(new URL('../package/r3g-ui/files/www/index.html', import.meta.url), 'utf8');
const startup = /\r?\n  createCharts\(\);\r?\n  bindEvents\(\);\r?\n  void bootstrap\(\);(?=\r?\n\}\)\(\);)/;
assert.match(source, startup, 'Never run the real startup in a test.');
const sectionFor = key => {
  const section = html.match(new RegExp(`<section id="view-${key}"[\\s\\S]*?</section>`))?.[0];
  assert(section, `Missing security section ${key}`);
  return section;
};
const markup = '<div id="notice" hidden><span id="notice-text"></span></div>' +
  sectionFor('connection-limits') + sectionFor('mac-access');
const copy = value => JSON.parse(JSON.stringify(value));
const config = rules => ({ available: true, reason: '', rules });
const schedule = { mode: 'group', name: '' };
const groups = {
  time: [{ name: '晚间', days: ['1', '2'], start: '18:00', end: '24:00' }],
  ipv4: [{ name: '工作区', addresses: ['192.168.8.0/24'] }],
  ipv6: [{ name: '工作区', addresses: ['2001:db8::/64'] }],
  mac: [{ name: '终端', addresses: ['02:11:22:33:44:55'] }, { name: '空组', addresses: [] }]
};
const limit = (type = 'ipv4', fields = {}) => ({ name: type, enabled: true, source_type: type,
  addresses: [{ ipv4: '192.168.8.2', ipv6: '2001:db8::2', mac: '02:11:22:33:44:55' }[type]],
  group: '', tcp_limit: 10, udp_limit: 20, schedule: copy(schedule), ...fields });
const macRule = fields => ({ name: '手机', enabled: true, mac: '02:11:22:33:44:55', schedule: copy(schedule), ...fields });

// A small live DOM: moving nodes really removes them from their previous parent.
// Parsing checks nesting and table structure instead of accepting invalid div/tr
// arrangements that browsers would silently repair with foster parenting.
class Node {
  constructor(tagName, owner) {
    this.tagName = tagName; this.owner = owner; this.children = []; this.parent = null;
    this.attributes = new Map(); this.dataset = {}; this.listeners = new Map();
    this.id = ''; this.className = ''; this.hidden = false; this.disabled = false;
    this.checked = false; this._value = ''; this.type = '';
    const names = () => new Set(this.className.split(/\s+/).filter(Boolean));
    this.classList = {
      contains: name => names().has(name),
      add: name => { const next = names(); next.add(name); this.className = [...next].join(' '); },
      remove: name => { const next = names(); next.delete(name); this.className = [...next].join(' '); },
      toggle: (name, force = !names().has(name)) => { this.classList[force ? 'add' : 'remove'](name); return force; }
    };
  }
  set value(value) { this._value = String(value); }
  get value() { return this._value; }
  get options() { return this.children.filter(node => node.tagName === 'option'); }
  get textContent() { return this.tagName === '#text' ? this.value : this.children.map(node => node.textContent).join(''); }
  set textContent(value) {
    if (this.tagName === '#text') this.value = value;
    else this.replaceChildren(this.owner.createTextNode(value));
  }
  setAttribute(name, value = '') {
    value = String(value); this.attributes.set(name, value);
    if (['id', 'class', 'type', 'value'].includes(name)) this[name === 'class' ? 'className' : name] = value;
    if (['hidden', 'disabled', 'checked', 'required'].includes(name)) this[name] = true;
    if (name.startsWith('data-')) this.dataset[name.slice(5).replace(/-([a-z])/g, (_, char) => char.toUpperCase())] = value;
  }
  getAttribute(name) {
    if (name === 'id') return this.id || null;
    if (name === 'class') return this.className || null;
    return this.attributes.get(name) ?? null;
  }
  hasAttribute(name) { return this.getAttribute(name) !== null; }
  removeAttribute(name) {
    this.attributes.delete(name);
    if (['hidden', 'disabled', 'checked', 'required'].includes(name)) this[name] = false;
  }
  append(...nodes) {
    for (let node of nodes) {
      if (typeof node !== 'object') node = this.owner.createTextNode(node);
      node.remove(); node.parent = this; this.children.push(node);
      if (this.tagName === 'select' && this.options.length === 1) this.value = node.value;
    }
  }
  replaceChildren(...nodes) { this.children.forEach(node => { node.parent = null; }); this.children = []; this.append(...nodes); }
  remove() {
    if (this.parent) this.parent.children = this.parent.children.filter(node => node !== this);
    this.parent = null;
  }
  matches(selector) {
    const match = /^(\w+)?(?:\.([\w-]+))?(?:\[([\w-]+)(?:="([^"]*)")?\])?$/.exec(selector.trim());
    assert(match, `Unsupported test selector: ${selector}`);
    const [, tag, cls, attr, value] = match;
    return (!tag || this.tagName === tag) && (!cls || this.classList.contains(cls)) &&
      (!attr || (value === undefined ? this.hasAttribute(attr) : this.getAttribute(attr) === value));
  }
  querySelectorAll(selector) {
    const result = [], selectors = selector.split(',');
    const visit = root => {
      for (const node of root.children) {
        if (node.tagName !== '#text' && selectors.some(part => node.matches(part))) result.push(node);
        visit(node);
      }
    };
    visit(this); return result;
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  closest(selector) {
    for (let node = this; node; node = node.parent) if (node.matches(selector)) return node;
    return null;
  }
  addEventListener(name, callback, options = {}) {
    const list = this.listeners.get(name) || [];
    list.push({ callback, once: Boolean(options.once) }); this.listeners.set(name, list);
  }
  async emit(name, details = {}) {
    if (this.disabled && ['click', 'keydown'].includes(name)) return;
    const event = { target: this, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, ...details };
    for (const item of [...this.listeners.get(name) || []]) {
      if (item.once) this.listeners.set(name, this.listeners.get(name).filter(other => other !== item));
      await item.callback(event);
    }
    return event;
  }
  focus() { this.owner.activeElement = this; }
}

function documentFixture() {
  const document = new Node('document', null); document.owner = document;
  document.createElement = name => new Node(name, document);
  document.createElementNS = (_, name) => document.createElement(name);
  document.createTextNode = value => { const node = document.createElement('#text'); node.value = value; return node; };
  document.getElementById = id => document.querySelector(`[id="${id}"]`);
  const decode = value => value.replace(/&(?:amp|lt|gt|quot|#39);/g,
    entity => ({ '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#39;': "'" })[entity]);
  const stack = [document], ids = new Set(), voids = new Set(['input', 'br', 'hr']);
  const tokens = /<!--[^]*?-->|<\/[a-z][\w-]*\s*>|<([a-z][\w-]*)\b((?:"[^"]*"|'[^']*'|[^'">])*)>/gi;
  let previous = 0;
  for (const token of markup.matchAll(tokens)) {
    const text = markup.slice(previous, token.index); previous = token.index + token[0].length;
    if (text) stack.at(-1).append(document.createTextNode(decode(text)));
    if (token[0].startsWith('<!--')) continue;
    if (token[0].startsWith('</')) {
      assert.equal(stack.at(-1).tagName, token[0].slice(2, -1).trim(), 'Properly nested security HTML');
      stack.pop(); continue;
    }
    const node = document.createElement(token[1]);
    for (const attr of token[2].matchAll(/([^\s=/'">]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s'"=<>`]+)))?/g))
      node.setAttribute(attr[1], decode(attr[2] ?? attr[3] ?? attr[4] ?? ''));
    if (node.id) { assert(!ids.has(node.id), `Duplicate ID ${node.id}`); ids.add(node.id); }
    const parent = stack.at(-1);
    if (['thead', 'tbody', 'tfoot'].includes(node.tagName)) assert.equal(parent.tagName, 'table');
    if (node.tagName === 'tr') assert(['thead', 'tbody', 'tfoot'].includes(parent.tagName));
    if (['td', 'th'].includes(node.tagName)) assert.equal(parent.tagName, 'tr');
    parent.append(node);
    if (!voids.has(node.tagName)) stack.push(node);
  }
  assert.equal(stack.length, 1);
  return document;
}

function harness(key = 'connection-limits', rules = [], { overrides = '', globals = {} } = {}) {
  const document = documentFixture(); let requests = 0;
  const context = vm.createContext({ URLSearchParams, TextEncoder, AbortController, document,
    navigator: { onLine: true }, window: { location: { search: '?demo=1', protocol: 'https:', hostname: 'router.invalid' } },
    fetch: async () => { requests++; throw new Error('No real requests permitted.'); }, ...globals });
  vm.runInContext(source.replace(startup, `
    ${overrides}
    state.session = { authenticated: true, csrf: 'security-inline-test', timeout: 900 };
    globalThis.app = { state, api, demoData, bindSecurityRules, renderSecurityRules, renderSecurityRows,
      securityCanAdd, securityMax, validSecurityConfig, securityReferencesValid, readSecurityGroups,
      securityReadbackMatches, securitySelectorsCompatible, validSecuritySchedule, securityScheduleLabel,
      limitAddress, openSecurityEditor, stageSecurityRule, collectSecurityRules, readConnectionLimits,
      readSecuritySchedule, setConnectionLimitTab, syncSecurityRules, changeSecurityRule,
      commitSecurityRules, saveSecurityConfiguration };`), context, { timeout: 1000 });
  const { app } = context;
  const data = config(copy(rules)); app.state.view = key; app.state.ready.add(key); app.state.config[key] = data;
  app.bindSecurityRules(key); app.renderSecurityRules(key, data, copy(groups));
  return { app, document, c: field => document.getElementById(`${key}-${field}`), requests: () => requests };
}
const directInputs = row => row.querySelectorAll('input');
const change = async (input, value) => { input.value = value; await input.emit('input'); };

test('Security editors are valid per-cell table rows stored in hidden sibling tbody elements', () => {
  const document = documentFixture();
  for (const [key, columns] of [['connection-limits', 9], ['mac-access', 8]]) {
    const editor = document.getElementById(`${key}-editor`), storage = document.getElementById(`${key}-editor-storage`);
    assert.equal(editor.tagName, 'tr'); assert.equal(editor.parent, storage);
    assert.equal(storage.tagName, 'tbody'); assert.equal(storage.hidden, true);
    assert.equal(editor.children.filter(node => node.tagName === 'td').length, columns);
    assert.equal(storage.parent.tagName, 'table');
    assert.equal(storage.parent.querySelectorAll('th').length, columns);
    assert.equal(editor.querySelectorAll('fieldset,dialog').length, 0);
    for (const node of editor.querySelectorAll('input,textarea,select')) {
      assert(node.closest('label'), `${node.id} needs a visible label`);
      for (const id of (node.getAttribute('aria-describedby') || '').split(/\s+/).filter(Boolean))
        assert(document.getElementById(id), `${node.id} references existing help`);
    }
    const scroll = storage.closest('.table-scroll');
    assert.equal(scroll.getAttribute('role'), 'region'); assert.equal(scroll.getAttribute('tabindex'), '0');
    assert.equal(document.getElementById(`${key}-time-group`).options[0].value, '');
    assert.equal(document.getElementById(`${key}-time-group`).options[0].textContent, '全天');
  }
  assert.deepEqual(document.querySelectorAll('[data-limit-tab]').map(node => node.dataset.limitTab), ['ipv4', 'ipv6', 'mac']);
  for (const name of ['tcp', 'udp']) {
    const input = document.getElementById(`connection-limits-${name}-limit`);
    assert.equal(input.type, 'text'); assert.equal(input.getAttribute('inputmode'), 'numeric');
    assert.equal(input.getAttribute('pattern'), '[0-9]+');
  }
  const block = source.slice(source.indexOf('  const isSecurityPage'), source.indexOf('\n  function renderSystem', source.indexOf('  const isSecurityPage')));
  assert.doesNotMatch(block, /showModal|securityModeDisplays|group-dialog/,
    'Rule editing stays inline; only the shared explicit New group choice opens a dialog.');
  assert.match(block, /addCreateGroupChoice\(select, limitGroupKeys\[type\]\)/);
  assert.match(block, /addCreateGroupChoice\(select, 'time-groups'\)/);
  assert.doesNotMatch(block, /makeInput\([^\n]*'number'/);
});

test('Source normalization accepts a single host, CIDR, ordered IP range or unicast MAC', () => {
  const { app } = harness();
  for (const [type, input, result] of [
    ['ipv4', '192.168.1.1/24', '192.168.1.0/24'], ['ipv4', '192.168.1.1', '192.168.1.1'],
    ['ipv4', '192.168.1.1-192.168.1.8', '192.168.1.1-192.168.1.8'],
    ['ipv6', '2001:0DB8::beef/64', '2001:db8::/64'], ['ipv6', '2001:db8::1-2001:db8::2', '2001:db8::1-2001:db8::2'],
    ['mac', '02:11:22:33:44:aa', '02:11:22:33:44:AA'],
    ['ipv4', '192.168.1.8-192.168.1.1', ''], ['ipv6', '2001:db8::2-2001:db8::1', ''],
    ['mac', '01:11:22:33:44:55', ''], ['mac', '00:00:00:00:00:00', ''],
    ['unknown', '02:11:22:33:44:55', ''], ['ipv4', '192.168.1.1,192.168.1.2', '']
  ]) assert.equal(app.limitAddress(type, input), result, `${type}: ${input}`);
});

test('Connection limits cap each family at 20 and the complete list at 60', () => {
  const { app } = harness();
  const rules = ['ipv4', 'ipv6', 'mac'].flatMap(type => Array.from({ length: 20 }, (_, index) => limit(type, { name: type + index })));
  assert.equal(app.securityMax('connection-limits'), 60);
  assert.equal(app.validSecurityConfig('connection-limits', config(rules)), true);
  assert.equal(app.validSecurityConfig('connection-limits', config([...rules, limit('ipv4', { name: 'overflow' })])), false);
  assert.equal(app.validSecurityConfig('connection-limits', config([...rules.slice(0, 20), limit('ipv4', { name: 'twenty-one' })])), false);
  assert.equal(app.securityCanAdd('connection-limits', rules.slice(0, 20), 'ipv4'), false);
  assert.equal(app.securityCanAdd('connection-limits', rules.slice(0, 20), 'ipv6'), true);
});

test('MAC access accepts legacy single-MAC rules or one MAC group, never combined/bulk/foreign sources', () => {
  const { app } = harness('mac-access');
  assert.equal(app.validSecurityConfig('mac-access', config([macRule()])), true);
  assert.equal(app.validSecurityConfig('mac-access', config([macRule({ mac: '', group: '终端' })])), true);
  for (const fields of [{ group: '终端' }, { mac: '', group: '' }, { group: null }, { group: undefined },
    { mac: '02:11:22:33:44:55 02:11:22:33:44:66' }, { mac: '', group: '终端', source_type: 'ipv4' }])
    assert.equal(app.validSecurityConfig('mac-access', config([macRule(fields)])), false);
  assert.equal(app.securityReferencesValid([macRule({ mac: '', group: '终端' })], groups), true);
  assert.equal(app.securityReferencesValid([macRule({ mac: '', group: '空组' })], groups), false);
  assert.equal(app.securityReferencesValid([macRule({ mac: '', group: '工作区' })], groups), false);
});

test('Both security pages read and verify MAC groups, including disabled rule references', async () => {
  const requested = [], signal = new AbortController().signal;
  let empty = false;
  const { app } = harness('mac-access', [], { globals: { requestGroups: (action, options) => {
    requested.push(action); assert.equal(options.signal, signal);
    return Promise.resolve({ groups: copy(action === 'time.groups' ? groups.time : empty ? [] : groups.mac) });
  } }, overrides: 'api = requestGroups;' });
  const rule = macRule({ enabled: false, mac: '', group: '终端' });
  const result = await app.readSecurityGroups('mac-access', [rule], signal);
  assert.deepEqual(requested.sort(), ['mac.groups', 'time.groups']);
  assert.deepEqual(copy(result.mac), groups.mac);
  empty = true;
  await assert.rejects(app.readSecurityGroups('mac-access', [rule], signal), { code: 'INVALID_RESPONSE' });
});

test('Legacy schedules remain readable and editing explicitly selects a new group or all-day', async () => {
  for (const key of ['connection-limits', 'mac-access']) for (const legacy of [
    { mode: 'weekly', days: ['1', '2'], start: '21:00', end: '05:00' },
    { mode: 'period', start: '2027-01-01T08:00', end: '2027-01-02T08:00' }
  ]) {
    const row = key === 'connection-limits' ? limit('ipv4', { schedule: legacy }) : macRule({ schedule: legacy });
    const { app, c } = harness(key, [row]);
    assert.equal(app.validSecuritySchedule(legacy), true);
    const before = copy(app.state.security.rules);
    await c('body').querySelector('.table-edit-toggle').emit('click');
    assert.equal(c('time-group').value, '\u0001legacy');
    assert.match(c('schedule-help').textContent, /原计划.*明确选择/);
    await c('stage').emit('click');
    assert(app.state.security.editor); assert.deepEqual(copy(app.state.security.rules), before);
    assert.equal(c('time-group').getAttribute('aria-invalid'), 'true');
    c('time-group').value = '晚间';
    await c('time-group').emit('change'); await c('stage').emit('click');
    assert.equal(app.state.security.editor, null);
    assert.deepEqual(copy(app.collectSecurityRules(key).rules[0].schedule), { mode: 'group', name: '晚间' });
  }
});

test('Adding and editing connection limits move the persistent editor into the corresponding table row', async () => {
  const { app, c, document, requests } = harness('connection-limits', [limit()]);
  const originalRules = copy(app.state.config['connection-limits'].rules);
  const editor = c('editor'), originalInput = directInputs(c('body').children[0])[0];
  await change(originalInput, '4096');
  await c('body').querySelector('.table-edit-toggle').emit('click');
  assert.equal(c('body').children[0], editor); assert.equal(editor.hidden, false);
  assert.equal(c('tcp-limit').value, '4096'); assert.equal(c('save').disabled, true); assert.equal(c('add').disabled, true);
  assert.equal(document.getElementById('limit-tab-ipv6').disabled, true);
  assert.equal(app.setConnectionLimitTab('ipv6'), false);
  await change(c('tcp-limit'), '123'); c('name').value = '取消草稿';
  await c('cancel').emit('click');
  assert.equal(editor.parent, c('editor-storage')); assert.equal(editor.hidden, true);
  assert.equal(directInputs(c('body').children[0])[0], originalInput); assert.equal(originalInput.value, '4096');
  assert.deepEqual(copy(app.state.config['connection-limits'].rules), originalRules);

  await c('add').emit('click');
  assert.equal(c('body').children.at(-1), editor); assert.equal(c('body').children.length, 2);
  assert.equal(c('time-group').value, ''); assert.equal(originalInput.disabled, true);
  assert.equal(c('body').querySelector('.table-delete-toggle').disabled, true);
  assert.deepEqual(c('group').options.filter(node => node.value.startsWith('\u0001')).map(node => node.value), ['\u0001create']);
  assert.equal(c('group').dataset.groupKey, 'ip-groups');
  assert.equal(c('group').options.at(-1).textContent, '新建…');
  assert.equal(c('time-group').options.at(-1).value, '\u0001create');
  assert.equal(c('time-group').dataset.groupKey, 'time-groups');
  c('name').value = '新网段'; await change(c('addresses'), '192.168.1.1/24');
  assert.equal(c('group').disabled, true);
  c('tcp-limit').value = '0'; c('udp-limit').value = '4096';
  await c('stage').emit('click');
  assert.equal(app.state.security.editor, null); assert.equal(editor.parent, c('editor-storage'));
  const payload = copy(app.collectSecurityRules('connection-limits'));
  assert.equal(payload.rules[0].tcp_limit, 4096);
  assert.deepEqual(payload.rules[1].addresses, ['192.168.1.0/24']);
  assert.deepEqual(payload.rules[1].schedule, schedule);
  assert.equal(payload.rules[1].tcp_limit, 0); assert.equal(payload.rules[1].udp_limit, 4096);
  assert.deepEqual(copy(app.state.config['connection-limits'].rules), originalRules, 'Staging never overwrites the saved baseline.');
  assert.equal(requests(), 0, 'The row controls do not submit a configuration.');
});

test('Direct text limits retain incomplete drafts across all tabs and focus the original invalid input on collection', async () => {
  const key = 'connection-limits', { app, c, document } = harness(key, ['ipv4', 'ipv6', 'mac'].map(type => limit(type)));
  const inputs = {};
  for (const [type, value] of [['ipv4', '30'], ['ipv6', ''], ['mac', '4096']]) {
    app.setConnectionLimitTab(type);
    inputs[type] = directInputs(c('body').children[0])[0];
    assert.equal(inputs[type].type, 'text'); assert.equal(inputs[type].inputMode, 'numeric');
    assert.equal(inputs[type].pattern, '[0-9]+');
    await change(inputs[type], value);
  }
  assert.throws(() => app.collectSecurityRules(key), /0–4096/);
  assert.equal(app.state.security.tab, 'ipv6'); assert.equal(document.activeElement, inputs.ipv6);
  assert.equal(directInputs(c('body').children[0])[0], inputs.ipv6);
  for (const bad of ['', '-1', '1.5', '1e2', ' 1', '4097', 'Infinity']) {
    await change(inputs.ipv6, bad); assert.throws(() => app.collectSecurityRules(key), /0–4096/);
  }
  await change(inputs.ipv6, '0');
  assert.deepEqual(copy(app.collectSecurityRules(key)).rules.map(row => row.tcp_limit), [30, 0, 4096]);
  for (const type of ['ipv4', 'ipv6', 'mac']) {
    app.setConnectionLimitTab(type); assert.equal(directInputs(c('body').children[0])[0], inputs[type]);
  }
});

test('MAC access single-source editing is mutually exclusive; ordinary edits never open a dialog or submit batches', async () => {
  const key = 'mac-access', { app, c, requests } = harness(key);
  await c('add').emit('click'); const editor = c('editor');
  assert.equal(editor.parent, c('body')); assert.equal(editor.children.filter(node => node.tagName === 'td').length, 8);
  assert.equal(c('time-group').value, ''); assert.equal(c('mac').tagName, 'input');
  c('name').value = '分组规则';
  await change(c('mac'), '02:11:22:33:44:55'); assert.equal(c('group').disabled, true);
  c('group').value = '终端'; await c('stage').emit('click');
  assert(app.state.security.editor); assert.equal(app.state.security.rules.length, 0);
  c('group').value = ''; await change(c('mac'), '02:11:22:33:44:55 02:11:22:33:44:66');
  await c('stage').emit('click'); assert(app.state.security.editor); assert.equal(app.state.security.rules.length, 0);
  await change(c('mac'), ''); c('group').value = '终端'; await c('group').emit('change');
  assert.equal(c('mac').disabled, true); assert.equal(c('group').disabled, false);
  assert.deepEqual(c('group').options.filter(node => node.value.startsWith('\u0001')).map(node => node.value), ['\u0001create']);
  assert.equal(c('group').dataset.groupKey, 'mac-groups');
  assert.equal(c('group').options.at(-1).textContent, '新建…');
  assert.equal(Boolean(app.state.groupDialog), false);
  assert.equal(app.state.dialogOpen, false);
  await c('stage').emit('click');
  assert.equal(editor.hidden, true); assert.equal(editor.parent, c('editor-storage'));
  assert.deepEqual(copy(app.collectSecurityRules(key)), { rules: [macRule({ name: '分组规则', mac: '', group: '终端', outlet: 'all', terminal: '' })] });
  await c('body').querySelector('.table-edit-toggle').emit('click');
  assert.equal(c('body').children[0], editor); assert.equal(c('group').value, '终端');
  c('name').value = '取消修改'; await c('cancel').emit('click');
  assert.equal(app.state.security.rules[0].name, '分组规则'); assert.equal(requests(), 0);
});

test('Readback matching canonicalizes optional legacy fields but rejects lost rules, source/time/outlet or limits changes', () => {
  const { app } = harness();
  const key = 'connection-limits', sent = limit('ipv4', { addresses: ['192.168.1.1/24'] });
  const read = { ...sent, addresses: ['192.168.1.0/24'], outlet: 'all' };
  assert.equal(app.securityReadbackMatches(key, { rules: [sent] }, config([read])), true);
  for (const change of [{ enabled: false }, { name: '不同名称' }, { tcp_limit: 11 }, { udp_limit: 21 }, { outlet: 'wan2' },
    { group: '工作区' }, { addresses: ['192.168.2.0/24'] }, { schedule: { mode: 'group', name: '晚间' } }])
    assert.equal(app.securityReadbackMatches(key, { rules: [sent] }, config([{ ...read, ...change }])), false);
  for (const invalid of [null, {}, config([]), { ...config([read]), available: false }])
    assert.equal(app.securityReadbackMatches(key, { rules: [sent] }, invalid), false);
  assert.equal(app.securityReadbackMatches(key, { rules: null }, config([read])), false);
  assert.equal(app.securityReadbackMatches('mac-access', { rules: [macRule({ mac: '02:11:22:33:44:aa' })] },
    config([macRule({ mac: '02:11:22:33:44:AA', outlet: 'all', terminal: '', group: '' })])), true);
});

test('Unavailable or unverified security configuration locks editor controls and collection instead of staging a replacement', async () => {
  const key = 'mac-access', { app, c } = harness(key);
  await c('add').emit('click'); c('name').value = '未核实'; c('mac').value = '02:11:22:33:44:55';
  app.state.ready.delete(key); app.syncSecurityRules(key);
  assert.equal(c('stage').disabled, true); assert.equal(c('cancel').disabled, true); assert.equal(c('save').disabled, true);
  app.stageSecurityRule(key); assert.equal(app.state.security.rules.length, 0);
  assert.throws(() => app.collectSecurityRules(key), /完成或取消/);
});

test('Existing saved-row actions keep the clean-baseline immediate toggle and confirmation-delete contract', async () => {
  const calls = [];
  const { app, c } = harness('mac-access', [macRule()], { globals: { record: (kind, ...args) => calls.push([kind, ...args]) },
    overrides: `commitSecurityRules = async (...args) => { record('toggle', ...args); return true; };
      confirmImmediateDelete = async options => { record('confirm', options); return true; };` });
  const rule = app.state.security.rules[0];
  await app.changeSecurityRule('mac-access', rule, false);
  assert.equal(calls[0][0], 'toggle'); assert.equal(calls[0][1], 'mac-access');
  assert.equal(calls[0][2].rules[0].enabled, false); assert.equal(rule.enabled, true);
  await app.changeSecurityRule('mac-access', rule, true);
  assert.equal(calls[1][0], 'confirm'); assert.equal(calls[1][1].baselineClean, true);
  assert.equal(calls[1][1].current(), true); assert.deepEqual(copy(calls[1][1].payload), { rules: [] });
  assert.equal(typeof calls[1][1].commit, 'function');
  app.state.dirty.add('mac-access');
  await app.changeSecurityRule('mac-access', rule, false); assert.equal(calls.length, 2);
  await c('body').querySelector('.table-edit-toggle').emit('click');
  await app.changeSecurityRule('mac-access', rule, true); assert.equal(calls.length, 2);
});

function commitHarness({ mismatch = false, missingGroups = false, lostRead = false, gate = null } = {}) {
  const requests = [], timers = new Map(); let serial = 0, stored = [limit()];
  const transport = async (action, options = {}) => {
    const method = options.method || 'GET'; requests.push({ action, method, body: copy(options.body ?? null) });
    if (action === 'connection.limits') {
      if (method === 'POST') { stored = copy(options.body.rules); return { applied: true }; }
      if (gate) await gate;
      if (lostRead) throw Object.assign(new Error('read response lost'), { code: 'NETWORK_ERROR' });
      const fresh = copy(stored); if (mismatch) fresh[0].tcp_limit++;
      return config(fresh);
    }
    if (action === 'mac.groups' && missingGroups) throw Object.assign(new Error('MAC groups unavailable'), { code: 'INVALID_RESPONSE' });
    const type = { 'time.groups': 'time', 'ip.groups': 'ipv4', 'ipv6.groups': 'ipv6', 'mac.groups': 'mac' }[action];
    assert(type, `Unexpected request ${action}`); return { groups: copy(groups[type]) };
  };
  const h = harness('connection-limits', stored, { globals: { transport,
    window: { location: { search: '?demo=1', protocol: 'https:', hostname: 'router.invalid' },
      clearTimeout: id => timers.delete(id), setTimeout: fn => { const id = ++serial; timers.set(id, fn); return id; } } },
    overrides: `api = transport;
      syncWriteAccess = () => syncSecurityRules(state.view);
      scheduleStatus = () => {}; scheduleLogs = () => {};` });
  return { ...h, requests, timers };
}

test('Security submission waits for matching rule and group readback before declaring success', async () => {
  let resume; const gate = new Promise(resolve => { resume = resolve; });
  const h = commitHarness({ gate }), { app, c, document } = h;
  await change(directInputs(c('body').children[0])[0], '123');
  let prevented = false;
  const save = app.saveSecurityConfiguration({ preventDefault() { prevented = true; } }, 'connection-limits');
  assert.equal(prevented, true); assert.equal(app.state.writing, true); assert.equal(c('save').disabled, true);
  assert.equal(app.state.config['connection-limits'].rules[0].tcp_limit, 10);
  assert.equal(app.state.dirty.has('connection-limits'), true);
  assert.doesNotMatch(document.getElementById('notice').className, /notice-success/);
  resume(); assert.equal(await save, true);
  assert.equal(app.state.writing, false); assert.equal(app.state.dirty.has('connection-limits'), false);
  assert.equal(app.state.config['connection-limits'].rules[0].tcp_limit, 123);
  assert.equal(h.requests.filter(item => item.method === 'POST').length, 1);
  assert.deepEqual(h.requests.filter(item => item.method === 'GET').map(item => item.action).sort(),
    ['connection.limits', 'ip.groups', 'ipv6.groups', 'mac.groups', 'time.groups']);
  assert.match(document.getElementById('notice').className, /notice-success/); assert.equal(h.timers.size, 0);
});

test('Lost, mismatching or incomplete readback never shows success or drops the security draft and never resends POST', async () => {
  for (const mode of [{ lostRead: true }, { mismatch: true }, { missingGroups: true }]) {
    const h = commitHarness(mode), { app, c, document } = h;
    const draft = directInputs(c('body').children[0])[0]; await change(draft, '123');
    assert.equal(await app.saveSecurityConfiguration({ preventDefault() {} }, 'connection-limits'), false);
    assert.equal(app.state.ready.has('connection-limits'), false); assert.equal(app.state.dirty.has('connection-limits'), true);
    assert.equal(app.state.config['connection-limits'].rules[0].tcp_limit, 10, 'No invented readback baseline.');
    assert.equal(draft.value, '123'); assert.equal(directInputs(c('body').children[0])[0], draft);
    assert.equal(c('save').disabled, true); assert.equal(c('add').disabled, true);
    assert.equal(h.requests.filter(item => item.method === 'POST').length, 1);
    assert.match(document.getElementById('notice-text').textContent, /回读未能核实/);
    assert.doesNotMatch(document.getElementById('notice').className, /notice-success/);
    assert.equal(h.timers.size, 0);
  }
});
