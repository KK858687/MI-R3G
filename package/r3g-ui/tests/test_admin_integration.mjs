// SPDX-License-Identifier: GPL-2.0-only
// Real app/admin lifecycle with a local DOM and memory-only API boundary.
// No bootstrap, real network, CGI, maintenance helper or device writes execute.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { APP, copy, createUi } from './test_table_names_ui.mjs';

const BOARD = 'xiaomi,mi-router-3g', HASH = 'ab'.repeat(32), TOKEN = 'c'.repeat(64);
const id = value => value.toString(16).padStart(32, '0');
const entry = (value, name, username) => ({ id: id(value), name, username, password_set: true, start: null, expires: null });
const backend = readFileSync(new URL('../src/maintenance.c', import.meta.url), 'utf8');
const whitelist = backend.slice(backend.indexOf('static const struct m_file m_files[]'), backend.indexOf('#define M_COUNT'));
const paths = [...whitelist.matchAll(/\{"(\/etc\/[^\"]+)"/g)].map(match => match[1]);
const required = ['/etc/config/network', '/etc/config/wireless', '/etc/config/system', '/etc/config/dhcp', '/etc/config/firewall'];
const backup = { backup: { format: 'r3g-lite-settings-v1', board: BOARD,
  files: Object.fromEntries(paths.map(path => [path, required.includes(path) ? 'config fixture\n' : null])) } };

function harness(options = {}) {
  let accounts = [entry(1, '办公室', 'login_one'), entry(2, '家庭成员', 'login_two')], serial = 100, posted = false;
  let maintenance = { available: true, board: BOARD, backup_available: true, restore_available: true, firmware_available: true, job: null, stage: null };
  const requests = [], raw = [];
  const h = createUi({ demo: options.demo === true, api: async (action, request = {}) => {
    const method = request.method || 'GET'; requests.push({ action, method, body: request.body ? copy(request.body) : undefined });
    if (action === 'vpn.accounts' && method === 'GET') {
      const list = copy(accounts); if (posted && options.wrongName) list[0].name = 'unexpected';
      return { available: true, integrated: false, accounts: list };
    }
    if (action === 'vpn.accounts' && method === 'POST') {
      posted = true; if (options.saveError) throw Object.assign(new Error('fixture lost response'), { code: 'NETWORK_ERROR' });
      accounts = request.body.accounts.map(row => ({ id: row.id || id(serial++), name: row.name, username: row.username,
        password_set: true, start: row.start, expires: row.expires })); return { applied: true, accounts: copy(accounts) };
    }
    if (action === 'vpn.accounts.reveal') return { id: request.body.id, password: 'weak' };
    if (action === 'maintenance') return copy(maintenance);
    if (action === 'maintenance.backup') return copy(backup);
    if (action === 'maintenance.cancel') return { cancelled: true };
    if (action === 'maintenance.commit') { if (options.commitUnknown) return {}; maintenance.job = { state: 'queued', owned: true }; return { queued: true }; }
    assert.fail('Unexpected local API action: ' + action);
  }, fetch: async (url, request) => {
    raw.push({ url, ...request }); if (options.uploadError) throw new Error('fixture disconnected');
    return { ok: true, status: 200, text: async () => JSON.stringify({ ok: true, data: { token: TOKEN, kind: request.headers['X-R3G-Upload-Kind'],
      size: request.body.size, sha256: HASH, validated: true, allow_keep: options.allowKeep !== false } }) };
  } });
  h.ui.setConfirm(async () => true); h.bind();
  return { ...h, requests, raw, set maintenance(value) { maintenance = value; }, get accounts() { return copy(accounts); } };
}
const row = h => h.$('vpn-accounts-body').children[0];
const field = (node, name) => node.querySelector('[data-account-field="' + name + '"]');
const action = (node, name) => node.querySelector('[data-account-action="' + name + '"]');
const change = async (input, value) => { input.value = value; await input.emit('input'); };
async function stage(h) {
  await h.ui.navigate('maintenance'); const input = h.$('maintenance-firmware-file');
  input.files = [{ name: 'fixture.bin', size: 4096 }]; input.value = 'fixture.bin'; await input.emit('change');
}
async function acknowledge(h) {
  await change(h.$('maintenance-firmware-confirm'), 'UPGRADE R3G V1'); h.$('maintenance-firmware-ack').checked = true;
  await h.$('maintenance-firmware-ack').emit('input');
}

test('actual app registers admin pages outside generic config loading and navigates their real enter/leave/reset lifecycle', async () => {
  const h = harness(), generic = []; h.ui.setConfigLoader(async key => generic.push(key));
  assert(!h.ui.CONFIG_VIEWS.includes('maintenance')); assert(!h.ui.CONFIG_VIEWS.includes('vpn-accounts'));
  await h.ui.navigate('vpn-accounts'); assert.equal(h.requests[0].action, 'vpn.accounts'); assert.equal(row(h).children.length, 7);
  await action(row(h), 'reveal').emit('click'); const secret = field(row(h), 'password'); assert.equal(secret.value, 'weak');
  await h.ui.navigate('maintenance'); assert.equal(secret.value, ''); assert.equal(secret.type, 'password'); assert.equal(h.requests.at(-1).action, 'maintenance');
  assert.deepEqual(generic, []); await h.ui.navigate('vpn-accounts'); const old = row(h);
  await action(old, 'reveal').emit('click'); h.ui.resetSessionState(); assert.equal(field(old, 'password').value, '');
  assert.equal(h.ui.state.maintenanceQueued, false); assert.equal(h.ui.state.maintenanceUncertain, false);
  assert.equal(h.ui.admin() !== null, true);
});

test('custom account name is a separate second-column UTF-8 label and metadata/password preservation uses the saved full list', async () => {
  const h = harness(); await h.ui.navigate('vpn-accounts'); const original = row(h); await action(original, 'edit').emit('click');
  assert.equal(row(h), original); assert(original.children[1].contains(field(original, 'name'))); assert.equal(original.children[2].className, 'col-username');
  await change(field(original, 'name'), '中文备注'); await action(original, 'save').emit('click');
  const posted = h.requests.find(item => item.action === 'vpn.accounts' && item.method === 'POST').body.accounts;
  assert.equal(posted[0].name, '中文备注'); assert.equal(posted[0].username, 'login_one'); assert.equal(posted[1].name, '家庭成员');
  assert(posted.every(item => !Object.hasOwn(item, 'password'))); assert.equal(row(h).children[1].textContent, '中文备注');
  assert.equal(h.requests.at(-1).method, 'GET'); assert.match(h.$('vpn-accounts-status').textContent, /尚未绑定 VPN 协议|协议绑定尚未启用/);
  await action(row(h), 'delete').emit('click'); assert.equal(h.accounts[0].name, '家庭成员'); assert.equal(row(h).children[0].textContent, '1');
});

test('new account labels enforce the 64-byte optional-name limit while preserving the independent nonempty login and weak password contract', async () => {
  const h = harness(); await h.ui.navigate('vpn-accounts'); await h.$('vpn-accounts-add').emit('click'); const draft = h.$('vpn-accounts-body').children.at(-1);
  await change(field(draft, 'username'), '新账号'); await change(field(draft, 'password'), 'a'); await change(field(draft, 'name'), '中'.repeat(22));
  await action(draft, 'save').emit('click'); assert.equal(h.requests.filter(item => item.method === 'POST').length, 0);
  await change(field(draft, 'name'), '中'.repeat(21) + 'a'); await action(draft, 'save').emit('click');
  assert.equal(h.accounts.at(-1).name, '中'.repeat(21) + 'a'); assert.equal(h.accounts.at(-1).username, '新账号');
  const current = h.$('vpn-accounts-body').children.at(-1); await action(current, 'edit').emit('click'); await change(field(current, 'name'), '');
  await action(current, 'save').emit('click'); assert.equal(h.accounts.at(-1).name, '');
});

test('mismatched account name readback keeps the original draft locked and never repeats the write', async () => {
  const h = harness({ wrongName: true }); await h.ui.navigate('vpn-accounts'); const original = row(h);
  await action(original, 'edit').emit('click'); await change(field(original, 'name'), '保留草稿'); await action(original, 'save').emit('click');
  assert.equal(field(original, 'name').value, '保留草稿'); assert.equal(action(original, 'save').disabled, true);
  assert.equal(h.requests.filter(item => item.method === 'POST').length, 1); assert.match(h.$('vpn-accounts-status').textContent, /未获完整回读确认/);
});

test('global maintenance write protection persists across pages while manual status reads remain available', async () => {
  const h = harness(); await stage(h); await acknowledge(h); await h.$('maintenance-firmware-form').emit('submit');
  assert.equal(h.ui.state.maintenanceQueued, true); assert.match(h.ui.writeBlocked(), /维护操作/); assert.equal(h.$('header-reboot').disabled, true);
  assert.equal(h.$('maintenance-refresh').disabled, false); await h.ui.navigate('reboot'); assert.equal(h.$('reboot-ack').disabled, true);
  await h.ui.navigate('maintenance'); assert.equal(h.$('maintenance-refresh').disabled, false);
  h.maintenance = { available: true, board: BOARD, backup_available: true, restore_available: true, firmware_available: true, stage: null, job: { state: 'failed' } };
  await h.$('maintenance-refresh').emit('click'); assert.equal(h.ui.state.maintenanceQueued, false); assert.equal(h.ui.writeBlocked(), '');
  assert.equal(h.requests.filter(item => item.action === 'maintenance.commit').length, 1);
});

test('uncertain uploads lock all writes, keep status readable and do not automatically retry upload/restore/upgrade', async () => {
  const h = harness({ uploadError: true }); await stage(h);
  assert.equal(h.raw.length, 1); assert.equal(h.ui.state.maintenanceUncertain, true); assert.match(h.ui.writeBlocked(), /结果未知/);
  assert.equal(h.$('maintenance-refresh').disabled, false); assert.equal(h.$('maintenance-backup').disabled, true);
  await h.ui.navigate('reboot'); assert.equal(h.$('reboot-ack').disabled, true); await h.ui.navigate('maintenance');
  assert.equal(h.ui.state.maintenanceUncertain, false, 'Only an explicit maintenance status reread confirms job:null idle.');
  assert.equal(h.raw.length, 1); assert.equal(h.requests.filter(item => item.method === 'POST').length, 0);
});

test('an unresolved uploading stage never clears global uncertainty merely because job is null', async () => {
  const h = harness({ uploadError: true }); await stage(h); assert.equal(h.ui.state.maintenanceUncertain, true);
  h.maintenance = { available: true, board: BOARD, backup_available: true, restore_available: true, firmware_available: true,
    job: null, stage: { owned: true, state: 'uploading' } };
  await h.$('maintenance-refresh').emit('click'); assert.equal(h.ui.state.maintenanceUncertain, true);
  assert.match(h.ui.writeBlocked(), /结果未知/); assert.equal(h.$('maintenance-refresh').disabled, false);
  h.maintenance = { available: true, board: BOARD, backup_available: true, restore_available: true, firmware_available: true, job: null, stage: null };
  await h.$('maintenance-refresh').emit('click'); assert.equal(h.ui.state.maintenanceUncertain, false); assert.equal(h.raw.length, 1);
});

test('maintenance backup retains the complete JSON envelope and allow_keep:false blocks commit until explicitly unchecked', async () => {
  const h = harness({ allowKeep: false }); await h.ui.navigate('maintenance'); await h.$('maintenance-backup').emit('click');
  assert.equal(h.urls.length, 1); assert.deepEqual(JSON.parse(await h.urls[0].text()), backup); assert.equal(h.revoked.length, 1);
  await stage(h); await acknowledge(h); assert.equal(h.$('maintenance-firmware-commit').disabled, true);
  await h.$('maintenance-firmware-form').emit('submit'); assert.equal(h.requests.filter(item => item.action === 'maintenance.commit').length, 0);
  h.$('maintenance-firmware-keep').checked = false; await h.$('maintenance-firmware-keep').emit('input'); await h.$('maintenance-firmware-form').emit('submit');
  assert.equal(h.requests.find(item => item.action === 'maintenance.commit').body.keep, false);
  assert.equal(h.raw[0].headers['X-CSRF-Token'], 'test-csrf'); assert.equal(h.raw[0].credentials, 'same-origin');
});

test('actual demo context disables maintenance/accounts without reaching any real or mock device transport', async () => {
  const h = harness({ demo: true }); await h.ui.navigate('maintenance'); assert.equal(h.$('maintenance-backup').disabled, true);
  await h.ui.navigate('vpn-accounts'); assert.equal(h.$('vpn-accounts-add').disabled, true); assert.deepEqual(h.requests, []); assert.deepEqual(h.raw, []);
  assert.match(APP, /demo: DEMO, syncWriteAccess/);
});
