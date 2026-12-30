// SPDX-License-Identifier: GPL-2.0-only
// Isolated network form and demo adapter. No CGI or browser startup.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const read = name => fs.readFileSync(new URL('../package/r3g-ui/' + name, import.meta.url), 'utf8');
const html = read('files/www/index.html');
const app = read('files/www/assets/app.js');
const boot = /  createCharts\(\);\s+bindEvents\(\);\s+void bootstrap\(\);/;
assert(boot.test(app));

function setup() {
  const mock = () => ({ value: '', dataset: {}, options: [], events: {},
    addEventListener(name, fn) { this.events[name] = fn; }, append(item) { this.options.push(item); },
    closest() { return null; }, focus() {}, setAttribute() {} });
  const fields = new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(m => [m[1], mock()]));
  const $ = id => { assert(fields.has(id), id); return fields.get(id); };
  const context = vm.createContext({ window: { location: { search: '?demo=1', protocol: 'https:' } },
    URLSearchParams, TextEncoder, navigator: { onLine: true },
    document: { getElementById: $, querySelectorAll: () => [], createElement: mock } });
  vm.runInContext(app.replace(boot, `globalThis.ui = { state, validConfig, demoRequest, renderNetwork,
    updateWANControls, collectNetwork, bindRedialPicker, configSummary };`), context, { timeout: 1500 });
  const ui = context.ui;
  ui.state.session = { authenticated: true };
  ui.bindRedialPicker('wan2', '05:00');
  const load = async () => {
    const saved = await ui.demoRequest('network', 'GET');
    assert(ui.validConfig('network', saved));
    ui.state.config.network = saved;
    ui.renderNetwork(saved);
    return saved.wan;
  };
  return { ui, $, load, configure: body => ui.demoRequest('multiwan', 'POST', body) };
}

const dhcp = { enabled: true, port: 'lan2', proto: 'dhcp', mode: 'failover', primary: 'wan', weight1: 1, weight2: 1 };
const ppp = { ...dhcp, proto: 'pppoe', username: 'test', password: 'fixture' };

test('WAN2 clock is independent of the primary protocol; omitted fields preserve saved settings', async () => {
  const { ui, $, load, configure } = setup();
  await load();
  assert.equal($('wan2-redial-row').hidden, true);
  assert.equal($('wan2-redial-enabled').disabled, true);
  await configure(ppp);
  const saved = await load();
  assert.equal(saved.proto, 'dhcp');
  assert.equal($('wan2-redial-row').hidden, false);
  assert.equal($('wan2-redial-enabled').checked, false);
  assert.equal($('wan2-redial-time').disabled, true);
  $('wan2-redial-enabled').checked = true;
  ui.updateWANControls();
  $('wan2-redial-picker').events.click();
  assert.equal($('wan2-redial-hour').value, '05');
  $('wan2-redial-minute').value = '27';
  $('wan2-redial-apply').events.click();
  const data = ui.collectNetwork();
  assert.equal(data.wan.wan2_redial_enabled, true);
  assert.equal(data.wan.wan2_redial_time, '05:27');
  assert.equal(data.wan.redial_enabled, undefined);
  assert.match(ui.configSummary('network', data).join(' '), /WAN2 定时重拨：每日 05:27/);
  await ui.demoRequest('network', 'POST', data);
  await load();
  assert.equal(ui.collectNetwork().wan.wan2_redial_enabled, undefined);
  assert.equal(ui.collectNetwork().wan.wan2_redial_time, undefined);
  $('wan2-redial-enabled').checked = false;
  assert.equal(ui.collectNetwork().wan.wan2_redial_enabled, false);
});

test('time validation and collision check cover both schedules on a single save', async () => {
  const { ui, $, load, configure } = setup();
  await configure(ppp);
  await load();
  $('wan-proto').value = 'pppoe'; $('wan-username').value = 'primary'; $('wan-mtu').value = '1492';
  $('wan-redial-enabled').checked = $('wan2-redial-enabled').checked = true;
  for (const value of ['4:30', '24:00', '01:60', '', '04:30']) {
    $('wan2-redial-time').value = value;
    assert.throws(() => ui.collectNetwork(), /WAN2/);
  }
  $('wan2-redial-time').value = '00:00';
  const body = ui.collectNetwork();
  assert.equal(body.wan.redial_time, '04:30');
  assert.equal(body.wan.wan2_redial_time, '00:00');
  await ui.demoRequest('network', 'POST', body);
  await load();
  $('wan-redial-time').value = '00:00';
  assert.throws(() => ui.collectNetwork(), /错开/);
});

test('WAN2 PPPoE schedule disappears on detach or protocol switch and never reactivates', async () => {
  for (const change of [dhcp, { enabled: false }]) {
    const { ui, load, configure } = setup();
    await configure(ppp);
    const body = { wan: { wan2_redial_enabled: true, wan2_redial_time: '18:47' } };
    await ui.demoRequest('network', 'POST', body);
    await configure({ ...ppp, mode: 'balance' });
    assert.equal((await load()).wan2_redial_time, '18:47');
    await configure(change);
    assert.equal((await load()).wan2_redial_enabled, undefined);
    await assert.rejects(ui.demoRequest('network', 'POST', body), /WAN2/);
    await configure(ppp);
    const wan = await load();
    assert.equal(wan.wan2_redial_enabled, false);
    assert.equal(wan.wan2_redial_time, '05:00');
  }
});
