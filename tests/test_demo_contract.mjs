// SPDX-License-Identifier: GPL-2.0-only
// Isolated ?demo=1 frontend contract. No CGI, UCI, service or real network runs.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const appSource = fs.readFileSync(
  new URL('../package/r3g-ui/files/www/assets/app.js', import.meta.url), 'utf8');
const html = fs.readFileSync(
  new URL('../package/r3g-ui/files/www/index.html', import.meta.url), 'utf8');
const startup = /\r?\n  createCharts\(\);\r?\n  bindEvents\(\);\r?\n  void bootstrap\(\);(?=\r?\n\}\)\(\);)/;
assert(startup.test(appSource), 'Find and strip the explicit production startup tail.');
const exposedSource = appSource.replace(startup, `
  globalThis.demoContract = {
    CONFIG_VIEWS, configAction, validConfig, validNtpConfig, demoData, demoRequest, api, state
  };`);
const copy = value => JSON.parse(JSON.stringify(value));

function demoHarness() {
  let fetchCalls = 0;
  const context = vm.createContext({
    URLSearchParams,
    TextEncoder,
    AbortController,
    Date,
    window: { location: { search: '?demo=1', protocol: 'https:', hostname: 'router.invalid' } },
    navigator: { onLine: true },
    document: {},
    fetch: async () => {
      fetchCalls++;
      throw new Error('The demo contract must never call fetch.');
    }
  });
  vm.runInContext(exposedSource, context, { filename: 'isolated-demo-app.js', timeout: 1000 });
  const app = context.demoContract;
  app.state.session = { authenticated: true, csrf: 'demo-test-token', timeout: 900 };
  return { app, fetchCalls: () => fetchCalls };
}

const apiAction = (app, view) => app.configAction(view);
function postPayload(view, data) {
  switch (view) {
    case 'dns': {
      const { upstream_port, ...settings } = copy(data);
      assert.equal(upstream_port, 6053);
      return settings;
    }
    case 'ddns': return { services: [] };
    case 'nat': return { rules: [], dmz: copy(data.dmz) };
    case 'static-routes': return { routes: copy(data.routes) };
    case 'ntp': {
      const { enabled, use_dhcp, enable_server, interface: iface, servers, dhcp_interface } = data;
      return { enabled, use_dhcp, enable_server, interface: iface, servers: copy(servers),
        dhcp_interface: copy(dhcp_interface) };
    }
    case 'arp': return { entries: copy(data.entries) };
    case 'firewall': return { flow_offloading: data.flow_offloading,
      flow_offloading_hw: data.flow_offloading_hw };
    default: return copy(data);
  }
}

test('?demo=1 routes all API actions locally, including unknown actions, without fetch', async () => {
  const { app, fetchCalls } = demoHarness();
  const actions = new Set([
    ...app.CONFIG_VIEWS.map(view => apiAction(app, view)),
    'session', 'login', 'setup', 'logout', 'password', 'reboot', 'status', 'logs',
    'ntp.sync', 'wol', 'mac.clone', 'apply.confirm', 'definitely-not-an-action'
  ]);
  for (const action of actions) {
    app.state.session = { authenticated: true, csrf: 'demo-test-token', timeout: 900 };
    app.demoData().session.authenticated = true;
    for (const method of ['GET', 'POST']) {
      try {
        await app.api(action, { method, body: { password: 'test-only-input', mac: '02:11:22:33:44:50' } });
      } catch {
        // Unsupported local actions may reject, but must not fall through to fetch.
      }
      assert.equal(fetchCalls(), 0, `demo ${method} ${action} must not call fetch`);
    }
  }
});

test('every CONFIG_VIEWS page has a local GET fixture and shape-correct in-memory POST', async () => {
  const { app, fetchCalls } = demoHarness();
  const expectedActions = new Set([
    'network', 'wifi', 'dhcp', 'vlan', 'ipv6', 'routes', 'dns', 'nat',
    'ddns', 'firewall', 'system', 'arp'
  ]);
  assert.deepEqual([...new Set(app.CONFIG_VIEWS.map(view => apiAction(app, view)))].sort(),
    [...expectedActions].sort(), 'All editable views must map to the expected real config actions.');

  for (const view of app.CONFIG_VIEWS) {
    const action = apiAction(app, view);
    let get;
    try {
      get = await app.api(action);
    } catch (error) {
      assert.fail(`Demo GET for ${view} (${action}) rejected: ${error.code || error.message}`);
    }
    const schemaView = view === 'static-routes' ? 'routes' : view;
    assert.equal(app.validConfig(schemaView, get), true,
      `Demo GET fixture for ${view} must match its actual frontend config schema.`);

    const payload = postPayload(view, get);
    if (view === 'ddns') {
      assert.deepEqual(Object.keys(payload), ['services']);
      assert(Array.isArray(payload.services), 'DDNS POST uses the backend services[] contract.');
    } else if (view === 'nat') {
      assert.deepEqual(Object.keys(payload).sort(), ['dmz', 'rules']);
      assert.equal(app.validConfig('nat', { ...payload, upnp: get.upnp }), true,
        'NAT writable rules/DMZ must validate with the separately read unsupported UPnP capability.');
    } else if (view === 'ntp') {
      assert.equal(app.validNtpConfig(get), true, 'NTP demo GET must carry its real capability schema.');
      assert.deepEqual(Object.keys(payload).sort(),
        ['dhcp_interface', 'enable_server', 'enabled', 'interface', 'servers', 'use_dhcp']);
      assert.equal(Object.hasOwn(payload, 'capability'), false,
        'Read-only NTP capability metadata must not be sent as writable configuration.');
    }

    let result;
    try {
      result = await app.api(action, { method: 'POST', body: payload });
    } catch (error) {
      assert.fail(`Demo POST for ${view} (${action}) rejected: ${error.code || error.message}`);
    }
    assert.equal(result.applied, true, `Demo POST for ${view} must acknowledge an in-memory apply.`);
    const reread = await app.api(action);
    if (view === 'dns') assert.equal(reread.upstream_port, 6053);
    assert.equal(app.validConfig(schemaView, reread), true,
      `The in-memory ${view} fixture must remain schema-correct after POST.`);
    assert.equal(fetchCalls(), 0);
  }
});

test('NAT UPnP and unsupported DDNS providers stay explicitly unavailable', async () => {
  const { app, fetchCalls } = demoHarness();
  const nat = await app.api('nat');
  assert.equal(app.validConfig('nat', nat), true);
  assert(Array.isArray(nat.rules), 'NAT demo GET must provide its rules[] fixture.');
  assert.equal(typeof nat.dmz.enabled, 'boolean');
  assert.equal(typeof nat.dmz.host, 'string');
  assert.equal(nat.upnp.supported, false);
  assert.equal(nat.upnp.installed, false);
  assert.equal(nat.upnp.status, 'unsupported');
  assert.match(nat.upnp.reason, /\S/, 'UPnP unavailability needs an honest explanation.');

  const ddns = await app.api('ddns');
  assert.equal(app.validConfig('ddns', ddns), true);
  assert(Array.isArray(ddns.services), 'DDNS demo GET must provide its services[] fixture.');
  const providers = new Map(ddns.providers.map(provider => [provider.id, provider]));
  for (const id of ['3322', 'oray', 'aliyun']) {
    assert(providers.has(id), `DDNS fixture must describe provider ${id}.`);
    assert.equal(providers.get(id).available, false, `${id} must not be advertised as available.`);
    assert.match(providers.get(id).reason, /\S/, `${id} needs an unavailable reason.`);
  }
  for (const service of ddns.services) {
    assert.equal(service.last_result, 'unknown', 'No DDNS update success may be fabricated.');
    assert.equal(service.last_update, null, 'No DDNS update timestamp may be fabricated.');
  }
  assert.equal(fetchCalls(), 0);
});

test('page-read actions resolve locally and do not fall through to the generic demo unknown-action error', async () => {
  const { app, fetchCalls } = demoHarness();
  const viewNames = [...html.matchAll(/\bdata-view="([^"]+)"/g)].map(match => match[1]);
  assert(viewNames.length > 0, 'The actual navigation inventory is required for this contract.');
  const readActions = new Map([
    ['overview', ['status']],
    ['traffic', ['status']],
    ['network', ['network']],
    ['arp', ['arp', 'vlan']],
    ['wol', ['wol']],
    ['dns', ['dns']],
    ['ddns', ['ddns']],
    ['vlan', ['vlan']],
    ['ipv6', ['ipv6']],
    ['routes', ['routes']],
    ['static-routes', ['routes']],
    ['wifi', ['wifi']],
    ['dhcp', ['dhcp']],
    ['dhcp-static', ['dhcp']],
    ['dhcp-blacklist', ['dhcp']],
    ['dhcp-clients', ['dhcp', 'status']],
    ['firewall', ['firewall']],
    ['nat', ['nat']],
    ['system', ['system', 'ntp']],
    ['logs', ['logs']]
  ]);
  for (const view of new Set(viewNames)) {
    if (view === 'reboot') continue; // Reboot is an explicit action, not a page read.
    const actions = readActions.get(view);
    assert(actions, `Navigation page ${view} needs an explicit local read-action contract.`);
    for (const action of actions) {
      try {
        await app.api(action);
      } catch (error) {
        assert.notEqual(error.code, 'UNKNOWN_ACTION',
          `${view} read must not show the generic unimplemented-demo operation.`);
        assert.fail(`Demo read for navigation page ${view} via ${action} failed: ${error.message}`);
      }
    }
  }
  assert.equal(fetchCalls(), 0);
});

test('demo NTP sync, WOL and traffic remain explicitly local and visibly labeled', async () => {
  const { app, fetchCalls } = demoHarness();
  const ntp = await app.api('ntp');
  assert.equal(app.validNtpConfig(ntp), true);
  const sync = await app.api('ntp.sync', { method: 'POST', body: {} });
  assert.equal(sync.synced, true);
  assert.equal(sync.demo, true, 'A simulated sync must be distinguished from device execution.');

  const wol = await app.api('wol');
  assert(wol && Array.isArray(wol.devices), 'Demo WOL read must provide a correctly shaped local fixture.');
  const knownMac = wol.devices[0]?.mac;
  assert(knownMac, 'Demo WOL must provide a local fixture target.');
  const wake = await app.api('wol', { method: 'POST', body: { mac: knownMac } });
  assert.equal(wake.sent, true);
  assert.equal(wake.demo, true, 'A simulated wake must be distinguished from a sent packet.');
  await assert.rejects(app.api('wol', { method: 'POST', body: { mac: '02:11:22:33:44:ff' } }),
    error => error.code === 'WOL_UNKNOWN_DEVICE');

  const status = await app.api('status');
  assert.equal(status.device_traffic_status.source, 'demo');
  assert.equal(status.device_traffic_status.status, 'available');
  assert(status.device_traffic.every(row => row.demo === true));
  assert.equal(status.device_traffic_ipv6_status.identity_source, 'demo');
  assert.equal(status.device_traffic_ipv6_status.conntrack_source, 'demo');
  assert(status.device_traffic_ipv6.every(row => row.demo === true));
  assert(status.interfaces.length > 0, 'Demo interface traffic samples must be local fixture data.');

  for (const phrase of [
    '演示对时已记录到本页内存，未执行真实设备命令。',
    '演示配置已保存到本页内存，未写入真实设备。'
  ]) assert(appSource.includes(phrase), `Missing explicit demo-only success wording: ${phrase}`);
  assert.match(appSource, /flash\(DEMO\s*\?\s*'演示[：:][^']*未发送唤醒包[^']*'\s*:/,
    'The demo wake confirmation must label the simulation and say that no wake packet was sent.');
  assert(appSource.includes('演示 NTP 配置已保存到本页内存，未写入真实设备。'));
  assert.equal(fetchCalls(), 0);
});
