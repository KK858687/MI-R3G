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
    CONFIG_VIEWS, configAction, configWritePayload, validConfig, validNtpConfig, validUpnpStatus,
    demoData, demoRequest, api, state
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
      assert.equal(data.contract, 'fixed53-page-v2');
      assert.equal(data.listen_port, 53);
      assert.equal(data.runtime_verified, false);
      return { cache_size: data.cache_size };
    }
    case 'ddns': return { services: [] };
    case 'nat': return { rules: [], dmz: copy(data.dmz) };
    case 'nat.policies': case 'connection-limits': case 'mac-access': return { rules: copy(data.rules) };
    case 'ip-groups': case 'ipv6-groups': case 'mac-groups': case 'time-groups': return { groups: copy(data.groups) };
    case 'upnp-settings': return copy(data.settings);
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
    'ntp.sync', 'wol', 'mac.clone', 'upnp.status', 'upnp.delete', 'upnp.cleanup', 'apply.confirm', 'definitely-not-an-action'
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
    'network', 'wifi', 'dhcp', 'vlan', 'ipv6', 'routes', 'dns', 'nat', 'nat.policies',
    'ddns', 'firewall', 'system', 'arp', 'ip.groups', 'ipv6.groups', 'mac.groups', 'time.groups', 'upnp',
    'connection.limits', 'mac.access'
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
        'Port mappings and DMZ must validate with the legacy UPnP metadata.');
    } else if (['connection-limits', 'mac-access'].includes(view)) {
      assert.deepEqual(Object.keys(get).sort(), ['available', 'reason', 'rules']);
      assert.deepEqual(Object.keys(payload), ['rules']);
      assert.equal(get.available, true);
      assert(Array.isArray(payload.rules));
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
    if (view === 'dns') assert.equal(reread.listen_port, 53);
    assert.equal(app.validConfig(schemaView, reread), true,
      `The in-memory ${view} fixture must remain schema-correct after POST.`);
    assert.equal(fetchCalls(), 0);
  }
});

test('legacy NAT capability stays separate from the UPnP demo and unavailable DDNS providers', async () => {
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
  assert.equal((await app.api('upnp')).available, true);
  const mappings = (await app.api('upnp.status')).mappings;
  assert.equal(mappings.length, 7);
  assert.deepEqual(new Set(mappings.map(row => row.line)), new Set(['wan', 'wan2']));
  assert.deepEqual(copy((await app.api('upnp')).interfaces), ['wan', 'wan2']);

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

test('demo time groups validate weekdays and protect each saved schedule, including disabled rules', async () => {
  const { app, fetchCalls } = demoHarness();
  const post = (action, body) => app.api(action, { method: 'POST', body });
  const group = { name: '夜间', days: ['1', '3', '0'], start: '21:00', end: '06:00' };
  const groups = { groups: [group, { ...group, name: '全天', start: '00:00', end: '24:00' }] };
  const nine = Array.from({ length: 9 }, (_, i) => ({ ...group, name: `计划${i}` }));
  await post('time.groups', { groups: nine.slice(0, 8) });
  await assert.rejects(post('time.groups', { groups: nine }), { code: 'DEMO_INVALID_GROUPS' });
  await post('time.groups', groups);
  for (const changes of [{ days: [] }, { days: [1] }, { days: ['7'] }, { days: ['0', '0'] },
    { start: '24:00' }, { end: '24:01' }, { end: group.start }, { name: '时'.repeat(17) }, { extra: true }]) {
    await assert.rejects(post('time.groups', { groups: [{ ...group, ...changes }] }), { code: 'DEMO_INVALID_GROUPS' });
  }
  await assert.rejects(post('time.groups', { groups: [group, group] }), { code: 'DEMO_INVALID_GROUPS' });
  assert.deepEqual(copy(await app.api('time.groups')), groups);
  const common = { name: '示例', enabled: false, schedule: { mode: 'group', name: group.name } };
  const mac = '02:11:22:33:44:55';
  const nat = copy((await app.api('nat.policies')).rules[0]);
  const dhcp = copy(await app.api('dhcp'));
  const upnp = copy((await app.api('upnp')).settings);
  const empty = { groups: [] };
  const errors = { 'nat.policies': 'DEMO_INVALID_NAT_POLICIES', upnp: 'DEMO_INVALID_UPNP', dhcp: 'DEMO_INVALID_DHCP',
    'connection.limits': 'DEMO_INVALID_RULES', 'mac.access': 'DEMO_INVALID_RULES' };
  for (const [action, body, cleared] of [
    ['nat.policies', { rules: [{ ...nat, enabled: false, time_group: group.name }] }, { rules: [] }],
    ['upnp', { ...upnp, policies: [{ name: '夜间映射', addresses: ['192.168.8.10'], group: '', line: 'wan', remark: '', time_group: group.name }] }, upnp],
    ...['ipv4', 'ipv6'].map(family => ['dhcp', { ...dhcp, blacklist: { ...dhcp.blacklist,
      [family]: [{ mac, disabled: true, time_group: group.name }] } }, dhcp]),
    ['connection.limits', { rules: [{ ...common, source_type: 'mac', addresses: [mac], group: '', tcp_limit: 1, udp_limit: 0 }] }, { rules: [] }],
    ['mac.access', { rules: [{ ...common, mac }] }, { rules: [] }]
  ]) {
    assert.equal((await post(action, body)).applied, true);
    await assert.rejects(post('time.groups', empty), { code: 'time_group_in_use' }, action);
    assert.deepEqual(copy(await app.api('time.groups')), groups);
    await post(action, cleared);
    await post('time.groups', empty);
    await assert.rejects(post(action, body), { code: errors[action] }, `Reject a dangling ${action} schedule.`);
    await post('time.groups', groups);
  }
  assert.equal(fetchCalls(), 0);
});

test('DHCP writes strip read-only choices and distinguish inherited schedules from explicit clearing', async () => {
  const { app, fetchCalls } = demoHarness();
  const group = { name: '周末', days: ['6', '0'], start: '00:00', end: '24:00' };
  await app.api('time.groups', { method: 'POST', body: { groups: [group] } });
  const dhcp = copy(await app.api('dhcp'));
  const entry = { mac: '02:11:22:33:44:AA', disabled: false, name: '' };
  const save = rule => app.api('dhcp', { method: 'POST', body: { ...dhcp, blacklist: { ipv4: [rule], ipv6: [rule] } } });
  await save({ ...entry, time_group: group.name });
  await save({ ...entry, mac: entry.mac.toLowerCase(), disabled: true });
  const saved = copy(await app.api('dhcp'));
  for (const family of ['ipv4', 'ipv6']) assert.equal(saved.blacklist[family][0].time_group, group.name);
  const response = { ...saved, time_group_names: [group.name] };
  for (const view of ['dhcp', 'dhcp-static', 'dhcp-blacklist', 'dhcp-clients']) {
    assert.deepEqual(copy(app.configWritePayload(view, response)), saved, view);
    assert.deepEqual(response.time_group_names, [group.name]);
  }
  await save({ ...entry, time_group: '' });
  assert.deepEqual(copy((await app.api('dhcp')).blacklist), { ipv4: [entry], ipv6: [entry] });
  await app.api('time.groups', { method: 'POST', body: { groups: [] } });
  assert.equal(fetchCalls(), 0);
});

test('demo security rules enforce schedule shapes, per-page caps, capability and source group references', async () => {
  const { app, fetchCalls } = demoHarness();
  const post = (action, body) => app.api(action, { method: 'POST', body });
  const weekly = { mode: 'weekly', days: ['0'], start: '22:00', end: '24:00' };
  const period = { mode: 'period', start: '2028-02-29T08:00', end: '2028-03-01T12:00' };
  const allDay = { mode: 'group', name: '' };
  const mac = '02:11:22:33:44:AA';
  const limit = { source_type: 'ipv4', addresses: ['192.168.8.10'], group: '', tcp_limit: 4096, udp_limit: 0 };
  for (const [action, cap, fields, invalid] of [
    ['connection.limits', 60, limit, [{ tcp_limit: -1 }, { udp_limit: 4097 }, { tcp_limit: 1.5 }, { udp_limit: '0' },
       { protocol: 'tcp', limit: 1 }, { addresses: [] }, { source_type: 'mac' }]],
    ['mac.access', 32, { mac, group: '', terminal: '示例' }, [{ mac: 'FF:FF:FF:FF:FF:FF' }, { terminal: '字'.repeat(22) }, { limit: 1 }]]
  ]) {
    const families = [['ipv4', '192.168.8.10'], ['ipv6', '2001:db8::10'], ['mac', mac]];
    const rules = Array.from({ length: cap }, (_, i) => {
      const [source_type, address] = families[Math.floor(i / 20)];
      return { ...fields, ...(action === 'connection.limits' ? { source_type, addresses: [address] } : {}),
        name: `规则${i}`, enabled: i % 2 === 0, outlet: 'all', schedule: [weekly, period, allDay][i % 3] };
    });
    await post(action, { rules });
    const saved = copy(await app.api(action));
    assert.deepEqual(saved.rules, rules);
    const reject = body => assert.rejects(post(action, body), { code: 'DEMO_INVALID_RULES' });
    await reject(saved);
    await reject({ rules: [...rules, { ...rules[0], name: '超限', enabled: false }] });
    if (action === 'connection.limits') for (const [source_type, address] of families) {
      await reject({ rules: Array.from({ length: 21 }, (_, i) => ({ ...rules[0], source_type,
        addresses: [address], enabled: false, name: `超额${i}` })) });
    }
    await reject({ rules: [rules[0], rules[0]] });
    for (const change of [...invalid, { schedule: { ...weekly, days: ['1', '1'] } },
      { schedule: { ...period, start: '2027-02-29T08:00' } }, { schedule: { ...period, end: period.start } },
      { schedule: { ...allDay, days: ['0'] } }]) await reject({ rules: [{ ...rules[0], ...change }] });
    assert.deepEqual(copy(await app.api(action)), saved);
    app.demoData()[action].available = false;
    await reject({ rules: [] });
    assert.deepEqual(copy((await app.api(action)).rules), rules);
    app.demoData()[action].available = true;
  }
  for (const [action, source_type, address] of [['ip.groups', 'ipv4', '192.168.8.20'], ['ipv6.groups', 'ipv6', '2001:db8::20'], ['mac.groups', 'mac', mac]]) {
    const group = { name: '终端', addresses: [address] };
    const rule = { ...limit, name: '分组限制', enabled: false, schedule: allDay, source_type, addresses: [],
      group: group.name, tcp_limit: 0, udp_limit: 4096 };
    await assert.rejects(post('connection.limits', { rules: [rule] }), { code: 'DEMO_INVALID_RULES' });
    await post(action, { groups: [group] });
    await post('connection.limits', { rules: [rule] });
    for (const groups of [[], [{ ...group, addresses: [] }]])
      await assert.rejects(post(action, { groups }), { code: 'DEMO_GROUP_IN_USE' });
    await post('connection.limits', { rules: [] });
    await post(action, { groups: [] });
  }
  assert.equal(fetchCalls(), 0);
});

test('demo MAC groups retain enabled and disabled rule references without accepting dangling or mixed selectors', async () => {
  const { app, fetchCalls } = demoHarness();
  const post = (action, body) => app.api(action, { method: 'POST', body });
  const mac = '02:11:22:33:44:AA';
  const macGroup = { name: '不在线也保留引用', addresses: [mac] };
  await post('mac.groups', { groups: [macGroup] });
  const groupedMac = { name: '分组MAC限制', enabled: false, outlet: 'all', terminal: '', mac: '',
    group: macGroup.name, schedule: { mode: 'group', name: '' } };
  for (const enabled of [false, true]) {
    const rule = { ...groupedMac, enabled };
    await post('mac.access', { rules: [rule] });
    assert.deepEqual(copy((await app.api('mac.access')).rules), [rule]);
    for (const groups of [[], [{ ...macGroup, addresses: [] }]]) {
      await assert.rejects(post('mac.groups', { groups }), { code: 'DEMO_GROUP_IN_USE' },
        `MAC group references remain nonempty when the referring rule is enabled=${enabled}.`);
      assert.deepEqual(copy(await app.api('mac.groups')), { groups: [macGroup] }, 'Rejected group edits must not alter Demo memory.');
      assert.deepEqual(copy((await app.api('mac.access')).rules), [rule]);
    }
    await assert.rejects(post('mac.access', { rules: [{ ...rule, mac }] }), { code: 'DEMO_INVALID_RULES' });
    assert.deepEqual(copy((await app.api('mac.access')).rules), [rule], 'Mixed direct/group selectors must not overwrite the saved rule.');
  }
  await post('mac.access', { rules: [] });
  await post('mac.groups', { groups: [] });
  await assert.rejects(post('mac.access', { rules: [groupedMac] }), { code: 'DEMO_INVALID_RULES' });
  assert.equal(fetchCalls(), 0);
});

test('demo UPnP protects mapping identities and accepts only current, bounded settings writes', async () => {
  const { app, fetchCalls } = demoHarness();
  const post = (action, body) => app.api(action, { method: 'POST', body });
  const status = async () => copy(await app.api('upnp.status'));
  const initial = await status();
  assert.equal(app.validUpnpStatus(initial), true);
  assert.equal(app.validUpnpStatus({ available: false, reason: '未安装', running: null,
    mappings: [], can_delete: false, can_cleanup: false }), true);
  assert.equal(app.validUpnpStatus({ ...initial, running: false }), false);
  assert.equal(app.validUpnpStatus({ ...initial, mappings: [...initial.mappings, initial.mappings[0]] }), false);
  assert.equal(app.validUpnpStatus({ ...initial, mappings: [initial.mappings[0], { ...initial.mappings[0], line: 'wan2' }] }), true,
    'Otherwise identical mappings belong to distinct service tuples on different lines.');
  await assert.rejects(post('upnp.cleanup', { all: true }), { code: 'DEMO_INVALID_UPNP_ACTION' });
  const retained = initial.mappings.filter(item => item.offline !== true);
  assert(retained.some(item => item.offline === null) && retained.length < initial.mappings.length);
  assert.equal((await post('upnp.cleanup', {})).removed, initial.mappings.length - retained.length);
  assert.deepEqual((await status()).mappings, retained);
  const { line, protocol, external_port, internal_address, internal_port, remote_address } = retained[0];
  const key = { line, protocol, external_port, internal_address, internal_port, remote_address };
  const { line: omittedLine, ...withoutLine } = key;
  await assert.rejects(post('upnp.delete', withoutLine), { code: 'DEMO_INVALID_UPNP_ACTION' });
  for (const change of [{ line: 'wan2' }, { line: 'wan6' }, { internal_port: internal_port + 1 }, { remote_address: '203.0.113.11' }, { offline: true }])
    await assert.rejects(post('upnp.delete', { ...key, ...change }), { code: 'DEMO_INVALID_UPNP_ACTION' });
  assert.deepEqual((await status()).mappings, retained);
  assert.equal((await post('upnp.delete', key)).removed, 1);
  assert.deepEqual((await status()).mappings, retained.slice(1));
  const before = copy(await app.api('upnp'));
  assert.equal(app.validConfig('upnp-settings', { available: false, reason: '未安装', interfaces: [], settings: null }), true);
  assert.equal(app.validConfig('upnp-settings', { ...before, available: false }), false);
  const policy = { name: '终端', addresses: ['192.168.8.20-192.168.8.29'], group: '', line: 'wan', remark: '' };
  const settings = { ...before.settings, scheduled_restart: true, restart_day: '130', restart_time: '01:30',
    line_detection: true, excluded_ports: ['3074', '8000-8010'], policies: [policy] };
  assert.equal(settings.allowed_start, '0.0.0.0');
  assert.equal(settings.allowed_end, '255.255.255.255');
  const legacy = [{ ...policy, addresses: ['192.168.8.20', '192.168.8.21'] }];
  assert.equal(app.validConfig('upnp-settings', { ...before, settings: { ...settings, policies: legacy } }), true,
    'A stored multi-address policy must be readable for repair.');
  for (const change of [{ line_interval: 5 }, { restart_day: '' }, { restart_day: '7' }, { restart_day: '33' },
    { restart_time: '24:00' }, { default_line: 'wan6' }, { excluded_ports: ['0'] }, { policies: legacy },
    { excluded_ports: ['3074', '3074'] }, { excluded_ports: Array.from({ length: 17 }, (_, i) => String(i + 1)) },
    { allowed_start: '192.168.8.1', allowed_end: '192.168.8.50' }, { policies: [{ ...policy, remark: '字'.repeat(65) }] },
    { policies: [{ ...policy, group: 'missing' }] }, { policies: [{ ...policy, addresses: ['192.168.9.1'] }] }]) {
    await assert.rejects(post('upnp', { ...settings, ...change }), { code: 'DEMO_INVALID_UPNP' });
  }
  assert.deepEqual(copy(await app.api('upnp')), before);
  assert.deepEqual((await status()).mappings, retained.slice(1));
  await post('upnp', settings);
  assert.deepEqual(copy((await app.api('upnp')).settings), settings);
  assert.deepEqual((await status()).mappings, []);
  const group = { name: '客厅', addresses: ['192.168.8.21'] };
  const changed = { ...group, addresses: ['192.168.8.22'] };
  await post('ip.groups', { groups: [group] });
  const grouped = { ...settings, restart_day: '0', allowed_start: '192.168.8.20', allowed_end: '192.168.8.29',
    policies: [{ ...policy, addresses: [], group: group.name }] };
  await post('upnp', grouped);
  await assert.rejects(post('ip.groups', { groups: [changed] }), { code: 'DEMO_GROUP_IN_USE' });
  assert.deepEqual(copy(await app.api('ip.groups')), { groups: [group] });
  await post('upnp', { ...grouped, enabled: false });
  const stopped = await status();
  assert.equal(stopped.running, false);
  assert.equal(stopped.can_delete, false);
  assert.equal(stopped.can_cleanup, false);
  await post('ip.groups', { groups: [changed] });
  await assert.rejects(post('ip.groups', { groups: [] }), { code: 'DEMO_GROUP_IN_USE' });
  assert.equal(fetchCalls(), 0);
});

async function assertWireguardDemoRead(app, action) {
  assert.equal(action, 'vpn.wireguard');
  const before = JSON.stringify(app.demoData());
  const pageBefore = JSON.stringify(app.state);
  const dirtyBefore = [...app.state.dirty];
  await assert.rejects(app.api(action), { code: 'UNSUPPORTED', status: 501 });
  assert.equal(JSON.stringify(app.demoData()), before, 'Rejected WG reads must not change demo memory.');
  assert.equal(JSON.stringify(app.state), pageBefore, 'Rejected WG reads must not change page state.');
  assert.deepEqual([...app.state.dirty], dirtyBefore);
}

test('WG disabled demo page read requires exact 501 UNSUPPORTED without transport or memory changes', async () => {
  const { app, fetchCalls } = demoHarness();
  await assertWireguardDemoRead(app, 'vpn.wireguard');
  const section = html.slice(html.indexOf('<section id="view-vpn-wireguard"')).split('\n      <section')[0];
  assert.match(section, /本构建暂未提供 WireGuard/);
  for (const role of ['server', 'client'])
    assert.match(section, new RegExp('id="vpn-wireguard-tab-' + role + '"[^>]*\\bdisabled'));
  assert.doesNotMatch(section, /<(?:form|input|select)\b/);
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
    ['multiwan', ['multiwan']],
    ['arp', ['arp', 'vlan']],
    ['wol', ['wol']],
    ['dns', ['dns']],
    ['ddns', ['ddns']],
    ['vlan', ['vlan']],
    ['ipv6', ['ipv6']],
    ['routes', ['routes']],
    ['static-routes', ['routes', 'vlan']],
    ['wifi', ['wifi']],
    ['dhcp', ['dhcp', 'vlan']],
    ['dhcp-static', ['dhcp']],
    ['dhcp-blacklist', ['dhcp', 'status']],
    ['dhcp-clients', ['dhcp', 'status', 'arp', 'vlan']],
    ['firewall', ['firewall']],
    ['connection-limits', ['connection.limits', 'time.groups', 'ip.groups', 'mac.groups']],
    ['mac-access', ['mac.access', 'time.groups', 'mac.groups']],
    // These pages are owned by admin-pages.js, not the generic config loader.
    // Their demo branches deliberately disable the feature without any API call.
    ['vpn-accounts', []],
    ['maintenance', []],
    ...['frp', 'pptp', 'l2tp', 'ikev2', 'wireguard', 'ipsec'].map(name => ['vpn-' + name, ['vpn.' + name]]),
    ['nat', ['nat', 'nat.policies', 'ip.groups', 'upnp', 'upnp.status']],
    ['ip-groups', ['ip.groups', 'ipv6.groups']],
    ['mac-groups', ['mac.groups']],
    ['time-groups', ['time.groups']],
    ['system', ['system', 'ntp']],
    ['logs', ['logs']]
  ]);
  for (const view of new Set(viewNames)) {
    if (view === 'reboot') continue; // Reboot is an explicit action, not a page read.
    const actions = readActions.get(view);
    assert(actions, `Navigation page ${view} needs an explicit local read-action contract.`);
    if (['maintenance', 'vpn-accounts'].includes(view)) {
      assert(!app.CONFIG_VIEWS.includes(view), `${view} must not acquire a generic config loader.`);
      assert.equal(actions.length, 0, `${view} must remain unavailable in demo rather than fake a successful device read.`);
    }
    for (const action of actions) {
      if (view === 'vpn-wireguard') {
        await assertWireguardDemoRead(app, action);
        assert.equal(fetchCalls(), 0);
      } else {
      try {
        await app.api(action);
      } catch (error) {
        assert.notEqual(error.code, 'UNKNOWN_ACTION',
          `${view} read must not show the generic unimplemented-demo operation.`);
        assert.fail(`Demo read for navigation page ${view} via ${action} failed: ${error.message}`);
      }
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
