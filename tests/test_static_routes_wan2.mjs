// SPDX-License-Identifier: GPL-2.0-only
// Static C checks and isolated browser logic. No CGI, UCI, network or services.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const read = file => readFileSync(new URL('../package/r3g-ui/' + file, import.meta.url), 'utf8');
const source = read('files/www/assets/app.js');
const startup = /  createCharts\(\);\s+bindEvents\(\);\s+void bootstrap\(\);/;
assert.match(source, startup);
const isolated = source.replace(startup, `
  setRowIcon = () => {};
  flash = message => warnings.push(message);
  commitImmediateToggle = (_, payload) => writes.push(payload);
  globalThis.app = { state, appendRoute, collectRoutes, toggleStaticRouteStatus, demoRequest };
`);
const route = { id: 'rule1', family: 'ipv4', interface: 'wan2', enabled: true,
  target: '198.51.100.0', mask: '255.255.255.0', gateway: '', metric: 15 };
const v6 = { ...route, family: 'ipv6', interface: 'lan', target: '2001:db8::', mask: '64' };
const defaultRoute = { ...route, interface: 'wan', target: '0.0.0.0', mask: '0.0.0.0' };

// Model native select.value when an option disappears and Cancel restores a row.
class Control {
  constructor(tag) { this.tag = tag; }
  dataset = {};
  children = [];
  handlers = {};
  classList = { add() {}, remove() {}, toggle() {} };
  attrs = {};
  get options() { return this.children; }
  set value(value) {
    this.selected = this.tag === 'select' && !this.options.some(item => item.value === value) ? '' : value;
  }
  get value() { return this.selected; }
  append(...items) { this.children.push(...items); }
  replaceChildren(...items) { this.children = items; }
  addEventListener(name, fn) { this.handlers[name] = fn; }
  getAttribute(name) { return this.attrs[name]; }
  setAttribute(name, value) { this.attrs[name] = value; }
  removeAttribute(name) { delete this.attrs[name]; }
  querySelectorAll() { return []; }
  querySelector() { return null; }
  focus() {}
}

function harness(dual = true) {
  const context = { URLSearchParams, TextEncoder, window: { location: { search: '?demo=1' } },
    document: { createElement: tag => new Control(tag), getElementById: () => new Control('div') },
    warnings: [], writes: [] };
  vm.runInNewContext(isolated, context, { timeout: 1000 });
  const { state } = context.app;
  state.session = { authenticated: true };
  state.view = 'static-routes';
  state.ready.add(state.view);
  state.routeInterfaces = [['wan', 'WAN'], ['lan', 'LAN 1']];
  if (dual) state.routeInterfaces.push(['wan2', 'WAN 2（wan2）']);
  state.routeEditorBody = new Control('tbody');
  return context;
}

test('WAN2 static route checks include disabled edits and reserve all active IPv4 defaults', () => {
  const c = read('src/config.c');
  const prepare = c.match(/static bool prepare_routes\([\s\S]*?\n\}/)?.[0];
  assert.match(c, /if \(!strcmp\(wanted, "wan2"\)\) return state->wan2 && !strcmp\(family, "ipv4"\);/);
  assert.match(prepare, /enabled \|\| !\*id \|\| !strcmp\(iface, "wan2"\)[\s\S]*?!route_interface_active\(ctx, network, family, iface, &vlan_state, e\)/);
  assert.match(prepare, /route_ipv4_target_valid\(target, mask\)[\s\S]*?vlan_state\.wan2 && enabled && !ipv4_number\(mask\)\)\s*return fail\(e, 409, "multiwan_default_route"/);
});

test('WAN2 is available only to IPv4; switching family requires a new choice and cancel restores WAN2', () => {
  const { app } = harness();
  const row = app.appendRoute(route, true);
  const options = () => row.interface.options.map(item => item.value);
  assert.equal(app.collectRoutes().routes[0].interface, 'wan2');
  row.row.children.at(-1).children[0].children[1].handlers.click(); // Edit
  row.family.value = 'ipv6';
  row.family.handlers.change();
  assert.equal(options().includes('wan2'), false);
  assert.equal(row.interface.value, '');
  row.target.value = v6.target;
  row.mask.value = v6.mask;
  assert.throws(() => app.collectRoutes(), /逻辑接口/);
  row.row.children.at(-1).children[0].children[1].handlers.click(); // Cancel
  assert.equal(row.family.value, 'ipv4');
  assert.equal(options().includes('wan2'), true);
  assert.equal(app.collectRoutes().routes[0].interface, 'wan2');
  const ipv6 = app.appendRoute(v6, true);
  assert.equal(ipv6.interface.options.some(item => item.value === 'wan2'), false);
  ipv6.family.value = 'ipv4';
  ipv6.family.handlers.change();
  assert.equal(ipv6.interface.value, 'lan');
  assert.equal(ipv6.interface.options.some(item => item.value === 'wan2'), true);
});

test('stale or forged WAN2 interfaces cannot pass the disabled-route exception', () => {
  for (const [dual, saved] of [[false, route], [true, { ...v6, interface: 'wan2' }]]) {
    const { app } = harness(dual);
    const row = app.appendRoute({ ...saved, enabled: false }, true);
    assert.equal(row.interface.options.some(item => item.value === 'wan2'), false);
    row.interface.append(Object.assign(new Control('option'), { value: 'wan2' }));
    row.interface.value = 'wan2';
    assert.throws(() => app.collectRoutes(), /WAN 2/);
  }
});

test('dual WAN blocks new and re-enabled IPv4 defaults on every interface; single WAN and IPv6 remain valid', async () => {
  for (const iface of ['wan', 'wan2', 'lan']) {
    const { app, warnings, writes } = harness();
    const saved = { ...defaultRoute, interface: iface, enabled: false };
    app.state.config['static-routes'] = { routes: [saved] };
    const row = app.appendRoute(saved, true);
    assert.equal(app.collectRoutes().routes[0].enabled, false);
    await app.toggleStaticRouteStatus(row);
    assert.match(warnings[0], /IPv4 默认路由/);
    assert.equal(writes.length, 0);
    row.enabled.value = 'enabled';
    assert.throws(() => app.collectRoutes(), /IPv4 默认路由/);
  }
  const { app } = harness(false);
  app.appendRoute(defaultRoute, true);
  assert.equal(app.collectRoutes().routes[0].mask, '0.0.0.0');
  const dual = harness().app;
  dual.appendRoute({ ...v6, target: '::', mask: '0' }, true);
  assert.equal(dual.collectRoutes().routes[0].mask, '0');
});

test('demo rejects unsupported route writes, preserves WAN2 bindings across edits and requires removal before disable', async () => {
  const { demoRequest } = harness().app;
  const save = routes => demoRequest('routes', 'POST', { routes });
  const multiwan = settings => demoRequest('multiwan', 'POST', settings);
  const dual = { enabled: true, port: 'lan2', proto: 'dhcp', mode: 'failover', primary: 'wan', weight1: 1, weight2: 1 };
  await demoRequest('login', 'POST', { password: 'demo' });
  await assert.rejects(save([route]), { code: 'unsupported_route_interface' });
  await multiwan(dual);
  await save([{ ...route, enabled: false }]);
  await assert.rejects(save([{ ...v6, interface: 'wan2' }]), { code: 'unsupported_route_interface' });
  await assert.rejects(save([defaultRoute]), { code: 'multiwan_default_route' });
  await multiwan({ ...dual, primary: 'wan2' });
  await assert.rejects(multiwan({ enabled: false }), { code: 'wan2_in_use' });
  await save([]);
  assert.equal((await multiwan({ enabled: false })).applied, true);
});
