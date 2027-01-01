// SPDX-License-Identifier: GPL-2.0-only
// Real json-c and project parser/validators. UCI, file, netifd, procd and helper
// operations below are memory-only; no CGI or installed service executes.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const src = fileURLToPath(new URL('../package/r3g-ui/src/', import.meta.url));
const load = file => fs.readFileSync(path.join(src, file), 'utf8').replaceAll('\r\n', '\n');
function definitions(file, names) {
  const source = load(file);
  return names.split(' ').map(name => {
    const result = source.match(new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{[\\s\\S]*?^\\}`, 'm'));
    assert.ok(result, `Missing C function ${name}`);
    return result[0];
  }).join('\n');
}

const secret = 'AbZ0_-~.12345678';
const host = 'gateway.example.org';
const server = { role: 'server', enabled: true, secret };
const client = { role: 'client', enabled: true, secret, host };
const frp = { port: 7000, remote_port: 6000 };
const ppp = { username: '_u-1' };
const ike = { local_id: 'site-a.example.org', remote_id: 'site-b.example.org',
  local_subnet: '10.0.0.0/8', remote_subnet: '172.16.0.0/12' };
const ids = { local_id: ike.local_id, remote_id: ike.remote_id };
// Synthetic encoding fixtures only; the mock wg process reads no real keys.
const key = byte => Buffer.alloc(32, byte).toString('base64');
const wg = { secret: key(0x45), peer_key: key(0xfb), port: 51820, local_ip: '10.0.0.1', peer_ip: '10.0.0.2' };
const invalidKeys = [key(0), key(1).slice(0, 43), `${'B'.repeat(43)}=`, `${'_'.repeat(42)}A=`,
  `${'A'.repeat(42)}==`, `${'A'.repeat(43)}-`, `${key(4)}\n`, secret];
const pairs = {
  frp: [{ ...server, ...frp }, { ...client, ...frp, local_ip: '192.168.1.2', local_port: 80 }],
  pptp: [{ ...server, ...ppp, local_ip: '10.0.3.1', peer_ip: '10.0.3.2' }, { ...client, ...ppp }],
  l2tp: [{ ...server, ...ppp, local_ip: '172.31.1.1', peer_ip: '192.168.42.2' }, { ...client, ...ppp, host: '203.0.113.2' }],
  ikev2: [{ ...server, ...ike }, { ...client, ...ike, local_subnet: '192.168.0.4/32' }],
  ipsec: [{ ...server, ...ids, local_subnet: '192.168.4.0/24', peer_ip: '192.168.5.1' },
    { ...client, ...ids, remote_subnet: '172.31.255.1/32' }],
  wireguard: [{ ...server, ...wg }, { ...client, ...wg, port: 65535 }],
};
const malformed = {
  frp: [[{ port: 1023 }, { port: 7000.5 }, { port: '7000' }, { remote_port: 65536 }, { remote_port: 7000 }, { port: undefined }],
    [{ local_port: 0 }, { local_port: 65536 }, { local_ip: '192.168.1.1' }, { local_ip: '192.168.1.0' },
      { local_ip: '192.168.1.255' }, { local_ip: '10.5.5.5' }, { local_ip: '8.8.8.8' }, { local_ip: '127.0.0.1' }]],
  pptp: [[{ username: '' }, { username: 'user.name' }, { local_ip: '10.0.3.2' }, { peer_ip: '172.32.1.2' }],
    [{ username: 'u'.repeat(33) }, { host: 'localhost' }, { host: 'a..example' }, { host: '01.2.3.4' }, { host: '300.1.2.3' }]],
  l2tp: [[{ username: 'a\nb' }, { local_ip: '172.15.1.2' }, { peer_ip: '192.169.1.1' }],
    [{ local_ip: '10.0.0.1' }, { host: '::1' }, { host: 'user@example.org' }, { host: '-abc.example' }, { host: 'a.123' }]],
  ikev2: [[{ local_id: '192.168.0.1' }, { remote_id: 'test' }, { local_subnet: '10.1.1.0/8' }, { remote_subnet: '10.1.0.0/16' },
    { remote_subnet: '10.0.0.0/8' }, { remote_subnet: '172.16.0.0/11' }, { remote_subnet: '192.168.1.0' }],
    [{ local_subnet: '192.168.0.0/15' }, { local_subnet: '192.168.1.1/33' }, { local_subnet: '0.0.0.0/0' }, { remote_id: 'not_valid.name' }]],
  ipsec: [[{ local_id: 'single' }, { remote_id: '192.168.1.1' }, { local_subnet: '192.168.4.1/24' },
    { local_subnet: '192.168.0.0/15' }, { peer_ip: '172.32.1.2' }, { peer_ip: '192.168.4.0' },
    { peer_ip: '192.168.4.255' }, { peer_ip: '192.168.4.5' }, { remote_subnet: '10.0.0.0/8' }, { peer_ip: undefined }],
    [{ local_subnet: '10.0.0.0/8' }, { peer_ip: '172.31.255.1' }, { remote_subnet: '172.31.1.1/24' },
      { remote_subnet: '172.32.0.0/12' }, { remote_subnet: undefined }, { remote_id: 'invalid' }, { host: 'host:123' }]],
  wireguard: [[...invalidKeys.map(value => ({ secret: value })), { secret: wg.peer_key }, { port: '51820' }, { port: 1023 },
    { peer_ip: wg.local_ip }, { peer_ip: '8.8.8.8' }, { local_ip: undefined }, { local_ip: '10.0.0.2/32' }],
    [...invalidKeys.map(value => ({ peer_key: value })), { peer_key: undefined }, { peer_key: null }, { port: 65536 },
      { local_ip: '172.32.0.2' }, { host: '::1' }, { port: undefined }, { remote_port: 1024 }]],
};
const literal = value => JSON.stringify(JSON.stringify(value));

// Keep the original WG lifecycle/validation/tool material visible, but it is
// unreachable in this disabled build. Only its WG API operations become refusal
// probes; independent NAT/UPnP and reverse non-WG requests are partitioned below.
function wgUnavailableMaterial(material) {
  const variable = material.match(/const char \*wireguard = ("(?:[^"\\]|\\.)*");/);
  const requests = [...material.matchAll(/\bsubmit\(("(?:[^"\\]|\\.)*"|wireguard), \d+, "[^"\n]*"\);|\b(begin_protocol|inspect|inspect_inlet)\(/g)];
  assert(requests.length, 'WG material must retain explicit API probes');
  const probes = requests.flatMap(match => match[1]
    ? [`wg_unavailable_cases(${match[1] === 'wireguard' ? variable[1] : match[1]});`]
    : Array(match[2] === 'begin_protocol' ? 2 : 1).fill('wg_unavailable_cases(NULL);'));
  return `\n#if 0 /* Superseded WG-only material, not executed coverage. */\n${material}\n#endif\n    begin_disabled_wg();\n    ${probes.join('\n    ')}`;
}

function wgUnavailableRequest(body, code = '', status = code ? 409 : 0) {
  return `/* Superseded WG request: submit(${literal(body)}, ${status}, "${code}"); */\n    wg_unavailable(${literal(body)});`;
}

function wgLegacySeed(body) {
  // Explicit memory-only replacement for a formerly successful WG save. Never
  // route through a permissive resolver or call the disabled production API.
  if (Object.keys(body).length === 2) return `wg_seed_legacy_state(${body.enabled});`;
  const { role, ...profile } = body;
  assert.equal(role, 'server');
  return `strcpy(saved[0], ${literal({ ...profile, allow_wan: true })}); /* Legacy WG fixture seed. */`;
}

test('VPN demo: WAN2 is optional, limited to eligible servers and retained when stopped', () => {
  const source = load('../files/www/assets/app.js');
  const startup = /\n  createCharts\(\);\n  bindEvents\(\);\n  void bootstrap\(\);(?=\n\}\)\(\);)/;
  assert.match(source, startup);
  const app = { URLSearchParams, window: { location: { search: '?demo=1' } } };
  vm.runInNewContext(source.replace(startup, 'globalThis.vpn = { demoVpn, validVpn };'), app, { timeout: 1000 });
  const store = { multiwan: { enabled: true } };
  for (const [name, [serverProfile, clientProfile]] of Object.entries(pairs)) {
    const view = 'vpn-' + name;
    const get = () => app.vpn.demoVpn(store, 'vpn.' + name, 'GET');
    const post = body => app.vpn.demoVpn(store, 'vpn.' + name, 'POST', body);
    const validate = data => app.vpn.validVpn(view, data);
    const original = get();
    assert(validate(original));
    assert(!Object.hasOwn(original.server, 'inlet'));
    assert(!validate({ ...original, wan2_available: 1 }));
    assert(!validate({ ...original, client: { ...original.client, inlet: 'wan2' } }));
    assert(!validate({ ...original, server: { ...original.server, inlet: 'lan' } }));
    assert.throws(() => post({ ...clientProfile, inlet: 'wan2' }), { code: 'INVALID_VPN' });
    const profile = { ...serverProfile, allow_wan: true, inlet: 'wan2' };
    if (['ikev2', 'ipsec'].includes(name)) {
      assert(!original.wan2_available);
      assert.throws(() => post(profile), { code: 'INVALID_VPN' });
      continue;
    }
    assert.equal(original.wan2_available, true);
    assert(post(profile).applied);
    const saved = get();
    assert(validate(saved));
    assert.equal(saved.server.inlet, 'wan2');
    assert(!Object.hasOwn(saved.server, 'secret'));
    assert.throws(() => post({ ...serverProfile, allow_wan: true }), { code: 'vpn_inlet_required' });
    store.multiwan.enabled = false;
    assert(!get().wan2_available);
    assert.throws(() => post(profile), { code: 'vpn_wan2_unavailable' });
    post({ role: 'server', enabled: false });
    assert(validate(get()));
    assert.equal(get().server.inlet, 'wan2');
    assert(post({ ...profile, enabled: false, allow_wan: false, secret: undefined }).applied,
      'A stopped profile can be saved while its selected WAN2 is offline.');
    assert.equal(get().server.enabled, false);
    assert.equal(get().server.allow_wan, true, 'Full server saves normalize WAN access before runtime checks.');
    const { running, has_secret, ...fields } = get().server;
    post({ ...fields, role: 'server', inlet: 'wan' });
    assert.deepEqual({ ...get().server }, { ...saved.server, inlet: 'wan', enabled: false });
    store.multiwan.enabled = true;
  }
});

function scenarios() {
  return Object.entries(pairs).map(([proto, pair]) => {
    const [s, c] = pair;
    const invalid = pair.flatMap((profile, i) => [
      { enabled: undefined }, { enabled: 1 }, { role: 'other' }, { secret: null }, { secret: '' }, { secret: 's'.repeat(15) },
      { secret: 's'.repeat(97) }, { secret: `${secret}$` }, { secret: undefined }, { running: true }, { has_secret: true },
      { allow_wan: i ? false : 'false' }, ...(i ? [{ host: undefined }] : [{ host }]), ...malformed[proto][i],
    ].map(change => `submit(${literal({ ...profile, ...change })}, 400, "invalid_config");`));
    const material = `begin_protocol("${proto}");
    ${invalid.join('\n    ')}
    submit(${literal({ ...s, allow_wan: true })}, 0, "");
    inspect(0, true, true, true);
    submit(${literal(c)}, 409, "vpn_role_conflict");
    missing_helper = 1;
    submit(${literal({ role: 'server', enabled: false })}, 0, "");
    inspect(0, false, true, true);
    submit(${literal({ ...s, secret: undefined })}, 409, "vpn_unavailable");
    missing_helper = 0;
    submit(${literal({ ...s, secret: undefined })}, 0, "");
    inspect(0, true, true, true);
    submit(${literal({ role: 'server', enabled: false })}, 0, "");
    submit(${literal(c)}, 0, "");
    inspect(1, true, true, false);
    submit(${literal(s)}, 409, "vpn_role_conflict");
    submit(${literal({ ...c, secret: undefined, host: 'another.example' })}, 0, "");
    assert(strstr(saved[1], "another.example"));
    submit(${literal({ role: 'client', enabled: false })}, 0, "");
    inspect(1, false, true, false);
    assert(strstr(saved[1], "another.example"));
    /* A legacy server stays unexposed when only stopping it, even without its helper. */
    strcpy(saved[0], ${literal({ ...s, role: undefined, allow_wan: false })});
    missing_helper = 1;
    inspect(0, true, true, false);
    submit(${literal({ role: 'server', enabled: false })}, 0, "");
    inspect(0, false, true, false);
    missing_helper = 0;`;
    return proto === 'wireguard' ? wgUnavailableMaterial(material) : material;
  }).join('\n    ');
}

function charonScenarios() {
  return ['ikev2', 'ipsec'].map(proto => {
    const shared = proto === 'ikev2' ? 'ipsec' : 'ikev2';
    return pairs[shared].map(({ role, ...stored }, i) => `
    begin_protocol("${proto}");
    strcpy(saved[${2 + i}], ${literal(stored)});
    submit(${literal(pairs[proto][0])}, 409, "vpn_protocol_conflict");
    submit(${literal(pairs[proto][1])}, 409, "vpn_protocol_conflict");
    submit(${literal({ ...pairs[proto][i], enabled: false })}, 0, "");
    submit(${literal({ role, enabled: false })}, 0, "");
    assert(!strcmp(saved[${2 + i}], ${literal(stored)}));
    strcpy(saved[${2 + i}], "{bad");
    submit(${literal(pairs[proto][i])}, 500, "vpn_invalid_file"); assert(!checks && !writes && !reloads);
    strcpy(saved[${2 + i}], ${literal({ ...stored, enabled: false })});
    submit(${literal(pairs[proto][i])}, 0, "");`).join('\n');
  }).join('\n');
}

function inletScenarios() {
  return Object.entries(pairs).map(([proto, [s, c]]) => {
    const secondary = { ...s, inlet: 'wan2', allow_wan: true };
    const primary = { ...s, inlet: 'wan', secret: undefined, enabled: false };
    const common = `begin_protocol("${proto}");
    assert(!vpn_uses_wan2());
    submit(${literal({ ...c, inlet: 'wan2' })}, 400, "invalid_config");`;
    if (['ikev2', 'ipsec'].includes(proto)) return `${common}
    submit(${literal(secondary)}, 400, "invalid_config");
    submit(${literal({ ...s, inlet: 'wan' })}, 400, "invalid_config");`;
    const material = `${common}
    ${[null, false, 1, [], '', 'WAN2', 'lan', 'wan3'].map(inlet => `submit(${literal({ ...s, inlet })}, 400, "invalid_config");`).join('\n    ')}
    wan2_marker = NULL;
    inspect_inlet(false, "");
    submit(${literal(secondary)}, 409, "vpn_wan2_unavailable");
    wan2_marker = "0"; inspect_inlet(false, "");
    wan2_marker = "1"; wan2_disabled = "1"; inspect_inlet(false, "");
    submit(${literal({ ...secondary, enabled: false })}, 0, "");
    inspect_inlet(false, "wan2"); inspect(0, false, true, true);
    submit(${literal(secondary)}, 409, "vpn_wan2_unavailable");
    submit(${literal({ role: 'server', enabled: false })}, 0, "");
    submit(${literal(primary)}, 0, "");
    wan2_disabled = "invalid"; inspect_inlet(false, "wan");
    wan2_disabled = NULL; inspect_inlet(true, "wan");
    submit(${literal(s)}, 0, "");
    assert(!strstr(saved[0], "inlet") && !vpn_uses_wan2());
    submit(${literal(secondary)}, 0, "");
    inspect_inlet(true, "wan2"); assert(vpn_uses_wan2());
    submit(${literal(s)}, 409, "vpn_inlet_required");
    wan2_disabled = "yes"; inspect_inlet(false, "wan2");
    submit(${literal({ role: 'server', enabled: false })}, 0, "");
    inspect(0, false, true, true); assert(vpn_uses_wan2());
    submit(${literal(secondary)}, 409, "vpn_wan2_unavailable");
    submit(${literal(primary)}, 0, "");
    inspect_inlet(false, "wan"); assert(!vpn_uses_wan2());
    wan2_disabled = "0";
    submit(${literal({ ...secondary, allow_wan: false, enabled: false })}, 0, "");
    inspect(0, false, true, true); assert(vpn_uses_wan2());
    strcpy(saved[0], "{bad"); assert(vpn_uses_wan2());
    wan2_marker = wan2_disabled = NULL;`;
    return proto === 'wireguard' ? wgUnavailableMaterial(material) : material;
  }).join('\n');
}

function portScenarios() {
  const cases = [];
  const start = name => cases.push(`begin_protocol("${name}");`);
  const store = (name, { role, ...profile }) => cases.push(
    `strcpy(paths[2], "/etc/r3g-ui/vpn-${name}-${role}.json"); strcpy(saved[2], ${literal(profile)});`);
  const submit = (body, code = '', status = code ? 409 : 0) => cases.push(`submit(${literal(body)}, ${status}, "${code}");`);
  const nat = (rules, code = '', status = code ? 409 : 0) => cases.push(`mappings(${literal({ rules })}, ${status}, "${code}");`);
  const rule = { name: 'test', protocol: 'tcp', src_port: '6900-7000', dest_ip: '192.168.1.2', dest_port: '80' };
  const second = { ...rule, dest_ip: '192.168.1.3' };
  start('frp');
  for (const change of [{}, { src_port: '7000-7010' }, { src_port: '06900', protocol: 'tcpudp' },
    { src_port: '1-65535' }, { src_port: '6999', dest_ip: rule.dest_ip, dest_port: '81' }]) {
    nat([rule, { ...second, ...change }], 'nat_port_conflict');
    nat([{ ...second, ...change }, rule], 'nat_port_conflict');
  }
  nat([rule, rule], 'nat_port_conflict');
  nat([rule, { ...second, inlet: 'wan2' }]);
  nat([rule, { ...second, protocol: 'udp' }]);
  nat([rule, { ...second, src_port: '7001-65535' }]);
  nat([rule, { ...second, enabled: false }]);
  nat([{ ...rule, src_port: '6999' }, rule]);
  // The two servers bind wildcard sockets even when firewall inlets differ or WAN access is off.
  for (const [a, b, change, role] of [['frp', 'pptp', { port: 1723 }, 0], ['frp', 'pptp', { remote_port: 1723 }, 0],
    ['wireguard', 'l2tp', { port: 1701 }, 0], ['wireguard', 'ikev2', { port: 4500 }, 0],
    ['wireguard', 'ipsec', { port: 4500 }, 1]]) {
    const first = { ...pairs[a][0], ...change, inlet: 'wan2', allow_wan: true };
    const other = pairs[b][role];
    const forward = cases.length;
    start(a); store(b, other);
    submit(first, 'vpn_port_conflict');
    submit({ ...first, enabled: false });
    store(b, { ...other, enabled: false }); submit(first);
    if (a === 'wireguard') cases.splice(forward, cases.length - forward,
      wgUnavailableMaterial(cases.slice(forward).join('\n    ')));
    // Preserve the reverse non-WG API requests and saved WG fixture verbatim.
    start(b); store(a, first);
    submit(other, 'vpn_port_conflict');
    submit({ role: other.role, enabled: false });
  }
  start('frp'); store('l2tp', pairs.l2tp[0]); submit({ ...pairs.frp[0], port: 1701 });
  const tcpCoexistence = cases.length;
  start('wireguard'); store('pptp', pairs.pptp[0]); submit({ ...pairs.wireguard[0], port: 1723 });
  cases.splice(tcpCoexistence, cases.length - tcpCoexistence,
    wgUnavailableMaterial(cases.slice(tcpCoexistence).join('\n    ')));
  start('frp');
  const exposed = { ...pairs.frp[0], allow_wan: true, inlet: 'wan' };
  cases.push(`mapping = (struct uci_section){.el.name="old", .type="redirect", .kind="nat", .protocol="tcp", .ports="bad"};
    firewall_config.sections = &mapping.el;`);
  submit(exposed, 'unsupported_nat');
  cases.push('mapping.inlet = "wan2";'); submit(exposed);
  cases.push('mapping.inlet = NULL; mapping.protocol = "udp";'); submit(exposed);
  cases.push('mapping.protocol = "tcp"; mapping.enabled = "0";'); submit(exposed);
  cases.push('firewall_config.sections = NULL;');
  const enabledSubmit = submit;
  for (const [name, transport, ports] of [['frp', 'tcp', [7000, 6000]], ['pptp', 'tcp', [1723]],
    ['l2tp', 'udp', [1701]], ['wireguard', 'udp', [51820]], ['ikev2', 'udp', [500, 4500]], ['ipsec', 'udp', [500, 4500]]]) {
    for (const port of ports) {
      const submit = (body, code = '', status = code ? 409 : 0) => {
        if (name !== 'wireguard') return enabledSubmit(body, code, status);
        cases.push(wgUnavailableRequest(body, code, status));
        if (!status) cases.push(wgLegacySeed(body));
      };
      const secondary = !['ikev2', 'ipsec'].includes(name);
      const listener = { ...pairs[name][0], allow_wan: true, ...(secondary ? { inlet: 'wan2' } : {}) };
      const mapped = { ...rule, protocol: 'tcpudp', src_port: `${port - 1}-${port}`, inlet: secondary ? 'wan2' : 'wan' };
      const other = secondary ? 'wan' : 'wan2';
      const different = transport === 'tcp' ? 'udp' : 'tcp';
      if (name === 'wireguard') cases.push('begin_disabled_wg(); wg_unavailable(NULL);');
      else start(name);
      cases.push(`mapping = (struct uci_section){.el.name="old", .type="redirect", .kind="nat-rule", .protocol="tcp udp", .ports="${mapped.src_port}", .inlet=${secondary ? '"wan2"' : 'NULL'}, .dest="192.168.1.2"}; firewall_config.sections = &mapping.el;`);
      submit(listener, 'vpn_nat_port_conflict');
      submit({ ...listener, allow_wan: false }, 'vpn_nat_port_conflict');
      submit({ ...listener, enabled: false });
      nat([mapped]);
      cases.push(`mapping.protocol = "${different}";`); submit(listener);
      cases.push(`mapping.protocol = "${transport}"; mapping.inlet = "${other}";`); submit(listener);
      cases.push(`mapping.inlet = "${mapped.inlet}"; mapping.enabled = "0";`); submit(listener);
      cases.push('mapping.enabled = "1"; mapping.kind = "dmz";'); submit(listener, 'vpn_dmz_conflict');
      cases.push(`mapping.inlet = "${other}";`); submit(listener);
      cases.push(`mapping.inlet = "${mapped.inlet}";`);
      cases.push('mapping.kind = "nat";');
      nat([mapped], 'vpn_nat_port_conflict');
      nat([{ ...mapped, protocol: different }]);
      nat([{ ...mapped, inlet: other }]);
      nat([{ ...mapped, enabled: false }]);
      nat([{ ...mapped, id: 'old', protocol: transport, inlet: undefined }]);
      nat([{ ...mapped, id: 'old', protocol: transport, dest_port: '90' }], 'vpn_nat_port_conflict');
      nat([]);
      cases.push('firewall_error = 1;');
      submit(listener, 'uci_load_failed', 500);
      submit({ role: 'server', enabled: false });
      cases.push('firewall_error = 0; firewall_config.sections = NULL;');
      nat([mapped]);
    }
  }
  start('frp'); submit({ ...pairs.frp[0], allow_wan: true });
  cases.push(`mapping = (struct uci_section){.el.name="old", .type="redirect", .kind="nat", .protocol="tcp", .ports="6900-7000", .dest="192.168.1.2"};
    sibling = mapping; sibling.el.name = "second"; sibling.dest = "192.168.1.3"; mapping.el.next = &sibling.el;
    firewall_config.sections = &mapping.el;`);
  nat([{ ...rule, id: 'old' }, { ...second, id: 'second', enabled: false }]);
  nat([{ ...rule, id: 'old' }]);
  nat([{ ...rule, id: 'old' }, { ...rule, id: 'old', enabled: false }], 'invalid_config', 400);
  cases.push('mapping.enabled = "0";');
  nat([{ ...rule, id: 'old' }, { ...second, id: 'second' }], 'nat_port_conflict');
  nat([{ ...rule, id: 'old' }], 'vpn_nat_port_conflict');
  cases.push('strcpy(saved[0], "{bad");');
  nat([rule], 'vpn_invalid_file', 500);
  nat([{ ...rule, protocol: 'udp' }]);
  nat([{ ...second, id: 'second' }]); nat([]);
  cases.push('firewall_config.sections = NULL;');
  return cases.join('\n    ');
}

function ingressScenarios() {
  const cases = [];
  const add = line => cases.push(line);
  const test = (fn, body, code = '', status = code ? 409 : 0) => add(`${fn}(${literal(body)}, ${status}, "${code}");`);
  const vpn = (body, code, status) => test('submit', body, code, status);
  const dmz = (body, code, status) => test('mappings', { dmz: body }, code, status);
  const dmz2 = (body, code, status) => test('mappings', { dmz_wan2: body }, code, status);
  const policy = (body, code, status) => test('policy_submit', body, code, status);
  const settings = (enabled, excluded_ports = []) => ({ enabled, excluded_ports, policies: [] });
  const upnp = (body, code, status) => test('upnp_submit', body, code, status);
  const exposed = { ...pairs.frp[0], allow_wan: true, inlet: 'wan' };
  const secondary = { ...exposed, inlet: 'wan2' };
  const stop = { role: 'server', enabled: false };
  const host = '192.168.1.44';
  const savePolicy = (rules, groups = []) => add(`policy_text = ${literal({ groups, rules })};`);
  const saveUpnp = (enabled, ports) => add(`upnp_text = ${literal(settings(enabled, ports))};`);
  const rule = { name: 'Local DNAT', action: 'dnat', enabled: true, ingress: 'wan', egress: '', translation: host,
    source: [], source_group: '', source_invert: false, destination: ['198.51.100.11'], destination_group: '', destination_invert: false };
  const other = { ...rule, name: 'WAN2 DNAT', ingress: 'wan2' };
  add('begin_protocol("frp");');
  vpn(exposed);
  dmz({ enabled: true, host }, 'vpn_dmz_conflict');
  dmz2({ enabled: true, host });
  dmz({ enabled: false, host });
  add(`mapping = (struct uci_section){.el.name="dmz", .type="redirect", .kind="dmz", .dest="${host}"}; firewall_config.sections = &mapping.el;`);
  dmz({ enabled: true, host }); // An unchanged legacy DMZ can accompany rule cleanup.
  dmz({ enabled: true, host: '192.168.1.45' }, 'vpn_dmz_conflict');
  vpn(exposed, 'vpn_dmz_conflict');
  vpn(secondary);
  dmz({ enabled: true, host: '192.168.1.45' });
  dmz2({ enabled: true, host }, 'vpn_dmz_conflict');
  dmz2({ enabled: false, host });
  vpn({ ...exposed, allow_wan: false }, 'vpn_dmz_conflict');
  add('mapping.enabled = "0";'); vpn(exposed);
  add('firewall_config.sections = NULL;');

  policy({ rules: [rule] }, 'vpn_dnat_conflict');
  policy({ rules: [{ ...rule, time_group: 'Tomorrow' }] }, 'vpn_dnat_conflict');
  policy({ groups: [], rules: [rule] }, 'vpn_dnat_conflict');
  policy({ rules: [{ ...rule, enabled: false }] });
  policy({ rules: [{ ...rule, action: 'filter', translation: '', egress: 'lan' }] });
  policy({ rules: [other] });
  savePolicy([rule, other]);
  policy({ rules: [{ ...rule, translation: '192.168.1.45' }, other] }, 'vpn_dnat_conflict');
  policy({ rules: [rule] }); // Deleting a separate entry can leave a legacy conflict for further cleanup.
  policy({ rules: [{ ...rule, enabled: false }, other] });
  policy({ rules: [] });
  vpn(exposed, 'vpn_dnat_conflict'); vpn(secondary, 'vpn_dnat_conflict');
  vpn({ ...exposed, allow_wan: false }, 'vpn_dnat_conflict');
  vpn(stop);
  savePolicy([other]); vpn(exposed); vpn(secondary, 'vpn_dnat_conflict');
  savePolicy([{ ...rule, enabled: false }]); vpn(exposed);
  const grouped = { ...rule, destination: [], destination_group: 'Destination' };
  const groups = [{ name: 'Destination', addresses: ['198.51.100.12'] }];
  savePolicy([grouped], groups);
  policy({ rules: [grouped], groups: [{ ...groups[0], addresses: ['198.51.100.13'] }] }, 'vpn_dnat_conflict');
  policy({ rules: [grouped], groups });
  add('policy_text = "{bad";');
  vpn(exposed, 'nat_policy_invalid_file', 500);
  policy({ rules: [] }, 'nat_policy_invalid_file', 500);
  policy({ rules: [], groups: [] });
  policy({ rules: [rule], groups: [] }, 'vpn_dnat_conflict');
  saveUpnp(false);
  policy({ rules: [], groups });
  const withGroup = enabled => ({ ...settings(enabled), policies: [{group: 'Destination'}] });
  add(`upnp_text = ${literal(withGroup(true))};`);
  policy({ rules: [], groups }, 'upnp_group_in_use');
  upnp({ ...withGroup(false), excluded_ports: ['8080'] }, 'nat_policy_invalid_file', 500);
  upnp(withGroup(false));
  const legacy = enabled => ({ ...settings(enabled), policies: [{ group: 'Destination', addresses: ['192.168.1.2', '192.168.1.3'], time_group: 'missing' }] });
  add(`upnp_text = ${literal(legacy(true))}; upnp_running = true;`);
  upnp({ ...legacy(false), excluded_ports: ['8080'] }, 'invalid_config', 400);
  upnp(legacy(false));
  add('assert(!upnp_running && !strcmp(upnp_last_op, "stop"));');
  upnp(settings(false));
  add(`upnp_text = ${literal(withGroup(false))};`);
  policy({ rules: [], groups: [] }, 'upnp_group_in_use');
  policy({ rules: [], groups });
  savePolicy([], groups);
  add(`upnp_text = ${literal(withGroup(true))};`);
  policy({ rules: [], groups });
  policy({ rules: [], groups: [{...groups[0], addresses: ['198.51.100.13']}] }, 'upnp_group_in_use');
  add('policy_text = NULL;');

  saveUpnp(false);
  for (const patch of [{ port: 5000 }, { remote_port: 5000 }]) {
    const collision = { ...secondary, ...patch, allow_wan: false };
    vpn(collision); upnp(settings(true, ['5000']), 'vpn_upnp_listener_conflict');
    upnp(settings(false));
    saveUpnp(true, ['5000']); vpn(collision, 'vpn_upnp_listener_conflict');
    vpn({ ...collision, enabled: false });
    saveUpnp(false);
  }
  const dynamicConflict = 'vpn_upnp_mapping_conflict';
  const exclusions = ['5999-6000', '7000'];
  const native = (field, ports) => add(`acl_first.${field} = "${ports}";`);
  vpn(exposed); upnp(settings(true), dynamicConflict);
  upnp(settings(true, ['6000']), dynamicConflict); upnp(settings(true, exclusions));
  saveUpnp(true, ['6000']); vpn(exposed, dynamicConflict);
  saveUpnp(true, exclusions); vpn(exposed, dynamicConflict); // Metadata alone cannot reserve ports.
  add(`acl_first = (struct uci_section){.type="perm_rule", .protocol="deny", .ports="4000-5000", .dest="192.168.1.2/32"};
    acl_second = (struct uci_section){.type="perm_rule", .protocol="deny", .ports="5999-6000"};
    acl_third = (struct uci_section){.type="perm_rule", .protocol="deny", .ports="7000-7000"};
    acl_first.el.next = &acl_second.el; acl_second.el.next = &acl_third.el; upnp_config.sections = &acl_first.el;`);
  vpn(exposed);
  native('ports', '1024-65535'); vpn(exposed, dynamicConflict);
  native('dest', '0.0.0.0/0'); native('protocol', 'allow'); vpn(exposed, dynamicConflict);
  native('protocol', 'deny'); vpn(exposed);
  saveUpnp(true); vpn(secondary); upnp(settings(true));
  add('begin_disabled_wg(); wg_unavailable(NULL);');
  const wire = { ...pairs.wireguard[0], port: 5000 };
  add(wgUnavailableRequest({ ...wire, enabled: false }));
  add(wgLegacySeed({ ...wire, enabled: false }));
  add(`strcpy(saved[0], ${literal({ ...wire, role: undefined, allow_wan: false })});`);
  upnp(settings(true)); // A legacy unexposed UDP 5000 listener does not own the TCP service socket.
  add(wgUnavailableRequest({ ...wire, allow_wan: false }, dynamicConflict)); // Superseded normalization/conflict path.
  add(wgUnavailableRequest({ ...wire, allow_wan: true }, dynamicConflict));
  saveUpnp(true, ['5000']); add(wgUnavailableRequest({ ...wire, allow_wan: true }));
  add(wgLegacySeed({ ...wire, allow_wan: true }));
  add('begin_protocol("ikev2");');
  const ikeServer = { ...pairs.ikev2[0], allow_wan: true };
  saveUpnp(true, ['4500']); vpn(ikeServer, dynamicConflict);
  add('acl_first.ports = "1024-65535"; acl_second.ports = "0-65535"; acl_second.protocol = "allow";');
  vpn(ikeServer, dynamicConflict);
  add('acl_first.ports = "4500-4500"; acl_first.protocol = "deny"; acl_second.protocol = "allow";');
  vpn(ikeServer, dynamicConflict); // A stray ACL permitting low ports invalidates the implicit reservation.
  add('acl_second.ports = "1024-65535"; acl_third.ports = "0-65535";');
  vpn(ikeServer); upnp(settings(true, ['4500']));
  vpn(stop);
  add('upnp_text = NULL; upnp_config.sections = NULL;');
  return cases.join('\n    ');
}

function staticUpnpScenarios() {
  const cases = ['begin_protocol("frp");'];
  const add = line => cases.push(line);
  const code = 'upnp_nat_port_conflict';
  const rule = { name: 'Static', protocol: 'tcp', src_port: '1020-1032', dest_ip: '192.168.1.2', dest_port: '80' };
  const nat = (rules, error = '') => add(`mappings(${literal({ rules })}, ${error ? 409 : 0}, "${error}");`);
  const upnp = (excluded_ports, error = '', enabled = true) => add(
    `upnp_submit(${literal({ enabled, excluded_ports, policies: [] })}, ${error ? 409 : 0}, "${error}");`);
  const reserve = (excluded_ports, enabled = true) => add(`upnp_text = ${literal({ enabled, excluded_ports, policies: [] })};`);
  const split = ['1030-1032', '1020-1025', '1026-1030'];
  reserve([]);
  for (const protocol of ['tcp', 'udp', 'tcpudp']) nat([{ ...rule, protocol }], code);
  nat([{ ...rule, src_port: '500' }], code); // Static ranges need explicit exclusions even below 1024.
  nat([{ ...rule, inlet: 'wan2' }]);
  nat([{ ...rule, enabled: false }]);
  reserve(split); nat([rule], code); // Native ACL missing.
  add(`acl_first = (struct uci_section){.type="perm_rule", .protocol="deny", .ports="1030-1032"};
    acl_second = (struct uci_section){.type="perm_rule", .protocol="deny", .ports="1020-1025"};
    acl_third = (struct uci_section){.type="perm_rule", .protocol="deny", .ports="1026-1030"};
    acl_first.el.next = &acl_second.el; acl_second.el.next = &acl_third.el; upnp_config.sections = &acl_first.el;`);
  nat([rule]);
  add('acl_third.ports = "1027-1030";'); nat([rule], code); // One native port is uncovered.
  add('acl_third.ports = "1026-1030"; acl_second.protocol = "allow";'); nat([rule], code);
  add('acl_second.protocol = "deny";');
  reserve(['1020-1025', '1027-1032']); nat([rule], code); // One metadata port is uncovered.
  reserve(['1-65535']);
  add('acl_first.ports = "1-65535";'); nat([{ ...rule, src_port: '1-65535' }]);
  reserve([], false); nat([rule]);

  reserve([]);
  add(`mapping = (struct uci_section){.el.name="old", .type="redirect", .kind="nat", .protocol="tcp udp",
    .ports="1020-1032", .dest="192.168.1.2"}; firewall_config.sections = &mapping.el;`);
  upnp([], code); upnp(['1024-1032'], code); upnp(['1020-1025', '1027-1032'], code); upnp(split);
  add('mapping.protocol = "udp";'); upnp([], code); upnp(split);
  add('mapping.protocol = "tcp udp";');
  upnp([], '', false);
  nat([{ ...rule, id: 'old', protocol: 'tcpudp' }]); // Leave an unchanged legacy rule in place during cleanup.
  nat([{ ...rule, id: 'old', protocol: 'tcpudp', dest_port: '81' }], code);
  nat([]);
  add('mapping.inlet = "wan2";'); upnp([]);
  add('mapping.inlet = NULL; mapping.enabled = "0";'); upnp([]);
  nat([{ ...rule, id: 'old', protocol: 'tcpudp' }], code);
  add('mapping.enabled = NULL; mapping.kind = "dmz";'); upnp([]);
  add('firewall_config.sections = upnp_config.sections = NULL; upnp_text = NULL;');
  return cases.join('\n    ');
}

test('VPN profiles: listener conflicts and bidirectional NAT, DMZ, DNAT and UPnP checks', t => {
  const win = process.platform === 'win32';
  const tools = path.join(process.env.LOCALAPPDATA || '', 'Temp/opencode/r3g-tools');
  const prefix = path.join(tools, 'staging-win');
  const compiler = win ? path.join(tools, 'zig-x86_64-windows-0.14.1/zig.exe') : 'cc';
  const lib = path.join(prefix, 'lib/libjson-c.a');
  const pkg = !win && spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
  if (win ? !fs.existsSync(compiler) || !fs.existsSync(lib) : pkg.status !== 0 || spawnSync(compiler, ['--version']).status !== 0)
    return t.skip('Requires a host compiler and real json-c development library.');
  const harness = String.raw`
#include "r3g.h"
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
${load('config.c').match(/^#define (?:RELOAD_TIMEOUT|MAX_NAT_POLICIES|MAX_NAT_POLICY_(?:NAME|ADDRESSES|GROUPS)) .+$/gm).join('\n')}
${load('config.c').match(/^static const char \*const nat_policy_interfaces\[\] = .+$/m)[0]}
${load('config.c').match(/^struct nat_policy_interval .+$/m)[0]}
${definitions('validate.c', 'v_ipv4 v_identifier v_clean_string')}
${definitions('config.c', 'fail invalid object_keys string_value string_field bool_field int_field ipv4_number ipv4_unicast dns_rule_domain nat_policy_parse_cidr host_ip_valid decimal')}
static char saved[4][R3G_MAX_BODY + 1], before[4][R3G_MAX_BODY + 1], candidate_text[R3G_MAX_BODY + 1];
static char test_action[32], helper[64], paths[4][64], service_json[512];
static const char *proto;
static int checks, reloads, writes, reject_check, fail_reload, fail_write, fail_restore, fail_stage;
static int missing_helper, bad_file, status_error, expected_role, submissions;
static int missing_wg, wg_error, own_public_key, wg_calls;
static bool wg_refusal_active;
#define WG_NO_EFFECT() assert(!wg_refusal_active)
static const char *wan2_marker, *wan2_disabled;
static struct uci_context { int fixture; } context;
struct uci_element { const char *name; struct uci_element *next; };
static struct uci_package { struct uci_element *sections; } network_config, firewall_config, upnp_config;
static struct uci_section {
    struct uci_element el;
    const char *type, *kind, *protocol, *ports, *enabled, *inlet, *dest;
} wan2_section, mapping, sibling, fresh, acl_first, acl_second, acl_third;
#define uci_to_section(el) ((struct uci_section *)(el))
#define uci_foreach_element(head, el) for ((el) = *(head); (el); (el) = (el)->next)
#define uci_foreach_element_safe(head, tmp, el) for ((el) = *(head); (el) && ((tmp) = (el)->next, true); (el) = (tmp))
static int firewall_error, nat_writes, nat_checks, policy_writes, policy_checks, upnp_writes, upnp_checks, upnp_operations;
static const char *policy_text, *upnp_text;
static struct uci_context *uci_alloc_context(void) { WG_NO_EFFECT(); return &context; }
static void uci_free_context(struct uci_context *ctx) { WG_NO_EFFECT(); assert(ctx == &context); }
static struct uci_package *load_package(struct uci_context *ctx, const char *name, struct api_error *err) {
    WG_NO_EFFECT();
    assert(ctx == &context && err);
    if (!strcmp(name, "network")) return &network_config;
    assert(!strcmp(name, "firewall"));
    if (firewall_error) { fail(err, 500, "uci_load_failed", "fixture"); return NULL; }
    return &firewall_config;
}
static struct uci_section *named_section(struct uci_context *ctx, struct uci_package *pkg, const char *name, const char *type) {
    WG_NO_EFFECT();
    if (pkg == &firewall_config) {
        struct uci_element *el;
        assert(!strcmp(type, "redirect"));
        uci_foreach_element(&pkg->sections, el) if (!strcmp(name, el->name)) return uci_to_section(el);
        return NULL;
    }
    assert(ctx == &context && pkg == &network_config && !strcmp(name, "wan2") && !strcmp(type, "interface"));
    return wan2_marker ? &wan2_section : NULL;
}
static struct uci_package *uci_lookup_package(struct uci_context *ctx, const char *name) {
    WG_NO_EFFECT();
    assert(ctx == &context && !strcmp(name, "upnpd")); return &upnp_config;
}
static const char *option(struct uci_context *ctx, struct uci_section *section, const char *name, const char *fallback) {
    WG_NO_EFFECT();
    if (!section) return fallback;
    if (!strcmp(section->type ? section->type : "", "perm_rule")) {
        if (!strcmp(name, "action")) return section->protocol;
        if (!strcmp(name, "int_addr")) return section->dest ? section->dest : "0.0.0.0/0";
        if (!strcmp(name, "int_ports")) return "0-65535";
        assert(!strcmp(name, "ext_ports")); return section->ports;
    }
    if (section != &wan2_section) {
        if (!strcmp(name, "r3g_managed")) return "1";
        if (!strcmp(name, "r3g_kind")) return section->kind;
        if (!strcmp(name, "r3g_inlet")) return section->inlet ? section->inlet : fallback;
        if (!strcmp(name, "src_dport")) return section->ports;
        if (!strcmp(name, "dest_ip")) return section->dest;
        if (!strcmp(name, "dest_port")) return "80";
        assert(false);
    }
    assert(ctx == &context && section == &wan2_section && !strcmp(name, "r3g_wan2"));
    return wan2_marker ? wan2_marker : fallback;
}
#define UCI_TYPE_STRING 1
struct uci_option { int type; union { const char *string; struct uci_element *list; } v; };
static struct uci_option *uci_lookup_option(struct uci_context *ctx, struct uci_section *section, const char *name) {
    WG_NO_EFFECT();
    static struct uci_option entry = { UCI_TYPE_STRING, { NULL } };
    if (section != &wan2_section) {
        if (!strcmp(name, "proto")) entry.v.string = section->protocol;
        else if (!strcmp(name, "enabled")) entry.v.string = section->enabled;
        else { assert(!strcmp(name, "r3g_inlet")); entry.v.string = section->inlet; }
        return entry.v.string ? &entry : NULL;
    }
    assert(ctx == &context && section == &wan2_section && !strcmp(name, "disabled"));
    entry.v.string = wan2_disabled;
    return wan2_disabled ? &entry : NULL;
}
${load('config.c').match(/^struct nat_rule_spec \{[\s\S]*?^\};/m)[0]}
${definitions('config.c', 'nat_bool_option nat_optional_string nat_managed_rule nat_managed_dmz nat_inlet_valid nat_port_range nat_protocol_token nat_protocol_option nat_protocol_overlaps nat_mapping_conflict nat_read_rule_spec')}
static const char *wan2_port(struct uci_context *ctx, struct uci_package *pkg) {
    WG_NO_EFFECT();
    assert(ctx == &context && pkg == &network_config); return wan2_marker ? "lan1" : "";
}
static bool lan_address(struct uci_context *ctx, struct uci_package *pkg, const char **ip, const char **mask,
                        struct api_error *e) {
    WG_NO_EFFECT();
    assert(ctx == &context && pkg == &network_config && e);
    *ip = "192.168.1.1"; *mask = "255.255.255.0"; return true;
}
static bool time_group_ref_valid(json_object *rule, struct api_error *e) { assert(rule && e); return true; }
${definitions('config.c', 'nat_policy_array nat_policy_name nat_policy_interface nat_policy_name_index nat_policy_cidr nat_policy_group_range nat_policy_normalize_addresses nat_policy_compare_intervals nat_policy_destination_scoped nat_policy_match nat_policy_validate_groups nat_policy_validate add_policy_member')}
static json_object *read_nat_policies(struct api_error *e) {
    WG_NO_EFFECT();
    json_object *doc = json_tokener_parse(policy_text ? policy_text : "{\"groups\":[],\"rules\":[]}");
    if (doc && nat_policy_validate(doc, NULL, e)) return doc;
    json_object_put(doc); fail(e, 500, "nat_policy_invalid_file", "fixture"); return NULL;
}
${load('upnp.inc').match(/^#define UPNP_(?:HTTP_PORT|FIRST_DYNAMIC_PORT|MAX_RANGES|CONFIG|LEASE|GRANTS|CONFIG_CAPACITY) .+$/gm).join('\n')}
${load('upnp.inc').match(/^struct upnp_range .+$/m)[0]}
${definitions('upnp.inc', 'upnp_port_range upnp_ranges_cover upnp_ports_excluded upnp_port_excluded upnp_native_ports_excluded')}
static bool upnp_installed(void) { WG_NO_EFFECT(); return upnp_text != NULL; }
static json_object *upnp_read_settings(struct uci_context *ctx, struct api_error *e) {
    WG_NO_EFFECT();
    assert(ctx == &context && e && upnp_text); return json_tokener_parse(upnp_text);
}
static int index_of(const char *path) {
    for (int i = 0; i < 4; ++i) if (!strcmp(path, paths[i])) return i;
    assert(!strcmp(path, "/etc/r3g-ui/vpn-ikev2-server.json") || !strcmp(path, "/etc/r3g-ui/vpn-ikev2-client.json") ||
           !strcmp(path, "/etc/r3g-ui/vpn-ipsec-server.json") || !strcmp(path, "/etc/r3g-ui/vpn-ipsec-client.json") ||
           !strcmp(path, "/etc/r3g-ui/vpn-frp-server.json") || !strcmp(path, "/etc/r3g-ui/vpn-wireguard-server.json") ||
           !strcmp(path, "/etc/r3g-ui/vpn-wireguard-client.json") ||
           !strcmp(path, "/etc/r3g-ui/vpn-pptp-server.json") || !strcmp(path, "/etc/r3g-ui/vpn-l2tp-server.json"));
    return -1;
}
static bool safe_fixed_directory(const char *path) { WG_NO_EFFECT(); return !strcmp(path, "/etc/r3g-ui"); }
static bool private_directory(const char *path, const char *parent) { return safe_fixed_directory(path) && !strcmp(parent, "/etc"); }
static bool sync_directory(const char *path) { return safe_fixed_directory(path); }
static bool runtime_directory(void) { WG_NO_EFFECT(); return true; }
static bool ntp_fixed_executable(const char *path) {
    WG_NO_EFFECT();
    if (!strcmp(path, "/etc/init.d/r3g-vpn")) return true;
    if (!strcmp(path, "/usr/bin/wg") || !strcmp(path, "/usr/bin/jsonfilter")) {
        assert(!strcmp(proto, "wireguard")); return !missing_wg;
    }
    assert(!strcmp(path, helper)); return !missing_helper;
}
struct fixture_stat { unsigned st_uid, st_nlink, st_mode; };
static int fixture_lstat(const char *path, struct fixture_stat *st) {
    WG_NO_EFFECT();
    int index = index_of(path);
    if (index < 0 || !*saved[index]) { errno = ENOENT; return -1; }
    *st = (struct fixture_stat){0, 1, bad_file ? 0644 : 0600}; return 0;
}
static bool unlink_known(const char *path) {
    WG_NO_EFFECT();
    if (!strcmp(path, R3G_RUNTIME "/vpn.candidate.json")) *candidate_text = 0;
    else *saved[index_of(path)] = 0;
    return true;
}
#define stat fixture_stat
#define lstat fixture_lstat
#define geteuid() 0
#define S_ISREG(mode) ((mode) == 0600 || (mode) == 0644)
#include "vpn.inc"
/* Exercise the real preflight with memory fixtures at both UCI boundaries. */
${load('config.c').match(/^#define MAX_NAT_RULES .+$/m)[0]}
struct changes { struct uci_package *packages[1]; size_t count; char lan_ip[16]; };
static json_object *get_nat(struct uci_context *ctx, struct api_error *e) {
    WG_NO_EFFECT();
    assert(ctx == &context && e);
    json_object *doc = json_tokener_parse("{\"wan2_available\":true,\"dmz\":{\"enabled\":false,\"host\":\"\"},\"dmz_wan2\":{\"enabled\":false,\"host\":\"\"}}");
    bool enabled;
    if (firewall_config.sections == &mapping.el && nat_managed_dmz(ctx, &mapping)) {
        assert(nat_bool_option(ctx, &mapping, "enabled", true, &enabled));
        json_object *dmz = jget(doc, mapping.inlet && !strcmp(mapping.inlet, "wan2") ? "dmz_wan2" : "dmz");
        add_bool(dmz, "enabled", enabled);
        add_string(dmz, "host", mapping.dest);
    }
    return doc;
}
#define nat_new_section(...) (WG_NO_EFFECT(), ++nat_writes, &fresh)
#define nat_set_redirect(...) (WG_NO_EFFECT(), ++nat_writes, true)
#define delete_section(...) (WG_NO_EFFECT(), ++nat_writes, true)
#define set_option(...) (WG_NO_EFFECT(), ++nat_writes, true)
#define delete_option(...) (WG_NO_EFFECT(), ++nat_writes, true)
#define nat_apply_dmz(...) (WG_NO_EFFECT(), ++nat_writes, true)
static bool upnp_check_nat_rules(const struct nat_rule_spec *specs, size_t count, struct api_error *e);
${definitions('config.c', 'prepare_nat')}
#undef delete_option
#undef set_option
static bool nat_policy_supported(void) { return true; }
${definitions('upnp.inc', 'upnp_check_refs upnp_has_group_refs upnp_groups_valid')}
static bool cl_keep_refs(const char *k, json_object *g, bool *r, struct api_error *e) {
    assert(!strcmp(k, "ipv4") && g && !r && e); return true;
}
static json_object *apply_nat_policies(json_object *policy, bool firewall, struct api_error *e) {
    WG_NO_EFFECT();
    assert(policy && firewall && e); policy_writes++; return json_tokener_parse("{\"applied\":true}");
}
${definitions('config.c', 'set_nat_policies')}
static bool upnp_validate(json_object *body, bool stored, struct api_error *e) {
    assert(body && !stored && e);
    json_object *rows = jget(body, "policies");
    assert(rows);
    for (size_t i = 0; i < json_object_array_length(rows); i++) {
        json_object *addresses = jget(json_object_array_get_idx(rows, i), "addresses");
        if (addresses && json_object_array_length(addresses) > 1) return invalid(e, "fixture: legacy addresses");
    }
    return true;
}
static bool upnp_check_time_refs(json_object *p, struct api_error *e) { assert(e); (void)p; return true; }
${definitions('upnp.inc', 'upnp_timed_policies')}
static void upnp_default_lan_range(json_object *body) {
    add_string(body, "allowed_start", "192.168.1.2"); add_string(body, "allowed_end", "192.168.1.254");
}
static bool upnp_lan_bounds(const char *first, const char *last, const char *ip, const char *mask,
                            struct upnp_range bounds[2], size_t *count, struct api_error *e) {
    assert(*first && *last && *ip && *mask && bounds && count && e); *count = 1; return true;
}
static FILE *fixture_memstream(char **data, size_t *len) {
    WG_NO_EFFECT();
    *len = 1; *data = malloc(2); assert(*data); strcpy(*data, "x"); return stdout;
}
static bool upnp_build_config(FILE *f, json_object *body, json_object *groups, struct upnp_range bounds[2],
                              size_t count, const char *ip, const char *mask, uint32_t timed, struct api_error *e) {
    WG_NO_EFFECT();
    assert(f == stdout && body && bounds && !timed && e);
    assert(groups || !jbool(body, "enabled", false));
    assert(count == (size_t)jbool(body, "enabled", false) && (count ? ip && mask : !ip && !mask));
    return true;
}
static const char *upnp_last_op = "";
static bool upnp_running;
static int upnp_service(const char *op) {
    WG_NO_EFFECT();
    if (!strcmp(op, "running")) return upnp_running ? 0 : 1;
    upnp_operations++;
    upnp_last_op = op;
    if (!strcmp(op, "start")) upnp_running = true;
    if (!strcmp(op, "stop")) upnp_running = false;
    return 0;
}
static bool path_exists(const char *path) { WG_NO_EFFECT(); assert(!strcmp(path, UPNP_GRANTS)); return false; }
static unsigned orphan_flushes;
static bool upnp_clear_orphans(void) { WG_NO_EFFECT(); assert(!upnp_running); orphan_flushes++; return true; }
static int fixture_unlink(const char *path) { WG_NO_EFFECT(); assert(!strcmp(path, UPNP_LEASE)); return 0; }
#define open_memstream fixture_memstream
#define fclose(f) ((f) == stdout ? 0 : 1)
#define unlink fixture_unlink
${definitions('upnp.inc', 'upnp_nat_port_conflict upnp_check_nat_rules upnp_check_saved_nat upnp_stop_only set_upnp')}
#undef unlink
#undef fclose
#undef open_memstream
static void check_save_result(json_object *out, const struct api_error *e, int status, const char *code) {
    if (e->status != status || strcmp(code, e->code)) fprintf(stderr, "Expected %s, got %s: %s\n", code, e->code, e->message);
    assert((out != NULL) == !status && e->status == status && !strcmp(code, e->code));
    assert(status ? *e->message != 0 : jbool(out, "applied", false));
    json_object_put(out);
}
static void policy_submit(const char *text, int status, const char *code) {
    struct api_error err = {0};
    json_object *body = json_tokener_parse(text);
    assert(body); policy_checks++; policy_writes = 0;
    check_save_result(set_nat_policies(&context, body, &err), &err, status, code);
    assert(policy_writes == !status); json_object_put(body);
}
static void upnp_submit(const char *text, int status, const char *code) {
    struct api_error err = {0};
    json_object *body = json_tokener_parse(text);
    assert(body); upnp_checks++; upnp_writes = upnp_operations = 0; upnp_last_op = "";
    bool running = upnp_running;
    json_object *baseline = upnp_read_settings(&context, &err);
    bool was_enabled = jbool(baseline, "enabled", false);
    json_object_put(baseline); orphan_flushes = 0;
    check_save_result(set_upnp(&context, body, &err), &err, status, code);
    assert(orphan_flushes == (!status && was_enabled));
    assert(upnp_writes == !status && upnp_operations == (!status ? (int)running + (jbool(body, "enabled", false) ? 2 : 0) : 0));
    json_object_put(body);
}
static void mappings(const char *text, int status, const char *code) {
    struct changes ch = {0};
    struct api_error err = {0};
    json_object *body = parse_json_request(text, strlen(text));
    assert(body); nat_writes = 0; nat_checks++;
    bool ok = prepare_nat(&context, body, &ch, &err);
    if (err.status != status || strcmp(code, err.code)) fprintf(stderr, "NAT case %d: expected %s got %s\n", nat_checks, code, err.code);
    assert(ok == !status && err.status == status && !strcmp(code, err.code));
    assert(ch.count == (size_t)ok && (!status || !nat_writes));
    json_object_put(body);
}
bool read_text(const char *path, char *out, size_t size) {
    WG_NO_EFFECT();
    const char *text = saved[index_of(path)]; assert(strlen(text) < size); strcpy(out, text); return true;
}
bool write_atomic(const char *path, const char *data, size_t size, unsigned mode) {
    WG_NO_EFFECT();
    assert(mode == 0600 && size == strlen(data) && size <= R3G_MAX_BODY);
    if (!strcmp(path, UPNP_CONFIG)) { upnp_writes++; return true; }
    if (!strcmp(path, R3G_RUNTIME "/vpn.candidate.json")) {
        assert(!*candidate_text && !writes && !checks); strcpy(candidate_text, data); return !fail_stage;
    }
    assert(index_of(path) == expected_role && !*candidate_text);
    if (++writes == 2 && fail_restore) return false;
    strcpy(saved[expected_role], data);
    return !(writes == 1 && fail_write);
}
json_object *ubus_call(const char *object, const char *method) {
    WG_NO_EFFECT();
    assert(!strcmp(method, "status"));
    if (!strcmp(object, "network.interface.r3g_lan2")) return NULL;
    assert(!strcmp(object, "network.interface.lan"));
    return json_tokener_parse(${literal({ up: true, 'ipv4-address': [{ address: '192.168.1.1', mask: 24 }] })});
}
int run_command(const char *const argv[], char *out, size_t capacity, unsigned timeout) {
    WG_NO_EFFECT();
    assert(timeout > 0);
    for (int i = 0; argv[i]; i++) assert(!strstr(argv[i], "${secret}") && !strstr(argv[i], "${wg.secret}"));
    if (!strcmp(argv[0], "/bin/ubus")) {
        assert(!strcmp(argv[3], "call") && !strcmp(argv[4], "service") && !strcmp(argv[5], "list"));
        assert(!strcmp(argv[6], "{\"name\":\"r3g-vpn\"}") && !argv[7]);
        assert(out && capacity > strlen(service_json)); strcpy(out, service_json); return status_error;
    }
    if (!strcmp(argv[0], "/bin/sh")) {
        assert(!strcmp(proto, "wireguard") && !missing_wg && !checks && !writes && !wg_calls);
        assert(!strcmp(argv[1], "-c") && !argv[3]);
        assert(!strcmp(argv[2], "/usr/bin/jsonfilter -i " R3G_RUNTIME "/vpn.candidate.json -e '@.secret' | /usr/bin/wg pubkey"));
        assert(strstr(candidate_text, "${wg.secret}") && out && capacity >= 46);
        strcpy(out, own_public_key ? "${wg.peer_key}\n" : "${key(0x87)}\n");
        wg_calls++; return wg_error;
    }
    assert(!out && !capacity);
    if (!strcmp(argv[0], helper)) {
        assert(!missing_helper && !strcmp(argv[1], expected_role ? "client" : "server"));
        assert(!strcmp(argv[2], "check") && !strcmp(argv[3], R3G_RUNTIME "/vpn.candidate.json") && !argv[4]);
        assert(!checks && !writes && !reloads && *candidate_text && !strcmp(before[expected_role], saved[expected_role]));
        json_object *candidate = parse_json_request(candidate_text, strlen(candidate_text));
        assert(jbool(candidate, "enabled", false) && !has_key(candidate, "role") && *jstr(candidate, "secret"));
        if (!strcmp(proto, "wireguard")) assert(wg_calls == 1 && !strcmp(jstr(candidate, "peer_key"), "${wg.peer_key}"));
        json_object_put(candidate); checks++; return reject_check;
    }
    assert(!strcmp(argv[0], "/etc/init.d/r3g-vpn") && !strcmp(argv[1], "reload") && !strcmp(argv[2], proto) && !argv[3]);
    assert(!*candidate_text && reloads < 2);
    if (reloads) assert(!strcmp(before[expected_role], saved[expected_role]));
    return ++reloads <= fail_reload;
}
static void inspect(int role, bool enabled, bool present, bool allow_wan) {
    struct api_error err = {0};
    json_object *out = get_vpn(test_action, &err), *row = jget(out, role ? "client" : "server");
    assert(out && row && !err.status && !strstr(json_object_to_json_string(out), "${secret}"));
    assert(!strstr(json_object_to_json_string(out), "${wg.secret}"));
    assert(!has_key(row, "secret") && jbool(row, "has_secret", !present) == present);
    assert(jbool(row, "enabled", !enabled) == enabled && jbool(row, "running", false) == (role == 0 && !status_error));
    assert(jbool(out, "available", false) == (!missing_helper && !missing_wg && !status_error));
    assert(!!*jstr(out, "reason") == !!(missing_helper || missing_wg || status_error));
    if (role) assert(!has_key(row, "allow_wan"));
    else assert(jbool(row, "allow_wan", !allow_wan) == allow_wan);
    if (!present && !strcmp(proto, "frp")) {
        assert(json_object_get_int(jget(row, "port")) == 7000 && json_object_get_int(jget(row, "remote_port")) == 6000);
        if (role) assert(json_object_get_int(jget(row, "local_port")) == 80 && !*jstr(row, "host"));
    }
    if (!strcmp(proto, "wireguard")) {
        assert(json_object_get_int(jget(row, "port")) == (present && role ? 65535 : 51820));
        assert(!strcmp(jstr(row, "peer_key"), present ? "${wg.peer_key}" : ""));
    }
    if (!strcmp(proto, "ipsec")) {
        assert(has_key(row, "remote_subnet") == !!role && has_key(row, "local_subnet") == !role);
        assert(has_key(row, "peer_ip") == !role && has_key(row, "host") == !!role);
    }
    if (present) {
        json_object *file = parse_json_request(saved[role], strlen(saved[role]));
        assert(!has_key(file, "role") && !has_key(file, "running") && !has_key(file, "has_secret"));
        assert(!strcmp(jstr(file, "secret"), !strcmp(proto, "wireguard") ? "${wg.secret}" : "${secret}")); json_object_put(file);
    }
    json_object_put(out);
}
static void inspect_inlet(bool available, const char *inlet) {
    struct api_error err = {0};
    json_object *out = get_vpn(test_action, &err);
    assert(out && !err.status && jbool(out, "wan2_available", !available) == available);
    if (strcmp(jstr(jget(out, "server"), "inlet"), inlet))
        fprintf(stderr, "%s: expected inlet %s, got %s\n", proto, inlet, jstr(jget(out, "server"), "inlet"));
    assert(!strcmp(jstr(jget(out, "server"), "inlet"), inlet) && !has_key(jget(out, "client"), "inlet"));
    json_object_put(out);
}
static void begin_protocol(const char *name) {
    proto = name; memset(saved, 0, sizeof(saved)); memset(paths, 0, sizeof(paths));
    snprintf(test_action, sizeof(test_action), "vpn.%s", name);
    snprintf(helper, sizeof(helper), "/usr/libexec/r3g-vpn/%s", name);
    snprintf(paths[0], sizeof(paths[0]), "/etc/r3g-ui/vpn-%s-server.json", name);
    snprintf(paths[1], sizeof(paths[1]), "/etc/r3g-ui/vpn-%s-client.json", name);
    if (!strcmp(name, "ikev2") || !strcmp(name, "ipsec")) {
        const char *shared = !strcmp(name, "ikev2") ? "ipsec" : "ikev2";
        snprintf(paths[2], sizeof(paths[2]), "/etc/r3g-ui/vpn-%s-server.json", shared);
        snprintf(paths[3], sizeof(paths[3]), "/etc/r3g-ui/vpn-%s-client.json", shared);
    }
    snprintf(service_json, sizeof(service_json), "{\"r3g-vpn\":{\"instances\":{\"%s-server\":{\"running\":true},\"%s-client\":{\"running\":false}}}}", name, name);
    inspect(0, false, false, true); inspect(1, false, false, false);
}
static void submit(const char *text, int status, const char *code) {
    struct api_error err = {0};
    json_object *body = parse_json_request(text, strlen(text));
    assert(body && !*candidate_text); expected_role = !strcmp(jstr(body, "role"), "client");
    checks = writes = reloads = wg_calls = 0; memcpy(before, saved, sizeof(saved)); submissions++;
    json_object *out = set_vpn(test_action, body, &err);
    if (err.status != status || strcmp(code, err.code)) fprintf(stderr, "Case %d (%s): expected %s got %s\n", submissions, proto, code, err.code);
    assert(!*candidate_text && status == err.status && !strcmp(code, err.code) && !strstr(err.message, "${secret}"));
    assert(!strstr(err.message, "${wg.secret}") && !strcmp(saved[2], before[2]) && !strcmp(saved[3], before[3]));
    assert(!strcmp(saved[!expected_role], before[!expected_role]));
    if (!status) {
        assert(jbool(out, "applied", false) && json_object_object_length(out) == 1 && reloads == 1);
        assert(checks == (int)jbool(body, "enabled", false));
        assert(wg_calls == (!strcmp(proto, "wireguard") && checks));
        if (json_object_object_length(body) == 2 && *before[expected_role]) {
            json_object *old = parse_json_request(before[expected_role], strlen(before[expected_role]));
            json_object *current = parse_json_request(saved[expected_role], strlen(saved[expected_role]));
            assert(old && current);
            add_bool(old, "enabled", jbool(body, "enabled", false));
            if (!expected_role && jbool(body, "enabled", false)) add_bool(old, "allow_wan", true);
            assert(json_object_equal(old, current));
            json_object_put(old); json_object_put(current);
        }
    } else {
        assert(!out);
        if (status < 500) assert(!writes && !reloads && checks == reject_check);
        if (!fail_restore) assert(!strcmp(before[expected_role], saved[expected_role]));
    }
    json_object_put(out); json_object_put(body);
}

// WG refusal is not a generic submit/inspect exception. Snapshot every profile
// byte and candidate byte, and fail immediately on any external boundary call.
static void wg_unavailable(const char *text) {
    struct api_error err = {0};
    char old_saved[sizeof(saved)], old_candidate[sizeof(candidate_text)];
    memcpy(old_saved, saved, sizeof(saved)); memcpy(old_candidate, candidate_text, sizeof(candidate_text));
    int old_checks = checks, old_writes = writes, old_reloads = reloads, old_wg_calls = wg_calls;
    int old_nat = nat_writes, old_policy = policy_writes, old_upnp = upnp_writes, old_operations = upnp_operations;
    json_object *body = text ? parse_json_request(text, strlen(text)) : NULL;
    assert(!text || body);
    wg_refusal_active = true;
    json_object *out = text ? set_vpn("vpn.wireguard", body, &err) : get_vpn("vpn.wireguard", &err);
    wg_refusal_active = false;
    assert(!out && err.status == 501 && !strcmp(err.code, "UNSUPPORTED"));
    assert(!strcmp(err.message, "WireGuard is temporarily unavailable in this build."));
    assert(!memcmp(old_saved, saved, sizeof(saved)) && !memcmp(old_candidate, candidate_text, sizeof(candidate_text)));
    assert(checks == old_checks && writes == old_writes && reloads == old_reloads && wg_calls == old_wg_calls);
    assert(nat_writes == old_nat && policy_writes == old_policy && upnp_writes == old_upnp && upnp_operations == old_operations);
    json_object_put(body);
}
static void begin_disabled_wg(void) {
    proto = "wireguard"; memset(saved, 0, sizeof(saved)); memset(paths, 0, sizeof(paths));
    strcpy(test_action, "vpn.wireguard"); strcpy(helper, "/usr/libexec/r3g-vpn/wireguard");
    strcpy(paths[0], "/etc/r3g-ui/vpn-wireguard-server.json");
    strcpy(paths[1], "/etc/r3g-ui/vpn-wireguard-client.json");
    snprintf(service_json, sizeof(service_json), "{\"r3g-vpn\":{\"instances\":{\"wireguard-server\":{\"running\":true},\"wireguard-client\":{\"running\":false}}}}");
}
static void wg_seed_legacy_state(bool enabled) {
    json_object *profile = parse_json_request(saved[0], strlen(saved[0]));
    assert(profile); add_bool(profile, "enabled", enabled);
    snprintf(saved[0], sizeof(saved[0]), "%s", json_object_to_json_string_ext(profile, JSON_C_TO_STRING_PLAIN));
    json_object_put(profile);
}
static void wg_unavailable_cases(const char *text) {
    char old_saved[sizeof(saved)], old_candidate[sizeof(candidate_text)];
    memcpy(old_saved, saved, sizeof(saved)); memcpy(old_candidate, candidate_text, sizeof(candidate_text));
    for (unsigned state = 0; state < 3; state++) {
        memset(saved, 0, sizeof(saved)); memset(candidate_text, 0, sizeof(candidate_text));
        if (state == 1) {
            strcpy(saved[0], ${literal({ ...pairs.wireguard[0], role: undefined })});
            strcpy(saved[1], ${literal({ ...pairs.wireguard[1], role: undefined })});
        }
        if (state == 2) {
            strcpy(saved[0], "{bad"); strcpy(saved[1], "{bad");
            strcpy(saved[2], "unrelated-profile-must-not-be-read");
            strcpy(candidate_text, "existing-candidate-must-not-be-touched");
        }
        wg_unavailable(text);
    }
    memcpy(saved, old_saved, sizeof(saved)); memcpy(candidate_text, old_candidate, sizeof(candidate_text));
}
int main(void) {
    ${scenarios()}
    ${charonScenarios()}
    ${inletScenarios()}
    wan2_marker = "1";
    ${portScenarios()}
    ${ingressScenarios()}
    ${staticUpnpScenarios()}
    wan2_marker = NULL;
    ${wgUnavailableMaterial(String.raw`begin_protocol("wireguard");
    const char *wireguard = ${literal(pairs.wireguard[0])};
    wg_error = 1; submit(wireguard, 409, "vpn_check_failed"); assert(wg_calls == 1); wg_error = 0;
    own_public_key = 1; submit(wireguard, 409, "vpn_check_failed"); assert(wg_calls == 1); own_public_key = 0;
    submit(wireguard, 0, "");
    missing_wg = 1; inspect(0, true, true, true);
    submit(${literal({ role: 'server', enabled: false })}, 0, "");
    submit(wireguard, 409, "vpn_unavailable"); assert(!wg_calls); missing_wg = 0;
    fail_reload = 1; submit(wireguard, 500, "vpn_reload_rolled_back"); assert(reloads == 2); fail_reload = 0;
    inspect(0, false, true, true);`)}
    begin_protocol("frp");
    status_error = 1; inspect(0, false, false, true); status_error = 0;
    struct api_error err = {0};
    assert(!get_vpn("vpn.unknown", &err) && err.status == 404);
    const char *valid = ${literal(pairs.frp[0])};
    json_object *nul = json_tokener_parse(valid);
    json_object_object_add(nul, "secret", json_object_new_string_len("${secret}\0bad", 20));
    assert(!set_vpn(test_action, nul, &err) && err.status == 400); json_object_put(nul);
    submit(${literal({ role: 'client', enabled: false })}, 0, ""); assert(!writes);
    fail_stage = 1; submit(valid, 500, "vpn_stage_failed"); assert(!writes && !checks); fail_stage = 0;
    reject_check = 1; submit(valid, 409, "vpn_check_failed"); reject_check = 0;
    fail_reload = 1; submit(valid, 500, "vpn_reload_rolled_back"); assert(!*saved[0] && reloads == 2); fail_reload = 0;
    submit(valid, 0, "");
    submit(${literal({ ...pairs.frp[0], secret: '' })}, 400, "invalid_config");
    const char *change = ${literal({ ...pairs.frp[0], port: 65535, remote_port: 1024, secret: 'x'.repeat(96) })};
    fail_write = 1; submit(change, 500, "vpn_commit_rolled_back"); assert(writes == 2 && !reloads); fail_write = 0;
    fail_reload = 1; submit(change, 500, "vpn_reload_rolled_back"); assert(writes == 2 && reloads == 2);
    fail_reload = 2; submit(change, 500, "vpn_restore_reload_failed"); assert(reloads == 2);
    fail_restore = 1; submit(change, 500, "vpn_rollback_failed"); assert(reloads == 1); fail_restore = fail_reload = 0;
    bad_file = 1; submit(valid, 500, "vpn_invalid_file"); assert(!writes && !checks); bad_file = 0;
    strcpy(saved[0], "{\"secret\":\"${secret}\",\"enabled\":true,\"port\":7000,\"remote_port\":6000,\"extra\":1}");
    assert(!get_vpn(test_action, &err) && !strcmp(err.code, "vpn_invalid_file"));
    submit(valid, 500, "vpn_invalid_file");
    printf("%d profile submissions, %d NAT preflights, %d NAT policy and %d UPnP submissions",
           submissions, nat_checks, policy_checks, upnp_checks); return 0;
}`;
  const cwd = fs.mkdtempSync(path.join(win ? path.dirname(tools) : os.tmpdir(), 'r3g-vpn-'));
  const file = path.join(cwd, 'unit.c'), exe = path.join(cwd, win ? 'unit.exe' : 'unit');
  const run = (cmd, args) => {
    const result = spawnSync(cmd, args, { cwd, encoding: 'utf8', timeout: 90000, windowsHide: true });
    assert.ifError(result.error);
    assert.equal(result.status, 0, `${cmd}: ${result.stdout}\n${result.stderr}`);
    return result.stdout;
  };
  try {
    fs.writeFileSync(file, harness);
    const flags = ['-std=c99', '-Wall', '-Wextra', '-Werror', '-Wshadow', '-I', src, file,
      path.join(src, 'request.c'), path.join(src, 'json_util.c'), '-o', exe];
    if (win) run(compiler, ['cc', '-target', 'x86_64-windows-gnu', ...flags, '-I', path.join(prefix, 'include'), lib, '-lws2_32']);
    else run(compiler, [...flags, ...pkg.stdout.trim().split(/\s+/)]);
    t.diagnostic(run(exe, []));
  } finally {
    for (const output of [file, exe, path.join(cwd, 'unit.pdb')]) if (fs.existsSync(output)) fs.unlinkSync(output);
    if (!fs.readdirSync(cwd).length) fs.rmdirSync(cwd);
  }
});
