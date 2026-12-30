// SPDX-License-Identifier: GPL-2.0-only
// Isolated C units with the pinned real libuci import/export/list code and
// real json-c. All packages arrive on stdin; filesystem/service hooks are
// trapped or explicit fixtures. Never build or execute the production CGI.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const src = path.join(root, 'package/r3g-ui/src');
const win = process.platform === 'win32';
const tools = path.join(process.env.LOCALAPPDATA || '', 'Temp/opencode/r3g-tools');
const stage = path.join(root, 'build/host-tests/stage');
const uci = win ? path.join(tools, 'uci-66127cd76c5d0bd46d5a90302cc6110f53a4e2f8') : path.join(stage, 'include');
const compiler = win ? path.join(tools, 'zig-x86_64-windows-0.14.1/zig.exe') : process.env.CC || 'cc';
const load = file => fs.readFileSync(file, 'utf8').replaceAll('\r\n', '\n');
const config = load(path.join(src, 'config.c'));
const apply = load(path.join(src, 'multiwan_apply.inc'));

function definition(name, source = config) {
  const match = source.match(new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{[\\s\\S]*?^\\}`, 'm'));
  assert(match, `Missing ${name}`);
  return match[0];
}

function windowsUci() {
  function part(file, begin, end) {
    const text = load(path.join(uci, file));
    const start = text.indexOf(begin), stop = text.indexOf(end, start);
    assert(start >= 0 && stop > start, file);
    return text.slice(start, stop);
  }
  return `
    #define _GNU_SOURCE
    #include <errno.h>
    #include <stdlib.h>
    #include <string.h>
    #include <ctype.h>
    #include <uci.h>
    #include <uci_internal.h>
    struct uci_backend uci_file_backend;
    int uci_parse_ptr(struct uci_context *ctx, struct uci_ptr *ptr, char *str) {
        (void)ctx; (void)ptr; (void)str; abort();
    }
    ${part('libuci.c', 'static const char *uci_errstr', 'int uci_list_configs')}
    ${definition('uci_load', load(path.join(uci, 'libuci.c')))}
    ${part('util.c', '__private void *uci_malloc', 'int uci_parse_ptr')}
    ${definition('uci_parse_error', load(path.join(uci, 'util.c')))}
    ${part('delta.c', '/* record a change', 'static void uci_delta_save')}
    ${definition('uci_add_delta_path', load(path.join(uci, 'delta.c')))}
    ${part('file.c', '#define LINEBUF', 'static char *uci_config_path')}
  `;
}

function compile(dir) {
  const exe = path.join(dir, win ? 'peerdns.exe' : 'peerdns');
  const code = `
    #include "r3g.h"
    #undef NDEBUG
    #include <assert.h>
    #include <arpa/inet.h>
    #include <ctype.h>
    #include <limits.h>
    #include <stdlib.h>
    #include <string.h>
    #include <time.h>
    #include <uci.h>
    struct changes { struct uci_package *packages[4]; size_t count; };
    ${['fail', 'invalid', 'object_keys', 'string_value', 'string_field', 'int_field', 'option',
      'option_bool', 'decimal', 'option_integer', 'named_section', 'option_ptr', 'set_option',
      'delete_option', 'add_list', 'delete_section', 'replace_list', 'ipv4_number', 'ipv4_unicast',
      'ipv6_unicast', 'host_ip_valid', 'ipv4_subnets_overlap', 'lan_address', 'route_mask_valid',
      'firewall_mac_zone_options_safe'].map(name => definition(name)).join('\n')}
    static struct uci_context *fixture_ctx;
    static const char *wan2_port(struct uci_context *ctx, struct uci_package *network);
    static struct uci_package *load_optional_package(struct uci_context *ctx, const char *name) {
        /* The readback function allocates a fresh context. Its persisted
         * package lookup is the already-imported fixture, never /etc. */
        if (ctx != fixture_ctx) ctx = fixture_ctx;
        return uci_lookup_package(ctx, name); /* no filesystem fallback */
    }
    static struct uci_package *load_package(struct uci_context *ctx, const char *name, struct api_error *e) {
        struct uci_package *p = load_optional_package(ctx, name);
        if (!p) fail(e, 500, "fixture_missing", "Missing fixture package.");
        return p;
    }
    static bool path_exists(const char *name) { (void)name; abort(); }
    static bool ntp_fixed_executable(const char *name) {
        assert(strstr(name, "mwan3") || !strcmp(name, "/bin/ping")); return true;
    }
    static bool regular_config(const char *name) {
        assert(strstr(name, "/lib/mwan3/") == name || !strcmp(name, "/var/run/mwan3/active"));
        return strcmp(name, "/var/run/mwan3/active") != 0;
    }
    bool read_text(const char *name, char *out, size_t size) {
        (void)name; (void)out; (void)size; abort();
    }
    int run_command(const char *const argv[], char *out, size_t size, unsigned timeout) {
        assert(!strcmp(argv[0], "/sbin/swconfig") && !strcmp(argv[1], "dev") &&
               !strcmp(argv[2], "switch0") && !strcmp(argv[5], "get") && !argv[7] && timeout == 2);
        const char *port = wan2_port(fixture_ctx, uci_lookup_package(fixture_ctx, "network"));
        const char *value;
        if (!strcmp(argv[3], "vlan")) {
            assert(!strcmp(argv[6], "ports"));
            if (!strcmp(argv[4], "1")) value = !*port ? "3 2 6t" : !strcmp(port, "lan1") ? "2 6t" : "3 6t";
            else if (!strcmp(argv[4], "2")) value = "1 6t";
            else { assert(!strcmp(argv[4], "3")); value = !*port ? "" : !strcmp(port, "lan1") ? "3 6t" : "2 6t"; }
        } else {
            assert(!strcmp(argv[3], "port") && !strcmp(argv[6], "pvid"));
            if (!strcmp(argv[4], "1")) value = "2";
            else if (!strcmp(argv[4], "2")) value = !strcmp(port, "lan2") ? "3" : "1";
            else { assert(!strcmp(argv[4], "3")); value = !strcmp(port, "lan1") ? "3" : "1"; }
        }
        assert(strlen(value) < size); strcpy(out, value); return 0;
    }
    json_object *ubus_call(const char *object, const char *method) {
        assert(!strcmp(object, "network.interface") && !strcmp(method, "dump"));
        return json_tokener_parse(${JSON.stringify(JSON.stringify({ interface: [
          { interface: 'lan', up: true, l3_device: 'br-lan', 'ipv4-address': [{ address: '192.168.8.1', mask: 24 }] },
          { interface: 'wan', up: false }, { interface: 'wan2', up: false }
        ] }))});
    }
    #ifndef CLOCK_BOOTTIME
    #define CLOCK_BOOTTIME 7
    #endif
    static int fixture_clock(int id, struct timespec *now) {
        (void)id; (void)now; abort();
    }
    #define clock_gettime fixture_clock
    #include "wan2_switch.inc"
    #include "multiwan.inc"
    #undef clock_gettime
    ${['mw_ports_match', 'mw_pvid_match', 'mw_readback'].map(name => definition(name, apply)).join('\n')}
    int main(int argc, char **argv) {
        (void)w2_ipv6_prepare;
        struct uci_context *ctx = uci_alloc_context();
        struct api_error error = {0}, ignored = {0};
        struct changes ch = {0};
        assert(ctx && uci_import(ctx, stdin, NULL, NULL, false) == UCI_OK);
        fixture_ctx = ctx;
        if (argc == 2) {
            json_object *body = parse_json_request(argv[1], strlen(argv[1]));
            assert(body);
            bool ok = prepare_multiwan(ctx, body, &ch, &error);
            assert(ok == !error.status);
            json_object_put(body);
        }
        struct uci_package *network = uci_lookup_package(ctx, "network");
        json_object *out = json_object_new_object();
        add_int(out, "status", error.status);
        add_string(out, "code", error.code);
        add_string(out, "message", error.message);
        add_int(out, "packages", ch.count);
        add_string(out, "port", wan2_port(ctx, network));
        add_bool(out, "readback", mw_readback());
        json_object_object_add(out, "config", get_multiwan(ctx, &ignored));
        assert(!ignored.status);
        fprintf(stderr, "%s", json_object_to_json_string_ext(out, JSON_C_TO_STRING_PLAIN));
        json_object_put(out);
        assert(uci_export(ctx, stdout, NULL, true) == UCI_OK);
        uci_free_context(ctx);
        return 0;
    }
  `;
  fs.writeFileSync(path.join(dir, 'peerdns.c'), code);
  if (win) fs.writeFileSync(path.join(dir, 'uci-memory.c'), windowsUci());
  const args = [...(win ? ['cc'] : []), '-std=c99', '-O1', '-Wall', '-Wextra', '-Werror', '-Wshadow',
    '-I', src, '-I', uci, 'peerdns.c', path.join(src, 'validate.c'), path.join(src, 'request.c'),
    path.join(src, 'json_util.c'), '-o', exe,
    ...(win ? ['-I', path.join(tools, 'windows-compat'), '-I', path.join(tools, 'staging-win/include'),
      'uci-memory.c', path.join(tools, 'staging-win/lib/libjson-c.a'), '-lws2_32'] :
      ['-L', path.join(stage, 'lib'), `-Wl,-rpath,${stage}/lib`, '-luci', '-ljson-c'])];
  const compiled = spawnSync(compiler, args, { cwd: dir, encoding: 'utf8', timeout: 120000 });
  assert.ifError(compiled.error);
  assert.equal(compiled.status, 0, compiled.stderr);
  let executions = 0;
  function run(input, request, status = 0, errorCode) {
    executions++;
    const result = spawnSync(exe, request === undefined ? [] : [JSON.stringify(request)],
      { cwd: dir, input, encoding: 'utf8', timeout: 5000 });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    const out = JSON.parse(result.stderr);
    assert.equal(out.status, status, `${JSON.stringify(request)}: ${out.code}: ${out.message}`);
    assert.equal(out.packages, request && !status ? 4 : 0);
    if (errorCode) assert.equal(out.code, errorCode);
    const text = result.stdout.replaceAll('\r\n', '\n');
    return { ...out, text };
  }
  return { run, executions: () => executions };
}

const fixture = `package network
config interface 'lan'
 option device 'br-lan'
 option proto 'static'
 option ipaddr '192.168.8.1'
 option netmask '255.255.255.0'
config device 'bridge'
 option name 'br-lan'
 option type 'bridge'
 list ports 'eth0.1'
config interface 'wan'
 option device 'eth0.2'
 option proto 'dhcp'
 list dns '9.9.9.9'
 option peerdns '1'
config interface 'wan6'
 option device '@wan'
 option proto 'dhcpv6'
config switch 'sw'
 option name 'switch0'
 option reset '1'
 option enable_vlan '1'
config switch_vlan 'v1'
 option device 'switch0'
 option vlan '1'
 option ports '3 2 6t'
config switch_vlan 'v2'
 option device 'switch0'
 option vlan '2'
 option ports '1 6t'
package firewall
config zone 'inside'
 option name 'lan'
 option input 'ACCEPT'
 list network 'lan'
config zone 'outside'
 option name 'wan'
 option input 'DROP'
 option forward 'REJECT'
 option masq '1'
 list network 'wan'
 list network 'wan6'
package dhcp
config dhcp 'lan'
 option interface 'lan'
 option start '100'
package mwan3
config globals 'globals'
 option enabled '0'
 option mmx_mask '0x3F00'
package wireless
config wifi-iface 'ap'
 option network 'lan'
`;
const dhcp = { enabled: true, port: 'lan1', proto: 'dhcp', mode: 'failover', primary: 'wan', weight1: 1, weight2: 1 };
const ppp = { ...dhcp, proto: 'pppoe', username: 'second@isp', password: 'not-a-real-secret' };
const fixed = { ...dhcp, proto: 'static', ipaddr: '10.23.4.2', netmask: '255.255.255.0', gateway: '10.23.4.1' };
const off = { enabled: false };
const servers = ['223.5.5.5', '10.0.0.53', '172.16.0.53', '192.168.0.53'];
const section = (text, id = 'wan2') => text.match(new RegExp(`^config interface '${id}'(?:\\n[\\t ]+[^\\n]*)*`, 'm'))?.[0];
function edit(text, fn) {
  const old = section(text);
  assert(old);
  return text.replace(old, fn(old));
}
function listValues(text, key) {
  return [...(section(text) || '').matchAll(new RegExp(`^\\s*list ${key} '([^']*)'`, 'gm'))].map(match => match[1]);
}

test('WAN2 DNS stays inside the existing whole-network rollback and ownership readback', () => {
  assert.match(definition('snapshot_included'), /!strcmp\(kind, "multiwan"\)[^]*index == 0/);
  assert.match(definition('mw_readback', apply), /wan2_port\(ctx, network\)/);
  assert.match(definition('mw_service_readback', apply), /wan2_port\(ctx, network\)/);
  assert.match(definition('set_multiwan', apply), /prepare_multiwan\(ctx, body, &ch, e\)[^]*mw_backup\(&snap\)[^]*commit_changes\(ctx, &ch, e\)[^]*restore_snapshot\(\)/);
});

test('WAN2 peer DNS: real UCI/json-c request, readback and reversible export units', async t => {
  if (!fs.existsSync(path.join(uci, 'uci.h')) ||
      (win && (!fs.existsSync(compiler) || !fs.existsSync(path.join(tools, 'staging-win/lib/libjson-c.a')))))
    return t.skip('Requires staged real libuci/json-c, or existing Windows Zig, json-c and pinned UCI sources.');
  const dir = fs.mkdtempSync(path.join(win ? path.dirname(tools) : os.tmpdir(), 'r3g-wan2-peerdns-'));
  t.after(() => {
    for (const name of ['peerdns', 'peerdns.exe', 'peerdns.pdb', 'peerdns.c', 'uci-memory.c'])
      fs.rmSync(path.join(dir, name), { force: true });
    fs.rmdirSync(dir);
  });
  const { run, executions } = compile(dir);
  const base = run(fixture).text;
  function check(out, peer, dns = [], native = dns) {
    assert.equal(out.config.available, true, out.config.reason);
    assert.equal(typeof out.config.peerdns, 'boolean');
    assert.equal(out.config.peerdns, peer);
    assert.deepEqual(out.config.dns, dns);
    assert.deepEqual(listValues(out.text, 'r3g_dns'), dns);
    assert.deepEqual(listValues(out.text, 'dns'), native);
    assert.equal(out.port, out.config.enabled ? 'lan1' : '');
    assert.equal(out.readback, true);
    if (out.config.enabled) assert.match(section(out.text), new RegExp(`option peerdns '${peer ? 1 : 0}'`));
    assert.equal(section(out.text, 'wan').replace(/\n[\t ]+option metric '[^']*'/g, ''), section(base, 'wan'));
  }
  function rejected(input, request, status = 400, code = 'invalid_config') {
    const before = run(input);
    const out = run(before.text, request, status, code);
    assert.equal(out.text, before.text, 'Rejected request mutated UCI before preflight completed.');
    return out;
  }

  await t.test('dynamic defaults, explicit boolean types and empty manual DNS rejection', () => {
    check(run(base), true);
    for (const request of [dhcp, ppp]) {
      check(run(base, request), true);
      check(run(base, { ...request, peerdns: true, dns: [] }), true);
      check(run(base, { ...request, peerdns: true, dns: servers }), true, servers);
      rejected(base, { ...request, peerdns: false });
      rejected(base, { ...request, peerdns: false, dns: [] });
      for (const value of [null, 0, 1, '', 'false', 'true', [], {}])
        rejected(base, { ...request, peerdns: value, dns: servers });
    }
    rejected(base, { ...off, peerdns: false });
    rejected(base, { ...off, peerdns: true });
  });

  await t.test('DHCP, PPPoE and static manual DNS reach native netifd lists in order', () => {
    for (const request of [dhcp, ppp, fixed]) {
      const saved = run(base, { ...request, peerdns: false, dns: servers });
      check(saved, false, servers);
      check(run(saved.text), false, servers); // actual export/reimport ownership readback
      check(run(saved.text, { ...request, mode: 'balance', primary: 'wan2' }), false, servers);
      const next = run(saved.text, { ...request, dns: ['8.8.8.8', '1.1.1.1'] });
      check(next, false, ['8.8.8.8', '1.1.1.1']);
      rejected(saved.text, { ...request, dns: [] });
      assert.equal(run(saved.text, off).text, base, 'Detach must restore the original port, WAN1 and policies.');
    }
    const manual = run(base, { ...dhcp, peerdns: false, dns: servers });
    for (const request of [ppp, fixed, dhcp]) check(run(manual.text, request), false, servers);
    const auto = run(manual.text, { ...dhcp, peerdns: true });
    check(auto, true, servers);
    check(run(auto.text, { ...ppp, peerdns: true, dns: servers.slice().reverse() }), true, servers.slice().reverse());
    check(run(auto.text, { ...dhcp, dns: [] }), true);
    // Snapshot bytes re-import with the old DNS method and exact DNS order;
    // this is a serialization unit, not execution of the recovery service.
    check(run(manual.text), false, servers);
  });

  await t.test('static rejects automatic DNS and requires manual DNS on new or edited DNS settings', () => {
    rejected(base, fixed);
    rejected(base, { ...fixed, peerdns: false });
    rejected(base, { ...fixed, peerdns: false, dns: [] });
    rejected(base, { ...fixed, peerdns: true, dns: servers });
    const automatic = run(base, dhcp);
    rejected(automatic.text, { ...fixed, dns: servers }); // omitted means preserve true, not silently force false
    check(run(automatic.text, { ...fixed, peerdns: false, dns: servers }), false, servers);
  });

  await t.test('old 0 metadata-only and empty profiles remain readable, unchanged by policy-only saves and detachable', () => {
    for (const request of [dhcp, ppp, fixed]) {
      const saved = run(base, { ...request, peerdns: false, dns: servers });
      const legacy = edit(saved.text, text => text.replace(/^\s*list dns '[^']*'\n?/gm, ''));
      check(run(legacy), false, servers, []);
      check(run(legacy, { ...request, primary: 'wan2' }), false, servers, []);
      check(run(legacy, { ...request, peerdns: false }), false, servers);
      check(run(legacy, { ...request, dns: ['119.29.29.29'] }), false, ['119.29.29.29']);
      assert.equal(run(legacy, off).text, base);
      const empty = edit(legacy, text => text.replace(/^\s*list r3g_dns '[^']*'\n?/gm, ''));
      check(run(empty), false);
      check(run(empty, { ...request, mode: 'balance', primary: 'wan2' }), false);
      rejected(empty, { ...request, peerdns: false });
      rejected(empty, { ...request, dns: [] });
      assert.equal(run(empty, off).text, base);
      if (request.proto !== 'static') check(run(empty, { ...request, peerdns: true }), true);
    }
  });

  await t.test('older mwan3 rule schemas still require the exact old 0 setting and migrate without changing DNS', () => {
    for (const dns of [[], servers]) {
      let legacy = run(base, { ...dhcp, peerdns: false, dns: servers }).text;
      legacy = edit(legacy, text => {
        text = text.replace(/^[\t ]*list dns '[^']*'\n?/gm, '');
        return dns.length ? text : text.replace(/^[\t ]*list r3g_dns '[^']*'\n?/gm, '');
      });
      legacy = legacy.replace(/^config rule 'r3g_smartdns'(?:\n[\t ]+[^\n]*)*\n?/m, '')
        .replace(/^[\t ]*option r3g_failover_wan2? '[01]'\n?/gm, '');
      check(run(legacy), false, dns, []);
      const migrated = run(legacy, { ...dhcp, mode: 'balance' });
      check(migrated, false, dns, []);
      assert.match(migrated.text, /config rule 'r3g_smartdns'/);
      assert.match(migrated.text, /option r3g_failover_wan '1'/);
      assert.equal(run(legacy, off).text, base);
      const mixed = edit(legacy, text => text.replace("option peerdns '0'", "option peerdns '1'"));
      rejected(mixed, dhcp, 409, 'multiwan_conflict');
      rejected(mixed, off, 409, 'multiwan_conflict');
    }
  });

  await t.test('IPv4 DNS keeps the existing maximum-four, unique, canonical unicast rules', () => {
    const invalid = [null, 0, {}, '1.1.1.1', [null], [1], [{}], [...servers, '1.1.1.1'], ['1.1.1.1', '1.1.1.1'],
      ...['', '1.1.1', '001.1.1.1', '1.1.1.256', '1.1.1.1 ', ' 1.1.1.1', '1.1.1.1/32', '1.1.1.1:53',
        'dns.example', '2001:4860:4860::8888', '127.0.0.53', '0.1.2.3', '169.254.0.53', '100.64.1.53',
        '192.0.0.8', '192.0.2.53', '192.88.99.53', '198.18.0.53', '198.51.100.53', '203.0.113.53',
        '224.0.0.53', '240.0.0.53', '255.255.255.255'].map(value => [value])];
    for (const dns of invalid) rejected(base, { ...dhcp, peerdns: false, dns });
    const current = run(base, { ...ppp, peerdns: false, dns: servers });
    const { password, ...unchangedPassword } = ppp;
    const out = run(current.text, { ...unchangedPassword, peerdns: true });
    check(out, true, servers);
    assert.match(section(out.text), new RegExp(`option password '${password}'`));
    assert.equal('password' in out.config, false);
  });

  await t.test('ownership refuses native-only, mismatched, scalar or malformed DNS without adopting/removing it', () => {
    const saved = run(base, { ...dhcp, peerdns: false, dns: servers });
    const changes = [
      text => text.replace(/^\s*list r3g_dns '[^']*'\n?/gm, ''),
      text => text.replace("list dns '223.5.5.5'", "list dns '8.8.8.8'"),
      text => text.replace(/^([\t ]*)list dns '([^']*)'/gm,
        (_, indent, address) => `${indent}list dns '${servers[(servers.indexOf(address) + 1) % servers.length]}'`),
      text => text.replace(/^\s*list dns '[^']*'\n?/gm, '') + "\n option dns '223.5.5.5'",
      text => text.replace(/^\s*list r3g_dns '[^']*'\n?/gm, '') + "\n option r3g_dns '223.5.5.5'",
      text => text.replace("list dns '223.5.5.5'", "list dns '10.0.0.53'"),
      text => text.replace("list dns '223.5.5.5'", "list dns '127.0.0.53'"),
      text => text.replace("list dns '223.5.5.5'", "list dns '10.0.0.53'\n list dns '223.5.5.5'"),
      text => text.replace("list dns '223.5.5.5'", ''),
      text => text.replace("list dns '223.5.5.5'", "list dns '223.5.5.5'\n list dns '8.8.8.8'"),
      text => text.replace(/option peerdns '0'/, "option peerdns '2'"),
      text => text.replace(/option peerdns '0'/, "list peerdns '0'"),
      text => text.replace(/option peerdns '0'\n?/, ''),
    ];
    for (const change of changes) {
      const foreign = edit(saved.text, change);
      assert.equal(run(foreign).config.available, false, change.toString());
      assert.equal(run(foreign).readback, false, 'Foreign DNS must fail actual ownership readback.');
      rejected(foreign, dhcp, 409, 'multiwan_conflict');
      rejected(foreign, off, 409, 'multiwan_conflict');
    }
    const legacyAutoMismatch = edit(saved.text, text => text.replace(/^\s*list dns '[^']*'\n?/gm, '')
      .replace("option peerdns '0'", "option peerdns '1'"));
    rejected(legacyAutoMismatch, off, 409, 'multiwan_conflict');
    const staticAuto = edit(run(base, { ...fixed, peerdns: false, dns: servers }).text,
      text => text.replace("option peerdns '0'", "option peerdns '1'"));
    rejected(staticAuto, off, 409, 'multiwan_conflict');
  });
  t.diagnostic(`${executions()} isolated real-library executions; no production CGI, target binary or services executed.`);
});
