// SPDX-License-Identifier: GPL-2.0-only
// Source-derived pure UCI/parser and early-admission tests. Never run a CGI.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import vm from 'node:vm';

const root = fileURLToPath(new URL('../', import.meta.url));
const src = path.join(root, 'package/r3g-ui/src');
const win = process.platform === 'win32';
const tools = path.join(process.env.LOCALAPPDATA || '', 'Temp/opencode/r3g-tools');
const stage = path.join(root, 'build/host-tests/stage');
const uci = win ? path.join(tools, 'uci-66127cd76c5d0bd46d5a90302cc6110f53a4e2f8') : path.join(stage, 'include');
const compiler = win ? path.join(tools, 'zig-x86_64-windows-0.14.1/zig.exe') : process.env.CC || 'cc';
const read = file => fs.readFileSync(file, 'utf8').replaceAll('\r\n', '\n');
const config = read(path.join(src, 'config.c'));
const extract = (name, text = config) => {
  const match = text.match(new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{[\\s\\S]*?^\\}`, 'm'));
  assert(match, name); return match[0];
};
function realWindowsImporter() {
  const part = (file, begin, end) => {
    const text = read(path.join(uci, file)), start = text.indexOf(begin), stop = text.indexOf(end, start);
    assert(start >= 0 && stop > start); return text.slice(start, stop);
  };
  return `#define _GNU_SOURCE
    #include <errno.h>
    #include <stdlib.h>
    #include <string.h>
    #include <ctype.h>
    #include <uci.h>
    #include <uci_internal.h>
    struct uci_backend uci_file_backend;
    int uci_parse_ptr(struct uci_context *ctx, struct uci_ptr *ptr, char *s) { (void)ctx;(void)ptr;(void)s;abort(); }
    ${part('libuci.c', 'static const char *uci_errstr', 'int uci_list_configs')}
    ${extract('uci_load', read(path.join(uci, 'libuci.c')))}
    ${part('util.c', '__private void *uci_malloc', 'int uci_parse_ptr')}
    ${extract('uci_parse_error', read(path.join(uci, 'util.c')))}
    ${part('delta.c', '/* record a change', 'static void uci_delta_save')}
    ${extract('uci_add_delta_path', read(path.join(uci, 'delta.c')))}
    ${part('file.c', '#define LINEBUF', 'static char *uci_config_path')}`;
}

export const dsaFixture = `package network
config interface 'loopback'
 option device 'lo'
 option proto 'static'
config interface 'lan'
 option device 'br-lan'
 option proto 'static'
 option ipaddr '192.168.8.1'
 option netmask '255.255.255.0'
config device
 option name 'br-lan'
 option type 'bridge'
 list ports 'lan1'
 list ports 'lan2'
config interface 'wan'
 option device 'wan'
 option proto 'dhcp'
config interface 'wan6'
 option device '@wan'
 option proto 'dhcpv6'
`;

export function dsaUnit(t) {
  if (!fs.existsSync(path.join(uci, 'uci.h')) || (win && (!fs.existsSync(compiler) || !fs.existsSync(path.join(tools, 'staging-win/lib/libjson-c.a'))))) {
    t.skip('Existing real UCI/json-c and compiler required; no substitute libraries.'); return null;
  }
  const dir = fs.mkdtempSync(path.join(win ? path.dirname(tools) : os.tmpdir(), 'r3g-dsa-'));
  t.after(() => {
    for (const name of fs.readdirSync(dir)) fs.unlinkSync(path.join(dir, name));
    fs.rmdirSync(dir);
  });
  const unit = `#include "r3g.h"
    #include "dsa_topology.h"
    #include <stdlib.h>
    #include <string.h>
    #include <arpa/inet.h>
    struct changes { int unused; };
    ${extract('fail')}
    ${extract('invalid')}
    /* Compile the actual first admission statements. No uncompiled fallback
     * may count as a passing writer: full config/status compile is separate. */
    static bool vlan_gate(struct api_error *e) {
      ${extract('prepare_vlan').split('static const char *const topkeys[]')[0].split('{').slice(1).join('{')}
    }
    static bool multiwan_gate(struct api_error *e) {
      ${extract('prepare_multiwan', read(path.join(src, 'multiwan.inc'))).split('struct mw_profile current')[0].split('{').slice(1).join('{')}
    }
    ${extract('w2_dns4_valid', read(path.join(src, 'wan2_switch.inc')))}
    ${extract('w2_dns4_list_valid', read(path.join(src, 'wan2_switch.inc')))}
    ${extract('option')}
    ${extract('option_bool')}
    ${extract('physical_name')}
    ${extract('device_mac')}
    static struct uci_package *load_package(struct uci_context *ctx, const char *name, struct api_error *e) {
      struct uci_package *p = uci_lookup_package(ctx, name);
      if (!p) fail(e, 500, "fixture_missing", "No filesystem fallback");
      return p;
    }
    ${extract('get_vlan').split('\n    struct uci_package *p =')[0] + '\n}'}
    ${extract('w2_dns4_owned', read(path.join(src, 'wan2_switch.inc')))}
    int main(int argc, char **argv) {
      struct uci_context *ctx = uci_alloc_context(); struct api_error e = {0};
      if (!ctx || uci_import(ctx, stdin, NULL, NULL, false)) return 2;
      struct uci_package *network = uci_lookup_package(ctx, "network");
      struct r3g_dsa_topology topology;
      bool valid = r3g_dsa_default(ctx, network, &topology);
      if (argc > 1 && !strcmp(argv[1], "view")) {
        json_object *view = get_vlan(ctx, &e);
        fprintf(stderr, "%d:%d:%s:0\\n", valid, e.status, e.code);
        puts(view ? json_object_to_json_string_ext(view, JSON_C_TO_STRING_PLAIN) : "null");
        json_object_put(view); uci_free_context(ctx); return 0;
      }
      if (argc > 1 && !strcmp(argv[1], "vlan")) { if (vlan_gate(&e)) abort(); }
      if (argc > 1 && !strcmp(argv[1], "multiwan")) { if (multiwan_gate(&e)) abort(); }
      bool dns_owned = false;
      if (network) {
        struct uci_section *second = uci_lookup_section(ctx, network, "wan2");
        if (second) dns_owned = w2_dns4_owned(ctx, second, uci_lookup_option(ctx, second, "r3g_dns"));
      }
      fprintf(stderr, "%d:%d:%s:%d\\n", valid, e.status, e.code, dns_owned);
      if (uci_export(ctx, stdout, NULL, true)) return 3;
      uci_free_context(ctx); return 0;
    }`;
  fs.writeFileSync(path.join(dir, 'unit.c'), unit);
  if (win) fs.writeFileSync(path.join(dir, 'uci-memory.c'), realWindowsImporter());
  const exe = path.join(dir, win ? 'unit.exe' : 'unit');
  const args = [...(win ? ['cc'] : []), '-std=c99', '-O1', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function', '-I', src, '-I', uci,
    'unit.c', path.join(src, 'json_util.c'), '-o', exe,
    ...(win ? ['-I', path.join(tools, 'windows-compat'), '-I', path.join(tools, 'staging-win/include'), 'uci-memory.c',
      path.join(tools, 'staging-win/lib/libjson-c.a'), '-lws2_32'] : ['-L', path.join(stage, 'lib'), `-Wl,-rpath,${stage}/lib`, '-luci', '-ljson-c'])];
  const build = spawnSync(compiler, args, { cwd: dir, encoding: 'utf8', timeout: 120000 });
  assert.ifError(build.error); assert.equal(build.status, 0, build.stderr);
  return (input, action) => {
    const result = spawnSync(exe, action ? [action] : [], { cwd: dir, input, encoding: 'utf8', timeout: 5000 });
    assert.ifError(result.error); assert.equal(result.status, 0, result.stderr);
    const [valid, status, code, dnsOwned] = result.stderr.trim().split(':');
    return { valid: valid === '1', status: Number(status), code, dnsOwned: dnsOwned === '1', exported: result.stdout.replaceAll('\r\n', '\n'),
      ...(action === 'view' ? { view: JSON.parse(result.stdout) } : {}) };
  };
}

// Imported by the three migrated network suites below; register these cases
// only when this test file itself is the node:test entry, not once per import.
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
test('DSA pure UCI reader accepts only default unfiltered R3G v1 topology (26 adversarial inputs)', t => {
  const run = dsaUnit(t); if (!run) return;
  for (const input of [dsaFixture, dsaFixture.replace("ports 'lan1'\n list ports 'lan2'", "ports 'lan2'\n list ports 'lan1'"),
    dsaFixture.replace("proto 'dhcp'", "proto 'pppoe'"), dsaFixture.replace("proto 'dhcp'", "proto 'static'")]) {
    const observation = run(input);
    assert.equal(observation.valid, true); assert.equal(run(observation.exported).exported, observation.exported);
  }
  const edits = [
    s => s.replace("device 'wan'", "device 'eth0.2'"),
    s => s.replace("device 'br-lan'", "device 'eth0.1'"),
    s => s.replace("list ports 'lan2'", "list ports 'wan'"),
    s => s.replace("list ports 'lan2'", "list ports 'lan1'"),
    s => s.replace("list ports 'lan2'", ''),
    s => s.replace("list ports 'lan2'", "list ports 'lan2:t'"),
    s => s.replace("list ports 'lan2'", "list ports 'lan2'\n list ports 'extra'"),
    s => s.replace("list ports 'lan1'\n list ports 'lan2'", "option ports 'lan1 lan2'"),
    s => s.replace("type 'bridge'", "type 'bridge'\n option vlan_filtering '1'"),
    s => s.replace("type 'bridge'", "type 'bonding'"),
    s => s.replace("proto 'static'\n option ipaddr", "proto 'static'\n option disabled '1'\n option ipaddr"),
    s => s.replace("device 'wan'", "device 'wan'\n option ifname 'wan'"),
    s => s.replace("device 'br-lan'", "device 'br-lan'\n option type 'bridge'"),
    ...["config switch\n option name 'switch0'", "config switch_vlan\n option device 'switch0'",
      "config bridge-vlan\n option device 'br-lan'\n option vlan '1'",
      "config interface 'wan2'\n option device 'lan2'\n option r3g_wan2 '1'",
      "config interface 'r3g_lan2'\n option disabled '1'", "config r3g_dsa 'r3g_wan2_layout'",
      "config device\n option name 'br-lan'\n option type 'bridge'",
      "config device\n option name 'lan2.3'", "config interface 'extra'\n option device '@lan'",
      "config device\n option name 'br-other'\n option type 'bridge'\n list ports 'lan2'",
      "config interface 'extra'\n list device 'wan'", "config alias 'old'",
      "config device\n option name 'wan'\n option type '8021q'"].map(extra => s => s + extra + '\n')
  ];
  for (const edit of edits) {
    const input = edit(dsaFixture), first = run(input);
    assert.equal(first.valid, false, input); assert.equal(run(first.exported).exported, first.exported);
  }
});

test('DSA VLAN and WAN2 POST gates reject default, foreign and legacy input without UCI mutation', t => {
  const run = dsaUnit(t); if (!run) return;
  for (const input of [dsaFixture, dsaFixture + "config interface 'wan2'\n option device 'lan2'\n", dsaFixture.replace("device 'wan'", "device 'eth0.2'")]) {
    const before = run(input).exported;
    for (const [action, code] of [['vlan', 'dsa_vlan_read_only'], ['multiwan', 'dsa_wan2_unverified']]) {
      const after = run(before, action);
      assert.equal(after.status, 409); assert.equal(after.code, code); assert.equal(after.exported, before);
    }
  }
});

test('WAN2 DNS ownership still requires exact ordered native/metadata copy independently of disabled DSA admission', t => {
  const run = dsaUnit(t); if (!run) return;
  const profile = `config interface 'wan2'\n option proto 'dhcp'\n option peerdns '0'\n list r3g_dns '1.1.1.1'\n list r3g_dns '10.0.0.53'\n list dns '1.1.1.1'\n list dns '10.0.0.53'\n`;
  assert.equal(run(dsaFixture + profile).dnsOwned, true);
  assert.equal(run(dsaFixture + profile.replace("list dns '1.1.1.1'\n list dns '10.0.0.53'", "list dns '10.0.0.53'\n list dns '1.1.1.1'")).dnsOwned, false);
  assert.equal(run(dsaFixture + profile.replace("list r3g_dns '1.1.1.1'\n list r3g_dns '10.0.0.53'\n", '')).dnsOwned, false);
  assert.equal(run(dsaFixture + profile.replace("proto 'dhcp'", "proto 'static'").replace("peerdns '0'", "peerdns '1'")).dnsOwned, false);
  assert.equal(run(dsaFixture + profile.replace("list dns '1.1.1.1'\n list dns '10.0.0.53'\n", '')).dnsOwned, true);
});

test('DSA safety gates remain ahead of all backup, mutation and command calls', () => {
  const apply = read(path.join(src, 'multiwan_apply.inc'));
  assert.match(extract('set_multiwan', apply), /\{\s*fail\(e, 409, "dsa_wan2_unverified"[\s\S]*?return NULL;/);
  assert.match(extract('reload_multiwan', apply), /\{\s*\/\*[\s\S]*?\*\/\s*return false;/);
  assert.match(extract('restore_snapshot'), /r3g_dsa_default\(check, saved, NULL\)[\s\S]*?if \(!safe\) return false;[\s\S]*?copy_private/);
  assert.match(extract('client_config_load', read(path.join(src, 'status.c'))), /client_config_read[\s\S]*?global_unlock\(lock\)[\s\S]*?client_config_import/);
});

test('DSA default port GET exposes real roles and null VID, with no WAN2 or editable hardware fiction', t => {
  const run = dsaUnit(t); if (!run) return;
  const { view, status } = run(dsaFixture, 'view');
  assert.equal(status, 0); assert.equal(view.model, 'dsa-default-v1'); assert.equal(view.editable, false);
  assert.equal(typeof view.reason, 'string');
  assert.deepEqual(view.ports.map(p => [p.id, p.device, p.role, p.vid, p.enabled]),
    [['lan1', 'lan1', 'lan', null, true], ['lan2', 'lan2', 'lan', null, true], ['wan', 'wan', 'wan', null, true]]);
  assert.equal(view.ports[0].ipaddr, view.ports[1].ipaddr);
  for (const input of [dsaFixture.replace("device 'wan'", "device 'eth0.2'"), dsaFixture + "config interface 'wan2'\n option device 'lan2'\n"]) {
    const rejected = run(input, 'view');
    assert.equal(rejected.status, 409); assert.equal(rejected.code, 'unsupported_dsa'); assert.equal(rejected.view, null);
  }
});

test('DSA UI schema rejects synthetic VIDs, mutable flags and duplicate roles; collection is read-only', () => {
  const app = read(path.join(root, 'package/r3g-ui/files/www/assets/app.js'));
  const jsfn = name => { const match = app.match(new RegExp(`^  function ${name}\\([^]*?^  \\}`, 'm')); assert(match, name); return match[0]; };
  const context = vm.createContext({});
  vm.runInContext(`const GROUP_CONFIGS = []; globalThis.valid = ${jsfn('validConfig')};`, context);
  const view = { model: 'dsa-default-v1', editable: false, reason: 'Read-only port roles', ports:
    ['lan1', 'lan2', 'wan'].map(id => ({ id, device: id, role: id === 'wan' ? 'wan' : 'lan', vid: null,
      enabled: true, ipaddr: '', netmask: '', macaddr: '' })) };
  assert.equal(context.valid('vlan', view), true);
  for (const edit of [v => { v.editable = true; }, v => { v.ports[0].vid = 1; },
    v => { v.ports[1].id = 'lan1'; }, v => { v.ports[2].device = 'eth0.2'; }, v => { v.reason = ''; }]) {
    const bad = structuredClone(view); edit(bad); assert.equal(context.valid('vlan', bad), false);
  }
  assert.match(jsfn('collectVlan'), /\{\s*fail\(!state.vlanReadOnly/);
  assert.match(jsfn('renderVlan'), /state.vlanReadOnly[^]*?不显示虚构的 VLAN ID/);
  assert.match(app, /state.vlanReadOnly \|\| state.vlanRows.some/);
});
}
