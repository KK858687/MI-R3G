// SPDX-License-Identifier: GPL-2.0-only
// Host-only WOL fixture. UCI reads stdin; no CGI, host configuration or network.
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
const stage = win ? path.join(tools, 'staging-win') : path.join(root, 'build/host-tests/stage');
const uci = win ? path.join(tools, 'uci-66127cd76c5d0bd46d5a90302cc6110f53a4e2f8') : path.join(stage, 'include');
const cc = win ? path.join(tools, 'zig-x86_64-windows-0.14.1/zig.exe') : process.env.CC || 'cc';
const read = file => fs.readFileSync(file, 'utf8').replaceAll('\r\n', '\n');

// Like test_wan2_switch.mjs, use the pinned UCI importer and list implementation
// on Windows without its POSIX file backend. Linux links the staged library.
function windowsImporter() {
  function part(file, start, stop = '\n}') {
    const code = read(path.join(uci, file));
    const a = code.indexOf(start), b = code.indexOf(stop, a);
    assert(a >= 0 && b > a, start);
    return code.slice(a, b + (stop === '\n}' ? 2 : 0));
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
    int uci_parse_ptr(struct uci_context *c, struct uci_ptr *p, char *s) {
        (void)c; (void)p; (void)s; abort();
    }
    ${part('libuci.c', 'static const char *uci_errstr', 'int uci_list_configs')}
    ${part('libuci.c', 'int uci_load(')}
    ${part('util.c', '__private void *uci_malloc', 'int uci_parse_ptr')}
    ${part('util.c', '__private void uci_parse_error(')}
    ${part('delta.c', '/* record a change', 'static void uci_delta_save')}
    ${part('delta.c', 'int uci_add_delta_path(')}
    ${part('file.c', '#define LINEBUF', 'static char *uci_config_path')}`;
}

const harness = String.raw`
#include "r3g.h"
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <uci.h>
#ifndef _WIN32
#include <net/if.h>
#else
#undef interface
#define strtok_r strtok_s
#ifndef IFNAMSIZ
#define IFNAMSIZ 16
#endif
#endif
static const char *arp, *flows;
static int send_count;
bool read_text(const char *file, char *out, size_t size) {
    const char *data;
    if (!strcmp(file, "/etc/config/dhcp")) data = "stdin";
    else if (!strcmp(file, "/proc/net/arp")) data = arp;
    else if (!strcmp(file, "/proc/net/nf_conntrack")) data = flows;
    else abort();
    if (strlen(data) >= size) abort();
    strcpy(out, data);
    return true;
}
json_object *ubus_call(const char *object, const char *method) {
    if (strcmp(object, "network.interface.lan") || strcmp(method, "status")) abort();
    return json_tokener_parse("{\"up\":true,\"l3_device\":\"br-lan\",\"ipv4-address\":[{\"address\":\"192.168.8.1\",\"mask\":24}]}");
}
#define fmemopen(text,n,mode) ((void)(text),stdin)
#define if_nametoindex(dev) (!strcmp(dev,"br-lan"))
#ifndef SO_BINDTODEVICE
#define SO_BINDTODEVICE 25
#endif
#define socket(...) 42
#define setsockopt(fd,level,key,value,len) ((void)(value),0)
#define bind(fd,addr,len) ((void)(addr),0)
#define close(fd) ((void)(fd))
#define sendto(fd,buf,len,flags,addr,size) (send_count++, (void)(addr), (ssize_t)(len))
${read(path.join(src, 'wol.c')).replace(/^#include .+$/gm, '')}
int main(int argc, char **argv) {
    struct api_error e = {0};
    if (argc != 4) return 1;
    arp = argv[2]; flows = argv[3];
    json_object *body = json_object_new_object();
    add_string(body, "mac", argv[1]);
    json_object *out = *argv[1] ? wol_wake(body, &e) : wol_get(&e);
    if (send_count != (*argv[1] && out ? 1 : 0)) return 2;
    if (!out) {
        if (e.status != 409 || strcmp(e.code, "WOL_TARGET_UNKNOWN")) return 3;
        puts("null");
    } else {
        puts(json_object_to_json_string(out));
        json_object_put(out);
    }
    json_object_put(body);
    return 0;
}`;

const mac = '02:00:00:00:00:AB';
const host = `config host 'desk'
 option mac '${mac}'
 option ip '192.168.8.22'
 option enable '1'
 option r3g_managed '1'
`;
const dns = ` option r3g_dns_tag 'r3g_dns_a'
 list tag 'r3g_dns_a'
`;
const mask = ` option r3g_mask_tag 'r3g_mask_b'
 list tag 'r3g_mask_b'
`;
const tags = `config tag 'r3g_dns_a'
 option r3g_host 'desk'
 option r3g_lease_dns '1'
 list dhcp_option '6,0.0.0.0'
config tag 'r3g_mask_b'
 option r3g_host 'desk'
 option r3g_lease_mask '1'
 option force '1'
 list dhcp_option '1,255.255.255.128'
`;
const both = host + dns + mask + tags;

test('WOL reservation discovery, wake eligibility and presence', async t => {
  const lib = path.join(stage, 'lib/libjson-c.a');
  if (!fs.existsSync(path.join(uci, 'uci.h')) || (win && (!fs.existsSync(lib) || !fs.existsSync(cc))))
    return t.skip('Requires staged host libuci or Windows Zig, pinned UCI sources and json-c');
  const dir = fs.mkdtempSync(path.join(win ? path.dirname(tools) : os.tmpdir(), 'r3g-wol-'));
  t.after(() => {
    for (const file of ['wol.c', 'import.c', 'wol', 'wol.exe', 'wol.pdb']) fs.rmSync(path.join(dir, file), { force: true });
    fs.rmdirSync(dir);
  });
  fs.writeFileSync(path.join(dir, 'wol.c'), harness);
  if (win) fs.writeFileSync(path.join(dir, 'import.c'), windowsImporter());
  const exe = path.join(dir, win ? 'wol.exe' : 'wol');
  const args = [...(win ? ['cc'] : []), '-std=c99', '-O1', '-Wall', '-Wextra', '-Werror',
    '-I', src, '-I', uci, '-I', path.join(stage, 'include'), 'wol.c', path.join(src, 'validate.c'),
    path.join(src, 'json_util.c'), '-o', exe, ...(win ? ['-I', path.join(tools, 'windows-compat'),
      'import.c', lib, '-lws2_32'] : ['-L', path.join(stage, 'lib'), `-Wl,-rpath,${stage}/lib`, '-luci', '-ljson-c'])];
  function run(cmd, args, input) {
    const r = spawnSync(cmd, args, { cwd: dir, encoding: 'utf8', input, timeout: input ? 5000 : 120000 });
    assert.ifError(r.error);
    assert.equal(r.status, 0, r.stderr);
    return r.stdout;
  }
  run(cc, args);
  const query = (input, target = '', arp = '', flows = '') => JSON.parse(run(exe, [target, arp, flows], input));
  await t.test('plain, default DNS, custom DNS, mask and combined reservations', () => {
    for (const input of [host, host.replace(" option r3g_managed '1'", ''), host + dns + tags,
      host + mask + tags, both, host + mask + dns + tags, both.replace('0.0.0.0', '1.1.1.1,8.8.8.8'),
      both.replaceAll('list dhcp_option', 'option dhcp_option').replace('0.0.0.0', '1.1.1.1,2001:db8::1,8.8.8.8'),
      both.replace(/ list tag .+\n/g, '').replace('config tag', " option tag 'r3g_mask_b r3g_dns_a'\nconfig tag")]) {
      assert.deepEqual(query(input).devices.map(row => row.mac), [mac], input);
      assert.deepEqual(query(input, mac), { sent: true, mac, port: 9 }, input);
    }
  });
  await t.test('unknown options, external or inconsistent tags and ineligible hosts stay excluded', () => {
    for (const input of [host + " option unknown '1'\n", host + " list tag 'other'\n", host + dns,
      both.replace('config tag', " option match_tag 'x'\nconfig tag"), both.replace('r3g_managed', 'other'),
      both.replace(" option r3g_managed '1'", ''), both.replace("r3g_host 'desk'", "r3g_host 'other'"),
      both.replace("list dhcp_option '6,0.0.0.0'", "option unexpected '1'\n list dhcp_option '6,0.0.0.0'"),
      both.replace('6,0.0.0.0', '6,invalid'), both.replace('6,0.0.0.0', '6,1.1.1.1,'),
      both.replace('list tag', "list tag 'other'\n list tag"), both.replace('list tag', "list tag 'r3g_dns_a'\n list tag"),
      both.replace("list tag 'r3g_dns_a'", ''), both.replace('option r3g_dns_tag', 'list r3g_dns_tag'),
      both.replace("force '1'", "force '0'"), both.replace('6,0.0.0.0', '3,192.168.8.2'),
      both.replace('255.255.255.128', '255.0.255.0'), both.replace("enable '1'", "enable '0'"),
      both.replace('192.168.8.22', '192.168.9.22'), both.replace('option enable', "option interface 'wan'\n option enable")]) {
      assert.deepEqual(query(input).devices, [], input);
      assert.equal(query(input, mac), null, input);
    }
  });
  await t.test('an excluded host does not suppress a valid neighboring reservation', () => {
    const other = '02:00:00:00:00:BC';
    const input = host.replace('desk', 'other').replace(mac, other).replace('.22', '.23') +
      " option unknown '1'\n" + both;
    assert.deepEqual(query(input).devices.map(row => row.mac), [mac]);
    assert.equal(query(input, other), null);
    assert.equal(query(input, mac).sent, true);
  });
  await t.test('a conflicting MAC overrides IP-only evidence, including mixed ARP rows', () => {
    const flow = 'tcp src=192.168.8.22 dst=1.1.1.1 src=1.1.1.1 dst=192.168.8.22';
    const match = `192.168.8.22 0x1 0x2 ${mac} * br-lan\n`;
    const conflict = match.replace('AB', 'AC');
    const row = (arp, ct) => query(both, '', arp, ct).devices[0];
    for (const arp of [conflict, conflict + match, match + conflict]) {
      const device = row(arp, flow);
      assert.equal(device.online, null);
      assert.equal(device.evidence, 'arp_neighbor_mismatch');
      assert.equal(device.reason, 'arp_neighbor_mac_mismatch');
    }
    assert.equal(row('', '').online, null);
    assert.equal(row('', flow).online, true);
    assert.equal(row(match, '').online, true);
    assert.equal(row(match, flow).evidence, 'arp_neighbor+conntrack');
  });
});
