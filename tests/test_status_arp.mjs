// SPDX-License-Identifier: GPL-2.0-only
// Exercise only the extracted ARP readers and validators with in-memory input.
// No CGI, production UCI loader, network, or host /proc access.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const src = fileURLToPath(new URL('../package/r3g-ui/src/', import.meta.url));
const read = name => fs.readFileSync(path.join(src, name), 'utf8').replaceAll('\r\n', '\n');
const status = read('status.c');
function fn(name, source = status) {
  const match = source.match(new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{[\\s\\S]*?^\\}`, 'm'));
  assert(match, `Missing ${name}`);
  return match[0];
}

test('LAN neighbor candidates come from the remaining switch port even with IPv6 disabled', () => {
  const topology = fn('client_ipv6_servers');
  assert.match(topology, /lan_port = first \? "2" : "3";[\s\S]*client_switch_vlan\(ctx, network, lan_port/);
  assert.match(topology, /client_ipv6_interface_active\(ctx, network, "lan", lan1_vid, false\)/);
  assert.match(topology, /!managed_wan2 && client_switch_vlan[\s\S]*lan2_topology = true/);
  assert.match(topology, /client_switch_vlan\(ctx, network, "1",[\s\S]*wan_vid != lan1_vid[\s\S]*arp_lan_candidate\(ctx, network, "lan"/);
  assert.match(topology, /if \(lan2_topology && wan_vid != lan2_vid\)\s*arp_lan_candidate\(ctx, network, "r3g_lan2"/);
  assert(topology.indexOf('arp_lan_candidate') < topology.indexOf('uci_foreach_element(&dhcp'));
  assert.match(fn('client_config_load'), /memset\(arp_lans, 0, sizeof\(arp_lans\)\)/);
  assert.match(fn('status_get'), /clients\(\)[\s\S]*arp_verify_lans\(lan\)[\s\S]*device_traffic\(\)/);
});

test('offline MAC clone and ARP observations ignore both uplinks and require a verified local device and host', t => {
  const win = process.platform === 'win32';
  const tools = path.join(process.env.LOCALAPPDATA || '', 'Temp/opencode/r3g-tools');
  const prefix = path.join(tools, 'staging-win');
  const cc = win ? path.join(tools, 'zig-x86_64-windows-0.14.1/zig.exe') : 'cc';
  const lib = path.join(prefix, 'lib/libjson-c.a');
  const pkg = !win && spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
  if (win ? !fs.existsSync(cc) || !fs.existsSync(lib) : pkg.status !== 0 || spawnSync(cc, ['--version']).status !== 0)
    return t.skip('Host compiler and real json-c development files required.');
  const unit = String.raw`
#include "r3g.h"
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <strings.h>
#endif
${status.match(/struct arp_lan \{[\s\S]*?static struct arp_lan arp_lans\[2\];/)[0]}
${status.match(/enum \{\s+MAX_DEVICE_TRAFFIC_ROWS =[\s\S]*?struct device_traffic_observation \{[\s\S]*?\n\};/)[0]}
${fn('v_ipv4', read('validate.c'))}
${fn('v_mac', read('validate.c'))}
struct uci_context { int unused; };
struct uci_section { const char *device, *ip, *mask; };
struct uci_package { struct uci_section primary, wan, secondary; };
static struct uci_section *uci_lookup_section(struct uci_context *ctx, struct uci_package *n, const char *name) {
    (void)ctx;
    if (!strcmp(name, "wan")) return &n->wan;
    return !strcmp(name, "lan") ? &n->primary : &n->secondary;
}
static const char *client_option(struct uci_context *ctx, struct uci_section *s, const char *key, const char *fallback) {
    (void)ctx; (void)fallback;
    if (!strcmp(key, "device")) return s->device;
    return !strcmp(key, "ipaddr") ? s->ip : s->mask;
}
${['client_ipv4_number', 'device_hex', 'device_text_bounded', 'device_client_ip_hash',
    'device_runtime_name_valid', 'arp_lan_candidate',
    'device_client_ip_map_build', 'device_client_ip_lookup', 'arp_runtime_matches', 'arp_verify_lans',
    'arp_lan_host', 'device_arp_read'].map(name => fn(name)).join('\n')}
struct client_config { void *ctx; };
static struct client_config *client_config_load(void) { return calloc(1, sizeof(struct client_config)); }
static void uci_free_context(void *ctx) { assert(!ctx); }
${fn('clone_mac_get')}
static const char *arp;
static json_object *primary, *secondary;
json_object *ubus_call(const char *object, const char *method) {
    assert(!strcmp(method, "status"));
    if (!strcmp(object, "network.interface.lan")) return json_object_get(primary);
    assert(!strcmp(object, "network.interface.r3g_lan2") && secondary);
    return json_object_get(secondary);
}
bool read_text(const char *name, char *buf, size_t capacity) {
    assert(!strcmp(name, "/proc/net/arp") && strlen(arp) < capacity);
    strcpy(buf, arp); return true;
}
static void check(const char *ip, const char *rows, int expected) {
    struct api_error e = {0};
    struct device_client_ip_map map;
    struct device_traffic_observation observation = {0};
    json_object *clients = json_object_new_array(), *row = json_object_new_object();
    char text[2048];
    snprintf(text, sizeof(text), "IP address HW type Flags HW address Mask Device\n%s", rows);
    arp = text;
    json_object *clone = clone_mac_get(ip, &e);
    if (expected == 1) assert(clone && !strcmp(jstr(clone, "mac"), "02:AB:CD:EF:01:10"));
    else assert(!clone && e.status == 409 && !strcmp(e.code, expected == 2 ? "mac_clone_ambiguous" : "mac_clone_unavailable"));
    add_string(row, "ip", ip); json_object_array_add(clients, row);
    assert(device_client_ip_map_build(clients, 1, &map));
    assert(device_arp_read(&map, &observation, 1));
    assert(observation.neighbor_seen == (expected != 0));
    assert(observation.neighbor_mac_ambiguous == (expected == 2));
    if (expected == 1) assert(!strcmp(observation.neighbor_mac, "02:ab:cd:ef:01:10"));
    json_object_put(clients); if (clone) json_object_put(clone);
}
#define IP "192.168.8.10"
#define ROW(ip,dev) ip " 0x1 0x2 02:ab:cd:ef:01:10 * " dev "\n"
#define OTHER(dev) IP " 0x1 0x2 02:00:00:00:00:99 * " dev "\n"
#define LAN ROW(IP,"br-lan")
int main(void) {
    primary = json_tokener_parse("{\"up\":true,\"proto\":\"static\",\"l3_device\":\"br-lan\",\"ipv4-address\":[{\"address\":\"192.168.8.1\",\"mask\":24}]}");
    struct uci_package net = {{"eth0.3", "192.168.8.1", "255.255.255.0"}, {"eth0.2", NULL, NULL},
                              {"eth0.30", "192.168.9.1", "255.255.255.0"}};
    arp_lan_candidate(NULL, &net, "lan", 1, &arp_lans[0]);
    assert(!*arp_lans[0].device);
    net.primary.device = "br-lan";
    arp_lan_candidate(NULL, &net, "lan", 1, &arp_lans[0]);
    check(IP, LAN, 1);
    check(IP, OTHER("eth0.2"), 0); check(IP, OTHER("eth0.3"), 0);
    check(IP, OTHER("pppoe-wan") OTHER("pppoe-wan2") OTHER("br-guest"), 0);
    check(IP, OTHER("eth0.3") LAN OTHER("eth0.2"), 1);
    check(IP, LAN OTHER("br-lan"), 2);
    check("192.168.8.1", ROW("192.168.8.1", "br-lan"), 0);
    check("192.168.8.255", ROW("192.168.8.255", "br-lan"), 0);
    check("192.168.9.10", ROW("192.168.9.10", "br-lan"), 0);
    add_bool(primary, "up", false); check(IP, LAN, 0);
    add_bool(primary, "up", true); add_bool(primary, "pending", true); check(IP, LAN, 0);
    add_bool(primary, "pending", false); add_string(primary, "l3_device", "eth0.3");
    check(IP, LAN OTHER("eth0.3"), 0); add_string(primary, "l3_device", "br-lan");
    json_object *addr = json_object_array_get_idx(jget(primary, "ipv4-address"), 0);
    add_int(addr, "mask", 25); check(IP, LAN, 0); add_int(addr, "mask", 24);
    add_string(addr, "address", "192.168.8.2"); check(IP, LAN, 0); add_string(addr, "address", "192.168.8.1");
    secondary = json_tokener_parse("{\"up\":true,\"proto\":\"static\",\"l3_device\":\"eth0.30\",\"ipv4-address\":[{\"address\":\"192.168.9.1\",\"mask\":24}]}");
    arp_lan_candidate(NULL, &net, "r3g_lan2", 30, &arp_lans[1]);
    check("192.168.9.10", ROW("192.168.9.10", "eth0.30"), 1);
    check(IP, OTHER("eth0.30"), 0); check(IP, LAN OTHER("eth0.30"), 1);
    arp_lans[1].address = arp_lans[0].address; check(IP, LAN, 0);
    json_object_put(primary); json_object_put(secondary);
    return 0;
}`;
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'r3g-status-arp-'));
  const file = path.join(cwd, 'arp.c'), exe = path.join(cwd, win ? 'arp.exe' : 'arp');
  const run = (command, args) => {
    const result = spawnSync(command, args, { cwd, encoding: 'utf8', timeout: 90000, windowsHide: true });
    assert.ifError(result.error);
    assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
  };
  try {
    fs.writeFileSync(file, unit);
    const flags = ['-std=c99', '-Wall', '-Wextra', '-Werror', '-Wshadow', '-I', src, file,
      path.join(src, 'json_util.c'), '-o', exe];
    if (win) run(cc, ['cc', '-target', 'x86_64-windows-gnu', ...flags, '-I', path.join(prefix, 'include'), lib, '-lws2_32']);
    else run(cc, [...flags, ...pkg.stdout.trim().split(/\s+/)]);
    run(exe, []);
  } finally {
    for (const output of [file, exe, path.join(cwd, 'arp.pdb')]) if (fs.existsSync(output)) fs.unlinkSync(output);
    if (!fs.readdirSync(cwd).length) fs.rmdirSync(cwd);
  }
});
