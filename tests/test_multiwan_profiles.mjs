// SPDX-License-Identifier: GPL-2.0-only
// Host unit: use the pinned libuci in-memory list implementation and real
// json-c. Disk/delta operations abort; procd and tracker files are fixtures.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const src = fileURLToPath(new URL('../package/r3g-ui/src/', import.meta.url));
const load = file => fs.readFileSync(file, 'utf8').replaceAll('\r\n', '\n');
function definitions(file, names) {
  const source = load(path.join(src, file));
  return names.split(' ').map(name => {
    const match = source.match(new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{[\\s\\S]*?^\\}`, 'm'));
    assert.ok(match, `Missing C definition ${name}`);
    return match[0];
  }).join('\n');
}
const dhcp = { enabled: true, port: 'lan1', proto: 'dhcp', mode: 'failover', primary: 'wan', weight1: 1, weight2: 100 };
const dhcpWan2 = { ...dhcp, primary: 'wan2' };
const ppp = { ...dhcp, proto: 'pppoe', primary: 'wan2', username: 'acct@isp', password: 'private-password' };
const fixed = { ...dhcp, proto: 'static', mode: 'balance', ipaddr: '10.23.4.2', netmask: '255.255.255.0', gateway: '10.23.4.1',
  peerdns: false, dns: ['223.5.5.5'] };
const fixedPolicy = { ...fixed, peerdns: undefined, dns: undefined };
const off = { enabled: false };
const wan2Mac = '02:12:34:AB:CD:EF';
const wan2Dns = ['223.5.5.5', '10.0.0.53', '172.16.0.53', '192.168.0.53'];
const badDns = [null, '1.1.1.1', 1, {}, [null], [1], [{}], [[]],
  [...wan2Dns, '1.1.1.1'], ['1.1.1.1', '1.1.1.1'],
  ...['', '1.1.1', '001.1.1.1', '1.1.1.256', '1.1.1.1 ', ' 1.1.1.1', '1.1.1.1/32',
    '1.1.1.1:53', 'dns.example', '2001:4860:4860::8888', '::ffff:1.1.1.1',
    '0.1.2.3', '127.0.0.53', '169.254.0.53', '100.64.1.53', '192.0.0.8', '192.0.2.53', '192.88.99.53',
    '198.18.0.53', '198.51.100.53', '203.0.113.53', '224.0.0.53', '240.0.0.53', '255.255.255.255']
    .map(address => [address])];
const literal = value => JSON.stringify(JSON.stringify(value));
// Expected r3g_both membership for both default gateways in each mode.
const routingCases = [
  // WAN auto-switch, WAN2 auto-switch, failover with WAN default, failover with WAN2 default
  [false, false, 'r3g_m1', 'r3g_m2'],
  [false, true, 'r3g_m1', 'r3g_m1 r3g_m2'],
  [true, false, 'r3g_m1 r3g_m2', 'r3g_m2'],
  [true, true, 'r3g_m1 r3g_m2', 'r3g_m1 r3g_m2'],
].flatMap(([failover_wan, failover_wan2, wanMembers, wan2Members]) => [
  ['failover', 'wan', wanMembers], ['failover', 'wan2', wan2Members],
  ['balance', 'wan', 'r3g_m1 r3g_m2'], ['balance', 'wan2', 'r3g_m1 r3g_m2'],
].map(([mode, primary, members]) => ({ request: { ...dhcp, mode, primary, failover_wan, failover_wan2 }, members })));
const badFailover = ['failover_wan', 'failover_wan2'].flatMap(key => [null, 0, 1, '', 'false', 'true', [], {}]
  .map(value => ({ ...dhcp, [key]: value })));
const badPeerdns = [null, 0, 1, '', 'false', 'true', [], {}]
  .map(peerdns => ({ ...dhcp, peerdns, dns: wan2Dns }));
const duplicatePrimary = JSON.stringify(dhcp).replace('"primary":"wan"', '"primary":"wan","primary":"wan2"');
const bad = [ {}, { enabled: 0 }, { ...off, port: '' }, { ...off, username: '' },
  { ...off, mtu: '' }, { ...off, macaddr: '' }, { ...off, dns: [] },
  { ...off, failover_wan: true }, { ...off, failover_wan2: false },
  { ...off, peerdns: true }, { ...off, peerdns: false }, ...badFailover, ...badPeerdns,
  ...[{ port: '' }, { port: 'wan' }, { port: 'LAN1' }, { weight1: 0 }, { weight2: 101 }, { weight2: 1.5 },
    { weight1: '2' }, { mode: 'both' }, { primary: 'wan6' }, { primary: 'both' }, { primary: 'wan,wan2' },
    { primary: ['wan', 'wan2'] }, { primary: { wan: true, wan2: true } }, { primary: true }, { primary: null },
    { proto: 'dhcpv6' }, { password: 'x' }, { username: 'x' },
    { script: 'x' }, { track_ip: ['10.1.2.3'] }, { gateway: '10.23.4.1' }, { enabled: 'true' },
    { mtu: 1400 }, { mtu: null }, { mtu: [] }, { mtu: '1279' }, { mtu: '1501' }, { mtu: '01400' },
    { mtu: ' 1400' }, { mtu: '+1400' }, { mtu: '1400.0' },
    { macaddr: null }, { macaddr: 1 }, { macaddr: [] }, { macaddr: '00:00:00:00:00:00' },
    { macaddr: 'ff:ff:ff:ff:ff:ff' }, { macaddr: '03:11:22:33:44:55' }, { macaddr: '02-11-22-33-44-55' },
    { r3g_dns: ['223.5.5.5'] }, { peerdns: false }, { peerdns: false, dns: [] }, ...badDns.map(dns => ({ dns })),
    ...Object.keys(dhcp).map(key => ({ [key]: undefined }))].map(change => ({ ...dhcp, ...change })),
  ...[{ password: '' }, { password: null }, { password: undefined }, { username: '' }, { username: '   ' },
    { username: 'x\n' }, { password: 'x'.repeat(129) }, { username: 'x'.repeat(129) }, { ipaddr: fixed.ipaddr }, { mtu: '1493' }]
    .map(change => ({ ...ppp, ...change })),
  ...[{ ipaddr: '10.23.4.0' }, { ipaddr: '10.23.4.255' }, { netmask: '255.255.1.0' }, { gateway: '10.23.4.255' },
    { gateway: '10.23.4.2' }, { gateway: '10.23.3.1' }, { gateway: undefined }, { password: 'x' },
    { ipaddr: '192.168.1.7', gateway: '192.168.1.8' }, { ipaddr: '192.168.2.7', gateway: '192.168.2.8', netmask: '255.255.0.0' },
    { peerdns: true }, { dns: [] }, { dns: undefined }, { peerdns: undefined, dns: undefined }]
    .map(change => ({ ...fixed, ...change })),
];

test('R3G v1 Multi-WAN: switch, policy generation, ownership, health and reversible updates', t => {
  const win = process.platform === 'win32';
  const tools = path.join(process.env.LOCALAPPDATA || '', 'Temp/opencode/r3g-tools');
  const uci = process.env.R3G_UCI_SOURCE || path.join(tools, 'uci-66127cd76c5d0bd46d5a90302cc6110f53a4e2f8');
  const prefix = path.join(tools, 'staging-win');
  const compiler = win ? path.join(tools, 'zig-x86_64-windows-0.14.1/zig.exe') : 'cc';
  const lib = path.join(prefix, 'lib/libjson-c.a');
  const pkg = !win && spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
  if (!fs.existsSync(path.join(uci, 'list.c')) || !fs.existsSync(path.join(uci, 'uci_config.h')))
    return t.skip('Requires an existing configured libuci source tree (R3G_UCI_SOURCE).');
  if (win ? !fs.existsSync(compiler) || !fs.existsSync(lib) : pkg.status !== 0 || spawnSync(compiler, ['--version']).status !== 0)
    return t.skip('Requires a host compiler and real json-c development library.');
  const util = load(path.join(uci, 'util.c'));
  const harness = String.raw`
#include "r3g.h"
#include <assert.h>
#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
#include <uci.h>
#include <uci_internal.h>
${util.slice(util.indexOf('__private void *uci_malloc'), util.indexOf('__private void uci_alloc_parse_context'))}
#include <list.c>
/* Fail on a filesystem lookup or delta operation. Only already-loaded,
 * absolute-path packages are managed by the real CGI. */
int uci_load(struct uci_context *c, const char *name, struct uci_package **p) {
    (void)c; (void)name; (void)p; abort();
}
int uci_parse_ptr(struct uci_context *c, struct uci_ptr *p, char *s) { (void)c; (void)p; (void)s; abort(); }
void uci_add_delta(struct uci_context *c, struct uci_list *l, int op, const char *s, const char *o, const char *v) {
    (void)c; (void)l; (void)op; (void)s; (void)o; (void)v; abort();
}
void uci_free_delta(struct uci_delta *d) { (void)d; abort(); }
struct changes { struct uci_package *packages[4]; size_t count; };
${definitions('validate.c', 'v_clean_string v_identifier v_ipv4 v_ipv6 v_netmask v_lan_pair v_mac')}
${definitions('config.c', 'fail invalid object_keys string_value string_field int_field option option_bool decimal option_integer named_section option_ptr set_option delete_option add_list delete_section replace_list ipv4_number ipv4_unicast ipv6_unicast host_ip_valid ipv4_subnets_overlap lan_address route_mask_valid firewall_mac_zone_options_safe')}
static bool wireless_checked, wireless_absent;
static bool conflicting_runtime, missing_runtime;
static bool path_exists(const char *path) {
    assert(!strcmp(path, "/etc/config/wireless")); return !wireless_absent;
}
static struct uci_package *load_optional_package(struct uci_context *c, const char *name) {
    if (!strcmp(name, "wireless")) wireless_checked = true;
    return uci_lookup_package(c, name);
}
static struct uci_package *load_package(struct uci_context *c, const char *name, struct api_error *e) {
    struct uci_package *p = load_optional_package(c, name); if (!p) fail(e, 500, "missing", "missing"); return p;
}
static bool missing, ubus_error, inactive, no_ping, clock_error, tracker_stopped, monitor_stopped;
static const char *pid_value = "501\n", *stamp_value = "95\n", *hotplug = "online\n";
static const char *since_value = "10\n", *route_status = "up\n", *tracker_state = "online\n", *started = "1\n";
static bool ntp_fixed_executable(const char *p) { return !strcmp(p, "/bin/ping") ? !no_ping : !missing && strstr(p, "mwan3"); }
static bool regular_config(const char *p) { return !strcmp(p, "/var/run/mwan3/active") ? !inactive : strstr(p, "/lib/mwan3/") == p; }
#ifndef CLOCK_BOOTTIME
#define CLOCK_BOOTTIME 7
#endif
static int test_clock(int id, struct timespec *now) {
    assert(id == CLOCK_BOOTTIME); now->tv_sec = 100; return clock_error ? -1 : 0;
}
#define clock_gettime test_clock
bool read_text(const char *path, char *out, size_t size) {
    const char *s = NULL;
    if (!strcmp(path, "/var/run/mwan3/iface_state/wan")) s = hotplug;
    else if (!strcmp(path, "/var/run/mwan3/iface_state/wan2")) s = "offline\n";
    else {
        bool second = strstr(path, "/wan2/") != NULL;
        assert(strstr(path, "/var/run/mwan3track/") == path);
        const char *file = strrchr(path, '/') + 1;
        if (!strcmp(file, "PID")) s = second ? "502\n" : pid_value;
        else if (!strcmp(file, "STARTED")) s = second ? "1\n" : started;
        else if (!strcmp(file, "TIME")) s = stamp_value;
        else if (!strcmp(file, "STATUS")) s = second ? "offline\n" : tracker_state;
        else if (!strcmp(file, second ? "OFFLINE" : "ONLINE")) s = since_value;
        else if (!strcmp(file, "ROUTE_STATUS")) { assert(!second); if (!route_status) return false; s = route_status; }
    }
    assert(s && strlen(s) < size); strcpy(out, s); return true;
}
int run_command(const char *const argv[], char *out, size_t size, unsigned timeout) {
    assert(!strcmp(argv[0], "/bin/ubus") && !strcmp(argv[3], "call") && !strcmp(argv[4], "service"));
    assert(!strcmp(argv[5], "list") && !strcmp(argv[6], "{\"name\":\"mwan3\"}") && !argv[7] && timeout == 4);
    const char *s = tracker_stopped ? ${literal({ mwan3: { instances: { track_wan: { running: false, pid: 501 } } } })} :
        monitor_stopped ? ${literal({ mwan3: { instances: { track_wan: { running: true, pid: 501 }, track_wan2: { running: true, pid: 502 }, rtmon_ipv4: { running: false } } } })} :
        ${literal({ mwan3: { instances: { track_wan: { running: true, pid: 501 }, track_wan2: { running: true, pid: 502 }, rtmon_ipv4: { running: true, pid: 503 } } } })};
    assert(size > strlen(s)); strcpy(out, s); return ubus_error;
}
json_object *ubus_call(const char *object, const char *method) {
    assert(!strcmp(object, "network.interface") && !strcmp(method, "dump"));
    if (missing_runtime) return NULL;
    return json_tokener_parse(conflicting_runtime ?
        ${literal({ interface: [
          { interface: 'lan', up: true, l3_device: 'br-lan', 'ipv4-address': [{ address: '192.168.1.1', mask: 24 }] },
          { interface: 'wan', up: true, l3_device: 'eth0.2', 'ipv4-address': [{ address: '192.168.1.5', mask: 24 }], route: [{ target: '0.0.0.0', mask: 0, nexthop: '192.168.1.254' }] },
          { interface: 'wan2', up: false } ] })} :
        ${literal({ interface: [
          { interface: 'lan', up: true, l3_device: 'br-lan', 'ipv4-address': [{ address: '192.168.1.1', mask: 24 }] },
          { interface: 'wan', up: false }, { interface: 'wan2', up: false } ] })});
}
#include "wan2_switch.inc"
#include "multiwan.inc"
#undef clock_gettime
static struct uci_context context;
static struct uci_package *net, *fw, *pools, *engine, *wifi;
static struct api_error error;
static int submissions;
static struct uci_package *package(const char *name) {
    struct uci_package *p = uci_alloc_package(&context, name);
    uci_list_add(&context.root, &p->e.list); return p;
}
static struct uci_section *section(struct uci_package *p, const char *type, const char *name) {
    struct uci_ptr ptr = { .p = p, .package = p->e.name, .section = name, .value = type };
    assert(uci_set(&context, &ptr) == UCI_OK && ptr.s); return ptr.s;
}
static void set(struct uci_section *s, const char *key, const char *value) { assert(set_option(&context, s, key, value, &error)); }
static const char *get(struct uci_package *p, const char *id, const char *key) {
    return option(&context, uci_lookup_section(&context, p, id), key, "");
}
static void submit(const char *text, int status) {
    struct changes ch = {0};
    json_object *body = parse_json_request(text, strlen(text)); assert(body);
    memset(&error, 0, sizeof(error)); wireless_checked = false; submissions++;
    bool ok = prepare_multiwan(&context, body, &ch, &error);
    if (error.status != status) fprintf(stderr, "Case %d: expected %d got %d %s\n", submissions, status, error.status, error.message);
    assert(ok == !status && error.status == status && !strstr(error.message, "private-password"));
    if (ok) assert(wireless_checked && ch.count == 4 && ch.packages[0] == net && ch.packages[1] == fw && ch.packages[2] == pools && ch.packages[3] == engine);
    else assert(!ch.count);
    json_object_put(body);
}
static void reject_enable(const char *code) {
    submit(${literal(dhcp)}, 409);
    assert(!strcmp(error.code, code) && !uci_lookup_section(&context, net, "wan2"));
    assert(!strcmp(get(net, "v1", "ports"), "3 2 6t") && !strcmp(get(engine, "globals", "enabled"), "0"));
}
static void check_probes(const char *expected) {
    char probes[64];
    for (int i = 0; i < 2; i++) {
        struct uci_section *tracker = uci_lookup_section(&context, engine, i ? "wan2" : "wan");
        assert(w2_words(&context, tracker, "track_ip", probes, sizeof(probes)) && !strcmp(probes, expected));
        assert(!strcmp(option(&context, tracker, "timeout", ""), "2") && !strcmp(option(&context, tracker, "interval", ""), "10"));
        assert(!strcmp(option(&context, tracker, "count", ""), "1") && !strcmp(option(&context, tracker, "reliability", ""), "1"));
    }
}
static void inspect(bool available, const char *port, const char *proto, const char *line1, const char *line2) {
    json_object *o = get_multiwan(&context, &error), *status = jget(o, "status");
    assert(o && json_object_object_length(o) == 21 && !has_key(o, "password"));
    assert(json_object_is_type(jget(o, "mtu"), json_type_string) && json_object_is_type(jget(o, "macaddr"), json_type_string));
    assert(json_object_is_type(jget(o, "dns"), json_type_array));
    assert(json_object_is_type(jget(o, "peerdns"), json_type_boolean));
    assert(json_object_is_type(jget(o, "failover_wan"), json_type_boolean));
    assert(json_object_is_type(jget(o, "failover_wan2"), json_type_boolean));
    if (!*port) {
        assert(!json_object_array_length(jget(o, "dns")));
        assert(jbool(o, "peerdns", false));
        assert(jbool(o, "failover_wan", false) && jbool(o, "failover_wan2", false));
    }
    assert(!strstr(json_object_to_json_string(o), "private-password"));
    assert(jbool(o, "available", !available) == available && !!*jstr(o, "reason") == !available);
    assert(jbool(o, "enabled", !*port) == !!*port && !strcmp(jstr(o, "port"), port) && !strcmp(jstr(o, "proto"), proto));
    assert(jbool(o, "password_set", false) == !strcmp(proto, "pppoe"));
    assert(!strcmp(jstr(status, "wan"), line1) && !strcmp(jstr(status, "wan2"), line2));
    assert(json_object_get_int(jget(o, "weight1")) == 1 && json_object_get_int(jget(o, "weight2")) == (*port ? 100 : 1));
    if (!strcmp(proto, "pppoe")) assert(!strcmp(jstr(o, "username"), "acct@isp") && !strcmp(jstr(o, "primary"), "wan2"));
    if (!strcmp(proto, "static")) assert(!strcmp(jstr(o, "ipaddr"), "10.23.4.2") && !strcmp(jstr(o, "mode"), "balance"));
    json_object_put(o);
}
static struct uci_section *lookup(struct uci_package *p, const char *name) {
    struct uci_section *s = uci_lookup_section(&context, p, name);
    assert(s); return s;
}
static void legacy_failover_schema(void) {
    struct uci_section *globals = lookup(engine, "globals");
    assert(delete_option(&context, globals, "r3g_failover_wan", &error));
    assert(delete_option(&context, globals, "r3g_failover_wan2", &error));
    /* Old main-table metrics were fixed even when WAN2 was primary. */
    set(lookup(net, "wan"), "metric", "10");
    set(lookup(net, "wan2"), "metric", "20");
}
static void legacy_schema(void) {
    legacy_failover_schema();
    assert(delete_section(&context, lookup(engine, "r3g_smartdns"), &error));
    set(lookup(net, "wan2"), "peerdns", "0");
}
static void reject_schema(const char *request) {
    const char *metric = !strcmp(get(net, "wan", "metric"), "20") ? "20" : "10";
    inspect(false, "", "dhcp", "unknown", "unknown");
    submit(request, 409); assert(!strcmp(error.code, "multiwan_conflict"));
    submit(${literal(off)}, 409); assert(!strcmp(error.code, "multiwan_conflict"));
    assert(!strcmp(get(net, "wan", "metric"), metric) && !strcmp(get(engine, "globals", "enabled"), "1"));
}
static void check_schema(const char *peerdns) {
    const char *rules[] = {"r3g_lan", "r3g_smartdns", "r3g_dns_tcp", "r3g_dns_udp", "r3g_ike", "r3g_esp"};
    struct uci_element *el;
    size_t i = 0;
    uci_foreach_element(&engine->sections, el) {
        if (strcmp(uci_to_section(el)->type, "rule")) continue;
        assert(i < sizeof(rules) / sizeof(rules[0]) && !strcmp(el->name, rules[i]));
        ++i;
    }
    assert(i == sizeof(rules) / sizeof(rules[0]));
    assert(!strcmp(get(engine, "r3g_smartdns", "use_policy"), "r3g_both"));
    assert(!strcmp(get(engine, "r3g_smartdns", "proto"), "all"));
    assert(!strcmp(get(engine, "r3g_smartdns", "fwmark"), "0x10000000"));
    assert(!strcmp(get(engine, "r3g_smartdns", "fwmask"), "0x10000000"));
    assert(!strcmp(get(net, "wan2", "peerdns"), peerdns));
}
static void check_legacy_schema(struct uci_section *wan) {
    const char *configs[] = {${literal(dhcp)}, ${literal(ppp)}, ${literal(fixed)}};
    const char *protos[] = {"dhcp", "pppoe", "static"};
    set(wan, "metric", "42");
    for (size_t i = 0; i < sizeof(configs) / sizeof(configs[0]); ++i) {
        const char *request = i == 1 ? ${literal({ ...ppp, password: undefined })} : configs[i];
        const char *peerdns = "0";
        submit(configs[i], 0); legacy_schema();
        inspect(true, "lan1", protos[i], "online", "offline");
        assert(!uci_lookup_section(&context, engine, "r3g_smartdns") && !strcmp(get(net, "wan2", "peerdns"), "0"));
        submit(request, 0); check_schema(peerdns);
        if (i == 1) assert(!strcmp(get(net, "wan2", "password"), "private-password"));
        submit(request, 0); inspect(true, "lan1", protos[i], "online", "offline");

        legacy_schema(); missing = true; submit(${literal(off)}, 0); missing = false;
        assert(!uci_lookup_section(&context, net, "wan2") && !uci_lookup_section(&context, pools, "wan2"));
        assert(!strcmp(get(net, "wan", "metric"), "42") && !strcmp(get(net, "v1", "ports"), "3 2 6t"));
        assert(!strcmp(get(engine, "globals", "enabled"), "0") && !uci_lookup_section(&context, engine, "r3g_smartdns"));
        inspect(true, "", "dhcp", "unknown", "unknown");
    }

    submit(configs[0], 0);
    struct uci_section *wan2 = lookup(net, "wan2"), *smartdns = lookup(engine, "r3g_smartdns");
    set(wan2, "peerdns", "1");
    inspect(true, "lan1", "dhcp", "online", "offline");
    set(smartdns, "fwmark", "0x20000000"); reject_schema(configs[0]);
    assert(!strcmp(get(engine, "r3g_smartdns", "fwmark"), "0x20000000"));
    set(smartdns, "fwmark", "0x10000000");
    submit(configs[0], 0); check_schema("1");
    wan2 = lookup(net, "wan2");
    legacy_schema();
    set(wan2, "peerdns", "1"); reject_schema(configs[0]); /* mixed versions in the other direction */
    assert(!uci_lookup_section(&context, engine, "r3g_smartdns") && !strcmp(get(net, "wan2", "peerdns"), "1"));
    assert(delete_option(&context, wan2, "peerdns", &error)); reject_schema(configs[0]);
    assert(add_list(&context, wan2, "peerdns", "0", &error)); reject_schema(configs[0]);
    set(wan2, "peerdns", "0");

    struct uci_section *rule = lookup(engine, "r3g_dns_udp");
    set(rule, "dest_port", "53"); reject_schema(configs[0]);
    assert(!strcmp(get(engine, "r3g_dns_udp", "dest_port"), "53"));
    set(rule, "dest_port", "53,853");
    struct uci_section *foreign = section(engine, "rule", "foreign");
    reject_schema(configs[0]); assert(lookup(engine, "foreign") == foreign);
    assert(delete_section(&context, foreign, &error));
    assert(uci_reorder_section(&context, rule, 8) == UCI_OK);
    reject_schema(configs[0]);
    assert(uci_reorder_section(&context, rule, 9) == UCI_OK);
    struct uci_section *route = section(net, "route", "legacy_in_use");
    set(route, "interface", "wan2"); set(route, "target", "198.51.100.0/24");
    submit(${literal(off)}, 409); assert(!strcmp(error.code, "wan2_in_use"));
    assert(!uci_lookup_section(&context, engine, "r3g_smartdns") && !strcmp(get(net, "wan2", "peerdns"), "0"));
    assert(delete_section(&context, route, &error));
    submit(${literal(off)}, 0);
}
static void check_link_options(const char *mtu, const char *mac, bool pppoe) {
    struct uci_section *dev = uci_lookup_section(&context, net, "r3g_wan2_device");
    assert(!!dev == !!uci_lookup_section(&context, net, "wan2"));
    assert(!strcmp(get(net, "wan2", "mtu"), pppoe ? mtu : ""));
    assert(!*get(net, "wan2", "macaddr"));
    if (dev) {
        assert(!strcmp(dev->type, "device") && !strcmp(get(net, dev->e.name, "name"), "eth0.3"));
        assert(!strcmp(get(net, dev->e.name, "r3g_wan2"), "1"));
        assert(!strcmp(get(net, dev->e.name, "mtu"), pppoe ? "" : mtu));
        assert(!strcmp(get(net, dev->e.name, "macaddr"), mac));
    }
    assert(!*get(net, "wan", "mtu") && !*get(net, "bridge", "mtu"));
    assert(!*get(net, "wan", "macaddr") && !*get(net, "bridge", "macaddr"));
    json_object *out = get_multiwan(&context, &error);
    assert(out && jbool(out, "available", false));
    assert(!strcmp(jstr(out, "mtu"), mtu) && !strcmp(jstr(out, "macaddr"), mac));
    json_object_put(out);
}
static void check_link_schema(void) {
    const char *mac = ${JSON.stringify(wan2Mac)};
    const char *dhcp_mac = ${literal({ ...dhcp, macaddr: wan2Mac })};
    const char *dhcp_both = ${literal({ ...dhcp, macaddr: wan2Mac, mtu: '1500' })};
    struct uci_section *dev = section(net, "device", "r3g_wan2_device");
    set(dev, "name", "eth0.3");
    submit(dhcp_mac, 409); assert(lookup(net, "r3g_wan2_device") == dev);
    submit(${literal(off)}, 409); assert(lookup(net, "r3g_wan2_device") == dev);
    assert(delete_section(&context, dev, &error));

    submit(${literal(dhcp)}, 0); check_link_options("", "", false);
    assert(delete_section(&context, lookup(net, "r3g_wan2_device"), &error));
    inspect(true, "lan1", "dhcp", "online", "offline"); /* pre-MTU/MAC profile */
    submit(dhcp_mac, 409); assert(!strcmp(error.code, "wan2_device_migration"));
    submit(${literal({ ...dhcp, mtu: '1450' })}, 409); assert(!strcmp(error.code, "wan2_device_migration"));
    assert(!uci_lookup_section(&context, net, "r3g_wan2_device"));
    assert(!strcmp(get(net, "v1", "ports"), "2 6t") && !strcmp(get(engine, "globals", "enabled"), "1"));
    submit(${literal(dhcp)}, 0); check_link_options("", "", false);
    submit(dhcp_both, 0); check_link_options("1500", mac, false);
    submit(${literal(off)}, 0); check_link_options("", "", false);

    dev = section(net, "device", "wan1_dev"); set(dev, "name", "eth0.2");
    set(dev, "macaddr", "02:12:34:ab:cd:ef");
    submit(dhcp_mac, 409); assert(!strcmp(error.code, "wan2_mac_conflict"));
    assert(!uci_lookup_section(&context, net, "wan2"));
    set(dev, "macaddr", "02:12:34:ab:cd:ee");
    set(lookup(net, "bridge"), "macaddr", mac);
    submit(dhcp_mac, 409); assert(!strcmp(error.code, "wan2_mac_conflict"));
    assert(delete_option(&context, lookup(net, "bridge"), "macaddr", &error));
    set(lookup(net, "wan"), "macaddr", mac);
    submit(dhcp_mac, 409); assert(!strcmp(error.code, "wan2_mac_conflict"));
    assert(delete_option(&context, lookup(net, "wan"), "macaddr", &error));
    struct uci_section *lan_device = section(net, "device", "lan_dev"); set(lan_device, "name", "eth0.1");
    set(lan_device, "macaddr", mac);
    submit(dhcp_mac, 409); assert(!strcmp(error.code, "wan2_mac_conflict"));
    assert(delete_section(&context, lan_device, &error));

    submit(dhcp_both, 0); check_link_options("1500", mac, false);
    submit(${literal(dhcp)}, 0); check_link_options("1500", mac, false);
    submit(${literal(ppp)}, 400); check_link_options("1500", mac, false);
    submit(${literal({ ...ppp, mtu: '1492' })}, 0); check_link_options("1492", mac, true);
    submit(${literal({ ...ppp, password: undefined, macaddr: '' })}, 0); check_link_options("1492", "", true);
    assert(!strcmp(get(net, "wan2", "password"), "private-password"));
    submit(${literal(fixed)}, 0); check_link_options("1492", "", false);
    submit(${literal({ ...fixed, mtu: '', macaddr: wan2Mac })}, 0); check_link_options("", mac, false);
    submit(dhcp_mac, 0); check_link_options("", mac, false);

    struct uci_section *owned = lookup(net, "r3g_wan2_device");
    set(owned, "foreign", "1"); reject_schema(dhcp_mac);
    assert(delete_option(&context, owned, "foreign", &error));
    set(owned, "name", "eth0.2"); reject_schema(dhcp_mac); set(owned, "name", "eth0.3");
    set(owned, "mtu", "9000"); reject_schema(dhcp_mac);
    assert(delete_option(&context, owned, "mtu", &error));
    set(owned, "macaddr", "ff:ff:ff:ff:ff:ff"); reject_schema(dhcp_mac); set(owned, "macaddr", mac);
    assert(add_list(&context, owned, "macaddr", "02:12:34:ab:cd:11", &error)); reject_schema(dhcp_mac);
    set(owned, "macaddr", mac);
    struct uci_section *wan2 = lookup(net, "wan2");
    set(wan2, "mtu", "1280"); reject_schema(dhcp_mac); assert(delete_option(&context, wan2, "mtu", &error));
    set(wan2, "macaddr", mac); reject_schema(dhcp_mac); assert(delete_option(&context, wan2, "macaddr", &error));
    struct uci_section *other = section(net, "device", "foreign_vlan");
    set(other, "name", "eth0.3"); reject_schema(dhcp_mac);
    set(other, "name", "eth0.+3"); reject_schema(dhcp_mac);
    set(other, "name", "eth0. 3"); reject_schema(dhcp_mac);
    assert(delete_section(&context, other, &error));
    set(dev, "macaddr", mac); /* External change after WAN2 was already saved. */
    submit(${literal(dhcp)}, 409); assert(!strcmp(error.code, "wan2_mac_conflict"));
    submit(${literal({ ...dhcp, macaddr: '' })}, 0); check_link_options("", "", false);
    assert(lookup(net, "r3g_wan2_device") == owned); /* Clearing applies a neutral explicit device. */
    set(dev, "macaddr", "02:12:34:ab:cd:ee");
    submit(${literal({ ...ppp, mtu: '1280' })}, 0); check_link_options("1280", "", true);
    owned = lookup(net, "r3g_wan2_device");
    set(owned, "mtu", "1280"); reject_schema(dhcp_mac); assert(delete_option(&context, owned, "mtu", &error));
    assert(delete_section(&context, owned, &error)); reject_schema(dhcp_mac);
    owned = section(net, "device", "r3g_wan2_device"); set(owned, "name", "eth0.3"); set(owned, "r3g_wan2", "1");
    set(owned, "ipv6", "0");
    submit(${literal(off)}, 0);
    assert(!uci_lookup_section(&context, net, "r3g_wan2_device") && !uci_lookup_section(&context, net, "wan2"));
    assert(!strcmp(get(net, "v1", "ports"), "3 2 6t") && !strcmp(get(net, "wan1_dev", "macaddr"), "02:12:34:ab:cd:ee"));
    assert(delete_section(&context, dev, &error));
    check_link_options("", "", false);
}
static void check_dns_list(struct uci_option *list, const char *const *expected, size_t count) {
    if (!count) { assert(!list); return; }
    struct uci_element *el;
    size_t i = 0;
    assert(list && list->type == UCI_TYPE_LIST);
    uci_foreach_element(&list->v.list, el) {
        assert(i < count && !strcmp(el->name, expected[i]));
        ++i;
    }
    assert(i == count);
}
static void check_dns(const char *const *expected, size_t count, bool peer, bool native) {
    struct uci_section *second = uci_lookup_section(&context, net, "wan2");
    struct uci_option *stored = second ? uci_lookup_option(&context, second, "r3g_dns") : NULL;
    json_object *out = get_multiwan(&context, &error), *dns = jget(out, "dns");
    assert(out && jbool(out, "available", false) && json_object_is_type(dns, json_type_array));
    assert(json_object_is_type(jget(out, "peerdns"), json_type_boolean) && jbool(out, "peerdns", !peer) == peer);
    assert(json_object_array_length(dns) == count);
    assert(!uci_lookup_option(&context, lookup(net, "wan"), "r3g_dns"));
    assert(!strcmp(get(net, "wan", "dns"), "9.9.9.9"));
    if (second) {
        assert(!strcmp(get(net, "wan2", "peerdns"), peer ? "1" : "0"));
        check_dns_list(uci_lookup_option(&context, second, "dns"), expected, native ? count : 0);
        assert(!uci_lookup_option(&context, lookup(net, "r3g_wan2_device"), "r3g_dns"));
    }
    check_dns_list(stored, expected, count);
    for (size_t i = 0; i < count; ++i) {
        json_object *entry = json_object_array_get_idx(dns, i);
        assert(json_object_is_type(entry, json_type_string) && !strcmp(json_object_get_string(entry), expected[i]));
    }
    json_object_put(out);
}
static void check_dns_schema(struct uci_section *wan) {
    const char *const initial[] = {${wan2Dns.map(addr => JSON.stringify(addr)).join(', ')}};
    const char *const next[] = {"1.1.1.1"};
    const char *const last[] = {"8.8.8.8", "119.29.29.29"};
    const char *enable = ${literal({ ...dhcp, peerdns: false, dns: wan2Dns })};
    const char *clear = ${literal({ ...dhcp, peerdns: true, dns: [] })};
    const char *malformed = ${literal({ ...dhcp, dns: ['1.1.1.1\u0000x'] })};
    struct uci_section *second;
    struct uci_option *stored;
    set(wan, "dns", "9.9.9.9");
    check_dns(NULL, 0, true, true);
    assert(!parse_json_request(malformed, strlen(malformed)));

    submit(${literal(dhcp)}, 0);
    second = lookup(net, "wan2");
    check_dns(NULL, 0, true, true); /* A fresh dynamic profile negotiates peer DNS. */
    submit(${literal({ ...dhcp, peerdns: false })}, 400); check_dns(NULL, 0, true, true);
    submit(enable, 0); check_dns(initial, 4, false, true);
    stored = uci_lookup_option(&context, second, "r3g_dns");
    missing = true;
    json_object *unavailable = get_multiwan(&context, &error);
    assert(unavailable && !jbool(unavailable, "available", true) && jbool(unavailable, "enabled", false));
    assert(json_object_array_length(jget(unavailable, "dns")) == 4);
    assert(json_object_is_type(jget(unavailable, "peerdns"), json_type_boolean) && !jbool(unavailable, "peerdns", true));
    json_object_put(unavailable);
    missing = false;
    submit(${literal(dhcp)}, 0); check_dns(initial, 4, false, true);
    submit(${literal({ ...dhcpWan2, mode: 'balance', failover_wan: false, failover_wan2: false })}, 0);
    check_dns(initial, 4, false, true);
    submit(${literal(ppp)}, 0); check_dns(initial, 4, false, true);
    submit(${literal(fixedPolicy)}, 0); check_dns(initial, 4, false, true);
    assert(stored == uci_lookup_option(&context, second, "r3g_dns"));
    submit(${literal({ ...ppp, dns: ['1.1.1.1'] })}, 0); check_dns(next, 1, false, true);
    assert(!strcmp(get(net, "wan2", "password"), "private-password"));
    submit(${literal({ ...ppp, password: undefined, dns: ['1.1.1.1', '1.1.1.1'] })}, 400); check_dns(next, 1, false, true);
    submit(${literal({ ...fixed, dns: ['fe80::53'] })}, 400); check_dns(next, 1, false, true);
    submit(${literal({ ...fixed, dns: ['8.8.8.8', '119.29.29.29'] })}, 0); check_dns(last, 2, false, true);
    submit(${literal({ ...fixed, dns: [] })}, 400); check_dns(last, 2, false, true);
    submit(${literal({ ...fixed, peerdns: true })}, 400); check_dns(last, 2, false, true);
    submit(clear, 0); check_dns(NULL, 0, true, true);

    set(second, "r3g_dns", "1.1.1.1"); reject_schema(clear);
    assert(!strcmp(get(net, "wan2", "r3g_dns"), "1.1.1.1"));
    assert(delete_option(&context, second, "r3g_dns", &error));
    assert(add_list(&context, second, "r3g_dns", "127.0.0.53", &error)); reject_schema(enable);
    assert(delete_option(&context, second, "r3g_dns", &error));
    assert(add_list(&context, second, "r3g_dns", "1.1.1.1", &error));
    assert(add_list(&context, second, "r3g_dns", "1.1.1.1", &error)); reject_schema(enable);
    assert(delete_option(&context, second, "r3g_dns", &error));
    submit(enable, 0);
    assert(add_list(&context, second, "r3g_dns", "8.8.8.8", &error)); reject_schema(clear);
    assert(delete_option(&context, second, "r3g_dns", &error));
    reject_schema(enable); /* Never adopt a native-only DNS list. */
    assert(delete_option(&context, second, "dns", &error));
    assert(add_list(&context, second, "dns", "1.1.1.1", &error)); reject_schema(enable);
    assert(uci_lookup_option(&context, second, "dns"));
    assert(delete_option(&context, second, "dns", &error));
    submit(enable, 0); check_dns(initial, 4, false, true);
    set(second, "dns", "223.5.5.5"); reject_schema(enable);
    assert(!strcmp(get(net, "wan2", "dns"), "223.5.5.5"));
    assert(delete_option(&context, second, "dns", &error));
    assert(add_list(&context, second, "dns", "1.1.1.1", &error)); reject_schema(enable);
    assert(delete_option(&context, second, "dns", &error));
    check_dns(initial, 4, false, false); /* Legacy metadata-only profiles stay inert on unrelated saves. */
    submit(${literal(dhcp)}, 0); check_dns(initial, 4, false, false);
    set(second, "peerdns", "1"); reject_schema(enable); /* Metadata-only auto DNS is not an owned profile. */
    assert(!strcmp(get(net, "wan2", "peerdns"), "1"));
    set(second, "peerdns", "0"); check_dns(initial, 4, false, false);
    submit(${literal({ ...dhcp, peerdns: false })}, 0); check_dns(initial, 4, false, true);
    submit(${literal({ ...dhcp, peerdns: true })}, 0); check_dns(initial, 4, true, true);
    submit(${literal(dhcp)}, 0); check_dns(initial, 4, true, true);
    submit(${literal(fixedPolicy)}, 400); check_dns(initial, 4, true, true);
    submit(${literal(off)}, 0); check_dns(NULL, 0, true, true);
    submit(${literal(dhcp)}, 0); check_dns(NULL, 0, true, true);
    submit(${literal(off)}, 0); check_dns(NULL, 0, true, true);
    assert(delete_option(&context, wan, "dns", &error));
}
static void check_failover_response(const char *mode, const char *primary, bool first, bool second) {
    json_object *o = get_multiwan(&context, &error);
    assert(o && jbool(o, "available", false) && jbool(o, "enabled", false));
    assert(!strcmp(jstr(o, "mode"), mode) && !strcmp(jstr(o, "primary"), primary));
    assert(json_object_is_type(jget(o, "failover_wan"), json_type_boolean) && jbool(o, "failover_wan", !first) == first);
    assert(json_object_is_type(jget(o, "failover_wan2"), json_type_boolean) && jbool(o, "failover_wan2", !second) == second);
    json_object_put(o);
}
static void check_main_metrics(const char *first, const char *second) {
    assert(!strcmp(get(net, "wan", "metric"), first) && !strcmp(get(net, "wan2", "metric"), second));
}
static void check_failover_policy(const char *mode, const char *primary, bool first, bool second, const char *members, bool peer) {
    struct uci_section *policy = lookup(engine, "r3g_both");
    struct uci_section *fixed_policy = lookup(engine, "r3g_primary");
    struct uci_option *list = uci_lookup_option(&context, policy, "use_member");
    char words[64];
    bool wan_primary = !strcmp(primary, "wan"), balance = !strcmp(mode, "balance");
    assert(!strcmp(get(engine, "globals", "r3g_primary"), primary));
    assert(!strcmp(get(engine, "globals", "r3g_failover_wan"), first ? "1" : "0"));
    assert(!strcmp(get(engine, "globals", "r3g_failover_wan2"), second ? "1" : "0"));
    assert(!strcmp(get(engine, "r3g_both", "last_resort"), "unreachable"));
    assert(list && list->type == UCI_TYPE_LIST);
    assert(w2_words(&context, policy, "use_member", words, sizeof(words)) && !strcmp(words, members));
    assert(!strcmp(get(engine, "r3g_m1", "metric"), wan_primary || balance ? "1" : "2"));
    assert(!strcmp(get(engine, "r3g_m2", "metric"), !wan_primary || balance ? "1" : "2"));
    assert(!strcmp(get(engine, "r3g_m1", "weight"), "1") && !strcmp(get(engine, "r3g_m2", "weight"), "100"));
    check_main_metrics(wan_primary ? "10" : "20", wan_primary ? "20" : "10");
    assert(!uci_lookup_option(&context, lookup(net, "wan"), "defaultroute"));
    assert(!uci_lookup_option(&context, lookup(net, "wan2"), "defaultroute"));
    check_schema(peer ? "1" : "0");
    assert(w2_words(&context, fixed_policy, "use_member", words, sizeof(words)) && !strcmp(words, "r3g_m1"));
    assert(!strcmp(get(engine, "r3g_ike", "use_policy"), "r3g_primary"));
    assert(!strcmp(get(engine, "r3g_esp", "use_policy"), "r3g_primary"));
    check_failover_response(mode, primary, first, second);
}
static void check_failover_schema(struct uci_section *wan) {
    const char *wan1 = ${literal(dhcp)}, *wan2 = ${literal(dhcpWan2)};
    const char *both = "r3g_m1 r3g_m2";
    const char *flags[] = {"r3g_failover_wan", "r3g_failover_wan2"};
    const char *duplicate = ${JSON.stringify(duplicatePrimary)};
    assert(!parse_json_request(duplicate, strlen(duplicate)));

    set(wan, "metric", "73");
    ${routingCases.map(({ request, members }) => `submit(${literal(request)}, 0);
    check_failover_policy("${request.mode}", "${request.primary}", ${request.failover_wan}, ${request.failover_wan2}, "${members}", true);`).join('\n    ')}
    submit(wan1, 0); check_failover_policy("failover", "wan", true, true, both, true);
    submit(${literal({ ...dhcp, failover_wan: false })}, 0);
    check_failover_policy("failover", "wan", false, true, "r3g_m1", true);
    submit(wan2, 0); check_failover_policy("failover", "wan2", false, true, both, true);
    submit(${literal({ ...dhcpWan2, failover_wan2: false })}, 0);
    check_failover_policy("failover", "wan2", false, false, "r3g_m2", true);
    submit(${literal({ ...dhcpWan2, failover_wan: true })}, 0);
    check_failover_policy("failover", "wan2", true, false, "r3g_m2", true);
    submit(wan1, 0); check_failover_policy("failover", "wan", true, false, both, true);
    submit(wan2, 0); check_failover_policy("failover", "wan2", true, false, "r3g_m2", true);
    submit(${literal({ ...fixed, primary: 'wan2', failover_wan: false, failover_wan2: false })}, 0);
    check_failover_policy("balance", "wan2", false, false, both, false);
    submit(${literal(fixed)}, 0); check_failover_policy("balance", "wan", false, false, both, false);
    submit(wan1, 0); check_failover_policy("failover", "wan", false, false, "r3g_m1", false);

    /* Both saved flags must be scalar UCI strings, and their policy must match. */
    struct uci_section *globals = lookup(engine, "globals");
    for (size_t i = 0; i < sizeof(flags) / sizeof(flags[0]); ++i) {
        assert(delete_option(&context, globals, flags[i], &error)); reject_schema(wan1);
        set(globals, flags[i], "2"); reject_schema(wan1);
        set(globals, flags[i], "false"); reject_schema(wan1);
        assert(delete_option(&context, globals, flags[i], &error));
        assert(add_list(&context, globals, flags[i], "0", &error)); reject_schema(wan1);
        set(globals, flags[i], "0");
    }
    struct uci_section *policy = lookup(engine, "r3g_both");
    assert(add_list(&context, policy, "use_member", "r3g_m2", &error)); reject_schema(wan1);
    struct uci_ptr extra = option_ptr(&context, policy, "use_member", "r3g_m2");
    assert(uci_del_list(&context, &extra) == UCI_OK);
    check_failover_policy("failover", "wan", false, false, "r3g_m1", false);

    submit(${literal({ ...ppp, failover_wan: true, failover_wan2: true })}, 0);
    check_failover_policy("failover", "wan2", true, true, both, false);
    /* The fixed metric pair is only valid for WAN2 primary with the old schema. */
    set(wan, "metric", "10"); set(lookup(net, "wan2"), "metric", "20");
    reject_schema(wan2); check_main_metrics("10", "20");
    legacy_failover_schema();
    check_failover_response("failover", "wan2", true, true);
    check_main_metrics("10", "20");
    assert(!uci_lookup_option(&context, lookup(engine, "globals"), flags[0]));
    assert(!uci_lookup_option(&context, lookup(engine, "globals"), flags[1]));
    submit(${literal({ ...ppp, password: undefined })}, 0);
    check_failover_policy("failover", "wan2", true, true, both, false);
    assert(!strcmp(get(engine, "globals", "r3g_saved_metric"), "73"));
    assert(!strcmp(get(net, "wan2", "password"), "private-password"));
    submit(${literal(off)}, 0);
    assert(!strcmp(get(net, "wan", "metric"), "73") && !uci_lookup_section(&context, net, "wan2"));

    /* Older WAN2-default balance profiles kept WAN first in the main table. */
    const char *balance_wan2 = ${literal({ ...fixed, primary: 'wan2' })};
    set(wan, "metric", "0");
    submit(balance_wan2, 0);
    legacy_failover_schema(); check_failover_response("balance", "wan2", true, true);
    check_main_metrics("10", "20");
    submit(balance_wan2, 0); check_failover_policy("balance", "wan2", true, true, both, false);
    submit(${literal(off)}, 0);
    assert(!strcmp(get(net, "wan", "metric"), "0") && !uci_lookup_section(&context, net, "wan2"));
    assert(delete_option(&context, wan, "metric", &error));

    /* A fresh enable defaults each omitted flag, and old profiles can detach without a save. */
    submit(${literal({ ...dhcpWan2, failover_wan: false })}, 0);
    check_failover_policy("failover", "wan2", false, true, both, true);
    submit(${literal({ ...dhcpWan2, failover_wan: true })}, 0);
    legacy_failover_schema();
    submit(${literal(off)}, 0);
    assert(!uci_lookup_option(&context, wan, "metric") && !uci_lookup_section(&context, net, "wan2"));
    inspect(true, "", "dhcp", "unknown", "unknown");
}
int main(void) {
    (void)w2_ipv6_prepare; /* Exercised in the separate switch/IPv6 harness. */
    uci_list_init(&context.root);
    net = package("network"); fw = package("firewall"); pools = package("dhcp"); engine = package("mwan3"); wifi = package("wireless");
    struct uci_section *s = section(net, "switch", "sw");
    set(s, "name", "switch0"); set(s, "reset", "1"); set(s, "enable_vlan", "1");
    s = section(net, "switch_vlan", "v1"); set(s, "device", "switch0"); set(s, "vlan", "1"); set(s, "ports", "3 2 6t");
    s = section(net, "switch_vlan", "v2"); set(s, "device", "switch0"); set(s, "vlan", "2"); set(s, "ports", "1 6t");
    s = section(net, "device", "bridge"); set(s, "name", "br-lan"); set(s, "type", "bridge"); set(s, "ports", "eth0.1");
    s = section(net, "interface", "lan"); set(s, "device", "br-lan"); set(s, "proto", "static");
    set(s, "ipaddr", "192.168.1.1"); set(s, "netmask", "255.255.255.0");
    struct uci_section *wan = section(net, "interface", "wan"); set(wan, "device", "eth0.2"); set(wan, "proto", "dhcp");
    s = section(fw, "defaults", "defaults"); set(s, "flow_offloading", "0"); set(s, "flow_offloading_hw", "0");
    s = section(fw, "zone", "inside"); set(s, "name", "lan"); set(s, "network", "lan"); set(s, "input", "ACCEPT");
    s = section(fw, "zone", "outside"); set(s, "name", "wan"); set(s, "network", "wan wan6");
    set(s, "input", "REJECT"); set(s, "forward", "REJECT"); set(s, "masq", "1");
    s = section(engine, "globals", "globals"); set(s, "enabled", "0"); set(s, "mmx_mask", "0x3F00");
    inspect(true, "", "dhcp", "unknown", "unknown");
    ${bad.map(value => `submit(${literal(value)}, 400);`).join('\n    ')}
    missing = true; inspect(false, "", "dhcp", "unknown", "unknown"); submit(${literal(dhcp)}, 409); missing = false;
    no_ping = true; inspect(false, "", "dhcp", "unknown", "unknown"); submit(${literal(dhcp)}, 409); no_ping = false;
    missing_runtime = true; reject_enable("wan2_unverified"); missing_runtime = false;
    conflicting_runtime = true; reject_enable("wan2_overlap"); conflicting_runtime = false;
    set(s, "unmanaged", "1"); submit(${literal(dhcp)}, 409); assert(delete_option(&context, s, "unmanaged", &error));
    s = section(engine, "rule", "external"); submit(${literal(dhcp)}, 409); submit(${literal(off)}, 409);
    assert(delete_section(&context, s, &error));
    s = section(wifi, "wifi-iface", "ap"); set(s, "network", "wan2"); submit(${literal(dhcp)}, 409);
    assert(wireless_checked && !uci_lookup_section(&context, net, "wan2")); set(s, "network", "lan");
    uci_list_del(&wifi->e.list); wireless_absent = true; reject_enable("multiwan_wireless");
    wireless_absent = false; reject_enable("multiwan_wireless"); uci_list_add(&context.root, &wifi->e.list);
    set(wan, "defaultroute", "0"); submit(${literal(dhcp)}, 409); assert(delete_option(&context, wan, "defaultroute", &error));
    set(wan, "metric", "4294967296"); submit(${literal(dhcp)}, 409); assert(delete_option(&context, wan, "metric", &error));
    set(wan, "proto", "static"); set(wan, "ipaddr", "10.23.4.10"); set(wan, "netmask", "255.255.0.0"); set(wan, "gateway", "10.23.1.1");
    submit(${literal(fixed)}, 400); assert(!uci_lookup_section(&context, net, "wan2"));
    set(wan, "proto", "dhcp"); set(wan, "metric", "42");
    s = section(net, "route", "old_default"); set(s, "interface", "wan");
    const char *defaults[] = { "default", "0.0.0.0", "0.0.0.0/0", "0.0.0.0/00", "0.0.0.0/0.0.0.0", "192.0.2.1/0", NULL };
    for (int i = 0; defaults[i]; ++i) {
        set(s, "target", defaults[i]); reject_enable("multiwan_default_route");
    }
    set(s, "target", "0.0.0.0"); set(s, "netmask", "0.0.0.0"); reject_enable("multiwan_default_route");
    set(s, "netmask", "0"); reject_enable("multiwan_default_route");
    set(s, "target", "192.0.2.0/24"); reject_enable("multiwan_default_route");
    assert(delete_option(&context, s, "netmask", &error)); set(s, "target", "0.0.0.0/0"); set(s, "disabled", "1");
    s = section(net, "route", "specific"); set(s, "interface", "wan"); set(s, "target", "192.0.2.0/24");
    set(s, "table", "1"); reject_enable("multiwan_policy_conflict"); set(s, "table", "custom"); reject_enable("multiwan_policy_conflict");
    set(s, "table", "main");
    struct uci_section *lan = uci_lookup_section(&context, net, "lan");
    set(lan, "ip4table", "2"); reject_enable("multiwan_policy_conflict"); assert(delete_option(&context, lan, "ip4table", &error));
    set(wan, "ip4table", "100"); reject_enable("multiwan_policy_conflict"); assert(delete_option(&context, wan, "ip4table", &error));
    set(lan, "ip6table", "7");
    s = section(net, "policy", "other_policy"); reject_enable("multiwan_policy_conflict"); assert(delete_section(&context, s, &error));
    s = section(net, "table", "other_table"); reject_enable("multiwan_policy_conflict"); assert(delete_section(&context, s, &error));
    s = section(net, "rule", "policy_rule"); set(s, "lookup", "2"); reject_enable("multiwan_policy_conflict"); set(s, "disabled", "1");
    s = section(net, "rule6", "rule_v6"); set(s, "lookup", "100");
    s = section(net, "route6", "route_v6"); set(s, "target", "::/0"); set(s, "table", "100");
    submit(${literal(dhcp)}, 0); inspect(true, "lan1", "dhcp", "online", "offline");
    check_probes("223.5.5.5 119.29.29.29");
    assert(!strcmp(get(engine, "globals", "enabled"), "1") && !strcmp(get(engine, "globals", "r3g_saved_metric"), "42"));
    assert(!strcmp(get(net, "wan", "metric"), "10") && !strcmp(get(net, "wan2", "metric"), "20"));
    assert(!strcmp(get(net, "wan2", "ipv6"), "0") && !strcmp(get(net, "wan2", "peerdns"), "1"));
    assert(!strcmp(get(fw, "outside", "network"), "wan wan6 wan2") && !strcmp(get(pools, "wan2", "ignore"), "1"));
    assert(!strcmp(get(net, "v1", "ports"), "2 6t") && !strcmp(get(net, "r3g_wan2_vlan", "ports"), "3 6t"));
    assert(!strcmp(get(engine, "wan", "track_method"), "ping") && !strcmp(get(engine, "wan2", "family"), "ipv4"));
    assert(!strcmp(get(engine, "r3g_m1", "metric"), "1") && !strcmp(get(engine, "r3g_m2", "metric"), "2"));
    assert(!strcmp(get(engine, "r3g_lan", "src_iface"), "lan") && !strcmp(get(engine, "r3g_lan", "use_policy"), "r3g_both"));
    assert(!strcmp(get(engine, "r3g_dns_tcp", "dest_port"), "53,853") && !strcmp(get(engine, "r3g_dns_udp", "dest_port"), "53,853"));
    assert(!strcmp(get(engine, "r3g_dns_tcp", "proto"), "tcp") && !strcmp(get(engine, "r3g_dns_udp", "proto"), "udp"));
    assert(!strcmp(get(engine, "r3g_dns_tcp", "use_policy"), "r3g_both") && !strcmp(get(engine, "r3g_dns_udp", "use_policy"), "r3g_both"));
    assert(!strcmp(get(engine, "r3g_ike", "dest_port"), "500,4500") && !strcmp(get(engine, "r3g_esp", "proto"), "esp"));
    assert(!strcmp(get(engine, "r3g_ike", "use_policy"), "r3g_primary") && !strcmp(get(engine, "r3g_esp", "use_policy"), "r3g_primary"));
    assert(!strcmp(get(engine, "r3g_primary", "last_resort"), "unreachable"));
    struct uci_element *el; unsigned rules = 0;
    uci_foreach_element(&engine->sections, el) {
        struct uci_section *rule = uci_to_section(el);
        if (strcmp(rule->type, "rule")) continue;
        assert(strlen(el->name) <= 15 && !strcmp(get(engine, el->name, "family"), "ipv4"));
        assert(*get(engine, el->name, "src_iface") || *get(engine, el->name, "dest_port") || !strcmp(get(engine, el->name, "proto"), "esp") ||
               (!strcmp(el->name, "r3g_smartdns") && !strcmp(get(engine, el->name, "fwmark"), "0x10000000") &&
                !strcmp(get(engine, el->name, "fwmask"), "0x10000000")));
        rules++;
    }
    assert(rules == 6);
    inactive = true; inspect(true, "lan1", "dhcp", "unknown", "unknown"); inactive = false;
    missing = true; inspect(false, "lan1", "dhcp", "unknown", "unknown"); missing = false;
    stamp_value = "101\n"; inspect(true, "lan1", "dhcp", "unknown", "unknown"); stamp_value = "95\n";
    stamp_value = "65\n"; inspect(true, "lan1", "dhcp", "unknown", "unknown"); stamp_value = "95\n";
    stamp_value = "70\n"; inspect(true, "lan1", "dhcp", "online", "offline");
    stamp_value = "69\n"; inspect(true, "lan1", "dhcp", "unknown", "unknown");
    stamp_value = "95"; inspect(true, "lan1", "dhcp", "unknown", "unknown"); stamp_value = "95\n";
    since_value = "96\n"; inspect(true, "lan1", "dhcp", "unknown", "unknown"); since_value = "10\n";
    clock_error = true; inspect(true, "lan1", "dhcp", "unknown", "unknown"); clock_error = false;
    tracker_stopped = true; inspect(true, "lan1", "dhcp", "unknown", "unknown"); tracker_stopped = false;
    monitor_stopped = true; inspect(true, "lan1", "dhcp", "unknown", "offline"); monitor_stopped = false;
    route_status = "down\n"; inspect(true, "lan1", "dhcp", "unknown", "offline");
    route_status = NULL; inspect(true, "lan1", "dhcp", "unknown", "offline"); route_status = "up\n";
    started = "0\n"; inspect(true, "lan1", "dhcp", "unknown", "offline"); started = "1\n";
    tracker_state = hotplug = "connecting\n"; inspect(true, "lan1", "dhcp", "unknown", "offline"); tracker_state = hotplug = "online\n";
    pid_value = "503\n"; inspect(true, "lan1", "dhcp", "unknown", "offline"); pid_value = "501\n";
    hotplug = "offline\n"; inspect(true, "lan1", "dhcp", "unknown", "offline"); hotplug = "online\n";
    ubus_error = true; inspect(true, "lan1", "dhcp", "unknown", "unknown"); ubus_error = false;
    submit(${literal({ ...dhcp, port: 'lan2' })}, 409);
    s = uci_lookup_section(&context, net, "policy_rule"); set(s, "disabled", "0");
    submit(${literal(ppp)}, 409); assert(!strcmp(error.code, "multiwan_policy_conflict"));
    assert(!strcmp(get(net, "wan2", "proto"), "dhcp")); set(s, "disabled", "1");
    submit(${literal(ppp)}, 0); submit(${literal({ ...ppp, password: undefined })}, 0);
    assert(!strcmp(get(net, "wan2", "peerdns"), "1"));
    inspect(true, "lan1", "pppoe", "online", "offline"); assert(!strcmp(get(net, "wan2", "password"), "private-password"));
    assert(!strcmp(get(engine, "r3g_m1", "metric"), "2") && !strcmp(get(engine, "r3g_m2", "metric"), "1"));
    char members[64]; s = uci_lookup_section(&context, engine, "r3g_primary");
    assert(w2_words(&context, s, "use_member", members, sizeof(members)) && !strcmp(members, "r3g_m1"));
    submit(${literal(fixed)}, 0); inspect(true, "lan1", "static", "online", "offline");
    assert(!strcmp(get(net, "wan2", "peerdns"), "0"));
    assert(!*get(net, "wan2", "password") && !*get(net, "wan2", "username"));
    assert(!strcmp(get(engine, "r3g_m1", "metric"), "1") && !strcmp(get(engine, "r3g_m2", "metric"), "1"));
    submit(${literal(dhcp)}, 0); assert(!*get(net, "wan2", "ipaddr") && !*get(net, "wan2", "gateway"));
    s = section(fw, "redirect", "mapped"); set(s, "r3g_inlet", "wan2");
    submit(${literal(dhcp)}, 0); submit(${literal(off)}, 409); assert(delete_section(&context, s, &error));
    s = uci_lookup_section(&context, engine, "wan2"); assert(add_list(&context, s, "track_ip", "10.1.2.3", &error));
    submit(${literal(dhcp)}, 409); submit(${literal(off)}, 409);
    struct uci_ptr extra = option_ptr(&context, s, "track_ip", "10.1.2.3"); assert(uci_del_list(&context, &extra) == UCI_OK);
    s = uci_lookup_section(&context, engine, "r3g_dns_tcp"); set(s, "dest_port", "443");
    inspect(false, "", "dhcp", "unknown", "unknown"); submit(${literal(off)}, 409); assert(!strcmp(get(engine, "r3g_dns_tcp", "dest_port"), "443"));
    set(s, "dest_port", "53,853");
    for (int i = 0; i < 2; i++) {
        s = uci_lookup_section(&context, engine, i ? "wan2" : "wan");
        assert(delete_option(&context, s, "track_ip", &error));
        assert(add_list(&context, s, "track_ip", "1.1.1.1", &error));
        assert(add_list(&context, s, "track_ip", "208.67.222.222", &error));
        if (!i) submit(${literal(dhcp)}, 409); /* mixed pairs are not ours */
    }
    legacy_schema(); submit(${literal(dhcp)}, 0);
    check_probes("1.1.1.1 208.67.222.222"); check_schema("0");
    missing = true; submit(${literal(off)}, 0); missing = false;
    inspect(true, "", "dhcp", "unknown", "unknown");
    assert(!strcmp(get(net, "wan", "metric"), "42") && !strcmp(get(net, "v1", "ports"), "3 2 6t"));
    assert(!uci_lookup_section(&context, net, "wan2") && !uci_lookup_section(&context, pools, "wan2"));
    assert(!strcmp(get(engine, "globals", "enabled"), "0") && !uci_lookup_section(&context, engine, "wan"));
    assert(delete_option(&context, wan, "metric", &error));
    submit(${literal({ ...ppp, port: 'lan2' })}, 0); inspect(true, "lan2", "pppoe", "online", "offline");
    check_probes("223.5.5.5 119.29.29.29");
    set(uci_lookup_section(&context, net, "old_default"), "disabled", "0");
    submit(${literal({ ...dhcp, port: 'lan2' })}, 409); assert(!strcmp(error.code, "multiwan_default_route"));
    set(uci_lookup_section(&context, net, "old_default"), "disabled", "1");
    s = uci_lookup_section(&context, wifi, "ap"); set(s, "network", "wan2"); submit(${literal(off)}, 409); set(s, "network", "lan");
    uci_list_del(&wifi->e.list); submit(${literal(off)}, 409); assert(!strcmp(error.code, "multiwan_wireless"));
    assert(!strcmp(get(net, "v1", "ports"), "3 6t")); wireless_absent = true;
    submit(${literal({ ...ppp, port: 'lan2' })}, 409); assert(!strcmp(error.code, "multiwan_wireless"));
    s = section(net, "route", "in_use"); set(s, "interface", "wan2"); set(s, "target", "198.51.100.0/24");
    submit(${literal(off)}, 409); assert(!strcmp(error.code, "wan2_in_use")); assert(delete_section(&context, s, &error));
    set(uci_lookup_section(&context, net, "policy_rule"), "disabled", "0");
    set(uci_lookup_section(&context, net, "old_default"), "disabled", "0");
    submit(${literal(off)}, 0); uci_list_add(&context.root, &wifi->e.list);
    assert(!strcmp(get(net, "v1", "ports"), "3 2 6t") && !uci_lookup_section(&context, net, "wan2"));
    assert(!uci_lookup_option(&context, wan, "metric"));
    set(lookup(net, "policy_rule"), "disabled", "1"); set(lookup(net, "old_default"), "disabled", "1");
    check_legacy_schema(wan);
    check_link_schema();
    check_dns_schema(wan);
    check_failover_schema(wan);
    uci_free_package(&wifi); uci_free_package(&engine); uci_free_package(&pools); uci_free_package(&fw); uci_free_package(&net);
    printf("%d Multi-WAN submissions", submissions); return 0;
}`;
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'r3g-multiwan-'));
  const file = path.join(cwd, 'unit.c'), exe = path.join(cwd, win ? 'unit.exe' : 'unit');
  const run = (cmd, args) => {
    const result = spawnSync(cmd, args, { cwd, encoding: 'utf8', timeout: 90000, windowsHide: true });
    assert.ifError(result.error);
    assert.equal(result.status, 0, `${cmd}: ${result.stdout}\n${result.stderr}`);
    return result.stdout;
  };
  try {
    fs.writeFileSync(file, harness);
    const flags = ['-std=c99', '-Wall', '-Wextra', '-Werror', '-Wshadow', '-I', src, '-isystem', uci, file,
      path.join(src, 'request.c'), path.join(src, 'json_util.c'), '-o', exe];
    if (win) run(compiler, ['cc', '-target', 'x86_64-windows-gnu', ...flags, '-I', path.join(prefix, 'include'), lib, '-lws2_32']);
    else run(compiler, [...flags, ...pkg.stdout.trim().split(/\s+/)]);
    t.diagnostic(run(exe, []));
  } finally {
    for (const output of [file, exe, path.join(cwd, 'unit.pdb')]) if (fs.existsSync(output)) fs.unlinkSync(output);
    if (!fs.readdirSync(cwd).length) fs.rmdirSync(cwd);
  }
});
