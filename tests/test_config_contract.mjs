// SPDX-License-Identifier: GPL-2.0-only
// Source-derived C state-machine units + isolated POSIX-shell defaults tests.
// All filesystem, locking, clocks and service calls in the C harness are mocks.
// Neither the production CGI nor recovery/watchdog ever runs on the host /etc.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const source = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/src/config.c'), 'utf8')
  .replace('#include "multiwan_apply.inc"', () => fs.readFileSync(path.join(ROOT, 'package/r3g-ui/src/multiwan_apply.inc'), 'utf8'));
const defaults = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/files/etc/uci-defaults/95-r3g-ui'), 'utf8');
const init = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/files/etc/init.d/r3g-ui'), 'utf8');
const WINDOWS = process.platform === 'win32';
const TOOLROOT = WINDOWS ? path.join(process.env.LOCALAPPDATA || '', 'Temp/opencode/r3g-tools') : '';
const codeOnly = source.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\*[\s\S]*?\*\/|\/\/[^\n]*/g,
  value => value.replace(/[^\n]/g, ' '));
const CONFIG_ACTIONS = ['network', 'wifi', 'dhcp', 'vlan', 'ipv6', 'routes', 'dns', 'nat', 'ddns', 'firewall', 'system', 'ntp', 'arp'];
const withoutComments = text => text.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\*[\s\S]*?\*\/|\/\/[^\n]*/g,
  value => value.startsWith('/*') || value.startsWith('//') ? value.replace(/[^\n]/g, ' ') : value);

function definition(name) {
  const match = new RegExp('^(?:static )?(?:bool|int|void|size_t|uint32_t|struct\\s+\\w+\\s*\\*|json_object\\s*\\*|const char\\s*\\*)\\s*' + name +
    '\\([^)]*\\)\\s*\\{', 'm').exec(source);
  assert(match, `Missing C function ${name}`);
  let depth = 0;
  const opening = codeOnly.indexOf('{', match.index);
  for (let index = opening; index < source.length; index++) {
    if (codeOnly[index] === '{') depth++;
    else if (codeOnly[index] === '}' && --depth === 0) return { start: match.index, text: source.slice(match.index, index + 1) };
  }
  assert.fail(`Unclosed C function ${name}`);
}

function struct(name) {
  const match = new RegExp('^struct ' + name + ' \\{[\\s\\S]*?^\\};', 'm').exec(source);
  assert(match, `Missing C struct ${name}`);
  return match[0];
}

function macroInteger(name) {
  const match = new RegExp(`^#define ${name} (\\d+)(?:U)?$`, 'm').exec(source);
  assert(match, `Missing integer macro ${name}`);
  return Number(match[1]);
}

function command(executable, args, options = {}) {
  const result = spawnSync(executable, args, { encoding: 'utf8', timeout: 120000, windowsHide: true, ...options });
  assert.ifError(result.error);
  assert.equal(result.status, 0, `${executable} failed (${result.status}):\n${result.stdout}\n${result.stderr}`);
  return result.stdout;
}

test('network preflight keeps static LAN and existing reservations usable before writes', () => {
  const lan = definition('lan_address').text;
  assert.match(lan, /"proto",\s*""\),\s*"static"/);
  assert.match(lan, /!option_bool\(ctx, lan, "disabled", false\)/);
  const prepare = definition('prepare_network').text;
  assert(prepare.indexOf('lan_address(') < prepare.indexOf('set_option('));
  assert(prepare.indexOf('check_lan_pool(') < prepare.indexOf('set_option('));
  const pool = definition('check_lan_pool').text;
  assert.match(pool, /host_visible\(ctx, host, old_ip, old_mask\)/);
  assert.match(pool, /!host_ip_valid\(option\(ctx, host, "ip", ""\), ip, mask\)/);
  const commit = definition('commit_changes').text;
  assert(commit.indexOf('uci_export(') < commit.indexOf('uci_commit('));
  assert(commit.indexOf('uci_commit(') < commit.indexOf('sync_committed_config('));
  assert.match(commit, /length <= MAX_CONFIG_SIZE/);
});

test('DNS overrides are bounded marked dnsmasq domain sections and preserve external entries', () => {
  assert.equal(macroInteger('MAX_DNS_OVERRIDES'), 32);
  const get = withoutComments(definition('dns_overrides_get').text);
  const prepare = withoutComments(definition('dns_overrides_prepare').text);
  const replace = withoutComments(definition('dns_overrides_replace').text);
  const dns = withoutComments(definition('prepare_dns').text);
  const getDns = withoutComments(definition('get_dns').text);
  const overlaps = withoutComments(definition('dns_domains_overlap').text);

  assert.match(get, /strcmp\(section->type,\s*"domain"\)[\s\S]*?"r3g_managed",\s*""\),\s*"1"\)\)\s*continue/);
  assert.match(get, /count\s*>=\s*MAX_DNS_OVERRIDES/);
  assert.match(get, /managed_keys\[\]\s*=\s*\{\s*"r3g_managed",\s*"name",\s*"ip",\s*"r3g_name",\s*NULL\s*\}/);
  assert.match(get, /add_string\(item,\s*"domain",\s*name->v\.string\)/);
  assert.match(get, /add_string\(item,\s*"ip",\s*ip->v\.string\)/);
  assert.match(getDns, /json_object_object_add\(root,\s*"overrides",\s*overrides\)/);
  assert.match(get, /!strcasecmp\(values\[i\]\.domain,\s*name->v\.string\)/);
  assert.match(get, /dns_override_conflict/);

  assert.match(prepare, /keys\[\]\s*=\s*\{\s*"domain",\s*"ip",\s*"name",\s*NULL\s*\}/);
  assert.match(prepare, /json_object_array_length\(array\)\s*>\s*MAX_DNS_OVERRIDES/);
  assert.match(prepare, /dns_rule_domain\(domain\)\s*\|\|\s*!dns_override_address_valid\(ip\)/);
  assert.match(prepare, /dns_domains_overlap\(values\[j\]\.domain,\s*domain\)/);
  assert.match(prepare, /strcmp\(section->type,\s*"domain"\)[\s\S]*?"r3g_managed",\s*""\),\s*"1"\)\)\s*continue/);
  assert.match(prepare, /dns_override_conflict/);
  assert.match(prepare, /An unmanaged dnsmasq domain has an unsupported name representation/);
  assert.match(overlaps, /if \(!strcasecmp\(first,\s*second\)\) return true/);
  assert.match(overlaps, /first\[first_len - second_len - 1\]\s*==\s*'\.'/);
  assert.match(overlaps, /second\[second_len - first_len - 1\]\s*==\s*'\.'/);

  assert.match(replace, /strcmp\(section->type,\s*"domain"\)[\s\S]*?"r3g_managed",\s*""\),\s*"1"\)\)\s*continue/);
  assert.match(replace, /uci_add_section\(ctx,\s*dhcp,\s*"domain"/);
  assert.deepEqual([...replace.matchAll(/set_option\(ctx,\s*section,\s*"([^"]+)"/g)].map(match => match[1]),
    ['r3g_managed', 'name', 'ip', 'r3g_name'],
    'Managed overrides keep the marker/display metadata separate from native domain/IP dnsmasq options.');
  assert.doesNotMatch(replace, /delete_option|uci_delete_section/,
    'Replacing managed overrides must not mutate unmarked dnsmasq sections.');

  assert.match(dns, /keys\[\]\s*=\s*\{[^}]*"overrides"[^}]*\bNULL\b/);
  assert.match(dns, /dns_overrides_prepare\(ctx,\s*dhcp,\s*overrides/);
  assert.match(dns, /dns_overrides_replace\(ctx,\s*dhcp,\s*override_values,\s*override_count/);
  assert.match(dns, /ch->packages\[ch->count\+\+\]\s*=\s*dhcp/);
});

test('Wi-Fi supports four APs per existing 2.4/5 GHz radio, combined pairs and native per-AP filters', () => {
  assert.equal(macroInteger('MAX_WIFI_APS_PER_RADIO'), 4);
  const count = withoutComments(definition('wifi_radio_ap_count').text);
  const get = withoutComments(definition('get_wifi').text);
  const addAp = withoutComments(definition('wifi_add_ap').text);
  const macOptions = withoutComments(definition('wifi_ap_mac_options').text);
  const macFilter = withoutComments(definition('wifi_macfilter_get').text);
  const macList = withoutComments(definition('wifi_maclist_get').text);
  const macListInput = withoutComments(definition('wifi_maclist_json_valid').text);
  const combinedGet = withoutComments(definition('wifi_combined_get').text);
  const combinedValidate = withoutComments(definition('wifi_combined_validate').text);
  const combinedSections = withoutComments(definition('wifi_combined_sections').text);
  const combinedApply = withoutComments(definition('wifi_combined_apply').text);
  const prepare = withoutComments(definition('prepare_wifi').text);

  assert.match(count, /!strcmp\(iface->type,\s*"wifi-iface"\)/);
  assert.match(count, /!strcmp\(option\(ctx,\s*iface,\s*"device",\s*""\),\s*radio\)/);
  assert.match(count, /!strcmp\(option\(ctx,\s*iface,\s*"mode",\s*""\),\s*"ap"\)/);
  assert.match(get, /radio_ni\s*>\s*MAX_WIFI_APS_PER_RADIO/);
  assert.match(get, /!strcmp\(band,\s*"2g"\)[\s\S]*?!strcmp\(band,\s*"5g"\)/);
  assert.match(prepare, /if \(\(!strcmp\(band,\s*"2g"\)\s*\|\|\s*!strcmp\(band,\s*"5g"\)\)\s*&&\s*wifi_radio_ap_count\(ctx,\s*p,\s*radio->e\.name\)\s*>\s*MAX_WIFI_APS_PER_RADIO\)/);
  assert.match(prepare, /wifi_radio_ap_count\(ctx,\s*p,\s*id\)\s*>=\s*MAX_WIFI_APS_PER_RADIO/);
  assert.match(addAp, /strncmp\(id,\s*"r3g_ap_",\s*7\)/);
  assert.match(addAp, /radio_band\(ctx,\s*radio\)[\s\S]*?"2g"[\s\S]*?"5g"/);
  assert.doesNotMatch(addAp, /uci_add_section\(ctx,\s*p,\s*"wifi-device"/,
    'AP creation is limited to an existing radio; it must not invent radio hardware.');

  assert.match(combinedValidate, /json_object_array_length\(array\)\s*>\s*MAX_WIFI_APS_PER_RADIO/);
  assert.match(combinedGet, /count\s*>=\s*MAX_WIFI_APS_PER_RADIO/);
  assert.match(combinedValidate, /named_section\(ctx,\s*p,\s*value->interface_2g,\s*"wifi-iface"\)/);
  assert.match(combinedValidate, /named_section\(ctx,\s*p,\s*value->interface_5g,\s*"wifi-iface"\)/);
  assert.match(combinedValidate, /strcmp\(radio_band\(ctx,\s*radio_2g\),\s*"2g"\)/);
  assert.match(combinedValidate, /strcmp\(radio_band\(ctx,\s*radio_5g\),\s*"5g"\)/);
  assert.match(combinedSections, /multiple 2\.4 GHz APs/);
  assert.match(combinedSections, /multiple 5 GHz APs/);
  assert.match(combinedSections, /if \(!\*ap_2g \|\| !\*ap_5g\)/);
  assert.match(combinedApply, /"r3g_combined_id"/);
  assert.match(combinedApply, /value->ap_2g[\s\S]*?value->ap_5g/);
  assert.doesNotMatch(combinedApply, /"macfilter"|"maclist"/,
    'Combined SSID settings must not replace either AP’s independent MAC policy.');

  assert.match(macFilter, /"disable"[\s\S]*?"allow"[\s\S]*?"deny"/);
  assert.match(macList, /o->type\s*!=\s*UCI_TYPE_LIST/);
  assert.match(macList, /count\s*>\s*MAX_WIFI_MACS/);
  assert.match(macListInput, /json_object_array_length\(array\)\s*>\s*MAX_WIFI_MACS/);
  assert.match(macOptions, /set_option\(ctx,\s*iface,\s*"macfilter",\s*filter/);
  assert.match(macOptions, /replace_list\(ctx,\s*iface,\s*"maclist",\s*maclist/);
  assert.match(prepare, /wifi_ap_mac_options\(ctx,\s*iface,\s*i,\s*false,\s*e\)/);
  assert.match(addAp, /"macfilter",\s*filter/);
  assert.match(addAp, /replace_list\(ctx,\s*iface,\s*"maclist",\s*maclist/);

  assert.match(get, /add_bool\(capabilities,\s*"txpower",\s*false\)/);
  assert.match(get, /add_bool\(capabilities,\s*"work_mode",\s*false\)/);
  assert.match(get, /add_bool\(capabilities,\s*"bandwidth",\s*false\)/);
  assert.match(get, /add_bool\(i,\s*"macfilter_schedule_available",\s*false\)/);
  assert.doesNotMatch(prepare, /macfilter_schedule/,
    'Scheduling is advertised unavailable and is not accepted as a writable Wi-Fi field.');
});

test('ARP validates every entry against its selected VLAN subnet and suppresses shared-VLAN LAN2', () => {
  const bindings = withoutComments(definition('arp_vlan_interfaces').text);
  const portValues = withoutComments(definition('arp_vlan_port_values').text);
  const collect = withoutComments(definition('arp_collect_entries').text);
  const getArp = withoutComments(definition('get_arp').text);
  const managedOptions = withoutComments(definition('arp_managed_options_safe').text);
  const managedEntry = withoutComments(definition('arp_managed_entry').text);
  const entriesValid = withoutComments(definition('arp_entries_valid').text);
  const prepare = withoutComments(definition('prepare_arp').text);

  assert.match(portValues, /!strcmp\(id,\s*"lan1"\)/);
  assert.match(portValues, /!v_lan_pair\(jstr\(port,\s*"ipaddr"\),\s*jstr\(port,\s*"netmask"\)\)/);
  assert.match(portValues, /!strcmp\(id,\s*"lan1"\)\s*\?\s*"lan"\s*:\s*"r3g_lan2"/);
  assert.match(bindings, /arp_vlan_port_values\(ctx,\s*network,\s*lan1,\s*"lan1",\s*&interfaces\[\(\*count\)\+\+\]/);
  assert.match(bindings, /json_object_get_int64\(lan2_vid\)\s*==\s*json_object_get_int64\(lan1_vid\)/);
  const sharedLan2 = /if \(json_object_get_int64\(lan2_vid\) == json_object_get_int64\(lan1_vid\)\) \{([\s\S]*?)\n        \} else \{/m.exec(bindings);
  assert(sharedLan2, 'Expected a dedicated shared-VLAN LAN2 branch.');
  assert.match(sharedLan2[1], /named_section\(ctx,\s*network,\s*"r3g_lan2",\s*"interface"\)/);
  assert.match(sharedLan2[1], /!option_bool\(ctx,\s*lan2_section,\s*"disabled",\s*false\)/);
  assert.doesNotMatch(sharedLan2[1], /interfaces\[\(\*count\)\+\+\]/,
    'A shared management VLAN must not expose LAN2 as a second ARP interface.');
  assert.match(bindings, /arp_vlan_port_values\(ctx,\s*network,\s*lan2,\s*"lan2"/);
  assert.match(bindings, /strcmp\(interfaces\[\*count - 1\]\.ip,\s*option\(ctx,\s*lan2_section,\s*"ipaddr"/);
  assert.match(bindings, /strcmp\(interfaces\[\*count - 1\]\.mask,\s*option\(ctx,\s*lan2_section,\s*"netmask"/);

  assert.match(managedEntry, /arp_interface_find\(interfaces,\s*interface_count,\s*interface\)/);
  assert.match(managedEntry, /host_ip_valid\(ip,\s*binding->ip,\s*binding->mask\)/);
  assert.match(managedEntry, /strcmp\(section->type,\s*"neighbor"\)[\s\S]*?strcmp\(section->type,\s*"r3g_arp"\)/);
  assert.match(managedEntry, /"r3g_enabled"/);
  assert.match(managedEntry, /!strcmp\(enabled_value,\s*"1"\)[\s\S]*?!strcmp\(enabled_value,\s*"0"\)/);
  assert.match(managedEntry, /"r3g_mac"/);
  assert.match(managedEntry, /!strcmp\(section->type,\s*"r3g_arp"\)\s*\?\s*saved_mac/);
  assert.match(collect, /strcmp\(section->type,\s*"neighbor"\)[\s\S]*?strcmp\(section->type,\s*"r3g_arp"\)/);
  assert.match(getArp, /add_bool\(item,\s*"enabled",\s*entries\[i\]\.enabled\)/);
  assert.doesNotMatch(entriesValid, /!entries\[i\]\.enabled/,
    'Disabled managed entries remain valid configuration instead of being rejected.');
  assert.match(managedOptions, /"r3g_enabled"[\s\S]*?"r3g_mac"/);

  assert.match(prepare, /binding\s*=\s*arp_interface_find\(bindings,\s*interface_count,\s*interface\)/);
  assert.match(prepare, /host_ip_valid\(ip,\s*binding->ip,\s*binding->mask\)/);
  assert.match(prepare, /const char \*wanted_type\s*=\s*entries\[i\]\.enabled\s*\?\s*"neighbor"\s*:\s*"r3g_arp"/);
  assert.match(prepare, /set_option\(ctx,\s*section,\s*"r3g_enabled",\s*entries\[i\]\.enabled\s*\?\s*"1"\s*:\s*"0"/);
  assert.match(prepare, /set_option\(ctx,\s*section,\s*"r3g_mac",\s*entries\[i\]\.mac/);
  assert.match(prepare, /if \(entries\[i\]\.enabled\)\s*\{[\s\S]*?set_option\(ctx,\s*section,\s*"mac",\s*entries\[i\]\.mac[\s\S]*?\}\s*else if \(!delete_option\(ctx,\s*section,\s*"mac",\s*e\)\)/);
  assert.match(prepare, /set_option\(ctx,\s*section,\s*"interface",\s*entries\[i\]\.interface/);
  assert.match(prepare, /set_option\(ctx,\s*section,\s*"ipaddr",\s*entries\[i\]\.ip/);
});

test('config_set keeps the shared direct commit/reload path separate from Multi-WAN recovery', () => {
  const set = withoutComments(definition('config_set').text);
  assert.doesNotMatch(set, /\bguarded\b/);
  for (const symbol of ['restore_snapshot', 'confirm_snapshot', 'save_pending', 'pending_description',
    'random_hex', 'watchdog_healthy', 'watchdog_still_healthy', 'R3G_APPLY_SECONDS', 'APPLY_FILE']) {
    assert.doesNotMatch(set, new RegExp(`\\b${symbol}\\b`),
      `Direct config saves must not use ${symbol}.`);
  }
  for (const symbol of ['commit_changes', 'reload_pending']) {
    assert.match(set, new RegExp(`\\b${symbol}\\s*\\(`),
      `Direct config saves must call ${symbol}.`);
  }
  const staleGate = set.indexOf('apply_is_pending()');
  const prepare = set.indexOf('prepare_network(');
  const commit = set.indexOf('commit_changes(');
  const reload = set.indexOf('reload_pending(action)');
  assert(staleGate >= 0 && staleGate < prepare && prepare < commit && commit < reload,
    'Reject stale legacy transactions, then prepare, commit and reload exactly once.');
  assert.doesNotMatch(set, /\b(?:create_snapshot|finish_snapshot|restore_snapshot)\s*\(/,
    'Current direct saves must not create or retire rollback snapshots.');
  assert.match(set, /add_bool\(out,\s*"applied",\s*true\)/,
    'Direct config saves must return applied=true.');
  assert.doesNotMatch(set, /R3G_APPLY_SECONDS|deadline|activate_at|p\.token/,
    'Direct config saves must not create a 90-second countdown or token.');
});

test('extracted C reloads, four-package Multi-WAN saves, and watchdog/boot recovery use virtual files and services', t => {
  const zig = path.join(TOOLROOT, 'zig-x86_64-windows-0.14.1/zig.exe');
  const jsonPrefix = path.join(TOOLROOT, 'staging-win');
  if (WINDOWS && (!fs.existsSync(zig) || !fs.existsSync(path.join(jsonPrefix, 'lib/libjson-c.a')))) {
    t.skip('Requires the existing Windows Zig/json-c tools; no download or mock library substitution.');
    return;
  }
  let flags;
  if (!WINDOWS) {
    const discovery = spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
    if (discovery.error || discovery.status !== 0) {
      t.skip('Requires a real host C compiler and json-c development package.');
      return;
    }
    flags = discovery.stdout.trim().split(/\s+/);
  }
  const functions = ['fail', 'invalid', 'object_keys', 'string_value', 'string_field', 'hex_id',
    'ipv4_number', 'pool_valid', 'host_ip_valid',
    'snapshot_included', 'snapshot_required', 'config_path',
    'save_marker', 'load_marker', 'confirm_snapshot', 'save_pending', 'metadata_integer', 'metadata_string',
    'load_pending', 'restore_snapshot', 'finish_snapshot', 'finish_snapshot_dns', 'finish_restored', 'reload_pending',
    'sync_committed_config',
    'same_transaction', 'pending_authorized', 'pending_description', 'apply_is_pending', 'request_pending',
    'apply_confirm', 'apply_revert', 'watchdog_restore', 'watchdog_activate', 'apply_watchdog', 'apply_boot_restore']
    .map(definition).sort((a, b) => a.start - b.start).map(item => item.text).join('\n\n');
  const snapshots = /static const struct \{[\s\S]*?\} snapshot_files\[\] = \{[\s\S]*?^\};/m.exec(source)?.[0];
  assert(snapshots, 'Missing fixed snapshot table');
  const macros = source.split(/\r?\n/).filter(line => /^#define (?:APPLY_FILE|SNAP_MARKER|ORDINARY_BACKUP|MAX_CONFIG_SIZE|MAX_DNS_RULE_TEXT|MAX_LEASES|MAX_RADIOS|MAX_WIFI_IFACES|RELOAD_TIMEOUT|WORKER_GRACE|DNS_FILTER_SCRIPT|DNS_FILTER_CONF|DNS_LISTS_KIND|DNS_PAGE_KIND|DNS_FILTER_SNAPSHOT_INDEX|DNS_OUTLET_TIMEOUT|DNS_RELOAD_DUE|DDNS_CONFIG_PATH)\b/.test(line)).join('\n');
  const harness = `
#include "r3g.h"
#undef NDEBUG
#include <assert.h>
#include <ctype.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <arpa/inet.h>
#ifndef O_CLOEXEC
#define O_CLOEXEC 0x1000
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0x2000
#endif
 #ifndef O_NONBLOCK
 #define O_NONBLOCK 0x4000
 #endif
 #ifndef X_OK
 #define X_OK 1
 #endif
#ifndef S_ISREG
#define S_ISREG(mode) (((mode) & S_IFMT) == S_IFREG)
#endif
#define LOG_ERR 3
#define LOG_NOTICE 5
${macros}
${snapshots}
${struct('snapshot')}
${struct('pending')}
${struct('changes')}

/* Virtual files only: no open(), unlink(), /etc access, child processes or
 * production random/constant-time primitives are linked into this unit. */
struct fixture_file { const char *path; bool exists; json_object *json; const char *text; };
static struct fixture_file files[] = {
 { SNAP_MARKER, false, NULL, NULL }, { APPLY_FILE, false, NULL, NULL },
 { "/etc/config/network", false, NULL, NULL }, { "/etc/config/wireless", false, NULL, NULL },
 { "/etc/config/uhttpd", false, NULL, NULL }, { R3G_ROLLBACK "/network", false, NULL, NULL },
 { R3G_ROLLBACK "/wireless", false, NULL, NULL }, { R3G_ROLLBACK "/uhttpd", false, NULL, NULL },
 { "/etc/config/firewall", false, NULL, NULL }, { R3G_ROLLBACK "/firewall", false, NULL, NULL },
 { "/etc/config/dhcp", false, NULL, NULL }, { R3G_ROLLBACK "/dhcp", false, NULL, NULL },
 { "/etc/config/mwan3", false, NULL, NULL }, { R3G_ROLLBACK "/mwan3", false, NULL, NULL },
 { DNS_RELOAD_DUE, false, NULL, NULL }
};
static struct {
 bool active, fail_confirm, link_up, detach_ref;
 const char *fail_copy, *fail_dir_sync;
 unsigned commits, fail_commit, fail_readbacks, fail_intercepts, fail_service_readbacks, disconnect_checks, prepares;
 bool dns_unavailable;
 char trace[64];
} mw;
static long long now = 110;
static const char *fail_unlink, *fail_save, *fail_command;
static unsigned fail_commands, copies, ncalls;
static unsigned heartbeat_calls;
static bool heartbeat_error;
static bool lease_available;
static bool fixed_snapshot_ok = true, fixed_init_ok = true;
static bool save_visible, alive;
static struct fixture_file *opened;
static size_t read_position, read_chunk;
static bool open_error, stat_error, read_error, read_interrupt, sync_error, close_error;
static char calls[40][96];
static struct fixture_file *file(const char *p) {
 for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) if (!strcmp(files[i].path, p)) return &files[i];
 return NULL;
}
static void erase(struct fixture_file *f) {
 if (f->json) json_object_put(f->json);
 f->json = NULL; f->text = NULL; f->exists = false;
}
static bool path_exists(const char *p) { struct fixture_file *f = file(p); return f && f->exists; }
static bool regular_config(const char *p) { return path_exists(p); }
static bool snapshot_regular_config(size_t index, const char *p) {
 assert(index < sizeof(snapshot_files) / sizeof(snapshot_files[0]));
 return regular_config(p);
}
static bool sync_directory(const char *p) { return !mw.fail_dir_sync || strcmp(mw.fail_dir_sync, p); }
static bool runtime_directory(void) { return true; }
static bool rollback_directory(void) { return true; }
static bool unlink_known(const char *p) {
 struct fixture_file *f = file(p);
 if (fail_unlink && !strcmp(fail_unlink, p)) return false;
 if (f) erase(f);
 return true;
}
static json_object *load_json(const char *p) {
 struct fixture_file *f = file(p); return f && f->exists && f->json ? json_object_get(f->json) : NULL;
}
static bool save_json(const char *p, const char *directory, json_object *o) {
 struct fixture_file *f = file(p); bool failed = fail_save && !strcmp(fail_save, p);
 json_object *confirmed;
 if (mw.fail_confirm && !strcmp(p, SNAP_MARKER) && json_object_object_get_ex(o, "confirmed", &confirmed) &&
     json_object_get_boolean(confirmed)) failed = true;
 (void)directory;
 if (!f || (failed && !save_visible)) return false;
 erase(f); f->exists = true;
 f->json = json_tokener_parse(json_object_to_json_string_ext(o, JSON_C_TO_STRING_PLAIN));
 return f->json && !failed;
}
static int fixture_open(const char *p, int flags) {
 assert(flags == (O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
 opened = file(p); read_position = 0;
 return !open_error && opened && opened->exists ? 10 : -1;
}
static int fixture_fstat(int fd, struct stat *st) {
 assert(fd == 10); memset(st, 0, sizeof(*st)); st->st_mode = S_IFREG;
 st->st_size = opened->text ? strlen(opened->text) : 0; return stat_error ? -1 : 0;
}
static ssize_t fixture_read(int fd, void *out, size_t count) {
 size_t remaining = strlen(opened->text) - read_position;
 assert(fd == 10);
 if (read_interrupt) { read_interrupt = false; errno = EINTR; return -1; }
 if (read_error) { errno = EIO; return -1; }
 if (count > remaining) count = remaining;
 if (read_chunk && count > read_chunk) count = read_chunk;
 memcpy(out, opened->text + read_position, count); read_position += count; return (ssize_t)count;
}
static int fixture_fsync(int fd) { assert(fd == 10); return sync_error ? -1 : 0; }
static int fixture_close(int fd) { assert(fd == 10); opened = NULL; return close_error ? -1 : 0; }
static int fixture_access(const char *p, int mode) {
 assert(!strcmp(p, "/etc/init.d/smartdns") && mode == X_OK); return -1;
}
#define open fixture_open
#define fstat fixture_fstat
#define read fixture_read
#define fsync fixture_fsync
#define close fixture_close
#define access fixture_access
bool copy_private(const char *from, const char *to) {
 struct fixture_file *a = file(from), *b = file(to);
 if (!a || !a->exists || !b || (mw.fail_copy && !strcmp(mw.fail_copy, to))) return false;
 copies++; b->exists = true; b->text = a->text; return true;
}
long long monotime(void) { return now; }
static pid_t fixture_pid(void) { return 777; }
#define getpid fixture_pid
static bool process_alive(pid_t p) { return p > 1 && alive; }
bool random_hex(char *out, size_t bytes) { memset(out, 'c', bytes * 2); out[bytes * 2] = 0; return true; }
bool secure_equal(const char *a, const char *b) { return !strcmp(a, b); }
int global_lock(void) { return 3; }
void global_unlock(int fd) { assert(fd == 3); }
static void syslog(int level, const char *format, ...) { (void)level; (void)format; }
void set_error(struct api_error *e, int status, const char *code, const char *message) {
 if (!e) return;
 e->status = status; snprintf(e->code, sizeof(e->code), "%s", code);
 snprintf(e->message, sizeof(e->message), "%s", message);
}
void add_int(json_object *o, const char *k, int64_t v) { json_object_object_add(o, k, json_object_new_int64(v)); }
void add_bool(json_object *o, const char *k, bool v) { json_object_object_add(o, k, json_object_new_boolean(v)); }
void add_string(json_object *o, const char *k, const char *v) { json_object_object_add(o, k, json_object_new_string(v)); }
static unsigned assertions;
#define CHECK(x) do { assertions++; if (!(x)) { fprintf(stderr, "line %d: %s\\n", __LINE__, #x); exit(1); } } while (0)
static void check_mw_command(const char *command, unsigned timeout);
int run_command(const char *const argv[], char *out, size_t capacity, unsigned timeout) {
 assert(!out && !capacity); assert(ncalls < 40);
 assert(argv && argv[0] && argv[1] && !argv[2]);
 snprintf(calls[ncalls++], sizeof(calls[0]), "%s %s", argv[0], argv[1]);
 if (mw.active) check_mw_command(calls[ncalls - 1], timeout);
  else assert(timeout == (!strcmp(argv[0], "/etc/init.d/smartdns") ? DNS_OUTLET_TIMEOUT : RELOAD_TIMEOUT));
 if (fail_command && fail_commands && !strcmp(fail_command, argv[0])) { fail_commands--; return 1; }
  return 0;
}
static bool watchdog_heartbeat_write(void) {
  heartbeat_calls++;
  return !heartbeat_error;
}
static bool watchdog_lease_acquire(void) { return lease_available; }

/* Rendering, service state and native UCI are outside this fixture. */
static bool prepare_dns_interception(bool *reload) { *reload = false; return true; }
/* Fixed53 rendering/verification are explicit boundaries, not host /etc reads. */
static bool dns_fixed_architecture(void) { return true; }
static bool dns_lists_init_unhooked(void) { return fixed_init_ok; }
static bool dns_fixed_snapshot_compatible(const struct snapshot *snap) { assert(snap); return fixed_snapshot_ok; }
static bool dns_lists_snapshot_copy(size_t index, const char *from, const char *to) {
 assert(index < sizeof(snapshot_files) / sizeof(snapshot_files[0]));
 return copy_private(from, to);
}
static bool reload_multiwan(void);

${functions}

static bool field_bool(json_object *o, const char *key) {
 json_object *v; return json_object_object_get_ex(o, key, &v) && json_object_get_boolean(v);
}
static void reset_files(void) {
 memset(&mw, 0, sizeof(mw));
 for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) erase(&files[i]);
  fail_save = fail_unlink = fail_command = NULL; fail_commands = copies = ncalls = 0;
  heartbeat_calls = 0; heartbeat_error = false; lease_available = true;
  fixed_snapshot_ok = fixed_init_ok = true;
 save_visible = alive = false; now = 110;
 opened = NULL; read_position = read_chunk = 0;
 open_error = stat_error = read_error = read_interrupt = sync_error = close_error = false;
}
static struct snapshot fixture(void) {
 struct snapshot snap = { .present = {true, true, true}, .confirmed = false, .kind = "network", .created = 100 };
 reset_files();
 for (size_t i = 0; i < 3; i++) {
  file(snapshot_files[i].saved)->exists = true; file(snapshot_files[i].saved)->text = "old";
  file(snapshot_files[i].live)->exists = true; file(snapshot_files[i].live)->text = "new";
 }
 CHECK(save_marker(&snap)); return snap;
}
static struct pending transaction(const char *phase, const char *kind) {
 struct pending p; memset(&p, 0, sizeof(p)); memset(p.token, 'b', 64); memset(p.owner, 'a', 64);
 snprintf(p.kind, sizeof(p.kind), "%s", kind); snprintf(p.phase, sizeof(p.phase), "%s", phase);
 snprintf(p.lan_ip, sizeof(p.lan_ip), "%s", "192.168.8.1");
 p.created = 100; p.deadline = 190; p.activate_at = 102; p.activated = !strcmp(phase, "active");
 CHECK(save_pending(&p)); return p;
}
static struct session owner(void) {
 struct session s; memset(&s, 0, sizeof(s)); memset(s.id, 'a', 64); s.created = 90; return s;
}
static json_object *request(const struct pending *p) {
 json_object *o = json_object_new_object(); add_string(o, "token", p->token); return o;
}
static void check_live(const char *value) {
 for (size_t i = 0; i < 3; i++) CHECK(file(snapshot_files[i].live)->text && !strcmp(file(snapshot_files[i].live)->text, value));
}

/* The Multi-WAN preparer supplies four staged UCI packages. Distinct contents
 * make cross-package copies observable even after a partial commit/restore. */
struct uci_package {
 struct { const char *name; } e;
 const char *saved, *before, *after;
};
static struct uci_package packages[] = {
 { {"network"}, R3G_ROLLBACK "/network", "old network", "new network" },
 { {"firewall"}, R3G_ROLLBACK "/firewall", "old firewall", "new firewall" },
 { {"dhcp"}, R3G_ROLLBACK "/dhcp", "old dhcp", "new dhcp" },
 { {"mwan3"}, R3G_ROLLBACK "/mwan3", "old mwan3", "new mwan3" }
};
struct uci_context { size_t count; };
static struct fixture_file *mw_live(size_t i) { return file(config_path(packages[i].e.name)); }
static void mw_fixture(void) {
 reset_files(); mw.active = true;
 for (size_t i = 0; i < 4; i++) {
  CHECK(mw_live(i)); mw_live(i)->exists = true; mw_live(i)->text = packages[i].before;
 }
}
static void check_mw_live(bool changed) {
 for (size_t i = 0; i < 4; i++) {
  CHECK(mw_live(i)->exists && mw_live(i)->text);
  CHECK(!strcmp(mw_live(i)->text, changed ? packages[i].after : packages[i].before));
 }
}
static void check_mw_marker(bool confirmed) {
 struct snapshot snap;
 long long version;
 CHECK(load_marker(&snap) && !strcmp(snap.kind, "multiwan") && snap.confirmed == confirmed);
 CHECK(metadata_integer(file(SNAP_MARKER)->json, "version", &version) && version == 4);
 for (size_t i = 0; i < 4; i++) {
  struct fixture_file *backup = file(packages[i].saved);
  CHECK(backup && backup->exists && backup->text && !strcmp(backup->text, packages[i].before));
 }
}
static void check_mw_done(bool changed, unsigned commits, const char *trace) {
 CHECK(!apply_is_pending() && mw.commits == commits);
 if (strcmp(mw.trace, trace)) fprintf(stderr, "Multi-WAN steps: expected %s, saw %s\\n", trace, mw.trace);
 CHECK(!strcmp(mw.trace, trace)); check_mw_live(changed);
 for (size_t i = 0; i < 4; i++) CHECK(!path_exists(packages[i].saved));
}

/* Uppercase service events see the new configuration; lowercase events see
 * the restored configuration. A mixed set must never reach a service. */
static void mw_step(char event) {
 size_t pos = strlen(mw.trace);
 CHECK(pos + 1 < sizeof(mw.trace));
 if (event != 'E') {
  bool changed = !strcmp(mw_live(0)->text, packages[0].after);
  check_mw_marker(false); check_mw_live(changed);
  if (!changed) event = (char)tolower(event);
 }
 mw.trace[pos] = event;
}
static void check_mw_command(const char *command, unsigned timeout) {
 static const struct { const char *command; unsigned timeout; char event; } commands[] = {
  { "/etc/init.d/firewall enabled", 3, 'E' }, { "/etc/init.d/network reload", 7, 'N' },
  { "/sbin/fw4 reload", 8, 'F' }, { "/etc/init.d/dnsmasq reload", 5, 'D' },
  { "/etc/init.d/mwan3 restart", 14, 'M' }
 };
 for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
  if (strcmp(command, commands[i].command)) continue;
  CHECK(timeout == commands[i].timeout); mw_step(commands[i].event); return;
 }
 CHECK(false);
}
static bool mw_readback(void) {
 mw_step('V');
 if (!mw.fail_readbacks) return true;
 mw.fail_readbacks--; return false;
}
static bool mw_service_readback(void) {
 mw_step('S');
 if (!mw.fail_service_readbacks) return true;
 mw.fail_service_readbacks--; return false;
}
static bool prepare_dns_interception_bounded(bool *reload, unsigned timeout) {
 CHECK(timeout == 5); mw_step('I'); *reload = true;
 if (!mw.fail_intercepts) return true;
 mw.fail_intercepts--; return false;
}
${definition('reload_multiwan').text}
${definition('mw_backup').text}

json_object *jget(json_object *o, const char *key) {
 json_object *v; return o && json_object_object_get_ex(o, key, &v) ? v : NULL;
}
bool jbool(json_object *o, const char *key, bool fallback) {
 json_object *v = jget(o, key);
 return json_object_is_type(v, json_type_boolean) ? json_object_get_boolean(v) : fallback;
}
static bool prepare_multiwan(struct uci_context *ctx, json_object *body, struct changes *ch, struct api_error *e) {
 CHECK(body && e && !ch->count && ctx->count <= 4);
 mw.prepares++;
 for (size_t i = 0; i < ctx->count; i++) ch->packages[ch->count++] = &packages[i];
 return true;
}
static bool mw_port_is_disconnected(struct uci_context *ctx, struct api_error *e) {
 CHECK(ctx && !mw.prepares); mw.disconnect_checks++;
 return !mw.link_up || fail(e, 409, "wan2_cable", "Fixture: WAN2 link is up.");
}
static bool mw_can_detach(struct uci_context *ctx, struct api_error *e) {
 CHECK(ctx); return !mw.detach_ref || fail(e, 409, "wan2_ddns", "Fixture: still referenced.");
}
static bool dns_prepare_multiwan(struct uci_context *ctx, const struct changes *ch, struct api_error *e) {
 CHECK(ctx && ch->count == ctx->count && !copies && !mw.commits);
 return !mw.dns_unavailable || fail(e, 409, "dns_acceleration_unavailable", "Fixture: missing set_mark.");
}

/* In-memory libuci and export stream doubles for the real commit loop.
 * No native FILE or filesystem operations, including on Windows. */
#define UCI_OK 0
struct export_stream { char **data; size_t *length; };
static struct export_stream *fixture_stream(char **data, size_t *length) {
 static struct export_stream stream;
 stream.data = data; stream.length = length; return &stream;
}
static int uci_export(struct uci_context *ctx, struct export_stream *stream, struct uci_package *pkg, bool header) {
 CHECK(ctx && !header && mw.commits < 4 && pkg == &packages[mw.commits]);
 *stream->length = strlen(pkg->after);
 *stream->data = malloc(*stream->length + 1); CHECK(*stream->data);
 memcpy(*stream->data, pkg->after, *stream->length + 1); return UCI_OK;
}
static int uci_commit(struct uci_context *ctx, struct uci_package **pkg, bool overwrite) {
 CHECK(ctx && overwrite && mw.commits < 4 && *pkg == &packages[mw.commits]);
 CHECK(!strcmp(mw.trace, "E") && !path_exists(APPLY_FILE)); check_mw_marker(false);
 mw_live(mw.commits)->text = (*pkg)->after;
 /* A failure may occur after the replacement has become visible. */
 return ++mw.commits == mw.fail_commit ? 1 : UCI_OK;
}
static bool safe_fixed_directory(const char *p) { (void)p; CHECK(false); return false; }
bool write_atomic(const char *path, const char *data, size_t size, unsigned mode) {
 (void)path; (void)data; (void)size; (void)mode; CHECK(false); return false;
}
#define clear_detached_redial(ctx, ch, e) true
#define FILE struct export_stream
#define open_memstream fixture_stream
#undef ferror
#define ferror(stream) 0
#define fclose(stream) 0
${definition('commit_changes').text}
#undef fclose
#undef ferror
#undef open_memstream
#undef FILE
#undef clear_detached_redial
${definition('set_multiwan').text}

static void mw_apply(bool enabled, size_t count, int status, const char *code) {
 struct api_error e = {0}; struct uci_context ctx = { count };
 json_object *body = json_object_new_object(); add_bool(body, "enabled", enabled);
 json_object *out = set_multiwan(&ctx, body, &e);
 if (e.status != status || strcmp(e.code, code))
  fprintf(stderr, "Multi-WAN result: expected %d %s, saw %d %s\\n", status, code, e.status, e.code);
 CHECK(e.status == status && !strcmp(e.code, code));
 if (status) CHECK(!out);
 else { CHECK(out && field_bool(out, "applied")); json_object_put(out); }
 CHECK(!path_exists(APPLY_FILE)); json_object_put(body);
}
static void test_multiwan(void) {
 struct pending pending;
 mw_fixture(); mw_apply(true, 4, 0, "");
 CHECK(copies == 4 && !mw.disconnect_checks && mw.prepares == 1);
 check_mw_done(true, 4, "ENVIFDMS");
 mw_fixture(); mw_apply(false, 4, 0, "");
 CHECK(copies == 4 && mw.disconnect_checks == 1 && mw.prepares == 1);
 check_mw_done(true, 4, "ENVIFDMS");

 /* Preflight and backup errors must not reach UCI or service reloads. */
 mw_fixture(); mw.link_up = true;
 mw_apply(false, 4, 409, "wan2_cable");
 CHECK(!mw.prepares && mw.disconnect_checks == 1 && !copies); check_mw_done(false, 0, "");
 mw_fixture(); mw.detach_ref = true;
 mw_apply(false, 4, 409, "wan2_ddns"); check_mw_done(false, 0, "");
 mw_fixture(); mw.dns_unavailable = true;
 mw_apply(true, 4, 409, "dns_acceleration_unavailable"); check_mw_done(false, 0, "");
 mw_fixture(); mw_apply(true, 3, 409, "multiwan_firewall"); check_mw_done(false, 0, "");
 mw_fixture(); fail_command = "/etc/init.d/firewall"; fail_commands = 1;
 mw_apply(true, 4, 409, "multiwan_firewall"); check_mw_done(false, 0, "E");
 mw_fixture(); mw.fail_copy = R3G_ROLLBACK "/mwan3";
 mw_apply(true, 4, 500, "multiwan_backup");
 CHECK(copies == 3 && !apply_is_pending() && apply_boot_restore() == 0);
 check_mw_done(false, 0, "E");
 mw_fixture(); mw.fail_dir_sync = R3G_ROLLBACK;
 mw_apply(true, 4, 500, "multiwan_backup");
 CHECK(copies == 4 && !apply_is_pending()); mw.fail_dir_sync = NULL;
 CHECK(apply_boot_restore() == 0); check_mw_done(false, 0, "E");

  for (unsigned i = 1; i <= 4; i++) {
   mw_fixture(); mw.fail_commit = i; mw_apply(true, 4, 500, "uci_commit_failed");
   /* An uncertain commit returns its original error and leaves the undo set;
    * neither automatic restore nor service application may occur in this POST. */
   check_mw_marker(false);
   CHECK(copies == 4 && mw.commits == i && ncalls == 1 && !strcmp(mw.trace, "E"));
   for (size_t package = 0; package < 4; package++)
    CHECK(!strcmp(mw_live(package)->text, package < i ? packages[package].after : packages[package].before));
   CHECK(apply_watchdog() == 0 && copies == 8);
   check_mw_done(false, i, "Envifdms");
  }
  mw_fixture(); sync_error = true; mw_apply(true, 4, 500, "uci_commit_failed");
  check_mw_marker(false); CHECK(copies == 4 && mw.commits == 1 && ncalls == 1 && !strcmp(mw.trace, "E"));
  sync_error = false; CHECK(apply_watchdog() == 0 && copies == 8);
 check_mw_done(false, 1, "Envifdms");
 const struct { const char *command, *trace; bool switch_readback, intercept, service_readback; } failures[] = {
  { "/etc/init.d/network", "ENnvifdms", false, false, false }, { NULL, "ENVnvifdms", true, false, false },
  { NULL, "ENVInvifdms", false, true, false },
  { "/sbin/fw4", "ENVIFnvifdms", false, false, false }, { "/etc/init.d/dnsmasq", "ENVIFDnvifdms", false, false, false },
  { "/etc/init.d/mwan3", "ENVIFDMnvifdms", false, false, false }, { NULL, "ENVIFDMSnvifdms", false, false, true }
 };
 for (size_t i = 0; i < sizeof(failures) / sizeof(failures[0]); i++) {
  mw_fixture(); fail_command = failures[i].command;
  fail_commands = fail_command ? 1 : 0;
   mw.fail_readbacks = failures[i].switch_readback;
   mw.fail_intercepts = failures[i].intercept;
  mw.fail_service_readbacks = failures[i].service_readback;
  mw_apply(true, 4, 500, "multiwan_restored");
  CHECK(copies == 8); check_mw_done(false, 4, failures[i].trace);
 }

 /* Neither a failed render nor its failed recovery may publish fw4 input. */
 mw_fixture(); mw.fail_intercepts = 2;
 mw_apply(true, 4, 500, "multiwan_recovery"); check_mw_marker(false);
 CHECK(!strcmp(mw.trace, "ENVInvi") && copies == 8);
 CHECK(apply_watchdog() == 0 && copies == 12); check_mw_done(false, 4, "ENVInvinvifdms");

 /* A crash after part of the commit leaves only the durable marker. */
 mw_fixture(); struct snapshot snap = { .kind = "multiwan", .created = now };
 CHECK(mw_backup(&snap)); check_mw_marker(false);
 CHECK(!mw_backup(&snap) && copies == 4);
 mw_live(0)->text = packages[0].after; mw_live(1)->text = packages[1].after;
 CHECK(apply_boot_restore() == 0 && copies == 8); check_mw_done(false, 0, "");

 /* Budget for the four service commands, six switch probes (2 s each),
  * the DNS intercept render (5 s) and one procd probe (4 s). Wait for a live worker during that grace
  * period and take over immediately after a crash or at expiry. */
 CHECK(WORKER_GRACE > 7 + 6 * 2 + 5 + 8 + 5 + 14 + 4);
 for (unsigned expired = 0; expired < 2; expired++) {
  mw_fixture(); CHECK(mw_backup(&snap)); mw_live(3)->text = packages[3].after;
  pending = transaction("restoring", "multiwan"); pending.recovery = true;
  pending.worker = 123; pending.worker_started = now; CHECK(save_pending(&pending));
  alive = true; now += WORKER_GRACE - 1;
  CHECK(apply_watchdog() == 0 && copies == 4 && !ncalls && apply_is_pending());
  if (expired) now++; else alive = false;
  CHECK(apply_watchdog() == 0 && copies == 8); check_mw_done(false, 0, "nvifdms");
 }

 /* A missing fourth backup must prevent even the first restore copy. */
 mw_fixture(); CHECK(mw_backup(&snap));
 for (size_t i = 0; i < 4; i++) mw_live(i)->text = packages[i].after;
 erase(file(R3G_ROLLBACK "/mwan3"));
 CHECK(apply_watchdog() == 1 && apply_boot_restore() == 1 && path_exists(SNAP_MARKER));
 CHECK(copies == 4 && !ncalls); check_mw_live(true);

 /* Recovery copies can fail partway through. Keep the complete undo set and
  * suppress reloads until a later watchdog tick restores all four packages. */
  mw_fixture(); mw.fail_commit = 4; mw.fail_copy = "/etc/config/dhcp";
  mw_apply(true, 4, 500, "uci_commit_failed"); check_mw_marker(false);
  CHECK(copies == 4 && ncalls == 1 && apply_watchdog() == 1 && copies == 5);
 CHECK(load_pending(&pending) && pending.recovery && !strcmp(pending.kind, "multiwan") &&
       !strcmp(pending.phase, "rollback_failed") && !strcmp(pending.error, "restore_failed"));
  mw.fail_copy = NULL; now += 4; CHECK(apply_watchdog() == 0 && copies == 5 && ncalls == 1);
  now++; CHECK(apply_watchdog() == 0 && copies == 9); check_mw_done(false, 4, "Envifdms");

 /* Failed readback on both the new and restored switch, then a failed
  * watchdog service readback, must all retain the recovery marker. */
 mw_fixture(); mw.fail_readbacks = 2; mw_apply(true, 4, 500, "multiwan_recovery");
 check_mw_marker(false); check_mw_live(false);
 mw.fail_service_readbacks = 1;
 CHECK(apply_watchdog() == 1 && load_pending(&pending) && pending.recovery);
 CHECK(!strcmp(pending.phase, "rollback_failed") && !strcmp(pending.error, "rollback_reload_failed"));
 check_mw_marker(false); now += 5; CHECK(apply_watchdog() == 0);
 check_mw_done(false, 4, "ENVnvnvifdmsnvifdms");

 /* Confirmation persistence and cleanup are separate crash boundaries. */
 for (unsigned visible = 0; visible < 2; visible++) {
  mw_fixture(); mw.fail_confirm = true; save_visible = visible != 0;
  mw_apply(true, 4, 500, "commit_failed_may_be_applied");
  check_mw_marker(save_visible); CHECK(apply_boot_restore() == 0);
  check_mw_done(save_visible, 4, "ENVIFDMS");
 }
 mw_fixture(); fail_unlink = SNAP_MARKER; mw_apply(true, 4, 500, "commit_failed_may_be_applied");
 check_mw_marker(true); fail_unlink = NULL;
 CHECK(apply_watchdog() == 0 && copies == 4); check_mw_done(true, 4, "ENVIFDMS");
}
int main(void) {
 struct snapshot snap, loaded; struct pending p, current; struct session s = owner();
 struct api_error e; json_object *body, *out;

  /* Historical marker kinds and the Multi-WAN undo record have fixed coverage. */
 const struct { const char *action; unsigned included, required; } coverage[] = {
  { "network", 7, 5 }, { "wifi", 7, 5 }, { "vlan", 21, 21 },
  { "ipv6", 9, 9 }, { "routes", 1, 1 }, { "dhcp", 29, 29 },
   { "dns", 104, 8 }, { "nat", 16, 16 }, { "multiwan", 153, 153 },
   { DNS_LISTS_KIND, 288, 32 }, { DNS_PAGE_KIND, 360, 32 }
  };
  CHECK(sizeof(snapshot_files) / sizeof(snapshot_files[0]) == 9);
 for (size_t i = 0; i < sizeof(coverage) / sizeof(coverage[0]); i++) {
  for (size_t index = 0; index <= sizeof(snapshot_files) / sizeof(snapshot_files[0]); index++) {
   CHECK(snapshot_included(coverage[i].action, index) == !!(coverage[i].included & (1U << index)));
   CHECK(snapshot_required(coverage[i].action, index) == !!(coverage[i].required & (1U << index)));
  }
 }
  CHECK(!snapshot_included("unknown", 0) && !snapshot_required("unknown", 0));
  test_multiwan();
  for (size_t index = 0; index <= sizeof(snapshot_files) / sizeof(snapshot_files[0]); index++) {
   CHECK(!snapshot_included("ntp", index) && !snapshot_required("ntp", index));
   CHECK(!snapshot_included("arp", index) && !snapshot_required("arp", index));
  }

   /* Exercise direct-only service branches with a command double, not just the
    * orchestration's reload_pending(action) double below. NTP and ARP stay on
     * their direct services, while fixed53 DNS reloads only SmartDNS.
    * Failed reloads remain one attempt; no host command or /etc access occurs. */
   const struct { const char *action, *service; } direct_reload[] = {
    { "ntp", "/etc/init.d/sysntpd" }, { "arp", "/etc/init.d/network" },
    { "dns", "/etc/init.d/smartdns" }
   };
  for (size_t i = 0; i < sizeof(direct_reload) / sizeof(direct_reload[0]); i++) {
   char expected[96];
   snprintf(expected, sizeof(expected), "%s reload", direct_reload[i].service);
   fixture(); CHECK(reload_pending(direct_reload[i].action));
   CHECK(ncalls == 1 && !strcmp(calls[0], expected));
   fixture(); fail_command = direct_reload[i].service; fail_commands = 1;
   CHECK(!reload_pending(direct_reload[i].action));
   CHECK(ncalls == 1 && !strcmp(calls[0], expected) && fail_commands == 0);
  }

 fixture(); file(DNS_RELOAD_DUE)->exists = true;
 fail_command = "/etc/init.d/firewall"; fail_commands = 1;
 CHECK(!reload_pending("dns") && path_exists(DNS_RELOAD_DUE) && ncalls == 2);
 CHECK(reload_pending("dns") && !path_exists(DNS_RELOAD_DUE) && ncalls == 4);
  CHECK(reload_pending("dns") && ncalls == 5);
  fixture(); fixed_init_ok = false;
  CHECK(!reload_pending(DNS_LISTS_KIND) && !ncalls);
  CHECK(!reload_pending(DNS_PAGE_KIND) && !ncalls);
  CHECK(!reload_pending("dns") && !ncalls);
  fixed_init_ok = true;
  CHECK(reload_pending(DNS_LISTS_KIND) && ncalls == 1 && !strcmp(calls[0], "/etc/init.d/smartdns reload"));
  fixture(); fixed_snapshot_ok = false;
  CHECK(!restore_snapshot() && !copies && path_exists(SNAP_MARKER));
  check_live("new");
  fixed_snapshot_ok = true;
  CHECK(restore_snapshot() && copies == 3); check_live("old");
 CHECK(pool_valid("192.168.8.1", "255.255.255.0", 100, 150));
 CHECK(!pool_valid("192.168.8.1", "255.255.255.0", 1, 10));
 CHECK(!pool_valid("192.168.8.1", "255.255.255.128", 100, 150));
 CHECK(!pool_valid("192.168.8.1", "255.255.255.0", 254, 2));
 CHECK(!pool_valid("192.168.8.1", "255.255.255.0", 0, 100));
 CHECK(host_ip_valid("192.168.8.20", "192.168.8.1", "255.255.255.0"));
 CHECK(!host_ip_valid("192.168.8.20", "192.168.8.20", "255.255.255.0"));
 CHECK(!host_ip_valid("192.168.8.20", "192.168.9.1", "255.255.255.0"));
 CHECK(!host_ip_valid("192.168.8.0", "192.168.8.1", "255.255.255.0"));
  CHECK(!host_ip_valid("192.168.8.255", "192.168.8.1", "255.255.255.0"));

  snap = fixture(); erase(file(SNAP_MARKER)); heartbeat_error = true;
  CHECK(apply_watchdog() == 1 && heartbeat_calls == 1 && !apply_is_pending());
  heartbeat_error = false; CHECK(apply_watchdog() == 0 && heartbeat_calls == 2);
  snap = fixture(); erase(file(SNAP_MARKER)); lease_available = false;
  CHECK(apply_watchdog() == 1 && heartbeat_calls == 0 && !apply_is_pending());
  lease_available = true;
  snap = fixture(); p = transaction("waiting", "network");
  CHECK(apply_watchdog() == 0 && heartbeat_calls == 0 && apply_is_pending());

  snap = fixture(); CHECK(sync_committed_config("/etc/config/network", "new", 3));
 CHECK(!sync_committed_config("/etc/config/network", "old", 3));
 CHECK(!sync_committed_config("/etc/config/network", "new?", 4));
 read_chunk = 1; read_interrupt = true; CHECK(sync_committed_config("/etc/config/network", "new", 3));
 read_error = true; CHECK(!sync_committed_config("/etc/config/network", "new", 3)); read_error = false;
 sync_error = true; CHECK(!sync_committed_config("/etc/config/network", "new", 3)); sync_error = false;
 close_error = true; CHECK(!sync_committed_config("/etc/config/network", "new", 3)); close_error = false;
 stat_error = true; CHECK(!sync_committed_config("/etc/config/network", "new", 3)); stat_error = false;
 open_error = true; CHECK(!sync_committed_config("/etc/config/network", "new", 3)); open_error = false;

  snap = fixture(); CHECK(load_marker(&loaded)); CHECK(!loaded.confirmed && loaded.created == 100);
  for (int version = 1; version <= 3; version++) {
   const size_t count = (size_t)(version * 2 + 1);
   json_object *record, *entries;
   snap = fixture(); record = file(SNAP_MARKER)->json;
   CHECK(json_object_object_get_ex(record, "files", &entries));
   for (size_t i = count; i < sizeof(snapshot_files) / sizeof(snapshot_files[0]); i++)
    json_object_object_del(entries, snapshot_files[i].name);
   add_int(record, "version", version);
   if (version == 1) json_object_object_del(record, "confirmed");
   CHECK(load_marker(&loaded) && !loaded.confirmed && !strcmp(loaded.kind, "network"));
   add_string(record, "kind", "multiwan"); CHECK(!load_marker(&loaded));
  }
  snap = fixture(); add_string(file(SNAP_MARKER)->json, "confirmed", "false"); CHECK(!load_marker(&loaded));

 snap = fixture(); p = transaction("active", "network"); p.created = 99;
 CHECK(!confirm_snapshot(&p)); CHECK(load_marker(&loaded) && !loaded.confirmed);

 snap = fixture(); p = transaction("active", "network");
 { struct session other = s; memset(other.id, 'd', 64); other.created = p.created - 1;
   CHECK(!pending_authorized(&p, &other)); other.created++; CHECK(pending_authorized(&p, &other));
   other.created = now + 1; CHECK(!pending_authorized(&p, &other)); }

 snap = fixture(); p = transaction("active", "network"); body = request(&p); memset(&e, 0, sizeof(e));
 out = apply_confirm(body, &s, &e); CHECK(out && !e.status && field_bool(out, "confirmed"));
 CHECK(!apply_is_pending()); check_live("new"); CHECK(copies == 0); json_object_put(out); json_object_put(body);

 snap = fixture(); p = transaction("active", "network"); body = request(&p); memset(&e, 0, sizeof(e));
 fail_save = SNAP_MARKER; out = apply_confirm(body, &s, &e);
 CHECK(!out && e.status == 500 && !strcmp(e.code, "confirm_persist_failed"));
 CHECK(load_marker(&loaded) && !loaded.confirmed); CHECK(path_exists(R3G_ROLLBACK "/network"));
 fail_save = NULL; json_object_put(body);

 snap = fixture(); p = transaction("active", "network"); body = request(&p); memset(&e, 0, sizeof(e));
 fail_unlink = SNAP_MARKER; out = apply_confirm(body, &s, &e);
 CHECK(!out && !strcmp(e.code, "confirm_cleanup_failed")); CHECK(load_marker(&loaded) && loaded.confirmed);
 fail_unlink = NULL; erase(file(APPLY_FILE)); CHECK(apply_boot_restore() == 0);
 check_live("new"); CHECK(copies == 0 && !apply_is_pending()); json_object_put(body);

 snap = fixture(); snap.confirmed = true; CHECK(save_marker(&snap));
 erase(file(R3G_ROLLBACK "/network")); CHECK(load_marker(&loaded) && loaded.confirmed);
 CHECK(apply_boot_restore() == 0); check_live("new"); CHECK(copies == 0 && !apply_is_pending());

 snap = fixture(); erase(file(R3G_ROLLBACK "/network"));
 CHECK(apply_boot_restore() == 1); CHECK(path_exists(SNAP_MARKER)); CHECK(copies == 0); check_live("new");

 snap = fixture(); p = transaction("waiting", "network"); erase(file(R3G_ROLLBACK "/network"));
 CHECK(apply_watchdog() == 1); CHECK(path_exists(SNAP_MARKER) && path_exists(APPLY_FILE));
  CHECK(copies == 0 && ncalls == 0 && heartbeat_calls == 0); check_live("new");

 snap = fixture(); p = transaction("waiting", "wifi");
 CHECK(apply_watchdog() == 1); CHECK(path_exists(SNAP_MARKER) && !path_exists(APPLY_FILE));
 CHECK(copies == 0 && ncalls == 0); CHECK(apply_watchdog() == 0); check_live("old");
 CHECK(!apply_is_pending() && !strcmp(calls[0], "/etc/init.d/network reload"));

 snap = fixture(); CHECK(apply_boot_restore() == 0); check_live("old"); CHECK(copies == 3 && !apply_is_pending());

 snap = fixture(); p = transaction("waiting", "network"); now = 190;
 CHECK(apply_watchdog() == 0); check_live("old"); CHECK(!apply_is_pending());
 CHECK(ncalls == 3 && !strcmp(calls[0], "/etc/init.d/network reload") &&
       !strcmp(calls[1], "/etc/init.d/dnsmasq reload") && !strcmp(calls[2], "/etc/init.d/uhttpd restart"));

 snap = fixture(); p = transaction("waiting", "network"); CHECK(apply_watchdog() == 0);
 CHECK(load_pending(&current) && current.activated && !strcmp(current.phase, "active"));
 CHECK(load_marker(&loaded) && !loaded.confirmed); CHECK(copies == 0 && ncalls == 3); check_live("new");

  snap = fixture(); snprintf(snap.kind, sizeof(snap.kind), "%s", "wifi"); CHECK(save_marker(&snap));
  p = transaction("waiting", "wifi"); CHECK(apply_watchdog() == 0);
  CHECK(load_pending(&current) && current.activated);
  CHECK(ncalls == 1 && !strcmp(calls[0], "/sbin/wifi reload"));

 snap = fixture(); p = transaction("confirming", "network"); CHECK(apply_watchdog() == 0);
 check_live("old"); CHECK(!apply_is_pending()); /* /tmp alone is not a terminal decision. */

 snap = fixture(); snap.confirmed = true; CHECK(save_marker(&snap));
 p = transaction("active", "network"); now = 200; CHECK(apply_watchdog() == 0);
 check_live("new"); CHECK(!apply_is_pending() && copies == 0 && ncalls == 0);

 snap = fixture(); p = transaction("active", "network"); body = request(&p); memset(&e, 0, sizeof(e)); now = 190;
 CHECK(!apply_confirm(body, &s, &e) && e.status == 409 && !strcmp(e.code, "apply_expired"));
 CHECK(load_marker(&loaded) && !loaded.confirmed); json_object_put(body);

 snap = fixture(); p = transaction("active", "network"); body = request(&p); memset(&e, 0, sizeof(e));
 out = apply_revert(body, &s, &e); CHECK(out && !e.status && field_bool(out, "reverting"));
 json_object_put(out); json_object_put(body); now += 2; CHECK(apply_watchdog() == 0); check_live("old"); CHECK(!apply_is_pending());

 snap = fixture(); p = transaction("waiting", "network"); fail_command = "/etc/init.d/dnsmasq"; fail_commands = 1;
 CHECK(apply_watchdog() == 0); check_live("old"); CHECK(!apply_is_pending() && ncalls == 6);

 snap = fixture(); fail_command = "/etc/init.d/network"; fail_commands = 1;
 CHECK(apply_watchdog() == 1); CHECK(load_pending(&current) && current.recovery && !strcmp(current.phase, "rollback_failed"));
 CHECK(copies == 3 && ncalls == 3); now++;
 CHECK(apply_watchdog() == 0); CHECK(copies == 3 && ncalls == 3); /* Recovery respects its retry backoff. */
 now += 5; CHECK(apply_watchdog() == 0); CHECK(!apply_is_pending() && copies == 6 && ncalls == 6);

 for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) erase(&files[i]);
 printf("PASS: %u source-derived C assertions (virtual filesystem/services only)\\n", assertions); return 0;
}
`;
  const build = fs.mkdtempSync(path.join(WINDOWS ? path.join(process.env.LOCALAPPDATA, 'Temp/opencode') : os.tmpdir(), 'r3g-config-contract-'));
  const input = path.join(build, 'contract.c');
  const binary = path.join(build, WINDOWS ? 'contract.exe' : 'contract');
  fs.writeFileSync(input, harness);
  const common = ['-std=c99', '-Wall', '-Wextra', '-Werror', '-O1', '-I', path.join(ROOT, 'package/r3g-ui/src'), input,
    path.join(ROOT, 'package/r3g-ui/src/validate.c')];
  if (WINDOWS) {
    fs.mkdirSync(path.join(build, 'compat/arpa'), { recursive: true });
    fs.writeFileSync(path.join(build, 'compat/arpa/inet.h'), '#include <winsock2.h>\n#include <ws2tcpip.h>\n');
    common.push('-I', path.join(build, 'compat'));
  }
  if (WINDOWS) command(zig, ['cc', '-target', 'x86_64-windows-gnu', ...common,
    '-I', path.join(jsonPrefix, 'include'), path.join(jsonPrefix, 'lib/libjson-c.a'), '-lws2_32', '-o', binary], { cwd: build });
  else command(process.env.CC || 'cc', [...common, ...flags, '-o', binary], { cwd: build });
  const output = command(binary, [], { cwd: build });
  assert.match(output, /PASS: \d+ source-derived C assertions/);
  t.diagnostic(output.trim());
});

test('actual extracted config_set commits and reloads prepared actions once and delegates independent writes', t => {
  const setSource = definition('config_set').text;
  const executable = withoutComments(setSource);
  assert.doesNotMatch(executable, /\b(?:guarded|restore_snapshot|finish_restored|save_pending|pending_description|random_hex|watchdog_healthy|watchdog_still_healthy|R3G_APPLY_SECONDS)\b/,
    'This fixture executes the direct path, not a retired guarded/watchdog-save orchestration.');
  assert.doesNotMatch(executable, /\b(?:create_snapshot|finish_snapshot|restore_snapshot)\s*\(/);
  const preparers = [...executable.matchAll(/!strcmp\(action,\s*"([^"]+)"\)\)\s*prepared\s*=\s*prepare_(\w+)\(/g)];
  assert.deepEqual(preparers.map(match => match[1]).sort(), [...CONFIG_ACTIONS].sort(),
     'Every action using the shared UCI preparation path must prepare exactly once.');
  for (const [, action, handler] of preparers)
    assert.equal(handler, action, `${action} must call its own preparer.`);
  const zig = path.join(TOOLROOT, 'zig-x86_64-windows-0.14.1/zig.exe');
  const jsonPrefix = path.join(TOOLROOT, 'staging-win');
  if (WINDOWS && (!fs.existsSync(zig) || !fs.existsSync(path.join(jsonPrefix, 'lib/libjson-c.a')))) {
    t.skip('Requires the existing Windows Zig/json-c tools; no download or mock library substitution.');
    return;
  }
  let flags;
  if (!WINDOWS) {
    const discovery = spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
    if (discovery.error || discovery.status !== 0) {
      t.skip('Requires a real host C compiler and json-c development package.');
      return;
    }
    flags = discovery.stdout.trim().split(/\s+/);
  }
  const configConstants = source.split(/\r?\n/)
    .filter(line => /^#define MAX_DNS_RULE_TEXT\b/.test(line)).join('\n');
  const harness = String.raw`
#include "r3g.h"
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#ifndef INET_ADDRSTRLEN
#define INET_ADDRSTRLEN 16
#endif
${configConstants}
${struct('changes')}

/* Behavioral doubles only, deliberately NOT libuci or a POSIX ABI. Only the
 * actual config_set orchestration below is under test. No filesystem/process
 * syscall, real configuration backend or production random primitive is linked.
 * No snapshot, watchdog-save, pending metadata or automatic restore dependency
 * is supplied; adding one must fail this test. */
struct uci_package { unsigned revision; };
struct uci_context { struct uci_package package; };
static struct {
    bool held, pending, reboot, reload_ok, partial_commit, maintenance, maintenance_on_lock;
    unsigned locks, unlocks, fail_lock, allocations, frees, active, fail_allocate;
    unsigned prepares, fail_prepare, revision, pending_checks, reboot_checks, maintenance_checks;
    unsigned commits, commit_failure, reloads;
    const char *action;
    char trace[64];
    size_t trace_length;
} state;
static unsigned checks;
#define CHECK(expr) do { checks++; if (!(expr)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #expr); exit(1); } } while (0)
static void step(char event)
{
    CHECK(state.trace_length + 1 < sizeof(state.trace));
    state.trace[state.trace_length++] = event;
    state.trace[state.trace_length] = 0;
}

void set_error(struct api_error *e, int status, const char *code, const char *message)
{
    if (!e) return;
    e->status = status;
    snprintf(e->code, sizeof(e->code), "%s", code);
    snprintf(e->message, sizeof(e->message), "%s", message);
}
${definition('fail').text}
${definition('hex_id').text}
int global_lock(void)
{
    CHECK(!state.held);
    step('L');
    if (++state.locks == state.fail_lock) return -1;
    state.held = true;
    if (state.maintenance_on_lock) state.maintenance = true;
    return 17;
}
void global_unlock(int fd)
{
    if (fd < 0) return;
    CHECK(fd == 17 && state.held);
    step('U');
    state.held = false;
    state.unlocks++;
}
bool apply_is_pending(void) { CHECK(state.held); state.pending_checks++; return state.pending; }
bool maintenance_is_pending(void) { CHECK(state.held); state.maintenance_checks++; return state.maintenance; }
static bool path_exists(const char *p)
{
    CHECK(state.held && !strcmp(p, R3G_RUNTIME "/reboot"));
    state.reboot_checks++;
    return state.reboot;
}
static struct uci_context *uci_alloc_context(void)
{
    struct uci_context *ctx;
    CHECK(state.held);
    step('A');
    if (++state.allocations == state.fail_allocate) return NULL;
    ctx = calloc(1, sizeof(*ctx));
    CHECK(ctx != NULL);
    state.active++;
    return ctx;
}
static void uci_free_context(struct uci_context *ctx)
{
    CHECK(ctx != NULL && state.active > 0);
    CHECK(state.held);
    step('F');
    state.frees++;
    state.active--;
    free(ctx);
}
static bool prepare_fixture(const char *action, struct uci_context *ctx, json_object *body,
                            struct changes *ch, struct api_error *e)
{
    struct changes empty;
    memset(&empty, 0, sizeof(empty));
    CHECK(state.held && ctx && body && ch->count == 0);
    CHECK(!memcmp(ch, &empty, sizeof(empty)));
    CHECK(state.action && !strcmp(state.action, action));
    CHECK(state.pending_checks == 1 && state.reboot_checks == 1 && state.maintenance_checks == 1);
    step('P');
    if (++state.prepares == state.fail_prepare)
        return fail(e, 400, "invalid_config", "Fixture validation failed.");
    ctx->package.revision = state.revision;
    ch->packages[ch->count++] = &ctx->package;
    snprintf(ch->lan_ip, sizeof(ch->lan_ip), "192.168.%u.1", state.revision);
    return true;
}
${CONFIG_ACTIONS.map(action => `
static bool prepare_${action}(struct uci_context *ctx, json_object *body,
                              struct changes *ch, struct api_error *e)
{
    return prepare_fixture("${action}", ctx, body, ch, e);
}`).join('\n')}
long long monotime(void) { return 110; }
static bool commit_changes(struct uci_context *ctx, struct changes *ch, struct api_error *e)
{
    CHECK(state.held && ch->count == 1 && ch->packages[0] == &ctx->package);
    CHECK(ctx->package.revision == state.revision);
    CHECK(state.prepares == 1 && !state.commits && !state.reloads);
    step('C');
    state.commits++;
    state.partial_commit = true;
    if (state.commit_failure == 1)
        return fail(e, 500, "uci_commit_failed", "Fixture partial commit failed.");
    if (state.commit_failure == 2) return false;
    return true;
}
static bool reload_pending(const char *action)
{
    CHECK(state.held && state.commits == 1 && !state.reloads && state.partial_commit);
    CHECK(!strcmp(action, state.action));
    step('R');
    state.reloads++;
    return state.reload_ok;
}
void add_bool(json_object *o, const char *key, bool value)
{
    json_object_object_add(o, key, json_object_new_boolean(value));
}

static json_object *set_nat_policies(struct uci_context *ctx, json_object *body, struct api_error *e)
{
    CHECK(state.held && ctx && body && state.pending_checks == 1 && state.reboot_checks == 1 && state.maintenance_checks == 1);
    CHECK(!state.commits && !state.reloads && !state.prepares);
    CHECK(!strcmp(state.action, "nat.policies"));
    fail(e, 409, "nat_policy_unavailable", "Fixture: independent policy handler.");
    return NULL;
}
static json_object *independent_fixture(const char *action, json_object *body, struct api_error *e)
{
    CHECK(state.held && body && state.pending_checks == 1 && state.reboot_checks == 1 && state.maintenance_checks == 1);
    CHECK(!state.commits && !state.reloads && !state.prepares && state.active == 1);
    CHECK(!strcmp(state.action, action));
    step('I');
    fail(e, 409, "fixture_independent", "Fixture: independent configuration handler.");
    return NULL;
}
static json_object *set_ip_groups(struct uci_context *ctx, json_object *body, struct api_error *e)
{
    CHECK(ctx);
    return independent_fixture("ip.groups", body, e);
}
static json_object *set_multiwan(struct uci_context *ctx, json_object *body, struct api_error *e)
{
    CHECK(ctx);
    return independent_fixture("multiwan", body, e);
}
static json_object *set_dns_lists(struct uci_context *ctx, json_object *body, struct api_error *e)
{
    CHECK(ctx);
    return independent_fixture("dns", body, e);
}
static json_object *set_ipv6_groups(json_object *body, struct api_error *e)
{
    return independent_fixture("ipv6.groups", body, e);
}
static json_object *set_mac_groups(json_object *body, struct api_error *e)
{
    return independent_fixture("mac.groups", body, e);
}
static json_object *set_time_groups(struct uci_context *ctx, json_object *body, struct api_error *e)
{
    CHECK(ctx);
    return independent_fixture("time.groups", body, e);
}
static json_object *set_mac_access(json_object *body, struct api_error *e)
{
    return independent_fixture("mac.access", body, e);
}
static json_object *set_connection_limits(json_object *body, struct api_error *e)
{
    return independent_fixture("connection.limits", body, e);
}
static json_object *set_vpn(const char *action, json_object *body, struct api_error *e)
{
    return independent_fixture(action, body, e);
}
static json_object *set_upnp(struct uci_context *ctx, json_object *body, struct api_error *e)
{
    CHECK(ctx);
    return independent_fixture("upnp", body, e);
}
static json_object *change_upnp_mapping(const char *action, json_object *body, struct api_error *e)
{
    CHECK(!strcmp(action, "upnp.delete") || !strcmp(action, "upnp.cleanup"));
    return independent_fixture(action, body, e);
}
${setSource}

static void reset(void)
{
    CHECK(!state.held && !state.active);
    memset(&state, 0, sizeof(state));
    state.reload_ok = true;
    state.revision = 8;
    state.reload_ok = true;
}
static void request(const char *action, const struct session *s, int status, const char *code)
{
    struct api_error e = {0};
    json_object *body = json_object_new_object();
    state.action = action;
    json_object *out = config_set(action, body, s, &e);
    CHECK(!state.held && !state.active);
    CHECK(e.status == status);
    if (status) { CHECK(!out && !strcmp(e.code, code)); }
    else {
        json_object *applied = NULL;
        CHECK(out && json_object_is_type(out, json_type_object));
        CHECK(json_object_object_length(out) == 1);
        CHECK(json_object_object_get_ex(out, "applied", &applied));
        CHECK(json_object_is_type(applied, json_type_boolean) && json_object_get_boolean(applied));
        json_object_put(out);
    }
    CHECK(state.unlocks == state.locks - (state.fail_lock ? 1U : 0U));
    CHECK(state.frees == state.allocations - (state.fail_allocate ? 1U : 0U));
    json_object_put(body);
}
static void unchanged(void)
{
    CHECK(!state.commits && !state.reloads && !state.partial_commit);
}
static void maintenance_race(const char *action, const struct session *s)
{
    reset();
    CHECK(!state.maintenance); /* Entry guard observed no maintenance operation. */
    state.maintenance_on_lock = true;
    request(action, s, 409, "maintenance_pending");
    unchanged();
    CHECK(state.maintenance && state.maintenance_checks == 1 && !state.prepares && !state.allocations);
    CHECK(!state.pending_checks && !state.reboot_checks && !strcmp(state.trace, "LU"));
}
int main(void)
{
    struct session s = {0}, bad = {0};
    memset(s.id, 'c', 64);

    reset(); request("network", NULL, 401, "auth_required"); unchanged(); CHECK(!state.locks);
    reset(); request("wifi", &bad, 401, "auth_required"); unchanged(); CHECK(!state.locks);
    reset(); request(NULL, &s, 404, "unknown_config"); unchanged(); CHECK(!state.locks);
    reset(); request("unknown", &s, 404, "unknown_config"); unchanged(); CHECK(!state.prepares);
    reset(); request("wol", &s, 404, "unknown_config"); unchanged(); CHECK(!state.prepares);
    reset(); request("ntp.sync", &s, 404, "unknown_config"); unchanged(); CHECK(!state.prepares);
    reset(); request("upnp.status", &s, 404, "unknown_config"); unchanged(); CHECK(!state.prepares);
    reset(); request("nat.policies", &s, 409, "nat_policy_unavailable"); unchanged(); CHECK(!state.prepares);
    maintenance_race("nat.policies", &s);
    reset(); state.fail_lock = 1; request("network", &s, 503, "busy"); unchanged(); CHECK(!state.allocations);
    const char *independent[] = {"dns", "multiwan", "ip.groups", "ipv6.groups", "mac.groups", "time.groups", "mac.access", "connection.limits", "upnp", "upnp.delete", "upnp.cleanup"};
    for (size_t i = 0; i < sizeof(independent) / sizeof(independent[0]); i++) {
        reset(); request(independent[i], NULL, 401, "auth_required"); unchanged(); CHECK(!state.locks);
        maintenance_race(independent[i], &s);
        reset(); state.pending = true; request(independent[i], &s, 409, "apply_pending"); unchanged();
        CHECK(!state.allocations && !strcmp(state.trace, "LU"));
        reset(); state.reboot = true; request(independent[i], &s, 409, "apply_pending"); unchanged();
        CHECK(!state.allocations && !strcmp(state.trace, "LU"));
        reset(); request(independent[i], &s, 409, "fixture_independent"); unchanged();
        CHECK(!strcmp(state.trace, "LAIFU"));
    }
    const char *actions[] = { ${CONFIG_ACTIONS.filter(action => action !== 'dns').map(action => `"${action}"`).join(', ')} };
    for (size_t i = 0; i < sizeof(actions) / sizeof(actions[0]); i++) {
        reset(); request(actions[i], NULL, 401, "auth_required"); unchanged();
        CHECK(!state.locks && !state.prepares);
        reset(); request(actions[i], &bad, 401, "auth_required"); unchanged();
        CHECK(!state.locks && !state.prepares);
        reset(); state.fail_lock = 1; request(actions[i], &s, 503, "busy"); unchanged();
        CHECK(!state.allocations && !state.prepares && !strcmp(state.trace, "L"));
        maintenance_race(actions[i], &s);
        reset(); state.pending = true; request(actions[i], &s, 409, "apply_pending"); unchanged();
        CHECK(!state.allocations && !state.prepares && state.pending_checks == 1);
        reset(); state.reboot = true; request(actions[i], &s, 409, "apply_pending"); unchanged();
        CHECK(!state.allocations && !state.prepares && state.reboot_checks == 1);
        reset(); state.fail_allocate = 1; request(actions[i], &s, 500, "out_of_memory"); unchanged();
        CHECK(state.allocations == 1 && !state.prepares && !strcmp(state.trace, "LAU"));
        reset(); state.fail_prepare = 1; request(actions[i], &s, 400, "invalid_config"); unchanged();
        CHECK(state.prepares == 1 && !strcmp(state.trace, "LAPFU"));
        reset(); request(actions[i], &s, 0, NULL);
        CHECK(state.locks == 1 && state.allocations == 1 && state.prepares == 1);
        CHECK(state.commits == 1 && state.reloads == 1 && state.partial_commit);
        CHECK(!strcmp(state.trace, "LAPCRFU"));

        /* A partial commit or reload error cannot be retried or auto-restored.
         * The error remains explicit and locks/contexts are released once. */
        reset(); state.commit_failure = 1; request(actions[i], &s, 500, "uci_commit_failed");
         CHECK(state.commits == 1 && !state.reloads && state.partial_commit);
         CHECK(state.prepares == 1 && state.locks == 1 && !strcmp(state.trace, "LAPCFU"));
         reset(); state.commit_failure = 2; request(actions[i], &s, 500, "commit_failed_may_be_applied");
         CHECK(state.commits == 1 && !state.reloads && state.partial_commit);
         CHECK(state.prepares == 1 && state.locks == 1 && !strcmp(state.trace, "LAPCFU"));
         reset(); state.reload_ok = false; request(actions[i], &s, 500, "reload_failed_committed");
         CHECK(state.commits == 1 && state.reloads == 1 && state.partial_commit);
         CHECK(state.prepares == 1 && state.locks == 1 && !strcmp(state.trace, "LAPCRFU"));
    }
    printf("PASS: %u direct config_set orchestration assertions across %zu actions (virtual UCI/locks/services only)\n",
           checks, sizeof(actions) / sizeof(actions[0]));
    return 0;
}
`;
  const build = fs.mkdtempSync(path.join(WINDOWS ? path.join(process.env.LOCALAPPDATA, 'Temp/opencode') : os.tmpdir(), 'r3g-config-direct-'));
  const input = path.join(build, 'direct.c');
  const binary = path.join(build, WINDOWS ? 'direct.exe' : 'direct');
  fs.writeFileSync(input, harness);
  const common = ['-std=c99', '-Wall', '-Wextra', '-Werror', '-O1', '-I', path.join(ROOT, 'package/r3g-ui/src'), input];
  if (WINDOWS) command(zig, ['cc', '-target', 'x86_64-windows-gnu', ...common,
    '-I', path.join(jsonPrefix, 'include'), path.join(jsonPrefix, 'lib/libjson-c.a'), '-o', binary], { cwd: build });
  else command(process.env.CC || 'cc', [...common, ...flags, '-o', binary], { cwd: build });
  const output = command(binary, [], { cwd: build });
  assert.match(output, new RegExp(`PASS: \\d+ direct config_set orchestration assertions across ${CONFIG_ACTIONS.length - 1} actions`));
  t.diagnostic(output.trim());
});

test('UI runtime dependency metadata preserves 44 DSA prerequisites, disables WireGuard, and keeps pins and fixed53 files', () => {
  const pkg = path.join(ROOT, 'package/r3g-ui');
  const recipe = fs.readFileSync(path.join(pkg, 'Makefile'), 'utf8').replace(/\\\r?\n/g, ' ');
  const dependencies = /^\s*DEPENDS:=([^\r\n]+)$/m.exec(recipe)?.[1].trim().split(/\s+/);
  const expected = ['uhttpd', 'libustream-openssl', 'openssl-util', 'libuci', 'libjson-c', 'ubus', 'uci',
    'netifd', 'dnsmasq', 'firewall4', 'odhcpd-ipv6only', 'procd', 'ddns-scripts',
    'ddns-scripts-services', 'ddns-scripts-cloudflare', 'ddns-scripts-dnspod', 'smartdns', 'curl',
    'ca-bundle', 'miniupnpd-nftables', 'jsonfilter', 'resolveip', 'ip-full', 'coreutils-stat', 'r3g-mwan3',
    'frpc', 'frps', 'pptpd', 'xl2tpd', 'ppp', 'ppp-mod-pptp', 'ppp-mod-pppol2tp',
    'kmod-nft-xfrm', 'kmod-crypto-gcm', 'kmod-crypto-seqiv', 'strongswan',
    'strongswan-charon', 'strongswan-swanctl', 'strongswan-mod-openssl', 'strongswan-mod-vici',
    'strongswan-mod-kdf', 'strongswan-mod-random', 'strongswan-mod-kernel-netlink', 'strongswan-mod-socket-default'];
  assert.equal(expected.length, 44);
  assert(!dependencies.includes('+swconfig') && !dependencies.includes('swconfig'), 'Official R3G v1 uses DSA, not swconfig.');
  const declared = expected.map(name => [
    'ppp', 'pptpd', 'miniupnpd-nftables', 'strongswan',
    'curl', 'ddns-scripts', 'ddns-scripts-cloudflare', 'ddns-scripts-dnspod', 'firewall4',
    'libustream-openssl', 'openssl-util', 'smartdns', 'strongswan-mod-openssl', 'strongswan-swanctl',
  ].includes(name) ? name : '+' + name);
  assert.deepEqual(dependencies?.slice().sort(), declared.slice().sort(),
    'Keep all 44 DSA non-WireGuard runtime dependencies; only the 14 exactly reviewed prerequisites omit Kconfig select (+); all remain explicitly seeded.');
  const seed = fs.readFileSync(path.join(ROOT, 'config/r3g.config'), 'utf8');
  for (const dependency of expected) assert(seed.split(/\r?\n/).includes(`CONFIG_PACKAGE_${dependency}=y`),
    `Ordinary runtime dependency ${dependency} must remain explicitly enabled in the seed.`);
  for (const dependency of ['wireguard-tools', 'kmod-wireguard']) {
    assert(seed.split(/\r?\n/).includes(`# CONFIG_PACKAGE_${dependency} is not set`),
      `WireGuard build experiment must explicitly disable ${dependency}.`);
    assert(!new RegExp(`^CONFIG_PACKAGE_${dependency}=[ym]$`, 'm').test(seed),
      `WireGuard must not be selected for the image or as a module: ${dependency}.`);
  }
  const lock = JSON.parse(fs.readFileSync(path.join(ROOT, 'config/sources.lock.json'), 'utf8'));
  assert.equal(lock.schema_version, 2);
  assert.equal(Object.hasOwn(lock, 'lede'), false);
  assert.equal(lock.upstream.url, 'https://github.com/openwrt/openwrt.git');
  assert.equal(lock.upstream.commit, '9b2171e9c4934faed2e074f9075c26686b55b505');
  assert.equal(lock.upstream.release_tag, 'v25.12.7');
  assert.equal(lock.upstream.tag_object, '518da4126f057300c676aa27d5f722af57475eab');
  assert.equal(lock.upstream.kernel_version, '6.12.122');
  assert.deepEqual(lock.feeds.map(({ name, type, url, commit, enabled }) => ({ name, type, url, commit, enabled })),
    [{ name: 'packages', type: 'src-git', url: 'https://github.com/coolsnowwolf/packages.git',
      commit: '96f770111db45309b676bfb672a780ec95ef7091', enabled: true }]);
  assert.equal(lock.feed_syntax, 'src-git packages https://github.com/coolsnowwolf/packages.git^96f770111db45309b676bfb672a780ec95ef7091');
  const keep = fs.readFileSync(path.join(pkg, 'files/lib/upgrade/keep.d/r3g-ui'), 'utf8').split(/\r?\n/);
  assert.deepEqual(keep.filter(line => line.startsWith('/etc/smartdns')),
    ['/etc/smartdns/conf.d/r3g-ui.conf', '/etc/smartdns/r3g-filter.conf'],
    'Keep the user rules and fixed53 managed filter include, never cache directories or entire SmartDNS trees.');
});

const shell = WINDOWS ? path.join(TOOLROOT, 'git/usr/bin/dash.exe') : '/bin/sh';
const shellAvailable = fs.existsSync(shell);
function defaultsFixture({ ip = '192.168.8.1', proto = 'static', failSet = '', failDelete = '', failEnable = '',
  failCommit = '', committed = {}, linkDir } = {}) {
  // Replace fixed production side-effect sites with shell functions. Never
  // install anything under /etc, invoke real UCI/services, or source host files.
  const safe = defaults.replace('. /lib/functions.sh', ': # fixture functions supplied below')
    .replace('[ -s /etc/config/wireless ]', '[ "$fixture_wireless" = 1 ]')
    .replace('mkdir -p /etc/r3g-ui', 'fixture_mkdir')
    .replace('chmod 700 /etc/r3g-ui', 'fixture_chmod')
    .replaceAll('readlink /etc/rc.d/', linkDir ? 'readlink ./' : 'fixture_readlink ')
    .replace('/etc/init.d/r3g-ui enable', 'fixture_enable r3g-ui')
    .replace('/etc/init.d/uhttpd enable', 'fixture_enable uhttpd');
  assert(!/^\s*(?:\. \/lib|mkdir |chmod |\/etc\/init\.d)|\/etc\/rc\.d\//m.test(safe), 'Unmocked shell side effect');
  const prelude = `
PATH=/usr/bin:$PATH
main_enabled=1 inherited_enabled=1 http_deleted=0 fixture_wireless=1 loaded=
trap 'printf "STATE:main=%s inherited=%s http_deleted=%s\\n" "$main_enabled" "$inherited_enabled" "$http_deleted"' 0
logger() { printf 'LOG:%s\\n' "$*"; }
uci() {
 [ "$1" != -q ] || shift
 case "$1" in
 get)
  case "$2" in
   /etc/config/uhttpd.main.r3g_install_pending) printf '%s' "$PENDING" ;;
   /etc/config/uhttpd.main.json_script) printf '%s' "$HEADERS" ;;
   /etc/config/uhttpd.main.cgi_prefix) printf '%s' "$PREFIX_CGI" ;;
   /etc/config/uhttpd.main.home) printf '%s' "$WEBROOT" ;;
   network.lan.ipaddr) printf '%s\\n' "$FIXTURE_IP" ;;
   network.lan.proto) printf '%s\\n' "$FIXTURE_PROTO" ;;
   uhttpd.main.listen_http) [ "$http_deleted" = 0 ] || return 1; printf '0.0.0.0:80\\n' ;;
   uhttpd.main.listen_https) printf '0.0.0.0:443\\n' ;;
   uhttpd.main.json_script) [ -n "$HEADERS" ] || return 1; printf '%s' "$HEADERS" ;;
   *) return 65 ;;
  esac ;;
 set)
  [ "$2" != "$FAIL_SET" ] || return 1
  printf 'SET:%s\\n' "$2"
  case "$2" in
   uhttpd.main.enabled=0) main_enabled=0 ;;
   uhttpd.main.enabled=1) main_enabled=1 ;;
   uhttpd.inherited.enabled=0) inherited_enabled=0 ;;
  esac ;;
 delete)
  [ "$2" != "$FAIL_DELETE" ] || return 1
  printf 'DELETE:%s\\n' "$2"
  [ "$2" != uhttpd.main.listen_http ] || http_deleted=1 ;;
 commit) [ "$2" != "$FAIL_COMMIT" ] || return 1; printf 'COMMIT:%s\\n' "$2" ;;
 *) printf 'Unexpected UCI command\\n' >&2; return 65 ;;
 esac
}
config_load() { loaded="$1"; }
config_foreach() {
 case "$loaded:$2" in
  uhttpd:uhttpd) "$1" main; "$1" inherited ;;
  firewall:defaults) "$1" cfgdefaults ;;
  firewall:zone) "$1" wan; "$1" guest ;;
  wireless:wifi-device) "$1" radio0; "$1" radio1 ;;
  *) return 65 ;;
 esac
}
config_get() {
 [ "$1" = name ] || return 65
 if [ "$2" = wan ]; then name=wan; else name=guest; fi
}
fixture_mkdir() { return 0; }
fixture_chmod() { return 0; }
fixture_enable() { printf 'ENABLE:%s\\n' "$1"; [ "$1" != "$FAIL_ENABLE" ]; }
fixture_readlink() { printf '../init.d/%s\\n' "\${1#???}"; }
`;
  const result = spawnSync(shell, ['-c', prelude + '\n' + safe], { cwd: linkDir, encoding: 'utf8', timeout: 10000, windowsHide: true,
    env: { ...process.env, FIXTURE_IP: ip, FIXTURE_PROTO: proto, FAIL_SET: failSet, FAIL_DELETE: failDelete,
      FAIL_ENABLE: failEnable, FAIL_COMMIT: failCommit, PENDING: committed.r3g_install_pending || '',
      HEADERS: committed.json_script || '', PREFIX_CGI: committed.cgi_prefix || '', WEBROOT: committed.home || '' } });
  assert.ifError(result.error);
  // Model the enclosing boot/postinst global commit, including after a failed default.
  for (const [, op, key, value] of result.stdout.matchAll(/^(SET|DELETE):uhttpd\.main\.(\w+)(?:=(.*))?$/gm)) {
    if (op === 'DELETE') delete committed[key];
    else committed[key] = value;
  }
  return result;
}

test('defaults reject wildcard, malformed, loopback/multicast and nonstatic LANs with every listener disabled', { skip: !shellAvailable }, () => {
  for (const ip of ['0.0.0.0', '0.1.2.3', '127.0.0.1', '224.0.0.1', '255.255.255.255',
    '192.168.8.1.', '.192.168.8.1', '192..8.1', '192.168.008.1', '192.168.8.256',
    '192.168.8.1/24', '192.168.8.1;echo BAD', '']) {
    const result = defaultsFixture({ ip });
    assert.ifError(result.error);
    assert.equal(result.status, 1, `${JSON.stringify(ip)} was not rejected:\n${result.stdout}\n${result.stderr}`);
    assert.match(result.stdout, /STATE:main=0 inherited=0/);
    assert.match(result.stdout, /SET:wireless.radio0.disabled=1/);
    assert.match(result.stdout, /SET:wireless.radio1.disabled=1/);
    assert(!/SET:uhttpd.main.listen_https=|SET:uhttpd.main.enabled=1/.test(result.stdout));
  }
  for (const proto of ['dhcp', 'none', '']) {
    const result = defaultsFixture({ proto });
    assert.equal(result.status, 1);
    assert.match(result.stdout, /STATE:main=0 inherited=0/);
  }
});

test('defaults check individual writes/deletes and keep secondary HTTP/IPv6 instances disabled', { skip: !shellAvailable }, () => {
  const success = defaultsFixture();
  assert.ifError(success.error);
  assert.equal(success.status, 0, success.stdout + success.stderr);
  assert.match(success.stdout, /SET:uhttpd.main.listen_https=192\.168\.8\.1:443/);
  assert.match(success.stdout, /STATE:main=1 inherited=0 http_deleted=1/);
  assert.match(success.stdout, /SET:wireless\.radio[01]\.disabled=1/);
  assert.match(success.stdout, /SET:firewall.wan.input=REJECT/);
  for (const fault of [{ failSet: 'uhttpd.main.r3g_install_pending=1' }, { failCommit: 'uhttpd' }]) {
    const result = defaultsFixture(fault);
    assert.equal(result.status, 1);
    assert.match(result.stdout, /STATE:main=0 inherited=0/);
    assert.doesNotMatch(result.stdout, /COMMIT:uhttpd|SET:uhttpd\.main\.(home|cgi_prefix|json_script)=/);
  }
  const deletion = defaultsFixture({ failDelete: 'uhttpd.main.listen_http' });
  assert.equal(deletion.status, 1);
  assert.match(deletion.stdout, /STATE:main=0 inherited=0 http_deleted=0/);
  assert(!deletion.stdout.includes('COMMIT:uhttpd'));
  const interrupted = defaultsFixture({ failEnable: 'r3g-ui' });
  assert.equal(interrupted.status, 1);
  assert.match(interrupted.stdout, /SET:uhttpd.main.r3g_install_pending=1[\s\S]*COMMIT:uhttpd/);
  assert.doesNotMatch(interrupted.stdout, /DELETE:uhttpd.main.r3g_install_pending/);
  assert.match(success.stdout, /ENABLE:uhttpd[\s\S]*DELETE:uhttpd.main.r3g_install_pending[\s\S]*COMMIT:uhttpd/);
});

test('defaults resume after a failed write and outer commit, then preserve completed installs', { skip: !shellAvailable }, () => {
  for (const failSet of ['uhttpd.main.home=/www', 'uhttpd.main.listen_https=192.168.8.1:443']) {
    const committed = {};
    const first = defaultsFixture({ failSet, committed });
    assert.equal(first.status, 1);
    assert.match(first.stdout, /STATE:main=0 inherited=0/);
    assert.equal(committed.r3g_install_pending, '1');
    if (failSet.includes('listen_https')) assert.equal(committed.json_script, '/etc/r3g-ui/headers.json');
    const retry = defaultsFixture({ committed });
    assert.equal(retry.status, 0, retry.stderr);
    assert.match(retry.stdout, /SET:uhttpd.main.r3g_install_pending=1\nCOMMIT:uhttpd\nSET:uhttpd.main.home=\/www/);
    assert.match(retry.stdout, /COMMIT:firewall[\s\S]*ENABLE:r3g-ui\nENABLE:uhttpd/);
    assert.equal(committed.r3g_install_pending, undefined);
    const upgrade = defaultsFixture({ committed });
    assert.equal(upgrade.status, 0);
    assert.doesNotMatch(upgrade.stdout, /SET:|DELETE:|COMMIT:|ENABLE:/);
  }
});

test('defaults require both recovery links and the uhttpd startup link before clearing pending', { skip: !shellAvailable }, t => {
  const linkDir = fs.mkdtempSync(path.join(WINDOWS ? path.dirname(TOOLROOT) : os.tmpdir(), 'r3g-rc-'));
  const links = ['K89r3g-ui', 'S18r3g-ui', 'S50uhttpd'];
  t.after(() => {
    for (const link of links) fs.rmSync(path.join(linkDir, link), { force: true });
    fs.rmdirSync(linkDir);
  });
  const committed = {};
  for (const link of links) {
    try { fs.symlinkSync('../init.d/' + link.slice(3), path.join(linkDir, link), 'file'); }
    catch (error) {
      if (WINDOWS && error.code === 'EPERM') return t.skip('Windows symlink creation unavailable');
      throw error;
    }
  }
  for (const link of links) {
    const file = path.join(linkDir, link);
    fs.unlinkSync(file);
    if (link === 'S50uhttpd') fs.symlinkSync('../init.d/wrong', file, 'file');
    const interrupted = defaultsFixture({ committed, linkDir });
    assert.equal(interrupted.status, 1, link);
    assert.equal(committed.r3g_install_pending, '1');
    if (link === 'S50uhttpd') fs.unlinkSync(file);
    fs.symlinkSync('../init.d/' + link.slice(3), file, 'file');
  }
  const complete = defaultsFixture({ committed, linkDir });
  assert.equal(complete.status, 0, complete.stderr);
  assert.equal(committed.r3g_install_pending, undefined);
});

test('init blocks later boot services until recovery succeeds and preserves manual-restart transactions', { skip: !shellAvailable }, () => {
  assert.match(init, /^START=18$/m);
  assert.match(init, /^USE_PROCD=1$/m);
  const resolver = /^fixed53_local_resolver\(\) \(\r?\n[^]*?^\)\r?$/m;
  assert.equal([...init.matchAll(new RegExp(resolver.source, 'gm'))].length, 1,
    'Only the known fixed53 resolver function may be replaced at this orchestration boundary.');
  const safe = init.replace(resolver, 'fixed53_local_resolver() { printf "RESOLVER_BOUNDARY\\n"; }')
    .replaceAll('/usr/sbin/r3g-api', 'fixture_api');
  assert.doesNotMatch(safe, /mktemp|\/etc\/resolv\.conf|\/etc\/\.r3g|\b(?:uci|chmod|mv|ln|rm)\s/,
    'No resolver filesystem/UCI implementation may escape the memory-only boot fixture.');
  const prelude = `
recover_calls=0
fixture_api() {
 printf 'API:%s\\n' "$*"
 [ "$1" = --recover ] || return 64
 recover_calls=$((recover_calls + 1))
 [ "\${STOP_BEFORE_RECOVERY:-0}" != 1 ] &&
   { [ "\${FAIL_FIRST_RECOVERY:-0}" != 1 ] || [ "$recover_calls" -gt 1 ]; }
}
logger() { printf 'LOG:%s\\n' "$*"; }
sleep() { printf 'SLEEP:%s\\n' "$*"; [ "\${STOP_BEFORE_RECOVERY:-0}" != 1 ] || exit 77; }
procd_open_instance() { printf 'OPEN:%s\\n' "$*"; }
procd_set_param() { printf 'PARAM:%s\\n' "$*"; }
procd_close_instance() { printf 'CLOSE\\n'; }
start() { start_service; }
${safe}
`;
  const success = command(shell, ['-c', prelude + '\nboot\nprintf "NETWORK_START\\n"\n']);
  assert.equal((success.match(/API:--recover/g) || []).length, 1);
  assert(success.indexOf('API:--recover') < success.indexOf('PARAM:command fixture_api --watchdog'));
  assert(success.indexOf('API:--recover') < success.indexOf('RESOLVER_BOUNDARY'));
  assert(success.indexOf('RESOLVER_BOUNDARY') < success.indexOf('PARAM:command fixture_api --watchdog'));
  assert(success.indexOf('CLOSE') < success.indexOf('NETWORK_START'));
  assert.match(success, /PARAM:respawn 3600 2 0/);
  assert(!success.includes('CRITICAL:'));

  const delayed = spawnSync(shell, ['-c', prelude + '\nboot\nprintf "NETWORK_START\\n"\n'], {
    encoding: 'utf8', timeout: 10000, windowsHide: true,
    env: { ...process.env, FAIL_FIRST_RECOVERY: '1' }
  });
  assert.ifError(delayed.error);
  assert.equal(delayed.status, 0, `${delayed.stdout}\n${delayed.stderr}`);
  assert.equal((delayed.stdout.match(/API:--recover/g) || []).length, 2);
  assert(delayed.stdout.indexOf('API:--recover') < delayed.stdout.indexOf('CRITICAL:'));
  const recoveries = [...delayed.stdout.matchAll(/API:--recover/g)].map(match => match.index);
  assert(delayed.stdout.indexOf('CRITICAL:') < recoveries[1]);
  assert(recoveries[1] < delayed.stdout.indexOf('PARAM:command fixture_api --watchdog'));
  assert(delayed.stdout.indexOf('CLOSE') < delayed.stdout.indexOf('NETWORK_START'));
  assert.equal((delayed.stdout.match(/CRITICAL:/g) || []).length, 1);

  const blocked = spawnSync(shell, ['-c', prelude + '\nboot\nprintf "NETWORK_START\\n"\n'], {
    encoding: 'utf8', timeout: 10000, windowsHide: true,
    env: { ...process.env, FAIL_FIRST_RECOVERY: '1', STOP_BEFORE_RECOVERY: '1' }
  });
  assert.ifError(blocked.error);
  assert.equal(blocked.status, 77, `${blocked.stdout}\n${blocked.stderr}`);
  assert(!blocked.stdout.includes('NETWORK_START'), 'A failed recovery released later boot services.');
  assert(!blocked.stdout.includes('PARAM:command fixture_api --watchdog'), 'Runtime watchdog must not race boot recovery.');

  const manual = command(shell, ['-c', prelude + '\nstart_service\n']);
  assert(!manual.includes('API:--recover'), 'Manual start must leave active transactions to the service-reloading watchdog');
  assert(!manual.includes('RESOLVER_BOUNDARY'), 'Manual start must not invoke boot-only resolver repair.');
  assert.match(manual, /PARAM:command fixture_api --watchdog/);
});
