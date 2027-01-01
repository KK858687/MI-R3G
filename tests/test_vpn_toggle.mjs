// SPDX-License-Identifier: GPL-2.0-only
// Source-derived set_vpn/validation/commit units and real json-c. All files,
// UCI, netifd, helpers, WireGuard and reloads are closed in-memory substitutes.
// No production CGI, service or host /etc is executed or modified.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const src = fileURLToPath(new URL('../package/r3g-ui/src/', import.meta.url));
const load = name => fs.readFileSync(path.join(src, name), 'utf8').replaceAll('\r\n', '\n');
const vpn = load('vpn.inc');
function definitions(file, names) {
  const source = load(file);
  return names.split(' ').map(name => {
    const match = source.match(new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{[\\s\\S]*?^\\}`, 'm'));
    assert(match, `Missing production function ${name}`);
    return match[0];
  }).join('\n');
}

const secret = 'Saved_Only-123456789.~';
const key = byte => Buffer.alloc(32, byte).toString('base64');
const wgSecret = key(0x45), peerKey = key(0xfb), ownKey = key(0x87);
const roles = ['server', 'client'];
const common = { enabled: false, secret };
const ids = { local_id: 'local.example.org', remote_id: 'remote.example.org' };
const pairs = {
  frp: [{ ...common, allow_wan: true, inlet: 'wan2', port: 7000, remote_port: 6000 },
    { ...common, host: 'gateway.example.org', port: 7000, remote_port: 6000, local_ip: '192.168.1.44', local_port: 80 }],
  pptp: [{ ...common, allow_wan: true, inlet: 'wan2', username: 'Saved_User', local_ip: '10.1.1.1', peer_ip: '10.1.1.2' },
    { ...common, host: 'gateway.example.org', username: 'Saved_User' }],
  l2tp: [{ ...common, allow_wan: true, inlet: 'wan2', username: 'Saved_User', local_ip: '10.2.1.1', peer_ip: '10.2.1.2' },
    { ...common, host: 'gateway.example.org', username: 'Saved_User' }],
  ikev2: [{ ...common, ...ids, allow_wan: true, local_subnet: '10.0.0.0/24', remote_subnet: '172.16.0.0/24' },
    { ...common, ...ids, host: 'gateway.example.org', local_subnet: '10.0.0.0/24', remote_subnet: '172.16.0.0/24' }],
  ipsec: [{ ...common, ...ids, allow_wan: true, local_subnet: '10.0.0.0/24', peer_ip: '172.16.0.2' },
    { ...common, ...ids, host: 'gateway.example.org', remote_subnet: '172.16.0.0/24' }],
  wireguard: [{ ...common, secret: wgSecret, peer_key: peerKey, allow_wan: true, inlet: 'wan2', port: 51820,
    local_ip: '10.3.1.1', peer_ip: '10.3.1.2' },
  { ...common, secret: wgSecret, peer_key: peerKey, host: 'gateway.example.org', port: 51820,
    local_ip: '10.3.1.2', peer_ip: '10.3.1.1', outlet: 'wan2' }],
};
const cText = value => JSON.stringify(typeof value === 'string' ? value : JSON.stringify(value));

function wgUnavailableMaterial(material) {
  // Preserve every old WG input and lifecycle/tool/rollback assertion as
  // explicitly unexecuted material. No enabled-protocol operation enters here.
  const requests = [...material.matchAll(/\bsubmit\(("(?:[^"\\]|\\.)*"), \d+, "[^"\n]*"\);|\b(begin_case|inspect_view)\(/g)];
  assert(requests.length, 'WG material must retain explicit API probes');
  const probes = requests.map(match => `wg_unavailable_cases(${match[1] || 'NULL'});`);
  return `\n#if 0 /* Superseded WG-only material, not executed coverage. */\n${material}\n#endif\n    ${probes.join('\n    ')}`;
}

test('VPN full saves accept the requested enabled state and retain two-field toggle compatibility', () => {
  const set = definitions('vpn.inc', 'set_vpn');
  assert.match(set, /state_only = json_object_object_length\(body\) == 2/);
  assert.match(set, /vpn_profile_required/);
  assert.doesNotMatch(set, /enabled != jbool\(old, "enabled", false\)|vpn_toggle_required/);
  assert.doesNotMatch(vpn.slice(0, vpn.indexOf('#undef VPN_PROTOCOL')), /"(?:intent|toggle)"/);
  const validate = definitions('vpn.inc', 'vpn_validate');
  assert.match(validate, /strlen\(secret\) < 16 \|\| strlen\(secret\) > 96/);
  assert.match(validate, /!vpn_wg_key\(secret\) \|\| !vpn_wg_key\(peer_key\) \|\| secure_equal/);
});

function scenarios() {
  const lines = [];
  const add = line => lines.push(line);
  const reset = (name, role, profile) => {
    add(`begin_case("${name}", ${role});`);
    if (profile) add(`seed("${name}", ${role}, ${cText(JSON.stringify(profile, null, 2) + '\n')});`);
  };
  const submit = (body, code = '', status = code ? 409 : 0) =>
    add(`submit(${cText(body)}, ${status}, "${code}");`);
  for (const [name, profiles] of Object.entries(pairs)) {
    const begin = lines.length;
    const legacy = { ...profiles[0], allow_wan: false };
    const saveServer = (change = {}) => ({ ...legacy, role: 'server', secret: undefined, ...change });
    reset(name, 0);
    add('inspect_view(true, false, false);');
    reset(name, 0, legacy);
    add('inspect_view(false, false, true);');
    submit({ role: 'server', enabled: false });
    add('expect_only_state(false); inspect_view(false, false, true);');
    submit(saveServer());
    add('expect_server_profile(false, true); assert(!checks && !candidate_writes && !listener_checks); inspect_view(true, false, true);');
    reset(name, 0, legacy);
    submit(saveServer({ allow_wan: undefined }));
    add('expect_server_profile(false, true); assert(!checks && !candidate_writes && !listener_checks);');
    reset(name, 0, legacy);
    submit({ role: 'server', enabled: true });
    add('expect_server_profile(true, true); assert(checks == 1 && listener_checks == 1); inspect_view(true, true, true);');
    reset(name, 0, { ...legacy, enabled: true });
    add('inspect_view(false, true, true);');
    submit({ role: 'server', enabled: false });
    add('expect_server_profile(false, false); inspect_view(false, false, true);');
    reset(name, 0, { ...legacy, enabled: true });
    submit(saveServer({ enabled: true }));
    add('expect_server_profile(true, true); assert(checks == 1 && listener_checks == 1);');
    // Migration cannot bypass the newly exposed listener's firewall checks.
    reset(name, 0, legacy);
    add('saved_dnat = true;');
    submit({ role: 'server', enabled: true }, 'vpn_dnat_conflict');
    add('inspect_view(false, false, true);');
    for (const [role, profile] of profiles.entries()) {
      const toggle = enabled => ({ role: roles[role], enabled });
      const full = (change = {}) => ({ ...profile, role: roles[role], ...change });
      reset(name, role);
      submit(toggle(true), 'vpn_profile_required');
      add('assert(!writes && !checks && !reloads && !candidate_writes);');
      submit(toggle(false));
      add('assert(!writes && !checks && reloads == 1 && !*saved[current]);');
      submit(full({ enabled: true }));
      add('assert(writes == 1 && checks == 1 && reloads == 1 && listener_checks == 1);');
      submit(full());
      add('assert(writes == 1 && reloads == 1 && !checks && !candidate_writes);');
      submit(full({ enabled: true, secret: undefined }));
      add('expect_only_state(true); assert(checks == 1 && listener_checks == 1);');
      submit(full({ secret: undefined }));
      add('expect_only_state(false); assert(!checks && !candidate_writes && !listener_checks);');
      // The start request supplies neither draft fields nor a secret.
      submit(toggle(true));
      add('assert(writes == 1 && checks == 1 && reloads == 1 && listener_checks == 1); expect_only_state(true);');
      submit(full({ enabled: true, secret: undefined }));
      add('assert(checks == 1 && writes == 1); expect_only_state(true);');
      submit(full());
      add('expect_only_state(false); assert(!checks && !candidate_writes && !listener_checks);');
      submit(toggle(false));
      add('expect_only_state(false); assert(!checks && !candidate_writes && !listener_checks && reloads == 1);');
      submit(toggle(true));
      add('expect_only_state(true);');
      // A stop failure restores the exact enabled profile, not the start draft.
      add('fail_reloads = 1;');
      submit(toggle(false), 'vpn_reload_rolled_back', 500);
      add('assert(writes == 2 && reloads == 2 && !checks && !candidate_writes && !listener_checks); fail_reloads = 0;');
      // Stopping must not depend on the current WAN2, LAN, helper or listeners.
      add('wan2_up = lan_up = helper_up = false; upnp_on = true; firewall_error = true;');
      submit(toggle(false));
      add('expect_only_state(false); assert(!checks && !candidate_writes && !listener_checks && !wan2_queries && !lan_queries);');
      submit(full()); // Disabled profiles can be saved without live prerequisites.
      add('assert(!checks && !candidate_writes && !wan2_queries && !lan_queries);');
      submit(full({ secret: '1' }), 'invalid_config', 400);
      submit(full({ secret: '' }), 'invalid_config', 400);
      submit({ ...toggle(true), secret: 'not-a-draft-secret' },
        profile.inlet === 'wan2' ? 'vpn_inlet_required' : 'invalid_config', profile.inlet === 'wan2' ? 409 : 400);
      submit({ role: roles[role], enabled: 1 }, 'invalid_config', 400);
      submit({ ...toggle(true), running: true }, 'invalid_config', 400);

      reset(name, role, profile);
      add('helper_up = false;');
      submit(toggle(true), 'vpn_unavailable');
      add('assert(listener_checks == 1 && !checks && !candidate_writes && !writes && !reloads); helper_up = true; init_up = false;');
      submit(toggle(true), 'vpn_unavailable');
      add('assert(!listener_checks && !writes && !reloads); init_up = true; runtime_ok = false;');
      submit(toggle(true), 'vpn_stage_failed', 500);
      add('runtime_ok = true; fail_stage = true;');
      submit(toggle(true), 'vpn_stage_failed', 500);
      add('assert(!checks && !writes && !reloads && candidate_writes == 1); fail_stage = false; reject_check = true;');
      submit(toggle(true), 'vpn_check_failed');
      add('assert(checks == 1 && !writes && !reloads); reject_check = false; fail_write = true;');
      submit(toggle(true), 'vpn_commit_rolled_back', 500);
      add('assert(writes == 2 && !reloads); fail_write = false; fail_reloads = 1;');
      submit(toggle(true), 'vpn_reload_rolled_back', 500);
      add('assert(writes == 2 && reloads == 2); fail_reloads = 2;');
      submit(toggle(true), 'vpn_restore_reload_failed', 500);
      add('assert(writes == 2 && reloads == 2); fail_reloads = 0; bad_file[current] = true;');
      submit(toggle(true), 'vpn_invalid_file', 500);
      submit(toggle(false), 'vpn_invalid_file', 500);
      add('bad_file[current] = false;');

      reset(name, role, profile);
      add(`seed("${name}", ${1 - role}, ${cText({ ...profiles[1 - role], enabled: true })});`);
      submit(toggle(true), 'vpn_role_conflict');
      submit(toggle(false));
      add('expect_only_state(false);');

      reset(name, role);
      add('fail_reloads = 1;');
      submit(toggle(false), 'vpn_reload_failed', 500);
      add('assert(!writes && reloads == 1 && !checks && !candidate_writes && !*saved[current]);');

      if (profile.inlet === 'wan2' || profile.outlet === 'wan2') {
        reset(name, role, profile);
        add('wan2_up = false;');
        submit(toggle(true), 'vpn_wan2_unavailable');
        add('assert(wan2_queries && !listener_checks && !writes && !reloads);');
        submit(full());
        submit(toggle(false));
      }
      if (name === 'frp' && role === 1) {
        reset(name, role, profile);
        add('lan_up = false;');
        submit(toggle(true), 'invalid_config', 400);
        add('assert(lan_queries && !listener_checks && !writes);');
        submit(toggle(false));
      }
      if (name === 'wireguard') {
        reset(name, role, profile);
        for (const field of ['wg_up', 'jsonfilter_up']) {
          add(`${field} = false;`);
          submit(toggle(true), 'vpn_unavailable');
          add(`${field} = true; assert(!candidate_writes && !writes);`);
        }
        add('wg_error = true;');
        submit(toggle(true), 'vpn_check_failed');
        add('assert(wg_calls == 1 && !checks && !writes); wg_error = false; own_peer_key = true;');
        submit(toggle(true), 'vpn_check_failed');
        add('assert(wg_calls == 1 && !checks && !writes); own_peer_key = false;');
        for (const bad of ['', 'A'.repeat(43) + '=', key(1).slice(0, 43), peerKey])
          submit(full({ secret: bad }), 'invalid_config', 400);
      }
    }
    if (name === 'wireguard') lines.splice(begin, lines.length - begin,
      wgUnavailableMaterial(lines.slice(begin).join('\n    ')));
  }
  // Both roles of both IKE modes share charon and may not start concurrently.
  for (const [name, shared] of [['ikev2', 'ipsec'], ['ipsec', 'ikev2']]) {
    for (const role of [0, 1]) for (const other of [0, 1]) {
      reset(name, role, pairs[name][role]);
      add(`seed("${shared}", ${other}, ${cText({ ...pairs[shared][other], enabled: true })});`);
      submit({ role: roles[role], enabled: true }, 'vpn_protocol_conflict');
      submit({ role: roles[role], enabled: false });
    }
  }
  // Router-wide listeners conflict even across inlets or when not exposed.
  for (const [name, profile, other, otherRole] of [
    ['frp', { ...pairs.frp[0], port: 1723, allow_wan: false }, 'pptp', 0],
    ['wireguard', { ...pairs.wireguard[0], port: 4500, allow_wan: false }, 'ikev2', 1],
  ]) {
    const begin = lines.length;
    reset(name, 0, profile);
    add(`seed("${other}", ${otherRole}, ${cText({ ...pairs[other][otherRole], enabled: true })});`);
    submit({ role: 'server', enabled: true }, 'vpn_port_conflict');
    submit({ role: 'server', enabled: false });
    if (name === 'wireguard') lines.splice(begin, lines.length - begin,
      wgUnavailableMaterial(lines.slice(begin).join('\n    ')));
  }
  // Each server's exposed listener must traverse saved firewall/NAT checks.
  for (const [name, profiles] of Object.entries(pairs)) {
    const begin = lines.length;
    reset(name, 0, profiles[0]);
    add('firewall_error = true;');
    submit({ role: 'server', enabled: true }, 'uci_load_failed', 500);
    add('firewall_error = false; redirect.kind = "dmz"; redirect.inlet = ' + cText(profiles[0].inlet || 'wan') + '; firewall_config.sections = &redirect.el;');
    submit({ role: 'server', enabled: true }, 'vpn_dmz_conflict');
    add(`redirect.kind = "nat"; redirect.protocol = "${['frp', 'pptp'].includes(name) ? 'tcp' : 'udp'}"; redirect.ports = "1-65535";`);
    submit({ role: 'server', enabled: true }, 'vpn_nat_port_conflict');
    add('firewall_config.sections = NULL; saved_dnat = true;');
    submit({ role: 'server', enabled: true }, 'vpn_dnat_conflict');
    add('saved_dnat = false; policy_error = true;');
    submit({ role: 'server', enabled: true }, 'nat_policy_invalid_file', 500);
    submit({ role: 'server', enabled: false });
    if (name === 'wireguard') lines.splice(begin, lines.length - begin,
      wgUnavailableMaterial(lines.slice(begin).join('\n    ')));
  }
  reset('frp', 0, { ...pairs.frp[0], inlet: 'wan' });
  add('upnp_on = true;');
  submit({ role: 'server', enabled: true }, 'vpn_upnp_mapping_conflict');
  add('upnp_excluded = true;');
  submit({ role: 'server', enabled: true }, 'vpn_upnp_mapping_conflict');
  add('upnp_native_excluded = true;');
  submit({ role: 'server', enabled: true });
  reset('frp', 0, { ...pairs.frp[0], port: 5000, allow_wan: false });
  add('upnp_on = true;');
  submit({ role: 'server', enabled: true }, 'vpn_upnp_listener_conflict');
  reset('frp', 0, pairs.frp[0]);
  add('fail_reloads = 1; fail_restore = true;');
  submit({ role: 'server', enabled: true }, 'vpn_rollback_failed', 500);
  return lines.join('\n    ');
}

function harnessSource() {
  const metadata = vpn.slice(vpn.indexOf('#define VPN_INIT'), vpn.indexOf('#undef VPN_PROTOCOL') + '#undef VPN_PROTOCOL'.length);
  return String.raw`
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
#define RELOAD_TIMEOUT 8
#define UPNP_HTTP_PORT 5000
${load('config.c').match(/^struct nat_policy_interval .+$/m)[0]}
${definitions('validate.c', 'v_ipv4 v_clean_string')}
${definitions('config.c', 'fail invalid object_keys string_value bool_field int_field ipv4_number ipv4_unicast dns_rule_domain nat_policy_parse_cidr decimal nat_port_range nat_protocol_overlaps')}
${metadata}
${vpn.match(/^struct vpn_listener \{[\s\S]*?^\};/m)[0]}

static char saved[12][R3G_MAX_BODY + 1], before[12][R3G_MAX_BODY + 1], candidate[R3G_MAX_BODY + 1];
static bool bad_file[12], init_up, helper_up, wg_up, jsonfilter_up, wan2_up, lan_up;
static bool runtime_ok, fail_stage, reject_check, fail_write, fail_restore, wg_error, own_peer_key;
static bool firewall_error, saved_dnat, policy_error, upnp_on, upnp_excluded, upnp_native_excluded;
static unsigned current, writes, checks, reloads, candidate_writes, listener_checks, wg_calls;
static unsigned submissions, fail_reloads, wan2_queries, lan_queries;
static bool wg_refusal_active;
#define WG_NO_EFFECT() assert(!wg_refusal_active)
static const struct vpn_protocol *active_protocol;
struct uci_element { struct uci_element *next; };
struct uci_context { int fixture; };
struct uci_package { struct uci_element *sections; };
struct uci_section { struct uci_element el; const char *kind, *inlet, *protocol, *ports; };
static struct uci_context context;
static struct uci_package network_config, firewall_config;
static struct uci_section wan2_section, redirect;
#define uci_foreach_element(head, el) for ((el) = *(head); (el); (el) = (el)->next)
#define uci_to_section(el) ((struct uci_section *)(el))
static struct uci_context *uci_alloc_context(void) { WG_NO_EFFECT(); return &context; }
static void uci_free_context(struct uci_context *ctx) { WG_NO_EFFECT(); assert(ctx == &context); }
static struct uci_package *load_package(struct uci_context *ctx, const char *name, struct api_error *e) {
    WG_NO_EFFECT();
    assert(ctx == &context);
    if (!strcmp(name, "network")) { wan2_queries++; return &network_config; }
    assert(!strcmp(name, "firewall"));
    if (firewall_error) { fail(e, 500, "uci_load_failed", "fixture"); return NULL; }
    return &firewall_config;
}
static struct uci_section *named_section(struct uci_context *ctx, struct uci_package *pkg,
                                         const char *name, const char *type) {
    WG_NO_EFFECT();
    assert(ctx == &context && pkg == &network_config && !strcmp(name, "wan2") && !strcmp(type, "interface"));
    return wan2_up ? &wan2_section : NULL;
}
static const char *option(struct uci_context *ctx, struct uci_section *section, const char *name, const char *fallback) {
    WG_NO_EFFECT();
    assert(ctx == &context && section);
    if (section == &wan2_section) { assert(!strcmp(name, "r3g_wan2")); return "1"; }
    assert(!strcmp(name, "src_dport")); return section->ports ? section->ports : fallback;
}
static bool nat_bool_option(struct uci_context *ctx, struct uci_section *section, const char *name,
                            bool fallback, bool *out) {
    WG_NO_EFFECT();
    assert(ctx == &context && section && name);
    *out = section == &wan2_section ? false : fallback; return true;
}
static bool nat_managed_dmz(struct uci_context *ctx, struct uci_section *section) {
    WG_NO_EFFECT();
    assert(ctx == &context); return section->kind && !strcmp(section->kind, "dmz");
}
static bool nat_managed_rule(struct uci_context *ctx, struct uci_section *section) {
    WG_NO_EFFECT();
    assert(ctx == &context); return section->kind && !strcmp(section->kind, "nat");
}
static bool nat_optional_string(struct uci_context *ctx, struct uci_section *section, const char *name,
                                const char *fallback, const char **out) {
    WG_NO_EFFECT();
    assert(ctx == &context && !strcmp(name, "r3g_inlet")); *out = section->inlet ? section->inlet : fallback; return true;
}
static bool nat_inlet_valid(const char *inlet, bool secondary) {
    return !strcmp(inlet, "wan") || (secondary && !strcmp(inlet, "wan2"));
}
static bool nat_protocol_option(struct uci_context *ctx, struct uci_section *section, char out[8]) {
    WG_NO_EFFECT();
    assert(ctx == &context && section->protocol && strlen(section->protocol) < 8);
    strcpy(out, section->protocol); return true;
}
static json_object *read_nat_policies(struct api_error *e) {
    WG_NO_EFFECT();
    if (policy_error) { fail(e, 500, "nat_policy_invalid_file", "fixture"); return NULL; }
    if (!saved_dnat) return json_tokener_parse("{\"rules\":[]}");
    return json_tokener_parse("{\"rules\":[{\"enabled\":true,\"action\":\"dnat\",\"ingress\":\"wan\"},{\"enabled\":true,\"action\":\"dnat\",\"ingress\":\"wan2\"}]}");
}
static bool upnp_installed(void) { WG_NO_EFFECT(); return upnp_on; }
static json_object *upnp_read_settings(struct uci_context *ctx, struct api_error *e) {
    WG_NO_EFFECT();
    assert(ctx == &context && e && upnp_on); return json_tokener_parse("{\"enabled\":true}");
}
static bool upnp_port_excluded(json_object *settings, unsigned port) {
    WG_NO_EFFECT();
    assert(settings && port); return upnp_excluded;
}
static bool upnp_native_ports_excluded(struct uci_context *ctx, unsigned low, unsigned high) {
    WG_NO_EFFECT();
    assert(ctx == &context && low == high && low); return upnp_native_excluded;
}
static unsigned index_of(const char *name) {
    for (unsigned i = 0; i < 6; i++) for (unsigned role = 0; role < 2; role++)
        if (!strcmp(name, vpn_protocols[i].file[role])) return i * 2 + role;
    assert(false); return 0;
}
struct fixture_stat { unsigned st_mode, st_uid, st_nlink; };
static int fixture_lstat(const char *name, struct fixture_stat *st) {
    WG_NO_EFFECT();
    unsigned i = index_of(name);
    if (!*saved[i]) { errno = ENOENT; return -1; }
    *st = (struct fixture_stat){bad_file[i] ? 0644 : 0600, 0, 1}; return 0;
}
#define stat fixture_stat
#define lstat fixture_lstat
#define geteuid() 0
#define S_ISREG(mode) ((mode) == 0600 || (mode) == 0644)
static bool safe_fixed_directory(const char *name) { WG_NO_EFFECT(); assert(!strcmp(name, "/etc/r3g-ui")); return true; }
static bool private_directory(const char *name, const char *parent) {
    assert(!strcmp(parent, "/etc")); return safe_fixed_directory(name);
}
static bool sync_directory(const char *name) { return safe_fixed_directory(name); }
static bool runtime_directory(void) { WG_NO_EFFECT(); return runtime_ok; }
static bool ntp_fixed_executable(const char *name) {
    WG_NO_EFFECT();
    if (!strcmp(name, VPN_INIT)) return init_up;
    if (!strcmp(name, "/usr/bin/wg")) return wg_up;
    if (!strcmp(name, "/usr/bin/jsonfilter")) return jsonfilter_up;
    assert(!strcmp(name, active_protocol->helper)); return helper_up;
}
bool read_text(const char *name, char *out, size_t capacity) {
    WG_NO_EFFECT();
    const char *text = saved[index_of(name)]; assert(strlen(text) < capacity); strcpy(out, text); return true;
}
bool write_atomic(const char *name, const char *text, size_t length, unsigned mode) {
    WG_NO_EFFECT();
    assert(mode == 0600 && length == strlen(text) && length <= R3G_MAX_BODY);
    if (!strcmp(name, VPN_CANDIDATE)) {
        assert(!*candidate && !writes && !reloads); candidate_writes++; strcpy(candidate, text); return !fail_stage;
    }
    unsigned i = index_of(name); assert(i == current && !*candidate);
    writes++;
    if (writes == 2 && fail_restore) return false;
    strcpy(saved[i], text); return !(writes == 1 && fail_write);
}
static bool unlink_known(const char *name) {
    WG_NO_EFFECT();
    if (!strcmp(name, VPN_CANDIDATE)) { *candidate = 0; return true; }
    unsigned i = index_of(name); assert(i == current); *saved[i] = 0; return true;
}
json_object *ubus_call(const char *object, const char *method) {
    WG_NO_EFFECT();
    assert(!strcmp(method, "status")); lan_queries++;
    if (!strcmp(object, "network.interface.r3g_lan2")) return NULL;
    assert(!strcmp(object, "network.interface.lan"));
    return lan_up ? json_tokener_parse("{\"up\":true,\"ipv4-address\":[{\"address\":\"192.168.1.1\",\"mask\":24}]}") : NULL;
}
int run_command(const char *const argv[], char *out, size_t capacity, unsigned timeout) {
    WG_NO_EFFECT();
    assert(timeout > 0);
    for (unsigned i = 0; argv[i]; i++) {
        assert(!strstr(argv[i], "${secret}") && !strstr(argv[i], "${wgSecret}"));
    }
    if (!strcmp(argv[0], "/bin/ubus")) {
        assert(out && capacity > 32 && !strcmp(argv[3], "call") && !strcmp(argv[4], "service"));
        assert(!strcmp(argv[5], "list") && !strcmp(argv[6], "{\"name\":\"r3g-vpn\"}") && !argv[7]);
        strcpy(out, "{\"r3g-vpn\":{\"instances\":{}}}"); return 0;
    }
    if (!strcmp(argv[0], "/bin/sh")) {
        assert(!strcmp(active_protocol->name, "wireguard") && *candidate && !checks && !writes && !reloads && !wg_calls);
        assert(!strcmp(argv[1], "-c") && !argv[3]);
        assert(!strcmp(argv[2], "/usr/bin/jsonfilter -i " VPN_CANDIDATE " -e '@.secret' | /usr/bin/wg pubkey"));
        assert(out && capacity >= 46); strcpy(out, own_peer_key ? "${peerKey}\n" : "${ownKey}\n");
        wg_calls++; return wg_error;
    }
    assert(!out && !capacity);
    if (!strcmp(argv[0], active_protocol->helper)) {
        assert(helper_up && !strcmp(argv[1], vpn_roles[current % 2]) && !strcmp(argv[2], "check"));
        assert(!strcmp(argv[3], VPN_CANDIDATE) && !argv[4] && *candidate && !writes && !reloads);
        assert(!strcmp(saved[current], before[current]));
        json_object *profile = parse_json_request(candidate, strlen(candidate));
        assert(profile && jbool(profile, "enabled", false) && *jstr(profile, "secret"));
        json_object_put(profile); checks++; return reject_check;
    }
    assert(init_up && !strcmp(argv[0], VPN_INIT) && !strcmp(argv[1], "reload") && !strcmp(argv[2], active_protocol->name) && !argv[3]);
    assert(!*candidate && reloads < 2);
    if (reloads) assert(!strcmp(saved[current], before[current]));
    reloads++; return reloads <= fail_reloads;
}
${definitions('vpn.inc', 'vpn_protocol_for vpn_selectable_inlet vpn_wan2_available vpn_fqdn vpn_private vpn_wg_key vpn_subnet vpn_lan_host vpn_validate vpn_read vpn_ike vpn_transport vpn_listener_for vpn_listener_overlaps vpn_nat_conflict vpn_dmz_conflict vpn_dnat_conflict vpn_dnat_on vpn_check_saved_dnat vpn_upnp_compatible vpn_check_saved_upnp vpn_check_redirects')}
${definitions('vpn.inc', 'vpn_check_listeners').replace('{', '{\n    listener_checks++;')}
${definitions('vpn.inc', 'vpn_helper_available vpn_instances get_vpn vpn_wg_check vpn_check vpn_commit vpn_can_enable set_vpn')}

static void begin_case(const char *name, unsigned role) {
    struct api_error error = {0};
    char action[32]; snprintf(action, sizeof(action), "vpn.%s", name);
    active_protocol = vpn_protocol_for(action, &error); assert(active_protocol && !error.status && role < 2);
    current = (unsigned)(active_protocol - vpn_protocols) * 2 + role;
    memset(saved, 0, sizeof(saved)); memset(bad_file, 0, sizeof(bad_file)); *candidate = 0;
    init_up = helper_up = wg_up = jsonfilter_up = wan2_up = lan_up = runtime_ok = true;
    fail_stage = reject_check = fail_write = fail_restore = wg_error = own_peer_key = false;
    firewall_error = saved_dnat = policy_error = upnp_on = upnp_excluded = upnp_native_excluded = false;
    fail_reloads = 0; firewall_config.sections = NULL;
    redirect = (struct uci_section){0};
}
static void seed(const char *name, unsigned role, const char *text) {
    struct api_error error = {0}; char action[32]; snprintf(action, sizeof(action), "vpn.%s", name);
    const struct vpn_protocol *p = vpn_protocol_for(action, &error); assert(p && role < 2);
    unsigned i = (unsigned)(p - vpn_protocols) * 2 + role;
    assert(strlen(text) < sizeof(saved[i])); strcpy(saved[i], text);
}
static void expect_only_state(bool enabled) {
    json_object *old = parse_json_request(before[current], strlen(before[current]));
    json_object *next = parse_json_request(saved[current], strlen(saved[current]));
    assert(old && next); add_bool(old, "enabled", enabled);
    if (!(current % 2) && enabled) add_bool(old, "allow_wan", true);
    assert(json_object_equal(old, next));
    json_object_put(old); json_object_put(next);
}
static void expect_server_profile(bool enabled, bool allow) {
    json_object *old = parse_json_request(before[current], strlen(before[current]));
    json_object *next = parse_json_request(saved[current], strlen(saved[current]));
    assert(!(current % 2) && old && next);
    add_bool(old, "enabled", enabled); add_bool(old, "allow_wan", allow); assert(json_object_equal(old, next));
    json_object_put(old); json_object_put(next);
}
static void inspect_view(bool allow, bool enabled, bool present) {
    struct api_error error = {0};
    char untouched[sizeof(saved)]; memcpy(untouched, saved, sizeof(saved));
    unsigned old_writes = writes, old_checks = checks, old_reloads = reloads, old_candidate_writes = candidate_writes;
    json_object *out = get_vpn(active_protocol->action, &error), *server = jget(out, "server"), *client = jget(out, "client");
    assert(out && server && client && !error.status && jbool(server, "allow_wan", !allow) == allow);
    assert(jbool(server, "enabled", !enabled) == enabled && jbool(server, "has_secret", !present) == present);
    assert(!has_key(server, "secret") && !has_key(client, "secret") && !has_key(client, "allow_wan"));
    assert(!memcmp(untouched, saved, sizeof(saved)) && writes == old_writes && checks == old_checks);
    assert(reloads == old_reloads && candidate_writes == old_candidate_writes);
    json_object_put(out);
}
static void submit(const char *text, int status, const char *code) {
    struct api_error error = {0}; json_object *body = parse_json_request(text, strlen(text));
    assert(body && !*candidate);
    memcpy(before, saved, sizeof(saved));
    writes = checks = reloads = candidate_writes = listener_checks = wg_calls = wan2_queries = lan_queries = 0;
    submissions++;
    json_object *out = set_vpn(active_protocol->action, body, &error);
    if (error.status != status || strcmp(error.code, code))
        fprintf(stderr, "Submission %u (%s/%s) expected %d %s, got %d %s: %s\n", submissions,
                active_protocol->name, vpn_roles[current % 2], status, code, error.status, error.code, error.message);
    assert(error.status == status && !strcmp(error.code, code) && (out != NULL) == !status && !*candidate);
    assert(!strstr(error.message, "${secret}") && !strstr(error.message, "${wgSecret}"));
    for (unsigned i = 0; i < 12; i++) if (i != current) assert(!strcmp(saved[i], before[i]));
    if (status && !fail_restore) assert(!strcmp(saved[current], before[current]));
    if (status && status < 500) assert(!writes && !reloads);
    if (!status) assert(jbool(out, "applied", false) && json_object_object_length(out) == 1 && reloads == 1);
    if (!status && json_object_object_length(body) == 2 && *before[current]) expect_only_state(jbool(body, "enabled", false));
    json_object_put(body); json_object_put(out);
}
static void wg_unavailable(const char *text) {
    struct api_error error = {0};
    char old_saved[sizeof(saved)], old_candidate[sizeof(candidate)];
    bool old_bad_file[sizeof(bad_file) / sizeof(bad_file[0])];
    memcpy(old_saved, saved, sizeof(saved)); memcpy(old_candidate, candidate, sizeof(candidate));
    memcpy(old_bad_file, bad_file, sizeof(bad_file));
    unsigned old_writes = writes, old_checks = checks, old_reloads = reloads, old_candidates = candidate_writes;
    unsigned old_listeners = listener_checks, old_wg_calls = wg_calls, old_wan2 = wan2_queries, old_lan = lan_queries;
    json_object *body = text ? parse_json_request(text, strlen(text)) : NULL;
    assert(!text || body);
    wg_refusal_active = true;
    json_object *out = text ? set_vpn("vpn.wireguard", body, &error) : get_vpn("vpn.wireguard", &error);
    wg_refusal_active = false;
    assert(!out && error.status == 501 && !strcmp(error.code, "UNSUPPORTED"));
    assert(!strcmp(error.message, "WireGuard is temporarily unavailable in this build."));
    assert(!memcmp(old_saved, saved, sizeof(saved)) && !memcmp(old_candidate, candidate, sizeof(candidate)));
    assert(!memcmp(old_bad_file, bad_file, sizeof(bad_file)));
    assert(writes == old_writes && checks == old_checks && reloads == old_reloads && candidate_writes == old_candidates);
    assert(listener_checks == old_listeners && wg_calls == old_wg_calls && wan2_queries == old_wan2 && lan_queries == old_lan);
    json_object_put(body);
}
static void wg_unavailable_cases(const char *text) {
    char old_saved[sizeof(saved)], old_candidate[sizeof(candidate)];
    memcpy(old_saved, saved, sizeof(saved)); memcpy(old_candidate, candidate, sizeof(candidate));
    const unsigned server = index_of("/etc/r3g-ui/vpn-wireguard-server.json");
    const unsigned client = index_of("/etc/r3g-ui/vpn-wireguard-client.json");
    for (unsigned state = 0; state < 3; state++) {
        memset(saved, 0, sizeof(saved)); memset(candidate, 0, sizeof(candidate));
        if (state == 1) {
            strcpy(saved[server], ${cText(pairs.wireguard[0])});
            strcpy(saved[client], ${cText(pairs.wireguard[1])});
        }
        if (state == 2) {
            strcpy(saved[server], "{bad"); strcpy(saved[client], "{bad");
            strcpy(saved[0], "unrelated-profile-must-not-be-read");
            strcpy(candidate, "existing-candidate-must-not-be-touched");
        }
        wg_unavailable(text);
    }
    memcpy(saved, old_saved, sizeof(saved)); memcpy(candidate, old_candidate, sizeof(candidate));
}
int main(void) {
    ${scenarios()}
    printf("%u VPN save/start/stop submissions; all effects were memory-only\n", submissions);
    return 0;
}`;
}

test('VPN committed-profile toggles: five enabled protocols plus WG refusals, both roles, conflicts, prerequisites and rollback', t => {
  const win = process.platform === 'win32';
  const tools = path.join(process.env.LOCALAPPDATA || '', 'Temp/opencode/r3g-tools');
  const prefix = path.join(tools, 'staging-win');
  const compiler = win ? path.join(tools, 'zig-x86_64-windows-0.14.1/zig.exe') : 'cc';
  const lib = path.join(prefix, 'lib/libjson-c.a');
  const pkg = !win && spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
  if (win ? !fs.existsSync(compiler) || !fs.existsSync(lib) : pkg.status !== 0 || spawnSync(compiler, ['--version']).status !== 0)
    return t.skip('Requires a host compiler and real json-c development library.');
  const cwd = fs.mkdtempSync(path.join(win ? path.dirname(tools) : os.tmpdir(), 'r3g-vpn-toggle-'));
  const file = path.join(cwd, 'unit.c'), exe = path.join(cwd, win ? 'unit.exe' : 'unit');
  const run = (command, args) => {
    const result = spawnSync(command, args, { cwd, encoding: 'utf8', timeout: 120000, windowsHide: true });
    assert.ifError(result.error);
    assert.equal(result.status, 0, `${command}: ${result.stdout}\n${result.stderr}`);
    return result.stdout;
  };
  try {
    fs.writeFileSync(file, harnessSource());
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
