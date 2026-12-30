// SPDX-License-Identifier: GPL-2.0-only
// Source contracts for the completed read-only configuration hardening audit.
// These tests inspect the implementation only; they never execute the CGI or
// access the development host's /etc.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const source = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/src/config.c'), 'utf8');
const codeOnly = source.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\*[\s\S]*?\*\/|\/\/[^\n]*/g,
  value => value.replace(/[^\n]/g, ' '));

function definition(name) {
  const match = new RegExp(`\\b${name}\\s*\\(`).exec(codeOnly);
  assert(match, `Missing C function ${name}`);
  const opening = codeOnly.indexOf('{', match.index);
  assert(opening >= 0, `Missing opening brace for ${name}`);
  let depth = 0;
  for (let index = opening; index < codeOnly.length; index++) {
    if (codeOnly[index] === '{') depth++;
    else if (codeOnly[index] === '}' && --depth === 0)
      return source.slice(match.index, index + 1);
  }
  assert.fail(`Unclosed C function ${name}`);
}

test('Wi-Fi encryption and disabled UCI types fail closed before POST defaults are used', () => {
  const stringOption = definition('wifi_string_option');
  const encryption = definition('wifi_encryption_option');
  const disabled = definition('wifi_disabled_option');
  const security = definition('wifi_security_options');
  const prepare = definition('prepare_wifi');

  assert.match(stringOption, /if \(!option_value\)/);
  assert.match(stringOption, /option_value->type\s*!=\s*UCI_TYPE_STRING/);
  assert.match(stringOption, /return fail\(e,\s*409,\s*"unsupported_wifi"/);
  assert.match(stringOption, /cannot be interpreted safely/);
  assert.match(encryption, /wifi_string_option\(ctx,\s*s,\s*"encryption",\s*"none"/);
  assert.match(encryption, /outside the supported native security modes/);
  assert.match(disabled, /wifi_string_option\(ctx,\s*s,\s*"disabled",\s*fallback \? "1" : "0"/);
  assert.match(disabled, /cannot be interpreted safely/);
  assert.match(security, /wifi_encryption_option\(ctx,\s*s,\s*encryption/);
  assert.match(security, /wifi_disabled_option\(ctx,\s*s,\s*false,\s*disabled/);

  const oldSecurity = prepare.indexOf('wifi_security_options(ctx, iface, &old_enc, &old_key, &old_off, e)');
  const encryptionField = prepare.indexOf('string_field(i, "encryption", old_enc, &enc, e)');
  const disabledField = prepare.indexOf('bool_field(i, "disabled", old_off, &off, e)');
  assert(oldSecurity >= 0 && oldSecurity < encryptionField && oldSecurity < disabledField,
    'POST must validate existing Wi-Fi option types before reading editable fields.');
  assert.doesNotMatch(prepare, /(?<![A-Za-z0-9_])option\(ctx,\s*iface,\s*"encryption"/,
    'POST must not turn a malformed encryption option into an open network.');
  assert.doesNotMatch(prepare, /option_bool\(ctx,\s*iface,\s*"disabled"/,
    'POST must not turn a malformed disabled option into an enabled AP.');
});

test('Wi-Fi combined markers are type-checked before any individual AP edit', () => {
  const prepare = definition('prepare_wifi');
  const marker = prepare.indexOf('marker = uci_lookup_option(ctx, iface, "r3g_combined_id")');
  const markerType = prepare.indexOf('marker->type != UCI_TYPE_STRING');
  const combinedCheck = prepare.indexOf('wifi_combined_validate(ctx, p, combined');
  const radioLoop = prepare.indexOf('for (size_t ri = 0; ri < json_object_array_length(radios); ri++)');
  const individualSecurity = prepare.indexOf('wifi_security_options(ctx, iface, &old_enc, &old_key, &old_off, e)');

  assert(marker >= 0 && markerType > marker);
  assert.match(prepare, /A combined AP marker is malformed and cannot be edited safely/);
  assert.match(prepare, /!combined_present[\s\S]*?must be updated through the combined settings field/);
  assert(markerType < combinedCheck && combinedCheck < radioLoop && radioLoop < individualSecurity,
    'Malformed combined state must be rejected before individual interface edits.');
});

test('DNS override contracts reject exact and parent/child dnsmasq domain conflicts', () => {
  const overlap = definition('dns_domains_overlap');
  const get = definition('dns_overrides_get');
  const prepare = definition('dns_overrides_prepare');

  assert.match(overlap, /!strcasecmp\(first,\s*second\)/);
  assert.match(overlap, /first_len > second_len[\s\S]*first\[first_len - second_len - 1\]\s*==\s*'\.'/);
  assert.match(overlap, /second_len > first_len[\s\S]*second\[second_len - first_len - 1\]\s*==\s*'\.'/);
  assert.match(get, /dns_domains_overlap\(name->v\.string,\s*other_name->v\.string\)/);
  assert.match(get, /overlaps an external dnsmasq parent or child domain/);
  assert((get.match(/dns_domains_overlap/g) || []).length >= 2,
    'GET must detect overlap among managed entries and against external entries.');
  assert.match(prepare, /dns_domains_overlap\(values\[j\]\.domain,\s*domain\)/);
  assert.match(prepare, /dns_domains_overlap\(values\[i\]\.domain,\s*name->v\.string\)/);
  assert.match(prepare, /must not overlap or be parent\/child domains/);
});

test('ARP bindings are tied to physical VLANs, logical interfaces and non-overlapping subnets', () => {
  const values = definition('arp_vlan_port_values');
  const interfaces = definition('arp_vlan_interfaces');

  assert.match(values, /size_t index = !strcmp\(id,\s*"lan1"\) && strcmp\(wan2_port\(ctx, network\), "lan1"\) \? 0 : 1/);
  assert.match(values, /named_section\(ctx,\s*network,\s*"lan",\s*"interface"\)/);
  assert.match(values, /named_section\(ctx,\s*network,\s*"r3g_lan2",\s*"interface"\)/);
  assert.match(values, /strcmp\(jstr\(port,\s*"ipaddr"\),\s*option\(ctx,\s*logical,\s*"ipaddr"/);
  assert.match(values, /strcmp\(jstr\(port,\s*"netmask"\),\s*option\(ctx,\s*logical,\s*"netmask"/);
  assert.match(values, /vlan_for_port\(ctx,\s*network,\s*physical_switch_port\(index\),\s*&ambiguous\)/);
  assert.match(values, /option_integer\(ctx,\s*vlan,\s*"vlan",\s*-1\)\s*!=\s*out->vid/);
  assert.match(values, /!list_has\(ctx,\s*vlan,\s*"ports",\s*"6t"\)/);
  assert.match(values, /snprintf\(expected_device,\s*sizeof\(expected_device\),\s*"eth0\.%lld"/);
  assert.match(values, /device_section\(ctx,\s*network,\s*device,\s*"bridge",\s*&ambiguous\)/);
  assert.match(values, /!list_has\(ctx,\s*bridge,\s*"ports",\s*expected_device\)/);
  assert.match(values, /strcmp\(device,\s*expected_device\)/);

  assert.match(interfaces, /ipv4_subnets_overlap\(interfaces\[0\]\.ip,\s*interfaces\[0\]\.mask,\s*interfaces\[\*count - 1\]\.ip,\s*interfaces\[\*count - 1\]\.mask\)/);
  assert.match(interfaces, /Independent LAN1 and LAN2 ARP interfaces must use non-overlapping IPv4 subnets/);
});

test('ARP external neighbor key types fail closed before conflict comparison', () => {
  const externalKey = definition('arp_external_key');
  const conflicts = definition('arp_external_conflicts');

  assert.match(externalKey, /interface_option && interface_option->type != UCI_TYPE_STRING/);
  assert.match(externalKey, /ip_option && ip_option->type != UCI_TYPE_STRING/);
  assert.match(externalKey, /interface_option->type != UCI_TYPE_STRING \|\| ip_option->type != UCI_TYPE_STRING/);
  assert.match(externalKey, /malformed key type and cannot be checked for conflict/);
  assert.match(externalKey, /!mac_option \|\| mac_option->type != UCI_TYPE_STRING/);
  assert.match(externalKey, /invalid MAC and cannot be checked for conflict/);
  assert.match(conflicts, /if \(!arp_external_key\(ctx,\s*section,\s*&interface,\s*&ip,\s*&mac,\s*&ipv4,\s*e\)\) return false/);
});

test('6 GHz UCI radios are read-only and excluded from writable Wi-Fi POSTs', () => {
  const bands = definition('radio_band');
  const get = definition('get_wifi');
  const prepare = definition('prepare_wifi');

  assert.match(bands, /!strcmp\(band,\s*"6g"\)/);
  assert.match(get, /if \(strcmp\(band,\s*"2g"\) && strcmp\(band,\s*"5g"\)\)\s*continue/);
  const writableGate = prepare.indexOf('if (strcmp(band, "2g") && strcmp(band, "5g"))');
  const radioWrite = prepare.indexOf('set_option(ctx, radio, "channel"');
  assert(writableGate >= 0 && writableGate < radioWrite,
    'The 2.4/5 GHz write gate must precede every radio write.');
  assert.match(prepare, /Only the existing R3G v1 2\.4 GHz and 5 GHz radios are writable/);
});

test('Wi-Fi apply reloads only Wi-Fi and never spuriously restarts uhttpd', () => {
  const reload = definition('reload_pending');
  const prepare = definition('prepare_wifi');
  const wifiStart = reload.indexOf('if (!strcmp(kind, "wifi"))');
  const networkFallback = reload.indexOf('ok = run_command(network', wifiStart);
  const wifiBranch = reload.slice(wifiStart, networkFallback);

  assert(wifiStart >= 0 && networkFallback > wifiStart);
  assert.match(wifiBranch, /run_command\(wifi,\s*NULL,\s*0,\s*RELOAD_TIMEOUT\)/);
  assert.doesNotMatch(wifiBranch, /uhttpd|run_command\(http/);
  assert(reload.indexOf('run_command(http,') > networkFallback,
    'The generic HTTP restart must not be reachable from the Wi-Fi-only branch.');
  assert.doesNotMatch(prepare, /uhttpd|load_package\(ctx,\s*"uhttpd"/,
    'Wi-Fi preparation must not add an unrelated uhttpd package or side effect.');
});
