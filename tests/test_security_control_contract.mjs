// SPDX-License-Identifier: GPL-2.0-only
// Security-control source contracts only; never execute CGI, UCI or services.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const config = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/src/config.c'), 'utf8');

function cCodeOnly(source) {
  return source.replace(
    /\/\*[\s\S]*?\*\/|\/\/[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g,
    value => value.replace(/[^\n]/g, ' ')
  );
}

function cFunctions(source) {
  const masked = cCodeOnly(source);
  const result = [];
  const declaration =
    /\b(?:static\s+)?(?:bool|int|void|size_t|uint\d+_t|json_object(?:\s*\*)?|const\s+char(?:\s*\*)?|struct\s+\w+(?:\s*\*)?)\s*([A-Za-z_]\w*)\s*\([^;{}]*\)\s*\{/g;
  for (const match of masked.matchAll(declaration)) {
    const opening = masked.indexOf('{', match.index);
    let depth = 0;
    for (let index = opening; index < masked.length; index++) {
      if (masked[index] === '{') depth++;
      else if (masked[index] === '}' && --depth === 0) {
        result.push({
          name: match[1],
          text: source.slice(match.index, index + 1)
        });
        break;
      }
    }
  }
  return result;
}

function cFunction(name) {
  const found = cFunctions(config).find(item => item.name === name);
  assert(found, `Missing C function ${name}.`);
  return found.text;
}

test('firewall GET/POST use the real config action and direct bounded firewall reload', () => {
  const get = cFunction('config_get');
  const set = cFunction('config_set');
  const reload = cFunction('reload_pending');

  assert.match(get, /!strcmp\(action,\s*"firewall"\)\s*\)\s*o\s*=\s*get_firewall\(ctx,\s*e\)/);
  assert.match(set, /!strcmp\(action,\s*"firewall"\)\s*\)\s*prepared\s*=\s*prepare_firewall\(ctx,\s*body,\s*&ch,\s*e\)/);
  assert.match(reload,
    /const\s+char\s*\*const\s+firewall\[\]\s*=\s*\{\s*"\/etc\/init\.d\/firewall",\s*"reload",\s*NULL\s*\}/);
  assert.match(reload, /if\s*\(!strcmp\(kind,\s*"firewall"\)\s*\|\|\s*!strcmp\(kind,\s*"nat"\)\)\s*\{\s*ok\s*=\s*prepare_dns_interception\(&intercept_reload\);\s*return\s*\(run_command\(firewall,\s*NULL,\s*0,\s*RELOAD_TIMEOUT\)\s*==\s*0\)\s*&&\s*ok;/);
});

test('MAC access is a strictly bounded deny-only API that writes fixed src_mac firewall rules', () => {
  const get = cFunction('get_firewall');
  const prepare = cFunction('prepare_firewall');
  const readRows = cFunction('firewall_mac_access_get');
  const writeRows = cFunction('firewall_mac_access_prepare');
  const max = /^#define\s+MAX_FIREWALL_MAC_ACCESS\s+(\d+)\s*$/m.exec(config);

  assert(max, 'MAC access must have an explicit source-level row bound.');
  assert.equal(Number(max[1]), 32);
  assert.match(get, /"mac_access"/);
  assert.match(get, /"mac_access_capability"/);
  assert.match(readRows, /add_string\(item,\s*"id"/);
  assert.match(readRows, /add_string\(item,\s*"mac"/);
  assert.match(readRows, /add_string\(item,\s*"path"/);
  assert.match(readRows, /add_bool\(item,\s*"enabled"/);
  assert.match(readRows, /MAX_FIREWALL_MAC_ACCESS/);

  assert.match(prepare, /"mac_access"/);
  assert.match(writeRows, /static\s+const\s+char\s*\*const\s+keys\[\]\s*=\s*\{\s*"id",\s*"mac",\s*"path",\s*"enabled",\s*NULL\s*\}/);
  assert.match(writeRows, /json_object_array_length\(array\)\)\s*>\s*MAX_FIREWALL_MAC_ACCESS/);
  assert.match(writeRows, /object_keys\(item,\s*keys,\s*e\)/);
  assert.match(writeRows, /string_field\(item,\s*"id"/);
  assert.match(writeRows, /string_field\(item,\s*"mac"/);
  assert.match(writeRows, /string_field\(item,\s*"path"/);
  assert.match(writeRows, /bool_field\(item,\s*"enabled"/);
  assert.match(writeRows, /!v_identifier\(id\).*?strncmp\(id,\s*"r3g_mac_",\s*8\).*?!v_mac\(mac\)/s);
  assert.match(writeRows, /strcmp\(path,\s*"input"\).*?strcmp\(path,\s*"forward"\)/s);

  assert.match(writeRows, /set_option\(ctx,\s*section,\s*"src",\s*"lan"/);
  assert.match(writeRows, /set_option\(ctx,\s*section,\s*"proto",\s*"all"/);
  assert.match(writeRows, /set_option\(ctx,\s*section,\s*"target",\s*"DROP"/);
  assert.match(writeRows, /set_option\(ctx,\s*section,\s*"dest",\s*"wan"/);
  assert.match(writeRows, /add_list\(ctx,\s*section,\s*"src_mac",\s*rows\[i\]\.mac,\s*e\)/);
  assert.doesNotMatch(writeRows, /\b(?:system|popen|execv?|run_command)\s*\(/,
    'User fields must become validated UCI values, not command text.');
  assert.doesNotMatch(`${get}\n${prepare}\n${readRows}\n${writeRows}`, /allowlist|allow[_ -]?mac/i,
    'The API must not advertise an allowlist when routed enforcement can fail open.');
});

test('MAC denies preserve external firewall UCI and reject ambiguous or overriding rules', () => {
  const safeOptions = cFunction('firewall_mac_access_options_safe');
  const conflicts = cFunction('firewall_mac_access_conflicts');
  const zoneSafe = cFunction('firewall_mac_zone_safe');
  const writeRows = cFunction('firewall_mac_access_prepare');
  const get = cFunction('get_firewall');

  assert.match(safeOptions, /"name".*"r3g_managed".*"r3g_kind".*"src".*"dest".*"src_mac"/s);
  assert.match(safeOptions, /unsupported_mac_access/);
  assert.match(writeRows, /strcmp\(option\(ctx,\s*section,\s*"r3g_managed",\s*""\),\s*"1"\)/);
  assert.match(writeRows, /strcmp\(option\(ctx,\s*section,\s*"r3g_kind",\s*""\),\s*"mac-access"\)/);
  assert.match(writeRows,
    /if\s*\(strcmp\(option\(ctx,\s*section,\s*"r3g_managed",\s*""\),\s*"1"\)\s*\|\|\s*strcmp\(option\(ctx,\s*section,\s*"r3g_kind",\s*""\),\s*"mac-access"\)\)\s*continue/);
  assert.match(writeRows, /if\s*\(!keep\s*&&\s*!delete_section\(ctx,\s*section,\s*e\)\)/,
    'Replacement may remove obsolete managed MAC rows, never arbitrary firewall sections.');

  assert.match(conflicts, /strcasecmp\(option\(ctx,\s*section,\s*"target",\s*""\),\s*"ACCEPT"\)/);
  assert.match(conflicts, /mac_access_conflict/);
  assert.match(conflicts, /unsupported_mac_access/);
  assert.match(zoneSafe, /lan_count\s*!=\s*1/);
  assert.match(zoneSafe, /wan_count\s*!=\s*1/);
  assert.match(zoneSafe, /named_wan_count\s*!=\s*1/);
  assert.match(writeRows, /firewall_mac_zone_safe\(ctx,\s*p,\s*need_wan,\s*e\)/);
  assert.match(get, /bool\s+input_available\s*=\s*firewall_mac_zone_safe\(ctx,\s*p,\s*false,\s*&input_error\)/);
  assert.match(get, /bool\s+forward_available\s*=\s*firewall_mac_zone_safe\(ctx,\s*p,\s*true,\s*&forward_error\)/);
  assert.match(get, /bool\s+available\s*=\s*input_available\s*\|\|\s*forward_available/);
  assert.match(get, /add_bool\(mac_capability,\s*"available",\s*available\)/);
  assert.match(get, /add_bool\(mac_capability,\s*"input_available",\s*input_available\)/);
  assert.match(get, /add_bool\(mac_capability,\s*"forward_available",\s*forward_available\)/);
  assert.match(get, /add_string\(mac_capability,\s*"(?:reason|input_reason|forward_reason)"/);
  assert.match(writeRows, /if\s*\(count\s*&&\s*\(!firewall_mac_zone_safe/);
});

test('MAC capability states routed-only limits and warns against unsupported isolation claims', () => {
  const get = cFunction('get_firewall');
  const scope = /add_string\(mac_capability,\s*"scope",([\s\S]*?)\);/.exec(get);
  const limitation = /add_string\(mac_capability,\s*"limitation",([\s\S]*?)\);/.exec(get);
  assert(scope, 'GET must disclose the scope of MAC rules.');
  assert(limitation, 'GET must disclose limitations of MAC rules.');

  assert.match(scope[1], /routed/i);
  assert.match(scope[1], /input/i);
  assert.match(scope[1], /forward/i);
  assert.match(scope[1], /LAN.*WAN|LAN-to-WAN/i);
  assert.match(scope[1], /IPv4/i);
  assert.match(scope[1], /IPv6/i);

  const warning = limitation[1].toLowerCase();
  assert.match(warning, /same[- ]vlan|same[- ]l2|bridge/);
  assert.match(warning, /hardware[- ]switch|switch(?:ed|ing)? traffic/);
  assert.match(warning, /arp/);
  assert.match(warning, /conntrack|established/);
  assert.match(warning, /flow offload|offload/);
  assert.match(warning, /spoof/);
  assert.match(warning, /not guaranteed|not promise|may bypass|cannot guarantee/);
});
