// SPDX-License-Identifier: GPL-2.0-only
// Source-level contract for per-static-lease DHCP option 1.
// This does not execute dnsmasq, CGI, UCI or a target service.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';

const source = fs.readFileSync(
  new URL('../package/r3g-ui/src/config.c', import.meta.url), 'utf8');

function functionSource(name) {
  const match = new RegExp(
    `^static\\s+[\\w\\s*]+\\b${name}\\s*\\([^)]*\\)\\s*\\{`, 'm').exec(source);
  assert(match, `Missing C function ${name}`);
  const start = source.indexOf('{', match.index);
  let depth = 0;
  let quote = '';
  let escaped = false;
  let lineComment = false;
  let blockComment = false;
  for (let i = start; i < source.length; i++) {
    const ch = source[i];
    const next = source[i + 1];
    if (lineComment) {
      if (ch === '\n') lineComment = false;
      continue;
    }
    if (blockComment) {
      if (ch === '*' && next === '/') { blockComment = false; i++; }
      continue;
    }
    if (quote) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (ch === '/' && next === '/') { lineComment = true; i++; continue; }
    if (ch === '/' && next === '*') { blockComment = true; i++; continue; }
    if (ch === '{') depth++;
    else if (ch === '}' && --depth === 0) return source.slice(match.index, i + 1);
  }
  assert.fail(`Unclosed C function ${name}`);
}

test('static-lease GET exposes only a verified managed host mask or empty inheritance', () => {
  const get = functionSource('get_dhcp');
  assert.match(get, /char host_mask\[INET_ADDRSTRLEN\]/);
  assert.match(get, /dhcp_host_mask_get\(ctx,\s*p,\s*host,\s*host_mask/);
  assert.match(get, /dhcp_host_mask_validate\([^;]*host_mask/s);
  assert.match(get, /add_string\(h,\s*"netmask",\s*host_mask\)/);
});

test('static-lease POST accepts optional netmask and validates it before any UCI write', () => {
  const prepare = functionSource('prepare_dhcp');
  assert.match(prepare, /"ip",\s*"netmask",\s*"dns"/);
  assert.match(prepare, /json_object_object_get_ex\(h,\s*"netmask",\s*&netmask_value\)/);
  assert.match(prepare, /r->netmask_present\s*=\s*true/);
  const validate = prepare.indexOf('dhcp_host_mask_validate(');
  const firstMutation = prepare.indexOf('uci_add_section(');
  assert(validate >= 0 && firstMutation > validate,
    'Validate host IP, server and mask before the first reservation/tag write.');
  assert.match(prepare, /r->netmask_present[\s\S]*?dhcp_host_mask_set[\s\S]*?dhcp_host_mask_clear/s);
});

test('explicit masks use a separate force tag for DHCP option 1 and preserve DNS option 6', () => {
  const set = functionSource('dhcp_host_mask_set');
  const clear = functionSource('dhcp_host_mask_clear');
  const get = functionSource('dhcp_host_mask_get');
  const tag = functionSource('lease_mask_tag');
  assert.match(tag, /option\(ctx,\s*tag,\s*"r3g_lease_mask",\s*""\),\s*"1"/);
  assert.match(set, /"r3g_mask_tag"/);
  assert.match(set, /"force",\s*"1"/);
  assert.match(set, /"dhcp_option",\s*option_value/);
  assert.match(set, /snprintf\(option_value,\s*sizeof\(option_value\),\s*"1,%s"/);
  assert.match(set, /replace_exact_option\(ctx,\s*host,\s*"tag"/);
  assert.match(set, /dhcp_host_mask_external_safe/);
  assert.match(clear, /replace_exact_option\(ctx,\s*host,\s*"tag"/);
  assert.match(clear, /"r3g_mask_tag"/);
  assert.match(clear, /delete_section\(ctx,\s*tag/);
  assert.match(tag, /"r3g_lease_mask"/);
  assert.match(get, /dhcp_host_mask_shared/);
  assert.match(get, /dhcp_host_mask_external_safe/);
  assert.match(get, /lease_mask_tag/);
  assert.doesNotMatch(set + clear, /r3g_dns_tag|r3g_lease_dns/,
    'Mask tag updates and clears must not own or rewrite the DNS option-6 tag.');
});

test('external or shared DHCP option-1 tags fail closed instead of being overwritten', () => {
  const external = functionSource('dhcp_host_mask_external_safe');
  const tag = functionSource('dhcp_host_mask_external_tag');
  const shared = functionSource('dhcp_host_mask_shared');
  assert.match(external, /dhcp_option_collection_has_mask/);
  assert.match(external, /dhcp_host_mask_external_tag/);
  assert.match(tag, /dhcp_tag_has_mask_option/);
  assert.match(tag, /dhcp_host_mask_conflict/);
  assert.match(shared, /dhcp_host_tag_references/);
  assert.match(shared, /shared by another host/);
});

test('mask validation is contiguous /1-/30, no wider than LAN1 and keeps server, gateway and lease on-link', () => {
  const validate = functionSource('dhcp_host_mask_validate');
  assert.match(validate, /ipv4_mask_prefix\(mask\)/);
  assert.match(validate, /explicit_prefix\s*<\s*1\s*\|\|\s*explicit_prefix\s*>\s*30/);
  assert.match(validate, /explicit_prefix\s*<\s*server_prefix/);
  assert.match(validate, /host_number\s*&\s*explicit_mask/);
  assert.match(validate, /server_number\s*&\s*explicit_mask/);
  assert.match(validate, /gateway_number\s*&\s*explicit_mask/);
  assert.match(validate, /host_ip_valid\(host_ip,\s*server_ip,\s*mask\)/);
});

