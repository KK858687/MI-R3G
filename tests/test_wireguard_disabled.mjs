// SPDX-License-Identifier: GPL-2.0-only
// Pure Node source/in-memory checks only. No CGI/helper process or real /etc.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const read = path => fs.readFileSync(new URL('../' + path, import.meta.url), 'utf8');
const c = read('package/r3g-ui/src/vpn.inc');
// Inspect only the WG-specific resolver gate and the two shared API prefixes;
// do not parse or execute any protocol runtime/routing implementation.
const resolver = c.slice(c.indexOf('static const struct vpn_protocol *vpn_protocol_for('), c.indexOf('static bool vpn_selectable_inlet('));
function checkResolver(text) {
  assert.match(text, /if \(action && !strcmp\(action, "vpn\.wireguard"\)\) \{\s*fail\(e, 501, "UNSUPPORTED", "WireGuard is temporarily unavailable in this build\."\);\s*return NULL;\s*\}/);
  assert(text.indexOf('"vpn.wireguard"') < text.indexOf('for (size_t i'));
}
test('WG API resolver rejects before protocol selection, with explicit 501 UNSUPPORTED', () => {
  checkResolver(resolver);
  for (const mutation of [resolver.replace('501', '200'), resolver.replace('"UNSUPPORTED"', '"ok"'),
    resolver.replace('return NULL;', 'return &vpn_protocols[0];'), resolver.replace('"vpn.wireguard"', '"vpn.other"')])
    assert.throws(() => checkResolver(mutation));
  const get = c.slice(c.indexOf('static json_object *get_vpn('), c.indexOf('static json_object *get_vpn(') + 400);
  assert.match(get, /const struct vpn_protocol \*p = vpn_protocol_for\(action, e\);[\s\S]*if \(!p\) return NULL;/);
  const set = c.slice(c.indexOf('static json_object *set_vpn('), c.indexOf('static json_object *set_vpn(') + 580);
  assert.match(set, /const struct vpn_protocol \*p = vpn_protocol_for\(action, e\);[\s\S]*if \(!p \|\| !string_value\(jget\(body, "role"\), &name, e\)\) return NULL;/);
});

const helper = read('package/r3g-ui/files/usr/libexec/r3g-vpn/wireguard').split('# Single IPv4 peer.')[0];
function checkHelper(text) {
  assert(text.startsWith('#!/bin/sh\n'));
  const commands = text.split('\n').filter(line => line.trim() && !line.startsWith('#'));
  // Shell built-ins only before unconditional nonzero exit: no argument/file
  // inspection, redirection to files, process creation, system or network call.
  assert.equal(commands[0], "printf '%s\\n' 'UNSUPPORTED: WireGuard is temporarily unavailable in this build.' >&2");
  assert.equal(commands[1], 'exit 95');
}
test('WG helper refuses every role/action/profile before original setup, without executing it', () => {
  checkHelper(helper);
  for (const mutation of [helper.replace('exit 95', 'exit 0'), helper.replace('exit 95', ':'),
    helper.replace("printf '%s", "touch /etc/forbidden\nprintf '%s"), helper.replace('UNSUPPORTED:', 'SUCCESS:')])
    assert.throws(() => checkHelper(mutation));
});

// Reuse the actual frontend DOM/transport test doubles, but register/run ONLY
// WG-specific cases. The normal module reads config.c for unrelated tests;
// replace precisely that declaration in this in-memory runner and deny access.
// No active build-owner path, config.c, paused VPN implementation or network is read.
const fixtureURL = new URL('./test_frontend_behavior.mjs', import.meta.url);
let fixture = fs.readFileSync(fixtureURL, 'utf8');
const configRead = "const configSource = fs.readFileSync(new URL('../package/r3g-ui/src/config.c', import.meta.url), 'utf8');";
assert.equal(fixture.split(configRead).length, 2);
fixture = fixture.replace(configRead, "const configSource = new Proxy({}, { get() { throw new Error('Unrelated C implementation access denied'); } });");
fixture = fixture.replace(/^import .*;\r?\n/gm, '').replaceAll('import.meta.url', 'fixtureURL');
const allowed = new Set(['index.html', 'app.js', 'admin-pages.js', 'app.css'].map(name => fileURLToPath(new URL(
  '../package/r3g-ui/files/www/' + (name === 'index.html' ? '' : 'assets/') + name, import.meta.url))));
const reads = [];
const selected = [];
const expected = [
  'VPN WireGuard retained validators are pure and unwired in the disabled build',
  'VPN WireGuard disabled build refuses reads and all writes without transport, forms or secret exposure',
  'VPN WireGuard disabled demo rejects saved-looking profiles and stale rendering cannot restore controls'
];
const context = vm.createContext({ assert, vm, URL, URLSearchParams, Buffer, Blob, TextEncoder, TextDecoder,
  AbortController, structuredClone, fixtureURL,
  fs: { readFileSync(url, encoding) {
    const path = fileURLToPath(url);
    assert(allowed.has(path), 'Denied fixture read: ' + path);
    reads.push(path);
    return fs.readFileSync(url, encoding);
  } },
  test(name, callback) { if (expected.includes(name)) selected.push({ name, callback }); }
});
new vm.Script(fixture, { filename: 'wg-only-frontend-fixture.mjs' }).runInContext(context);
assert.deepEqual(selected.map(item => item.name), expected);
assert.equal(reads.length, 4);
for (const { name, callback } of selected) test(name, callback);
