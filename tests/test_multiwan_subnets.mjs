// SPDX-License-Identifier: GPL-2.0-only
// Host C99/json-c fixtures for the read-only IPv4 enable preflight.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const src = fileURLToPath(new URL('../package/r3g-ui/src', import.meta.url));
const addr = (address, mask = 24, extra = {}) => ({ address, mask, ...extra });
const route = (nexthop, target = '0.0.0.0', mask = 0) => ({ target, mask, nexthop });
const up = (name, addresses, routes = [], device = `dev-${name}`) => ({
  interface: name, up: true, l3_device: device, 'ipv4-address': addresses, route: routes,
});
const down = name => ({ interface: name, up: false, pending: true });
const lan = up('lan', [addr('192.168.8.1')]);
const wan = up('wan', [addr('192.168.1.20')], [route('192.168.1.1')]);
const wan2 = up('wan2', [addr('192.168.2.20')], [route('192.168.2.1')]);
const ppp = (name, local, peer, next = peer) => ({
  ...up(name, [addr(local, 32, { ptpaddress: peer })], [route(next)], `pppoe-${name}`), proto: 'pppoe',
});
const proposal = (ipaddr = '192.168.3.2', netmask = '255.255.255.0', gateway = '192.168.3.1') =>
  [ipaddr, netmask, gateway];
const cases = [];
const fixture = (name, want, interfaces, { first = false, pending = null } = {}) =>
  cases.push({ name, want, first, pending, dump: { interface: interfaces } });

fixture('two non-overlapping Ethernet uplinks', 'OK', [lan, wan, wan2]);
fixture('logical interfaces can appear in any order', 'OK', [wan2, lan, wan]);
fixture('ignore unrelated logical interfaces', 'OK', [lan, wan, wan2, down('wan6'), up('guest', [addr('192.168.8.30')])]);
fixture('first activation may omit WAN2', 'OK', [lan, wan], { first: true });
fixture('missing WAN2 on existing layout', 'UNVERIFIED', [lan, wan]);
fixture('missing primary even on first activation', 'UNVERIFIED', [lan, wan2], { first: true });
fixture('valid down links can await leases', 'OK', [lan, down('wan'), down('wan2')]);
fixture('down WAN can report empty arrays', 'OK', [lan, { ...down('wan'), 'ipv4-address': [], route: [] }, wan2]);
fixture('down WAN with inactive lease metadata', 'OK', [lan, { ...down('wan'), inactive: wan }, wan2]);
fixture('down WAN with contradictory active lease', 'UNVERIFIED', [lan, { ...wan, up: false }, wan2]);
fixture('down WAN with malformed active array', 'UNVERIFIED', [lan, { ...down('wan'), route: null }, wan2]);
fixture('management LAN must be present', 'UNVERIFIED', [wan, wan2]);
fixture('management LAN must be up', 'UNVERIFIED', [down('lan'), wan, wan2]);
fixture('management LAN must have IPv4', 'UNVERIFIED', [up('lan', []), wan, wan2]);
fixture('up flags are booleans', 'UNVERIFIED', [lan, { ...wan, up: 0 }, wan2]);
fixture('a missing up flag cannot prove down', 'UNVERIFIED', [lan, { interface: 'wan' }, wan2]);
fixture('up WAN cannot lack addresses', 'UNVERIFIED', [lan, up('wan', [], wan.route), wan2]);
fixture('up WAN cannot lack a default', 'UNVERIFIED', [lan, up('wan', wan['ipv4-address']), wan2]);
fixture('IPv6 default does not supply a WAN IPv4 default', 'UNVERIFIED', [lan, { ...wan, route: [route('2001:db8::1', '::')] }, wan2]);
fixture('ignore IPv6 defaults alongside IPv4', 'OK', [lan, { ...wan, route: [route('2001:db8::1', '::'), ...wan.route] }, wan2]);
fixture('active interface needs an L3 binding', 'UNVERIFIED', [lan, { ...wan, l3_device: '' }, wan2]);
fixture('active interface rejects a malformed L3 name', 'UNVERIFIED', [lan, { ...wan, l3_device: 'dev/wan' }, wan2]);
fixture('shared active L3 binding is ambiguous', 'UNVERIFIED', [lan, wan, { ...wan2, l3_device: wan.l3_device }]);
fixture('duplicate logical interface entry', 'UNVERIFIED', [lan, wan, down('wan'), wan2]);
fixture('prefix lengths must be numeric', 'UNVERIFIED', [lan, up('wan', [addr('192.168.1.20', '24')], wan.route), wan2]);
fixture('prefix lengths above 32 are invalid', 'UNVERIFIED', [lan, up('wan', [addr('192.168.1.20', 33)], wan.route), wan2]);
fixture('a live /0 address is invalid', 'UNVERIFIED', [lan, up('wan', [addr('192.168.1.20', 0)], wan.route), wan2]);
fixture('broadcast address cannot identify WAN', 'UNVERIFIED', [lan, up('wan', [addr('192.168.1.255')], wan.route), wan2]);
fixture('malformed second active address fails the whole entry', 'UNVERIFIED', [lan, up('wan', [...wan['ipv4-address'], null], wan.route), wan2]);
fixture('embedded NUL in address is rejected', 'UNVERIFIED', [lan, up('wan', [addr('192.168.1.20\0junk')], wan.route), wan2]);
fixture('embedded NUL in WAN2 name cannot appear absent', 'UNVERIFIED', [lan, wan, { ...wan2, interface: 'wan2\0bad' }], { first: true });
fixture('a noncanonical IPv4 default is rejected', 'UNVERIFIED', [lan, { ...wan, route: [route('192.168.1.1', '192.0.2.0')] }, wan2]);
fixture('an IPv4 default next hop must be present', 'UNVERIFIED', [lan, { ...wan, route: [route(null)] }, wan2]);
fixture('invalid IPv4 next hop', 'UNVERIFIED', [lan, { ...wan, route: [route('224.0.0.1')] }, wan2]);
fixture('next hop cannot equal a local WAN address', 'UNVERIFIED', [lan, { ...wan, route: [route('192.168.1.20')] }, wan2]);
fixture('next hop cannot be the local subnet broadcast', 'UNVERIFIED', [lan, { ...wan, route: [route('192.168.1.255')] }, wan2]);
fixture('device-only Ethernet default is ambiguous', 'UNVERIFIED', [lan, { ...wan, route: [route('0.0.0.0')] }, wan2]);
fixture('separate /31 links are accepted', 'OK', [lan, up('wan', [addr('198.51.100.8', 31)], [route('198.51.100.9')]), wan2]);
fixture('WAN range contains LAN', 'WAN_LAN', [lan, up('wan', [addr('192.168.1.20', 16)], wan.route), down('wan2')]);
fixture('second live WAN prefix is within LAN', 'WAN2_LAN', [lan, wan, up('wan2', [addr('192.168.8.130', 25)], [route('192.168.8.129')])]);
fixture('another LAN address can overlap a live WAN', 'WAN2_LAN', [up('lan', [...lan['ipv4-address'], addr('192.168.2.100')]), wan, wan2]);
fixture('another WAN address can overlap the other WAN', 'WAN_PAIR', [lan, up('wan', [...wan['ipv4-address'], addr('192.168.2.2', 30)], wan.route), wan2]);
fixture('two WANs using same IPv4 gateway', 'DUP_GATEWAY', [lan, wan, { ...wan2, route: wan.route }]);
fixture('the duplicate may occur in a later default', 'DUP_GATEWAY', [lan, { ...wan, route: [...wan.route, ...wan2.route] }, wan2]);
fixture('a next hop off subnet can collide with LAN', 'WAN_LAN', [lan, { ...wan, route: [route('192.168.8.3')] }, wan2]);
fixture('a next hop off subnet can be inside the other WAN', 'WAN_PAIR', [lan, { ...wan, route: [route('192.168.2.5')] }, wan2]);
fixture('a non-default route does not add a default next hop', 'OK', [lan, { ...wan, route: [...wan.route, route('192.168.2.1', '203.0.113.0', 24)] }, wan2]);
fixture('distinct PPP peers on public /32s', 'OK', [lan, ppp('wan', '198.51.100.2', '203.0.113.1'), ppp('wan2', '198.51.100.3', '203.0.113.2')]);
fixture('same PPP peer on different interfaces', 'DUP_GATEWAY', [lan, ppp('wan', '198.51.100.2', '203.0.113.1'), ppp('wan2', '198.51.100.3', '203.0.113.1')]);
fixture('same PPP peer with differing explicit gateways', 'DUP_GATEWAY', [lan, ppp('wan', '198.51.100.2', '203.0.113.1', '203.0.113.3'), ppp('wan2', '198.51.100.3', '203.0.113.1', '203.0.113.4')]);
fixture('device-only PPP default with a known peer', 'OK', [lan, ppp('wan', '198.51.100.2', '203.0.113.1', '0.0.0.0'), wan2]);
fixture('device-only PPP default with different possible peers', 'UNVERIFIED', [lan,
  up('wan', [addr('198.51.100.2', 32, { ptpaddress: '203.0.113.1' }), addr('198.51.100.3', 32, { ptpaddress: '203.0.113.2' })], [route('0.0.0.0')]), wan2]);
fixture('PPP peer cannot match the local address', 'UNVERIFIED', [lan, ppp('wan', '198.51.100.2', '198.51.100.2'), wan2]);
fixture('a malformed supplied peer is invalid', 'UNVERIFIED', [lan, ppp('wan', '198.51.100.2', null, '203.0.113.1'), wan2]);
fixture('a PPP peer overlaps a management LAN host', 'WAN_LAN', [lan, ppp('wan', '198.51.100.2', '192.168.8.5'), wan2]);
fixture('safe static candidate when WAN2 is still absent', 'OK', [lan, wan], { first: true, pending: proposal() });
fixture('safe static candidate when both WANs are down', 'OK', [lan, down('wan'), down('wan2')], { pending: proposal() });
fixture('old WAN2 may equal its own pending static candidate', 'OK', [lan, wan, wan2], { pending: proposal('192.168.2.20', undefined, '192.168.2.1') });
fixture('old WAN2 and original WAN are still checked while editing', 'DUP_GATEWAY', [lan, wan, { ...wan2, route: wan.route }], { pending: proposal() });
fixture('new static WAN2 conflicts with management LAN', 'WAN2_LAN', [lan, wan, wan2], { pending: proposal('192.168.8.130', '255.255.255.128', '192.168.8.129') });
fixture('new static WAN2 conflicts with original WAN lease', 'WAN_PAIR', [lan, wan, wan2], { pending: proposal('192.168.1.130', '255.255.255.128', '192.168.1.129') });
fixture('new static WAN2 gateway equals original PPP peer', 'DUP_GATEWAY', [lan, ppp('wan', '198.51.100.2', '192.168.3.1')], { first: true, pending: proposal() });
for (const [name, pending] of [
  ['non-contiguous mask', proposal(undefined, '255.0.255.0')],
  ['zero mask', proposal(undefined, '0.0.0.0')],
  ['host-only mask', proposal(undefined, '255.255.255.255')],
  ['different subnet gateway', proposal(undefined, undefined, '192.168.4.1')],
  ['missing gateway', proposal(undefined, undefined, null)],
  ['same address and gateway', proposal(undefined, undefined, '192.168.3.2')],
  ['network address', proposal('192.168.3.0')],
  ['broadcast gateway', proposal(undefined, undefined, '192.168.3.255')],
]) fixture(`bad pending static candidate: ${name}`, 'BAD_CANDIDATE', [lan, wan, wan2], { pending });

const manyAddrs = Array.from({ length: 8 }, (_, i) => addr(`198.51.100.${i + 2}`));
const manyRoutes = [...Array(255).fill(route('198.51.100.1', '203.0.113.0', 24)), route('198.51.100.1')];
const manyLinks = Array.from({ length: 125 }, (_, i) => down(`unrelated${i}`));
fixture('fixed limits permit their exact bounds', 'OK', [lan, up('wan', manyAddrs, manyRoutes), wan2, ...manyLinks]);
fixture('over-limit interface dump is rejected', 'UNVERIFIED', [lan, wan, wan2, ...manyLinks, down('overflow')]);
fixture('over-limit address list is rejected', 'UNVERIFIED', [lan, up('wan', [...manyAddrs, addr('198.51.100.20')], wan.route), wan2]);
fixture('over-limit route list is rejected', 'UNVERIFIED', [lan, up('wan', manyAddrs, [...manyRoutes, ...wan.route]), wan2]);
fixture('combined peer and default next hops fit their fixed limit', 'OK', [lan, up('wan', manyAddrs.map(a => addr(a.address, 32, { ptpaddress: '198.51.100.1' })), Array(8).fill(route('198.51.100.1'))), wan2]);
fixture('over-limit default count is rejected', 'UNVERIFIED', [lan, { ...wan, route: Array(9).fill(wan.route[0]) }, wan2]);
for (const dump of [null, [], {}, { interface: null }, { interface: [lan, wan, wan2, null] }])
  cases.push({ name: `malformed dump ${JSON.stringify(dump).slice(0, 45)}`, want: 'UNVERIFIED', dump });

test(`Multi-WAN IPv4 preflight (${cases.length} json-c fixtures)`, t => {
  const win = process.platform === 'win32';
  const tools = join(process.env.LOCALAPPDATA || '', 'Temp/opencode/r3g-tools');
  const compiler = win ? join(tools, 'zig-x86_64-windows-0.14.1/zig.exe') : 'cc';
  const prefix = join(tools, 'staging-win');
  const library = join(prefix, 'lib/libjson-c.a');
  const pkg = !win && spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
  if (win ? !existsSync(compiler) || !existsSync(library) : pkg.status !== 0 || spawnSync(compiler, ['--version']).status !== 0)
    return t.skip('Requires a host compiler and real json-c development files.');
  const literal = s => s === null ? 'NULL' : JSON.stringify(s);
  const lines = cases.map(({ name, dump, first, pending, want }) =>
    `  check(${literal(name)}, ${literal(JSON.stringify(dump))}, ${!!first}, ` +
    `${pending ? `&(struct mw_subnet_candidate){${pending.map(literal).join(', ')}}` : 'NULL'}, MW_SUBNETS_${want});`);
  const harness = `
#include <stdio.h>
#include <stdlib.h>
#include "multiwan_subnets.inc"

static void check(const char *name, const char *input, bool first,
                  const struct mw_subnet_candidate *pending, enum mw_subnets_result want)
{
    json_object *dump = json_tokener_parse(input);
    char *before = NULL;
    if (dump) {
        const char *serialized = json_object_to_json_string_ext(dump, JSON_C_TO_STRING_PLAIN);
        before = malloc(strlen(serialized) + 1);
        if (!before) exit(2);
        strcpy(before, serialized);
    }
    enum mw_subnets_result got = mw_subnets_check(dump, first, pending);
    if (got != want) {
        fprintf(stderr, "%s: expected %d, got %d\\n", name, (int)want, (int)got);
        exit(1);
    }
    if (dump && (!before || strcmp(before, json_object_to_json_string_ext(dump, JSON_C_TO_STRING_PLAIN)))) {
        fprintf(stderr, "%s: input changed\\n", name);
        exit(1);
    }
    free(before);
    json_object_put(dump);
}

int main(void)
{
${lines.join('\n')}
    return 0;
}
`;
  const temp = mkdtempSync(join(tmpdir(), 'r3g-mw-subnets-'));
  try {
    const file = join(temp, 'contract.c');
    const exe = join(temp, win ? 'subnets.exe' : 'subnets');
    writeFileSync(file, harness);
    const flags = ['-std=c99', '-Wall', '-Wextra', '-Werror', '-Wshadow', '-I', src, file, '-o', exe];
    const args = win ? ['cc', '-target', 'x86_64-windows-gnu', ...flags, '-I', join(prefix, 'include'), library, '-lws2_32'] :
      [...flags, ...pkg.stdout.trim().split(/\s+/).filter(Boolean)];
    for (const [command, argv] of [[compiler, args], [exe, []]]) {
      const run = spawnSync(command, argv, { cwd: temp, encoding: 'utf8' });
      assert.equal(run.status, 0, [run.error, run.stdout, run.stderr].filter(Boolean).join('\n'));
    }
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
});
