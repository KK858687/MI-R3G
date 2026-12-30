# SPDX-License-Identifier: GPL-2.0-only
"""Relocated WireGuard helper tests. Never invoke host network commands."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parents[1] / 'package/r3g-ui/files/usr/libexec/r3g-vpn/wireguard'
SH = os.environ.get('WG_TEST_SH') or (shutil.which('sh') if sys.platform == 'linux' else None)
PRIVATE = 'x' * 42 + 'Q='
PUBLIC = 'b' * 42 + 'c='
PEER = 'C' * 42 + '8='
SERVER = dict(enabled=True, allow_wan=False, port=51820, secret=PRIVATE,
              local_ip='10.7.0.1', peer_ip='10.7.0.2', peer_key=PEER)
CLIENT = dict(SERVER, host='wg.example.org')
del CLIENT['allow_wan']
CREATE = 'ip link add dev r3gwg0 type wireguard'
DELETE = 'ip link del dev r3gwg0'
GUARD = 'nft list chain inet fw4 r3g_vpn_output'
LOOKUPS = ['wg pubkey', 'ip -4 route show table all match 10.7.0.1/32',
           'ip -4 route show table all match 10.7.0.2/32']
WAN_GUARD = 'meta mark & 0x04000000 != 0x00000000 counter packets 0 bytes 0 drop comment "r3g-wg-outlet-wan"'
WAN2_GUARD = 'meta mark & 0x08000000 != 0x00000000 counter packets 42 bytes 4200 drop comment "r3g-wg-outlet-wan2"'

FILTER = r'''
import json, sys
args = sys.argv[1:]
assert args[:2] == ['-i', 'role file.json']
data = json.load(open(args[1], encoding='utf-8'))
status = 0
for opt, field in zip(args[2::2], args[3::2]):
    assert opt in ('-t', '-e') and (field == '@' or field.startswith('@.'))
    if field != '@' and field[2:] not in data:
        status = 1
        continue
    value = data if field == '@' else data[field[2:]]
    if value is None:
        # The pinned matcher calls the match callback for null members,
        # then returns NULL. The CLI reports null only for the type selector.
        status = 1
        if opt == '-e':
            continue
    if opt == '-t':
        value = {str: 'string', int: 'int', bool: 'boolean', float: 'double',
                 list: 'array', dict: 'object', type(None): 'null'}[type(value)]
    elif isinstance(value, str):
        value = value.split('\0', 1)[0]
    else:
        value = json.dumps(value)
    sys.stdout.buffer.write((value + '\n').encode())
sys.exit(status)
'''

IP = '''
echo "ip $*" >> calls
case "$*" in
    '-4 route show table all match '*'/32')
        echo 'default via 192.0.2.1 dev wan'
        case "$CASE" in
            collision) echo '10.7.0.0/24 dev br-lan scope link' ;;
            active) echo 'local 10.7.0.1 dev r3gwg0 table local scope host' ;;
        esac ;;
    'link add dev r3gwg0 type wireguard')
        [ ! -f index ] || exit 2
        echo 84 > index
        if [ "$CASE" = during_add ]; then kill -TERM "$PPID"; fi ;;
    '-4 address add 10.7.0.1/32 dev r3gwg0'|'link set dev r3gwg0 up') ;;
    '-4 route add 10.7.0.2/32 dev r3gwg0 src 10.7.0.1') [ "$CASE" != route_error ] ;;
    'link del dev r3gwg0') [ "$(cat index)" = 84 ]; rm index ;;
    *) exit 2 ;;
esac
'''

WG = '''
echo "wg $*" >> calls
case "$1" in
    pubkey)
        cat > derived.input
        cat derived.input >&2
        [ "$CASE" != bad_key ] || exit 1
        cat public ;;
    set)
        [ "$2" = r3gwg0 ] && [ "$3" = private-key ] || exit 1
        cat "$4" > applied.input
        cat "$4"
        [ "$CASE" != wg_error ] ;;
    *) exit 2 ;;
esac
'''

RESOLVE = '''
echo "resolve $*" >> calls
case "$CASE" in
    timeout) if [ ! -e attempted ]; then : > attempted; exit 1; fi ;;
    fatal) exit 2 ;;
    recursive) echo 10.7.0.2; exit 0 ;;
esac
echo 203.0.113.8
'''

NFT = '''
echo "nft $*" >> calls
[ "$*" = 'list chain inet fw4 r3g_vpn_output' ] || exit 2
cat guard
[ "$CASE" != nft_error ]
'''

SLEEP = '''
echo "sleep $*" >> calls
[ "$1" = 15 ] || exit 0
for path in ./tmp/r3g-wg.*/key; do [ ! -e "$path" ] || exit 7; done
case "$CASE" in
    replaced) echo 85 > index ;;
    vanished) rm index ;;
    *) kill -TERM "$PPID" ;;
esac
'''


@unittest.skipUnless(SH, 'requires Linux sh, or WG_TEST_SH pointing at Git sh')
class WireGuardAdapter(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in ('bin', 'module', 'tmp'):
            (self.root / name).mkdir()
        (self.root / 'filter.py').write_text(FILTER, encoding='utf-8')
        (self.root / 'public').write_bytes((PUBLIC + '\n').encode())
        for name, body in [('wg', WG), ('ip-full', IP), ('resolveip', RESOLVE), ('nft', NFT), ('sleep', SLEEP),
                           ('jsonfilter', 'exec "$PY" -B filter.py "$@"')]:
            path = self.root / 'bin' / name
            path.write_bytes(('#!/bin/sh\nset -eu\n' + body + '\n').encode())
            path.chmod(0o700)
        owner = subprocess.check_output([SH, '-c', 'PATH=/usr/bin:/bin; ls -nd .'],
                                        cwd=self.root, text=True).split()[2]
        script = SOURCE.read_text(encoding='utf-8')
        for original, replacement in [('/usr/bin/wg', './bin/wg'), ('/usr/bin/jsonfilter', './bin/jsonfilter'),
                                      ('/usr/libexec/ip-full', './bin/ip-full'), ('/usr/bin/resolveip', './bin/resolveip'),
                                      ('/usr/sbin/nft', './bin/nft'),
                                      ('/sys/class/net/r3gwg0/ifindex', './index'), ('/sys/module/wireguard', './module'),
                                      ('/tmp/r3g-wg.', './tmp/r3g-wg.'), ('sleep ', './bin/sleep '),
                                      ('$3 == 0', f'$3 == {owner}')]:
            self.assertIn(original, script)
            script = script.replace(original, replacement)
        for path in ('/usr/bin/wg', '/sbin/ip', '/usr/libexec/ip', '/usr/bin/resolveip', '/usr/sbin/nft', '/sys/'):
            self.assertNotIn(path, script)
        (self.root / 'adapter').write_bytes(script.encode())

    def invoke(self, data=SERVER, role='server', action='run', case='', success=True):
        calls = self.root / 'calls'
        calls.write_text('')
        (self.root / 'role file.json').write_text(json.dumps(data), encoding='utf-8')
        result = subprocess.run([SH, 'adapter', role, action, 'role file.json'], cwd=self.root,
                                env={**os.environ, 'PY': Path(sys.executable).as_posix(), 'CASE': case},
                                capture_output=True, timeout=8)
        self.assertEqual((result.stdout, result.stderr), (b'', b''))
        self.assertNotIn(PRIVATE, calls.read_text())
        self.assertFalse(list((self.root / 'tmp').iterdir()))
        self.assertFalse((self.root / 'injected').exists())
        self.assertEqual(result.returncode == 0, success, (result.returncode, calls.read_text()))
        return calls.read_text().splitlines()

    def fixture(self, *rules):
        (self.root / 'guard').write_bytes(('table inet fw4 {\n\tchain r3g_vpn_output {\n'
                                         + ''.join(f'\t\t{rule}\n' for rule in rules)
                                         + '\t}\n}\n').encode())

    def test_check_no_network_writes_or_dns(self):
        self.assertEqual(self.invoke(action='check', case='active'), LOOKUPS)
        self.assertEqual(self.invoke(CLIENT, 'client', 'check'), LOOKUPS)
        self.assertEqual((self.root / 'derived.input').read_bytes(), (PRIVATE + '\n').encode())
        if os.name == 'posix':
            self.assertEqual((self.root / 'derived.input').stat().st_mode & 0o777, 0o600)

    def test_foreground_roles_one_peer_and_term_cleanup(self):
        for role, data in [('server', SERVER), ('client', CLIENT),
                           ('client', dict(CLIENT, host='203.0.113.8', outlet='auto'))]:
            with self.subTest(role=role, host=data.get('host')):
                calls = self.invoke(data, role)
                start = LOOKUPS.copy()
                if data.get('host') == CLIENT['host']:
                    start.append('resolve -4 -t 3 wg.example.org')
                self.assertEqual(calls[:len(start) + 1], start + [CREATE])
                command = calls[len(start) + 1]
                self.assertRegex(command, r'^wg set r3gwg0 private-key \./tmp/r3g-wg\.[^/ ]+/key ')
                args = f'peer {PEER} allowed-ips 10.7.0.2/32'
                if role == 'server':
                    args = 'listen-port 51820 ' + args
                else:
                    args += ' endpoint 203.0.113.8:51820 persistent-keepalive 25'
                self.assertEqual(command.split('/key ')[1], args)
                self.assertEqual(calls[len(start) + 2:], [
                    'ip -4 address add 10.7.0.1/32 dev r3gwg0', 'ip link set dev r3gwg0 up',
                    'ip -4 route add 10.7.0.2/32 dev r3gwg0 src 10.7.0.1', 'sleep 15', DELETE])
                self.assertEqual((self.root / 'applied.input').read_bytes(), (PRIVATE + '\n').encode())
                self.assertFalse((self.root / 'index').exists())

    def test_outlet_check_does_not_need_nft_or_live_guard(self):
        (self.root / 'bin' / 'nft').unlink()
        for outlet in ('auto', 'wan', 'wan2'):
            self.assertEqual(self.invoke(dict(CLIENT, outlet=outlet), 'client', 'check'), LOOKUPS)
        self.assertEqual(self.invoke(dict(CLIENT, outlet='wan'), 'client', success=False), LOOKUPS)

    def test_explicit_outlets_require_guard_and_set_mark_before_link_up(self):
        for outlet, rule, mark in [('wan', WAN_GUARD, '0x04000100'), ('wan2', WAN2_GUARD, '0x08000200')]:
            with self.subTest(outlet=outlet):
                if outlet == 'wan':
                    self.fixture('meta mark & 0x04000000 != 0x00000000 meta nfproto ipv4 '
                                 'meta l4proto udp oifname "pppoe-wan" return', rule, WAN2_GUARD)
                else:
                    self.fixture(WAN_GUARD, rule)  # WAN2 has no live device.
                calls = self.invoke(dict(CLIENT, outlet=outlet), 'client')
                self.assertEqual(calls[:6], LOOKUPS + [GUARD, 'resolve -4 -t 3 wg.example.org', CREATE])
                self.assertRegex(calls[6], rf'^wg set r3gwg0 private-key \./tmp/r3g-wg\.[^/ ]+/key '
                                          rf'fwmark {mark} peer {PEER} allowed-ips 10\.7\.0\.2/32 '
                                          r'endpoint 203\.0\.113\.8:51820 persistent-keepalive 25$')
                self.assertEqual(calls[8], 'ip link set dev r3gwg0 up')

    def test_guard_requires_exact_mark_and_comment_on_drop_rule(self):
        for rules in ((), (WAN2_GUARD,), (WAN_GUARD, WAN_GUARD),
                      (WAN_GUARD.replace('0x04000000', '0x04000100'),),
                      (WAN_GUARD.replace('0x04000000', '0x040000000'),),
                      (WAN_GUARD.replace('drop', 'accept'),),
                      (WAN_GUARD.replace('outlet-wan"', 'outlet-wan-extra"'),),
                      (WAN_GUARD.replace('!=', '=='),),
                      (WAN_GUARD.replace('0x00000000', '1'),),
                      (WAN_GUARD.replace('counter packets 0 bytes 0 ', ''),),
                      (WAN_GUARD.replace('outlet-wan"', 'outlet-wan2"'),
                       WAN2_GUARD.replace('outlet-wan2"', 'outlet-wan"'))):
            with self.subTest(rules=rules):
                self.fixture(*rules)
                self.assertEqual(self.invoke(dict(CLIENT, outlet='wan'), 'client', success=False), LOOKUPS + [GUARD])
        self.fixture(WAN_GUARD)
        self.assertEqual(self.invoke(dict(CLIENT, outlet='wan'), 'client', case='nft_error', success=False),
                         LOOKUPS + [GUARD])

    def test_outlet_requires_an_exact_client_string(self):
        for outlet in ('', 'WAN', 'wan3', ' wan', 'wan\n', 'wan2\0trailing', '\0', 1, True, None, [], {}):
            with self.subTest(outlet=outlet):
                self.assertEqual(self.invoke(dict(CLIENT, outlet=outlet), 'client', 'check', success=False), [])
        for outlet in ('auto', 'wan', 'wan2', None):
            with self.subTest(server_outlet=outlet):
                self.assertEqual(self.invoke(dict(SERVER, outlet=outlet), success=False), [])

    def test_link_creation_and_setup_failures(self):
        self.assertEqual(self.invoke(case='during_add'), LOOKUPS + [CREATE, DELETE])
        for case in ('wg_error', 'route_error'):
            calls = self.invoke(case=case, success=False)
            self.assertEqual(calls[-1], DELETE)
            self.assertEqual(sum(c.startswith('wg set ') for c in calls), 1)
            self.assertFalse((self.root / 'index').exists())

    def test_existing_replaced_or_lost_interface_never_deleted(self):
        self.assertNotIn(DELETE, self.invoke(case='vanished', success=False))
        self.assertNotIn(DELETE, self.invoke(case='replaced', success=False))
        self.assertEqual(self.invoke(success=False), LOOKUPS + [CREATE])
        self.assertEqual((self.root / 'index').read_text().strip(), '85')

    def test_dns_only_retries_timeout_and_rejects_recursion(self):
        for case in ('recursive', 'fatal'):
            calls = self.invoke(CLIENT, 'client', case=case, success=False)
            self.assertEqual(calls, LOOKUPS + ['resolve -4 -t 3 wg.example.org'])
        calls = self.invoke(CLIENT, 'client', case='timeout')
        self.assertEqual(calls[3:6], ['resolve -4 -t 3 wg.example.org', 'sleep 1', 'resolve -4 -t 3 wg.example.org'])

    def test_invalid_profile_and_missing_support(self):
        for change in [dict(enabled=False), dict(enabled='true'), dict(port=1023), dict(port=65536),
                       dict(port='51820'), dict(local_ip='172.32.0.1'), dict(peer_ip=CLIENT['local_ip']),
                       dict(peer_ip='127.0.0.1'), dict(peer_ip='192.168.20.256'), dict(host='10.7.0.1'),
                       dict(host='$(touch injected)'), dict(host='a..org'), dict(host='224.0.0.1'),
                       dict(peer_key=PRIVATE), dict(peer_key='A' * 43 + '='), dict(secret=PRIVATE + '\n'),
                       dict(secret='b' * 43 + '='), dict(secret='A' * 43 + '='), dict(peer_key='short')]:
            with self.subTest(field=next(iter(change))):
                self.assertEqual(self.invoke(dict(CLIENT, **change), 'client', success=False), [])
        self.assertEqual(self.invoke(dict(SERVER, peer_key=PUBLIC), success=False), ['wg pubkey'])
        self.assertEqual(self.invoke(case='bad_key', success=False), ['wg pubkey'])
        self.assertEqual(self.invoke(case='collision', success=False), LOOKUPS[:2])
        (self.root / 'module').rmdir()
        self.assertEqual(self.invoke(success=False), [])


if __name__ == '__main__':
    unittest.main()
