# SPDX-License-Identifier: GPL-2.0-only
"""Offline checks for both IKEv2 entry points, using relocated copies and test doubles."""
import json
import os
from pathlib import Path
import runpy
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
ADAPTER = ROOT / 'package/r3g-ui/files/usr/libexec/r3g-vpn/ikev2'
ACCESS = ADAPTER.with_name('ipsec')
SH = shutil.which('sh')
PROFILE = dict(enabled=True, local_id='branch.example.org', remote_id='hq.example.org',
               local_subnet='192.168.8.0/24', remote_subnet='172.16.0.0/12',
               secret='0xMixed._~-0123456789')


def swanctl_blocker():
    verifier = runpy.run_path(str(ROOT / 'scripts/verify-artifacts.py'))
    return verifier['vpn_init_blocker']('swanctl')


class Source(unittest.TestCase):
    def test_private_configuration(self):
        source = ADAPTER.read_text(encoding='utf-8')
        self.assertNotIn(b'\r', ADAPTER.read_bytes())
        self.assertNotIn(b'\r', ACCESS.read_bytes())
        self.assertEqual([line for line in ACCESS.read_text().splitlines() if not line.startswith('#')],
                         ['. /usr/libexec/r3g-vpn/ikev2'])
        for required in ('umask 077', 'mktemp -d /tmp/r3g-ikev2.XXXXXX', 'trap cleanup EXIT',
                         'exec >/dev/null 2>&1', 'flock -n -x 9', 'timeout -s KILL',
                         'STRONGSWAN_CONF=', 'SWANCTL_DIR=', 'unset secret'):
            self.assertIn(required, source)
        for forbidden in ('eval ', 'logger ', 'iptables ', 'nft ', 'fw4 ', 'updown =',
                          '/etc/strongswan.conf', '/etc/swanctl/', 'jsonfilter -s', 'killall '):
            self.assertNotIn(forbidden, source)


@unittest.skipUnless(SH, 'requires a POSIX-compatible sh')
class Adapter(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        for directory in ('modules/xfrm_user', 'modules/esp4', 'modules/seqiv', 'libs/plugins', 'typed'):
            (root / directory).mkdir(parents=True, exist_ok=True)
        (root / 'stock').write_bytes(swanctl_blocker())
        (root / 'udp').touch()
        for lib in ('strongswan', 'charon', 'vici'):
            (root / f'libs/lib{lib}.so.0').write_bytes(b'test')
        for plugin in ('random', 'nonce', 'openssl', 'kdf', 'kernel-netlink', 'socket-default', 'vici'):
            (root / f'libs/plugins/libstrongswan-{plugin}.so').write_bytes(b'test')
        for tool in ('charon', 'swanctl'):
            self.stub(tool, '#!/bin/sh\necho unexpected >> calls\nexit 1\n')
        source = ADAPTER.read_text(encoding='utf-8')
        for original, replacement in {
            'charon=/usr/lib/ipsec/charon': 'charon="$PWD/charon"',
            'swanctl=/usr/sbin/swanctl': 'swanctl="$PWD/swanctl"',
            'libs=/usr/lib/ipsec': 'libs="$PWD/libs"',
            'modules=/sys/module': 'modules="$PWD/modules"',
            'udp=/proc/net/udp': 'udp="$PWD/udp"',
            '/etc/init.d/ipsec': 'legacy', '/etc/init.d/swanctl': 'stock',
            '/tmp/r3g-ikev2.XXXXXX': '"$PWD/r3g-ikev2.XXXXXX"',
            '[ "$action" = run ] || exit 0': '''
                cat "$STRONGSWAN_CONF" > daemon.out
                cat "$work/swanctl.conf" > profile.out
                [ "$action" = run ] || exit 0''',
        }.items():
            self.assertIn(original, source)
            source = source.replace(original, replacement)
        self.assertNotIn('/etc/', source)
        self.assertNotIn('/usr/lib/ipsec', source)
        self.assertNotIn('/usr/sbin/swanctl', source)
        # Mirror the pinned jsonfilter -t/-e line protocol from precomputed
        # fixture values. Never search PATH for a system VPN daemon or UCI.
        doubles = r'''
id() { echo "${UID_TEST:-0}"; }
uci() {
    [ "$*" = '-q get ipsec.globals.enabled' ] || exit 2
    [ "${STOCK_TEST+x}" ] || return 1
    printf '%s\n' "$STOCK_TEST"
}
jsonfilter() {
    [ "$1" = -i ] && [ "$2" = profile.json ] || return 1
    shift 2
    while [ "$#" -gt 0 ]; do
        case "$1" in -e|-t) ;; *) return 1 ;; esac
        cat "typed/${2#@.}$1" || return 1
        shift 2
    done
}
hexdump() {
    [ "$*" = '-v -e 1/1 "%02x"' ] || return 1
    awk 'BEGIN {for (i=1; i<128; i++) ord[sprintf("%c", i)]=i}
         {for (i=1; i<=length($0); i++) printf "%02x", ord[substr($0,i,1)]}'
}
'''
        if os.name != 'posix':
            doubles += 'flock() { return 1; }\ntimeout() { return 1; }\nsleep() { return 1; }\n'
            doubles += '''sha256sum() {
    "$R3G_TEST_PYTHON" -B -c 'import hashlib, sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest(), " -")'
}
'''
        source = source.replace('ulimit -c 0', 'ulimit -c 0\n' + doubles)
        (root / 'ikev2').write_bytes(source.encode())
        access = ACCESS.read_text(encoding='utf-8').replace('/usr/libexec/r3g-vpn/ikev2', './ikev2')
        self.assertNotIn('/usr/', access)
        (root / 'ipsec').write_bytes(access.encode())

    def stub(self, name, script):
        path = self.root / name
        path.write_bytes(script.encode())
        path.chmod(0o700)

    def profile(self, **values):
        profile = {k: v for k, v in {**PROFILE, **values}.items() if v is not None}
        for old in (self.root / 'typed').iterdir():
            old.unlink()
        (self.root / 'profile.json').write_bytes(json.dumps(profile).encode())
        for key, value in profile.items():
            name = self.root / 'typed' / key
            kind = 'boolean' if isinstance(value, bool) else 'string'
            name.with_name(key + '-t').write_bytes((kind + '\n').encode())
            text = json.dumps(value) if kind == 'boolean' else value
            name.with_name(key + '-e').write_bytes((text + '\n').encode())

    def invoke(self, role='server', action='check', success=True, protocol='ikev2', **env):
        environment = {**os.environ, 'R3G_TEST_PYTHON': Path(sys.executable).as_posix(), **env}
        proc = subprocess.run([SH, './' + protocol, role, action, 'profile.json'], cwd=self.root,
                              capture_output=True, timeout=12, env=environment)
        self.assertEqual((proc.stdout, proc.stderr), (b'', b''))
        self.assertEqual(proc.returncode == 0, success, proc.returncode)
        self.assertEqual(list(self.root.glob('r3g-ikev2.*')), [])
        if action == 'check':
            self.assertFalse((self.root / 'calls').exists())

    def test_server_only_responds_and_limits_selectors(self):
        self.profile(allow_wan=True)
        self.invoke()
        config = (self.root / 'profile.out').read_text()
        self.assertEqual(config.count('auth = psk'), 2)
        for expected in ('version = 2', 'remote_addrs = %any4', 'start_action = none',
                         'dpd_action = clear', 'mode = tunnel\n                reqid = 73',
                         'local_ts = 192.168.8.0/24',
                         'remote_ts = 172.16.0.0/12', 'id = @branch.example.org',
                         'id = @hq.example.org', 'id-remote = @hq.example.org',
                         'esp_proposals = aes256gcm16-ecp256', 'proposals = aes256gcm16-prfsha256-ecp256',
                         'secret = 0x' + PROFILE['secret'].encode().hex()):
            self.assertIn(expected, config)
        self.assertNotIn(PROFILE['secret'], config)
        self.assertNotIn('pools', config)
        self.assertNotIn('vips', config)
        daemon = (self.root / 'daemon.out').read_text()
        self.assertIn('socket = unix://', daemon)
        self.assertIn('use_ipv6 = no', daemon)
        self.assertNotIn('include ', daemon)
        self.assertNotIn('updown', daemon)

    def test_client_hosts_and_psk_boundaries(self):
        for host, secret in [('hq.example.org', '0s' + 'X' * 14), ('203.0.113.8', 'Z' * 96)]:
            self.profile(host=host, secret=secret, local_subnet='10.0.0.1/32')
            self.invoke('client')
            config = (self.root / 'profile.out').read_text()
            self.assertIn('remote_addrs = ' + host, config)
            self.assertIn('start_action = trap|start', config)
            self.assertIn('reqid = 73', config)
            self.assertIn('dpd_action = restart', config)
            self.assertIn('secret = 0x' + secret.encode().hex(), config)

    def test_ipsec_single_vip_pool_and_fixed_server_selectors(self):
        self.profile(peer_ip='10.39.0.7', remote_subnet=None, allow_wan=False)
        self.invoke(protocol='ipsec')
        config = (self.root / 'profile.out').read_text()
        for line in ('pools = r3g-vip', 'unique = replace', 'addrs = 10.39.0.7/32',
                     'local_ts = 192.168.8.0/24', 'remote_ts = 10.39.0.7/32',
                     'reqid = 74', 'start_action = none', 'id = @hq.example.org'):
            self.assertIn(line, [s.strip() for s in config.splitlines()])
        self.assertEqual(config.count('auth = psk'), 2)
        self.assertNotIn('reqid = 73', config)
        self.assertNotIn('vips =', config)
        self.assertNotIn('0.0.0.0/0', config)
        self.invoke(success=False)  # Cannot use the remote-access schema for a site.

    def test_ipsec_client_requests_address_and_private_split_only(self):
        self.profile(host='vpn.example.org', local_subnet=None)
        self.invoke('client', protocol='ipsec')
        config = (self.root / 'profile.out').read_text()
        for line in ('vips = 0.0.0.0', 'local_ts = dynamic', 'remote_ts = 172.16.0.0/12',
                     'remote_addrs = vpn.example.org', 'reqid = 74', 'start_action = start'):
            self.assertIn(line, [s.strip() for s in config.splitlines()])
        for forbidden in ('reqid = 73', 'trap', 'pools', '0.0.0.0/0'):
            self.assertNotIn(forbidden, config)
        self.invoke('client', success=False)

    def test_ipsec_rejects_invalid_vip_and_nonprivate_or_missing_selectors(self):
        for ip in (None, '192.168.8.0', '192.168.8.255', '203.0.113.37', '172.32.0.1',
                   '10.0.0.1/32', '10.0.0.1\n', '10.0.0.1,10.0.0.2', '10.0.0.256'):
            with self.subTest(ip=ip):
                self.profile(remote_subnet=None, peer_ip=ip)
                self.invoke(protocol='ipsec', success=False)
        for subnet in (None, '0.0.0.0/0', '192.0.2.0/24', '10.0.0.7/24'):
            with self.subTest(subnet=subnet):
                self.profile(local_subnet=None, remote_subnet=subnet, host='203.0.113.3')
                self.invoke('client', protocol='ipsec', success=False)

    def test_reject_unusable_or_unsafe_profiles(self):
        for bad in (dict(enabled=False), dict(enabled='true'), dict(local_id='a.org\n'),
                    dict(local_id='a.org\n}'), dict(remote_id='$(touch calls).org'),
                    dict(remote_id='%any'), dict(secret='a' * 15), dict(secret='a' * 97),
                    dict(secret='x' * 16 + '\n'), dict(secret='x' * 16 + ';'),
                    dict(host='host.org #'), dict(host='0.0.0.0'), dict(host='foo..org'),
                    dict(local_subnet='0.0.0.0/0'), dict(remote_subnet='10.1.1.1/24'),
                    dict(remote_subnet='192.168.8.64/26'), dict(remote_subnet='10.0.0.0/7'),
                    dict(local_subnet='192.168.8.0/24,0.0.0.0/0')):
            with self.subTest(fields=list(bad)):
                self.profile(**bad)
                self.invoke('client' if 'host' in bad else 'server', success=False)

    def test_missing_support_and_init_conflicts(self):
        self.profile()
        self.invoke('client', success=False)
        self.invoke('other', success=False)
        self.invoke(action='start', success=False)
        self.invoke(UID_TEST='1000', success=False)
        (self.root / 'legacy').touch()
        self.invoke(success=False)
        (self.root / 'legacy').unlink()
        for name in ('charon', 'swanctl', 'modules/esp4', 'modules/xfrm_user', 'modules/seqiv',
                     'libs/libvici.so.0', 'libs/plugins/libstrongswan-kernel-netlink.so',
                     'libs/plugins/libstrongswan-openssl.so'):
            with self.subTest(missing=name):
                path = self.root / name
                path.rename(self.root / 'missing')
                self.invoke(success=False)
                (self.root / 'missing').rename(path)

    def test_only_exact_image_blocker_allows_missing_or_enabled_stock_flag(self):
        self.profile()
        self.invoke()
        self.invoke(STOCK_TEST='1')
        stock = self.root / 'stock'
        stock.write_bytes(swanctl_blocker() + b'\n')
        for value in ('', '1', 'invalid'):
            with self.subTest(value=value):
                self.invoke(STOCK_TEST=value, success=False)
        self.invoke(success=False)
        self.invoke(STOCK_TEST='0')
        stock.unlink()
        self.invoke(STOCK_TEST='1')

    @unittest.skipUnless(os.name == 'posix', 'requires Unix symlinks')
    def test_swanctl_symlinks_are_rejected(self):
        self.profile()
        (self.root / 'stock').rename(self.root / 'other')
        for target in ('other', 'missing'):
            with self.subTest(target=target):
                (self.root / 'stock').symlink_to(target)
                self.invoke(STOCK_TEST='0', success=False)
                (self.root / 'stock').unlink()

    def test_termination_before_daemon_start(self):
        self.profile()
        # Deliver a real shell signal at a deterministic startup point.
        adapter = self.root / 'ikev2'
        source = adapter.read_text().replace('exec 9< "$charon"', 'kill -TERM "$$"\nexit 3')
        adapter.write_bytes(source.encode())
        self.invoke(action='run')
        self.assertTrue((self.root / 'profile.out').is_file())
        self.assertFalse((self.root / 'calls').exists())


@unittest.skipUnless(os.name == 'posix' and shutil.which('flock') and shutil.which('timeout'),
                     'requires Unix signals, flock and timeout')
class Lifecycle(unittest.TestCase):
    setUp = Adapter.setUp
    stub = Adapter.stub
    profile = Adapter.profile
    invoke = Adapter.invoke

    def fake_processes(self):
        self.profile()
        self.stub('charon', '''#!/usr/bin/env python3
import os, signal, socket
from pathlib import Path
work = Path(os.environ['SWANCTL_DIR'])
assert Path(os.environ['STRONGSWAN_CONF']) == work / 'strongswan.conf'
assert work.stat().st_mode & 0o777 == 0o700
assert (work / 'swanctl.conf').stat().st_mode & 0o777 == 0o600
def stop(*args):
    Path('stopped').touch()
    raise SystemExit(0)
signal.signal(signal.SIGTERM, stop)
Path('udp').write_text('0: 00000000:01F4\\n1: 00000000:1194\\n')
sock = socket.socket(socket.AF_UNIX)
sock.bind(str(work / 'vici'))
signal.pause()
''')
        self.stub('swanctl', '''#!/bin/sh
set -eu
echo "$*" >> calls
op=$1
shift
if [ "$op" = --load-creds ]; then [ "$1" = --noprompt ]; shift; fi
[ "$*" = "--file $SWANCTL_DIR/swanctl.conf --uri unix://$SWANCTL_DIR/vici" ]
case "$op" in
    --load-creds) [ "${FAIL:-}" = creds ] || echo "loaded ike secret 'ike-r3g'" ;;
    --load-pools) [ "${FAIL:-}" = pools ] || echo "loaded pool 'r3g-vip'" ;;
    --load-conns) [ "${FAIL:-}" != conns ]; echo "loaded connection 'r3g'" ;;
    *) exit 1 ;;
esac
''')

    def test_signal_terminates_only_owned_child(self):
        self.fake_processes()
        self.profile(remote_subnet=None, peer_ip='10.0.0.8')
        proc = subprocess.Popen([SH, './ipsec', 'server', 'run', 'profile.json'], cwd=self.root,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        try:
            deadline = time.monotonic() + 6
            while time.monotonic() < deadline and proc.poll() is None:
                if (self.root / 'calls').exists() and not list(self.root.glob('r3g-ikev2.*/swanctl.conf')):
                    break
                time.sleep(.03)
            self.assertIsNone(proc.poll())
            log = (self.root / 'calls').read_text()
            self.assertEqual([line.split()[0] for line in log.splitlines()],
                             ['--load-creds', '--load-pools', '--load-conns'])
            self.assertNotIn(PROFILE['secret'], log)
            self.assertNotIn(PROFILE['secret'].encode().hex(), log)
            proc.terminate()
            self.assertEqual(proc.communicate(timeout=5), (b'', b''))
            self.assertEqual(proc.returncode, 0)
            self.assertTrue((self.root / 'stopped').exists())
            self.assertEqual(list(self.root.glob('r3g-ikev2.*')), [])
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.communicate()

    def test_no_repeat_after_load_failure(self):
        self.fake_processes()
        for failure, calls in [('creds', 1), ('conns', 2)]:
            (self.root / 'udp').write_text('')
            (self.root / 'calls').write_text('')
            self.invoke(action='run', success=False, FAIL=failure)
            self.assertEqual(len((self.root / 'calls').read_text().splitlines()), calls)
            self.assertTrue((self.root / 'stopped').exists())
            (self.root / 'stopped').unlink()

    def test_image_blocker_does_not_override_occupied_ports(self):
        self.profile()
        for port in ('01F4', '1194'):
            with self.subTest(port=port):
                (self.root / 'udp').write_text(f'0: 00000000:{port}\n')
                self.invoke(action='run', success=False, STOCK_TEST='1')
                self.assertFalse((self.root / 'calls').exists())

    def test_ipsec_fails_closed_on_missing_pool_ack(self):
        self.fake_processes()
        self.profile(remote_subnet=None, peer_ip='10.0.0.8')
        self.invoke(action='run', protocol='ipsec', success=False, FAIL='pools')
        self.assertEqual([line.split()[0] for line in (self.root / 'calls').read_text().splitlines()],
                         ['--load-creds', '--load-pools'])
        self.assertTrue((self.root / 'stopped').exists())
