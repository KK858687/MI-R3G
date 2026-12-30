# SPDX-License-Identifier: GPL-2.0-only
"""Offline PPTP/L2TP adapter tests. Only relocated copies with fake services run."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parents[1] / 'package/r3g-ui/files/usr/libexec/r3g-vpn'
SHELL = os.environ.get('R3G_TEST_SH') or (shutil.which('sh') if os.name == 'posix' else None)
SECRET = 'Example._~-890123456'
SERVER = dict(enabled=True, username='user_1-A', secret=SECRET,
              local_ip='10.77.0.1', peer_ip='10.77.0.2')
CLIENT = dict(enabled=True, username='user_1-A', secret=SECRET, host='server.example.org')


class Sources(unittest.TestCase):
    def test_isolated_helpers(self):
        for file in ('pptp', 'l2tp', 'ppp-common'):
            source = (SOURCE / file).read_text(encoding='utf-8')
            self.assertNotIn(b'\r', (SOURCE / file).read_bytes())
            for forbidden in ('/etc/ppp/', '/etc/init.d/', 'eval ', 'killall', 'pkill',
                              'rm -r', 'logger ', 'ip route', 'iptables ', 'nft '):
                self.assertNotIn(forbidden, source)
        common = (SOURCE / 'ppp-common').read_text(encoding='utf-8')
        self.assertIn('umask 077', common)
        self.assertIn('/usr/lib/pppd/2.5.3', common)
        self.assertIn('kill -TERM "-$child"', common)


@unittest.skipUnless(SHELL, 'requires POSIX sh or R3G_TEST_SH pointing to Git for Windows dash')
class Adapters(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for folder in ('bin', 'run', 'log', 'plugins', 'modules', 'tmp', 'dev'):
            (self.root / folder).mkdir()
        for name in ('ppp_async', 'ppp_mppe', 'pptp', 'l2tp_ppp'):
            (self.root / 'modules' / name).mkdir()
        for name in ('dev/ppp', 'dev/ptmx', 'plugins/pptp.so', 'plugins/pppol2tp.so'):
            (self.root / name).touch()
        for name in ('pppd', 'pptpd', 'pptpctrl', 'xl2tpd'):
            self.stub(name, 'exit 99')  # never executed, even for run
        self.stub('resolveip', '''
            printf '%s\n' "$*" >> log/dns
            if [ -f run/timeout ]; then exit 1; fi
            if [ -f run/invalid ]; then exit 2; fi
            printf '%s\n' 192.0.2.1 192.0.2.2
        ''')
        self.stub('sleep', '''printf '%s\n' "$*" >> log/delay''')
        self.stub('flock', '''[ "$*" = '-n 9' ] && [ ! -f run/busy ]''')
        self.stub('setsid', '''
            printf '%s\n' "$@" > log/argv
            if [ -e run/fail ]; then exit 23; fi
        ''')
        # Validate the exact pinned jsonfilter command and supply its line output.
        self.stub('jsonfilter', '''
            [ "$*" = "$(cat request)" ] || exit 2
            cat result
        ''')
        self.stub('ip-full', '''
            [ "$#" = 8 ] && [ "$1 $2 $3 $4 $5 $6 $7" = '-o -4 route show table all match' ] || exit 2
            case "$8" in 10.77.0.1/32|10.77.0.2/32) ;; *) exit 2 ;; esac
            printf '%s\n' "$8" >> log/route-queries
            file=run/routes-${8%/32}
            if [ -f "$file" ]; then cat "$file"; fi
            if [ -f "$file.warning" ]; then printf '%s\n' 'Dump was interrupted and may be inconsistent.' >&2; fi
            [ ! -f "$file.error" ]
        ''')
        for name in ('ppp-common', 'pptp', 'l2tp'):
            text = (SOURCE / name).read_text(encoding='utf-8')
            for target, replacement in (
                ('export PATH=/usr/sbin:/usr/bin:/sbin:/bin', 'export PATH=./bin:/usr/bin:/bin'),
                ('/usr/libexec/r3g-vpn/', './'), ('/usr/lib/pppd/2.5.3', './plugins'),
                ('/usr/bin/jsonfilter', './bin/jsonfilter'), ('/usr/bin/resolveip', './bin/resolveip'),
                ('/usr/libexec/ip-full', './bin/ip-full'),
                ('/usr/sbin/', './bin/'), ('/sys/module', './modules'), ('-c /dev/', '-f ./dev/'),
                ('/var/lock/', './run/'), ('/var/run/', './run/'), ('/tmp/', './tmp/'),
                ('\trender_transport\n', '\trender_transport\n\t(set +f; cp -p "$work"/* log/)\n'
                 '\tprintf "%s\\n" "$work" > log/directory\n'),
                ('cleanup() {', 'kill() { :; }\ncleanup() {'),
            ):
                text = text.replace(target, replacement)
            for target in ('/usr/sbin/', '/usr/libexec/', '/var/', '/tmp/$device', '/sys/module'):
                self.assertNotIn(target, text.replace('./tmp/', ''))
            (self.root / name).write_bytes(text.encode())

    def stub(self, name, body):
        file = self.root / 'bin' / name
        shell = '/usr/bin/sh' if os.name == 'nt' else '/bin/sh'
        file.write_bytes((f'#!{shell}\nset -eu\n' + body + '\n').encode())
        file.chmod(0o700)

    def log(self, name):
        return (self.root / 'log' / name).read_text().splitlines()

    def invoke(self, protocol, role, action='check', *, rc=0, **changes):
        for file in (self.root / 'log').iterdir():
            file.unlink()
        data = {**(SERVER if role == 'server' else CLIENT), **changes}
        (self.root / 'profile').write_text(json.dumps(data))
        request = ['-i', 'profile']
        result = []
        for group in (['enabled'], ['username', 'secret'],
                      ['local_ip', 'peer_ip'] if role == 'server' else ['host']):
            for flag in ('-t', '-e'):
                for field in group:
                    request.extend((flag, '@.' + field))
                    value = data[field]
                    if flag == '-t':
                        result.append('boolean' if type(value) is bool else 'string')
                    else:
                        result.append(value if isinstance(value, str) else json.dumps(value))
        (self.root / 'request').write_bytes(' '.join(request).encode())
        (self.root / 'result').write_bytes(('\n'.join(result) + '\n').encode())
        proc = subprocess.run([SHELL, protocol, role, action, 'profile'], cwd=self.root,
                              capture_output=True, text=True, timeout=10)
        self.assertEqual((proc.stdout, proc.stderr), ('', ''))
        self.assertEqual(proc.returncode, rc, (protocol, role, action))
        self.assertFalse(list((self.root / 'tmp').iterdir()))
        self.assertEqual((self.root / 'log/argv').exists(), action == 'run' and rc in (0, 23))
        if role != 'server' or action != 'run':
            self.assertFalse((self.root / 'log/route-queries').exists())
        if rc:
            return
        options = self.log('options')
        work, = self.log('directory')
        device = f'r3g-{protocol}-{role[0]}'
        self.assertTrue(work.startswith('./tmp/' + device + '.'))
        self.assertTrue({'nodetach', 'nopersist', 'noipv6', 'nodefaultroute', 'noproxyarp',
                         'netmask 255.255.255.255', 'refuse-chap', 'refuse-mschap', 'refuse-eap',
                         'refuse-pap', 'ifname ' + device, 'pap-secrets ' + work + '/empty',
                         'chap-secrets ' + work + '/chap'} <= set(options))
        self.assertFalse({'proxyarp', 'defaultroute', 'usepeerdns', 'debug', 'dump'} & set(options))
        for hook in ('net-init', 'net-pre-up', 'net-down', 'auth-up', 'auth-down',
                     'ip-pre-up', 'ip-up', 'ip-down'):
            self.assertIn(f'{hook}-script {work}/disabled', options)
        if role == 'server':
            self.assertTrue({'auth', 'require-mschap-v2', 'name ' + device} <= set(options))
            self.assertNotIn('noauth', options)
            self.assertEqual(self.log('chap'), ['{username} {device} {secret} {peer_ip}'.format(device=device, **data)])
        else:
            self.assertTrue({'noauth', 'user ' + data['username']} <= set(options))
            self.assertNotIn('refuse-mschap-v2', options)
            self.assertEqual(self.log('chap'), ['{username} * {secret}'.format(**data)])
        for file in (self.root / 'log').iterdir():
            if file.name != 'chap':
                self.assertNotIn(data['secret'], file.read_text())
            if os.name == 'posix' and file.name in ('chap', 'conf', 'options', 'empty'):
                self.assertEqual(file.stat().st_mode & 0o777, 0o600)
        return work

    def test_offline_checks(self):
        for protocol in ('pptp', 'l2tp'):
            for role in ('server', 'client'):
                self.invoke(protocol, role, username='_' * 32, secret='~' * 96)
                self.assertFalse((self.root / 'log/dns').exists())
                self.assertFalse(list((self.root / 'run').iterdir()))

    def test_pptp_server_and_client(self):
        work = self.invoke('pptp', 'server', 'run')
        self.assertEqual(self.log('conf'), ['connections 1', 'localip 10.77.0.1',
                                           'remoteip 10.77.0.2', 'option ' + work + '/options'])
        self.assertEqual(self.log('argv'), ['./bin/pptpd', '-f', '-i', '-c', work + '/conf',
                                            '-p', work + '/pid', '-e', './bin/pppd'])
        self.assertIn('require-mppe-128', self.log('options'))
        work = self.invoke('pptp', 'client', 'run', host='198.51.100.2')
        self.assertFalse((self.root / 'log/dns').exists())
        self.assertEqual(self.log('argv'), ['./bin/pppd', 'file', work + '/options'])
        self.assertTrue({'plugin pptp.so', 'pptp_server 198.51.100.2', 'require-mppe-128'}
                        <= set(self.log('options')))

    def test_l2tp_server_and_client(self):
        for role in ('server', 'client'):
            work = self.invoke('l2tp', role, 'run', host='a.' * 65 + 'example.org')
            self.assertEqual(self.log('argv'), ['./bin/xl2tpd', '-D', '-c', work + '/conf',
                                                '-p', work + '/pid', '-C', work + '/control'])
            conf = self.log('conf')
            self.assertIn('pppoptfile = ' + work + '/options', conf)
            self.assertIn('auth file = ' + work + '/empty', conf)
            if role == 'server':
                self.assertTrue({'[lns default]', 'port = 1701', 'exclusive = yes',
                                 'local ip = 10.77.0.1', 'ip range = 10.77.0.2',
                                 'require authentication = yes'} <= set(conf))
                self.assertNotIn('[lac r3g]', conf)
            else:
                self.assertTrue({'[lac r3g]', 'port = 0', 'lns = 192.0.2.1', 'autodial = yes',
                                 'redial = no', 'defaultroute = no'} <= set(conf))
                self.assertNotIn('[lns default]', conf)

    def test_invalid_or_disabled_profiles(self):
        for key, value in [('enabled', False), ('enabled', 'true'), ('username', '*'),
                           ('username', 'u' * 33), ('username', 'x\nproxyarp'),
                           ('secret', 'a' * 15), ('secret', 'a' * 97), ('secret', SECRET + '\n'),
                           ('secret', SECRET + '$(false)'), ('host', '-a.example'),
                           ('host', 'a;false'), ('host', 'a..example'), ('host', '127.0.0.1'),
                           ('host', '1.2.3.256'), ('host', 'a' * 64 + '.example')]:
            self.invoke('l2tp', 'client', rc=1, **{key: value})
        for addr in (SERVER['local_ip'], '192.168.0.2\nproxyarp', '10.1.01.1', '203.0.113.1'):
            self.invoke('pptp', 'server', rc=1, peer_ip=addr)
        self.invoke('pptp', 'bogus', rc=1)
        self.invoke('l2tp', 'client', 'start', rc=1)

    def test_server_routes_check_both_addresses_and_ignore_defaults(self):
        first = SERVER['local_ip'] + '/32'
        second = SERVER['peer_ip'] + '/32'
        for field in ('local_ip', 'peer_ip'):
            (self.root / ('run/routes-' + SERVER[field])).write_bytes(
                b'default via 192.0.2.1 dev eth0.2\n'
                b'0.0.0.0/0 dev eth0.3 table 2\n'
                b'unreachable default table 254 metric 4278198272\n'
                b'blackhole default table 253\n')
        for protocol in ('pptp', 'l2tp'):
            with self.subTest(protocol=protocol):
                self.invoke(protocol, 'server', 'run')
                self.assertEqual(self.log('route-queries'), [first, second])

    def test_server_rejects_covering_routes_before_transport_start(self):
        first = SERVER['local_ip'] + '/32'
        second = SERVER['peer_ip'] + '/32'
        cases = (
            ('local_ip', '10.77.0.0/24 dev br-lan proto kernel scope link'),
            ('peer_ip', '10.77.0.0/25 dev eth0.3 table 2 scope link'),
            ('local_ip', 'local 10.77.0.1 dev br-lan table local scope host'),
            ('peer_ip', '10.77.0.2 via 192.0.2.1 dev eth0.2 proto static'),
            ('peer_ip', '10.77.0.2 dev r3g-l2tp-s scope link'),
            ('local_ip', 'local 10.77.0.1 dev r3g-pptp-s table local scope host'),
            ('peer_ip', 'blackhole 10.77.0.0/16 table 10'),
        )
        for protocol in ('pptp', 'l2tp'):
            for field, route in cases:
                with self.subTest(protocol=protocol, route=route):
                    file = self.root / ('run/routes-' + SERVER[field])
                    file.write_bytes(('default via 192.0.2.1 dev eth0.2\n' + route + '\n').encode())
                    self.invoke(protocol, 'server', 'run', rc=1)
                    self.assertEqual(self.log('route-queries'), [first] if field == 'local_ip' else [first, second])
                    self.invoke(protocol, 'server', 'check')
                    file.unlink()

    def test_server_route_failure_is_not_a_clear_result(self):
        file = self.root / f"run/routes-{SERVER['peer_ip']}"
        file.write_bytes(b'default via 192.0.2.1 dev eth0.2\n')
        for diagnostic in ('error', 'warning'):
            with self.subTest(diagnostic=diagnostic):
                flag = file.with_name(file.name + '.' + diagnostic)
                flag.touch()
                self.invoke('pptp', 'server', 'run', rc=1)
                self.assertEqual(self.log('route-queries'), [SERVER[field] + '/32' for field in ('local_ip', 'peer_ip')])
                flag.unlink()

    def test_dependency_conflicts_and_failure_cleanup(self):
        self.invoke('pptp', 'client', 'run')
        (self.root / 'run/fail').touch()
        self.invoke('l2tp', 'server', 'run', rc=23)
        (self.root / 'run/busy').touch()
        self.invoke('pptp', 'client', 'run', rc=1)
        (self.root / 'run/xl2tpd.pid').touch()
        self.invoke('l2tp', 'server', rc=1)
        self.invoke('l2tp', 'client')
        (self.root / 'plugins/pppol2tp.so').unlink()
        self.invoke('l2tp', 'client', rc=1)
        (self.root / 'bin/pptpctrl').unlink()
        self.invoke('pptp', 'server', rc=1)
        (self.root / 'modules/pptp').rmdir()
        self.invoke('pptp', 'client', rc=1)

    def test_resolver_retries_only_timeouts(self):
        (self.root / 'run/timeout').touch()
        self.invoke('l2tp', 'client', 'run', rc=1)
        self.assertEqual(self.log('dns'), ['-4 -t 3 server.example.org'] * 3)
        self.assertEqual(self.log('delay'), ['1', '2'])
        (self.root / 'run/timeout').unlink()
        (self.root / 'run/invalid').touch()
        self.invoke('pptp', 'client', 'run', rc=1)
        self.assertEqual(self.log('dns'), ['-4 -t 3 server.example.org'])
        self.assertFalse((self.root / 'log/delay').exists())


if __name__ == '__main__':
    unittest.main()
