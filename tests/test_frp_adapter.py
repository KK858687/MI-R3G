# SPDX-License-Identifier: GPL-2.0-only
"""Exercise a relocated FRP adapter with private command doubles; no networking."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ADAPTER = Path(__file__).resolve().parents[1] / 'package/r3g-ui/files/usr/libexec/r3g-vpn/frp'
SH = os.environ.get('FRP_TEST_SH') or (shutil.which('sh') if sys.platform == 'linux' else None)
TOKEN = 'Abc0123456789._~-'
SERVER = dict(enabled=True, port=7000, remote_port=6000, secret=TOKEN)
CLIENT = dict(SERVER, host='s-1.example.org', local_ip='192.168.8.50', local_port=80)

# Pinned jsonfilter -t / -e prints one type or raw value per line.
FILTER = r'''
import json, sys
args = sys.argv[1:]
assert args[:2] == ['-i', 'role file.json'] and len(args) % 2 == 0
data = json.load(open(args[1], encoding='utf-8'))
for opt, field in zip(args[2::2], args[3::2]):
    assert opt in ('-e', '-t') and field.startswith('@.')
    value = data[field[2:]]
    if opt == '-t':
        value = {str: 'string', int: 'int', bool: 'boolean', float: 'double'}[type(value)]
    elif not isinstance(value, str):
        value = json.dumps(value)
    sys.stdout.buffer.write((value + '\n').encode())
'''

# Only accept the pinned command shape. Reopen the config twice as FRP does.
DAEMON = '''
printf '%s %s\\n' "${0##*/}" "$*" >> calls
case "$*" in
    'verify -c /proc/self/fd/3') stage=verify ;;
    '-c /proc/self/fd/3') stage=run ;;
    *) exit 2 ;;
esac
cat /proc/self/fd/3
cat /proc/self/fd/3 >&2
cat /proc/self/fd/3 > "$stage.json"
[ "${FAIL:-}" != "$stage" ] || exit 9
'''


@unittest.skipUnless(SH, 'requires Linux sh with procfs, or FRP_TEST_SH pointing at Git sh')
class FrpAdapter(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / 'bin').mkdir()
        (self.root / 'tmp').mkdir()
        (self.root / 'filter.py').write_text(FILTER, encoding='utf-8')
        for name, body in [('jsonfilter', 'exec "$PY" -B filter.py "$@"'),
                           ('frpc', DAEMON), ('frps', DAEMON)]:
            stub = self.root / 'bin' / name
            stub.write_bytes(('#!/bin/sh\nset -eu\n' + body + '\n').encode())
            stub.chmod(0o700)
        uid = subprocess.check_output([SH, '-c', 'PATH=/usr/bin:/bin; ls -nd .'],
                                      cwd=self.root, text=True).split()[2]
        source = ADAPTER.read_text(encoding='utf-8')
        for original, replacement in [('/usr/bin/frp', './bin/frp'),
                                      ('/usr/bin/jsonfilter', './bin/jsonfilter'),
                                      ('/tmp/r3g-frp.', './tmp/r3g-frp.'),
                                      ('$3 == 0', f'$3 == {uid}')]:
            self.assertIn(original, source)
            source = source.replace(original, replacement)
        self.assertNotIn('/usr/bin/frp', source)
        self.assertNotIn('/usr/bin/jsonfilter', source)
        (self.root / 'adapter').write_bytes(source.encode())

    def invoke(self, role, action, data, success=True, fail=''):
        (self.root / 'role file.json').write_text(json.dumps(data), encoding='utf-8')
        calls = self.root / 'calls'
        calls.write_text('')
        result = subprocess.run([SH, 'adapter', role, action, 'role file.json'], cwd=self.root,
                                env={**os.environ, 'PY': Path(sys.executable).as_posix(), 'FAIL': fail},
                                capture_output=True, timeout=10)
        self.assertEqual((result.stdout, result.stderr), (b'', b''))
        self.assertEqual(result.returncode == 0, success, (role, action, result.returncode))
        self.assertFalse(list((self.root / 'tmp').iterdir()))
        self.assertFalse((self.root / 'injected').exists())
        return calls.read_text().splitlines()

    def test_check_only_verifies_one_tls_token_role(self):
        auth = dict(method='token', token=TOKEN)
        for role, prog, data, expected in [
                ('server', 'frps', SERVER,
                 dict(bindPort=7000, auth=auth, allowPorts=[dict(single=6000)],
                      maxPortsPerClient=1, transport=dict(tls=dict(force=True)))),
                ('client', 'frpc', CLIENT,
                 dict(serverAddr=CLIENT['host'], serverPort=7000, auth=auth,
                      transport=dict(tls=dict(enable=True)),
                      proxies=[dict(name='r3g-tcp', type='tcp', localIP=CLIENT['local_ip'],
                                    localPort=80, remotePort=6000)]))]:
            with self.subTest(role=role):
                self.assertEqual(self.invoke(role, 'check', data), [f'{prog} verify -c /proc/self/fd/3'])
                self.assertEqual(json.loads((self.root / 'verify.json').read_bytes()), expected)
                self.assertFalse((self.root / 'run.json').exists())
                if os.name == 'posix':
                    self.assertEqual((self.root / 'verify.json').stat().st_mode & 0o777, 0o600)

    def test_run_passes_verified_bytes_to_foreground_process(self):
        for role, prog, data in [('server', 'frps', dict(SERVER, secret='0' * 16)),
                                 ('client', 'frpc', dict(CLIENT, host='203.0.113.7', port=1024,
                                                         local_port=1, local_ip='172.16.1.1',
                                                         remote_port=65535, secret='~' * 96))]:
            with self.subTest(role=role):
                self.assertEqual(self.invoke(role, 'run', data),
                                 [f'{prog} verify -c /proc/self/fd/3', f'{prog} -c /proc/self/fd/3'])
                config = (self.root / 'run.json').read_bytes()
                self.assertEqual(config, (self.root / 'verify.json').read_bytes())
                self.assertEqual(json.loads(config)['auth']['token'], data['secret'])

    def test_failed_verify_or_exec_is_not_retried(self):
        verify = 'frpc verify -c /proc/self/fd/3'
        self.assertEqual(self.invoke('client', 'run', CLIENT, False, 'verify'), [verify])
        self.assertEqual(self.invoke('client', 'run', CLIENT, False, 'run'),
                         [verify, 'frpc -c /proc/self/fd/3'])

    def test_missing_support_or_unsupported_invocation(self):
        self.assertEqual(self.invoke('other', 'run', SERVER, False), [])
        self.assertEqual(self.invoke('server', 'start', SERVER, False), [])
        (self.root / 'bin/frps').unlink()
        self.assertEqual(self.invoke('server', 'check', SERVER, False), [])
        (self.root / 'bin/jsonfilter').unlink()
        self.assertEqual(self.invoke('client', 'run', CLIENT, False), [])

    def test_disabled_malformed_and_injected_values_are_rejected(self):
        self.assertEqual(self.invoke('server', 'check', {}, False), [])
        for changes in [dict(enabled=False), dict(enabled='true'), dict(port='7000'),
                        dict(port=1023), dict(port=6000), dict(remote_port=65536), dict(local_port=-1),
                        dict(secret='a' * 15), dict(secret='a' * 97), dict(secret=TOKEN + '\n'),
                        dict(secret=TOKEN + '$(touch injected)'), dict(secret=TOKEN + '"'),
                        dict(local_ip='192.168.8.256'), dict(local_ip='10.0.0.1\n'),
                        dict(local_ip='172.32.1.1'), dict(host='127.0.0.1'), dict(host='a.123'),
                        dict(host='host..name'), dict(host='host.-example'), dict(host='256.1.1.1'),
                        dict(host='{{.Envs.HOME}}.example'), dict(host='a";touch injected;#.com')]:
            with self.subTest(changes=changes):
                self.assertEqual(self.invoke('client', 'run', dict(CLIENT, **changes), False), [])


if __name__ == '__main__':
    unittest.main()
