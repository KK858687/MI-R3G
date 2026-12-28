# SPDX-License-Identifier: GPL-2.0-only
"""Offline redial tests. Only relocated copies with a private PATH may run."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / 'package/r3g-ui'
HELPER = PKG / 'files/usr/sbin/r3g-pppoe-redial'
DEFAULTS = PKG / 'files/etc/uci-defaults/98-r3g-pppoe-redial'


class Package(unittest.TestCase):
    def test_selected_and_installed(self):
        seed = (ROOT / 'config/r3g.config').read_text(encoding='utf-8').splitlines()
        for flag in ('PACKAGE_busybox', 'PACKAGE_netifd', 'PACKAGE_jsonfilter',
                     'PACKAGE_ppp-mod-pppoe', 'BUSYBOX_DEFAULT_FLOCK',
                     'BUSYBOX_DEFAULT_CROND', 'BUSYBOX_DEFAULT_CRONTAB'):
            self.assertIn(f'CONFIG_{flag}=y', seed)
        make = (PKG / 'Makefile').read_text(encoding='utf-8')
        for source in (HELPER, DEFAULTS):
            path = source.relative_to(PKG / 'files').as_posix()
            self.assertIn(f'$(INSTALL_BIN) ./files/{path} $(1)/{path}', make)
            self.assertNotIn(b'\r', source.read_bytes())
        self.assertIn('entry=\'* * * * * /usr/sbin/r3g-pppoe-redial # r3g-ui:pppoe-redial\'',
                      DEFAULTS.read_text(encoding='utf-8'))


@unittest.skipUnless(os.name == 'posix' and shutil.which('flock'), 'requires POSIX sh and flock')
class Redial(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        self.bin = root / 'bin'
        self.bin.mkdir()
        for name in ('awk', 'grep', 'mkdir', 'mktemp', 'mv', 'rm', 'ls', 'flock', 'cp'):
            (self.bin / name).symlink_to(shutil.which(name))
        self.env = dict(PATH=str(self.bin), ROOT=str(root), TZ='wrong',
                        NOW='2026-11-01 01:30', ENABLED='1', WHEN='01:30', PROTO='pppoe')
        self.lock = root / 'lock'
        self.lock.touch(mode=0o600)
        self.log = root / 'calls'
        self.log.touch()
        (root / 'TZ').write_text('EST5EDT,M3.2.0,M11.1.0\n')
        self.stub('date', '''
            [ "$TZ" = EST5EDT,M3.2.0,M11.1.0 ] || exit 1
            echo "$NOW"
        ''')
        self.stub('uci', '''
            case "$*" in
                '-q get /etc/config/network.wan') echo interface ;;
                '-q show /etc/config/network.wan.proto') value=$PROTO ;;
                '-q show /etc/config/network.wan.r3g_redial') value=$ENABLED ;;
                '-q show /etc/config/network.wan.r3g_redial_time') value=$WHEN ;;
                *) exit 2 ;;
            esac
            if [ "$2" = show ]; then printf "%s='%s'\\n" "${3##*/}" "$value"; fi
        ''')
        self.stub('ubus', '''
            [ "$#" = 5 ] && [ "$1 $2 $3 $4" = '-t 2 call network.interface.wan' ] || exit 2
            echo "$5" >> "$ROOT/calls"
            [ "${FAIL:-}" != "$5" ] || exit 1
            case "$5" in
                status) echo status ;;
                down|up) [ -s "$ROOT/stamp" ] || exit 3 ;;
                *) exit 4 ;;
            esac
        ''')
        self.stub('jsonfilter', '''
            [ "$*" = '-s status -e @.proto -e @.up -e @.autostart' ] || exit 1
            printf '%s\\n' "${LIVE:-pppoe}" "${UP:-true}" "${AUTO:-true}"
        ''')
        self.stub('logger', 'echo log >> "$ROOT/calls"')
        self.stub('crontab', '''
            [ "$#" = 3 ] && [ "$1" = -c ] && [ "$2" = "$ROOT/cron" ] || exit 2
            echo install >> "$ROOT/calls"
            cp "$3" "$2/root"
        ''')
        self.helper = HELPER.read_text(encoding='utf-8')
        for original, replacement in {
                'PATH=/usr/sbin:/usr/bin:/sbin:/bin': 'PATH="$ROOT/bin"',
                'lock=/var/lock/r3g-ui.lock': 'lock="$ROOT/lock"',
                'runtime=/tmp/r3g-ui': 'runtime="$ROOT"',
                'rollback=/etc/r3g-ui/rollback/marker.json': 'rollback="$ROOT/marker.json"',
                'stamp=/etc/r3g-ui/pppoe-redial.last': 'stamp="$ROOT/stamp"',
                'timezone=/tmp/TZ': 'timezone="$ROOT/TZ"',
                '$3 == 0': f'$3 == {os.geteuid()}',
        }.items():
            self.assertIn(original, self.helper)
            self.helper = self.helper.replace(original, replacement)
        self.defaults = DEFAULTS.read_text(encoding='utf-8').replace(
            'cron_dir=/etc/crontabs', 'cron_dir="$ROOT/cron"').replace(
            '/tmp/r3g-redial-cron.XXXXXX', '"$ROOT/job.XXXXXX"')
        self.assertNotIn('/etc/crontabs', self.defaults)
        self.assertNotIn('/tmp/r3g-redial-cron', self.defaults)

    def stub(self, name, body):
        path = self.bin / name
        path.write_text('#!/bin/sh\nset -eu\n' + body + '\n')
        path.chmod(0o700)

    def invoke(self, script=None, rc=0, **env):
        self.log.write_text('')
        proc = subprocess.run(['/bin/sh', '-c', script or self.helper], cwd=self.root,
                              capture_output=True, text=True, timeout=5, env={**self.env, **env})
        self.assertEqual(proc.returncode, rc, proc.stderr)
        self.assertEqual((proc.stdout, proc.stderr), ('', ''))
        return self.log.read_text().splitlines()

    def test_cron_preserves_jobs_and_is_idempotent(self):
        root = self.root / 'cron/root'
        root.parent.mkdir()
        old = '# owner\n0 4 * * * /usr/sbin/r3g-dns-filter refresh\n5 0 * * * echo custom'
        root.write_text(old)
        self.assertEqual(self.invoke(self.defaults), ['install'])
        self.assertEqual(self.invoke(self.defaults), [])
        self.assertEqual(root.read_text(), old + '\n* * * * * /usr/sbin/r3g-pppoe-redial # r3g-ui:pppoe-redial\n')
        root.unlink()
        root.symlink_to(self.root / 'other')
        self.assertEqual(self.invoke(self.defaults, rc=1), [])

    def test_disabled_wrong_protocol_or_wrong_time_is_quiet(self):
        for env in ({'ENABLED': ''}, {'ENABLED': '0'}, {'ENABLED': '1\n'}, {'PROTO': 'dhcp'},
                    {'WHEN': '1:30'}, {'WHEN': '01:31'}, {'WHEN': '01:30\n'},
                    {'WHEN': '01:30; echo bad >> "$ROOT/calls"'}):
            self.assertEqual(self.invoke(**env), [], env)
        self.assertFalse((self.root / 'stamp').exists())

    def test_busy_or_recovering_and_rebooting(self):
        import fcntl
        with self.lock.open() as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertEqual(self.invoke(), [])
        for name in ('apply.json', 'marker.json', 'reboot'):
            path = self.root / name
            path.touch()
            self.assertEqual(self.invoke(), [])
            path.unlink()
        self.lock.chmod(0o644)
        self.assertEqual(self.invoke(), [])

    def test_live_interface_must_be_active_pppoe(self):
        for env in ({'LIVE': 'dhcp'}, {'UP': 'false'}, {'AUTO': 'false'}, {'FAIL': 'status'}):
            self.assertEqual(self.invoke(**env), ['status'])
        self.assertFalse((self.root / 'stamp').exists())

    def test_repeated_local_minute_reboot_and_next_day(self):
        actions = ['status', 'down', 'up', 'log']
        self.assertEqual(self.invoke(), actions)
        self.assertEqual((self.root / 'stamp').read_text(), '2026-11-01\n')
        self.assertEqual(self.invoke(), [])
        self.assertEqual(self.invoke(NOW='2026-11-01 01:31', WHEN='01:31'), [])
        self.assertEqual(self.invoke(NOW='2026-10-31 01:30'), [])
        self.assertEqual(self.invoke(NOW='2026-11-02 01:30'), actions)

    def test_failed_rpc_still_restores_autostart_once(self):
        for command in ('down', 'up'):
            self.assertEqual(self.invoke(FAIL=command, rc=1), ['status', 'down', 'up', 'log'])
            self.assertEqual(self.invoke(), [])
            (self.root / 'stamp').unlink()
