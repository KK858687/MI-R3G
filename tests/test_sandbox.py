# SPDX-License-Identifier: GPL-2.0-only
"""Unit tests of the integration DRIVER, not of the production CGI.

Every process/file write is mocked. Safe to discover on Windows or Linux without
sudo, chroot, compiled artifacts, devices, or access to the host's real /etc.
Passing these tests does not mean the Linux CGI integration has been executed.
Current-save helpers require an exact ``{"applied": true}`` response and reject
legacy transaction metadata; pending/recovery helper tests are explicitly
synthetic legacy-driver behavior.
"""

import contextlib
import io
import json
import pathlib
import stat
import subprocess
import types
import unittest
from unittest import mock

import test_cgi as driver


def completed(document=None, *, status=200, headers=None):
    if document is None:
        document = {'ok': True, 'data': {}}
    if headers is None:
        headers = [f'Status: {status} Fixture',
                   'Content-Type: application/json; charset=utf-8',
                   'Cache-Control: no-store', 'X-Content-Type-Options: nosniff',
                   'X-Frame-Options: DENY', 'Referrer-Policy: no-referrer',
                   "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'"]
    output = '\r\n'.join(headers).encode() + b'\r\n\r\n' + json.dumps(document).encode()
    return subprocess.CompletedProcess([], 0, output, b'')


class SandboxDriverTests(unittest.TestCase):
    def setUp(self):
        # Never construct a real chroot or open its transcript in these tests.
        self.harness = object.__new__(driver.Harness)
        self.harness.root = driver.EXPECTED_ROOT
        self.harness.command = ['/usr/sbin/chroot', str(driver.EXPECTED_ROOT), driver.CGI]
        self.harness.base_env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C',
                                 'LC_ALL': 'C', 'HOME': '/', 'TZ': 'UTC'}
        self.harness.count = 0
        self.harness.watchdog_runs = 0
        self.harness.step = 'mock driver unit test'
        self.harness.lan_ip = '192.168.8.1'
        self.harness.watchdog = None
        self.harness.watchdog_log = None
        self.harness.watchdog_identity = None
        self.harness.watchdog_paused = False
        self.harness.transcript = io.StringIO()
        # Fail closed if a case accidentally reaches any unconfigured process.
        self.run_process = self.enterContext(mock.patch.object(
            driver.subprocess, 'run', side_effect=AssertionError('Unexpected process request')))
        self.popen = self.enterContext(mock.patch.object(
            driver.subprocess, 'Popen', side_effect=AssertionError('Unexpected watchdog request')))
        self.killpg = self.enterContext(mock.patch.object(
            driver.os, 'killpg', create=True, side_effect=AssertionError('Unexpected process-group signal')))
        self.thread = self.enterContext(mock.patch.object(
            driver.threading, 'Thread', side_effect=AssertionError('Unexpected publisher thread')))
        # Linux-only symbols are synthetic here; no POSIX operation is executed.
        for name, value in (('O_NOFOLLOW', 0x20000), ('O_CLOEXEC', 0x80000), ('O_NONBLOCK', 0x800),
                            ('P_PID', 1), ('WSTOPPED', 2), ('WNOHANG', 1), ('CLD_STOPPED', 5)):
            self.enterContext(mock.patch.object(driver.os, name, value, create=True))
        for name, value in (('SIGSTOP', 19), ('SIGCONT', 18), ('SIGKILL', 9)):
            self.enterContext(mock.patch.object(driver.signal, name, value, create=True))
        for name in ('open', 'fdopen', 'close', 'fstat', 'fchmod', 'mkfifo', 'waitid'):
            self.enterContext(mock.patch.object(
                driver.os, name, create=True, side_effect=AssertionError('Unexpected OS operation: ' + name)))
        for name in ('open', 'rename', 'replace', 'unlink', 'mkdir', 'rmdir', 'chmod'):
            def unexpected_write(*args, operation=name, **kwargs):
                raise AssertionError('Unexpected file write: ' + operation)
            self.enterContext(mock.patch.object(pathlib.Path, name, unexpected_write))

    def respond(self, result=None):
        self.run_process.side_effect = None
        self.run_process.return_value = completed() if result is None else result

    @staticmethod
    def file_info(*, inode=1, mode=stat.S_IFREG | 0o600, size=180, uid=0, links=1):
        return types.SimpleNamespace(st_mode=mode, st_uid=uid, st_nlink=links,
                                     st_dev=7, st_ino=inode, st_size=size)

    def paused_worker(self, *, legacy_transaction=False, heartbeat=None):
        heartbeat = heartbeat or driver.Heartbeat(4321, 'a' * 64, 3, 123000)
        process = mock.Mock(pid=4321)
        process.poll.return_value = None
        self.harness.watchdog = process
        self.harness.watchdog_identity = heartbeat.identity
        lock = self.enterContext(mock.patch.object(self.harness, 'configuration_lock'))
        read = self.enterContext(mock.patch.object(self.harness, 'heartbeat', return_value=heartbeat))
        transaction = self.enterContext(mock.patch.object(
            self.harness, 'transaction_present', return_value=legacy_transaction))
        ready = self.enterContext(mock.patch.object(self.harness, 'wait_heartbeat'))
        clock = self.enterContext(mock.patch.object(driver.time, 'monotonic', return_value=124.0))
        self.enterContext(mock.patch.object(driver.time, 'sleep'))
        state = types.SimpleNamespace(si_pid=4321, si_code=driver.os.CLD_STOPPED,
                                      si_status=driver.signal.SIGSTOP)
        waitid = self.enterContext(mock.patch.object(driver.os, 'waitid', return_value=state))
        return types.SimpleNamespace(process=process, heartbeat=heartbeat, lock=lock, read=read,
                                     transaction=transaction, ready=ready, clock=clock, waitid=waitid)

    def heartbeat_files(self):
        """An in-memory filesystem for fixture cleanup tests; never real I/O."""
        path = self.harness.root / driver.WATCHDOG_HEARTBEAT
        lease = self.harness.root / driver.WATCHDOG_LEASE
        saved = self.harness.root / 'tmp/r3g-ui/.watchdog-heartbeat.saved'
        temp = self.harness.root / 'tmp/r3g-ui/.watchdog-heartbeat.injecting'
        original = types.SimpleNamespace(info=self.file_info(inode=1), data=b'original-heartbeat')
        files = {path: original, lease: types.SimpleNamespace(info=self.file_info(inode=2), data=b'')}
        descriptors = {}
        counter = [10]

        def lstat(target):
            if target not in files:
                raise FileNotFoundError(str(target))
            return files[target].info

        def rename(source, destination):
            self.assertNotIn(destination, files)
            files[destination] = files.pop(source)
            return destination

        def replace(source, destination):
            files[destination] = files.pop(source)
            return destination

        def open_file(target, flags, mode=0o600):
            self.assertEqual(target, temp)
            self.assertEqual(flags, driver.os.O_WRONLY | driver.os.O_CREAT | driver.os.O_EXCL |
                             driver.os.O_NOFOLLOW | driver.os.O_CLOEXEC)
            self.assertNotIn(target, files)
            counter[0] += 1
            item = types.SimpleNamespace(info=self.file_info(inode=counter[0], size=0), data=b'')
            files[target] = descriptors[counter[0]] = item
            return counter[0]

        def fdopen(fd, mode):
            self.assertEqual(mode, 'wb')
            target = mock.MagicMock()
            target.__enter__.return_value = target
            target.fileno.return_value = fd

            def write(data):
                descriptors[fd].data += data
                descriptors[fd].info.st_size += len(data)
                return len(data)

            target.write.side_effect = write
            target.__exit__.side_effect = lambda *args: descriptors.pop(fd) and False
            return target

        def fchmod(fd, mode):
            descriptors[fd].info.st_mode = stat.S_IFREG | mode

        def mkfifo(target, mode):
            self.assertNotIn(target, files)
            files[target] = types.SimpleNamespace(info=self.file_info(inode=20, mode=stat.S_IFIFO | mode), data=None)

        self.enterContext(mock.patch.object(pathlib.Path, 'lstat', lstat))
        self.enterContext(mock.patch.object(pathlib.Path, 'exists', lambda p: p in files))
        self.enterContext(mock.patch.object(pathlib.Path, 'is_symlink', lambda p: p in files and stat.S_ISLNK(files[p].info.st_mode)))
        operations = {}
        for name, implementation in (('rename', rename), ('replace', replace), ('unlink', lambda p: files.pop(p))):
            operations[name] = self.enterContext(mock.patch.object(pathlib.Path, name, autospec=True, side_effect=implementation))
        for name, implementation in (('open', open_file), ('fdopen', fdopen), ('fchmod', fchmod),
                                     ('fstat', lambda fd: descriptors[fd].info),
                                     ('close', lambda fd: descriptors.pop(fd)), ('mkfifo', mkfifo)):
            operations[name] = self.enterContext(mock.patch.object(driver.os, name, side_effect=implementation))
        self.harness.watchdog = mock.Mock(pid=4321)
        self.harness.watchdog.poll.return_value = None
        self.harness.watchdog_paused = True
        self.harness.watchdog_identity = (4321, 'a' * 64)
        self.enterContext(mock.patch.object(self.harness, 'transaction_present', return_value=False))
        return types.SimpleNamespace(path=path, lease=lease, saved=saved, temp=temp,
                                     files=files, original=original, descriptors=descriptors, **operations)

    def arp_fixture_file(self):
        """A single in-memory regular file for the synthetic ARP fixture adapter."""
        path = self.harness.root / 'proc/net/arp'
        info = self.file_info(inode=31, size=80)
        state = {'data': b'original arp table\n'}
        read = self.enterContext(mock.patch.object(driver, 'read_private',
                                                   side_effect=lambda target, mode=None: state['data']))
        private = self.enterContext(mock.patch.object(driver, 'private_file', return_value=info))
        lstat = self.enterContext(mock.patch.object(pathlib.Path, 'lstat', return_value=info))
        open_file = self.enterContext(mock.patch.object(driver.os, 'open', return_value=71))
        fstat = self.enterContext(mock.patch.object(driver.os, 'fstat', return_value=info))
        sync = self.enterContext(mock.patch.object(driver.os, 'fsync'))
        close = self.enterContext(mock.patch.object(driver.os, 'close'))
        target = mock.MagicMock()
        target.__enter__.return_value = target

        def truncate(length):
            state['data'] = state['data'][:length]
            return None

        def write(contents):
            state['data'] += contents
            return len(contents)

        target.truncate.side_effect = truncate
        target.write.side_effect = write
        fdopen = self.enterContext(mock.patch.object(driver.os, 'fdopen', return_value=target))
        return types.SimpleNamespace(path=path, info=info, state=state, read=read, private=private,
                                     lstat=lstat, open=open_file, fstat=fstat, fsync=sync,
                                     close=close, fdopen=fdopen, target=target)

    def nat_fixture_tree(self):
        root = self.harness.root
        directories = ('', 'usr', 'usr/share', 'sbin', 'etc', 'etc/r3g-ui', 'tmp', 'tmp/r3g-ui')
        files = {root / name: self.file_info(mode=stat.S_IFDIR | 0o700) for name in directories}

        def lstat(path):
            if path not in files:
                raise FileNotFoundError(path)
            return files[path]

        def create(path, mode):
            self.assertNotIn(path, files)
            self.assertTrue(stat.S_ISDIR(files[path.parent].st_mode))
            files[path] = self.file_info(mode=mode)

        def rmdir(path):
            self.assertFalse(any(item.parent == path for item in files))
            del files[path]

        def open_file(path, flags, mode):
            self.assertEqual(flags, driver.os.O_WRONLY | driver.os.O_CREAT | driver.os.O_EXCL |
                             driver.os.O_NOFOLLOW | driver.os.O_CLOEXEC)
            create(path, stat.S_IFREG | mode)
            return path  # Simulated descriptor, with no real OS calls.

        def fdopen(path, mode):
            self.assertEqual(mode, 'wb')
            target = mock.MagicMock()
            target.__enter__.return_value = target
            target.fileno.return_value = path
            target.write.side_effect = lambda data: len(data)
            return target

        for name, implementation in (
                ('lstat', lstat), ('mkdir', lambda p, mode: create(p, stat.S_IFDIR | mode)),
                ('rmdir', rmdir), ('unlink', files.pop)):
            self.enterContext(mock.patch.object(pathlib.Path, name, autospec=True, side_effect=implementation))
        for name, implementation in (('open', open_file), ('fdopen', fdopen),
                                     ('fchmod', lambda p, mode: setattr(files[p], 'st_mode', stat.S_IFREG | mode))):
            self.enterContext(mock.patch.object(driver.os, name, side_effect=implementation))
        return files

    def test_nat_fixtures_remove_created_files_and_keep_existing_directories_after_body_failure(self):
        files = self.nat_fixture_tree()
        before = dict(files)
        with self.assertRaisesRegex(RuntimeError, 'body failed'), self.harness.nat_policy_fixtures():
            for relative, mode in ((driver.NAT_FW4, 0o755), (driver.NAT_RULESET, 0o600),
                                   (driver.NAT_TEMPLATE, 0o600), (driver.NAT_OUTCOME, 0o600)):
                self.assertEqual(files[self.harness.root / relative].st_mode, stat.S_IFREG | mode)
            for relative in (driver.NAT_POLICY_FILE, driver.NAT_POLICY_CANDIDATE, driver.NAT_CHECKED,
                             driver.NAT_PREVIOUS, driver.NAT_RELOADED):
                files[self.harness.root / relative] = self.file_info()
            raise RuntimeError('body failed')
        self.assertEqual(files, before)
        self.run_process.assert_not_called()

    def test_nat_fixtures_refuse_preexisting_symlink_and_preserve_it(self):
        files = self.nat_fixture_tree()
        files[self.harness.root / driver.NAT_FW4] = self.file_info(mode=stat.S_IFLNK | 0o777)
        before = dict(files)
        with self.assertRaisesRegex(driver.Failure, 'already exists: sbin/fw4'), \
                self.harness.nat_policy_fixtures():
            self.fail('Entered NAT fixture body with a pre-existing executable path')
        driver.os.open.assert_not_called()
        self.assertEqual(files, before)

    def test_nat_fixtures_refuse_nonwrapper_root_and_running_watchdog_before_io(self):
        with mock.patch.object(self.harness, 'fixture_path') as fixture_path:
            for root, worker in ((driver.EXPECTED_ROOT.parent, None), (driver.EXPECTED_ROOT, mock.Mock())):
                with self.subTest(root=root, worker=worker):
                    self.harness.root, self.harness.watchdog = root, worker
                    with self.assertRaisesRegex(driver.Failure, 'fixed sandbox and a stopped watchdog'), \
                            self.harness.nat_policy_fixtures():
                        self.fail('Entered NAT fixture body outside the allowed state')
            fixture_path.assert_not_called()

    def test_non_linux_and_non_root_are_rejected_before_file_access(self):
        for platform, uid in (('win32', 0), ('linux', 1000)):
            with self.subTest(platform=platform, uid=uid), \
                    mock.patch.object(driver.sys, 'platform', platform), \
                    mock.patch.object(driver.os, 'geteuid', return_value=uid, create=True), \
                    mock.patch.object(pathlib.Path, 'exists') as exists:
                with self.assertRaises(driver.Failure):
                    driver.check_root(str(driver.EXPECTED_ROOT))
                exists.assert_not_called()
        self.run_process.assert_not_called()
        self.popen.assert_not_called()

    def test_only_exact_wrapper_root_is_accepted(self):
        with mock.patch.object(driver.sys, 'platform', 'linux'), \
                mock.patch.object(driver.os, 'geteuid', return_value=0, create=True), \
                mock.patch.object(pathlib.Path, 'exists', return_value=False), \
                mock.patch.object(pathlib.Path, 'is_file', return_value=False), \
                mock.patch.object(pathlib.Path, 'lstat') as lstat:
            for argument in ('/', 'build/cgi-sandbox', str(driver.EXPECTED_ROOT) + '-other'):
                with self.subTest(argument=argument), self.assertRaises(driver.Failure):
                    driver.check_root(argument)
            lstat.assert_not_called()

    def test_constructor_uses_verified_chroot_and_a_minimal_environment(self):
        root = mock.MagicMock()
        root.__str__.return_value = str(driver.EXPECTED_ROOT)
        with mock.patch.object(driver.shutil, 'which', return_value='/usr/sbin/chroot') as which, \
                mock.patch.object(pathlib.Path, 'resolve', return_value='/usr/sbin/chroot'), \
                mock.patch.object(driver, 'private_file') as private:
            harness = driver.Harness(root)
        self.assertEqual(harness.command, self.harness.command)
        self.assertEqual(harness.base_env, self.harness.base_env)
        which.assert_called_once_with('chroot', path='/usr/sbin:/usr/bin:/sbin:/bin')
        private.assert_called_once_with(pathlib.Path('/usr/sbin/chroot'))
        root.__truediv__.return_value.open.assert_called_once_with('x', encoding='utf-8')
        self.run_process.assert_not_called()

    def test_private_file_rejects_links_wrong_owner_and_writable_modes(self):
        path = mock.Mock(spec=pathlib.Path)
        valid = {'st_mode': stat.S_IFREG | 0o600, 'st_uid': 0, 'st_nlink': 1}
        path.lstat.return_value = types.SimpleNamespace(**valid)
        driver.private_file(path, 0o600)
        for change in ({'st_mode': stat.S_IFLNK | 0o600}, {'st_uid': 1000},
                       {'st_nlink': 2}, {'st_mode': stat.S_IFREG | 0o622},
                       {'st_mode': stat.S_IFREG | 0o644}):
            with self.subTest(change=change), self.assertRaises(driver.Failure):
                path.lstat.return_value = types.SimpleNamespace(**dict(valid, **change))
                driver.private_file(path, 0o600)

    def test_get_uses_chroot_without_inheriting_host_environment(self):
        self.respond()
        with mock.patch.dict(driver.os.environ, {'LD_PRELOAD': 'must-not-be-inherited',
                                                'HTTP_COOKIE': 'host-cookie'}):
            self.assertEqual(self.harness.cgi('status').data, {})
        arguments, options = self.run_process.call_args
        self.assertEqual(arguments, (self.harness.command,))
        self.assertEqual(options['cwd'], driver.EXPECTED_ROOT)
        self.assertEqual(options['input'], b'')
        self.assertEqual(options['timeout'], 15)
        self.assertTrue(options['close_fds'])
        self.assertFalse(options['check'])
        self.assertEqual(options['env']['QUERY_STRING'], 'action=status')
        self.assertEqual(options['env']['HTTPS'], 'on')
        self.assertNotIn('LD_PRELOAD', options['env'])
        self.assertNotIn('HTTP_COOKIE', options['env'])
        self.assertEqual(self.harness.count, 1)
        self.assertIn('GET status: 200 ok=True', self.harness.transcript.getvalue())

    def test_post_uses_new_lan_address_body_bytes_and_explicit_credentials(self):
        self.respond()
        self.harness.lan_ip = '192.168.8.2'
        session = driver.Session('R3G_SESSION=' + 'a' * 64, 'b' * 64)
        self.harness.cgi('system', method='POST', payload={'hostname': '测试'}, session=session)
        options = self.run_process.call_args.kwargs
        env = options['env']
        self.assertEqual(json.loads(options['input']), {'hostname': '测试'})
        self.assertEqual(env['CONTENT_LENGTH'], str(len(options['input'])))
        self.assertEqual(env['CONTENT_TYPE'], 'application/json')
        self.assertEqual(env['HTTP_X_R3G_REQUEST'], '1')
        self.assertEqual(env['HTTP_X_CSRF_TOKEN'], session.csrf)
        self.assertEqual(env['HTTP_COOKIE'], session.cookie)
        self.assertEqual(env['SERVER_ADDR'], '192.168.8.2')
        self.assertEqual(env['HTTP_HOST'], '192.168.8.2')
        self.assertEqual(env['HTTP_ORIGIN'], 'https://192.168.8.2')

    def test_current_direct_save_requires_applied_true_without_watchdog_gate(self):
        session = driver.Session('R3G_SESSION=' + 'a' * 64, 'b' * 64)
        self.assertIsNone(self.harness.watchdog)
        config = {name: name.encode() for name in driver.CONFIGS}
        empty = {relative: None for relative in driver.TRANSACTION_FILES}
        self.harness.snapshot = mock.Mock(side_effect=(config, config))
        self.harness.transaction_files = mock.Mock(return_value=empty)
        self.harness.calls = mock.Mock(side_effect=(
            [], list(driver.SAVE_CALLS['network'])))
        self.harness.cgi = mock.Mock(side_effect=(
            driver.Response(200, {}, {'ok': True, 'data': {'applied': True}}),
            driver.Response(200, {}, {'ok': True, 'data': {'pending': False}})))

        response = self.harness.save('network', session,
                                     {'wan': {'proto': 'dhcp'}}, changed=('network',))

        self.assertEqual(response.data, {'applied': True})
        self.harness.cgi.assert_has_calls([
            mock.call('network', method='POST', session=session,
                      payload={'wan': {'proto': 'dhcp'}}),
            mock.call('apply.status', session=session)])
        self.assertEqual(self.harness.transaction_files.call_count, 3)
        self.assertEqual(self.harness.calls.call_count, 2)

    def test_current_save_refuses_to_post_when_legacy_metadata_exists(self):
        session = driver.Session('R3G_SESSION=' + 'a' * 64, 'b' * 64)
        self.harness.transaction_files = mock.Mock(return_value={
            relative: (b'legacy' if relative.endswith('marker.json') else None)
            for relative in driver.TRANSACTION_FILES})
        self.harness.cgi = mock.Mock()

        with self.assertRaisesRegex(driver.Failure, 'legacy transaction files'):
            self.harness.save('network', session, {'wan': {'proto': 'dhcp'}})
        self.harness.cgi.assert_not_called()

    def test_current_save_rejects_pending_response_shape(self):
        session = driver.Session('R3G_SESSION=' + 'a' * 64, 'b' * 64)
        config = {name: name.encode() for name in driver.CONFIGS}
        self.harness.snapshot = mock.Mock(side_effect=(config, config))
        self.harness.transaction_files = mock.Mock(return_value={
            relative: None for relative in driver.TRANSACTION_FILES})
        self.harness.calls = mock.Mock(return_value=[])
        self.harness.cgi = mock.Mock(return_value=driver.Response(
            200, {}, {'ok': True, 'data': {'pending': True, 'token': 'legacy'}}))

        with self.assertRaisesRegex(driver.Failure, 'only applied:true'):
            self.harness.save('network', session, {'wan': {'proto': 'dhcp'}})
        self.harness.cgi.assert_called_once_with(
            'network', method='POST', session=session, payload={'wan': {'proto': 'dhcp'}})

    def test_explicit_fixture_restore_changes_only_config_files_without_services(self):
        before = {name: name.encode() for name in driver.CONFIGS}
        self.harness.watchdog = None
        self.harness.transaction_files = mock.Mock(return_value={
            relative: None for relative in driver.TRANSACTION_FILES})
        self.harness.calls = mock.Mock(return_value=['fixture calls'])
        self.harness.snapshot = mock.Mock(side_effect=(before, before))
        self.harness.rewrite_fixture = mock.Mock()

        self.harness.restore_configs(before)

        self.assertEqual(self.harness.rewrite_fixture.call_args_list, [
            mock.call(f'etc/config/{name}', before[name]) for name in driver.CONFIGS])
        self.assertEqual(self.harness.calls.call_count, 2)
        self.assertEqual(self.harness.transaction_files.call_count, 2)

    def test_negative_request_overrides_do_not_gain_default_csrf(self):
        self.respond()
        self.harness.cgi('system', method='POST', raw=b'{}', csrf=False,
                         session=driver.Session('fixture-cookie', 'fixture-csrf'),
                         overrides={'HTTP_ORIGIN': None, 'HTTP_HOST': 'untrusted.example'})
        env = self.run_process.call_args.kwargs['env']
        self.assertNotIn('HTTP_ORIGIN', env)
        self.assertNotIn('HTTP_X_CSRF_TOKEN', env)
        self.assertEqual(env['HTTP_HOST'], 'untrusted.example')

    def test_raw_and_payload_are_mutually_exclusive_before_any_process(self):
        with self.assertRaises(driver.Failure):
            self.harness.cgi('setup', method='POST', raw=b'{}', payload={})
        self.run_process.assert_not_called()

    def test_cgi_timeout_is_reported_once_without_retry(self):
        self.run_process.side_effect = subprocess.TimeoutExpired(self.harness.command, 15)
        with self.assertRaisesRegex(driver.Failure, 'timed out'):
            self.harness.cgi('system', method='POST', payload={'hostname': 'fixture'})
        self.run_process.assert_called_once()
        self.assertEqual(self.harness.count, 0)

    def test_cgi_enforces_a_single_bounded_timeout_override(self):
        self.respond()
        self.harness.cgi('network', method='POST', payload={'lan': {'ipaddr': '192.0.2.1'}},
                         timeout=2.75)
        self.assertEqual(self.run_process.call_args.kwargs['timeout'], 2.75)
        self.run_process.assert_called_once()
        for timeout in (0, -1, 15.01, True, '15'):
            with self.subTest(timeout=timeout), self.assertRaises(driver.Failure):
                self.harness.cgi('network', method='POST', payload={}, timeout=timeout)
        self.run_process.assert_called_once()

    def test_process_error_is_not_a_successful_cgi_response(self):
        self.respond(subprocess.CompletedProcess([], 2, b'', b'fixture error'))
        with self.assertRaisesRegex(driver.Failure, 'chroot exit 2'):
            self.harness.cgi('status')
        self.run_process.assert_called_once()

    def test_response_parser_rejects_malformed_or_inconsistent_output(self):
        valid = completed().stdout
        cases = {
            'separator': valid.replace(b'\r\n\r\n', b'\n\n'),
            'missing status': valid.replace(b'Status: 200 Fixture\r\n', b''),
            'duplicate status': b'Status: 200 Again\r\n' + valid,
            'malformed status': valid.replace(b'200 Fixture', b'200'),
            'malformed header': valid.replace(b'Cache-Control: no-store', b'not-a-header'),
            'wrong content type': valid.replace(b'application/json', b'text/html'),
            'cacheable': valid.replace(b'no-store', b'public'),
            'missing nosniff': valid.replace(b'X-Content-Type-Options: nosniff\r\n', b''),
            'duplicate security header': b'X-Frame-Options: DENY\r\n' + valid,
            'unexpected cors': b'Access-Control-Allow-Origin: *\r\n' + valid,
            'invalid json': valid.split(b'\r\n\r\n')[0] + b'\r\n\r\n{',
            'non-object envelope': completed([]).stdout,
            'non-boolean ok': completed({'ok': 1, 'data': {}}).stdout,
            'contradictory success': completed({'ok': False, 'data': {}}).stdout,
            'non-object data': completed({'ok': True, 'data': []}).stdout,
            'oversize': b'x' * (2 * 1024 * 1024),
        }
        for label, output in cases.items():
            with self.subTest(label=label), self.assertRaises(driver.Failure):
                self.respond(subprocess.CompletedProcess([], 0, output, b''))
                self.harness.cgi('status')

    def test_expected_http_error_requires_error_details(self):
        error = {'code': 'fixture_error', 'message': 'Fixture failure'}
        self.respond(completed({'ok': False, 'error': error}, status=403))
        self.assertEqual(self.harness.cgi('system', expected=403).status, 403)
        for detail in (None, {}, {'code': '', 'message': 'bad'}, {'code': 'bad', 'message': ''}):
            with self.subTest(detail=detail), self.assertRaises(driver.Failure):
                self.respond(completed({'ok': False, 'error': detail}, status=403))
                self.harness.cgi('system', expected=403)

    def test_session_parser_enforces_secure_host_only_cookie_and_separate_csrf(self):
        cookie = ('R3G_SESSION=' + 'a' * 64 +
                  '; Path=/; Max-Age=28800; Secure; HttpOnly; SameSite=Strict')
        data = {'authenticated': True, 'csrf': 'b' * 64, 'timeout': 900}
        response = driver.Response(200, {'set-cookie': [cookie]}, {'data': data})
        session = self.harness.session_from(response)
        self.assertEqual(session.cookie, 'R3G_SESSION=' + 'a' * 64)
        self.assertEqual(session.csrf, 'b' * 64)
        for invalid in (cookie.replace('; Secure', ''), cookie.replace('; HttpOnly', ''),
                        cookie.replace('SameSite=Strict', 'SameSite=Lax'),
                        cookie + '; Domain=router.lan', cookie.replace('Path=/', 'Path=/cgi-bin'),
                        cookie.replace('28800', '900')):
            with self.subTest(cookie=invalid), self.assertRaises(driver.Failure):
                self.harness.session_from(driver.Response(200, {'set-cookie': [invalid]}, {'data': data}))
        with self.assertRaises(driver.Failure):
            self.harness.session_from(driver.Response(200, {'set-cookie': [cookie]},
                                                     {'data': dict(data, csrf='a' * 64)}))

    def test_secret_guard_checks_nested_fields_and_values(self):
        self.harness.no_secrets({'radios': [{'interfaces': [{'key_set': True}]}]})
        for data in ({'x': [{'password': 'redacted'}]}, {'x': {'key': ''}},
                     {'shadow': None}, {'description': driver.PASSWORD}):
            with self.subTest(data=data), self.assertRaises(driver.Failure):
                self.harness.no_secrets(data)

    def test_uci_export_parser_preserves_named_sections_and_repeated_lists(self):
        raw = (
            b"config device 'br_lan'\n"
            b"\toption name 'br-lan'\n"
            b"\toption type 'bridge'\n"
            b"\tlist ports 'eth0.10'\n"
            b"config rule 'block_client'\n"
            b"\toption family 'ipv6'\n"
            b"\tlist src_mac '02:00:00:00:00:32'\n"
            b"\tlist src_mac '02:00:00:00:00:33'\n")
        sections = driver.parse_uci_export(raw)
        bridge = driver.uci_section(sections, 'device', 'br_lan')
        rule = driver.uci_section(sections, 'rule', 'block_client')
        self.assertEqual(bridge['options'], {'name': 'br-lan', 'type': 'bridge'})
        self.assertEqual(bridge['lists'], {'ports': ['eth0.10']})
        self.assertEqual(rule['options'], {'family': 'ipv6'})
        self.assertEqual(rule['lists'], {'src_mac': ['02:00:00:00:00:32', '02:00:00:00:00:33']})

    def test_uci_export_parser_rejects_bad_encoding_or_malformed_statements(self):
        for raw in (b'\xff', b"option name 'no-section'\n", b"config device 'x'\noption name\n",
                    b"config device 'x'\nthis is not UCI\n"):
            with self.subTest(raw=raw), self.assertRaises(driver.Failure):
                driver.parse_uci_export(raw)
        with self.assertRaisesRegex(driver.Failure, 'Expected one UCI'):
            driver.uci_section([], 'device', 'missing')

    def test_service_call_assertion_checks_exact_order_and_bounds(self):
        self.harness.calls = mock.Mock(return_value=[
            '/etc/init.d/network reload', '/etc/init.d/dnsmasq reload'])
        self.assertEqual(self.harness.assert_calls_since(1, ('/etc/init.d/dnsmasq reload',)),
                         ['/etc/init.d/dnsmasq reload'])
        with self.assertRaisesRegex(driver.Failure, 'Unexpected isolated service-call sequence'):
            self.harness.assert_calls_since(0, ('/etc/init.d/dnsmasq reload', '/etc/init.d/network reload'))
        with self.assertRaisesRegex(driver.Failure, 'exceeds the fixture log'):
            self.harness.assert_calls_since(3, ())

    def test_arp_fixture_rewrites_and_restores_only_the_same_chroot_file(self):
        fs = self.arp_fixture_file()
        with self.harness.arp_fixture(b'fixture arp table\n'):
            self.assertEqual(fs.state['data'], b'fixture arp table\n')
        self.assertEqual(fs.state['data'], b'original arp table\n')
        self.assertEqual(fs.open.call_count, 2)
        self.assertEqual(fs.fstat.call_count, 2)
        self.assertEqual(fs.fsync.call_count, 2)
        self.assertEqual(fs.fdopen.call_args_list,
                         [mock.call(71, 'wb'), mock.call(71, 'wb')])
        fs.read.assert_called_once_with(fs.path, 0o600)
        self.assertEqual(fs.private.call_args_list,
                         [mock.call(fs.path, 0o600), mock.call(fs.path, 0o600)])

    def test_arp_fixture_refuses_restore_over_replaced_path(self):
        fs = self.arp_fixture_file()
        replacement = self.file_info(inode=999)
        fs.lstat.return_value = replacement
        with self.assertRaisesRegex(driver.Failure, 'replaced synthetic ARP fixture'):
            with self.harness.arp_fixture(b'injected arp table\n'):
                self.assertEqual(fs.state['data'], b'injected arp table\n')
        # The original inode was replaced by the fake adversarial fixture; the
        # driver must fail closed rather than overwrite that replacement.
        self.assertEqual(fs.state['data'], b'injected arp table\n')
        self.assertEqual(fs.fstat.call_count, 1)

    def test_recovery_also_uses_chroot_without_cookie_or_request_environment(self):
        self.respond()
        self.harness.recover()
        self.run_process.assert_called_once_with(
            self.harness.command + ['--recover'], input=b'', stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=self.harness.base_env, cwd=self.harness.root,
            close_fds=True, timeout=15, check=False)
        self.harness.watchdog = mock.Mock()
        with self.assertRaises(driver.Failure):
            self.harness.recover()
        self.run_process.assert_called_once()

    def test_watchdog_start_and_stop_are_chrooted_and_close_the_log(self):
        process, log = mock.Mock(pid=4321), mock.Mock()
        process.poll.return_value = None
        process.wait.return_value = 0
        self.popen.side_effect = None
        self.popen.return_value = process
        heartbeat = driver.Heartbeat(4321, 'a' * 64, 3, 123000)
        with mock.patch.object(pathlib.Path, 'open', return_value=log), \
                mock.patch.object(self.harness, 'wait_heartbeat', return_value=heartbeat) as wait_heartbeat:
            self.assertEqual(self.harness.start_watchdog(), heartbeat)
        self.popen.assert_called_once_with(
            self.harness.command + ['--watchdog'], stdin=subprocess.DEVNULL,
            stdout=log, stderr=subprocess.STDOUT, env=self.harness.base_env,
            cwd=self.harness.root, close_fds=True, start_new_session=True)
        wait_heartbeat.assert_called_once_with()
        self.harness.stop_watchdog()
        process.terminate.assert_called_once()
        process.wait.assert_called_once_with(timeout=5)
        log.close.assert_called_once()
        self.assertIsNone(self.harness.watchdog)
        self.assertIsNone(self.harness.watchdog_log)
        self.assertIsNone(self.harness.watchdog_identity)

    def test_watchdog_restarts_use_separate_logs_without_cgi_requests(self):
        process = mock.Mock(pid=4321)
        process.poll.return_value = None
        process.wait.return_value = 0
        self.popen.side_effect = None
        self.popen.return_value = process
        first_log, second_log = mock.Mock(), mock.Mock()
        with mock.patch.object(pathlib.Path, 'open', autospec=True,
                               side_effect=[first_log, second_log]) as open_log:
            for _ in range(2):
                self.harness.start_watchdog(wait_ready=False)
                self.harness.stop_watchdog()
        self.assertEqual(open_log.call_args_list, [
            mock.call(self.harness.root / '.watchdog-1.log', 'xb'),
            mock.call(self.harness.root / '.watchdog-2.log', 'xb'),
        ])
        self.assertEqual(self.harness.count, 0)
        first_log.close.assert_called_once()
        second_log.close.assert_called_once()

    def test_watchdog_timeout_kills_only_its_process_group_and_fails(self):
        process, log = mock.Mock(), mock.Mock()
        process.pid = 4321
        process.poll.return_value = None
        process.wait.side_effect = [subprocess.TimeoutExpired('fixture-watchdog', 5), 0]
        self.harness.watchdog, self.harness.watchdog_log = process, log
        self.killpg.side_effect = None
        with mock.patch.object(driver.signal, 'SIGKILL', 9, create=True), \
                self.assertRaisesRegex(driver.Failure, 'process group was killed'):
            self.harness.stop_watchdog()
        self.killpg.assert_called_once_with(4321, 9)
        log.close.assert_called_once()
        self.assertIsNone(self.harness.watchdog)

    def test_watchdog_launch_failure_closes_log_without_retry(self):
        log = mock.Mock()
        self.popen.side_effect = OSError('fixture process could not start')
        with mock.patch.object(pathlib.Path, 'open', return_value=log), self.assertRaises(OSError):
            self.harness.start_watchdog()
        self.popen.assert_called_once()
        log.close.assert_called_once()
        self.assertIsNone(self.harness.watchdog)
        self.assertIsNone(self.harness.watchdog_log)

    def test_watchdog_recovery_launch_does_not_claim_idle_readiness(self):
        process, log = mock.Mock(pid=4321), mock.Mock()
        self.popen.side_effect = None
        self.popen.return_value = process
        with mock.patch.object(pathlib.Path, 'open', return_value=log), \
                mock.patch.object(self.harness, 'wait_heartbeat') as ready:
            self.assertIsNone(self.harness.start_watchdog(wait_ready=False))
        ready.assert_not_called()
        self.assertIsNone(self.harness.watchdog_identity)
        self.assertIs(self.harness.watchdog, process)
        self.popen.assert_called_once()
        log.close.assert_not_called()

    def test_watchdog_start_validates_mode_and_stale_identity_before_launch(self):
        for value in (None, 0, 1, 'false'):
            with self.subTest(wait_ready=value), self.assertRaises(driver.Failure):
                self.harness.start_watchdog(wait_ready=value)
        self.harness.watchdog_identity = (4321, 'a' * 64)
        with self.assertRaises(driver.Failure):
            self.harness.start_watchdog()
        self.popen.assert_not_called()

    def test_watchdog_readiness_failure_stops_child_and_closes_log_once(self):
        process, log = mock.Mock(pid=4321), mock.Mock()
        process.poll.return_value = None
        process.wait.return_value = 0
        self.popen.side_effect = None
        self.popen.return_value = process
        with mock.patch.object(pathlib.Path, 'open', return_value=log), \
                mock.patch.object(self.harness, 'wait_heartbeat', side_effect=driver.Failure('fixture not ready')), \
                self.assertRaisesRegex(driver.Failure, 'fixture not ready'):
            self.harness.start_watchdog()
        self.popen.assert_called_once()
        process.terminate.assert_called_once()
        process.wait.assert_called_once_with(timeout=5)
        log.close.assert_called_once()
        self.assertIsNone(self.harness.watchdog)
        self.assertIsNone(self.harness.watchdog_log)
        self.assertIsNone(self.harness.watchdog_identity)

    def test_stopping_a_paused_watchdog_resumes_it_for_clean_termination(self):
        state = self.paused_worker()
        log = self.harness.watchdog_log = mock.Mock()
        self.harness.watchdog_paused = True
        state.process.wait.return_value = 0
        self.harness.stop_watchdog()
        state.process.terminate.assert_called_once()
        state.process.send_signal.assert_called_once_with(driver.signal.SIGCONT)
        log.close.assert_called_once()
        self.assertFalse(self.harness.watchdog_paused)

    def test_paused_idle_watchdog_releases_barrier_before_body_and_awaits_resume(self):
        state = self.paused_worker()
        with self.harness.paused_watchdog() as stopped:
            self.assertEqual(stopped, state.heartbeat)
            self.assertTrue(self.harness.watchdog_paused)
            state.lock.return_value.__exit__.assert_called_once()
            state.process.send_signal.assert_called_once_with(driver.signal.SIGSTOP)
            state.waitid.assert_called_once_with(driver.os.P_PID, 4321, driver.os.WSTOPPED | driver.os.WNOHANG)
            state.ready.assert_not_called()
        self.assertEqual(state.process.send_signal.call_args_list,
                         [mock.call(driver.signal.SIGSTOP), mock.call(driver.signal.SIGCONT)])
        state.ready.assert_called_once_with(after=state.heartbeat)
        self.assertFalse(self.harness.watchdog_paused)

    def test_paused_legacy_watchdog_allows_old_heartbeat_and_skips_idle_wait(self):
        state = self.paused_worker(legacy_transaction=True,
                                   heartbeat=driver.Heartbeat(4321, 'a' * 64, 3, 1000))
        with self.harness.paused_watchdog():
            pass
        state.ready.assert_not_called()
        self.assertFalse(self.harness.watchdog_paused)

    def test_paused_watchdog_rechecks_legacy_state_on_resume(self):
        state = self.paused_worker()
        state.transaction.side_effect = [False, True]
        with self.harness.paused_watchdog():
            pass
        state.ready.assert_not_called()
        self.assertEqual(state.transaction.call_count, 2)

    def test_paused_watchdog_awaits_ready_if_body_retires_legacy_state(self):
        state = self.paused_worker(legacy_transaction=True)
        state.transaction.side_effect = [True, False]
        with self.harness.paused_watchdog():
            pass
        state.ready.assert_called_once_with(after=state.heartbeat)

    def test_paused_watchdog_body_failure_still_resumes_without_legacy_wait(self):
        state = self.paused_worker(legacy_transaction=True)
        with self.assertRaisesRegex(driver.Failure, 'body failure'):
            with self.harness.paused_watchdog():
                raise driver.Failure('body failure')
        state.process.send_signal.assert_called_with(driver.signal.SIGCONT)
        state.ready.assert_not_called()
        self.assertFalse(self.harness.watchdog_paused)

    def test_pause_refuses_unknown_instance_or_stale_idle_without_signalling(self):
        state = self.paused_worker()
        for current in (driver.Heartbeat(4322, 'a' * 64, 3, 123000),
                        driver.Heartbeat(4321, 'b' * 64, 3, 123000),
                        driver.Heartbeat(4321, 'a' * 64, 3, 1000)):
            with self.subTest(heartbeat=current), self.assertRaises(driver.Failure):
                state.read.return_value = current
                with self.harness.paused_watchdog():
                    self.fail('Invalid pause yielded')
        state.process.send_signal.assert_not_called()
        state.ready.assert_not_called()

    def test_pause_barrier_failure_never_signals_or_claims_resume(self):
        state = self.paused_worker()
        state.lock.return_value.__enter__.side_effect = driver.Failure('lock failed')
        with self.assertRaisesRegex(driver.Failure, 'lock failed'):
            with self.harness.paused_watchdog():
                self.fail('Failed barrier yielded')
        state.process.send_signal.assert_not_called()
        state.ready.assert_not_called()

    def test_pause_stop_event_timeout_resumes_child_without_waiting_on_unverified_state(self):
        state = self.paused_worker()
        state.waitid.return_value = None
        state.clock.side_effect = [124.0, 124.0, 124.0, 127.0]
        with self.assertRaisesRegex(driver.Failure, 'did not stop within 2s'):
            with self.harness.paused_watchdog():
                self.fail('Unstopped child yielded')
        state.process.send_signal.assert_called_with(driver.signal.SIGCONT)
        state.ready.assert_not_called()
        self.assertFalse(self.harness.watchdog_paused)

    def test_pause_rejects_wrong_stop_event_and_still_resumes(self):
        state = self.paused_worker()
        state.waitid.return_value = types.SimpleNamespace(si_pid=9999, si_code=driver.os.CLD_STOPPED,
                                                         si_status=driver.signal.SIGSTOP)
        with self.assertRaisesRegex(driver.Failure, 'Unexpected watchdog stop event'):
            with self.harness.paused_watchdog():
                self.fail('Wrong stop event yielded')
        state.process.send_signal.assert_called_with(driver.signal.SIGCONT)
        state.ready.assert_not_called()

    def test_pause_detects_publication_despite_stop_and_resumes(self):
        state = self.paused_worker(legacy_transaction=True)
        advanced = driver.Heartbeat(4321, 'a' * 64, 4, 124000)
        state.read.side_effect = [state.heartbeat, state.heartbeat, advanced]
        with self.assertRaisesRegex(driver.Failure, 'unexpectedly published'):
            with self.harness.paused_watchdog():
                pass
        state.process.send_signal.assert_called_with(driver.signal.SIGCONT)
        self.assertFalse(self.harness.watchdog_paused)

    def test_resume_signal_failure_preserves_paused_flag_for_final_cleanup(self):
        state = self.paused_worker(legacy_transaction=True)
        state.process.send_signal.side_effect = [None, OSError('cannot resume')]
        with self.assertRaisesRegex(OSError, 'cannot resume'):
            with self.harness.paused_watchdog():
                pass
        self.assertTrue(self.harness.watchdog_paused)
        state.ready.assert_not_called()

    def test_paused_child_exit_does_not_signal_reused_pid_or_wait_for_idle(self):
        state = self.paused_worker(legacy_transaction=True)
        with self.assertRaisesRegex(driver.Failure, 'Stopped watchdog exited'):
            with self.harness.paused_watchdog():
                state.process.poll.return_value = 1
        state.process.send_signal.assert_called_once_with(driver.signal.SIGSTOP)
        state.ready.assert_not_called()
        self.assertFalse(self.harness.watchdog_paused)

    def test_transaction_presence_uses_lstat_and_propagates_nonabsence_errors(self):
        with mock.patch.object(pathlib.Path, 'lstat', side_effect=FileNotFoundError) as lstat:
            self.assertFalse(self.harness.transaction_present())
            self.assertEqual(lstat.call_count, 2)
        with mock.patch.object(pathlib.Path, 'lstat', side_effect=[FileNotFoundError, self.file_info(mode=stat.S_IFLNK)]):
            self.assertTrue(self.harness.transaction_present())
        with mock.patch.object(pathlib.Path, 'lstat', side_effect=PermissionError), self.assertRaises(PermissionError):
            self.harness.transaction_present()

    def test_configuration_pause_barrier_uses_only_global_flock_and_closes_it(self):
        fcntl = types.SimpleNamespace(flock=mock.Mock(), LOCK_EX=2, LOCK_NB=4, LOCK_UN=8)
        info = self.file_info()
        with mock.patch.dict(driver.sys.modules, {'fcntl': fcntl}), \
                mock.patch.object(driver, 'private_file', return_value=info) as private, \
                mock.patch.object(driver.os, 'open', return_value=71) as open_file, \
                mock.patch.object(driver.os, 'fstat', return_value=info), \
                mock.patch.object(driver.os, 'close') as close, \
                mock.patch.object(driver.time, 'monotonic', return_value=124.0):
            with self.harness.configuration_lock():
                fcntl.flock.assert_called_once_with(71, 6)
                close.assert_not_called()
        path = self.harness.root / driver.CONFIG_LOCK
        private.assert_called_once_with(path, 0o600)
        open_file.assert_called_once_with(path, driver.os.O_RDWR | driver.os.O_NOFOLLOW |
                                         driver.os.O_CLOEXEC | driver.os.O_NONBLOCK)
        self.assertEqual(fcntl.flock.call_args_list, [mock.call(71, 6), mock.call(71, 8)])
        close.assert_called_once_with(71)

    def test_configuration_pause_barrier_timeout_or_inode_change_cannot_leak_fd(self):
        info = self.file_info()
        for replaced in (False, True):
            fcntl = types.SimpleNamespace(flock=mock.Mock(side_effect=BlockingIOError), LOCK_EX=2, LOCK_NB=4, LOCK_UN=8)
            with self.subTest(replaced=replaced), mock.patch.dict(driver.sys.modules, {'fcntl': fcntl}), \
                    mock.patch.object(driver, 'private_file', return_value=info), \
                    mock.patch.object(driver.os, 'open', return_value=71), \
                    mock.patch.object(driver.os, 'fstat', return_value=self.file_info(inode=2) if replaced else info), \
                    mock.patch.object(driver.os, 'close') as close, \
                    mock.patch.object(driver.time, 'monotonic', side_effect=[124.0, 130.0]), \
                    self.assertRaises(driver.Failure):
                with self.harness.configuration_lock():
                    self.fail('Invalid barrier yielded')
            close.assert_called_once_with(71)
            if replaced:
                fcntl.flock.assert_not_called()
            else:
                fcntl.flock.assert_called_once_with(71, 6)

    def test_configuration_pause_barrier_closes_fd_even_if_unlock_fails(self):
        fcntl = types.SimpleNamespace(flock=mock.Mock(side_effect=[None, OSError('unlock failed')]),
                                     LOCK_EX=2, LOCK_NB=4, LOCK_UN=8)
        info = self.file_info()
        with mock.patch.dict(driver.sys.modules, {'fcntl': fcntl}), \
                mock.patch.object(driver, 'private_file', return_value=info), \
                mock.patch.object(driver.os, 'open', return_value=71), \
                mock.patch.object(driver.os, 'fstat', return_value=info), \
                mock.patch.object(driver.os, 'close') as close, \
                mock.patch.object(driver.time, 'monotonic', return_value=124.0), \
                self.assertRaisesRegex(OSError, 'unlock failed'):
            with self.harness.configuration_lock():
                pass
        close.assert_called_once_with(71)

    def test_legacy_wait_pending_observes_synthetic_backend_state_without_guessed_sleep(self):
        # This helper is retained only for explicitly seeded legacy recovery
        # fixtures; current direct saves never call it.
        self.harness.watchdog = mock.Mock()
        self.harness.watchdog.poll.return_value = None
        for active, data in ((True, {'pending': True, 'activated': True, 'phase': 'active'}),
                             (False, {'pending': False})):
            with self.subTest(active=active), \
                    mock.patch.object(self.harness, 'cgi', return_value=driver.Response(200, {}, {'data': data})), \
                    mock.patch.object(driver.time, 'monotonic', return_value=0), \
                    mock.patch.object(driver.time, 'sleep') as sleep:
                self.assertEqual(self.harness.wait_pending(None, active=active), data)
                sleep.assert_not_called()

    def test_legacy_wait_pending_has_a_bounded_failure(self):
        # A synthetic stale transaction must still have a bounded cleanup wait.
        self.harness.watchdog = mock.Mock()
        self.harness.watchdog.poll.return_value = None
        with mock.patch.object(self.harness, 'cgi', return_value=driver.Response(200, {}, {'data': {'pending': True}})), \
                mock.patch.object(driver.time, 'monotonic', side_effect=[0, 0, 13]), \
                mock.patch.object(driver.time, 'sleep') as sleep, \
                self.assertRaisesRegex(driver.Failure, 'within 12s'):
            self.harness.wait_pending(None, active=True)
        sleep.assert_called_once_with(0.15)

    def test_heartbeat_parser_accepts_only_versioned_integer_identity_and_sequence(self):
        instance = 'a' * 64
        document = {'version': 1, 'pid': 4321, 'instance': instance,
                    'sequence': 7, 'updated_ms': 123000}
        heartbeat = driver.parse_heartbeat(json.dumps(document).encode())
        self.assertEqual(heartbeat, driver.Heartbeat(4321, instance, 7, 123000))
        self.assertTrue(heartbeat.fresh(123.0))
        self.assertFalse(heartbeat.fresh(126.001))
        malformed = (
            b'[]',
            json.dumps(dict(document, version=2)).encode(),
            json.dumps(dict(document, pid=True)).encode(),
            json.dumps(dict(document, sequence=0)).encode(),
            json.dumps(dict(document, updated_ms=-1)).encode(),
            json.dumps(dict(document, instance='A' * 64)).encode(),
            json.dumps(document).replace('"version": 1', '"version": 1, "version": 1').encode(),
            b'x' * (driver.WATCHDOG_MAX_BYTES + 1),
        )
        for raw in malformed:
            with self.subTest(raw=raw[:80]), self.assertRaises(driver.Failure):
                driver.parse_heartbeat(raw)

    def test_heartbeat_adapter_enforces_exact_keys_strict_types_and_integer_bounds(self):
        document = {'version': 1, 'pid': 4321, 'instance': 'a' * 64, 'sequence': 7, 'updated_ms': 123000}
        for field in document:
            missing = {key: value for key, value in document.items() if key != field}
            with self.subTest(missing=field), self.assertRaises(driver.Failure):
                driver.parse_heartbeat(json.dumps(missing).encode())
        bad_values = {
            'version': (True, 1.0, '1', None, 0, 2),
            'pid': (True, 4321.0, '4321', None, -1, 0, 1, 2 ** 31),
            'sequence': (True, 7.0, '7', None, -1, 0, 2 ** 63),
            'updated_ms': (True, 123000.0, '123000', None, -1, 0, 2 ** 63),
            'instance': (None, 123, True, 'a' * 63, 'a' * 65, 'A' * 64, 'g' * 64, 'a' * 63 + '\0'),
        }
        for field, values in bad_values.items():
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaises(driver.Failure):
                    driver.parse_heartbeat(json.dumps(dict(document, **{field: value})).encode())
        with self.assertRaises(driver.Failure):
            driver.parse_heartbeat(json.dumps(dict(document, extra=True)).encode())
        for pid in (2, 2 ** 31 - 1):
            limit = dict(document, pid=pid, sequence=2 ** 63 - 1, updated_ms=2 ** 63 - 1)
            self.assertEqual(driver.parse_heartbeat(json.dumps(limit).encode()).sequence, 2 ** 63 - 1)

    def test_heartbeat_adapter_enforces_utf8_json_grammar_and_1023_byte_limit(self):
        raw = b'{"version":1,"pid":4321,"instance":"' + b'a' * 64 + b'","sequence":7,"updated_ms":123000}'
        self.assertEqual(driver.WATCHDOG_MAX_BYTES, 1023)
        self.assertEqual(driver.parse_heartbeat(raw.ljust(1023, b' ')).pid, 4321)
        malformed = (b'', raw.ljust(1024, b' '), raw + b'\x00', raw + b' trailing',
                     raw.replace(b'4321', b'04321'), raw.replace(b'4321', b'NaN'),
                     raw.replace(b'4321', b'Infinity'), raw.replace(b'4321', b'+4321'),
                     raw.replace(b'"version":1', b'"version":1,"vers\\u0069on":1'),
                     raw.replace(b'"version"', b'"vers\xffion"'), b'\xef\xbb\xbf' + raw,
                     raw.decode().encode('utf-16'), raw.decode().encode('utf-32'))
        for invalid in malformed:
            with self.subTest(raw=invalid[:90]), self.assertRaises(driver.Failure):
                driver.parse_heartbeat(invalid)
        for invalid in ('{}', None, bytearray(raw)):
            with self.subTest(nonbytes=invalid), self.assertRaises(driver.Failure):
                driver.parse_heartbeat(invalid)

    def test_heartbeat_freshness_includes_three_seconds_but_never_future_or_zero_time(self):
        heartbeat = driver.Heartbeat(4321, 'a' * 64, 1, 123000)
        for now in (123.0, 126.0):
            self.assertTrue(heartbeat.fresh(now))
        for now in (0, 122.999, 126.001):
            self.assertFalse(heartbeat.fresh(now))
        self.assertFalse(driver.Heartbeat(4321, 'a' * 64, 1, 0).fresh(0))

    def test_heartbeat_reader_is_nonblocking_bounded_and_checks_open_file_metadata(self):
        raw = b'{"version":1,"pid":4321,"instance":"' + b'a' * 64 + b'","sequence":7,"updated_ms":123000}'
        source = mock.MagicMock()
        source.__enter__.return_value = source
        source.fileno.return_value = 71
        source.read.return_value = raw
        with mock.patch.object(driver, 'private_file') as private, \
                mock.patch.object(driver.os, 'open', return_value=71) as open_file, \
                mock.patch.object(driver.os, 'fdopen', return_value=source), \
                mock.patch.object(driver.os, 'fstat', return_value=self.file_info(size=len(raw))):
            self.assertEqual(self.harness.heartbeat().pid, 4321)
        private.assert_called_once_with(self.harness.root / driver.WATCHDOG_HEARTBEAT, 0o600)
        open_file.assert_called_once_with(self.harness.root / driver.WATCHDOG_HEARTBEAT,
                                         driver.os.O_RDONLY | driver.os.O_NOFOLLOW |
                                         driver.os.O_CLOEXEC | driver.os.O_NONBLOCK)
        source.read.assert_called_once_with(1024)
        source.__exit__.assert_called_once()

    def test_heartbeat_reader_rejects_post_open_fifo_owner_links_mode_or_size_before_read(self):
        invalid = (self.file_info(mode=stat.S_IFIFO | 0o600), self.file_info(uid=1000),
                   self.file_info(links=2), self.file_info(mode=stat.S_IFREG | 0o644),
                   self.file_info(mode=stat.S_IFREG | 0o4600), self.file_info(size=0),
                   self.file_info(size=-1), self.file_info(size=1024))
        for info in invalid:
            source = mock.MagicMock()
            source.__enter__.return_value = source
            with self.subTest(info=info), mock.patch.object(driver, 'private_file'), \
                    mock.patch.object(driver.os, 'open', return_value=71), \
                    mock.patch.object(driver.os, 'fdopen', return_value=source), \
                    mock.patch.object(driver.os, 'fstat', return_value=info), self.assertRaises(driver.Failure):
                self.harness.heartbeat()
            source.read.assert_not_called()
            source.__exit__.assert_called_once()

    def test_heartbeat_reader_rechecks_actual_read_size_even_if_stat_size_was_smaller(self):
        source = mock.MagicMock()
        source.__enter__.return_value = source
        source.read.return_value = b' ' * 1024
        with mock.patch.object(driver, 'private_file'), \
                mock.patch.object(driver.os, 'open', return_value=71), \
                mock.patch.object(driver.os, 'fdopen', return_value=source), \
                mock.patch.object(driver.os, 'fstat', return_value=self.file_info(size=180)), \
                self.assertRaises(driver.Failure):
            self.harness.heartbeat()
        source.read.assert_called_once_with(1024)

    def test_heartbeat_reader_rejects_unsafe_named_file_before_opening(self):
        for mode in (stat.S_IFIFO | 0o600, stat.S_IFLNK | 0o600, stat.S_IFREG | 0o622):
            with self.subTest(mode=mode), \
                    mock.patch.object(pathlib.Path, 'lstat', return_value=self.file_info(mode=mode)), \
                    mock.patch.object(driver.os, 'open') as open_file, self.assertRaises(driver.Failure):
                self.harness.heartbeat()
            open_file.assert_not_called()

    def test_wait_heartbeat_requires_same_pid_instance_freshness_and_sequence_progress(self):
        self.harness.watchdog = mock.Mock(pid=4321)
        self.harness.watchdog.poll.return_value = None
        initial = driver.Heartbeat(4321, 'b' * 64, 10, 123000)
        advanced = driver.Heartbeat(4321, 'b' * 64, 11, 124000)
        self.harness.heartbeat = mock.Mock(side_effect=(initial, advanced))
        with mock.patch.object(driver.time, 'monotonic', return_value=124.0), \
                mock.patch.object(driver.time, 'sleep') as sleep:
            observed = self.harness.wait_heartbeat()
        self.assertEqual(observed, advanced)
        self.assertEqual(self.harness.watchdog_identity, advanced.identity)
        self.assertEqual(self.harness.heartbeat.call_count, 2)
        sleep.assert_called_once_with(0.05)

    def test_heartbeat_wait_rejects_identity_change_and_nonadvancing_sequence(self):
        self.harness.watchdog = mock.Mock(pid=4321)
        self.harness.watchdog.poll.return_value = None
        baseline = driver.Heartbeat(4321, 'c' * 64, 4, 123000)
        cases = (driver.Heartbeat(4321, 'd' * 64, 5, 124000),
                 driver.Heartbeat(4321, 'c' * 64, 4, 124000))
        for current in cases:
            with self.subTest(current=current), \
                    mock.patch.object(self.harness, 'heartbeat', side_effect=(baseline, current, current)), \
                    mock.patch.object(driver.time, 'monotonic', side_effect=(
                        124.0, 124.0, 124.0, 124.0, 124.0, 124.0, 124.0, 130.0)), \
                    mock.patch.object(driver.time, 'sleep'), \
                    self.assertRaises(driver.Failure):
                self.harness.watchdog_identity = None
                self.harness.wait_heartbeat()

    def test_heartbeat_wait_allows_only_initial_missing_file_then_requires_stable_identity(self):
        self.harness.watchdog = mock.Mock(pid=4321)
        self.harness.watchdog.poll.return_value = None
        initial = driver.Heartbeat(4321, 'a' * 64, 10, 123000)
        advanced = driver.Heartbeat(4321, 'a' * 64, 11, 124000)
        with mock.patch.object(self.harness, 'heartbeat', side_effect=[FileNotFoundError, initial, advanced]) as read, \
                mock.patch.object(driver.time, 'monotonic', return_value=124.0), \
                mock.patch.object(driver.time, 'sleep'):
            self.assertEqual(self.harness.wait_heartbeat(), advanced)
        self.assertEqual(read.call_count, 3)
        with mock.patch.object(self.harness, 'heartbeat', side_effect=[initial, FileNotFoundError]) as read, \
                mock.patch.object(driver.time, 'monotonic', return_value=124.0), \
                mock.patch.object(driver.time, 'sleep'), \
                self.assertRaisesRegex(driver.Failure, 'disappeared'):
            self.harness.wait_heartbeat()
        self.assertEqual(read.call_count, 2)

    def test_heartbeat_wait_rejects_malformed_file_once_without_read_retry(self):
        self.harness.watchdog = mock.Mock(pid=4321)
        self.harness.watchdog.poll.return_value = None
        with mock.patch.object(self.harness, 'heartbeat', side_effect=driver.Failure('malformed fixture')) as read, \
                mock.patch.object(driver.time, 'monotonic', return_value=124.0), \
                mock.patch.object(driver.time, 'sleep') as sleep, \
                self.assertRaisesRegex(driver.Failure, 'malformed fixture'):
            self.harness.wait_heartbeat()
        read.assert_called_once()
        sleep.assert_not_called()

    def test_heartbeat_wait_requires_owned_pid_unexpired_time_and_both_fields_to_advance(self):
        self.harness.watchdog = mock.Mock(pid=4321)
        self.harness.watchdog.poll.return_value = None
        baseline = driver.Heartbeat(4321, 'a' * 64, 10, 123000)
        cases = {
            'wrong PID': driver.Heartbeat(4322, 'a' * 64, 11, 124000),
            'wrong instance': driver.Heartbeat(4321, 'b' * 64, 11, 124000),
            'sequence regression': driver.Heartbeat(4321, 'a' * 64, 9, 124000),
            'time regression': driver.Heartbeat(4321, 'a' * 64, 11, 122999),
            'only time advances': driver.Heartbeat(4321, 'a' * 64, 10, 124000),
            'only sequence advances': driver.Heartbeat(4321, 'a' * 64, 11, 123000),
            'stale': driver.Heartbeat(4321, 'a' * 64, 11, 1000),
            'future': driver.Heartbeat(4321, 'a' * 64, 11, 125000),
        }
        for label, current in cases.items():
            with self.subTest(label=label), mock.patch.object(self.harness, 'heartbeat', return_value=current), \
                    mock.patch.object(driver.time, 'monotonic', side_effect=[124.0, 124.0, 124.0, 131.0]), \
                    mock.patch.object(driver.time, 'sleep'), self.assertRaises(driver.Failure):
                self.harness.watchdog_identity = baseline.identity
                self.harness.wait_heartbeat(after=baseline)

    def test_heartbeat_wait_refuses_unverified_resume_baseline_before_reading(self):
        self.harness.watchdog = mock.Mock(pid=4321)
        self.harness.watchdog_identity = (4321, 'a' * 64)
        for baseline in (driver.Heartbeat(4322, 'a' * 64, 3, 123000),
                         driver.Heartbeat(4321, 'b' * 64, 3, 123000)):
            with self.subTest(baseline=baseline), mock.patch.object(self.harness, 'heartbeat') as read, \
                    self.assertRaisesRegex(driver.Failure, 'baseline'):
                self.harness.wait_heartbeat(after=baseline)
            read.assert_not_called()

    def test_heartbeat_fault_fixture_restores_original_and_preserves_lease_inode(self):
        fs = self.heartbeat_files()
        lease = fs.files[fs.lease]
        with self.harness.heartbeat_fixture(b'{') as publish:
            self.assertIs(fs.files[fs.saved], fs.original)
            self.assertEqual(fs.files[fs.path].data, b'{')
            publish(b'{"replacement":true}')
            self.assertEqual(fs.files[fs.path].data, b'{"replacement":true}')
            self.assertIs(fs.files[fs.lease], lease)
        self.assertIs(fs.files[fs.path], fs.original)
        self.assertIs(fs.files[fs.lease], lease)
        self.assertNotIn(fs.saved, fs.files)
        self.assertNotIn(fs.temp, fs.files)
        self.assertFalse(fs.descriptors)
        self.assertEqual(fs.rename.call_count, 2)
        self.assertEqual(fs.replace.call_count, 2)
        self.assertEqual(fs.open.call_count, 2)

    def test_heartbeat_fifo_fixture_has_no_open_writer_and_is_removed_on_body_failure(self):
        fs = self.heartbeat_files()
        with self.assertRaisesRegex(driver.Failure, 'body failure'):
            with self.harness.heartbeat_fixture(fifo=True):
                self.assertTrue(stat.S_ISFIFO(fs.files[fs.path].info.st_mode))
                raise driver.Failure('body failure')
        fs.mkfifo.assert_called_once_with(fs.path, 0o600)
        fs.open.assert_not_called()
        fs.replace.assert_not_called()
        self.assertIs(fs.files[fs.path], fs.original)

    def test_unsafe_mode_fixture_is_explicit_and_restores_private_original(self):
        fs = self.heartbeat_files()
        for mode in (0o644, 0o622):
            with self.subTest(mode=mode), self.harness.heartbeat_fixture(b'bad-mode', mode=mode):
                self.assertEqual(stat.S_IMODE(fs.files[fs.path].info.st_mode), mode)
            self.assertIs(fs.files[fs.path], fs.original)
            self.assertEqual(stat.S_IMODE(fs.files[fs.path].info.st_mode), 0o600)

    def test_heartbeat_fixture_write_failure_closes_temp_and_restores_original_without_retry(self):
        fs = self.heartbeat_files()
        fs.fchmod.side_effect = OSError('fixture mode failure')
        with self.assertRaisesRegex(OSError, 'fixture mode failure'):
            with self.harness.heartbeat_fixture(b'{'):
                self.fail('Failed publication yielded')
        fs.open.assert_called_once()
        self.assertFalse(fs.descriptors)
        self.assertNotIn(fs.temp, fs.files)
        self.assertNotIn(fs.saved, fs.files)
        self.assertIs(fs.files[fs.path], fs.original)

    def test_heartbeat_fixture_never_overwrites_unexpected_replacement_during_cleanup(self):
        fs = self.heartbeat_files()
        with self.assertRaisesRegex(driver.Failure, 'unexpected heartbeat fixture replacement'):
            with self.harness.heartbeat_fixture(b'{'):
                fs.files[fs.path] = types.SimpleNamespace(info=self.file_info(inode=999), data=b'user-work')
        self.assertEqual(fs.files[fs.path].data, b'user-work')
        self.assertIs(fs.files[fs.saved], fs.original)
        fs.unlink.assert_not_called()

    def test_heartbeat_fixture_requires_paused_verified_idle_worker_and_unused_backup(self):
        fs = self.heartbeat_files()
        self.harness.watchdog_paused = False
        with self.assertRaises(driver.Failure):
            with self.harness.heartbeat_fixture(b'{'):
                self.fail('Unpaused fixture yielded')
        self.harness.watchdog_paused = True
        self.harness.transaction_present.return_value = True
        with self.assertRaises(driver.Failure):
            with self.harness.heartbeat_fixture(b'{'):
                self.fail('Pending fixture yielded')
        self.harness.transaction_present.return_value = False
        fs.files[fs.saved] = types.SimpleNamespace(info=self.file_info(inode=999), data=b'user-work')
        with self.assertRaises(driver.Failure):
            with self.harness.heartbeat_fixture(b'{'):
                self.fail('Preexisting backup yielded')
        fs.rename.assert_not_called()
        fs.open.assert_not_called()

    def test_heartbeat_fixture_refuses_restoration_until_publisher_has_stopped(self):
        fs = self.heartbeat_files()
        with self.assertRaisesRegex(driver.Failure, 'publisher still owns'):
            with self.harness.heartbeat_fixture(b'{', restore_guard=lambda: False):
                pass
        self.assertIs(fs.files[fs.saved], fs.original)
        self.assertEqual(fs.files[fs.path].data, b'{')
        fs.unlink.assert_not_called()

    def test_changing_heartbeat_faults_publish_complete_frames_and_join_before_restore(self):
        stopped = driver.Heartbeat(4321, 'a' * 64, 10, 123000)
        self.harness.watchdog_identity = stopped.identity
        for fault in ('wrong_pid', 'changing_instance', 'frozen_sequence', 'regressing_sequence'):
            frames, order = [], []
            event, worker = mock.Mock(), mock.Mock()
            event.wait.side_effect = [False, False, True]
            event.set.side_effect = lambda: order.append('stop')
            worker.is_alive.return_value = False
            worker.join.side_effect = lambda **kwargs: order.append('join')

            @contextlib.contextmanager
            def fixture(raw, **kwargs):
                frames.append(driver.parse_heartbeat(raw))
                yield lambda contents: frames.append(driver.parse_heartbeat(contents))
                self.assertTrue(kwargs['restore_guard']())
                order.append('restore')

            def create_thread(**kwargs):
                self.assertEqual(kwargs['name'], 'r3g-heartbeat-fault')
                self.assertTrue(kwargs['daemon'])
                worker.start.side_effect = kwargs['target']  # Synchronous mock only, no thread.
                return worker

            self.thread.side_effect = create_thread
            with self.subTest(fault=fault), \
                    mock.patch.object(driver.threading, 'Event', return_value=event), \
                    mock.patch.object(driver.os, 'getpid', return_value=2000), \
                    mock.patch.object(driver.time, 'monotonic', side_effect=[124.0, 124.1, 124.2]), \
                    mock.patch.object(self.harness, 'heartbeat_fixture', side_effect=fixture):
                with self.harness.changing_heartbeat_fixture(stopped, fault):
                    self.assertEqual(len(frames), 3)
                    self.assertNotIn('restore', order)
            self.assertEqual(order, ['stop', 'join', 'restore'])
            worker.start.assert_called_once_with()
            worker.join.assert_called_once_with(timeout=5)
            self.assertEqual(event.wait.call_args_list, [mock.call(0.1)] * 3)
            self.assertEqual([h.updated_ms for h in frames], [124000, 124100, 124200])
            if fault == 'wrong_pid':
                self.assertEqual({h.pid for h in frames}, {2000})
                self.assertEqual({h.instance for h in frames}, {stopped.instance})
                self.assertEqual([h.sequence for h in frames], [11, 12, 13])
            elif fault == 'changing_instance':
                self.assertEqual(len({h.instance for h in frames}), 3)
                self.assertEqual({h.pid for h in frames}, {4321})
            elif fault == 'frozen_sequence':
                self.assertEqual({h.sequence for h in frames}, {10})
            else:
                self.assertEqual([h.sequence for h in frames], [2 ** 63 - 1, 2 ** 63 - 2, 2 ** 63 - 3])

    def test_changing_heartbeat_publisher_failure_is_surfaced_after_join_not_retried(self):
        stopped = driver.Heartbeat(4321, 'a' * 64, 10, 123000)
        self.harness.watchdog_identity = stopped.identity
        event, worker = mock.Mock(), mock.Mock()
        event.wait.return_value = False
        worker.is_alive.return_value = False
        publish = mock.Mock(side_effect=OSError('fixture publish failed'))

        @contextlib.contextmanager
        def fixture(raw, **kwargs):
            try:
                yield publish
            finally:
                self.assertTrue(kwargs['restore_guard']())
                worker.join.assert_called_once_with(timeout=5)

        def create_thread(**kwargs):
            worker.start.side_effect = kwargs['target']
            return worker

        self.thread.side_effect = create_thread
        with mock.patch.object(driver.threading, 'Event', return_value=event), \
                mock.patch.object(driver.time, 'monotonic', return_value=124.0), \
                mock.patch.object(self.harness, 'heartbeat_fixture', side_effect=fixture), \
                self.assertRaisesRegex(driver.Failure, 'publisher failed'):
            with self.harness.changing_heartbeat_fixture(stopped, 'frozen_sequence'):
                pass
        publish.assert_called_once()
        event.set.assert_called_once()

    def test_live_publisher_after_join_prevents_heartbeat_restore_or_unlink_race(self):
        fs = self.heartbeat_files()
        stopped = driver.Heartbeat(4321, 'a' * 64, 10, 123000)
        event, worker = mock.Mock(), mock.Mock()
        worker.is_alive.return_value = True
        self.thread.side_effect = None
        self.thread.return_value = worker  # No real thread is started.
        with mock.patch.object(driver.threading, 'Event', return_value=event), \
                mock.patch.object(driver.time, 'monotonic', return_value=124.0), \
                self.assertRaisesRegex(driver.Failure, 'publisher still owns'):
            with self.harness.changing_heartbeat_fixture(stopped, 'frozen_sequence'):
                pass
        event.set.assert_called_once()
        worker.join.assert_called_once_with(timeout=5)
        self.assertIs(fs.files[fs.saved], fs.original)
        self.assertEqual(driver.parse_heartbeat(fs.files[fs.path].data).sequence, 10)
        fs.unlink.assert_not_called()

    def test_fault_suite_is_twenty_one_independent_reader_faults_and_stops_worker(self):
        stopped = driver.Heartbeat(4321, 'a' * 64, 10, 123000)
        labels, injected, dynamic = [], [], []
        self.harness.start_watchdog = mock.Mock()
        self.harness.stop_watchdog = mock.Mock()
        self.harness.case = lambda label: labels.append(label) or contextlib.nullcontext()
        self.harness.paused_watchdog = lambda: contextlib.nullcontext(stopped)
        self.harness.heartbeat_fixture = lambda raw, **options: injected.append((raw, options)) or contextlib.nullcontext()
        self.harness.changing_heartbeat_fixture = lambda baseline, fault: dynamic.append((baseline, fault)) or contextlib.nullcontext()
        self.harness.assert_watchdog_frame_fault = mock.Mock()
        self.harness.assert_watchdog_progress_fault = mock.Mock()
        with mock.patch.object(driver.time, 'monotonic', return_value=124.0):
            driver.watchdog_fault_cases(self.harness)
        self.assertEqual(len(labels), 21)
        self.assertEqual(len(set(labels)), 21)
        self.assertEqual(len(injected), 17)
        self.assertEqual(len(dynamic), 4)
        self.assertEqual(self.harness.assert_watchdog_frame_fault.call_count, 17)
        self.assertEqual(self.harness.assert_watchdog_progress_fault.call_count, 4)
        self.harness.start_watchdog.assert_called_once_with()
        self.harness.stop_watchdog.assert_called_once_with()
        for label, (raw, options) in zip(labels, injected):
            if 'stale timestamp' in label:
                self.assertFalse(driver.parse_heartbeat(raw).fresh(124.0))
            if '1024-byte' in label:
                self.assertEqual(len(raw), 1024)
            if 'FIFO' in label:
                self.assertIsNone(raw)
                self.assertEqual(options, {'fifo': True})

    def test_fault_suite_reader_fixture_failure_is_not_retried_and_still_stops_worker(self):
        self.harness.case = lambda label: contextlib.nullcontext()
        self.harness.start_watchdog = mock.Mock()
        self.harness.stop_watchdog = mock.Mock()
        self.harness.paused_watchdog = lambda: contextlib.nullcontext(driver.Heartbeat(4321, 'a' * 64, 3, 123000))
        self.harness.heartbeat_fixture = mock.Mock(side_effect=driver.Failure('reader fixture failure'))
        with mock.patch.object(driver.time, 'monotonic', return_value=124.0), \
                self.assertRaisesRegex(driver.Failure, 'reader fixture failure'):
            driver.watchdog_fault_cases(self.harness)
        self.harness.heartbeat_fixture.assert_called_once()
        self.harness.stop_watchdog.assert_called_once_with()

    def test_deadline_injection_is_fixture_only_and_preserves_other_metadata(self):
        writer = mock.MagicMock()
        manager = mock.MagicMock()
        manager.__enter__.return_value = writer
        document = {'created': 123, 'deadline': 213, 'token': 'fixture-token', 'phase': 'queued'}
        with mock.patch.object(driver, 'read_private', return_value=json.dumps(document).encode()) as read, \
                mock.patch.object(driver.os, 'O_NOFOLLOW', 0x20000, create=True), \
                mock.patch.object(driver.os, 'O_CLOEXEC', 0x80000, create=True), \
                mock.patch.object(driver.os, 'open', return_value=71) as open_file, \
                mock.patch.object(driver.os, 'fdopen', return_value=manager) as fdopen, \
                mock.patch.object(driver.os, 'fsync') as fsync:
            self.harness.expire_pending_fixture()
        expected = self.harness.root / 'tmp/r3g-ui/apply.json'
        read.assert_called_once_with(expected, 0o600)
        self.assertEqual(open_file.call_args.args[0], expected)
        self.assertFalse(open_file.call_args.args[1] & driver.os.O_CREAT)
        fdopen.assert_called_once_with(71, 'w', encoding='utf-8')
        output = ''.join(call.args[0] for call in writer.write.call_args_list)
        self.assertEqual(json.loads(output), dict(document, deadline=123))
        writer.flush.assert_called_once()
        fsync.assert_called_once_with(writer.fileno.return_value)

    def test_deadline_injection_refuses_a_running_watchdog(self):
        self.harness.watchdog = mock.Mock()
        with mock.patch.object(driver, 'read_private') as read, self.assertRaises(driver.Failure):
            self.harness.expire_pending_fixture()
        read.assert_not_called()

    def test_durable_confirmation_fixture_changes_only_the_terminal_flag(self):
        writer, manager = mock.MagicMock(), mock.MagicMock()
        manager.__enter__.return_value = writer
        document = {'version': 2, 'created': 123, 'kind': 'dhcp', 'confirmed': False,
                    'files': {'network': True, 'wireless': False, 'uhttpd': True,
                              'dhcp': True, 'firewall': True}}
        with mock.patch.object(driver, 'read_private', return_value=json.dumps(document).encode()) as read, \
                mock.patch.object(driver.os, 'O_NOFOLLOW', 0x20000, create=True), \
                mock.patch.object(driver.os, 'O_CLOEXEC', 0x80000, create=True), \
                mock.patch.object(driver.os, 'open', return_value=72) as open_file, \
                mock.patch.object(driver.os, 'fdopen', return_value=manager), \
                mock.patch.object(driver.os, 'fsync') as fsync:
            self.harness.confirm_snapshot_fixture()
        expected = self.harness.root / 'etc/r3g-ui/rollback/marker.json'
        read.assert_called_once_with(expected, 0o600)
        self.assertEqual(open_file.call_args.args[0], expected)
        self.assertFalse(open_file.call_args.args[1] & driver.os.O_CREAT)
        output = ''.join(call.args[0] for call in writer.write.call_args_list)
        self.assertEqual(json.loads(output), dict(document, confirmed=True))
        writer.flush.assert_called_once()
        fsync.assert_called_once_with(writer.fileno.return_value)

    def test_durable_confirmation_fixture_requires_stopped_watchdog_and_unconfirmed_supported_marker(self):
        with mock.patch.object(driver, 'read_private') as read:
            self.harness.watchdog = mock.Mock()
            with self.assertRaises(driver.Failure):
                self.harness.confirm_snapshot_fixture()
            read.assert_not_called()
            self.harness.watchdog = None
            for document in ({'version': 3}, {'version': 1, 'confirmed': True},
                             {'version': 1, 'confirmed': 'false'},
                             {'version': 2, 'confirmed': True},
                             {'version': 2, 'confirmed': 'false'}):
                read.return_value = json.dumps(document).encode()
                with self.subTest(document=document), \
                        mock.patch.object(driver.os, 'open') as open_file, self.assertRaises(driver.Failure):
                    self.harness.confirm_snapshot_fixture()
                open_file.assert_not_called()

    def test_main_without_wrapper_argument_fails_before_constructing_a_harness(self):
        with mock.patch.object(driver.sys, 'argv', ['test_cgi.py']), \
                mock.patch.object(driver, 'Harness') as harness, \
                mock.patch.object(driver.sys, 'stderr', new_callable=io.StringIO) as stderr:
            self.assertEqual(driver.main(), 1)
        harness.assert_not_called()
        self.assertIn('Only the wrapper-created fixed root', stderr.getvalue())

    def test_main_cleanup_failure_cannot_return_a_passing_exit(self):
        self.harness.transcript = mock.Mock()
        with mock.patch.object(driver.sys, 'argv', ['test_cgi.py', str(driver.EXPECTED_ROOT)]), \
                mock.patch.object(driver, 'check_root', return_value=driver.EXPECTED_ROOT), \
                mock.patch.object(driver, 'Harness', return_value=self.harness), \
                mock.patch.object(driver, 'run'), \
                mock.patch.object(self.harness, 'stop_watchdog', side_effect=driver.Failure('fixture cleanup')), \
                mock.patch.object(driver.sys, 'stdout', new_callable=io.StringIO), \
                mock.patch.object(driver.sys, 'stderr', new_callable=io.StringIO) as stderr, \
                self.assertRaises(SystemExit) as failure:
            driver.main()
        self.assertEqual(failure.exception.code, 1)
        self.harness.transcript.close.assert_called_once()
        self.assertIn('FAIL [watchdog cleanup]', stderr.getvalue())


if __name__ == '__main__':
    unittest.main()
