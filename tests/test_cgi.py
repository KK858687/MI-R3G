#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run only via sudo bash tests/cgi-sandbox.sh on an Ubuntu development host.

The driver stays OUTSIDE chroot; every backend invocation, including watchdog
and recovery, is ['chroot', fixed_root, '/www/cgi-bin/r3g-api', ...]. Nothing
executes the backend against host /etc. Injected HTTPS CGI variables do NOT test
TLS/uhttpd, real network reloads, procd, NAND or real power-loss durability.
Current configuration POSTs are direct-save checks; apply.confirm/apply.revert
are exercised only after an explicitly seeded synthetic legacy transaction.
"""

import contextlib
import dataclasses
import http.cookies
import json
import os
import pathlib
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time


PROJECT = pathlib.Path(__file__).resolve().parent.parent
EXPECTED_ROOT = PROJECT / 'build' / 'cgi-sandbox'
CGI = '/www/cgi-bin/r3g-api'
MARKER = '.created-by-r3g-cgi-sandbox-v1'
CONFIGS = ('network', 'wireless', 'dhcp', 'firewall', 'uhttpd', 'system')
SERVICES = ('network', 'uhttpd', 'dnsmasq', 'firewall', 'system', 'odhcpd')
SAVE_CALLS = {
    # Fixed current direct-save service sequences; legacy rollback paths do not
    # use this map.
    'network': ('/etc/init.d/network reload', '/etc/init.d/dnsmasq reload',
                '/etc/init.d/uhttpd restart'),
    'wifi': ('/sbin/wifi reload',),
    'dhcp': ('/etc/init.d/network reload', '/etc/init.d/dnsmasq reload',
             '/etc/init.d/firewall reload', '/etc/init.d/uhttpd restart'),
    'vlan': ('/etc/init.d/network reload', '/etc/init.d/dnsmasq reload',
             '/etc/init.d/firewall reload', '/etc/init.d/uhttpd restart'),
    'ipv6': ('/etc/init.d/network reload', '/etc/init.d/dnsmasq reload',
             '/etc/init.d/odhcpd reload', '/etc/init.d/uhttpd restart'),
    'routes': ('/etc/init.d/network reload', '/etc/init.d/uhttpd restart'),
    'dns': ('/etc/init.d/dnsmasq reload',),
    # NAT checks the fixture firewall service before reloading it.
    'nat': ('/etc/init.d/firewall enabled',
            '/etc/init.d/firewall reload'),
    'firewall': ('/etc/init.d/firewall reload',),
    'system': ('/etc/init.d/system reload',),
}
# Deliberately public ASCII test strings, never real administrator credentials.
PASSWORD = 'TestPass123!'
NEXT_PASSWORD = 'NextPass123!'
SECRETS = (PASSWORD, NEXT_PASSWORD, 'FixturePppSecret', 'FixtureWifi0Secret',
           'FixtureWifi1Secret', 'UpdatedWifi123!')
HEX64 = re.compile(r'[0-9a-fA-F]{64}\Z')
# Keep the on-disk protocol adapter here; no health-only CGI endpoint is needed.
# Match config.c's char[1024] reader (including its trailing NUL), not load_json.
WATCHDOG_HEARTBEAT = 'tmp/r3g-ui/watchdog.json'
WATCHDOG_LEASE = 'tmp/r3g-ui/watchdog.lock'
CONFIG_LOCK = 'var/lock/r3g-ui.lock'
WATCHDOG_MAX_BYTES = 1023
WATCHDOG_MAX_AGE_MS = 3000
TRANSACTION_FILES = ('etc/r3g-ui/rollback/marker.json', 'etc/r3g-ui/rollback/network',
                     'etc/r3g-ui/rollback/wireless', 'etc/r3g-ui/rollback/uhttpd',
                      'etc/r3g-ui/rollback/dhcp', 'etc/r3g-ui/rollback/firewall',
                      'etc/r3g-ui/rollback/smartdns', 'etc/r3g-ui/rollback/smartdns-rules',
                      'tmp/r3g-ui/apply.json', 'tmp/r3g-ui/ordinary.backup')


class Failure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Failure(message)


def parse_uci_export(raw):
    """Parse the deliberately small, plain-text UCI export emitted by libuci."""
    require(isinstance(raw, bytes), 'UCI fixture export must be bytes.')
    try:
        text = raw.decode('utf-8')
    except UnicodeError as error:
        raise Failure('UCI fixture export is not UTF-8.') from error
    sections = []
    current = None
    for line in text.splitlines():
        if not line or line.lstrip().startswith('#'):
            continue
        try:
            words = shlex.split(line, comments=False, posix=True)
        except ValueError as error:
            raise Failure(f'Malformed UCI fixture export line: {line!r}') from error
        if words and words[0] == 'config':
            require(len(words) in (2, 3), f'Malformed UCI config line: {line!r}')
            current = {'type': words[1], 'name': words[2] if len(words) == 3 else '',
                       'options': {}, 'lists': {}}
            sections.append(current)
        elif words and words[0] in ('option', 'list'):
            require(current is not None and len(words) == 3,
                    f'Malformed UCI option/list line: {line!r}')
            target = current['options'] if words[0] == 'option' else current['lists']
            if words[0] == 'option':
                target[words[1]] = words[2]
            else:
                target.setdefault(words[1], []).append(words[2])
        else:
            raise Failure(f'Unexpected UCI fixture export line: {line!r}')
    return sections


def uci_section(sections, section_type, name):
    matches = [section for section in sections
               if section['type'] == section_type and section['name'] == name]
    require(len(matches) == 1,
            f'Expected one UCI {section_type}.{name} section; found {len(matches)}.')
    return matches[0]


def private_file(path, mode=None):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1,
            f'Unsafe sandbox file type/owner/link count: {path}')
    require(not info.st_mode & 0o022, f'Writable sandbox file: {path}')
    if mode is not None:
        require(stat.S_IMODE(info.st_mode) == mode, f'Wrong mode on {path}; expected {mode:o}')
    return info


def read_private(path, mode=None):
    private_file(path, mode)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as source:
        return source.read()


def check_root(argument):
    require(sys.platform == 'linux' and os.geteuid() == 0,
            'Use the Linux sudo preparation wrapper; this driver needs chroot privilege.')
    require(not pathlib.Path('/etc/openwrt_release').exists() and
            not pathlib.Path('/etc/openwrt_version').exists(), 'Refusing to run on OpenWrt.')
    if pathlib.Path('/etc/os-release').is_file():
        require(not re.search(r'^ID="?(?:openwrt|lede|immortalwrt)"?$',
                              pathlib.Path('/etc/os-release').read_text(), re.M | re.I),
                'Refusing an OpenWrt-derived host.')
    require(argument == str(EXPECTED_ROOT), f'Only the fixed root {EXPECTED_ROOT} is accepted.')
    root = pathlib.Path(argument)
    for path in (root, *root.parents):
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode), f'Symlink/non-directory in root path: {path}')
        require(info.st_uid in (0, PROJECT.stat().st_uid), f'Unexpected root ancestor owner: {path}')
        require(not info.st_mode & 0o022 or
                (info.st_uid == 0 and str(path) in ('/tmp', '/var/tmp') and info.st_mode & stat.S_ISVTX),
                f'Writable root ancestor: {path}')
    require(root.stat().st_uid == 0 and stat.S_IMODE(root.stat().st_mode) == 0o700,
            'Sandbox root must be root-owned mode 0700.')
    require(read_private(root / MARKER, 0o600) ==
            f'r3g-cgi-sandbox-v1\n{PROJECT}\n'.encode(), 'Missing/invalid wrapper creation marker.')
    require(read_private(root / '.fixture-ready', 0o600) == b'ready\n', 'Incomplete preparation.')
    require(read_private(root / CGI.lstrip('/'))[:4] == b'\x7fELF', 'CGI is not a copied ELF file.')
    require(read_private(root / 'bin/sh')[:4] == b'\x7fELF', 'Shell must be a copied ELF, not a symlink.')
    for relative, numbers in (('dev/urandom', (1, 9)), ('dev/null', (1, 3))):
        info = (root / relative).lstat()
        require(stat.S_ISCHR(info.st_mode) and info.st_uid == 0 and
                (os.major(info.st_rdev), os.minor(info.st_rdev)) == numbers,
                f'Wrong sandbox device: {relative}')
    # Also reject mount points, symlinks and unexpected ownership anywhere in
    # the prepared tree. /proc and /sys are ordinary synthetic fixture files.
    for directory, directories, files in os.walk(root, followlinks=False):
        for name in directories + files:
            path = pathlib.Path(directory) / name
            info = path.lstat()
            require(not stat.S_ISLNK(info.st_mode) and info.st_uid == 0,
                    f'Symlink/unexpected owner in sandbox: {path}')
            require(not path.is_mount(), f'Host mount must not appear in sandbox: {path}')
    require(read_private(root / 'etc/shadow', 0o600) == b'root::0:0:99999:7:::\n',
            'Refusing reused or non-fixture authentication state.')
    return root


@dataclasses.dataclass(frozen=True)
class Session:
    cookie: str
    csrf: str


@dataclasses.dataclass
class Response:
    status: int
    headers: dict
    document: dict

    @property
    def data(self):
        return self.document.get('data')


@dataclasses.dataclass(frozen=True)
class Heartbeat:
    pid: int
    instance: str
    sequence: int
    updated_ms: int

    @property
    def identity(self):
        return self.pid, self.instance

    def fresh(self, now):
        # chroot changes path resolution, not CLOCK_MONOTONIC's time namespace.
        now_ms = int(now * 1000)
        return now_ms > 0 and self.updated_ms > 0 and 0 <= now_ms - self.updated_ms <= WATCHDOG_MAX_AGE_MS


def parse_heartbeat(raw):
    """Adapt the bounded, versioned on-disk protocol, without trusting coercions."""
    require(isinstance(raw, bytes) and 0 < len(raw) <= WATCHDOG_MAX_BYTES,
            'Empty, non-byte or oversized watchdog heartbeat.')

    def unique_keys(pairs):
        document = {}
        for key, value in pairs:
            require(key not in document, 'Duplicate watchdog heartbeat field.')
            document[key] = value
        return document

    try:
        # json.loads(bytes) also accepts UTF-16/32, unlike the C UTF-8 parser.
        document = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_keys)
    except (ValueError, UnicodeError) as error:
        raise Failure('Malformed watchdog heartbeat JSON.') from error
    require(isinstance(document, dict), 'Watchdog heartbeat must be an object.')
    require(set(document) == {'version', 'pid', 'instance', 'sequence', 'updated_ms'},
            'Watchdog heartbeat must contain exactly the five protocol fields.')
    require(type(document.get('version')) is int and document['version'] == 1,
            'Unsupported watchdog heartbeat version.')
    for key in ('pid', 'sequence', 'updated_ms'):
        value = document.get(key)
        require(type(value) is int and 0 < value <= 2 ** 63 - 1,
                f'Invalid watchdog heartbeat {key}.')
    require(1 < document['pid'] <= 2 ** 31 - 1, 'Invalid watchdog heartbeat PID.')
    instance = document.get('instance')
    require(isinstance(instance, str) and re.fullmatch(r'[0-9a-f]{64}', instance),
            'Invalid watchdog heartbeat instance.')
    return Heartbeat(document['pid'], instance, document['sequence'], document['updated_ms'])


class Harness:
    def __init__(self, root):
        self.root = root
        executable = shutil.which('chroot', path='/usr/sbin:/usr/bin:/sbin:/bin')
        require(executable is not None, 'Missing host chroot tool.')
        executable = str(pathlib.Path(executable).resolve(strict=True))
        require(executable in ('/usr/sbin/chroot', '/usr/bin/chroot'), 'Unexpected chroot executable.')
        private_file(pathlib.Path(executable))
        # This is the ONLY backend command prefix used by this test module.
        self.command = [executable, str(root), CGI]
        self.base_env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C',
                         'LC_ALL': 'C', 'HOME': '/', 'TZ': 'UTC'}
        self.count = 0
        self.watchdog_runs = 0
        self.step = ''
        self.lan_ip = '192.168.8.1'
        self.watchdog = None
        self.watchdog_log = None
        self.watchdog_identity = None
        self.watchdog_paused = False
        self.transcript = (root / '.test-transcript.log').open('x', encoding='utf-8')

    @contextlib.contextmanager
    def case(self, label):
        self.step = label
        print(f'RUN {label}', flush=True)
        yield
        print(f'PASS {label}', flush=True)

    def cgi(self, action, *, method='GET', payload=None, raw=None, session=None,
            csrf=True, overrides=None, expected=200, timeout=15):
        require(raw is None or payload is None, 'Test bug: provide raw or payload, not both.')
        require(type(timeout) in (int, float) and 0 < timeout <= 15,
                'Test bug: CGI timeout must be positive and no longer than 15s.')
        body = raw if raw is not None else (json.dumps(payload, separators=(',', ':')).encode()
                                           if payload is not None else b'')
        env = dict(self.base_env, REQUEST_METHOD=method, QUERY_STRING='action=' + action,
                   HTTPS='on', REMOTE_ADDR='192.168.8.10', SERVER_ADDR=self.lan_ip,
                   HTTP_HOST=self.lan_ip, HTTP_ORIGIN='https://' + self.lan_ip,
                   HTTP_SEC_FETCH_SITE='same-origin', SERVER_PORT='443',
                   SCRIPT_NAME=CGI, GATEWAY_INTERFACE='CGI/1.1')
        if method == 'POST':
            env.update(CONTENT_TYPE='application/json', CONTENT_LENGTH=str(len(body)),
                       HTTP_X_R3G_REQUEST='1')
        if session is not None:
            env['HTTP_COOKIE'] = session.cookie
            if csrf:
                env['HTTP_X_CSRF_TOKEN'] = session.csrf
        for key, value in (overrides or {}).items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = value
        try:
            result = subprocess.run(self.command, input=body, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, env=env, cwd=self.root,
                                    close_fds=True, timeout=timeout, check=False)
        except subprocess.TimeoutExpired as error:
            raise Failure(f'{method} {action}: chroot CGI timed out') from error
        self.count += 1
        require(result.returncode == 0,
                f'{method} {action}: chroot exit {result.returncode}; stderr={result.stderr[:2000]!r}')
        require(len(result.stdout) < 2 * 1024 * 1024, f'{action}: excessive output')
        require(b'\r\n\r\n' in result.stdout, f'{action}: missing CGI CRLF header separator')
        header_bytes, document_bytes = result.stdout.split(b'\r\n\r\n', 1)
        headers = {}
        for line in header_bytes.decode('ascii').split('\r\n'):
            name, separator, value = line.partition(':')
            require(bool(separator), f'{action}: malformed CGI header {line!r}')
            headers.setdefault(name.lower(), []).append(value.strip())
        require(len(headers.get('status', [])) == 1, f'{action}: missing/duplicate CGI Status')
        match = re.fullmatch(r'(\d{3}) [^\r\n]+', headers['status'][0])
        require(match is not None, f'{action}: malformed Status')
        status = int(match.group(1))
        try:
            document = json.loads(document_bytes)
        except (ValueError, UnicodeError) as error:
            raise Failure(f'{action}: invalid JSON response {document_bytes[:1000]!r}') from error
        require(isinstance(document, dict) and isinstance(document.get('ok'), bool),
                f'{action}: invalid response envelope')
        self.transcript.write(f'{self.count}: {self.step}: {method} {action}: {status} '
                              f'ok={document["ok"]} error={document.get("error", {})!r}\n')
        self.transcript.flush()
        require(headers.get('content-type') == ['application/json; charset=utf-8'],
                f'{action}: missing JSON content type')
        require(headers.get('cache-control') == ['no-store'], f'{action}: caching is not disabled')
        for name, value in (('x-content-type-options', 'nosniff'), ('x-frame-options', 'DENY'),
                            ('referrer-policy', 'no-referrer'),
                            ('content-security-policy', "default-src 'none'; frame-ancestors 'none'")):
            require(headers.get(name) == [value], f'{action}: missing/duplicate security header {name}')
        require('access-control-allow-origin' not in headers and
                'access-control-allow-credentials' not in headers, f'{action}: unexpected CORS permission')
        require(status == expected,
                f'{method} {action}: expected {expected}, got {status}; error={document.get("error")!r}')
        require(document['ok'] == (status < 400), f'{action}: HTTP/envelope success disagree')
        if status >= 400:
            detail = document.get('error')
            require(isinstance(detail, dict) and isinstance(detail.get('code'), str) and detail['code'] and
                    isinstance(detail.get('message'), str) and detail['message'], f'{action}: missing error details')
        else:
            require(isinstance(document.get('data'), dict), f'{action}: missing/non-object data')
        return Response(status, headers, document)

    def session_from(self, response):
        require(response.data.get('authenticated') is True, 'Login/setup did not authenticate.')
        csrf = response.data.get('csrf', '')
        require(isinstance(csrf, str) and HEX64.fullmatch(csrf), 'Missing valid CSRF token.')
        require(response.data.get('timeout') == 900, 'Wrong idle timeout advertised.')
        values = response.headers.get('set-cookie', [])
        require(len(values) == 1, 'Expected exactly one authentication cookie.')
        cookies = http.cookies.SimpleCookie()
        cookies.load(values[0])
        require(set(cookies) == {'R3G_SESSION'}, 'Wrong cookie name.')
        cookie = cookies['R3G_SESSION']
        require(HEX64.fullmatch(cookie.value), 'Invalid session cookie value.')
        require(cookie['secure'] and cookie['httponly'] and cookie['samesite'].lower() == 'strict' and
                cookie['path'] == '/' and cookie['max-age'] == '28800' and not cookie['domain'],
                'Missing Secure/HttpOnly/SameSite/host-only/absolute-lifetime cookie flags.')
        require(cookie.value != csrf, 'Session ID and CSRF must be independent.')
        return Session('R3G_SESSION=' + cookie.value, csrf)

    def snapshot(self):
        """Read config baselines only; current saves never create these snapshots."""
        return {name: read_private(self.root / 'etc/config' / name) for name in CONFIGS}

    def unchanged(self, before, *, changed=()):
        after = self.snapshot()
        for name in CONFIGS:
            if name not in changed:
                require(after[name] == before[name], f'Unexpected mutation of config/{name}')
        return after

    def no_pending(self, session):
        require(self.cgi('apply.status', session=session).data == {'pending': False},
                'Unexpected pending/token/deadline state after direct save or legacy cleanup.')
        require(all(value is None for value in self.transaction_files().values()),
                'Unexpected legacy rollback snapshot or runtime transaction file.')

    def save(self, action, session, payload, *, changed=(), lan_ip=None):
        """One current-contract POST: commit/reload completes before success."""
        require(action in SAVE_CALLS, 'Test bug: missing fixed service-call contract.')
        metadata = self.transaction_files()
        require(all(value is None for value in metadata.values()),
                'Direct-save case started with legacy transaction files.')
        before, calls = self.snapshot(), len(self.calls())
        response = self.cgi(action, method='POST', session=session, payload=payload)
        require(response.data == {'applied': True},
                f'{action}: expected only applied:true, without pending/token/confirmation fields.')
        self.unchanged(before, changed=changed)
        self.assert_calls_since(calls, SAVE_CALLS[action])
        require(self.transaction_files() == metadata,
                f'{action}: current save created legacy rollback or apply metadata.')
        if lan_ip is not None:
            self.lan_ip = lan_ip
        self.no_pending(session)
        return response

    def transaction_files(self):
        result = {}
        for relative in TRANSACTION_FILES:
            try:
                result[relative] = read_private(self.root / relative, 0o600)
            except FileNotFoundError:
                result[relative] = None
        return result

    def no_secrets(self, data):
        serialised = json.dumps(data)
        for secret in SECRETS:
            require(secret not in serialised, 'GET configuration leaked fixture credentials.')
        def visit(value):
            if isinstance(value, dict):
                require(not {'password', 'key', 'shadow'} & value.keys(), 'GET returned a credential field.')
                for item in value.values():
                    visit(item)
            elif isinstance(value, list):
                for item in value:
                    visit(item)
        visit(data)

    def start_watchdog(self, *, wait_ready=True):
        require(type(wait_ready) is bool, 'Test bug: wait_ready must be a boolean.')
        require(self.watchdog is None, 'Test bug: watchdog already started.')
        require(self.watchdog_identity is None and not self.watchdog_paused and self.watchdog_log is None,
                'Test bug: stale watchdog identity, pause or log state.')
        self.watchdog_runs += 1
        self.watchdog_log = (self.root / f'.watchdog-{self.watchdog_runs}.log').open('xb')
        try:
            self.watchdog = subprocess.Popen(self.command + ['--watchdog'], stdin=subprocess.DEVNULL,
                                             stdout=self.watchdog_log, stderr=subprocess.STDOUT,
                                             env=self.base_env, cwd=self.root, close_fds=True,
                                             start_new_session=True)
        except OSError:
            self.watchdog_log.close()
            self.watchdog_log = None
            raise
        # Legacy pending/recovery deliberately publishes no ready heartbeat.
        # Current direct saves do not use watchdog readiness as a configuration
        # gate; callers that need an independent watchdog observation use this
        # helper explicitly.
        if not wait_ready:
            return None
        try:
            return self.wait_heartbeat()
        except BaseException:
            self.stop_watchdog()
            raise

    def heartbeat(self):
        path = self.root / WATCHDOG_HEARTBEAT
        private_file(path, 0o600)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as source:
            info = os.fstat(source.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and
                    stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size <= WATCHDOG_MAX_BYTES,
                    'Unsafe or oversized open watchdog heartbeat file.')
            raw = source.read(WATCHDOG_MAX_BYTES + 1)
        return parse_heartbeat(raw)

    def wait_heartbeat(self, after=None):
        if after is not None:
            require(self.watchdog is not None and after.pid == self.watchdog.pid and
                    after.identity == self.watchdog_identity,
                    'Heartbeat baseline is not the verified watchdog instance.')
        deadline = time.monotonic() + 6
        first = after
        last = None
        while time.monotonic() < deadline:
            require(self.watchdog is not None and self.watchdog.poll() is None,
                    'Watchdog exited before a progressing heartbeat was observed.')
            try:
                last = self.heartbeat()
            except FileNotFoundError as error:
                # The writer publishes atomically; only initial absence is
                # retriable. Never retry a malformed or unsafe reader fault.
                if first is not None:
                    raise Failure('Watchdog heartbeat disappeared during the progress probe.') from error
                last = None
            if last is not None and last.pid == self.watchdog.pid and last.fresh(time.monotonic()):
                if self.watchdog_identity is not None:
                    require(last.identity == self.watchdog_identity, 'Watchdog instance changed unexpectedly.')
                if first is None:
                    first = last
                else:
                    require(last.identity == first.identity, 'Watchdog heartbeat instance changed during probe.')
                    require(last.sequence >= first.sequence and last.updated_ms >= first.updated_ms,
                            'Watchdog heartbeat moved backwards.')
                    if last.sequence > first.sequence and last.updated_ms > first.updated_ms:
                        self.watchdog_identity = last.identity
                        return last
            elif first is not None and last is not None and last.pid != self.watchdog.pid:
                raise Failure('Watchdog heartbeat no longer belongs to the chroot child.')
            time.sleep(0.05)
        raise Failure(f'No fresh, advancing watchdog heartbeat within 6s; last={last!r}')

    def transaction_present(self):
        # Fail closed on broken symlinks or access errors, just as path_exists
        # does. This is a fixture/cleanup decision, not a health endorsement.
        for relative in ('etc/r3g-ui/rollback/marker.json', 'tmp/r3g-ui/apply.json'):
            try:
                (self.root / relative).lstat()
            except FileNotFoundError:
                continue
            return True
        return False

    @contextlib.contextmanager
    def configuration_lock(self):
        # This flock is ONLY a SIGSTOP barrier, never a substitute for the C
        # health protocol's independent POSIX F_GETLK owner-PID lease check.
        import fcntl
        path = self.root / CONFIG_LOCK
        named = private_file(path, 0o600)
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        locked = False
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and
                    stat.S_IMODE(info.st_mode) == 0o600 and
                    (info.st_dev, info.st_ino) == (named.st_dev, named.st_ino),
                    'Unsafe or replaced open configuration lock.')
            deadline = time.monotonic() + 5
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                    break
                except BlockingIOError:
                    require(time.monotonic() < deadline, 'Configuration lock unavailable before SIGSTOP.')
                    time.sleep(0.02)
            yield
        finally:
            try:
                if locked:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    @contextlib.contextmanager
    def paused_watchdog(self):
        process = self.watchdog
        require(process is not None and process.poll() is None and not self.watchdog_paused,
                'No running, unpaused watchdog to pause.')
        stopped = None
        try:
            # Never freeze the watchdog while it owns global_lock: otherwise
            # an independent heartbeat observation could deadlock.
            with self.configuration_lock():
                before = self.heartbeat()
                require(before.pid == process.pid and before.identity == self.watchdog_identity,
                        'Cannot pause an unverified watchdog instance.')
                require(self.transaction_present() or before.fresh(time.monotonic()),
                        'Cannot pause an idle watchdog without a fresh heartbeat.')
                process.send_signal(signal.SIGSTOP)
                self.watchdog_paused = True
                # A signal submission/poll() alone does not prove actual pause.
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    # Only stop events: never reap a child behind Popen's back.
                    state = os.waitid(os.P_PID, process.pid, os.WSTOPPED | os.WNOHANG)
                    if state is not None:
                        require(state.si_pid == process.pid and state.si_code == os.CLD_STOPPED and
                                state.si_status == signal.SIGSTOP, 'Unexpected watchdog stop event.')
                        break
                    require(process.poll() is None, 'Watchdog exited while SIGSTOP was pending.')
                    time.sleep(0.01)
                else:
                    raise Failure('Watchdog did not stop within 2s.')
            stopped = self.heartbeat()
            require(stopped == before, 'Stopped watchdog heartbeat changed despite the configuration-lock barrier.')
            require(process.poll() is None, 'A stopped watchdog must still pass poll() liveness.')
            yield stopped
            require(self.heartbeat() == stopped, 'SIGSTOP worker unexpectedly published another heartbeat.')
            require(process.poll() is None, 'Stopped watchdog exited during the negative health check.')
        finally:
            if self.watchdog_paused:
                alive = process.poll() is None
                if alive:
                    process.send_signal(signal.SIGCONT)
                self.watchdog_paused = False
                # Synthetic legacy pending/recovery state does not publish a
                # ready heartbeat; current direct saves do not create that state.
                if alive and stopped is not None and not self.transaction_present():
                    self.wait_heartbeat(after=stopped)

    @contextlib.contextmanager
    def heartbeat_fixture(self, raw=None, *, mode=0o600, fifo=False, restore_guard=None):
        """Replace ONLY the heartbeat while the real lease owner is SIGSTOP'd.

        The lease inode/lock is never replaced, opened or closed here: real CGI
        F_GETLK remains the owner-PID oracle. Atomic fixture updates avoid using
        incidental partial JSON as evidence for an identity/sequence rejection.
        """
        require(self.watchdog is not None and self.watchdog.poll() is None and self.watchdog_paused and
                self.watchdog_identity is not None, 'Pause a verified watchdog before heartbeat injection.')
        require(not self.transaction_present(), 'Heartbeat faults require an idle transaction fixture.')
        require(type(fifo) is bool and mode in (0o600, 0o644, 0o622) and
                ((fifo and raw is None) or (not fifo and isinstance(raw, bytes))) and
                (restore_guard is None or callable(restore_guard)),
                'Invalid heartbeat fault fixture parameters.')
        path = self.root / WATCHDOG_HEARTBEAT
        saved = self.root / 'tmp/r3g-ui/.watchdog-heartbeat.saved'
        temp = self.root / 'tmp/r3g-ui/.watchdog-heartbeat.injecting'
        for other in (saved, temp):
            require(not other.exists() and not other.is_symlink(), 'Heartbeat fixture backup/temp already exists.')
        original = private_file(path, 0o600)
        lease = private_file(self.root / WATCHDOG_LEASE, 0o600)
        injected = None

        def same_inode(target, expected):
            actual = target.lstat()
            require(actual.st_uid == 0 and actual.st_nlink == 1 and
                    (actual.st_dev, actual.st_ino, stat.S_IFMT(actual.st_mode)) ==
                    (expected.st_dev, expected.st_ino, stat.S_IFMT(expected.st_mode)),
                    f'Refusing an unexpected heartbeat fixture replacement: {target}')

        def publish(contents):
            nonlocal injected
            require(not fifo and isinstance(contents, bytes), 'Cannot publish bytes into a FIFO fixture.')
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            temporary = None
            try:
                temporary = os.fstat(fd)
                target = os.fdopen(fd, 'wb')
                fd = None  # fdopen owns it, including error cleanup below.
                with target:
                    os.fchmod(target.fileno(), mode)
                    target.write(contents)
                if injected is not None:
                    same_inode(path, injected)
                else:
                    require(not path.exists() and not path.is_symlink(), 'Heartbeat unexpectedly reappeared.')
                temp.replace(path)
                injected, temporary = temporary, None
            finally:
                if fd is not None:
                    os.close(fd)
                if temporary is not None:
                    same_inode(temp, temporary)
                    temp.unlink()

        path.rename(saved)
        try:
            if fifo:
                os.mkfifo(path, mode)
                injected = path.lstat()
            else:
                publish(raw)
            yield publish
        finally:
            # If a publisher could still be writing, retain diagnostics rather
            # than racing its last replace() against restoration of the original.
            require(restore_guard is None or restore_guard(), 'Heartbeat publisher still owns the fixture.')
            if injected is not None:
                same_inode(path, injected)
                path.unlink()
            require(not path.exists() and not path.is_symlink(), 'Refusing to overwrite an unexpected heartbeat.')
            same_inode(saved, original)
            saved.rename(path)
            private_file(self.root / WATCHDOG_LEASE, 0o600)
            same_inode(self.root / WATCHDOG_LEASE, lease)

    @contextlib.contextmanager
    def changing_heartbeat_fixture(self, stopped, fault):
        """Keep publishing complete frames; only the named property is bad.

        These are privileged, synthetic driver faults, not a malicious-root
        defense or a real stopped watchdog's own publications.
        """
        require(stopped.identity == self.watchdog_identity and
                fault in ('wrong_pid', 'changing_instance', 'frozen_sequence', 'regressing_sequence'),
                'Invalid changing-heartbeat fixture.')

        def frame(index):
            now = max(1, int(time.monotonic() * 1000))
            pid = os.getpid() if fault == 'wrong_pid' else stopped.pid
            require(pid != stopped.pid or fault != 'wrong_pid', 'Fault PID must not be the lease owner.')
            instance = f'{index:064x}' if fault == 'changing_instance' else stopped.instance
            sequence = (stopped.sequence if fault == 'frozen_sequence' else
                        2 ** 63 - 1 - index if fault == 'regressing_sequence' else stopped.sequence + index + 1)
            return json.dumps({'version': 1, 'pid': pid, 'instance': instance,
                               'sequence': sequence, 'updated_ms': now}, separators=(',', ':')).encode()

        worker = None
        with self.heartbeat_fixture(frame(0), restore_guard=lambda: worker is None or not worker.is_alive()) as publish:
            done = threading.Event()
            errors = []

            def update():
                index = 1
                try:
                    while not done.wait(0.1):
                        publish(frame(index))
                        index += 1
                except BaseException as error:
                    errors.append(error)

            worker = threading.Thread(target=update, name='r3g-heartbeat-fault', daemon=True)
            worker.start()
            try:
                yield
            finally:
                done.set()
                worker.join(timeout=5)
                require(not worker.is_alive(), 'Heartbeat fixture publisher did not stop; refusing restoration race.')
                require(not errors, f'Heartbeat fixture publisher failed: {errors!r}')

    def stop_watchdog(self):
        if self.watchdog is None:
            return
        process, self.watchdog = self.watchdog, None
        try:
            require(process.poll() is None, f'Watchdog exited unexpectedly ({process.returncode}).')
            process.terminate()
            if self.watchdog_paused:
                process.send_signal(signal.SIGCONT)
            try:
                code = process.wait(timeout=5)
            except subprocess.TimeoutExpired as error:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)
                raise Failure('Watchdog failed to stop; its process group was killed.') from error
            require(code == 0, f'Watchdog shutdown failed ({code}).')
        finally:
            self.watchdog_paused = False
            self.watchdog_identity = None
            self.watchdog_log.close()
            self.watchdog_log = None

    def assert_watchdog_frame_fault(self, baseline):
        """Inspect one injected frame without submitting a configuration POST."""
        try:
            current = self.heartbeat()
        except Failure:
            return
        now = time.monotonic()
        valid = (current.pid == baseline.pid and current.identity == baseline.identity and
                 current.fresh(now) and current.sequence > baseline.sequence and
                 current.updated_ms > baseline.updated_ms)
        require(not valid, 'Injected watchdog frame was accepted as fresh progressing health.')

    def assert_watchdog_progress_fault(self, baseline):
        """Require two complete bad frames to fail the independent progress contract."""
        try:
            first = self.heartbeat()
            time.sleep(0.15)
            current = self.heartbeat()
        except Failure:
            return
        now = time.monotonic()
        owned_fresh = lambda frame: (
            frame.pid == baseline.pid and frame.identity == baseline.identity and
            frame.fresh(now) and frame.sequence > baseline.sequence and
            frame.updated_ms > baseline.updated_ms)
        valid_progress = (
            owned_fresh(first) and owned_fresh(current) and
            current.identity == first.identity and current.sequence > first.sequence and
            current.updated_ms > first.updated_ms)
        require(not valid_progress,
                'Injected watchdog frames were accepted as advancing independent health.')

    def wait_pending(self, session, *, active):
        # ONLY synthetic legacy fixtures use this helper, never a current save.
        # Observe backend cleanup, not a guessed sleep or a real 90s expiry.
        deadline = time.monotonic() + 12
        last = None
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            require(self.watchdog is not None and self.watchdog.poll() is None, 'Watchdog is not alive.')
            last = self.cgi('apply.status', session=session, timeout=remaining).data
            if active and last.get('pending') is True and last.get('activated') is True and last.get('phase') == 'active':
                return last
            if not active and last.get('pending') is False:
                return last
            time.sleep(0.15)
        raise Failure(f'Backend did not reach {"active" if active else "reverted"} within 12s; last={last!r}')

    def recover(self):
        require(self.watchdog is None, 'Stop the watchdog before simulated boot recovery.')
        result = subprocess.run(self.command + ['--recover'], input=b'', stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=self.base_env, cwd=self.root,
                                close_fds=True, timeout=15, check=False)
        require(result.returncode == 0,
                f'chroot --recover failed: exit={result.returncode}, stderr={result.stderr[:2000]!r}')

    def calls(self):
        path = self.root / 'tmp/service-calls.log'
        return read_private(path).decode().splitlines() if path.exists() else []

    def assert_calls_since(self, offset, expected):
        require(type(offset) is int and offset >= 0, 'Test bug: invalid service-call offset.')
        calls = self.calls()
        require(offset <= len(calls), 'Test bug: service-call offset exceeds the fixture log.')
        actual = calls[offset:]
        expected = list(expected)
        require(actual == expected,
                f'Unexpected isolated service-call sequence: expected {expected!r}, got {actual!r}.')
        return actual

    def fixture_path(self, relative):
        """Resolve a fixed driver-owned fixture; no absolute/caller-chosen root."""
        allowed = {f'etc/config/{name}' for name in CONFIGS}
        allowed.update(f'etc/init.d/{name}' for name in SERVICES)
        allowed.update(TRANSACTION_FILES)
        require(self.root == EXPECTED_ROOT and relative in allowed,
                'Refusing a fixture outside the fixed sandbox allowlist.')
        path = self.root / relative
        for parent in (path.parent, *path.parent.parents):
            info = parent.lstat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and
                    not info.st_mode & 0o022, 'Unsafe sandbox fixture ancestor.')
            if parent == self.root:
                break
        else:
            raise Failure('Fixture does not descend from the fixed sandbox.')
        return path

    def rewrite_fixture(self, relative, contents, *, mode=0o600, identity=None):
        """Rewrite an existing regular fixture only after checking the open inode."""
        require(isinstance(contents, bytes) and mode in (0o600, 0o755),
                'Invalid fixed fixture bytes or mode.')
        path = self.fixture_path(relative)
        named = private_file(path, mode)
        expected = (named.st_dev, named.st_ino)
        require(identity is None or expected == identity, 'Refusing a replaced fixture during restoration.')
        fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and
                    stat.S_IMODE(info.st_mode) == mode and
                    (info.st_dev, info.st_ino) == expected, 'Refusing an unsafe or replaced open fixture.')
            with os.fdopen(fd, 'wb') as target:
                fd = None
                target.truncate(0)
                require(target.write(contents) == len(contents), 'Incomplete fixed fixture write.')
                target.flush()
                os.fsync(target.fileno())
        finally:
            if fd is not None:
                os.close(fd)

    def restore_configs(self, before):
        """Explicit test reset only: no legacy token, pending state or service work."""
        require(self.watchdog is None and set(before) == set(CONFIGS) and
                all(isinstance(value, bytes) for value in before.values()),
                'Stop the watchdog and supply the complete saved fixture before resetting.')
        require(all(value is None for value in self.transaction_files().values()),
                'Fixture reset must not hide an unresolved legacy transaction.')
        calls = self.calls()
        for name in CONFIGS:
            self.rewrite_fixture(f'etc/config/{name}', before[name])
        require(self.snapshot() == before, 'Explicit in-sandbox fixture restoration was incomplete.')
        require(self.calls() == calls and
                all(value is None for value in self.transaction_files().values()),
                'Fixture restoration created a transaction or invoked a service.')

    @contextlib.contextmanager
    def failing_service(self, service):
        """Temporarily fail one fixed, isolated reload command, never a host init."""
        require(service in SERVICES, 'Unknown fixed fixture service.')
        relative = f'etc/init.d/{service}'
        path = self.fixture_path(relative)
        original, named = read_private(path, 0o755), private_file(path, 0o755)
        identity = named.st_dev, named.st_ino
        replacement = (b'#!/bin/sh\n'
                       b'printf \'%s %s\\n\' "$0" "$*" >> /tmp/service-calls.log\n'
                       b'case "$*" in reload|restart) exit 9 ;; enabled) exit 0 ;; *) exit 64 ;; esac\n')
        try:
            self.rewrite_fixture(relative, replacement, mode=0o755, identity=identity)
            yield
        finally:
            self.rewrite_fixture(relative, original, mode=0o755, identity=identity)

    def create_legacy_file(self, relative, contents):
        """Create ONLY a named legacy fixture; current saves never call this."""
        require(self.watchdog is None and relative in TRANSACTION_FILES and isinstance(contents, bytes),
                'Legacy fixture creation requires a stopped worker and a known transaction path.')
        path = self.fixture_path(relative)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            with os.fdopen(fd, 'wb') as target:
                fd = None
                os.fchmod(target.fileno(), 0o600)
                require(target.write(contents) == len(contents), 'Incomplete legacy fixture write.')
                target.flush()
                os.fsync(target.fileno())
        finally:
            if fd is not None:
                os.close(fd)
        private_file(path, 0o600)

    def seed_legacy_network(self, session, *, runtime=True):
        """Synthetic v2 stale-upgrade artifact, NOT the result of a config POST."""
        require(self.watchdog is None and type(runtime) is bool,
                'Stop the watchdog before injecting a synthetic legacy transaction.')
        require(all(value is None for value in self.transaction_files().values()),
                'Refusing to overwrite pre-existing legacy state.')
        owner = session.cookie.removeprefix('R3G_SESSION=')
        require(HEX64.fullmatch(owner), 'Invalid synthetic legacy fixture owner.')
        before = self.snapshot()
        created = max(1, int(time.monotonic()) - 1)
        token = 'c' * 64  # Public synthetic fixture ID; not a generated save token.
        files = {name: name in ('network', 'wireless', 'uhttpd')
                 for name in ('network', 'wireless', 'uhttpd', 'dhcp', 'firewall')}
        for name, present in files.items():
            if present:
                self.create_legacy_file(f'etc/r3g-ui/rollback/{name}', before[name])
        marker = {'version': 2, 'created': created, 'kind': 'network',
                  'confirmed': False, 'files': files}
        self.create_legacy_file('etc/r3g-ui/rollback/marker.json',
                                json.dumps(marker, separators=(',', ':')).encode())
        self.rewrite_fixture('etc/config/network', before['network'] +
                             b"\nconfig interface 'legacy_candidate'\n"
                             b"\toption proto 'none'\n\toption disabled '1'\n")
        self.rewrite_fixture('etc/config/uhttpd', before['uhttpd'] + b'\n# synthetic legacy candidate\n')
        if runtime:
            pending = {'version': 1, 'token': token, 'owner': owner, 'kind': 'network',
                       'phase': 'active', 'lan_ip': '192.168.8.1', 'error': '',
                       'created': created, 'deadline': created + 90, 'activate_at': created,
                       'activated': True, 'recovery': False, 'worker': 0, 'request_pid': 0,
                       'worker_started': 0}
            self.create_legacy_file('tmp/r3g-ui/apply.json',
                                    json.dumps(pending, separators=(',', ':')).encode())
        return before, token

    @contextlib.contextmanager
    def arp_fixture(self, contents):
        """Temporarily alter only the synthetic chroot ARP table, preserving its inode."""
        require(isinstance(contents, bytes), 'Test bug: ARP fixture contents must be bytes.')
        path = self.root / 'proc/net/arp'
        original = read_private(path, 0o600)
        named = private_file(path, 0o600)

        def rewrite(data):
            fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
            try:
                info = os.fstat(fd)
                require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and
                        stat.S_IMODE(info.st_mode) == 0o600 and
                        (info.st_dev, info.st_ino) == (named.st_dev, named.st_ino),
                        'Refusing a replaced or unsafe synthetic ARP fixture.')
                with os.fdopen(fd, 'wb') as target:
                    fd = None
                    target.truncate(0)
                    target.write(data)
                    target.flush()
                    os.fsync(target.fileno())
            finally:
                if fd is not None:
                    os.close(fd)

        try:
            rewrite(contents)
            yield
        finally:
            current = path.lstat()
            require(stat.S_ISREG(current.st_mode) and current.st_uid == 0 and current.st_nlink == 1 and
                    (current.st_dev, current.st_ino) == (named.st_dev, named.st_ino),
                    'Refusing to restore over a replaced synthetic ARP fixture.')
            rewrite(original)
            private_file(path, 0o600)

    @contextlib.contextmanager
    def dhcp_lease_fixture(self, contents):
        """Replace only the disposable chroot lease bytes, never a host lease file."""
        require(isinstance(contents, bytes), 'Test bug: DHCP lease fixture contents must be bytes.')
        path = self.root / 'tmp/dhcp.leases'
        original = read_private(path, 0o600)
        named = private_file(path, 0o600)

        def rewrite(data):
            fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
            try:
                info = os.fstat(fd)
                require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and
                        stat.S_IMODE(info.st_mode) == 0o600 and
                        (info.st_dev, info.st_ino) == (named.st_dev, named.st_ino),
                        'Refusing a replaced or unsafe synthetic DHCP lease fixture.')
                with os.fdopen(fd, 'wb') as target:
                    fd = None
                    target.truncate(0)
                    require(target.write(data) == len(data), 'Incomplete synthetic DHCP lease write.')
                    target.flush()
                    os.fsync(target.fileno())
            finally:
                if fd is not None:
                    os.close(fd)

        try:
            rewrite(contents)
            yield
        finally:
            current = path.lstat()
            require(stat.S_ISREG(current.st_mode) and current.st_uid == 0 and current.st_nlink == 1 and
                    stat.S_IMODE(current.st_mode) == 0o600 and
                    (current.st_dev, current.st_ino) == (named.st_dev, named.st_ino),
                    'Refusing to restore over a replaced synthetic DHCP lease fixture.')
            rewrite(original)
            private_file(path, 0o600)

    def expire_pending_fixture(self):
        """Legacy-only: inject an elapsed deadline in a seeded stale transaction.

        This checks expiry decisions without waiting 90 seconds. It is NOT a
        measurement of the production timer, scheduling latency or durability.
        No production clock override or test-only CGI endpoint is introduced.
        """
        require(self.watchdog is None, 'Stop the watchdog before fixture fault injection.')
        path = self.root / 'tmp/r3g-ui/apply.json'
        document = json.loads(read_private(path, 0o600))
        require(isinstance(document.get('created'), int) and document['created'] > 0,
                'Pending fixture has no valid monotonic creation timestamp.')
        document['deadline'] = document['created']
        fd = os.open(path, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, 'w', encoding='utf-8') as target:
            json.dump(document, target, separators=(',', ':'))
            target.flush()
            os.fsync(target.fileno())

    def confirm_snapshot_fixture(self):
        """Legacy-only: inject the terminal decision without claiming power loss.

        The stale-upgrade HTTP confirmation path is tested separately. This fixture
        isolates the case where cleanup/runtime metadata is lost after the
        persistent decision already exists; it does not validate NAND ordering.
        """
        require(self.watchdog is None, 'Stop the watchdog before fixture fault injection.')
        path = self.root / 'etc/r3g-ui/rollback/marker.json'
        document = json.loads(read_private(path, 0o600))
        require(document.get('version') in (1, 2) and document.get('confirmed') in (None, False),
                'Fixture snapshot is not an unconfirmed supported transaction.')
        document['confirmed'] = True
        fd = os.open(path, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, 'w', encoding='utf-8') as target:
            json.dump(document, target, separators=(',', ':'))
            target.flush()
            os.fsync(target.fileno())


def watchdog_fault_cases(h):
    """Independent real-chroot watchdog reader/progress faults; no config POSTs."""
    def encode(document):
        return json.dumps(document, separators=(',', ':')).encode()

    faults = (
        ('malformed JSON', lambda d: b'{', {}),
        ('duplicate escaped key', lambda d: encode(d).replace(b'"version":1', b'"version":1,"vers\\u0069on":1'), {}),
        ('extra field', lambda d: encode(dict(d, unexpected=1)), {}),
        ('missing field', lambda d: encode({k: v for k, v in d.items() if k != 'sequence'}), {}),
        ('unsupported version', lambda d: encode(dict(d, version=2)), {}),
        ('boolean PID', lambda d: encode(dict(d, pid=True)), {}),
        ('floating sequence', lambda d: encode(dict(d, sequence=1.0)), {}),
        ('zero sequence', lambda d: encode(dict(d, sequence=0)), {}),
        ('string timestamp', lambda d: encode(dict(d, updated_ms=str(d['updated_ms']))), {}),
        ('uppercase instance', lambda d: encode(dict(d, instance='A' * 64)), {}),
        ('stale timestamp', lambda d: encode(dict(d, updated_ms=max(1, d['updated_ms'] - WATCHDOG_MAX_AGE_MS - 1))), {}),
        ('future timestamp', lambda d: encode(dict(d, updated_ms=d['updated_ms'] + WATCHDOG_MAX_AGE_MS + 1000)), {}),
        ('1024-byte heartbeat', lambda d: encode(d).ljust(WATCHDOG_MAX_BYTES + 1, b' '), {}),
        ('empty heartbeat', lambda d: b'', {}),
        ('non-private mode', encode, {'mode': 0o644}),
        ('writable mode', encode, {'mode': 0o622}),
        ('FIFO without writer', lambda d: None, {'fifo': True}),
    )
    h.start_watchdog()
    try:
        for label, contents, options in faults:
            with h.case('watchdog heartbeat rejects ' + label), h.paused_watchdog() as stopped:
                document = dict(version=1, **dataclasses.asdict(stopped))
                document['updated_ms'] = max(1, int(time.monotonic() * 1000))
                with h.heartbeat_fixture(contents(document), **options):
                    h.assert_watchdog_frame_fault(stopped)
        # A static, arbitrary instance is not inherently invalid: the C reader
        # must compare two publications. Keep complete frames coming, but with
        # a wrong lease PID, changing instance, or non-advancing sequence.
        for fault in ('wrong_pid', 'changing_instance', 'frozen_sequence', 'regressing_sequence'):
            with h.case('watchdog progressing fixture rejects ' + fault), h.paused_watchdog() as stopped:
                with h.changing_heartbeat_fixture(stopped, fault):
                    h.assert_watchdog_progress_fault(stopped)
    finally:
        h.stop_watchdog()


def run(h):
    with h.case('unauthenticated session and request boundary'):
        response = h.cgi('session')
        require(response.data.get('authenticated') is False and response.data.get('needs_password') is True,
                'The fixture should require initial root password setup.')
        h.cgi('status', expected=401)
        h.cgi('network', expected=401)
        h.cgi('ipv6', expected=401)
        for action in ('IPv6', 'ipv%36', 'ipv6&action=session'):
            invalid = h.cgi(action, expected=400)
            require(invalid.document['error']['code'] == 'ACTION',
                    'Malformed action escaped query validation.')
        h.cgi('session', method='PUT', expected=405)
        h.cgi('session', overrides={'HTTP_HOST': None}, expected=403)
        h.cgi('session', overrides={'HTTP_ORIGIN': 'https://untrusted.example'}, expected=403)
        h.cgi('session', overrides={'HTTP_HOST': 'untrusted.example', 'HTTP_ORIGIN': None}, expected=403)
        h.cgi('session', overrides={'REMOTE_ADDR': '203.0.113.50'}, expected=403)
        h.cgi('session', overrides={'HTTPS': 'off'}, expected=403)
        h.cgi('session', overrides={'HTTP_SEC_FETCH_SITE': 'cross-site'}, expected=403)
        # HTTPS default-port spelling and DNS-name casing do not change origin.
        h.cgi('session', overrides={'HTTP_HOST': '192.168.8.1:443'})
        h.cgi('session', overrides={'HTTP_ORIGIN': 'https://192.168.8.1:443'})
        h.cgi('session', overrides={'HTTP_HOST': 'R3G.LAN:443', 'HTTP_ORIGIN': 'https://r3g.lan'})
        h.cgi('session', overrides={'HTTP_HOST': '192.168.8.1:444', 'HTTP_ORIGIN': None}, expected=403)
        h.cgi('session', overrides={'HTTP_ORIGIN': 'https://192.168.8.1/'}, expected=403)

    with h.case('strict JSON parsing, before setup, without file changes'):
        before = h.snapshot()
        shadow = read_private(h.root / 'etc/shadow', 0o600)
        # All of these stop before authentication/setup and must not consume an
        # authentication attempt or turn malformed framing into a valid write.
        for overrides, expected in (
                ({'HTTP_X_R3G_REQUEST': None}, 403),
                ({'CONTENT_TYPE': 'text/plain'}, 415),
                ({'CONTENT_LENGTH': None}, 400),
                ({'CONTENT_LENGTH': '-1'}, 400),
                ({'CONTENT_LENGTH': '+2'}, 400),
                ({'CONTENT_LENGTH': '2,2'}, 400),
                ({'CONTENT_LENGTH': '16385'}, 413),
                ({'CONTENT_LENGTH': '3'}, 400)):
            h.cgi('setup', method='POST', raw=b'{}', overrides=overrides, expected=expected)
        h.cgi('setup', method='POST', raw=b'', expected=400)
        for raw in (b'{', b'{} trailing', b'{"password":"one","password":"two"}',
                    b'{"password":"one","pass\\u0077ord":"two"}',
                    b'{"password":"bad\\u0000value"}', b'{"password":"bad\x00value"}'):
            rejected = h.cgi('setup', method='POST', raw=raw, expected=400)
            require(rejected.document['error']['code'] == 'JSON',
                    'Malformed/duplicate/NUL JSON reached password validation instead of the parser.')
        h.cgi('setup', method='POST', payload={'unexpected': True}, expected=400)
        h.cgi('setup', method='POST', raw=b' ' * 16385, expected=413)
        h.unchanged(before)
        require(read_private(h.root / 'etc/shadow', 0o600) == shadow, 'Rejected JSON changed shadow.')

    with h.case('real shadow setup, cookie flags and authenticated telemetry'):
        initial_shadow = read_private(h.root / 'etc/shadow', 0o600)
        session = h.session_from(h.cgi('setup', method='POST',
                                      payload={'password': PASSWORD, 'confirm': PASSWORD}))
        shadow = read_private(h.root / 'etc/shadow', 0o600)
        require(shadow != initial_shadow and PASSWORD.encode() not in shadow, 'Root password was not hashed in isolated shadow.')
        require(h.cgi('session', session=session).data.get('authenticated') is True, 'Cookie did not authenticate.')
        status_data = h.cgi('status', session=session).data
        require(status_data.get('model') == 'CGI fixture R3G' and status_data.get('load') == [1.0, 0.5, 0.0],
                'Status did not use the isolated ubus fixture.')
        require(status_data.get('memory', {}).get('available') == 196608 * 1024, 'Wrong synthetic /proc memory.')
        clients = status_data.get('clients')
        require(isinstance(clients, list) and len(clients) == 1 and
                clients[0].get('ip') == '192.168.8.10' and
                clients[0].get('mac') == '02:00:00:00:00:10' and
                clients[0].get('expires') == 0 and
                clients[0].get('interface') == 'lan' and
                clients[0].get('status') == 'dynamic',
                'DHCP telemetry did not retain the isolated runtime lease and real configured interface.')
        logs = h.cgi('logs', session=session).data.get('lines')
        require(isinstance(logs, list) and logs and logs[0].startswith('CGI fixture log:'), 'Logs escaped or ignored fixture.')
        for action in ('network', 'wifi', 'dhcp', 'firewall', 'system',
                       'vlan', 'ipv6', 'routes', 'dns', 'nat'):
            h.no_secrets(h.cgi(action, session=session).data)
        require(h.cgi('network', session=session).data['wan']['password_set'] is True, 'PPP secret presence was lost.')
        clone = h.cgi('mac.clone', session=session).data
        require(clone.get('mac') == '02:AB:CD:EF:01:10',
                'MAC clone did not normalize the current IPv4 management client ARP neighbor.')
        arp_header = b'IP address       HW type     Flags       HW address            Mask     Device\n'
        with h.arp_fixture(arp_header + b'192.168.8.99     0x1         0x2         02:00:00:00:00:99     *        br-lan\n'):
            missing = h.cgi('mac.clone', session=session, expected=409)
            require(missing.document['error']['code'] == 'mac_clone_unavailable',
                    'MAC clone without a matching neighbor did not fail closed.')
        with h.arp_fixture(arp_header +
                           b'192.168.8.10     0x1         0x2         02:ab:cd:ef:01:10     *        br-lan\n'
                           b'192.168.8.10     0x1         0x2         02:ab:cd:ef:01:11     *        br-lan\n'):
            ambiguous = h.cgi('mac.clone', session=session, expected=409)
            require(ambiguous.document['error']['code'] == 'mac_clone_ambiguous',
                    'MAC clone with conflicting neighbor entries did not fail closed.')
        vlan = h.cgi('vlan', session=session).data
        require([port['id'] for port in vlan['ports']] == ['lan1', 'lan2', 'wan'] and
                [port['vid'] for port in vlan['ports']] == [1, 1, 2],
                'VLAN GET did not map the R3G v1 switch0 physical ports.')
        ipv6 = h.cgi('ipv6', session=session).data
        require(ipv6['wan']['enabled'] is True and ipv6['lan']['enabled'] is True and
                ipv6['wan']['interface'] == 'wan6' and ipv6['lan']['interface'] == 'lan',
                'IPv6 GET did not separate the existing WAN/LAN interfaces.')
        routes = h.cgi('routes', session=session).data
        require(isinstance(routes['ipv4'], list) and routes['ipv4'] and
                isinstance(routes['ipv6'], list) and routes['ipv6'] and routes['routes'] == [],
                'Route GET did not expose isolated IPv4/IPv6 kernel fixtures and an empty managed route list.')
        wireless = h.cgi('wifi', session=session).data['radios']
        require(len(wireless) == 2 and all(r['disabled'] for r in wireless), 'Initial radios should be disabled.')
        require(all(i['key_set'] for r in wireless for i in r['interfaces']), 'Missing Wi-Fi key presence indicators.')

    with h.case('a FIFO lease fixture is rejected without blocking status collection'):
        lease = h.root / 'tmp/dhcp.leases'
        saved = h.root / '.dhcp-leases.before-fifo'
        private_file(lease, 0o600)
        require(not saved.exists() and not saved.is_symlink(), 'Lease backup fixture already exists.')
        lease.rename(saved)
        try:
            os.mkfifo(lease, 0o600)
            # There is deliberately no FIFO writer. A blocking open would hit
            # the per-request 15s failure bound instead of returning status.
            require(h.cgi('status', session=session).data.get('clients') == [],
                    'Non-regular lease data must not be interpreted as clients.')
        finally:
            if lease.exists() or lease.is_symlink():
                info = lease.lstat()
                require(stat.S_ISFIFO(info.st_mode) and info.st_uid == 0,
                        'Refusing to remove an unexpected replacement lease fixture.')
                lease.unlink()
            private_file(saved, 0o600)
            saved.rename(lease)
        clients = h.cgi('status', session=session).data.get('clients')
        require(isinstance(clients, list) and len(clients) == 1 and clients[0].get('name') == 'fixture-client',
                'The regular lease fixture was not restored.')

    network_change = {'wan': {'proto': 'static', 'ipaddr': '203.0.113.22', 'netmask': '255.255.255.0',
                              'gateway': '203.0.113.1', 'peerdns': False, 'dns': ['9.9.9.9']}}
    with h.case('no watchdog or heartbeat: direct network save still commits'):
        before = h.snapshot()
        require(h.watchdog is None and not (h.root / WATCHDOG_HEARTBEAT).exists(),
                'Missing-heartbeat fixture unexpectedly already has a watchdog.')
        h.save('network', session, network_change, changed=('network',))
        h.restore_configs(before)

    with h.case('CSRF, unknown fields and invalid configurations are non-mutating'):
        before = h.snapshot()
        metadata, initial_calls = h.transaction_files(), len(h.calls())
        h.cgi('system', method='POST', session=session, csrf=False,
              payload={'hostname': 'MustNotApply'}, expected=403)
        h.cgi('system', method='POST', session=session, csrf=False, overrides={'HTTP_ORIGIN': None},
              payload={'hostname': 'MustNotApply'}, expected=403)
        h.cgi('system', method='POST', session=session,
              overrides={'HTTP_X_CSRF_TOKEN': '0' * 64}, payload={'hostname': 'MustNotApply'}, expected=403)
        h.cgi('system', method='POST', session=session, payload={'unexpected': 'field'}, expected=400)
        h.start_watchdog()
        h.cgi('network', method='POST', session=session,
              payload={'lan': {'ipaddr': '192.168.8.0', 'netmask': '255.255.255.0'}}, expected=400)
        conflict_mac = '02:00:00:00:00:44'
        h.cgi('network', method='POST', session=session,
              payload={'wan': {'macaddr': conflict_mac},
                       'lan': {'macaddr': conflict_mac}}, expected=400)
        h.cgi('dhcp', method='POST', session=session, payload={'start': '100'}, expected=400)
        h.cgi('firewall', method='POST', session=session, payload={'wan_input': 'ACCEPT'}, expected=400)
        h.cgi('wifi', method='POST', session=session,
              payload={'radios': [{'id': 'nonexistent', 'disabled': False}]}, expected=400)
        unmanaged_binding = {
            'start': 100, 'limit': 50, 'leasetime': '12h', 'disabled': False, 'leases': [],
            'servers': [
                {'id': 'lan', 'interface': 'lan', 'ipaddr': '192.168.8.1',
                 'netmask': '255.255.255.0', 'gateway': '192.168.8.1',
                 'dns': [], 'start': 100, 'limit': 50, 'leasetime': '12h', 'disabled': False},
                {'id': '', 'interface': 'r3g_legacy', 'ipaddr': '192.168.10.1',
                 'netmask': '255.255.255.0', 'gateway': '192.168.10.1',
                 'dns': [], 'start': 100, 'limit': 50, 'leasetime': '12h', 'disabled': False},
            ],
        }
        before_calls = len(h.calls())
        before_transaction_files = h.transaction_files()
        binding_response = h.cgi('dhcp', method='POST', session=session,
                                  payload=unmanaged_binding, expected=400)
        require(binding_response.document['error']['code'] == 'invalid_config',
                'An unmanaged DHCP binding should be rejected by the LAN topology check.')
        require(h.transaction_files() == before_transaction_files,
                'Rejected unmanaged DHCP binding created transaction metadata.')
        require(h.calls()[before_calls:] == [],
                'Rejected unmanaged DHCP binding invoked a service.')
        h.stop_watchdog()
        h.unchanged(before)
        require(h.transaction_files() == metadata, 'A rejected write created transaction files.')
        h.assert_calls_since(initial_calls, ())
        h.no_pending(session)

    with h.case('direct libuci saves: system, DHCP reservation and offload'):
        before = h.snapshot()
        h.save('system', session,
               {'hostname': 'R3G-CI', 'timezone': 'UTC0', 'zonename': 'UTC', 'description': 'CGI integration'},
               changed=('system',))
        require(h.cgi('system', session=session).data['hostname'] == 'R3G-CI', 'System write did not round-trip.')
        h.unchanged(before, changed=('system',))
        h.start_watchdog()
        h.save('dhcp', session,
               {'start': 110, 'limit': 30, 'leasetime': '6h', 'disabled': False,
                'leases': [{'id': '', 'name': 'fixture-static', 'mac': '02:00:00:00:00:20', 'ip': '192.168.8.20'}]},
               changed=('network', 'dhcp', 'firewall'))
        h.stop_watchdog()
        dhcp = h.cgi('dhcp', session=session).data
        require(dhcp['start'] == 110 and len(dhcp['leases']) == 1 and dhcp['leases'][0]['id'] and
                dhcp['leases'][0]['ip'] == '192.168.8.20', 'New id="" static lease did not persist.')
        clients_before = h.snapshot()
        calls_before = len(h.calls())
        client_rows = h.cgi('status', session=session).data.get('clients')
        require(isinstance(client_rows, list) and len(client_rows) == 2,
                'DHCP clients did not combine the runtime lease and configured static reservation.')
        client_by_ip = {row.get('ip'): row for row in client_rows}
        require(client_by_ip.get('192.168.8.10', {}).get('status') == 'dynamic' and
                client_by_ip['192.168.8.10'].get('expires') == 0,
                'A separate static reservation changed the observed dynamic lease.')
        static_client = client_by_ip.get('192.168.8.20', {})
        require(static_client.get('status') == 'static' and
                static_client.get('interface') == 'lan' and
                'expires' in static_client and static_client['expires'] is None,
                'Reservation-only telemetry must report static with unknown expiry, not a permanent/online lease.')
        h.unchanged(clients_before)
        h.assert_calls_since(calls_before, ())
        with h.case('a matched static runtime lease keeps its observed expiry and is deduplicated'):
            observed_expiry = int(time.time()) + 1800
            observed = (f'{observed_expiry} 02:00:00:00:00:20 192.168.8.20 fixture-static *\n'
                        f'{observed_expiry} 02:00:00:00:00:20 192.168.8.20 duplicate-runtime *\n'
                        '0 02:00:00:00:00:21 192.168.10.21 legacy-runtime *\n'
                        '0 02:00:00:00:00:22 198.51.100.22 unknown-subnet *\n').encode()
            with h.dhcp_lease_fixture(observed):
                observed_rows = h.cgi('status', session=session).data.get('clients')
                require(isinstance(observed_rows, list) and len(observed_rows) == 3,
                        'Runtime/static merge did not deduplicate exact MAC+IP pairs.')
                by_ip = {row.get('ip'): row for row in observed_rows}
                static_row = by_ip.get('192.168.8.20', {})
                require(static_row.get('status') == 'static' and
                        static_row.get('interface') == 'lan' and
                        static_row.get('expires') == observed_expiry,
                        'Static classification fabricated a permanent lease or lost the observed expiry.')
                require(by_ip.get('192.168.10.21', {}).get('interface') == 'r3g_legacy' and
                        by_ip['192.168.10.21'].get('status') == 'dynamic',
                        'An active configured secondary server subnet was not attributed correctly.')
                require(by_ip.get('198.51.100.22', {}).get('interface') == '' and
                        by_ip['198.51.100.22'].get('status') == 'dynamic',
                        'An unknown subnet was assigned a fictional DHCP interface.')
            h.unchanged(clients_before)
            h.assert_calls_since(calls_before, ())
        firewall_before = h.cgi('firewall', session=session).data
        require(firewall_before['wan_input'] == 'DROP' and firewall_before['wan_forward'] == 'REJECT',
                'Firewall GET must report the actual fixture policies, not hardcoded values.')
        h.save('firewall', session, {'flow_offloading': True, 'flow_offloading_hw': False},
               changed=('firewall',))
        firewall = h.cgi('firewall', session=session).data
        require(firewall['flow_offloading'] is True and firewall['flow_offloading_hw'] is False and
                firewall['wan_input'] == 'DROP', 'Offload write did not preserve WAN policy.')
        h.start_watchdog()
        dns_payload = h.cgi('dns', session=session).data
        h.save('dns', session, dns_payload, changed=('dhcp',))
        require(h.cgi('dns', session=session).data == dns_payload,
                'Native dnsmasq direct save did not round-trip.')
        nat_payload = {'rules': [], 'dmz': {'enabled': False, 'host': ''}}
        h.save('nat', session, nat_payload, changed=('firewall',))
        nat = h.cgi('nat', session=session).data
        require(nat['rules'] == [] and nat['dmz'] == {'enabled': False, 'host': ''} and
                nat['upnp']['status'] == 'unsupported',
                'NAT direct save did not preserve the isolated unsupported-UPnP contract.')
        h.stop_watchdog()
        h.unchanged(before, changed=('system', 'dhcp', 'firewall'))
        h.no_pending(session)
        calls = h.calls()
        for line in ('/etc/init.d/system reload', '/etc/init.d/dnsmasq reload', '/etc/init.d/firewall reload'):
            require(line in calls, f'Missing isolated service invocation: {line}')

    with h.case('VLAN, IPv6 and static routes commit and reload without transactions'):
        vlan_before = h.snapshot()
        h.start_watchdog()
        vlan_calls = len(h.calls())
        vlan_payload = {'ports': [
            {'id': 'lan1', 'enabled': True, 'vid': 10, 'ipaddr': '192.168.8.1',
             'netmask': '255.255.255.0', 'macaddr': ''},
            {'id': 'lan2', 'enabled': True, 'vid': 11, 'ipaddr': '192.168.9.1',
             'netmask': '255.255.255.0', 'macaddr': ''},
            {'id': 'wan', 'enabled': True, 'vid': 12, 'ipaddr': '203.0.113.2',
             'netmask': '255.255.255.0', 'macaddr': ''},
        ]}
        h.save('vlan', session, vlan_payload, changed=('network', 'dhcp', 'firewall'))
        vlan_config = parse_uci_export(read_private(h.root / 'etc/config/network'))
        bridge = uci_section(vlan_config, 'device', 'br_lan')
        switch_vlans = sorted((int(section['options']['vlan']), section['lists']['ports'])
                              for section in vlan_config if section['type'] == 'switch_vlan')
        require(bridge['options'].get('name') == 'br-lan' and
                bridge['options'].get('type') == 'bridge' and
                bridge['lists'].get('ports') == ['eth0.10'] and
                switch_vlans == [(1, ['6t']), (2, ['6t']), (10, ['6t', '3']),
                                 (11, ['6t', '2']), (12, ['6t', '1'])] and
                uci_section(vlan_config, 'interface', 'lan')['options'].get('device') == 'br-lan' and
                uci_section(vlan_config, 'interface', 'r3g_lan2')['options'].get('device') == 'eth0.11',
                'VLAN write did not split the R3G v1 swconfig ports into separate routed VLANs.')
        h.stop_watchdog()
        h.assert_calls_since(vlan_calls, (
            '/etc/init.d/network reload', '/etc/init.d/dnsmasq reload',
            '/etc/init.d/firewall reload', '/etc/init.d/uhttpd restart'))
        h.unchanged(vlan_before, changed=('network',))
        vlan = h.cgi('vlan', session=session).data
        require(vlan['ports'] == [
            {'id': 'lan1', 'enabled': True, 'vid': 10, 'ipaddr': '192.168.8.1',
             'netmask': '255.255.255.0', 'macaddr': ''},
            {'id': 'lan2', 'enabled': True, 'vid': 11, 'ipaddr': '192.168.9.1',
             'netmask': '255.255.255.0', 'macaddr': ''},
            {'id': 'wan', 'enabled': True, 'vid': 12, 'ipaddr': '203.0.113.2',
             'netmask': '255.255.255.0', 'macaddr': ''},
        ], 'All R3G v1 VLAN fields did not round-trip.')
        h.no_pending(session)

        ipv6_before = h.snapshot()
        h.start_watchdog()
        ipv6_payload = {
            'wan': {'enabled': True, 'interface': 'wan6', 'mode': 'dhcpv6', 'prefix': '64',
                    'duid': 'random', 'ipaddr': '', 'prefixlen': '', 'gateway': '',
                    'dns': ['2001:4860:4860::8888']},
            'lan': {'enabled': True, 'mode': 'both', 'type': 'static', 'interface': 'lan', 'prefix': '64',
                    'ra_bind': 'lan', 'dns': ['2001:4860:4860::8844'],
                    'ipaddr': '2001:db8:1::1'},
        }
        invalid_calls = len(h.calls())
        invalid_metadata = h.transaction_files()
        for omitted in ('wan', 'lan'):
            missing_enabled = {'wan': dict(ipv6_payload['wan']), 'lan': dict(ipv6_payload['lan'])}
            del missing_enabled[omitted]['enabled']
            response = h.cgi('ipv6', method='POST', session=session,
                             payload=missing_enabled, expected=400)
            require(response.document['error']['code'] == 'invalid_config',
                    f'Missing {omitted}.enabled did not fail IPv6 POST validation.')
            h.unchanged(ipv6_before)
            require(h.transaction_files() == invalid_metadata,
                    f'Missing {omitted}.enabled created transaction metadata.')
        h.unchanged(ipv6_before)
        h.no_pending(session)
        h.assert_calls_since(invalid_calls, ())

        ipv6_calls = len(h.calls())
        h.save('ipv6', session, ipv6_payload, changed=('network', 'dhcp'))
        network_config = parse_uci_export(read_private(h.root / 'etc/config/network'))
        dhcp_config = parse_uci_export(read_private(h.root / 'etc/config/dhcp'))
        wan6 = uci_section(network_config, 'interface', 'wan6')
        lan = uci_section(network_config, 'interface', 'lan')
        dhcp_lan = uci_section(dhcp_config, 'dhcp', 'lan')
        require(wan6['options'].get('clientid', '').startswith('0004') and
                wan6['options'].get('reqprefix') == '64' and
                lan['options'].get('ip6addr') == '2001:db8:1::1/64' and
                'ip6assign' not in lan['options'] and
                dhcp_lan['options'].get('dhcpv6') == 'server' and
                dhcp_lan['options'].get('ra') == 'server' and
                dhcp_lan['lists'].get('dns') == ['2001:4860:4860::8844'],
                'IPv6 static LAN address/prefix or independent WAN/LAN settings were not committed.')
        h.stop_watchdog()
        h.assert_calls_since(ipv6_calls, (
            '/etc/init.d/network reload', '/etc/init.d/dnsmasq reload',
            '/etc/init.d/odhcpd reload', '/etc/init.d/uhttpd restart'))
        h.unchanged(ipv6_before, changed=('network', 'dhcp'))
        ipv6 = h.cgi('ipv6', session=session).data
        require(ipv6 == {
            'wan': {'enabled': True, 'interface': 'wan6', 'mode': 'dhcpv6', 'prefix': '64', 'duid': 'random',
                    'ipaddr': '', 'prefixlen': '', 'gateway': '',
                    'dns': ['2001:4860:4860::8888']},
            'lan': {'enabled': True, 'mode': 'both', 'type': 'static', 'interface': 'lan', 'prefix': '64',
                    'ipaddr': '2001:db8:1::1', 'ra_bind': 'lan',
                    'dns': ['2001:4860:4860::8844']},
        }, 'IPv6 enabled state, static LAN address/prefix, or WAN/LAN DNS did not round-trip.')
        h.no_pending(session)

        ipv6_disable_calls = len(h.calls())
        disabled_payload = {
            'wan': dict(ipv6_payload['wan'], enabled=False),
            'lan': dict(ipv6_payload['lan']),
        }
        h.start_watchdog()
        h.save('ipv6', session, disabled_payload, changed=('network', 'dhcp'))
        h.stop_watchdog()
        h.assert_calls_since(ipv6_disable_calls, (
            '/etc/init.d/network reload', '/etc/init.d/dnsmasq reload',
            '/etc/init.d/odhcpd reload', '/etc/init.d/uhttpd restart'))
        disabled_ipv6 = h.cgi('ipv6', session=session).data
        require(disabled_ipv6['wan']['enabled'] is False and disabled_ipv6['lan']['enabled'] is True and
                disabled_ipv6['wan']['mode'] == 'dhcpv6' and
                disabled_ipv6['lan']['ipaddr'] == '2001:db8:1::1',
                'WAN IPv6 disable did not remain independent of the configured LAN IPv6.')
        h.no_pending(session)

        relay_payload = {
            'wan': {'enabled': True, 'interface': 'wan6', 'mode': 'relay', 'prefix': 'auto',
                    'duid': 'default', 'ipaddr': '', 'prefixlen': '', 'gateway': '', 'dns': []},
            'lan': {'enabled': True, 'mode': 'stateless', 'type': 'relay', 'interface': 'lan', 'prefix': 'auto',
                    'ra_bind': 'lan', 'dns': [], 'ipaddr': ''},
        }
        h.start_watchdog()
        relay_calls = len(h.calls())
        h.save('ipv6', session, relay_payload, changed=('network', 'dhcp'))
        relay_dhcp = parse_uci_export(read_private(h.root / 'etc/config/dhcp'))
        relay_lan = uci_section(relay_dhcp, 'dhcp', 'lan')
        masters = [section for section in relay_dhcp if section['type'] == 'dhcp' and
                   section['options'].get('interface') == 'wan6' and
                   section['options'].get('master') == '1']
        require(len(masters) == 1 and
                all(masters[0]['options'].get(key) == 'relay' for key in ('dhcpv6', 'ra', 'ndp')) and
                all(relay_lan['options'].get(key) == 'relay' for key in ('dhcpv6', 'ra', 'ndp')) and
                'upstream' not in relay_lan['options'] and 'master' not in relay_lan['options'],
                'IPv6 relay did not map the upstream wan6 master and downstream LAN relay.')
        h.stop_watchdog()
        h.assert_calls_since(relay_calls, (
            '/etc/init.d/network reload', '/etc/init.d/dnsmasq reload',
            '/etc/init.d/odhcpd reload', '/etc/init.d/uhttpd restart'))
        relay_ipv6 = h.cgi('ipv6', session=session).data
        require(relay_ipv6['wan']['enabled'] is True and relay_ipv6['lan']['enabled'] is True and
                relay_ipv6['wan']['mode'] == 'relay' and relay_ipv6['lan']['type'] == 'relay',
                'IPv6 relay settings did not round-trip.')
        h.no_pending(session)

        route_specs = [
            {'id': '', 'family': 'ipv4', 'target': '198.51.100.0', 'mask': '255.255.255.0',
             'gateway': '203.0.113.1', 'metric': 25, 'interface': 'wan', 'enabled': True},
            {'id': '', 'family': 'ipv6', 'target': '2001:db8:2::', 'mask': '64',
             'gateway': '2001:db8::1', 'metric': 30, 'interface': 'wan', 'enabled': False},
        ]

        def verify_routes(data):
            actual = data['routes']
            require(len(actual) == len(route_specs), 'Managed route count did not round-trip.')
            for expected in route_specs:
                matches = [route for route in actual
                           if route.get('family') == expected['family'] and
                           route.get('target') == expected['target']]
                require(len(matches) == 1, f'Missing or duplicate managed route: {expected!r}')
                route = matches[0]
                for key in ('family', 'target', 'mask', 'gateway', 'metric', 'interface', 'enabled'):
                    require(route.get(key) == expected[key],
                            f'Route {expected["family"]} field {key} did not round-trip.')
                require(route.get('protocol') == 'static' and route.get('distance') == '—' and
                        isinstance(route.get('id'), str) and bool(route['id']),
                        'Managed route metadata was missing or malformed.')

        route_before = h.snapshot()
        h.start_watchdog()
        route_calls = len(h.calls())
        rejected_route = dict(route_specs[1], interface='wan6')
        response = h.cgi('routes', method='POST', session=session,
                         payload={'routes': [rejected_route]}, expected=409)
        require(response.document['error']['code'] == 'unsupported_route_interface',
                'A new route on an unsupported interface was not rejected.')
        h.unchanged(route_before)
        h.assert_calls_since(route_calls, ())
        h.save('routes', session, {'routes': route_specs}, changed=('network',))
        verify_routes(h.cgi('routes', session=session).data)
        h.stop_watchdog()
        h.assert_calls_since(route_calls, (
            '/etc/init.d/network reload', '/etc/init.d/uhttpd restart'))
        h.unchanged(route_before, changed=('network',))
        verify_routes(h.cgi('routes', session=session).data)
        h.no_pending(session)

    with h.case('multiple DHCP pools and both MAC blacklists update network/dhcp/firewall together'):
        before = h.snapshot()
        seeded_firewall = parse_uci_export(before['firewall'])
        seeded_rules = [section for section in seeded_firewall if section['type'] == 'rule' and
                        section['options'].get('r3g_kind') in ('dhcp4-blacklist', 'dhcp6-blacklist')]
        require(len(seeded_rules) == 2 and
                all(rule['options'].get('enabled') == '1' for rule in seeded_rules),
                'The synthetic fixture must begin with active IPv4 and IPv6 blacklist rules.')
        initial_dhcp = h.cgi('dhcp', session=session).data
        require(len(initial_dhcp['servers']) == 1 and
                initial_dhcp['servers'][0]['interface'] == 'lan' and
                all(server['interface'] != 'r3g_legacy' for server in initial_dhcp['servers']) and
                initial_dhcp['blacklist'] == {
                    'ipv4': [{'mac': '02:00:00:00:00:31', 'disabled': False}],
                    'ipv6': [{'mac': '02:00:00:00:00:32', 'disabled': False}]},
                'The pre-existing unmanaged DHCP pool was incorrectly exposed as managed.')
        multi_payload = {
            'start': 100, 'limit': 50, 'leasetime': '12h', 'disabled': False,
            'leases': initial_dhcp['leases'],
            'servers': [
                {'id': 'lan', 'interface': 'lan', 'ipaddr': '192.168.8.1',
                 'netmask': '255.255.255.0', 'gateway': '192.168.8.1',
                 'dns': ['1.1.1.1'], 'start': 100, 'limit': 50, 'leasetime': '12h', 'disabled': False},
                {'id': '', 'interface': 'r3g_lan2', 'ipaddr': '192.168.9.1',
                 'netmask': '255.255.255.0', 'gateway': '192.168.9.1',
                 'dns': ['9.9.9.9'], 'start': 100, 'limit': 50, 'leasetime': '6h', 'disabled': False},
            ],
            'blacklist': {'ipv4': [{'mac': '02:00:00:00:00:31', 'disabled': True}],
                          'ipv6': [{'mac': '02:00:00:00:00:32', 'disabled': True}]},
        }
        h.start_watchdog()
        dhcp_calls = len(h.calls())
        h.save('dhcp', session, multi_payload, changed=('network', 'dhcp', 'firewall'))
        dhcp_config = parse_uci_export(read_private(h.root / 'etc/config/dhcp'))
        firewall_config = parse_uci_export(read_private(h.root / 'etc/config/firewall'))
        network_config = parse_uci_export(read_private(h.root / 'etc/config/network'))
        second_pool = next((section for section in dhcp_config
                            if section['type'] == 'dhcp' and
                            section['options'].get('interface') == 'r3g_lan2'), None)
        require(second_pool is not None and second_pool['options'].get('r3g_managed') == '1' and
                uci_section(network_config, 'interface', 'r3g_lan2')['options'].get('device') == 'eth0.11',
                'The second independent DHCP pool or its VLAN interface was not committed.')
        rules = [section for section in firewall_config if section['type'] == 'rule' and
                 section['options'].get('r3g_kind') in ('dhcp4-blacklist', 'dhcp6-blacklist')]
        expected_rules = {
            'dhcp4-blacklist': {'mac': '02:00:00:00:00:31', 'family': 'ipv4', 'port': '67'},
            'dhcp6-blacklist': {'mac': '02:00:00:00:00:32', 'family': 'ipv6', 'port': '547'},
        }
        require(len(rules) == 2, 'Expected exactly one managed firewall rule for each DHCP family.')
        for kind, expected in expected_rules.items():
            matches = [rule for rule in rules if rule['options'].get('r3g_kind') == kind]
            require(len(matches) == 1, f'Missing or duplicate firewall rule for {kind}.')
            rule = matches[0]
            require(rule['options'].get('r3g_managed') == '1' and
                    rule['options'].get('r3g_zone') == 'lan' and
                    rule['options'].get('src') == 'lan' and
                    rule['options'].get('family') == expected['family'] and
                    rule['options'].get('proto') == 'udp' and
                    rule['options'].get('dest_port') == expected['port'] and
                    rule['options'].get('target') == 'REJECT' and
                    rule['options'].get('enabled') == '0' and
                    rule['lists'].get('src_mac') == [expected['mac']],
                    f'Disabled firewall rule for {kind} does not match the source-MAC/zone/UDP contract.')
        h.stop_watchdog()
        h.assert_calls_since(dhcp_calls, (
            '/etc/init.d/network reload', '/etc/init.d/dnsmasq reload',
            '/etc/init.d/firewall reload', '/etc/init.d/uhttpd restart'))
        h.unchanged(before, changed=('network', 'dhcp', 'firewall'))
        dhcp = h.cgi('dhcp', session=session).data
        server_by_interface = {entry['interface']: entry for entry in dhcp['servers']}
        require(len(dhcp['servers']) == 2 and set(server_by_interface) == {'lan', 'r3g_lan2'} and
                server_by_interface['lan'] == {
                    'id': 'lan', 'interface': 'lan', 'ipaddr': '192.168.8.1',
                    'netmask': '255.255.255.0', 'gateway': '192.168.8.1',
                    'dns': ['1.1.1.1'], 'start': 100, 'limit': 50,
                    'leasetime': '12h', 'disabled': False} and
                bool(server_by_interface['r3g_lan2']['id']) and
                {key: value for key, value in server_by_interface['r3g_lan2'].items() if key != 'id'} == {
                    'interface': 'r3g_lan2', 'ipaddr': '192.168.9.1',
                    'netmask': '255.255.255.0', 'gateway': '192.168.9.1',
                     'dns': ['9.9.9.9'], 'start': 100, 'limit': 50,
                    'leasetime': '6h', 'disabled': False} and
                dhcp['leases'] == initial_dhcp['leases'] and
                dhcp['blacklist'] == {
                    'ipv4': [{'mac': '02:00:00:00:00:31', 'disabled': True}],
                    'ipv6': [{'mac': '02:00:00:00:00:32', 'disabled': True}]},
                'DHCP server fields, preserved reservations or IPv4/IPv6 MAC blacklists did not round-trip.')
        h.no_pending(session)

        before_reenable = h.snapshot()
        reenable_payload = {
            'start': dhcp['start'], 'limit': dhcp['limit'], 'leasetime': dhcp['leasetime'],
            'disabled': dhcp['disabled'], 'leases': dhcp['leases'],
            'servers': [dict(server) for server in dhcp['servers']],
            'blacklist': {
                family: [dict(entry, disabled=False) for entry in entries]
                for family, entries in dhcp['blacklist'].items()
            },
        }
        h.start_watchdog()
        reenable_calls = len(h.calls())
        h.save('dhcp', session, reenable_payload, changed=('network', 'dhcp', 'firewall'))
        firewall_reenabled = parse_uci_export(read_private(h.root / 'etc/config/firewall'))
        for kind in ('dhcp4-blacklist', 'dhcp6-blacklist'):
            matches = [rule for rule in firewall_reenabled if rule['type'] == 'rule' and
                       rule['options'].get('r3g_kind') == kind]
            require(len(matches) == 1 and matches[0]['options'].get('enabled') == '1',
                    f'Reenabling {kind} did not restore firewall option enabled 1.')
        h.stop_watchdog()
        h.assert_calls_since(reenable_calls, (
            '/etc/init.d/network reload', '/etc/init.d/dnsmasq reload',
            '/etc/init.d/firewall reload', '/etc/init.d/uhttpd restart'))
        h.unchanged(before_reenable, changed=('firewall',))
        dhcp_reenabled = h.cgi('dhcp', session=session).data
        require(dhcp_reenabled['blacklist'] == {
            'ipv4': [{'mac': '02:00:00:00:00:31', 'disabled': False}],
            'ipv6': [{'mac': '02:00:00:00:00:32', 'disabled': False}]},
            'Reenabled IPv4/IPv6 blacklist entries did not round-trip as active.')
        h.no_pending(session)

    with h.case('VLAN LAN address direct save commits network and HTTPS listener'):
        before = h.snapshot()
        vlan_address_payload = {'ports': [
            {'id': 'lan1', 'enabled': True, 'vid': 10, 'ipaddr': '192.168.8.2',
             'netmask': '255.255.255.0', 'macaddr': ''},
            {'id': 'lan2', 'enabled': True, 'vid': 11, 'ipaddr': '192.168.9.1',
             'netmask': '255.255.255.0', 'macaddr': ''},
            {'id': 'wan', 'enabled': True, 'vid': 12, 'ipaddr': '203.0.113.2',
             'netmask': '255.255.255.0', 'macaddr': ''},
        ]}
        h.start_watchdog()
        calls_before = len(h.calls())
        h.save('vlan', session, vlan_address_payload, changed=('network', 'firewall', 'uhttpd'),
               lan_ip='192.168.8.2')
        changed = h.snapshot()
        require(changed['network'] != before['network'] and changed['uhttpd'] != before['uhttpd'] and
                b'192.168.8.2:443' in changed['uhttpd'] and
                b'192.168.8.1:443' not in changed['uhttpd'],
                'VLAN LAN address direct save did not commit network and HTTPS listener.')
        h.assert_calls_since(calls_before, (
            '/etc/init.d/network reload', '/etc/init.d/dnsmasq reload',
            '/etc/init.d/firewall reload', '/etc/init.d/uhttpd restart'))
        h.stop_watchdog()
        h.restore_configs(before)
        h.lan_ip = '192.168.8.1'
        h.no_pending(session)

    with h.case('DHCP direct save commits managed pools and restores test baseline explicitly'):
        before = h.snapshot()
        dhcp_before_direct_save = h.cgi('dhcp', session=session).data
        direct_save_payload = {
            'start': dhcp_before_direct_save['start'],
            'limit': dhcp_before_direct_save['limit'],
            'leasetime': dhcp_before_direct_save['leasetime'],
            'disabled': dhcp_before_direct_save['disabled'],
            'leases': dhcp_before_direct_save['leases'],
            'servers': [dict(server) for server in dhcp_before_direct_save['servers']],
            'blacklist': {
                'ipv4': [{'mac': '02:00:00:00:00:41', 'disabled': False}],
                'ipv6': [{'mac': '02:00:00:00:00:42', 'disabled': False}],
            },
        }
        direct_save_payload['servers'][0].update(ipaddr='192.168.8.2', gateway='192.168.8.2', start=101)
        h.start_watchdog()
        calls_before = len(h.calls())
        h.save('dhcp', session, direct_save_payload, changed=('network', 'dhcp', 'firewall', 'uhttpd'),
               lan_ip='192.168.8.2')
        changed = h.snapshot()
        require(changed['dhcp'] != before['dhcp'] and changed['firewall'] != before['firewall'],
                'DHCP direct save did not commit managed DHCP/firewall state.')
        h.assert_calls_since(calls_before, (
            '/etc/init.d/network reload', '/etc/init.d/dnsmasq reload',
            '/etc/init.d/firewall reload', '/etc/init.d/uhttpd restart'))
        h.stop_watchdog()
        h.restore_configs(before)
        h.lan_ip = '192.168.8.1'
        require(h.cgi('dhcp', session=session).data == dhcp_before_direct_save,
                'Explicit fixture restoration did not restore the complete DHCP GET shape.')
        h.no_pending(session)

    with h.case('LAN edits cannot orphan an existing static reservation or reuse its address'):
        before = h.snapshot()
        h.start_watchdog()
        for address in ('192.168.8.20', '192.168.9.1'):
            h.cgi('network', method='POST', session=session,
                  payload={'wan': {'gateway': '203.0.113.1'},
                           'lan': {'ipaddr': address, 'netmask': '255.255.255.0'}}, expected=400)
            h.unchanged(before)
            h.no_pending(session)
        h.stop_watchdog()

    watchdog_fault_cases(h)

    with h.case('watchdog remains independent while a paused worker surrounds a direct save'):
        before = h.snapshot()
        h.start_watchdog()
        require(h.watchdog_identity is not None and h.watchdog_identity[0] == h.watchdog.pid,
                'Heartbeat identity is not the started chroot watchdog process.')
        with h.paused_watchdog():
            # A current direct save must not consult the independent watchdog
            # or require a progressing worker.
            h.save('network', session, network_change, changed=('network',))
        h.stop_watchdog()
        h.restore_configs(before)
        h.no_pending(session)

    with h.case('service reload failure reports committed state without creating a transaction'):
        before = h.snapshot()
        h.start_watchdog()
        with h.failing_service('network'):
            failed = h.cgi('network', method='POST', session=session, payload=network_change, expected=500)
        require(failed.document['error']['code'] == 'reload_failed_committed',
                'A failed isolated reload did not report committed-state uncertainty.')
        require(h.snapshot()['network'] != before['network'],
                'Reload failure incorrectly implied that the committed UCI write was reverted.')
        h.no_pending(session)
        h.stop_watchdog()
        h.restore_configs(before)

    with h.case('synthetic legacy marker without runtime metadata: --recover restores it'):
        before = h.snapshot()
        h.seed_legacy_network(session, runtime=False)
        require(h.snapshot()['network'] != before['network'], 'Legacy recovery fixture never changed network.')
        h.recover()
        h.unchanged(before)
        h.no_pending(session)

    with h.case('synthetic legacy pending deadline rejects confirmation and watchdog restores'):
        before = h.snapshot()
        _, token = h.seed_legacy_network(session)
        require(h.snapshot()['network'] != before['network'], 'Legacy expiry fixture never changed network.')
        h.expire_pending_fixture()
        expired = h.cgi('apply.confirm', method='POST', session=session,
                        payload={'token': token}, expected=409)
        require(expired.document['error']['code'] == 'apply_expired',
                'An elapsed deadline was not rejected by the expiry check.')
        h.start_watchdog(wait_ready=False)
        h.wait_pending(session, active=False)
        h.wait_heartbeat()
        h.stop_watchdog()
        h.unchanged(before)
        h.no_pending(session)

    with h.case('Wi-Fi direct save persists only the intended configuration'):
        before = h.snapshot()
        h.start_watchdog()
        h.save('wifi', session,
               {'radios': [{'id': 'radio0', 'channel': '6', 'country': 'US', 'disabled': False,
                            'interfaces': [{'id': 'default_radio0', 'ssid': 'CGI-Changed',
                                            'encryption': 'psk2', 'key': 'UpdatedWifi123!',
                                            'disabled': False}]}]},
               changed=('wireless',))
        h.stop_watchdog()
        h.no_pending(session)
        after = h.unchanged(before, changed=('wireless',))
        require(after['wireless'] != before['wireless'], 'Confirmed wireless change did not persist.')
        wireless = h.cgi('wifi', session=session).data
        h.no_secrets(wireless)
        radio = next(r for r in wireless['radios'] if r['id'] == 'radio0')
        require(radio['disabled'] is False and radio['interfaces'][0]['ssid'] == 'CGI-Changed', 'Wi-Fi did not round-trip.')
        require('/sbin/wifi reload' in h.calls(), 'Wi-Fi activation did not reach the isolated stub.')

    with h.case('LAN address direct save takes effect without a transaction token'):
        before = h.snapshot()
        h.start_watchdog()
        h.save('network', session,
               {'wan': {'gateway': '203.0.113.1'},
                'lan': {'ipaddr': '192.168.8.2', 'netmask': '255.255.255.0'}},
               changed=('network', 'uhttpd'), lan_ip='192.168.8.2')
        # Deliberately issue a new login at the new address: this remains an
        # application-layer host/cookie check, not a uhttpd/browser test.
        fresh = h.session_from(h.cgi('login', method='POST', payload={'password': PASSWORD}))
        require(fresh.cookie != session.cookie, 'Fresh login did not issue independent credentials.')
        description = h.cgi('apply.status', session=fresh).data
        require(description == {'pending': False},
                'A fresh login after a direct LAN save saw legacy transaction state.')
        h.stop_watchdog()
        h.no_pending(fresh)
        after = h.unchanged(before, changed=('network', 'uhttpd'))
        require(after['network'] != before['network'] and b'192.168.8.2:443' in after['uhttpd'],
                'Direct LAN address and HTTPS listener were not committed together.')
        h.restore_configs(before)
        h.lan_ip = '192.168.8.1'
        session = fresh

    with h.case('synthetic legacy confirmed marker survives runtime loss and boot cleanup'):
        before = h.snapshot()
        h.seed_legacy_network(session)
        committed = h.snapshot()
        require(committed['network'] != before['network'], 'Legacy confirmation fixture never changed network.')
        h.confirm_snapshot_fixture()
        runtime = h.root / 'tmp/r3g-ui/apply.json'
        private_file(runtime, 0o600)
        runtime.unlink()
        h.recover()
        h.unchanged(committed)
        h.no_pending(session)
        h.restore_configs(before)

    with h.case('password change revokes old sessions and logout revokes server state'):
        other = h.session_from(h.cgi('login', method='POST', payload={'password': PASSWORD}))
        updated = h.session_from(h.cgi('password', method='POST', session=session,
                                      payload={'current': PASSWORD, 'password': NEXT_PASSWORD, 'confirm': NEXT_PASSWORD}))
        require(updated.cookie not in (session.cookie, other.cookie), 'Password change did not rotate the session.')
        for revoked in (session, other):
            require(h.cgi('session', session=revoked).data.get('authenticated') is False, 'Old session survived password change.')
            h.cgi('status', session=revoked, expected=401)
        require(h.cgi('session', session=updated).data.get('authenticated') is True, 'New session is invalid.')
        h.cgi('logout', method='POST', session=updated, payload={})
        require(h.cgi('session', session=updated).data.get('authenticated') is False, 'Logout did not revoke server session.')
        h.cgi('status', session=updated, expected=401)
        normal = h.session_from(h.cgi('login', method='POST', payload={'password': NEXT_PASSWORD}))
        require(h.cgi('session', session=normal).data.get('authenticated') is True, 'Normal crypt login with new password failed.')

    # MUST remain last: rate limiting intentionally leaves this fixture locked.
    with h.case('five failed logins are rejected and the sixth is rate limited'):
        for _ in range(5):
            h.cgi('login', method='POST', payload={'password': 'WrongFixturePassword!'},
                  overrides={'REMOTE_ADDR': '192.168.8.20'}, expected=401)
        h.cgi('login', method='POST', payload={'password': 'WrongFixturePassword!'},
              overrides={'REMOTE_ADDR': '192.168.8.20'}, expected=429)
        h.cgi('login', method='POST', payload={'password': NEXT_PASSWORD},
              overrides={'REMOTE_ADDR': '192.168.8.20'}, expected=429)


def main():
    harness = None
    try:
        require(len(sys.argv) == 2, 'Only the wrapper-created fixed root is accepted.')
        harness = Harness(check_root(sys.argv[1]))
        print('Application-layer CGI + real libuci/crypt; services/telemetry are isolated stubs. Not a TLS or router test.', flush=True)
        run(harness)
        print(f'PASS: {harness.count} isolated CGI requests; direct-save commit/reload and synthetic legacy-recovery assertions completed.', flush=True)
        return 0
    except (Failure, OSError, ValueError, KeyError, TypeError, StopIteration, subprocess.SubprocessError) as error:
        step = harness.step if harness is not None else 'sandbox validation'
        print(f'FAIL [{step}]: {error}', file=sys.stderr, flush=True)
        return 1
    finally:
        if harness is not None:
            try:
                harness.stop_watchdog()
            except (Failure, OSError, subprocess.SubprocessError) as error:
                # Do not turn a cleanup failure into a passing process exit.
                print(f'FAIL [watchdog cleanup]: {error}', file=sys.stderr, flush=True)
                raise SystemExit(1)
            finally:
                harness.transcript.close()


if __name__ == '__main__':
    sys.exit(main())
