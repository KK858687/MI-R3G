#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run only via sudo bash tests/cgi-sandbox.sh on an Ubuntu development host.

The driver stays OUTSIDE chroot; every backend invocation, including watchdog
and recovery, is ['chroot', fixed_root, '/www/cgi-bin/r3g-api', ...]. Nothing
executes the backend against host /etc. Injected HTTPS CGI variables do NOT test
TLS/uhttpd, real network reloads, procd, NAND or real power-loss durability.
Ordinary POSTs are direct saves. Multi-WAN also tests its internal rollback;
apply.confirm/apply.revert run only against seeded legacy transactions.
"""

import contextlib
import dataclasses
import hashlib
import http.cookies
import json
import os
import pathlib
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time


PROJECT = pathlib.Path(__file__).resolve().parent.parent
EXPECTED_ROOT = PROJECT / 'build' / 'cgi-sandbox'
CGI = '/www/cgi-bin/r3g-api'
MARKER = '.created-by-r3g-cgi-sandbox-v1'
CONFIGS = ('network', 'wireless', 'dhcp', 'firewall', 'uhttpd', 'system', 'mwan3', 'ddns', 'upnpd')
SERVICES = ('network', 'uhttpd', 'dnsmasq', 'firewall', 'system', 'odhcpd')
SMARTDNS_FIXTURES = {
    'config': ('etc/config/smartdns', 0o600),
    'init': ('etc/init.d/smartdns', 0o755),
    'binary': ('usr/sbin/smartdns', 0o755),
    'filter': ('usr/sbin/r3g-dns-filter', 0o755),
    'intercept': ('usr/sbin/r3g-dns-intercept', 0o755),
}
SMARTDNS_RULES = 'etc/smartdns/conf.d/r3g-ui.conf'
SMARTDNS_FILTER = 'etc/smartdns/r3g-filter.conf'
DNS_INTERCEPT_RULES = 'var/run/r3g-dns-intercept/rules.nft'
SMARTDNS_FAILURES = ('init', 'filter', 'intercept')
DNS_FILTER_KEYS = ('blacklist_urls', 'whitelist_urls', 'blacklist_domains', 'whitelist_domains')
NAT_POLICY_FILE = 'etc/r3g-ui/nat-policies.json'
NAT_POLICY_CANDIDATE = 'tmp/r3g-ui/nat-policies.candidate'
NAT_FW4 = 'sbin/fw4'
NAT_RULESET = 'usr/share/firewall4/templates/ruleset.uc'
NAT_TEMPLATE = 'usr/share/firewall4/templates/r3g-nat.uc'
NAT_PROBE = '.nat-policy-fixture'
NAT_OUTCOME = f'{NAT_PROBE}/outcome'
NAT_CHECKED = f'{NAT_PROBE}/checked.json'
NAT_PREVIOUS = f'{NAT_PROBE}/previous.json'
NAT_RELOADED = f'{NAT_PROBE}/reloaded.json'
MULTIWAN_OUTCOME = '.multiwan-outcome'
SWITCH_CHECKS = tuple(f'/sbin/swconfig dev switch0 vlan {vid} get ports' for vid in (1, 2, 3)) + tuple(
    f'/sbin/swconfig dev switch0 port {port} get pvid' for port in (1, 2, 3))
IPV6_GROUP_FILE = 'etc/r3g-ui/ipv6-groups.json'
MAC_GROUP_FILE = 'etc/r3g-ui/mac-groups.json'
NAT_FIXTURE_DIRS = ('usr/share', 'usr/share/firewall4', 'usr/share/firewall4/templates', NAT_PROBE)
NAT_FIXTURE_FILES = (NAT_POLICY_FILE, NAT_POLICY_CANDIDATE, NAT_FW4, NAT_RULESET, NAT_TEMPLATE,
                     NAT_OUTCOME, NAT_CHECKED, NAT_PREVIOUS, NAT_RELOADED,
                     IPV6_GROUP_FILE, MAC_GROUP_FILE)
NAT_RULESET_WITH_HOOK = b'{% include("r3g-nat.uc") %}\n'
NAT_FW4_SCRIPT = b'''#!/bin/sh
umask 077
printf '%s %s\\n' "$0" "$*" >> /tmp/service-calls.log || exit 64
[ "$#" -eq 1 ] && read -r outcome < /.nat-policy-fixture/outcome || exit 64
candidate=/tmp/r3g-ui/nat-policies.candidate
saved=/etc/r3g-ui/nat-policies.json
candidate_flag=${R3G_NAT_CANDIDATE-}
if [ "$outcome" = time ]; then
    [ -z "${R3G_NAT_CANDIDATE+x}" ] || exit 65
    candidate=/tmp/r3g-ui/time-groups.candidate
    saved=/etc/r3g-ui/time-groups.json
    candidate_flag=${R3G_TIME_GROUP_CANDIDATE-}
fi
case "$1" in
    check)
        [ "$candidate_flag" = 1 ] && [ -s "$candidate" ] || exit 65
        /usr/bin/cat "$candidate" > /.nat-policy-fixture/checked.json || exit 66
        if [ -e "$saved" ]; then
            /usr/bin/cat "$saved" > /.nat-policy-fixture/previous.json || exit 66
        else
            : > /.nat-policy-fixture/previous.json || exit 66
        fi
        [ "$outcome" != check ] || exit 9
        ;;
    reload)
        if [ "$outcome" = multiwan ]; then
            [ -s /etc/r3g-ui/rollback/marker.json ] || exit 67
            for name in network dhcp firewall mwan3; do
                [ -s "/etc/r3g-ui/rollback/$name" ] || exit 67
            done
            exit 0
        fi
        [ -z "${R3G_NAT_CANDIDATE+x}${R3G_TIME_GROUP_CANDIDATE+x}" ] && [ ! -e "$candidate" ] && [ -s "$saved" ] || exit 65
        /usr/bin/cat "$saved" > /.nat-policy-fixture/reloaded.json || exit 66
        [ "$outcome" != reload ] || exit 9
        ;;
    *) exit 64 ;;
esac
'''
MULTIWAN_RELOAD = ('/etc/init.d/network reload', *SWITCH_CHECKS, '/sbin/fw4 reload',
                   '/etc/init.d/dnsmasq reload', '/etc/init.d/mwan3 restart')
FIREWALL_ENABLED = '/etc/init.d/firewall enabled'
SAVE_CALLS = {
    # Fixed service sequences for successful saves from the default fixture.
    'network': ('/etc/init.d/network reload', '/etc/init.d/dnsmasq reload',
                '/etc/init.d/uhttpd restart'),
    'wifi': ('/sbin/wifi reload',),
    'dhcp': ('/etc/init.d/network reload', '/etc/init.d/dnsmasq reload',
             '/etc/init.d/firewall reload', '/etc/init.d/uhttpd restart'),
    'vlan': ('/etc/init.d/network reload', '/etc/init.d/dnsmasq reload',
             '/etc/init.d/firewall reload', '/etc/init.d/uhttpd restart'),
    'ipv6': ('/etc/init.d/network reload', '/etc/init.d/dnsmasq reload',
             '/etc/init.d/odhcpd reload', '/etc/init.d/firewall reload', '/etc/init.d/uhttpd restart'),
    'routes': ('/etc/init.d/network reload', '/etc/init.d/uhttpd restart'),
    'dns': ('/etc/init.d/dnsmasq reload',),
    'nat': (FIREWALL_ENABLED, '/etc/init.d/firewall reload'),
    'nat.policies': (FIREWALL_ENABLED, '/sbin/fw4 check', '/sbin/fw4 reload'),
    'multiwan': (FIREWALL_ENABLED, *MULTIWAN_RELOAD),
    'ipv6.groups': (),
    'mac.groups': (),
    'firewall': ('/etc/init.d/firewall reload',),
    'system': ('/etc/init.d/system reload',),
}
# Deliberately public ASCII test strings, never real administrator credentials.
PASSWORD = 'TestPass123!'
NEXT_PASSWORD = 'NextPass123!'
SECRETS = (PASSWORD, NEXT_PASSWORD, 'FixturePppSecret', 'FixtureWifi0Secret',
           'FixtureWifi1Secret', 'UpdatedWifi123!', 'SecondFixturePppSecret')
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
                     'etc/r3g-ui/rollback/mwan3', 'tmp/r3g-ui/apply.json', 'tmp/r3g-ui/ordinary.backup')


class Failure(Exception):
    pass


class HeartbeatReplaced(Failure):
    """The watchdog replaced the file after the reader opened it."""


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
        """Read the live fixture configs for comparison independently of rollback files."""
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

    def save(self, action, session, payload, *, changed=(), lan_ip=None, expected_calls=None):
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
        self.assert_calls_since(calls, SAVE_CALLS[action] if expected_calls is None else expected_calls)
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
            require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink <= 1 and
                    stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size <= WATCHDOG_MAX_BYTES,
                    'Unsafe or oversized open watchdog heartbeat file.')
            if info.st_nlink == 0:
                raise HeartbeatReplaced('Watchdog replaced the open heartbeat file.')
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
            except HeartbeatReplaced:
                # An atomic publish can unlink the open inode before fstat.
                time.sleep(0.05)
                continue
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
        allowed.update(f'.smartdns-fixture/{name}' for name in (*SMARTDNS_FIXTURES, '.ready'))
        allowed.update(f'.smartdns-fixture/{name}.fail' for name in SMARTDNS_FAILURES)
        allowed.update(path for path, _ in SMARTDNS_FIXTURES.values())
        allowed.update((SMARTDNS_FILTER, SMARTDNS_RULES))
        allowed.update(NAT_FIXTURE_DIRS)
        allowed.update(NAT_FIXTURE_FILES)
        allowed.add(MULTIWAN_OUTCOME)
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

    @contextlib.contextmanager
    def nat_policy_fixtures(self):
        """Create synthetic firewall hooks and observations only in the fresh chroot."""
        require(self.root == EXPECTED_ROOT and self.watchdog is None,
                'NAT policy fixtures require the fixed sandbox and a stopped watchdog.')

        def remove(path):
            try:
                private_file(path)
            except FileNotFoundError:
                return
            path.unlink()

        with contextlib.ExitStack() as cleanup:
            for relative in NAT_FIXTURE_DIRS:
                path = self.fixture_path(relative)
                try:
                    info = path.lstat()
                except FileNotFoundError:
                    path.mkdir(mode=0o700)
                    cleanup.callback(path.rmdir)
                    info = path.lstat()
                else:
                    require(relative != NAT_PROBE, f'NAT policy fixture already exists: {relative}')
                require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                        f'Unsafe NAT policy fixture directory: {relative}')
            paths = {relative: self.fixture_path(relative) for relative in NAT_FIXTURE_FILES}
            for relative, path in paths.items():
                try:
                    path.lstat()
                except FileNotFoundError:
                    continue
                raise Failure(f'NAT policy fixture already exists: {relative}')

            for relative, mode, data in (
                    (NAT_FW4, 0o755, NAT_FW4_SCRIPT),
                    (NAT_RULESET, 0o600, b'{# ruleset without the R3G NAT hook #}\n'),
                    (NAT_TEMPLATE, 0o600, b'{# synthetic template; fw4 is a stub #}\n'),
                    (NAT_OUTCOME, 0o600, b'ok\n')):
                path = paths[relative]
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
                cleanup.callback(remove, path)
                with os.fdopen(fd, 'wb') as target:
                    os.fchmod(target.fileno(), mode)
                    require(target.write(data) == len(data), f'Incomplete NAT policy fixture: {relative}')
                private_file(path, mode)
            for relative in (NAT_POLICY_FILE, NAT_POLICY_CANDIDATE, NAT_CHECKED, NAT_PREVIOUS, NAT_RELOADED,
                             IPV6_GROUP_FILE, MAC_GROUP_FILE):
                cleanup.callback(remove, paths[relative])
            yield

    def install_smartdns_fixtures(self):
        """Expose the stub service and instrumented local renderers in chroot."""
        require(self.watchdog is None, 'Stop the watcher before exposing service fixtures.')
        require(read_private(self.fixture_path('.smartdns-fixture/.ready'), 0o600) ==
                b'r3g-smartdns-fixtures-v3\n', 'Missing SmartDNS fixture staging marker.')
        copies = []
        for name, (relative, mode) in SMARTDNS_FIXTURES.items():
            source = self.fixture_path(f'.smartdns-fixture/{name}')
            target = self.fixture_path(relative)
            require(not os.path.lexists(target), f'Refusing to replace an active fixture: {relative}')
            copies.append((target, mode, read_private(source, 0o600)))
        for target, mode, contents in copies:
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
            with os.fdopen(fd, 'wb') as out:
                os.fchmod(out.fileno(), mode)
                require(out.write(contents) == len(contents), 'Incomplete SmartDNS fixture write.')
            private_file(target, mode)

    @contextlib.contextmanager
    def failing_smartdns(self, name):
        require(name in SMARTDNS_FAILURES and self.watchdog is None,
                'Invalid SmartDNS failure fixture or running watcher.')
        relative = f'.smartdns-fixture/{name}.fail'
        path = self.fixture_path(relative)
        require(read_private(path, 0o600) == b'0\n', 'SmartDNS failure already enabled.')
        named = private_file(path, 0o600)
        identity = named.st_dev, named.st_ino
        try:
            self.rewrite_fixture(relative, b'1\n', identity=identity)
            yield
        finally:
            self.rewrite_fixture(relative, b'0\n', identity=identity)

    @contextlib.contextmanager
    def boot_syslog(self):
        """Capture one recovery process's syslog locally; never connect to the host log."""
        require(self.root == EXPECTED_ROOT and self.watchdog is None,
                'Boot log capture requires the fixed sandbox and a stopped watcher.')
        dev = os.open(self.root / 'dev', os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(dev)
            require(info.st_uid == 0 and not info.st_mode & 0o022, 'Unsafe sandbox dev directory.')
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
                # Avoid the AF_UNIX pathname limit on deeply nested CI checkouts.
                receiver.bind(f'/proc/self/fd/{dev}/log')
                receiver.settimeout(1)
                try:
                    yield receiver
                finally:
                    os.unlink('log', dir_fd=dev)
        finally:
            os.close(dev)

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
        """Seed a named transaction file for an explicit recovery fixture."""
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


def exercise_smartdns(h, session):
    filter_call = '/usr/sbin/r3g-dns-filter apply'
    status_call = '/usr/sbin/r3g-dns-filter status'
    intercept_call = '/usr/sbin/r3g-dns-intercept'
    firewall_call = '/etc/init.d/firewall reload'
    service_calls = ('/etc/init.d/smartdns reload', '/etc/init.d/dnsmasq reload')
    dns_calls = (filter_call, *service_calls)
    managed_calls = (*dns_calls, intercept_call, firewall_call)

    def read(relative):
        return read_private(h.root / relative, 0o600)

    def dns_state():
        state = h.snapshot()
        for path in ('etc/config/smartdns', SMARTDNS_RULES, SMARTDNS_FILTER, DNS_INTERCEPT_RULES):
            try:
                state[path] = read(path)
            except FileNotFoundError:
                state[path] = None
        return state

    def settings():
        offset = len(h.calls())
        data = h.cgi('dns', session=session).data
        h.assert_calls_since(offset, (status_call,) if any(data.get(key) for key in (
            'blacklist_subscriptions', 'whitelist_subscriptions')) else ())
        return data

    def save_dns(payload, calls=dns_calls):
        h.save('dns', session, payload, changed=('dhcp',), expected_calls=calls)

    def post_error(payload, status, code, calls=()):
        offset = len(h.calls())
        response = h.cgi('dns', method='POST', session=session, payload=payload, expected=status)
        require(response.document['error']['code'] == code,
                f'Unexpected DNS error code: {response.document["error"]!r}.')
        h.assert_calls_since(offset, calls)
        h.no_pending(session)

    def dnsmasq():
        sections = parse_uci_export(read('etc/config/dhcp'))
        matches = [section for section in sections if section['type'] == 'dnsmasq']
        require(len(matches) == 1, 'Expected one isolated dnsmasq section.')
        return matches[0]

    def verify_dualstack(block):
        data = settings()
        smart = uci_section(parse_uci_export(read('etc/config/smartdns')), 'smartdns', 'main')
        flag = '1' if block else '0'
        require(data.get('dualstack') is True and data.get('block_aaaa') is block and
                data.get('upstream_port') == 6053 and smart['options'].get('port') == '6053' and
                smart['options'].get('r3g_dualstack') == '1' and
                smart['options'].get('force_aaaa_soa') == flag and
                dnsmasq()['options'].get('filter_aaaa') == flag and
                smart['options'].get('dualstack_ip_selection') == ('0' if block else '1') and
                (b'dualstack-ip-selection no' if block else b'dualstack-ip-selection yes')
                in read(SMARTDNS_RULES).splitlines(),
                'Stored dual-stack preference, effective selection, AAAA policy or fixed port disagree.')
        return smart

    def verify_interception(lan2='eth0.11'):
        data = settings()
        main = dnsmasq()
        require(data.get('intercept') is True and main['options'].get('r3g_dns_intercept') == '1' and
                main['options'].get('noresolv') == '1' and
                main['lists'].get('server') == ['127.0.0.1#6053'],
                'Interception did not retain the dnsmasq-to-SmartDNS contract.')
        fragment = read(DNS_INTERCEPT_RULES)
        expected = {
            b'iifname "br-lan" meta l4proto { tcp, udp } th dport 53 jump r3g_dns_redirect',
            f'iifname "{lan2}" meta l4proto {{ tcp, udp }} th dport 53 jump r3g_dns_redirect'.encode(),
        }
        statements = {line.strip() for line in fragment.splitlines()}
        require({line for line in statements if line.startswith(b'iifname ')} == expected,
                'Interception fragment did not scope plain DNS capture to the two LAN devices.')
        require(b'meta l4proto { tcp, udp } fib daddr . mark . iif type != '
                b'{ local, broadcast, multicast, anycast } counter redirect to :53' in statements and
                b'counter return' not in fragment,
                'Expected LAN-wide TCP/UDP interception excluding local and group destinations.')
        return fragment

    def verify_interception_off():
        require(settings().get('intercept') is False and
                dnsmasq()['options'].get('r3g_dns_intercept') == '0' and
                not os.path.lexists(h.root / DNS_INTERCEPT_RULES),
                'Disabling interception left enabled UCI or stale runtime rules.')

    lists = {
        'blacklist_urls': ['https://lists.example.com/blocked.txt'],
        'whitelist_urls': ['https://lists.example.net/allowed.txt'],
        'blacklist_domains': ['Blocked.Example', 'deep.allowed.blocked.example'],
        'whitelist_domains': ['allowed.blocked.example'],
    }
    url_prefix = 'https://lists.example.com/'
    max_url = url_prefix + 'a' * (512 - len(url_prefix))
    max_domain = '.'.join(('a' * 63, 'b' * 63, 'c' * 63, 'd' * 61))

    with h.case('SmartDNS defaults and validation preserve UCI and generated files'):
        h.install_smartdns_fixtures()
        initial = settings()
        require(initial.get('mode') == 'udp' and initial.get('cache_size') == 1500 and
                initial.get('upstream_port') == 6053 and initial.get('dualstack') is False and
                initial.get('block_aaaa') is False and initial.get('intercept') is False and
                all(initial.get(key) == [] for key in (*DNS_FILTER_KEYS,
                                                       'blacklist_subscriptions', 'whitelist_subscriptions')),
                'Installed but inactive SmartDNS changed the default DNS settings.')
        before = dns_state()
        post_error({'intercept': True}, 409, 'dns_acceleration_unavailable')
        require(dns_state() == before, 'Interception without active SmartDNS mutated DNS state.')
        for invalid_payload in (
            {'routing': initial['routing']},
            {'upstream_port': 53}, {'upstream_port': 6054},
            {'cache_size': -1}, {'cache_size': 65536}, {'dualstack': 'true'},
            {'intercept': 1}, {'blacklist_urls': 'https://lists.example.com/one'},
            {'blacklist_urls': ['http://lists.example.com/one']},
            {'whitelist_urls': ['https://lists.example.com:6053/one']},
            {'blacklist_urls': [max_url + 'a']}, {'whitelist_urls': [max_url, max_url]},
            {'blacklist_domains': ['bad..example']},
            {'blacklist_domains': ['a' * 64 + '.example']},
            {'whitelist_domains': [max_domain + 'd']},
            {'whitelist_domains': ['Allowed.Example', 'allowed.example']},
            *({key: [f'https://lists.example.com/{i}' for i in range(16)]}
              for key in DNS_FILTER_KEYS if key.endswith('_urls')),
            *({key: [f'd{i}.example' for i in range(65)]}
              for key in DNS_FILTER_KEYS if key.endswith('_domains')),
        ):
            post_error(invalid_payload, 400, 'invalid_config')
            require(dns_state() == before, f'Rejected DNS write mutated state: {invalid_payload!r}.')

    with h.case('SmartDNS persists lists and AAAA blocking takes precedence over dual-stack selection'):
        save_dns({'enabled': True, 'mode': 'multi', 'upstreams': ['192.0.2.53', '2001:db8::53'],
                  'dualstack': True, 'block_aaaa': False, 'upstream_port': 6053, **lists})
        smart = verify_dualstack(False)
        data = settings()
        require(data.get('mode') == 'multi' and data.get('upstreams') == ['192.0.2.53', '2001:db8::53'] and
                 data.get('cache_size') == 1500 and data.get('intercept') is False,
                 'SmartDNS mode, upstreams, cache and interception did not round-trip.')
        upstreams = [section['options'] for section in parse_uci_export(read('etc/config/smartdns'))
                     if section['type'] == 'server']
        require(len(upstreams) == 2 and all(row.get('set_mark') == '268435456' for row in upstreams) and
                data['routing']['smartdns_marked'] is True and data['routing']['smartdns_policy'] is False,
                'SmartDNS upstream marks and the inactive Multi-WAN policy were misreported.')
        require(smart['lists'].get('conf_files') == ['/' + SMARTDNS_RULES] and
                f'conf-file /{SMARTDNS_FILTER}'.encode() in read(SMARTDNS_RULES).splitlines(),
                'SmartDNS did not include the managed filter file.')
        filter_rules = read(SMARTDNS_FILTER)
        require([line for line in filter_rules.splitlines() if line.startswith(b'address ')] ==
                [b'address /allowed.blocked.example/-', b'address /blocked.example/#'],
                'Manual filter rules did not honor the whitelist under a blocked parent.')
        save_dns({'block_aaaa': True, 'cache_size': 0})
        smart = verify_dualstack(True)
        require(settings().get('cache_size') == 0 and smart['options'].get('cache_size') == '0',
                'Minimum SmartDNS cache size did not round-trip.')
        require(b'address /allowed.blocked.example/-4' in read(SMARTDNS_FILTER).splitlines(),
                'The whitelist exception did not retain AAAA blocking.')
        save_dns({'block_aaaa': False, 'cache_size': 65535})
        smart = verify_dualstack(False)
        data = settings()
        require(data.get('cache_size') == 65535 and smart['options'].get('cache_size') == '65535',
                'Maximum SmartDNS cache size did not round-trip.')
        for key, values in lists.items():
            require(data.get(key) == values and smart['lists'].get('r3g_' + key) == values,
                    f'Omitted {key} failed to persist in API and committed UCI.')

        max_lists = {key: [f'https://lists.example.com/{i}' if key.endswith('_urls') else f'd{i}.example'
                           for i in range(15 if key.endswith('_urls') else 64)]
                     for key in DNS_FILTER_KEYS}
        max_lists['blacklist_urls'][0] = max_url
        max_lists['blacklist_domains'][0] = max_domain
        save_dns(max_lists)
        data = settings()
        require(all(data.get(key) == values for key, values in max_lists.items()),
                'DNS filter entries at the supported count limits did not round-trip.')
        save_dns({key: [] for key in DNS_FILTER_KEYS})
        data = settings()
        require(all(data.get(key) == [] for key in DNS_FILTER_KEYS) and
                b'conf-file ' not in read(SMARTDNS_RULES) and b'address ' not in read(SMARTDNS_FILTER),
                'Clearing all lists left old filter configuration or generated rules.')
        save_dns(lists)
        before = dns_state()
        post_error({'upstream_port': 6054}, 400, 'invalid_config')
        require(dns_state() == before, 'Changing the fixed port mutated active SmartDNS state.')

    with h.case('SmartDNS named subscriptions preserve disabled entries and the legacy URL view'):
        active = {'name': 'Primary list', 'url': lists['blacklist_urls'][0], 'enabled': True}
        disabled = {'name': 'Paused list', 'url': 'https://lists.example.com/paused.txt', 'enabled': False}
        save_dns({'blacklist_subscriptions': [active, disabled]})
        data = settings()
        actual = [{key: item.get(key) for key in active} for item in data['blacklist_subscriptions']]
        smart = uci_section(parse_uci_export(read('etc/config/smartdns')), 'smartdns', 'main')
        require(actual == [active, disabled] and data['blacklist_urls'] == [active['url']] and
                smart['lists'].get('r3g_blacklist_urls') == [active['url']] and
                smart['lists'].get('r3g_blacklist_disabled_urls') == [disabled['url']],
                'Named subscription state disagrees with the legacy API or committed UCI.')
        # Seed an offline cache for the paused entry only. A successful status
        # read after unlocking must bind its metadata to that URL, not row 0.
        source = hashlib.sha256(disabled['url'].encode()).hexdigest()
        metadata = (f'# r3g-cache {source} paused.example\n'
                    f'# r3g-meta {source} 1 1735689600\n').encode()
        h.rewrite_fixture(SMARTDNS_FILTER, read(SMARTDNS_FILTER) + metadata)
        first, paused = settings()['blacklist_subscriptions']
        require(first['count'] is None and first['updated_at'] is None and
                paused['count'] == 1 and paused['updated_at'] == 1735689600,
                'Subscription status did not report cached metadata for the paused URL alone.')
        before = dns_state()
        post_error({'blacklist_subscriptions': [active, {**disabled, 'url': active['url']}]},
                   400, 'invalid_config')
        post_error({'blacklist_subscriptions': [active], 'blacklist_urls': [active['url']]},
                   400, 'invalid_config')
        post_error({'blacklist_urls': max_lists['blacklist_urls']}, 400, 'invalid_config')
        require(dns_state() == before, 'Rejected subscription writes mutated DNS state.')
        save_dns({'blacklist_urls': [active['url']]})
        require([{key: item.get(key) for key in disabled}
                 for item in settings()['blacklist_subscriptions']] == [active, disabled],
                'A legacy URL save removed a named disabled subscription.')
        require(b'address /paused.example/#' not in read(SMARTDNS_FILTER) and
                source.encode() in read(SMARTDNS_FILTER),
                'A disabled subscription must retain cached data without applying its rules.')
        save_dns({'blacklist_subscriptions': [active]})
        require(source.encode() not in read(SMARTDNS_FILTER), 'Deleted subscription left cached entries.')

    with h.case('SmartDNS filter and service failures report committed state without a transaction'):
        before = dns_state()
        with h.failing_smartdns('filter'):
            post_error({'blacklist_domains': ['new.blocked.example']},
                       500, 'reload_failed_committed', (filter_call,))
        h.unchanged(before, changed=('dhcp',))
        require(settings().get('blacklist_domains') == ['new.blocked.example'] and
                read(SMARTDNS_FILTER) == before[SMARTDNS_FILTER] and
                read(SMARTDNS_RULES) == before[SMARTDNS_RULES],
                'Filter failure did not keep the previous rules alongside committed list settings.')
        with h.failing_smartdns('init'):
            post_error({'cache_size': 2048}, 500, 'reload_failed_committed', dns_calls)
        require(settings().get('cache_size') == 2048 and
                b'address /new.blocked.example/#' in read(SMARTDNS_FILTER).splitlines(),
                'Reload failure reverted UCI or failed to render the previously committed list.')

    with h.case('SmartDNS interception follows DHCP, VLAN, LAN and firewall commits'):
        save_dns({'intercept': True}, managed_calls)
        baseline = verify_interception()
        dhcp_calls = (*SAVE_CALLS['dhcp'][:2], intercept_call, *SAVE_CALLS['dhcp'][2:])
        h.save('dhcp', session, {'disabled': True}, changed=('dhcp',), expected_calls=dhcp_calls)
        require(verify_interception() == baseline, 'Disabling the DHCP pool changed LAN interception.')
        h.save('dhcp', session, {'disabled': False}, changed=('dhcp',), expected_calls=dhcp_calls)
        require(verify_interception() == baseline, 'Re-enabling the DHCP pool changed LAN interception.')
        vlan = {'ports': [
            {'id': 'lan1', 'enabled': True, 'vid': 10, 'ipaddr': h.lan_ip,
             'netmask': '255.255.255.0', 'macaddr': ''},
            {'id': 'lan2', 'enabled': True, 'vid': 13, 'ipaddr': '192.168.9.1',
             'netmask': '255.255.255.0', 'macaddr': ''},
            {'id': 'wan', 'enabled': True, 'vid': 12, 'ipaddr': '203.0.113.2',
             'netmask': '255.255.255.0', 'macaddr': ''},
        ]}
        vlan_calls = (*SAVE_CALLS['vlan'][:2], intercept_call, *SAVE_CALLS['vlan'][2:])
        h.save('vlan', session, vlan, changed=('network', 'dhcp', 'firewall'), expected_calls=vlan_calls)
        verify_interception('eth0.13')
        vlan['ports'][1]['vid'] = 11
        h.save('vlan', session, vlan, changed=('network', 'dhcp', 'firewall'), expected_calls=vlan_calls)
        verify_interception()
        network_calls = (*SAVE_CALLS['network'][:2], intercept_call, firewall_call,
                         *SAVE_CALLS['network'][2:])
        for address in ('192.168.8.2', '192.168.8.1'):
            # The VLAN fixture assigns a static WAN address without a gateway.
            h.save('network', session, {'wan': {'gateway': '203.0.113.1'},
                                        'lan': {'ipaddr': address, 'netmask': '255.255.255.0'}},
                   changed=('network', 'dhcp', 'uhttpd'), lan_ip=address, expected_calls=network_calls)
            verify_interception()
        firewall = h.cgi('firewall', session=session).data
        h.save('firewall', session, {'flow_offloading': firewall['flow_offloading'],
                                    'flow_offloading_hw': firewall['flow_offloading_hw']},
               changed=('firewall',), expected_calls=(intercept_call, firewall_call))
        verify_interception()
        h.save('nat', session, {'rules': [], 'dmz': {'enabled': False, 'host': ''}},
               changed=('firewall',), expected_calls=(SAVE_CALLS['nat'][0], intercept_call, firewall_call))
        verify_interception()

    with h.case('SmartDNS interception discards stale rules on failure and restores active rules on legacy recovery'):
        with h.failing_smartdns('intercept'):
            post_error({'cache_size': 3072}, 500, 'reload_failed_committed', managed_calls)
        require(settings().get('cache_size') == 3072 and settings().get('intercept') is True and
                not os.path.lexists(h.root / DNS_INTERCEPT_RULES),
                'Failed rendering reverted UCI or left stale interception rules.')
        save_dns({'intercept': True}, managed_calls)
        verify_interception()
        active = dns_state()

        with h.failing_smartdns('intercept'), h.boot_syslog() as log:
            offset = len(h.calls())
            h.recover()
            h.assert_calls_since(offset, (intercept_call,))
            require(b'LAN DNS interception could not be prepared at boot' in log.recv(4096),
                    'Boot recovery did not log the interception failure.')
            require(not os.path.lexists(h.root / DNS_INTERCEPT_RULES),
                    'Boot recovery retained stale rules after a renderer failure.')
        offset = len(h.calls())
        h.recover()
        h.assert_calls_since(offset, (intercept_call,))
        require(dns_state() == active, 'Boot recovery did not regenerate active interception.')

        due = 'tmp/r3g-ui/dns-firewall.pending'
        with h.failing_service('firewall'):
            post_error({'intercept': False}, 500, 'reload_failed_committed', (*dns_calls, firewall_call))
        require(read(due) == b'1\n' and not os.path.lexists(h.root / DNS_INTERCEPT_RULES),
                'A failed firewall reload lost the pending DNS removal.')
        save_dns({'intercept': False}, (*dns_calls, firewall_call))
        require(not os.path.lexists(h.root / due), 'Successful reload retained the pending DNS removal.')
        save_dns({'intercept': False})
        verify_interception_off()
        files = {'network': False, 'wireless': False, 'uhttpd': False, 'dhcp': True,
                 'firewall': False, 'smartdns': True, 'smartdns-rules': True}
        for name, path in (('dhcp', 'dhcp'), ('smartdns', 'etc/config/smartdns'),
                           ('smartdns-rules', SMARTDNS_RULES)):
            h.create_legacy_file(f'etc/r3g-ui/rollback/{name}', active[path])
        marker = {'version': 3, 'created': int(time.monotonic()), 'kind': 'dns',
                  'confirmed': False, 'files': files}
        h.create_legacy_file('etc/r3g-ui/rollback/marker.json', json.dumps(marker).encode())
        offset = len(h.calls())
        h.recover()
        h.assert_calls_since(offset, (intercept_call,))
        require(dns_state() == active, 'Legacy DNS recovery did not restore the active configuration.')
        h.no_pending(session)

    with h.case('Static DHCP DNS survives interception and removing the reservation clears its tag'):
        baseline = verify_interception()
        leases = h.cgi('dhcp', session=session).data['leases']
        client = {'name': 'dns-override', 'mac': '02:00:00:00:53:01',
                  'ip': '192.168.8.53', 'dns': ['192.0.2.53', '198.51.100.53']}
        h.save('dhcp', session, {'leases': [*leases, client]}, changed=('dhcp',), expected_calls=dhcp_calls)
        saved = h.cgi('dhcp', session=session).data['leases']
        require(any(row['ip'] == client['ip'] and row['dns'] == client['dns'] for row in saved) and
                verify_interception() == baseline, 'Static DNS was lost or changed LAN interception.')
        h.save('dhcp', session, {'leases': leases}, changed=('dhcp',), expected_calls=dhcp_calls)
        require(h.cgi('dhcp', session=session).data['leases'] == leases and
                not any(s['type'] == 'tag' and s['lists'].get('dhcp_option') ==
                        ['6,192.0.2.53,198.51.100.53'] for s in
                        parse_uci_export(read('etc/config/dhcp'))) and verify_interception() == baseline,
                'Removing the DNS reservation left stale UCI or changed the interception rules.')

    with h.case('Disabling SmartDNS withdraws interception and restores native forwarding'):
        rule = {'name': '保留转发', 'domain': 'saved.example', 'mode': 'forward', 'target': 'primary'}
        save_dns({'rules': [rule]}, managed_calls)
        save_dns({'enabled': False}, (*service_calls, firewall_call))
        verify_interception_off()
        data = settings()
        require(data.get('mode') == 'udp' and data.get('enabled') is False and
                'server' not in dnsmasq()['lists'] and dnsmasq()['options'].get('noresolv') == '0',
                'Disabling SmartDNS did not restore native dnsmasq forwarding.')
        require(data['rules'] == [rule], 'Disabling SmartDNS should preserve omitted domain rules.')
        save_dns({'rules': []}, service_calls)
        require(settings()['rules'] == [] and b'saved.example' not in read(SMARTDNS_RULES),
                'Deleting the last dormant domain rule did not persist.')


def exercise_ipv6_groups(h, session, shared_name):
    action = 'ipv6.groups'
    empty = {'groups': []}
    mac = {'groups': [{'name': shared_name, 'addresses': ['02:00:00:00:00:12']}]}
    path = h.fixture_path(IPV6_GROUP_FILE)
    h.save('mac.groups', session, mac)
    other_files = {name: read_private(h.fixture_path(name), 0o600)
                   for name in (NAT_POLICY_FILE, MAC_GROUP_FILE)}
    other_actions = ('ip.groups', 'mac.groups', 'nat.policies', 'nat', 'upnp')
    others = {name: h.cgi(name, session=session).data for name in other_actions}
    before, offset, metadata = h.snapshot(), len(h.calls()), h.transaction_files()

    def get(expected):
        require(h.cgi(action, session=session).data == expected, 'Unexpected IPv6 group GET.')

    def reject(payload, status=400, code='invalid_config', **request):
        response = h.cgi(action, method='POST', session=session, payload=payload,
                         expected=status, **request)
        require(response.document['error']['code'] == code,
                f'Unexpected IPv6 group error for {payload!r}: {response.document["error"]!r}.')

    def save(document, expected):
        h.save(action, session, document)
        get(expected)
        data = read_private(path, 0o600)
        require(json.loads(data) == expected, 'Unexpected saved IPv6 groups or canonical notation.')
        return data

    def assert_isolated():
        nonlocal offset
        h.assert_calls_since(offset, ())
        for name in other_actions:
            require(h.cgi(name, session=session).data == others[name], f'IPv6 group writes changed {name}.')
        for name, original in other_files.items():
            require(read_private(h.fixture_path(name), 0o600) == original,
                    f'IPv6 group writes changed {name}.')
        h.unchanged(before)
        h.assert_calls_since(offset, (FIREWALL_ENABLED,))
        offset = len(h.calls())
        require(h.transaction_files() == metadata, 'IPv6 group requests changed transaction metadata.')

    with h.case('IPv6 groups start empty and reject a POST without CSRF'):
        get(empty)
        reject(empty, status=403, code='CSRF', csrf=False)
        require(not os.path.lexists(path), 'An IPv6 group read or rejected write created a file.')

    with h.case('IPv6 groups create and read canonical literals, prefixes and ranges'):
        proposed = {'groups': [{'name': shared_name, 'addresses': [
            '2001:0DB8:0000:0000:0000:0000:0000:0001/128', '2001:DB8:ABCD:1234:ffff::/65',
            '2001:DB8::5-2001:DB8::9', '2001:DB8::a-2001:0db8::000a', '2001:DB8::/0',
        ]}]}
        canonical = {'groups': [{'name': shared_name, 'addresses': [
            '2001:db8::1', '2001:db8:abcd:1234:8000::/65', '2001:db8::5-2001:db8::9',
            '2001:db8::a', '::/0',
        ]}]}
        contents = save(proposed, canonical)
        assert_isolated()

    with h.case('IPv6 groups reject malformed addresses, canonical duplicates and oversized lists'):
        for addresses in (['192.0.2.1'], ['fe80::1%eth0'], ['2001:db8::/129'], ['2001:db8::/064'],
                          ['2001:db8::f-2001:db8::1'], ['2001:db8::1/128-2001:db8::2'], [42],
                          ['2001:db8::1', '2001:0DB8::01/128'],
                          ['2001:db8::1/64', '2001:db8::/64'],
                          ['2001:db8::1-2001:db8::2', '2001:0DB8::01-2001:db8::2'],
                          [f'2001:db8::{i:x}' for i in range(1, 18)]):
            reject({'groups': [{'name': shared_name, 'addresses': addresses}]})
        for document in ({'groups': 'invalid'}, {'groups': canonical['groups'] * 2},
                         {'groups': [{'name': ' leading space', 'addresses': []}]},
                         {'groups': [{'name': f'Group {i}', 'addresses': []} for i in range(9)]},
                         dict(empty, rules=[])):
            reject(document)
        require(read_private(path, 0o600) == contents, 'A rejected IPv6 group write changed the saved file.')
        get(canonical)

    with h.case('IPv6 groups update and delete without touching IPv4, MAC, NAT or UPnP'):
        updated = {'groups': [{'name': 'IPv6 renamed', 'addresses': ['2001:db8:4::1']}]}
        save(updated, updated)
        assert_isolated()
        save(empty, empty)
        assert_isolated()


def exercise_nat_policies(h, session):
    action = 'nat.policies'
    empty = {'groups': [], 'rules': []}
    group = {'name': 'Public destinations', 'addresses': ['203.0.113.222/25', '192.0.2.19/32']}
    # Legacy group entries that normalize to the same string still round-trip.
    source_group = {'name': 'Source networks', 'addresses': ['198.51.100.207/24', '198.51.100.0/24']}
    dnat = {'name': 'WAN destination', 'enabled': True, 'action': 'dnat', 'ingress': 'wan', 'egress': '',
            'source': [], 'destination': [], 'source_group': '', 'destination_group': group['name'],
            'source_invert': False, 'destination_invert': False, 'translation': '192.168.8.42'}
    snat = dict(dnat, name='Translated source', action='snat', ingress='r3g_lan2', egress='wan',
                source=['192.168.9.99/24'], source_group=source_group['name'], source_invert=True,
                destination=['192.0.2.123/26'], destination_invert=True, translation='203.0.113.9')
    exemption = dict(dnat, name='SNAT exemption', action='filter', ingress='lan', egress='wan',
                     destination=['198.51.100.14/0'], destination_group='', translation='')
    proposed = {'groups': [group, source_group], 'rules': [snat, exemption, dnat]}
    normalized = {
        'groups': [dict(group, addresses=['203.0.113.128/25', '192.0.2.19']),
                   dict(source_group, addresses=['198.51.100.0/24', '198.51.100.0/24'])],
        'rules': [dict(snat, source=['192.168.9.0/24'], destination=['192.0.2.64/26']),
                  dict(exemption, destination=['0.0.0.0/0']), dnat],
    }
    interfaces = ['lan', 'r3g_lan2', 'wan']
    service_calls = SAVE_CALLS[action]

    def get(document, *, available=True):
        data = h.cgi(action, session=session).data
        reason = data.get('reason')
        require(set(data) == {'groups', 'rules', 'available', 'interfaces', 'reason'} and
                data['available'] is available and data['interfaces'] == interfaces and
                isinstance(reason, str) and bool(reason) == (not available) and
                {key: data[key] for key in empty} == document,
                f'Unexpected NAT policy GET: {data!r}.')

    def reject(payload, status, code, *, label='', csrf=True):
        response = h.cgi(action, method='POST', session=session, payload=payload,
                         expected=status, csrf=csrf)
        require(response.document['error']['code'] == code,
                f'Unexpected NAT policy error for {label or code}: {response.document["error"]!r}.')

    def observe(relative):
        return read_private(h.fixture_path(relative), 0o600)

    def no_candidate():
        require(not os.path.lexists(h.fixture_path(NAT_POLICY_CANDIDATE)),
                'NAT policy request left a candidate behind.')

    before = h.snapshot()
    # Seed a nonempty, existing port mapping using the actual nat action. UCI
    # is returned to its baseline before the next unrelated test case.
    mapping = {'name': 'Fixture port mapping', 'protocol': 'tcp', 'src_port': '8443',
               'dest_ip': '192.168.8.43', 'dest_port': '443'}
    get(empty, available=False)
    with h.nat_policy_fixtures():
        with h.case('NAT policy availability requires installed and wired firewall hooks'):
            offset = len(h.calls())
            get(empty, available=False)
            reject(empty, 409, 'nat_policy_unavailable')
            no_candidate()
            require(not os.path.lexists(h.fixture_path(NAT_POLICY_FILE)),
                    'Unavailable NAT policy POST wrote a file.')
            h.rewrite_fixture(NAT_RULESET, NAT_RULESET_WITH_HOOK)
            fw4 = h.fixture_path(NAT_FW4)
            fw4.chmod(0o600)
            try:
                get(empty, available=False)
            finally:
                fw4.chmod(0o755)
            get(empty)
            reject(empty, 403, 'CSRF', csrf=False)
            no_candidate()
            require(not os.path.lexists(h.fixture_path(NAT_POLICY_FILE)),
                    'NAT policy POST without CSRF wrote a file.')
            h.assert_calls_since(offset, ())
            h.unchanged(before)

        try:
            h.save('nat', session, {'rules': [mapping]}, changed=('firewall',))
            mapped = h.cgi('nat', session=session).data
            require(mapped['wan2_available'] is False and len(mapped['rules']) == 1 and
                    mapped['rules'][0].get('inlet') == 'wan' and all(mapped['rules'][0].get(key) == value
                    for key, value in mapping.items()), 'The independent port mapping was not seeded.')
            mapped_configs = h.snapshot()

            with h.case('NAT policies save ordered groups and rules with canonical IPv4 matches'):
                h.save(action, session, proposed)
                saved = observe(NAT_POLICY_FILE)
                require(json.loads(saved) == normalized, 'NAT policies were not persisted in canonical form.')
                require(observe(NAT_CHECKED) == saved and observe(NAT_PREVIOUS) == b'' and
                        observe(NAT_RELOADED) == saved,
                        'Check must see the staged file before persistence; reload must see the committed file.')
                get(normalized)
                no_candidate()
                require(h.cgi('nat', session=session).data == mapped,
                        'NAT policy save changed the existing port mapping, DMZ or UPnP response.')

            exercise_ipv6_groups(h, session, group['name'])

            with h.case('NAT policy validation rejects invalid scopes, lists, groups and LAN translations'):
                offset, metadata = len(h.calls()), h.transaction_files()
                bad_rules = (
                    ('missing positive DNAT scope', dict(dnat, destination_group='')),
                    ('inverted DNAT destination group', dict(dnat, destination_invert=True)),
                    ('universal literal destination', dict(dnat, destination=['203.0.113.1/0'])),
                    ('adjacent /1 CIDRs cover IPv4', dict(dnat, destination_group='',
                                                        destination=['200.0.0.1/1', '127.0.0.1/1'])),
                    ('unknown destination group', dict(dnat, destination_group='unregistered')),
                    ('disabled broad DNAT', dict(dnat, enabled=False, destination_group='')),
                    ('inversion of empty source', dict(dnat, source_invert=True)),
                    ('LAN ingress for DNAT', dict(dnat, ingress='lan')),
                    ('WAN2 not configured for DNAT', dict(dnat, ingress='wan2')),
                    ('WAN2 not configured for SNAT', dict(snat, egress='wan2')),
                    ('WAN2 not configured for disabled exemption', dict(exemption, enabled=False, ingress='wan2')),
                    ('explicit DNAT egress', dict(dnat, egress='lan')),
                    ('out-of-subnet target', dict(dnat, translation='192.168.9.42')),
                    ('router target', dict(dnat, translation='192.168.8.1')),
                    ('subnet address target', dict(dnat, translation='192.168.8.0')),
                    ('broadcast target', dict(dnat, translation='192.168.8.255')),
                    ('IPv6 list entry', dict(snat, source=['2001:db8::1/64'])),
                    ('invalid prefix', dict(snat, source=['198.51.100.1/33'])),
                    ('zero-padded prefix', dict(snat, source=['198.51.100.1/08'])),
                    ('non-string list entry', dict(snat, source=[42])),
                    ('string instead of address list', dict(snat, source='198.51.100.1')),
                    ('oversized list', dict(snat, source=[f'198.51.100.{i}' for i in range(1, 18)])),
                    ('filter translation', dict(exemption, translation='203.0.113.9')),
                    ('unknown ingress', dict(exemption, ingress='eth0.2')),
                )
                for label, rule in bad_rules:
                    reject({'groups': proposed['groups'], 'rules': [rule]}, 400, 'invalid_config', label=label)
                for label, groups, rules in (
                    ('empty group gives no DNAT scope', [dict(group, addresses=[])], [dnat]),
                    ('empty group cannot broaden positive source', [dict(group, addresses=[])],
                     [dict(exemption, source_group=group['name'])]),
                    ('universal group expands DNAT scope', [dict(group, addresses=['198.51.100.1/0'])],
                     [dict(dnat, destination=['192.0.2.19'])]),
                    ('adjacent group CIDRs cover IPv4', [dict(group, addresses=['128.0.0.0/1', '0.0.0.0/1'])],
                     [dnat]),
                    ('direct CIDR and overlapping shared ranges cover IPv4',
                     [dict(group, addresses=['192.0.0.0-255.255.255.255', '128.0.0.0-200.0.0.0'])],
                     [dict(dnat, destination=['0.0.0.0/1'])]),
                    ('duplicate group name', [group, group], [dnat]),
                    ('duplicate rule name', [group], [dnat, dnat]),
                ):
                    reject({'groups': groups, 'rules': rules}, 400, 'invalid_config', label=label)
                reject({'groups': []}, 400, 'invalid_config', label='missing rules')
                reject({'rules': [dict(dnat, enabled=False, destination=['0.0.0.0/1', '128.0.0.0/1'])]},
                       400, 'invalid_config', label='rules-only write with disabled unscoped DNAT')
                shared = dict(group, addresses=['128.0.0.0-255.255.255.255', '0.0.0.0/1'])
                group_response = h.cgi('ip.groups', method='POST', session=session,
                                       payload={'groups': [shared, source_group]}, expected=400)
                require(group_response.document['error']['code'] == 'invalid_config',
                        'A shared IPv4 group edit must preserve saved DNAT destination scope.')
                reject(dict(empty, dmz={'enabled': False, 'host': ''}), 400, 'invalid_config',
                       label='unexpected port-mapping field')
                h.assert_calls_since(offset, ())
                h.unchanged(mapped_configs)
                require(h.transaction_files() == metadata and observe(NAT_POLICY_FILE) == saved,
                        'A rejected NAT policy write changed persistent state.')
                no_candidate()

            changed_dnat = dict(dnat, destination=['192.0.2.28/29'], destination_group='',
                                translation='192.168.8.44')
            replacement = {'groups': [group], 'rules': [changed_dnat]}
            canonical_dnat = dict(changed_dnat, destination=['192.0.2.24/29'])
            checked_document = {'groups': normalized['groups'][:1], 'rules': [canonical_dnat]}

            with h.case('A failed NAT policy firewall check keeps the previous file and skips reload'):
                offset = len(h.calls())
                h.rewrite_fixture(NAT_OUTCOME, b'check\n')
                reject(replacement, 500, 'nat_policy_check_failed')
                h.assert_calls_since(offset, service_calls[:2])
                require(json.loads(observe(NAT_CHECKED)) == checked_document and observe(NAT_PREVIOUS) == saved and
                        observe(NAT_POLICY_FILE) == saved and observe(NAT_RELOADED) == saved,
                        'Check failure changed saved or loaded policies or did not validate the new document.')
                get(normalized)
                no_candidate()
                h.unchanged(mapped_configs)
                h.no_pending(session)

            with h.case('A failed NAT policy reload reports that the new document was committed'):
                offset = len(h.calls())
                h.rewrite_fixture(NAT_OUTCOME, b'reload\n')
                translation = '192.168.8.45'
                payload = dict(replacement, rules=[dict(changed_dnat, translation=translation)])
                committed_document = dict(checked_document, rules=[dict(canonical_dnat, translation=translation)])
                reject(payload, 500, 'reload_failed_committed')
                h.assert_calls_since(offset, service_calls)
                committed = observe(NAT_POLICY_FILE)
                require(json.loads(committed) == committed_document and observe(NAT_PREVIOUS) == saved and
                        observe(NAT_CHECKED) == committed and observe(NAT_RELOADED) == committed,
                        'Failed reload did not see and retain the newly committed policies.')
                get(committed_document)
                no_candidate()
                h.unchanged(mapped_configs)
                require(h.cgi('nat', session=session).data == mapped,
                        'Firewall reload failure disturbed the port mapping API.')
                h.no_pending(session)

            with h.case('Legacy port mappings can change without rewriting saved NAT policies'):
                h.save('nat', session, {'rules': []}, changed=('firewall',))
                require(h.cgi('nat', session=session).data == dict(mapped, rules=[]),
                        'Removing the separate port mapping did not retain the DMZ and UPnP state.')
                require(observe(NAT_POLICY_FILE) == committed, 'Port-mapping save rewrote independent policies.')
                get(committed_document)

            with h.case('Rules-only NAT policy saves retain shared groups and permit a one-address gap'):
                h.rewrite_fixture(NAT_OUTCOME, b'ok\n')
                near_full = dict(group, addresses=['128.0.0.1-255.255.255.255'])
                h.save(action, session, {'groups': [near_full], 'rules': []})
                scoped = dict(dnat, destination=['0.0.0.0/1'])
                h.save(action, session, {'rules': [scoped]})
                get({'groups': [near_full], 'rules': [scoped]})
                no_candidate()
                h.save(action, session, {'rules': []})
                get({'groups': [near_full], 'rules': []})
                no_candidate()
        finally:
            h.restore_configs(before)


def exercise_multiwan(h, session):
    changed = ('network', 'dhcp', 'firewall', 'mwan3')
    calls = SAVE_CALLS['multiwan']
    off = {'enabled': False}
    profile = {'enabled': True, 'port': 'lan1', 'proto': 'dhcp', 'mode': 'balance',
               'primary': 'wan2', 'weight1': 2, 'weight2': 3}
    before = h.snapshot()

    def get(action):
        return h.cgi(action, session=session).data

    def reject(action, payload, status, code, service_calls=()):
        snapshot, metadata, offset = h.snapshot(), h.transaction_files(), len(h.calls())
        response = h.cgi(action, method='POST', session=session, payload=payload, expected=status)
        require(response.document['error']['code'] == code, f'{action} returned an unexpected rejection.')
        h.unchanged(snapshot)
        require(h.transaction_files() == metadata, f'{action} left rollback metadata after rejection.')
        h.assert_calls_since(offset, service_calls)

    def options(config, kind, name):
        return uci_section(parse_uci_export(h.snapshot()[config]), kind, name)['options']

    def link_check(port):
        return (f'/sbin/swconfig dev switch0 port {port} get link',)

    def enabled(port):
        data = get('multiwan')
        require(data['available'] is True and data['enabled'] is True and data['port'] == port and
                type(data.get('peerdns')) is bool and len(data) == 21 and
                data['status'] == {'wan': 'unknown', 'wan2': 'unknown'},
                'Multi-WAN misreported its saved port or invented tracker health.')
        return data

    def disabled():
        data = get('multiwan')
        require(data['available'] is True and data['enabled'] is False and data['port'] == '' and
                data.get('peerdns') is True and data.get('dns') == [] and
                data['status'] == {'wan': 'unknown', 'wan2': 'unknown'} and 'wan2' not in get('status'),
                'Disabled Multi-WAN exposed a selected port, tracker health, or WAN2 telemetry.')

    with h.nat_policy_fixtures():
        h.rewrite_fixture(NAT_OUTCOME, b'multiwan\n')
        with h.case('Multi-WAN defaults, read-only fields and reserved VLAN references'):
            disabled()
            reject('multiwan', dict(off, available=True), 400, 'invalid_config')
            reject('multiwan', dict(profile, status={}), 400, 'invalid_config')
            reject('multiwan', dict(profile, port='wan'), 400, 'invalid_config')
            for value in (None, 0, 1, '', 'false', 'true', [], {}):
                reject('multiwan', dict(profile, peerdns=value, dns=['1.1.1.1']), 400, 'invalid_config')
            reject('multiwan', dict(profile, peerdns=False), 400, 'invalid_config')
            reject('multiwan', dict(profile, peerdns=False, dns=[]), 400, 'invalid_config')
            reject('multiwan', dict(off, peerdns=True), 400, 'invalid_config')
            reject('nat', {'wan2_available': True}, 400, 'invalid_config')
            reject('nat', {'rules': None}, 400, 'invalid_config')
            # Reserved device bindings count even when their interface is disabled.
            reserved = ["\nconfig switch_vlan 'reserved_vlan'\n option device 'switch0'\n"
                        " option vlan '3'\n option ports '6t'\n"]
            reserved.extend(f"\nconfig interface 'reserved_fixture'\n option device '{binding}'\n"
                            " option proto 'none'\n option disabled '1'\n"
                            for binding in ('@wan2', 'eth0.3.7'))
            for extra in reserved:
                h.rewrite_fixture('etc/config/network', before['network'] + extra.encode())
                reject('multiwan', profile, 409, 'unsupported_wan2')
            h.restore_configs(before)

        with h.case('Multi-WAN restores all four files after switch or service readback failure'):
            switch_only = (FIREWALL_ENABLED, '/etc/init.d/network reload', *SWITCH_CHECKS)
            for outcome, attempted in ((b'wrong-wan2-pvid\n', switch_only), (b'missing-wan2-tracker\n', calls)):
                h.rewrite_fixture(MULTIWAN_OUTCOME, outcome)
                try:
                    reject('multiwan', profile, 500, 'multiwan_restored', (*attempted, *MULTIWAN_RELOAD))
                    disabled()
                    h.no_pending(session)
                finally:
                    h.rewrite_fixture(MULTIWAN_OUTCOME, b'ok\n')

        with h.case('Multi-WAN on LAN1 retains logical LAN services and isolates inbound port mappings'):
            custom_dns = {'enabled': True, 'mode': 'udp', 'upstreams': ['192.0.2.53']}
            h.save('dns', session, custom_dns, changed=('dhcp',))
            pools = get('dhcp')['servers']
            original_vlan = get('vlan')['ports']
            reject('multiwan', dict(profile, dns=['192.0.2.54']), 400, 'invalid_config')
            addresses = ['10.0.0.54', '10.0.0.55', '10.0.0.56', '10.0.0.57']
            h.save('multiwan', session, dict(profile, peerdns=False, dns=addresses), changed=changed)
            data = enabled('lan1')
            wan2_section = uci_section(parse_uci_export(h.snapshot()['network']), 'interface', 'wan2')
            require(data['dns'] == addresses == wan2_section['lists'].get('r3g_dns') and
                    addresses == wan2_section['lists'].get('dns') and 'dns' not in wan2_section['options'] and
                    data['peerdns'] is False and wan2_section['options'].get('peerdns') == '0',
                    'WAN2 manual DNS method or ordered metadata/native netifd lists did not round-trip.')
            require(all(data[key] == value for key, value in profile.items()),
                    'Multi-WAN mode, priority, protocol and weights did not round-trip.')
            for outcome in (b'wan2-missing\n', b'wan2-no-default\n'):
                h.rewrite_fixture(MULTIWAN_OUTCOME, outcome)
                try:
                    reject('multiwan', profile, 409, 'wan2_unverified')
                finally:
                    h.rewrite_fixture(MULTIWAN_OUTCOME, b'ok\n')
            h.rewrite_fixture(MULTIWAN_OUTCOME, b'links-down\n')
            try:
                h.save('multiwan', session, dict(profile, weight2=4), changed=changed)
                require(enabled('lan1')['weight2'] == 4, 'Explicitly down uplinks must allow saving the WAN2 profile.')
            finally:
                h.rewrite_fixture(MULTIWAN_OUTCOME, b'ok\n')
            h.save('multiwan', session, profile, changed=changed)
            data = enabled('lan1')
            require(data['dns'] == addresses and data['peerdns'] is False,
                    'A policy-only save changed WAN2 DNS or its method.')
            reject('multiwan', dict(profile, dns=[]), 400, 'invalid_config')
            h.save('multiwan', session, dict(profile, peerdns=True, dns=[]), changed=changed)
            data = enabled('lan1')
            wan2_section = uci_section(parse_uci_export(h.snapshot()['network']), 'interface', 'wan2')
            require(data['dns'] == [] and data['peerdns'] is True and
                    'r3g_dns' not in wan2_section['lists'] and 'dns' not in wan2_section['lists'] and
                    'r3g_dns' not in wan2_section['options'] and 'dns' not in wan2_section['options'] and
                    wan2_section['options'].get('peerdns') == '1',
                    'Restoring automatic WAN2 DNS did not clear both explicitly emptied manual DNS lists.')
            vlan = get('vlan')['ports']
            require(vlan[0] == dict(original_vlan[0], enabled=False, vid=3, ipaddr='', netmask='', wan2=True) and
                    vlan[1:] == original_vlan[1:] and
                    options('network', 'switch_vlan', 'fixture_lan_vlan')['ports'] == '2 6t' and
                    options('network', 'switch_vlan', 'r3g_wan2_vlan')['ports'] == '3 6t' and
                    options('network', 'interface', 'wan')['metric'] == '20' and
                    options('network', 'interface', 'wan2')['metric'] == '10',
                    'WAN2 did not leave LAN2 on the original management bridge with the expected metrics.')
            firewall = get('firewall')
            require(firewall['multiwan'] is True and firewall['wan_input'] == 'DROP' and
                    uci_section(parse_uci_export(h.snapshot()['firewall']), 'zone', 'wan')['lists']['network'] ==
                    ['wan', 'wan6', 'wan2'], 'Firewall did not retain the primary WAN zone or add WAN2 to it.')
            guard = {'r3g_wan2': '1', 'interface': 'wan2', 'ignore': '1'}
            require(options('dhcp', 'dhcp', 'wan2') == guard and
                    get('dhcp')['servers'] == pools, 'The WAN2 DHCP guard was exposed as a LAN server.')
            reject('dhcp', {'servers': [*pools, dict(pools[0], id='wan2', interface='wan2')]},
                   400, 'invalid_config')
            h.save('dhcp', session, {'servers': pools}, changed=('dhcp', 'network'))
            require(options('dhcp', 'dhcp', 'wan2') == guard,
                    'Saving the LAN DHCP pool removed the WAN2 guard.')
            dns = get('dns')
            require(dns['upstreams'] == custom_dns['upstreams'] and dns['routing']['enabled'] is True and
                    dns['routing']['wan2_peer_dns'] is True and dns['routing']['smartdns_policy'] is True and
                    b"option noresolv '1'" in h.snapshot()['dhcp'],
                    'Native DNS lost its explicit upstream/noresolv policy or misreported WAN2 peer-DNS negotiation.')
            status = get('status')
            wan2 = status['wan2']
            require(wan2['up'] is True and wan2['device'] == 'eth0.3' and wan2['proto'] == 'dhcp' and
                    wan2['link_device'] == 'eth0.3' and wan2['ipv4'] == ['198.51.100.2'] and
                    wan2['ipv6'] == [] and status['wan']['ipv6'] == ['2001:db8::2'] and
                    {'name': 'eth0.3', 'rx_bytes': 100000, 'tx_bytes': 200000} in status['interfaces'],
                    'WAN2 IPv4 and counters or primary WAN IPv6 did not match the isolated fixtures.')
            reject('multiwan', dict(profile, port='lan2'), 409, 'wan2_port_conflict')
            reject('vlan', {'ports': original_vlan}, 409, 'wan2_in_use')
            reject('dns', {'routing': dns['routing']}, 400, 'invalid_config')
            reject('dns', dict(custom_dns, mode='multi'), 409, 'dns_acceleration_unavailable')

            first = {'name': 'Primary inbound', 'protocol': 'tcp', 'src_port': '8443',
                     'dest_ip': '192.168.8.43', 'dest_port': '443'}
            second = dict(first, name='Second inbound', inlet='wan2', dest_ip='192.168.8.44')
            reject('nat', {'rules': [first, dict(second, inlet='wan')]}, 409, 'nat_port_conflict', (FIREWALL_ENABLED,))
            h.save('nat', session, {'rules': [first, second]}, changed=('firewall',))
            nat = get('nat')
            wan_rule, wan2_rule = nat['rules']
            require(nat['wan2_available'] is True and [wan_rule['inlet'], wan2_rule['inlet']] == ['wan', 'wan2'],
                    'WAN and WAN2 mappings with the same port did not stay separate.')
            legacy_edit = {key: value for key, value in wan2_rule.items() if key != 'inlet'}
            h.save('nat', session, {'rules': [wan_rule, dict(legacy_edit, enabled=False)]}, changed=('firewall',))
            require(get('nat')['rules'][1] == dict(wan2_rule, enabled=False),
                    'A legacy mapping edit failed to disable the WAN2 mapping while retaining its inlet.')
            reject('multiwan', off, 409, 'wan2_in_use', link_check(3))
            h.save('nat', session, {'rules': []}, changed=('firewall',))

            dmz = {'enabled': True, 'host': '192.168.8.43'}
            h.save('nat', session, {'dmz': dmz, 'dmz_wan2': dmz}, changed=('firewall',))
            nat = get('nat')
            require(nat['dmz'] == nat['dmz_wan2'] == dmz, 'Two DMZs must allow the same LAN host.')
            fw = parse_uci_export(h.snapshot()['firewall'])
            require(uci_section(fw, 'redirect', 'r3g_dmz_tcp')['options'].get('r3g_inlet') is None and
                    all(uci_section(fw, 'redirect', name)['options']['r3g_inlet'] == 'wan2'
                        for name in ('r3g_dmz2_tcp', 'r3g_dmz2_udp')), 'DMZ ingress metadata must stay separated.')
            disabled_dmz = dict(dmz, enabled=False)
            h.save('nat', session, {'dmz_wan2': disabled_dmz}, changed=('firewall',))
            require(get('nat')['dmz'] == dmz and get('nat')['dmz_wan2'] == disabled_dmz,
                    'Changing WAN2 DMZ must preserve WAN1 DMZ.')
            reject('multiwan', off, 409, 'wan2_in_use', link_check(3))
            clear = {'enabled': False, 'host': ''}
            h.save('nat', session, {'dmz': clear, 'dmz_wan2': clear}, changed=('firewall',))

            h.rewrite_fixture(NAT_RULESET, NAT_RULESET_WITH_HOOK)
            h.rewrite_fixture(NAT_OUTCOME, b'ok\n')
            policy = {'name': 'Second inbound network', 'enabled': False, 'action': 'dnat', 'ingress': 'wan2',
                      'egress': '', 'source': [], 'destination': ['198.51.100.2'],
                      'source_group': '', 'destination_group': '', 'source_invert': False,
                      'destination_invert': False, 'translation': '192.168.8.43'}
            h.save('nat.policies', session, {'groups': [], 'rules': [policy]})
            policies = get('nat.policies')
            require(policies['available'] is True and 'wan2' in policies['interfaces'] and policies['rules'] == [policy],
                    'NAT policies did not retain a WAN2 binding.')
            reject('multiwan', off, 409, 'wan2_nat', link_check(3))
            h.save('nat.policies', session, {'rules': []})
            h.rewrite_fixture(NAT_OUTCOME, b'multiwan\n')

            route = {'family': 'ipv4', 'target': '192.0.2.0', 'mask': '255.255.255.0',
                     'gateway': '198.51.100.1', 'metric': 25, 'interface': 'wan2', 'enabled': False}
            reject('routes', {'routes': [dict(route, family='ipv6', target='2001:db8:2::', mask='64',
                                              gateway='2001:db8::1')]}, 409, 'unsupported_route_interface')
            reject('routes', {'routes': [dict(route, interface='wan', target='0.0.0.0', mask='0.0.0.0',
                                              enabled=True)]}, 409, 'multiwan_default_route')
            h.save('routes', session, {'routes': [route]}, changed=('network',))
            require(get('routes')['routes'][0]['interface'] == 'wan2', 'WAN2 route did not retain its binding.')
            reject('multiwan', off, 409, 'wan2_in_use', link_check(3))
            h.save('routes', session, {'routes': []}, changed=('network',))
            h.rewrite_fixture(MULTIWAN_OUTCOME, b'cable-connected\n')
            try:
                reject('multiwan', off, 409, 'wan2_cable', link_check(3))
            finally:
                h.rewrite_fixture(MULTIWAN_OUTCOME, b'ok\n')
            dual = {'wan': {'enabled': True, 'mode': 'dhcpv6'},
                    'wan2': {'enabled': True, 'mode': 'dhcpv6', 'dns': ['2001:db8::53']},
                    'lan': {'enabled': True, 'type': 'auto', 'uplink': 'wan2'}}
            h.save('ipv6', session, dual, changed=('network', 'dhcp', 'firewall'))
            ipv6 = get('ipv6')
            network = parse_uci_export(h.snapshot()['network'])
            child = uci_section(network, 'interface', 'wan2v6')
            require(ipv6['wan2_available'] and ipv6['wan2']['enabled'] and ipv6['lan']['uplink'] == 'wan2' and
                    ipv6['wan2']['dns'] == dual['wan2']['dns'] == child['lists'].get('r3g_dns') and
                    child['options'].get('peerdns') == '0' and 'dns' not in child['lists'] and 'dns' not in child['options'] and
                    uci_section(network, 'interface', 'lan')['lists'].get('ip6class') == ['wan2v6'],
                    'WAN2 IPv6 binding or DNS isolation did not round-trip.')
            reject('multiwan', off, 409, 'wan2_ipv6', link_check(3))
            dual['lan']['uplink'] = 'wan'
            dual['wan2']['enabled'] = False
            h.save('ipv6', session, dual, changed=('network', 'dhcp', 'firewall'))
            h.save('multiwan', session, off, changed=changed, expected_calls=(*link_check(3), *calls))
            disabled()
            require(not get('ipv6')['wan2_available'] and b'wan2v6' not in h.snapshot()['network'],
                    'WAN2 IPv6 remained attached after returning the port to LAN.')
            restored = h.snapshot()
            require(get('vlan')['ports'] == original_vlan and 'metric' not in options('network', 'interface', 'wan') and
                    b"option noresolv '0'" in restored['dhcp'] and
                    all(row['name'] != 'wan2' for row in parse_uci_export(restored['dhcp'])) and
                    uci_section(parse_uci_export(restored['firewall']), 'zone', 'wan')['lists']['network'] ==
                    ['wan', 'wan6'], 'Detaching WAN2 did not restore the switch, WAN metric, firewall and DNS/DHCP bindings.')

        with h.case('WAN2 PPPoE uses LAN2, hides its password and has an independent redial schedule'):
            pppoe = dict(profile, port='lan2', proto='pppoe', username='second-fixture-user',
                         password='SecondFixturePppSecret')
            h.save('multiwan', session, pppoe, changed=changed)
            data = enabled('lan2')
            h.no_secrets(data)
            require(data['password_set'] is True and 'password' not in data and data['peerdns'] is True and
                    options('network', 'switch_vlan', 'fixture_lan_vlan')['ports'] == '3 6t' and
                    options('network', 'switch_vlan', 'r3g_wan2_vlan')['ports'] == '2 6t',
                    'LAN2 selection did not preserve LAN1 or returned a PPPoE credential.')
            wan2 = get('status')['wan2']
            require(wan2['proto'] == 'pppoe' and wan2['device'] == 'pppoe-wan2' and wan2['link_device'] == 'eth0.3',
                    'PPPoE WAN2 must report its logical and physical devices separately.')
            h.save('multiwan', session, {key: value for key, value in pppoe.items() if key != 'password'}, changed=changed)
            require(enabled('lan2')['password_set'] is True, 'Editing live PPPoE WAN2 must preserve its saved password.')
            h.save('network', session, {'wan': {'wan2_redial_enabled': True, 'wan2_redial_time': '05:15'}},
                   changed=('network',))
            primary = get('network')['wan']
            require(primary['wan2_redial_enabled'] is True and primary['wan2_redial_time'] == '05:15' and
                    primary['redial_enabled'] is False,
                    'WAN2 PPPoE redial was not stored independently of primary WAN.')
            interrupted = h.snapshot()
            h.save('multiwan', session, off, changed=changed, expected_calls=(*link_check(2), *calls))
            require('wan2_redial_enabled' not in get('network')['wan'] and
                    'r3g_wan2_redial_time' not in options('network', 'interface', 'wan'),
                    'Detaching PPPoE WAN2 retained its schedule.')

        with h.case('Boot recovery restores all four files from an unconfirmed version 4 Multi-WAN marker'):
            files = {name: name in changed for name in
                     ('network', 'wireless', 'uhttpd', 'dhcp', 'firewall', 'smartdns', 'smartdns-rules', 'mwan3')}
            require(all(interrupted[name] != before[name] for name in changed),
                    'The recovery fixture needs distinct before and after contents for each backed-up file.')
            for name in changed:
                h.create_legacy_file(f'etc/r3g-ui/rollback/{name}', before[name])
                h.rewrite_fixture(f'etc/config/{name}', interrupted[name])
            marker = {'version': 4, 'created': int(time.monotonic()), 'kind': 'multiwan',
                      'confirmed': False, 'files': files}
            h.create_legacy_file('etc/r3g-ui/rollback/marker.json', json.dumps(marker).encode())
            offset = len(h.calls())
            h.recover()
            h.assert_calls_since(offset, ())
            h.unchanged(before)
            h.no_pending(session)

        with h.case('SmartDNS before Multi-WAN: require marks, then rebuild LAN interception on attach and detach'):
            h.install_smartdns_fixtures()
            services = ('/etc/init.d/smartdns reload', '/etc/init.d/dnsmasq reload')
            intercept = '/usr/sbin/r3g-dns-intercept'
            init = 'etc/init.d/smartdns'
            original = read_private(h.fixture_path(init), 0o755)
            h.save('dns', session, {'enabled': True, 'mode': 'multi', 'upstreams': ['192.0.2.53'], 'intercept': True},
                   changed=('dhcp',), expected_calls=('/usr/sbin/r3g-dns-filter apply', *services, intercept,
                                                     '/etc/init.d/firewall reload'))
            h.rewrite_fixture(init, original.replace(b'config_get set_mark', b'legacy_without_mark'), mode=0o755)
            try:
                reject('multiwan', profile, 409, 'dns_acceleration_unavailable')
            finally:
                h.rewrite_fixture(init, original, mode=0o755)
            ordered = (FIREWALL_ENABLED, '/etc/init.d/network reload', *SWITCH_CHECKS, intercept,
                       '/sbin/fw4 reload', '/etc/init.d/dnsmasq reload', '/etc/init.d/mwan3 restart')
            for body, expected in ((profile, ordered), (off, (*link_check(3), *ordered))):
                h.save('multiwan', session, body, changed=changed, expected_calls=expected)
                fragment = read_private(h.root / DNS_INTERCEPT_RULES, 0o600)
                require(fragment.count(b'iifname ') == 1 and b'iifname "br-lan"' in fragment and
                        b'eth0.3' not in fragment, 'DNS interception crossed onto WAN2.')
            h.save('dns', session, {'enabled': False}, changed=('dhcp',),
                   expected_calls=(*services, '/etc/init.d/firewall reload'))
            h.restore_configs(before)
            for path, mode in (*SMARTDNS_FIXTURES.values(), (SMARTDNS_RULES, 0o600), (SMARTDNS_FILTER, 0o600)):
                target = h.fixture_path(path)
                if os.path.lexists(target):
                    private_file(target, mode)
                    target.unlink()


def run(h):
    with h.case('unauthenticated session and request boundary'):
        response = h.cgi('session')
        require(response.data.get('authenticated') is False and response.data.get('needs_password') is True,
                'The fixture should require initial root password setup.')
        h.cgi('status', expected=401)
        h.cgi('network', expected=401)
        h.cgi('ipv6', expected=401)
        h.cgi('nat.policies', expected=401)
        for method in ('GET', 'POST'):
            response = h.cgi('ipv6.groups', method=method, payload={'groups': []} if method == 'POST' else None,
                             expected=401)
            require(response.document['error']['code'] == 'AUTH_REQUIRED', 'IPv6 groups must require a session.')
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

    exercise_nat_policies(h, session)
    exercise_multiwan(h, session)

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

    # Exercise the full 45-character IPv6 presentation length as the fourth entry.
    long_ipv6_dns = '2001:0db8:0123:4567:89ab:cdef:192.168.100.123'
    with h.case('network WAN saves four ordered custom DNS addresses'):
        before = h.snapshot()
        wan_dns = ['192.0.2.53', '2001:db8::53', '198.51.100.53', long_ipv6_dns]
        h.save('network', session, {'wan': dict(network_change['wan'], dns=wan_dns)}, changed=('network',))
        stored_wan = uci_section(parse_uci_export(read_private(h.root / 'etc/config/network')),
                                 'interface', 'wan')
        wan = h.cgi('network', session=session).data['wan']
        require(wan['peerdns'] is False and wan['dns'] == wan_dns and stored_wan['lists'].get('dns') == wan_dns,
                'Custom WAN DNS did not round-trip in order through UCI and GET.')

        saved, metadata, calls = h.snapshot(), h.transaction_files(), len(h.calls())
        for addresses, message in (
            (wan_dns + ['203.0.113.53'], 'At most four DNS addresses are allowed.'),
            (wan_dns[:3] + [wan_dns[0]], 'Duplicate DNS addresses are not allowed.'),
            (wan_dns[:3] + ['fe80::53'], 'DNS entries must be unicast IPv4 or unscoped global/ULA IPv6 addresses.'),
        ):
            response = h.cgi('network', method='POST', session=session, expected=400,
                             payload={'wan': {'dns': addresses}})
            error = response.document['error']
            require(error['code'] == 'invalid_config' and error['message'] == message,
                    f'Invalid WAN DNS returned an unexpected error: {addresses!r}.')
            h.unchanged(saved)
            require(h.transaction_files() == metadata, 'Invalid WAN DNS created transaction metadata.')
        h.assert_calls_since(calls, ())
        h.restore_configs(before)

    def wan_settings():
        sections = parse_uci_export(h.snapshot()['network'])
        interface = uci_section(sections, 'interface', 'wan')['options']
        devices = {s['options']['name']: s['options'] for s in sections if s['type'] == 'device'}
        return h.cgi('network', session=session).data['wan'], interface, devices

    with h.case('PPPoE uses configured wan6 DNS and follows WAN protocol and VLAN changes'):
        before = h.snapshot()
        def uplinks():
            config = parse_uci_export(h.snapshot()['network'])
            return uci_section(config, 'interface', 'wan')['options'], uci_section(config, 'interface', 'wan6')

        fixture = before['network'].replace(b"option device '@wan'", b"option device 'eth0.2'")
        h.rewrite_fixture('etc/config/network', fixture)
        h.save('network', session, {'wan': {'proto': 'pppoe', 'mtu': 1492}}, changed=('network',))
        stored, v6 = uplinks()
        require(stored.get('ipv6') == '1' and v6['options']['device'] == '@wan',
                'PPPoE must use the named IPv6 interface instead of auto-creating wan_6.')
        dns6 = ['2001:db8::1', 'fd00::2', '2001:db8::3', 'fd00::4']
        h.save('ipv6', session, {'wan': {'enabled': True, 'dns': dns6}, 'lan': {'enabled': True}},
               changed=('network', 'dhcp'))
        stored, v6 = uplinks()
        require(stored.get('ipv6') == '1' and v6['options']['device'] == '@wan' and v6['lists']['dns'] == dns6,
                'IPv6 save lost PPPoE binding or ordered DNS.')
        ports = h.cgi('vlan', session=session).data['ports']
        ports[2]['vid'] = 12
        h.save('vlan', session, {'ports': ports}, changed=('network', 'dhcp', 'firewall'))
        stored, v6 = uplinks()
        require(stored['device'] == 'eth0.12' and stored['ipv6'] == '1' and v6['options']['device'] == '@wan',
                'VLAN move detached PPPoE IPv6.')
        h.save('network', session, {'wan': {'proto': 'dhcp'}}, changed=('network',))
        stored, v6 = uplinks()
        require(stored['ipv6'] == 'auto' and v6['options']['device'] == 'eth0.12' and
                v6['lists']['dns'] == dns6 and wan_settings()[2]['eth0.12']['mtu'] == '1492',
                'DHCP did not restore IPv6 and MTU on the current WAN VLAN.')
        h.restore_configs(before)
        for binding, disabled, expected in ((b'@wan', b'1', '0'), (b'eth0.99', b'0', None)):
            fixture = before['network'].replace(b"option device '@wan'", b"option device '" + binding + b"'")
            fixture = fixture.replace(b"option proto 'dhcpv6'\n option disabled '0'",
                                      b"option proto 'dhcpv6'\n option disabled '" + disabled + b"'")
            h.rewrite_fixture('etc/config/network', fixture)
            h.save('network', session, {'wan': {'proto': 'pppoe'}}, changed=('network',))
            stored, v6 = uplinks()
            require(stored.get('ipv6') == expected and v6['options']['device'] == binding.decode() and
                    v6['options']['disabled'] == disabled.decode(), 'Disabled or external wan6 was overridden.')
            h.restore_configs(before)

    with h.case('WAN MTU and redial persist across protocols and clear explicitly'):
        before = h.snapshot()
        wan, _, _ = wan_settings()
        require(wan['mtu'] is None and wan['redial_enabled'] is False and wan['redial_time'] == '04:30',
                'WAN defaults did not round-trip.')
        h.save('network', session, {'wan': {'mtu': 1500, 'redial_enabled': True}}, changed=('network',))
        wan, stored, devices = wan_settings()
        require(wan['mtu'] == 1500 and wan['redial_enabled'] is True and wan['redial_time'] == '04:30' and
                stored.get('mtu') == '1500' and stored.get('r3g_redial') == '1' and
                stored.get('r3g_redial_time') == '04:30' and devices['eth0.2'].get('mtu') == '1500' and
                'eth0' not in devices and 'mtu' not in devices['br-lan'],
                'DHCP MTU and default redial schedule were not stored correctly.')
        saved, calls = h.snapshot(), len(h.calls())
        h.cgi('network', method='POST', session=session, expected=400, payload={'wan': {'proto': 'pppoe'}})
        h.unchanged(saved)
        h.assert_calls_since(calls, ())
        h.save('network', session, {'wan': {'proto': 'pppoe', 'mtu': 1492, 'redial_time': '23:59'}},
               changed=('network',))
        wan, stored, devices = wan_settings()
        require(wan['mtu'] == 1492 and stored.get('mtu') == '1492' and
                'mtu' not in devices['eth0.2'] and wan['redial_enabled'] is True and wan['redial_time'] == '23:59',
                'PPPoE interface MTU, carrier headroom or redial persistence is incorrect.')
        h.save('network', session, network_change, changed=('network',))
        wan, stored, devices = wan_settings()
        require(stored.get('ipv6') == 'auto' and
                uci_section(parse_uci_export(h.snapshot()['network']), 'interface', 'wan6')['options']['device'] == 'eth0.2' and
                wan['mtu'] == 1492 and devices['eth0.2'].get('mtu') == '1492' and
                wan['redial_enabled'] is True and wan['redial_time'] == '23:59',
                'Static WAN did not retain the override and schedule after the protocol switch.')
        h.save('network', session, {'wan': {'mtu': None, 'redial_enabled': False}}, changed=('network',))
        wan, stored, devices = wan_settings()
        require(wan['mtu'] is None and 'mtu' not in stored and 'eth0.2' not in devices and
                stored.get('r3g_redial') == '0' and wan['redial_enabled'] is False and wan['redial_time'] == '23:59',
                'Clearing MTU or disabling the saved schedule did not round-trip.')
        h.restore_configs(before)

    with h.case('WAN MTU rejects invalid input and shared devices without mutating configuration'):
        before, metadata, calls = h.snapshot(), h.transaction_files(), len(h.calls())
        for edit in ({'mtu': 1279}, {'mtu': 1501}, {'mtu': '1400'}, {'mtu': 1400.0}, {'mtu': True},
                     {'mtu': 1493, 'proto': 'pppoe'}, {'redial_enabled': 1}, {'redial_enabled': None},
                     {'redial_time': '24:00'}, {'redial_time': '00:60'}, {'redial_time': '4:30'},
                     {'redial_time': '04:30\x00'}, {'redial_time': None}):
            response = h.cgi('network', method='POST', session=session, expected=400,
                             payload={'wan': dict(edit, peerdns=False)})
            # Embedded NUL is rejected by the strict JSON reader before WAN validation.
            code = 'JSON' if edit.get('redial_time') == '04:30\x00' else 'invalid_config'
            require(response.document['error']['code'] == code, f'Unexpected error for WAN edit {edit!r}.')
            h.unchanged(before)
        h.rewrite_fixture('etc/config/network', before['network'] +
                          b"\nconfig interface 'shared_wan'\n option device 'eth0.2'\n option proto 'none'\n")
        shared = h.snapshot()
        response = h.cgi('network', method='POST', session=session, expected=409,
                         payload={'wan': {'mtu': 1400}})
        require(response.document['error']['code'] == 'unsupported_device', 'Shared WAN device was not rejected.')
        h.unchanged(shared)
        require(h.transaction_files() == metadata, 'Rejected WAN edit created transaction metadata.')
        h.assert_calls_since(calls, ())
        h.restore_configs(before)

    with h.case('Unrelated WAN writes retain an unsupported legacy MTU'):
        before = h.snapshot()
        original = before['network'].replace(b"option proto 'dhcp'\n", b"option proto 'dhcp'\n option mtu '9000'\n", 1)
        h.rewrite_fixture('etc/config/network', original)
        h.save('network', session, {'wan': {'peerdns': False}}, changed=('network',))
        wan, stored, devices = wan_settings()
        require(wan['mtu'] == 9000 and stored.get('mtu') == '9000' and 'eth0.2' not in devices,
                'An edit that omitted MTU did not preserve the legacy WAN setting.')
        h.restore_configs(before)

    with h.case('Managed WAN MTU follows the WAN VLAN when its ID changes'):
        before = h.snapshot()
        h.save('network', session, {'wan': {'mtu': 1280}}, changed=('network',))
        ports = h.cgi('vlan', session=session).data['ports']
        ports[2]['vid'] = 12
        h.save('vlan', session, {'ports': ports}, changed=('network', 'dhcp', 'firewall'))
        wan, stored, devices = wan_settings()
        require(stored.get('device') == 'eth0.12' and wan['mtu'] == 1280 and
                devices['eth0.12'].get('mtu') == '1280' and 'eth0.2' not in devices,
                'WAN MTU did not move to the new VLAN or remained on the old VLAN.')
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
        for field, value in (('enabled', False), ('wan_input', 'ACCEPT'),
                             ('wan_forward', 'ACCEPT'), ('wan_zones', []), ('multiwan', True)):
            h.cgi('firewall', method='POST', session=session, payload={field: value}, expected=400)
        separate = h.cgi('firewall', method='POST', session=session,
                         payload={'connection_limits': []}, expected=409)
        require(separate.document['error']['code'] == 'connection_limits_unavailable',
                'The firewall action did not explicitly direct connection-limit writes to their own API.')
        limits = h.cgi('connection.limits', session=session).data
        require(limits['available'] is False and limits['rules'] == [] and bool(limits['reason']),
                'Connection limits must report that nftables support is unavailable in this fixture.')
        missing_limits = h.cgi('connection.limits', method='POST', session=session, payload={'rules': []}, expected=409)
        require(missing_limits.document['error']['code'] == 'connection_limits_unavailable',
                'A connection-limit save must fail when the required hooks are missing.')
        h.cgi('dhcp', method='POST', session=session, payload={'time_group_names': []}, expected=400)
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
        require(dns_payload.get('mode') == 'udp' and dns_payload.get('cache_size') == 1500 and
                dns_payload.get('upstream_port') == 6053 and dns_payload.get('dualstack') is False and
                dns_payload.get('intercept') is False and
                all(dns_payload.get(key) == [] for key in DNS_FILTER_KEYS),
                'Native DNS did not disclose the default cache, fixed port and inactive SmartDNS settings.')
        dns_before, dns_calls = h.snapshot(), len(h.calls())
        missing = h.cgi('dns', method='POST', session=session, expected=409,
                        payload={'enabled': True, 'mode': 'multi', 'upstreams': ['1.1.1.1']})
        require(missing.document['error']['code'] == 'dns_acceleration_unavailable',
                'Saving an accelerated DNS mode without SmartDNS did not fail closed.')
        h.unchanged(dns_before)
        h.assert_calls_since(dns_calls, ())
        # A save accepts one subscription view and only writable setting fields.
        native_save = {key: value for key, value in dns_payload.items()
                       if key not in ('blacklist_urls', 'whitelist_urls', 'routing')}
        h.save('dns', session, native_save, changed=('dhcp',))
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
        h.save('vlan', session, vlan_payload, changed=('network', 'firewall'))
        vlan_config = parse_uci_export(read_private(h.root / 'etc/config/network'))
        bridge = uci_section(vlan_config, 'device', 'br_lan')
        switch_vlans = sorted((int(section['options']['vlan']), section['options']['ports'].split())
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
        unchanged_pools = h.unchanged(vlan_before, changed=('network', 'firewall'))
        lan_zone = uci_section(parse_uci_export(unchanged_pools['firewall']), 'zone', 'lan')
        require(lan_zone['lists'].get('network') == ['lan', 'r3g_lan2'],
                'A routed LAN2 VLAN must join the LAN firewall zone without changing DHCP pools.')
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
        ipv6_wan_dns = ['2001:db8::A1', 'fd00::53', '2001:db8::53', long_ipv6_dns]
        ipv6_lan_dns = ['2001:db8::B1', 'fd00::54', '2001:db8::54',
                        '2001:0db8:0123:4567:89ab:cdef:192.168.100.124']
        ipv6_payload = {
            'wan': {'enabled': True, 'interface': 'wan6', 'mode': 'dhcpv6', 'prefix': '64',
                    'duid': 'random', 'ipaddr': '', 'prefixlen': '', 'gateway': '',
                    'dns': ipv6_wan_dns},
            'lan': {'enabled': True, 'mode': 'both', 'type': 'static', 'interface': 'lan', 'prefix': '64',
                    'ra_bind': 'lan', 'dns': ipv6_lan_dns,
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
        for side in ('wan', 'lan'):
            addresses = ipv6_payload[side]['dns']
            for invalid_dns, message in (
                (addresses + ['2001:db8::99'], 'At most four IPv4 or IPv6 DNS addresses are allowed.'),
                (addresses[:3] + ['192.0.2.53'], 'IPv6 DNS entries must be usable unicast IPv6 addresses.'),
                (addresses[:3] + [addresses[0].lower()], 'Duplicate DNS addresses are not allowed.'),
            ):
                invalid_payload = dict(ipv6_payload)
                invalid_payload[side] = dict(ipv6_payload[side], dns=invalid_dns)
                response = h.cgi('ipv6', method='POST', session=session, payload=invalid_payload, expected=400)
                error = response.document['error']
                require(error['code'] == 'invalid_config' and error['message'] == message,
                        f'Invalid IPv6 {side} DNS returned an unexpected error: {invalid_dns!r}.')
                h.unchanged(ipv6_before)
                require(h.transaction_files() == invalid_metadata,
                        f'Invalid IPv6 {side} DNS created transaction metadata.')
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
                wan6['lists'].get('dns') == ipv6_wan_dns and
                lan['options'].get('ip6addr') == '2001:db8:1::1/64' and
                'ip6assign' not in lan['options'] and
                dhcp_lan['options'].get('dhcpv6') == 'server' and
                dhcp_lan['options'].get('ra') == 'server' and
                dhcp_lan['lists'].get('dns') == ipv6_lan_dns,
                'IPv6 static LAN address/prefix or independent WAN/LAN settings were not committed.')
        h.stop_watchdog()
        h.assert_calls_since(ipv6_calls, SAVE_CALLS['ipv6'])
        h.unchanged(ipv6_before, changed=('network', 'dhcp'))
        ipv6 = h.cgi('ipv6', session=session).data
        require(ipv6 == {
            'wan2_available': False,
            'wan': {'enabled': True, 'interface': 'wan6', 'mode': 'dhcpv6', 'prefix': '64', 'duid': 'random',
                    'ipaddr': '', 'prefixlen': '', 'gateway': '',
                    'dns': ipv6_wan_dns},
            'lan': {'enabled': True, 'mode': 'both', 'type': 'static', 'interface': 'lan', 'prefix': '64',
                    'ipaddr': '2001:db8:1::1', 'ra_bind': 'lan', 'uplink': 'wan',
                    'dns': ipv6_lan_dns},
        }, 'IPv6 enabled state, static LAN address/prefix, or WAN/LAN DNS did not round-trip.')
        h.no_pending(session)

        ipv6_disable_calls = len(h.calls())
        disabled_payload = {
            'wan': dict(ipv6_payload['wan'], enabled=False, dns=[]),
            'lan': dict(ipv6_payload['lan']),
        }
        h.start_watchdog()
        h.save('ipv6', session, disabled_payload, changed=('network', 'dhcp'))
        h.stop_watchdog()
        h.assert_calls_since(ipv6_disable_calls, SAVE_CALLS['ipv6'])
        disabled_ipv6 = h.cgi('ipv6', session=session).data
        require(disabled_ipv6['wan']['enabled'] is False and disabled_ipv6['lan']['enabled'] is True and
                disabled_ipv6['wan']['mode'] == 'dhcpv6' and
                disabled_ipv6['wan']['dns'] == ipv6_wan_dns and disabled_ipv6['lan']['dns'] == ipv6_lan_dns and
                disabled_ipv6['lan']['ipaddr'] == '2001:db8:1::1',
                'WAN IPv6 disable did not remain independent of the configured LAN IPv6.')
        h.no_pending(session)

        disabled_payload['lan'] = dict(ipv6_payload['lan'], enabled=False, dns=[])
        h.save('ipv6', session, disabled_payload, changed=('network', 'dhcp'))
        disabled_ipv6 = h.cgi('ipv6', session=session).data
        dhcp_lan = uci_section(parse_uci_export(read_private(h.root / 'etc/config/dhcp')), 'dhcp', 'lan')
        require(disabled_ipv6['lan']['enabled'] is False and disabled_ipv6['lan']['dns'] == ipv6_lan_dns and
                'dns' not in dhcp_lan['lists'] and 'dns' not in dhcp_lan['options'] and
                dhcp_lan['lists'].get('r3g_ipv6_saved_dns') == ipv6_lan_dns,
                'Disabling LAN IPv6 did not retain all four saved DNS addresses without advertising them.')
        reenabled = dict(ipv6_payload, lan=dict(ipv6_payload['lan']))
        del reenabled['lan']['dns']
        h.save('ipv6', session, reenabled, changed=('network', 'dhcp'))
        require(h.cgi('ipv6', session=session).data == ipv6, 'Re-enabling the static LAN IPv6 profile lost settings.')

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
        h.assert_calls_since(relay_calls, SAVE_CALLS['ipv6'])
        relay_ipv6 = h.cgi('ipv6', session=session).data
        require(relay_ipv6['wan']['enabled'] is True and relay_ipv6['lan']['enabled'] is True and
                relay_ipv6['wan']['mode'] == 'relay' and relay_ipv6['lan']['type'] == 'relay' and
                relay_ipv6['wan']['dns'] == [] and relay_ipv6['lan']['dns'] == [],
                'IPv6 relay settings or cleared DNS lists did not round-trip.')
        h.no_pending(session)

        route_specs = [
            {'id': '', 'name': '外部 IPv4 网段', 'family': 'ipv4', 'target': '198.51.100.0', 'mask': '255.255.255.0',
             'gateway': '203.0.113.1', 'metric': 25, 'interface': 'wan', 'enabled': True},
            {'id': '', 'name': '外部 IPv6 网段', 'family': 'ipv6', 'target': '2001:db8:2::', 'mask': '64',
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
                for key in ('name', 'family', 'target', 'mask', 'gateway', 'metric', 'interface', 'enabled'):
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
                initial_dhcp['servers'][0]['id'] == 'lan' and
                initial_dhcp['servers'][0]['name'] == 'DHCP_1' and
                initial_dhcp['servers'][0]['interface'] == 'lan' and
                all(server['interface'] != 'r3g_legacy' for server in initial_dhcp['servers']) and
                initial_dhcp['blacklist'] == {
                    'ipv4': [{'name': '', 'mac': '02:00:00:00:00:31', 'disabled': False}],
                    'ipv6': [{'name': '', 'mac': '02:00:00:00:00:32', 'disabled': False}]},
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
            'blacklist': {'ipv4': [{'name': 'IPv4 黑名单甲', 'mac': '02:00:00:00:00:31', 'disabled': True}],
                          'ipv6': [{'name': 'IPv6 黑名单乙', 'mac': '02:00:00:00:00:32', 'disabled': True}]},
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
                    'id': 'lan', 'name': 'DHCP_1', 'interface': 'lan', 'ipaddr': '192.168.8.1',
                    'netmask': '255.255.255.0', 'gateway': '192.168.8.1',
                    'dns': ['1.1.1.1'], 'start': 100, 'limit': 50,
                    'leasetime': '12h', 'disabled': False} and
                bool(server_by_interface['r3g_lan2']['id']) and
                {key: value for key, value in server_by_interface['r3g_lan2'].items() if key != 'id'} == {
                    'name': 'DHCP_2', 'interface': 'r3g_lan2', 'ipaddr': '192.168.9.1',
                    'netmask': '255.255.255.0', 'gateway': '192.168.9.1',
                     'dns': ['9.9.9.9'], 'start': 100, 'limit': 50,
                    'leasetime': '6h', 'disabled': False} and
                dhcp['leases'] == initial_dhcp['leases'] and
                dhcp['blacklist'] == {
                    'ipv4': [{'name': 'IPv4 黑名单甲', 'mac': '02:00:00:00:00:31', 'disabled': True}],
                    'ipv6': [{'name': 'IPv6 黑名单乙', 'mac': '02:00:00:00:00:32', 'disabled': True}]},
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
            'ipv4': [{'name': 'IPv4 黑名单甲', 'mac': '02:00:00:00:00:31', 'disabled': False}],
            'ipv6': [{'name': 'IPv6 黑名单乙', 'mac': '02:00:00:00:00:32', 'disabled': False}]},
            'Reenabled IPv4/IPv6 blacklist entries did not round-trip as active.')
        h.no_pending(session)

    def reject_pool_change(payload, status, code, action='dhcp'):
        saved, offset, metadata = h.snapshot(), len(h.calls()), h.transaction_files()
        response = h.cgi(action, method='POST', session=session, payload=payload, expected=status)
        require(response.document['error']['code'] == code,
                f'Unexpected {action} pool protection error: {response.document["error"]!r}')
        h.unchanged(saved)
        h.assert_calls_since(offset, ())
        require(h.transaction_files() == metadata, 'Rejected pool change created transaction metadata.')

    with h.case('DHCP protects the primary pool and distinguishes ignored LAN2 from a disabled VLAN'):
        before = h.snapshot()
        initial = h.cgi('dhcp', session=session).data
        primary, secondary = initial['servers']
        for servers in ([], [secondary], [dict(primary, id=''), secondary],
                        [dict(secondary, id='lan')], [dict(primary, id=secondary['id'])]):
            reject_pool_change({'servers': servers}, 400, 'invalid_config')
        ports = h.cgi('vlan', session=session).data['ports']
        offline = {'ports': [dict(port, enabled=False) if port['id'] == 'lan2' else port for port in ports]}
        reject_pool_change(offline, 409, 'unsupported_vlan', action='vlan')
        ignored = [primary, dict(secondary, disabled=True)]
        lists = {family: [dict(entry, disabled=True) for entry in entries]
                 for family, entries in initial['blacklist'].items()}
        try:
            for old, replacement in ((b"config dhcp 'lan'", b"config dhcp 'renamed_lan'"),
                                     (b"option interface 'lan'", b"option interface 'wrong_lan'")):
                require(before['dhcp'].count(old) == 1, 'Expected one original LAN pool binding.')
                h.rewrite_fixture('etc/config/dhcp', before['dhcp'].replace(old, replacement))
                response = h.cgi('dhcp', session=session, expected=409)
                require(response.document['error']['code'] == 'unsupported_dhcp',
                        'A missing or misbound dhcp.lan should prevent a misleading pool read.')
                reject_pool_change({'servers': initial['servers']}, 409, 'unsupported_dhcp')
            h.rewrite_fixture('etc/config/dhcp', before['dhcp'])
            h.save('dhcp', session, {'servers': ignored}, changed=('network', 'dhcp'))
            require(h.cgi('dhcp', session=session).data == dict(initial, servers=ignored),
                    'Ignoring LAN2 must retain its pool and leave the management pool active.')
            h.save('vlan', session, offline, changed=('network', 'firewall'))
            detached = h.snapshot()
            lan2 = uci_section(parse_uci_export(detached['network']), 'interface', 'r3g_lan2')
            require(lan2['options'].get('disabled') == '1' and b"network 'r3g_lan2'" not in detached['firewall'],
                    'Disabling LAN2 must detach its firewall zone membership.')
            reject_pool_change({'servers': initial['servers']}, 409, 'unsupported_dhcp')
            h.save('dhcp', session, {'blacklist': lists}, changed=('firewall',))
            require(h.cgi('dhcp', session=session).data == dict(initial, servers=ignored, blacklist=lists),
                    'A detached, ignored LAN2 pool blocked blacklist changes on the management LAN.')

            h.save('vlan', session, {'ports': ports}, changed=('network', 'firewall'))
            attached = h.snapshot()['firewall']
            unbound = attached.replace(b"\tlist network 'r3g_lan2'\n", b'')
            require(unbound != attached, 'Re-enabling LAN2 did not restore its firewall membership.')
            h.rewrite_fixture('etc/config/firewall', unbound)
            # An IPv4-ignored pool can still serve DHCPv6 on an enabled interface.
            reject_pool_change({'blacklist': initial['blacklist']}, 409, 'blacklist_zone_missing')
            reject_pool_change({'servers': initial['servers']}, 409, 'blacklist_zone_missing')
        finally:
            h.restore_configs(before)

    with h.case('DHCP blacklist time groups survive legacy toggles and firewall zone changes'):
        before = h.snapshot()
        old_groups = h.cgi('time.groups', session=session).data
        initial = h.cgi('dhcp', session=session).data
        old_lists = initial['blacklist']
        primary, secondary = initial['servers']
        groups = {'groups': [
            {'name': 'School night', 'days': ['0', '1'], 'start': '22:00', 'end': '06:00'},
            {'name': 'Evening', 'days': ['6'], 'start': '19:00', 'end': '24:00'},
        ]}
        timed = {'ipv4': [dict(old_lists['ipv4'][0], time_group='School night')],
                 'ipv6': [dict(old_lists['ipv6'][0], time_group='Evening')]}
        lan2_zone = (b"\nconfig zone 'fixture_lan2'\n option name 'fixture_lan2'\n"
                     b" list network 'r3g_lan2'\n option input 'ACCEPT'\n option output 'ACCEPT'\n"
                     b" option forward 'ACCEPT'\n")

        def verify_lists(expected, zones):
            data = h.cgi('dhcp', session=session).data
            require(data['blacklist'] == expected and data['time_group_names'] == ['School night', 'Evening'],
                    'Unexpected DHCP blacklist time group or enable state.')
            rules = [rule for rule in parse_uci_export(h.snapshot()['firewall'])
                     if rule['type'] == 'rule' and rule['options'].get('r3g_kind') in
                     ('dhcp4-blacklist', 'dhcp6-blacklist')]
            require(len(rules) == 2 * len(zones), 'Wrong number of DHCP blacklist zone copies.')
            for family in ('ipv4', 'ipv6'):
                digit = family[-1]
                entry = expected[family][0]
                prefix = f'r3g{digit}_{entry["mac"].lower().replace(":", "")}_'
                for index, zone in enumerate(zones):
                    rule = uci_section(rules, 'rule', prefix + str(index))
                    options = rule['options']
                    require(options.get('r3g_zone') == options.get('src') == zone and
                            options.get('family') == family and options.get('proto') == 'udp' and
                            options.get('target') == 'REJECT' and
                            options.get('dest_port') == ('67' if digit == '4' else '547') and
                            options.get('r3g_time_group') == entry.get('time_group') and
                            options.get('enabled') == ('0' if entry['disabled'] else '1') and
                            rule['lists'].get('src_mac') == [entry['mac']],
                            'A stable DHCP firewall rule lost its match criteria, time group or enable state.')

        def save_lists(lists):
            h.save('dhcp', session, {'blacklist': lists}, changed=('firewall',))

        try:
            response = h.cgi('time.groups', method='POST', session=session, payload=groups)
            require(response.data == {'applied': True}, 'Failed to seed DHCP time groups.')
            offset = len(h.calls())
            for invalid_ref in ('No such group', 1, None, 'Evening\0suffix'):
                invalid_lists = dict(timed, ipv6=[dict(timed['ipv6'][0], disabled=True, time_group=invalid_ref)])
                h.cgi('dhcp', method='POST', session=session, payload={'blacklist': invalid_lists}, expected=400)
            h.unchanged(before)
            h.assert_calls_since(offset, ())

            save_lists(timed)
            verify_lists(timed, ['lan'])
            with h.nat_policy_fixtures():
                h.rewrite_fixture(NAT_OUTCOME, b'time\n')
                updated = {'groups': [dict(groups['groups'][0], start='21:30'), groups['groups'][1]]}
                offset = len(h.calls())
                response = h.cgi('time.groups', method='POST', session=session, payload=updated)
                h.assert_calls_since(offset, ('/sbin/fw4 check', '/sbin/fw4 reload'))
                checked = read_private(h.root / NAT_CHECKED, 0o600)
                require(response.data == {'applied': True} and json.loads(checked) == updated and
                        json.loads(read_private(h.root / NAT_PREVIOUS, 0o600)) == groups and
                        read_private(h.root / NAT_RELOADED, 0o600) == checked and
                        not os.path.lexists(h.root / 'tmp/r3g-ui/time-groups.candidate'),
                        'A referenced time group must be checked before commit and reloaded without the candidate.')
            # Move LAN2 to a different zone and change one saved MAC to the
            # legacy scalar format before submitting a legacy toggle payload.
            firewall = h.snapshot()['firewall'].replace(b"\tlist network 'r3g_lan2'\n", b'')
            require(b"network 'r3g_lan2'" not in firewall, 'Expected LAN2 in the original zone fixture.')
            old_mac = b"list src_mac '02:00:00:00:00:31'"
            require(old_mac in firewall, 'Expected a managed IPv4 MAC list before legacy conversion.')
            h.rewrite_fixture('etc/config/firewall', firewall.replace(old_mac, old_mac.replace(b'list', b'option', 1)) +
                              lan2_zone)
            toggled = {family: [dict(entries[0], disabled=True)] for family, entries in timed.items()}
            legacy_payload = {family: [dict(entries[0], disabled=True)] for family, entries in old_lists.items()}
            save_lists(legacy_payload)
            verify_lists(toggled, ['lan', 'fixture_lan2'])

            # A disabled rule still owns its saved reference.
            response = h.cgi('time.groups', method='POST', session=session, expected=409,
                             payload={'groups': []})
            require(response.document['error']['code'] == 'time_group_in_use',
                    'A disabled DHCP blacklist rule did not keep its time group reference.')

            consistent = h.snapshot()
            first, changed, last = consistent['firewall'].partition(b"config rule 'r3g6_020000000032_1'")
            require(changed and b"option r3g_time_group 'Evening'" in last,
                    'Expected the second IPv6 zone copy in the fixture.')
            for old, replacement in ((b"option r3g_time_group 'Evening'", b"option r3g_time_group 'School night'"),
                                     (b"option enabled '0'", b"option enabled '1'")):
                require(old in last, 'Expected a saved IPv6 rule option to mutate.')
                h.rewrite_fixture('etc/config/firewall', first + changed + last.replace(old, replacement, 1))
                broken, offset = h.snapshot(), len(h.calls())
                for method, payload in (('GET', None), ('POST', {'blacklist': legacy_payload})):
                    response = h.cgi('dhcp', method=method, payload=payload, session=session, expected=409)
                    require(response.document['error']['code'] == 'blacklist_state_conflict',
                            'Conflicting DHCP blacklist zone copies were accepted.')
                h.unchanged(broken)
                h.assert_calls_since(offset, ())
                reject_pool_change({'servers': [primary]}, 409, 'blacklist_state_conflict')
            h.rewrite_fixture('etc/config/firewall', consistent['firewall'])

            # Server-only edits must rebuild both families without a blacklist payload.
            h.save('dhcp', session, {'servers': [primary]}, changed=('network', 'dhcp', 'firewall'))
            verify_lists(toggled, ['lan'])
            single = h.snapshot()
            remaining = h.cgi('dhcp', session=session).data
            require(remaining['servers'] == [primary] and remaining['leases'] == initial['leases'] and
                    single['network'] == consistent['network'] and
                    uci_section(parse_uci_export(single['dhcp']), 'dhcp', 'legacy_pool') ==
                    uci_section(parse_uci_export(consistent['dhcp']), 'dhcp', 'legacy_pool') and
                    not any(s['type'] == 'dhcp' and s['options'].get('interface') == 'r3g_lan2'
                            for s in parse_uci_export(single['dhcp'])),
                    'Removing LAN2 DHCP changed its VLAN, the legacy pool, LAN1 or reservations.')
            reject_pool_change({'servers': [dict(primary, netmask='255.255.254.0')]}, 400, 'invalid_config')
            add_pool = {'servers': [primary, dict(secondary, id='')]}
            for old, replacement, status, code in (
                (old_mac, b'', 409, 'blacklist_state_conflict'),
                (old_mac, b"option src_mac 'invalid'", 409, 'blacklist_state_conflict'),
                (old_mac, old_mac + b"\n\tlist src_mac 'invalid'", 409, 'blacklist_state_conflict'),
                (b"option r3g_time_group 'Evening'", b"list r3g_time_group 'Evening'",
                 409, 'time_group_invalid_reference'),
                (b"option r3g_time_group 'Evening'", b"option r3g_time_group 'No such group'",
                 400, 'invalid_config'),
            ):
                require(single['firewall'].count(old) == 1, 'Expected a single saved blacklist field to corrupt.')
                h.rewrite_fixture('etc/config/firewall', single['firewall'].replace(old, replacement))
                reject_pool_change(add_pool, status, code)
            h.rewrite_fixture('etc/config/firewall', single['firewall'])
            h.save('dhcp', session, add_pool, changed=('network', 'dhcp', 'firewall'))
            verify_lists(toggled, ['lan', 'fixture_lan2'])
            restored = h.cgi('dhcp', session=session).data
            added = restored['servers'][1]
            require(added['id'] and restored['servers'] == [primary, dict(secondary, id=added['id'])] and
                    restored['leases'] == initial['leases'], 'Server-only add lost a pool setting or reservation.')

            # Simulate missing LAN2 copies while a pool is ignored. Reactivation
            # must recover them for both the legacy and servers[] save paths.
            for disable, enable in (
                ({'servers': [primary, dict(added, disabled=True)]}, {'servers': [primary, added]}),
                ({'disabled': True}, {'disabled': False}),
                ({'servers': [dict(primary, disabled=True), added], 'disabled': False},
                 {'servers': [primary, added], 'disabled': False}),
            ):
                h.save('dhcp', session, disable, changed=('network', 'dhcp'))
                ignored = h.cgi('dhcp', session=session).data
                expected = disable.get('servers', [dict(primary, disabled=True), added])
                require(ignored['servers'] == expected and ignored['disabled'] == expected[0]['disabled'],
                        'The authoritative pool ignore state did not round-trip.')
                h.rewrite_fixture('etc/config/firewall', single['firewall'])
                h.save('dhcp', session, enable, changed=('network', 'dhcp', 'firewall'))
                verify_lists(toggled, ['lan', 'fixture_lan2'])
                require(h.cgi('dhcp', session=session).data == restored,
                        'Reactivating a pool lost settings, leases or saved blacklist data.')

            save_lists(old_lists)
            verify_lists(timed, ['lan', 'fixture_lan2'])
            cleared = dict(old_lists, ipv4=[dict(old_lists['ipv4'][0], time_group='')])
            save_lists(cleared)
            verify_lists(dict(timed, ipv4=old_lists['ipv4']), ['lan', 'fixture_lan2'])
            same_mac = dict(old_lists, ipv4=old_lists['ipv6'])
            save_lists(same_mac)
            verify_lists(dict(timed, ipv4=old_lists['ipv6']), ['lan', 'fixture_lan2'])
        finally:
            h.restore_configs(before)
            h.cgi('time.groups', method='POST', session=session, payload=old_groups)

    with h.case('DHCP display names preserve native pool identities and old API clients'):
        before = h.snapshot()
        initial = h.cgi('dhcp', session=session).data
        first, second = initial['servers']
        calls = len(h.calls())
        for bad in ('', 'bad name', 'x' * 33, second['name'], None):
            h.cgi('dhcp', method='POST', session=session, expected=400,
                  payload={'servers': [dict(first, name=bad), second]})
        h.unchanged(before)
        h.assert_calls_since(calls, ())
        try:
            renamed = [dict(first, name='Office_1'), dict(second, name='Guest_2')]
            h.save('dhcp', session, {'servers': renamed}, changed=('network', 'dhcp'))
            require(uci_section(parse_uci_export(h.snapshot()['dhcp']), 'dhcp', 'lan')['options'].get(
                    'r3g_name') == 'Office_1', 'The LAN label did not persist on the original UCI section.')
            old_client = [{k: v for k, v in row.items() if k != 'name'} for row in renamed]
            h.save('dhcp', session, {'servers': old_client}, changed=('network', 'dhcp'))
            result = h.cgi('dhcp', session=session).data
            require(result['servers'] == renamed and result['leases'] == initial['leases'],
                    'Saving an old client payload changed names, pool IDs or reservations.')
        finally:
            h.restore_configs(before)

    with h.case('DHCP lease DNS repairs owned legacy values and keeps pool DNS separate'):
        before = h.snapshot()
        fixture_path = 'etc/config/dhcp'
        initial = h.cgi('dhcp', session=session).data
        pool = initial['servers'][0]
        legacy_pool = ['2001:DB8:1111:2222:3333:4444:5555:aaaa',
                       '2001:DB8:1111:2222:3333:4444:5555:bbbb',
                       '2001:DB8:1111:2222:3333:4444:5555:cccc']
        legacy_lease = ['192.0.2.53', '2001:DB8::53', '198.51.100.53']
        pool_dns = ['198.100.100.101', '198.100.100.102', '198.100.100.103', '198.100.100.104']
        lease_dns = ['203.0.113.53', '192.0.2.53']
        # Replace the LAN pool option saved by the earlier multi-pool case;
        # leave the second pool and the existing option 1/3 markers alone.
        lines, in_lan, found_lan = [], False, False
        for line in before['dhcp'].splitlines(keepends=True):
            fields = shlex.split(line.decode())
            if fields and fields[0] == 'config':
                in_lan = fields == ['config', 'dhcp', 'lan']
                if in_lan:
                    found_lan = True
                    lines.append(line)
                    lines.append((" list dhcp_option '15,fixture.test'\n" +
                                  ''.join(f" list r3g_dns '{value}'\n" for value in legacy_pool) +
                                  f" list dhcp_option '6,{','.join(legacy_pool)}'\n").encode())
                    continue
            if in_lan and len(fields) == 3 and fields[0] in ('option', 'list') and (
                    fields[1] == 'r3g_dns' or (fields[1] == 'dhcp_option' and fields[2].startswith('6,'))):
                continue
            lines.append(line)
        require(found_lan, 'The fixture is missing the managed LAN pool.')
        fixture = b''.join(lines) + (
            "\nconfig host 'legacy_dns_host'\n"
            " option name 'legacy-dns'\n option ip '192.168.8.53'\n"
            " option mac '02:00:00:00:53:01'\n option r3g_managed '1'\n"
            " option r3g_dns_tag 'legacy_dns_tag'\n list tag 'legacy_dns_tag'\n"
            " list tag 'external_tag'\n"
            "config tag 'legacy_dns_tag'\n option r3g_lease_dns '1'\n"
            " option r3g_host 'legacy_dns_host'\n"
            f" list dhcp_option '6,{','.join(legacy_lease)}'\n"
            "config tag 'external_tag'\n list dhcp_option '15,external.test'\n"
        ).encode()

        def write(raw):
            h.rewrite_fixture(fixture_path, raw)

        def get():
            return h.cgi('dhcp', session=session).data

        def lease(data):
            return next(row for row in data['leases'] if row['id'] == 'legacy_dns_host')

        def payload(dns):
            return {'leases': [*initial['leases'], dict(lease(get()), dns=dns)]}

        def reject(body, status, code):
            snapshot, calls = h.snapshot(), len(h.calls())
            response = h.cgi('dhcp', method='POST', payload=body, session=session, expected=status)
            require(response.document['error']['code'] == code, 'Unexpected DHCP DNS rejection.')
            h.unchanged(snapshot)
            h.assert_calls_since(calls, ())

        try:
            write(fixture)
            data = get()
            require(lease(data)['dns'] == legacy_lease and data['servers'][0]['dns'] == legacy_pool,
                    'DHCP GET altered the old address spelling, list length or order.')
            three_v4 = ['192.0.2.53', '198.51.100.53', '203.0.113.53']
            write(fixture.replace(','.join(legacy_lease).encode(), ','.join(three_v4).encode()))
            require(lease(get())['dns'] == three_v4, 'DHCP GET dropped the old third IPv4 address.')
            write(fixture.replace(','.join(legacy_lease).encode(), b'2001:DB8::53'))
            require(lease(get())['dns'] == ['2001:DB8::53'], 'DHCP GET rejected an old IPv6-only list.')
            write(fixture)
            for bad in (three_v4, ['2001:db8::53'], legacy_lease[:2],
                        ['192.0.2.53', '192.0.2.53'], ['0.0.0.0'], None):
                reject(payload(bad), 400, 'invalid_config')
            for bad in ([*pool_dns, '192.0.2.13'], ['2001:db8::53'], legacy_lease[:2],
                        [*pool_dns[:3], pool_dns[0]], [*pool_dns[:3], '2001:db8::53']):
                reject({'servers': [dict(pool, dns=bad), *initial['servers'][1:]]}, 400, 'invalid_config')

            clear = payload([])
            for suffix in (b"\nconfig host 'outside_host'\n option ip '192.168.10.53'\n"
                           b" option mac '02:00:00:00:53:02'\n list tag 'legacy_dns_tag'\n",
                           b"\nconfig match 'external_match'\n option networkid 'legacy_dns_tag'\n",
                           b"\nconfig host 'dependent_host'\n list match_tag '!legacy_dns_tag'\n"):
                write(fixture + suffix)
                reject(clear, 409, 'unsupported_dhcp_host_dns')
                reject({'leases': initial['leases']}, 409, 'unsupported_dhcp_host_dns')
            write(fixture.replace(b"config tag 'legacy_dns_tag'\n",
                                  b"config tag 'legacy_dns_tag'\n list dhcp_option '15,keep.test'\n"))
            reject(clear, 409, 'unsupported_dhcp_host_dns')
            write(fixture.replace(b"config tag 'external_tag'\n",
                                  b"config tag 'external_tag'\n list dhcp_option 'option:dns-server,192.0.2.88'\n"))
            require(lease(get())['dns'] == legacy_lease, 'A separate external tag hid owned legacy values.')
            reject(clear, 409, 'dhcp_host_dns_conflict')
            write(fixture.replace(b" list dhcp_option '15,fixture.test'\n",
                                  b" list dhcp_option '15,fixture.test'\n"
                                  b" list dhcp_option_force '6,192.0.2.88'\n"))
            reject({'servers': [dict(pool, dns=[]), *initial['servers'][1:]]},
                   409, 'unsupported_dhcp_options')
            write(fixture.replace(('6,' + ','.join(legacy_pool)).encode(), b'6,192.0.2.88'))
            reject({'servers': [dict(pool, dns=pool_dns), *initial['servers'][1:]]},
                   409, 'unsupported_dhcp_options')

            # A DHCP save without a lease list migrates eligible managed rows,
            # while leaving an unmanaged reservation and external host DNS alone.
            old_rows = (
                "\nconfig host 'untagged_managed'\n option r3g_managed '1'\n"
                " option ip '192.168.8.55'\n option mac '02:00:00:00:53:05'\n"
                "config host 'untagged_external'\n"
                " option ip '192.168.8.56'\n option mac '02:00:00:00:53:06'\n"
                "config host 'external_dns_host'\n option r3g_managed '1'\n"
                " option ip '192.168.8.57'\n option mac '02:00:00:00:53:07'\n"
                " option networkid 'external_dns'\n"
                "config tag 'external_dns'\n list dhcp_option '6,192.0.2.89'\n"
            ).encode()
            write(fixture.replace(('6,' + ','.join(legacy_pool)).encode(), b'6,192.0.2.88') + old_rows)
            no_pool_dns_field = {key: value for key, value in pool.items() if key != 'dns'}
            h.save('dhcp', session, {'servers': [no_pool_dns_field, *initial['servers'][1:]]},
                   changed=('network', 'dhcp'))
            sections = parse_uci_export(h.snapshot()['dhcp'])
            managed = uci_section(sections, 'host', 'untagged_managed')
            require(uci_section(sections, 'tag', managed['options']['r3g_dns_tag'])['lists']['dhcp_option'] ==
                    ['6,0.0.0.0'] and
                    all('r3g_dns_tag' not in uci_section(sections, 'host', name)['options']
                        for name in ('untagged_external', 'external_dns_host')) and
                    uci_section(sections, 'tag', 'external_dns')['lists']['dhcp_option'] == ['6,192.0.2.89'] and
                    '6,192.0.2.88' in uci_section(sections, 'dhcp', 'lan')['lists']['dhcp_option'],
                    'Migration changed external DNS or missed a blank managed reservation.')

            write(fixture)
            omitted = {key: value for key, value in lease(get()).items() if key != 'dns'}
            h.save('dhcp', session, {'leases': [*initial['leases'], omitted]}, changed=('dhcp',))
            require(lease(get())['dns'] == legacy_lease, 'Omitting lease DNS rewrote legacy preferences.')
            h.save('dhcp', session, payload(lease_dns), changed=('dhcp',))
            require(lease(get())['dns'] == lease_dns, 'Replacing a legacy mixed lease list lost its new values.')
            write(fixture)
            h.save('dhcp', session, clear, changed=('dhcp',))
            sections = parse_uci_export(h.snapshot()['dhcp'])
            require(lease(get())['dns'] == [] and
                    uci_section(sections, 'tag', 'legacy_dns_tag')['lists']['dhcp_option'] == ['6,0.0.0.0'] and
                    uci_section(sections, 'tag', 'external_tag')['lists']['dhcp_option'] == ['15,external.test'],
                    'Clearing owned lease DNS did not select the local resolver or preserve the external tag.')

            h.save('dhcp', session, {'servers': [dict(pool, dns=pool_dns), *initial['servers'][1:]]},
                   changed=('network', 'dhcp'))
            sections = parse_uci_export(h.snapshot()['dhcp'])
            pool_options = uci_section(sections, 'dhcp', 'lan')['lists']['dhcp_option']
            require(get()['servers'][0]['dns'] == pool_dns and
                    uci_section(sections, 'dhcp', 'lan')['lists']['r3g_dns'] == pool_dns and
                    [v for v in pool_options if v.startswith('6,')] == ['6,' + ','.join(pool_dns)] and
                    '15,fixture.test' in pool_options and '6,' + ','.join(legacy_pool) not in pool_options and
                    uci_section(sections, 'tag', 'legacy_dns_tag')['lists']['dhcp_option'] == ['6,0.0.0.0'],
                    'Updating the pool changed the lease default or lost an unrelated pool option.')
            blank = {'name': 'router-dns', 'mac': '02:00:00:00:53:03', 'ip': '192.168.8.54'}
            h.save('dhcp', session, {'leases': [*get()['leases'], blank]}, changed=('dhcp',))
            blank_row = next(row for row in get()['leases'] if row['mac'] == blank['mac'])
            sections = parse_uci_export(h.snapshot()['dhcp'])
            blank_host = uci_section(sections, 'host', blank_row['id'])
            blank_tag = uci_section(sections, 'tag', blank_host['options']['r3g_dns_tag'])
            require(blank_row['dns'] == [] and blank_tag['lists']['dhcp_option'] == ['6,0.0.0.0'],
                    'A new lease omitting DNS did not select the router despite the configured pool DNS.')
            repaired = payload(lease_dns)
            repaired['leases'][-1]['netmask'] = '255.255.255.128'
            h.save('dhcp', session, repaired, changed=('dhcp',))
            data = get()
            sections = parse_uci_export(h.snapshot()['dhcp'])
            host = uci_section(sections, 'host', 'legacy_dns_host')
            mask_tag = uci_section(sections, 'tag', host['options']['r3g_mask_tag'])
            require(lease(data)['dns'] == lease_dns and lease(data)['netmask'] == '255.255.255.128' and
                    mask_tag['options'].get('force') == '1' and
                    mask_tag['lists']['dhcp_option'] == ['1,255.255.255.128'] and
                    uci_section(sections, 'tag', 'legacy_dns_tag')['lists']['dhcp_option'] ==
                    ['6,' + ','.join(lease_dns)], 'DHCP mask and ordered lease DNS did not round-trip separately.')
            reject({'servers': [dict(pool, gateway='192.168.8.254'), *initial['servers'][1:]]},
                   400, 'invalid_config')
            reject({'servers': [pool, dict(initial['servers'][1], ipaddr='203.0.113.10', gateway='203.0.113.10')]},
                   400, 'invalid_config')
            h.save('dhcp', session, {'leases': initial['leases']}, changed=('dhcp',))
            sections = parse_uci_export(h.snapshot()['dhcp'])
            require({s['name'] for s in sections}.isdisjoint({'legacy_dns_host', 'legacy_dns_tag', mask_tag['name']}) and
                    uci_section(sections, 'tag', 'external_tag')['lists']['dhcp_option'] == ['15,external.test'],
                    'Deleting an adjacent host and its owned tags removed an external tag or left managed tags.')

            write(fixture)
            h.save('dhcp', session, {'servers': [no_pool_dns_field, *initial['servers'][1:]]},
                   changed=('network', 'dhcp'))
            require(next(row for row in get()['servers'] if row['id'] == 'lan')['dns'] == legacy_pool,
                    'Omitting pool DNS rewrote legacy preferences.')
            h.save('dhcp', session, {'servers': [dict(pool, dns=[]), *initial['servers'][1:]]},
                   changed=('network', 'dhcp'))
            require(get()['servers'][0]['dns'] == [] and lease(get())['dns'] == legacy_lease,
                    'Clearing old pool DNS altered the legacy lease preferences.')
        finally:
            h.restore_configs(before)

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
        h.save('vlan', session, vlan_address_payload, changed=('network', 'dhcp', 'firewall', 'uhttpd'),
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
               changed=('network', 'dhcp', 'uhttpd'), lan_ip='192.168.8.2')
        # Deliberately issue a new login at the new address: this remains an
        # application-layer host/cookie check, not a uhttpd/browser test.
        fresh = h.session_from(h.cgi('login', method='POST', payload={'password': PASSWORD}))
        require(fresh.cookie != session.cookie, 'Fresh login did not issue independent credentials.')
        description = h.cgi('apply.status', session=fresh).data
        require(description == {'pending': False},
                'A fresh login after a direct LAN save saw legacy transaction state.')
        h.stop_watchdog()
        h.no_pending(fresh)
        after = h.unchanged(before, changed=('network', 'dhcp', 'uhttpd'))
        pool = uci_section(parse_uci_export(after['dhcp']), 'dhcp', 'lan')
        require(pool['options']['r3g_gateway'] == '192.168.8.2' and
                '3,192.168.8.2' in pool['lists']['dhcp_option'] and
                '3,192.168.8.1' not in pool['lists']['dhcp_option'],
                'LAN address move left a stale DHCP gateway.')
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

    exercise_smartdns(h, session)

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
