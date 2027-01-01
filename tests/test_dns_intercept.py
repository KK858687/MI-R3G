# SPDX-License-Identifier: GPL-2.0-only
"""Isolated forced-DNS renderer tests (Linux). nft validation is opt-in.

Set R3G_DNS_TEST_UCI to an existing UCI executable to use real UCI fixtures.
Run the optional check with R3G_DNS_TEST_NFT=1 on a Linux development host
with nft, iproute2, nsenter and privileges for network namespaces (root or sudo).
The old cron opt-in is blocked: it needs a separately reviewed Linux sandbox.
Only copies with their fixed paths redirected to the temporary fixture execute.
"""

import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import unittest


FILES = Path(__file__).resolve().parents[1] / 'package/r3g-ui/files'
HELPER = FILES / 'usr/sbin/r3g-dns-intercept'
INCLUDE = FILES / 'etc/nftables.d/40-r3g-dns-intercept.nft'
DEFAULTS = FILES / 'etc/uci-defaults/96-r3g-dns'


def redirect_paths(source, replacements):
    text = source.read_text(encoding='ascii')
    for fixed, fixture in replacements:
        if text.count(fixed) != 1:
            raise AssertionError(f'Expected one fixed path in {source}: {fixed}')
        text = text.replace(fixed, fixture)
    return text


RENDERER_PATHS = (
    ('config=/etc/config\n', 'config="$PWD/config"\n'),
    ('runtime=/var/run/r3g-dns-intercept\n', 'runtime="$PWD/runtime"\n'),
    ('\t[ -r /lib/functions/network.sh ] || return 1\n',
     '\t[ -r "$PWD/network.sh" ] || return 1\n'),
    ('\t. /lib/functions/network.sh\n', '\t. "$PWD/network.sh"\n'),
)


def validate_renderer_copy(text):
    """Fail before spawn on missing/duplicate redirects or a foreign source."""
    for original, replacement in RENDERER_PATHS:
        if original in text or text.count(replacement) != 1:
            raise AssertionError(f'Unsafe renderer redirect: {original.strip()}')
    for path in ('/etc/config', '/var/run/r3g-dns-intercept', '/lib/functions/network.sh'):
        if path in text:
            raise AssertionError(f'Residual production renderer path: {path}')
    tokens = shlex.split(text, comments=True)
    sources = [i for i, token in enumerate(tokens) if token in ('.', 'source')]
    if len(sources) != 1 or tokens[sources[0]:sources[0] + 2] != ['.', '$PWD/network.sh']:
        raise AssertionError('Expected only the redirected network library source')
    if 'eval' in tokens:
        raise AssertionError('Renderer fixture must not evaluate shell data')
    return text


def redirect_renderer(text):
    for original, replacement in RENDERER_PATHS:
        if text.count(original) != 1 or replacement in text:
            raise AssertionError(f'Expected one production renderer path: {original.strip()}')
        text = text.replace(original, replacement)
    return validate_renderer_copy(text)


def runtime_library(devices, down=(), cached=None):
    """Explicit netifd boundary double, never inferred from UCI or host state."""
    cached = devices if cached is None else cached
    if any(not re.fullmatch(r'[A-Za-z0-9_]+', name) for name in (*devices, *cached, *down)):
        raise AssertionError('Invalid runtime fixture logical interface')
    source = '''fixture_flushed=0
network_flush_cache() {
    printf 'flush\\n' >> "$PWD/network.calls"
    fixture_flushed=1
}
network_is_up() {
    printf 'up %s\\n' "$1" >> "$PWD/network.calls"
    case "$1" in
'''
    for name in down:
        source += f'        {shlex.quote(name)}) return 1 ;;\n'
    for name in sorted(set(devices) | set(cached)):
        source += f'        {shlex.quote(name)}) return 0 ;;\n'
    source += '''        *) return 1 ;;
    esac
}
network_get_device() {
    printf 'device %s %s\\n' "$1" "$2" >> "$PWD/network.calls"
    [ "$1" = dev ] || return 1
    case "$fixture_flushed:$2" in
'''
    for stage, mapping in ((0, cached), (1, devices)):
        for name, device in sorted(mapping.items()):
            source += f'        {shlex.quote(f"{stage}:{name}")}) dev={shlex.quote(device)} ;;\n'
    return source + '        *) return 1 ;;\n    esac\n}\n'


def expected_rules(device='br-lan'):
    return ('chain r3g_dns_prerouting {\n'
            '\ttype nat hook prerouting priority -101; policy accept;\n'
            f'\tiifname "{device}" meta l4proto {{ tcp, udp }} th dport 53 jump r3g_dns_redirect\n'
            '}\nchain r3g_dns_redirect {\n'
            '\tmeta l4proto { tcp, udp } fib daddr . mark . iif type != '
            '{ local, broadcast, multicast, anycast } counter redirect to :53\n}\n')


class RedirectTests(unittest.TestCase):
    def test_both_library_paths_redirect_and_device_body_is_preserved(self):
        original = HELPER.read_text(encoding='ascii')
        copied = redirect_renderer(original)
        restored = copied
        for fixed, fixture in RENDERER_PATHS:
            restored = restored.replace(fixture, fixed)
        self.assertEqual(restored, original)
        self.assertEqual(copied.count('"$PWD/network.sh"'), 2)

    def test_missing_duplicate_or_already_redirected_input_is_rejected(self):
        original = HELPER.read_text(encoding='ascii')
        for fixed, fixture in RENDERER_PATHS:
            for changed in (original.replace(fixed, ''), original + fixed,
                            original.replace(fixed, fixture)):
                with self.subTest(path=fixed, changed=changed[-60:]):
                    with self.assertRaises(AssertionError):
                        redirect_renderer(changed)

    def test_tampered_copy_is_rejected_before_any_child_can_run(self):
        copied = redirect_renderer(HELPER.read_text(encoding='ascii'))
        mutations = [copied + '\n. /etc/foreign-library\n',
                     copied + '\nif :; then source /etc/foreign-library; fi\n',
                     copied + '\n# /lib/functions/network.sh\n',
                     copied + '\neval "$untrusted"\n']
        for fixed, fixture in RENDERER_PATHS:
            mutations.extend((copied.replace(fixture, ''), copied + fixture,
                              copied.replace(fixture, fixed)))
        for changed in mutations:
            with self.subTest(tail=changed[-80:]):
                with self.assertRaises(AssertionError):
                    validate_renderer_copy(changed)

    def test_runtime_library_is_explicit_and_quotes_device_data(self):
        source = runtime_library({'lan': 'br-live', 'wan2': 'bad;$(touch forbidden)'},
                                 down=('wan2',), cached={'lan': 'br-cached'})
        self.assertIn('0:lan) dev=br-cached', source)
        self.assertIn('1:lan) dev=br-live', source)
        self.assertIn("dev='bad;$(touch forbidden)'", source)
        self.assertNotIn('uci ', source)
        self.assertNotIn('eval ', source)
        with self.assertRaises(AssertionError):
            runtime_library({'lan;exit': 'br-lan'})


class IncludeTests(unittest.TestCase):
    def test_only_fixed_fragment_is_included(self):
        self.assertIn('include "/var/run/r3g-dns-intercept/rules.nf[t]"',
                      INCLUDE.read_text(encoding='ascii').splitlines())


@unittest.skipUnless(sys.platform.startswith('linux') and shutil.which('sh'), 'Linux shell required')
class RendererTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='r3g-dns-test-')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.config = self.base / 'config'
        self.config.mkdir()
        self.runtime = self.base / 'runtime'
        self.fragment = self.runtime / 'rules.nft'
        helper_source = redirect_renderer(HELPER.read_text(encoding='ascii'))
        self.helper = self.base / 'render'
        self.helper.write_text(helper_source, encoding='ascii')
        self.env = {**os.environ, 'PATH': f'{self.base}:{os.environ["PATH"]}'}
        self.shell = ['sh']
        if shutil.which('busybox'):
            self.shell = ['busybox', 'ash']
        self.real = os.getenv('R3G_DNS_TEST_UCI')
        if self.real:
            binary = shutil.which(self.real)
            self.assertIsNotNone(binary, 'R3G_DNS_TEST_UCI must identify a real UCI executable')
            self.real = str(Path(binary).resolve())
            (self.base / 'delta').mkdir()
        self.write_configs()

    def fixture(self, name, contents):
        (self.config / name).write_text(textwrap.dedent(contents), encoding='ascii')

    def replace(self, package, old, new):
        config = self.config / package
        original = config.read_text(encoding='ascii')
        self.assertIn(old, original)
        config.write_text(original.replace(old, new), encoding='ascii')

    def write_configs(self):
        # Independent observed devices; changing a UCI field never changes these.
        self.runtime_devices = {'lan': 'br-lan', 'r3g_lan2': 'eth0.3', 'wan': 'eth0.2',
                                'wan6': 'eth0.2', 'guest': 'br-guest'}
        self.runtime_down = set()
        self.runtime_cached = None
        self.fixture('dhcp', '''
            config dnsmasq resolver
                option r3g_dns_intercept '1'
                option noresolv '1'
                option port '0'
                option localuse '0'
                option r3g_fixed53_bootstrap '1'
            config dhcp lan
                option interface 'lan'
            config host lease1
                option r3g_managed '1'
                option enable '1'
                option r3g_dns_tag 'dns_lease1'
                list tag 'dns_lease1'
                list tag 'mask_lease1'
                option ip '10.1.0.2'
                option mac '02:AA:00:00:00:01'
            config tag dns_lease1
                option r3g_lease_dns '1'
                option r3g_host 'lease1'
                list dhcp_option '6,192.0.2.9,198.51.100.9'
        ''')
        self.fixture('network', '''
            config interface lan
                option proto 'static'
                option device 'br-lan'
            config interface r3g_lan2
                option proto 'static'
                option device 'eth0.3'
            config interface wan
                option device 'eth0.2'
            config interface wan6
                option device '@wan'
            config interface guest
                option device 'br-guest'
        ''')
        self.fixture('firewall', '''
            config zone z_lan
                option name 'lan'
                option input 'ACCEPT'
                list network 'lan'
                list network 'r3g_lan2'
            config zone z_wan
                option name 'wan'
                list network 'wan'
                list network 'wan6'
            config zone z_guest
                option name 'guest'
                list network 'guest'
        ''')
        self.fixture('smartdns', '''
            config smartdns resolver
                option enabled '1'
                option port '53'
                option auto_set_dnsmasq '0'
        ''')

    def write_dual_wan_configs(self, pppoe=False, ipv6_uplink='wan2'):
        # WAN2 uses VLAN 3. The remaining LAN ports and Wi-Fi share br-lan.
        self.runtime_devices = {'lan': 'br-lan',
                                'wan': 'pppoe-wan' if pppoe else 'eth0.2',
                                'wan6': 'pppoe-wan' if pppoe else 'eth0.2',
                                'wan2': 'pppoe-wan2' if pppoe else 'eth0.3',
                                'wan2v6': 'pppoe-wan2' if pppoe else 'eth0.3'}
        self.runtime_down = set()
        self.runtime_cached = None
        wan_proto = 'pppoe' if pppoe else 'dhcp'
        wan6_device = '@wan' if pppoe else 'eth0.2'
        wan2v6_device = '@wan2' if pppoe else 'eth0.3'
        ip6class = 'wan2v6' if ipv6_uplink == 'wan2' else 'wan6'
        self.fixture('network', f'''
            config interface lan
                option proto 'static'
                option device 'br-lan'
                option r3g_ipv6_uplink '{ipv6_uplink}'
                list ip6class '{ip6class}'
            config interface wan
                option proto '{wan_proto}'
                option device 'eth0.2'
            config interface wan6
                option proto 'dhcpv6'
                option device '{wan6_device}'
            config interface wan2
                option proto '{wan_proto}'
                option device 'eth0.3'
            config interface wan2v6
                option proto 'dhcpv6'
                option device '{wan2v6_device}'
        ''')
        self.fixture('firewall', '''
            config zone z_lan
                option name 'lan'
                option input 'ACCEPT'
                list network 'lan'
            config zone z_wan
                option name 'wan'
                option input 'REJECT'
                option forward 'REJECT'
                list network 'wan'
                list network 'wan6'
                list network 'wan2'
                list network 'wan2v6'
        ''')

    def prepare_uci(self):
        source = ('#!/bin/sh\n'
                  '[ "$1|$2|$3|$4|$5|$6" = "-q|-s|-C|/dev/null|-c|$PWD/config" ] || exit 99\n'
                  'shift 6\n')
        if self.real:
            source += (f'exec {shlex.quote(self.real)} -q -s -C /dev/null -t "$PWD/delta" '
                       '-c "$PWD/config" "$@"\n')
        else:
            source += '[ "$1" != -X ] || shift\n' + self.mock_uci()
        uci = self.base / 'uci'
        uci.write_text(source, encoding='ascii')
        uci.chmod(0o755)

    def mock_uci(self):
        # Precompute fixture responses so each UCI lookup is a small shell
        # invocation. Real-library coverage can be enabled separately.
        responses = {}
        quote = shlex.quote
        for config in self.config.iterdir():
            package = config.name
            values = {}
            types = {}
            for line in config.read_text(encoding='ascii').splitlines():
                tokens = shlex.split(line, comments=True)
                if not tokens:
                    continue
                verb, key, value = tokens
                if verb == 'config':
                    section = f'{package}.{value}'
                    types[section] = key
                else:
                    option = f'{section}.{key}'
                    if verb == 'list':
                        values.setdefault(option, []).append(value)
                    else:
                        values[option] = value
            assignments = [f'{key}={value}' for key, value in types.items()]
            for key, value in values.items():
                parts = value if isinstance(value, list) else [value]
                assignments.append(f'{key}=' + ' '.join("'" + p.replace("'", "'\\''") + "'" for p in parts))
            responses[f'show {package}'] = '\n'.join(assignments)
            responses[f'changes {package}'] = 'pending' if (self.base / f'{package}.changes').exists() else ''
            for key, value in {**types, **values}.items():
                responses[f'get {key}'] = ' '.join(value) if isinstance(value, list) else value
            if package == 'dhcp':
                for i, section in enumerate(k for k, v in types.items() if v == 'dnsmasq'):
                    alias = f'dhcp.@dnsmasq[{i}]'
                    responses[f'get {alias}'] = 'dnsmasq'
                    for key in values:
                        if key.startswith(section + '.'):
                            responses[f'get {alias}{key[len(section):]}'] = responses[f'get {key}']

        return 'case "$*" in\n' + ''.join(
            f"{quote(key)}) printf '%s\\n' {quote(value)} ;;\n" for key, value in responses.items()
        ) + '*) exit 1 ;;\nesac\n'

    def uci(self, *args):
        return subprocess.check_output([self.real, '-q', '-s', '-C', '/dev/null', '-c', self.config,
                                        '-t', self.base / 'delta', *args], cwd=self.base, env=self.env,
                                       text=True, timeout=90)

    def run_helper(self, expected=0, *args):
        # Recheck the actual on-disk copy immediately before every spawn.
        validate_renderer_copy(self.helper.read_text(encoding='ascii'))
        (self.base / 'network.sh').write_text(
            runtime_library(self.runtime_devices, self.runtime_down, self.runtime_cached), encoding='ascii')
        (self.base / 'network.calls').unlink(missing_ok=True)
        original = {f.name: f.read_bytes() for f in self.config.iterdir()}
        self.prepare_uci()
        with subprocess.Popen([*self.shell, self.helper, *args], cwd=self.base,
                              env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, start_new_session=True) as process:
            try:
                stdout, stderr = process.communicate(timeout=90)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.communicate()
                raise
        self.assertEqual(process.returncode, expected, stderr)
        self.assertEqual(stdout, '')
        self.assertEqual({f.name: f.read_bytes() for f in self.config.iterdir()}, original)
        self.assertFalse(list(self.runtime.glob('.rules.*')))
        return stderr

    def rendered(self):
        self.assertEqual(self.run_helper(), '')
        self.assertEqual(self.fragment.stat().st_mode & 0o777, 0o600)
        return self.fragment.read_text(encoding='ascii')

    def network_calls(self):
        return (self.base / 'network.calls').read_text(encoding='ascii').splitlines()

    def assert_no_fragment(self):
        self.assertFalse(self.fragment.exists())
        self.assertFalse(list(self.runtime.glob('.rules.*')))

    def seed_stale_fragment(self):
        self.runtime.mkdir(exist_ok=True)
        self.fragment.write_text('# rules from a preceding invocation\n', encoding='ascii')

    def test_lan_names_and_exact_tcp_udp_dns_match(self):
        text = self.rendered()
        self.assertEqual(text, expected_rules())
        self.assertIn('type nat hook prerouting priority -101; policy accept;', text)
        self.assertIn('iifname "br-lan" meta l4proto { tcp, udp } th dport 53 jump r3g_dns_redirect', text)
        self.assertNotIn('"eth0.3"', text, 'No fixed53 listener exists on LAN2')
        self.assertNotIn('"br-guest"', text)
        self.assertNotIn('"eth0.2"', text)
        self.assertNotIn('hook output', text)
        self.assertIn('meta l4proto { tcp, udp } fib daddr . mark . iif type != '
                      '{ local, broadcast, multicast, anycast } counter redirect to :53', text)
        self.assertNotIn('r3g_dns_lan1', text)
        self.assertEqual(self.fragment.stat().st_mode & 0o777, 0o600)

    def test_dual_wan_and_ipv6_render_only_shared_lan_from_absent_fragment(self):
        expected = [
            'chain r3g_dns_prerouting {',
            'type nat hook prerouting priority -101; policy accept;',
            'iifname "br-lan" meta l4proto { tcp, udp } th dport 53 jump r3g_dns_redirect',
            '}',
            'chain r3g_dns_redirect {',
            'meta l4proto { tcp, udp } fib daddr . mark . iif type != '
            '{ local, broadcast, multicast, anycast } counter redirect to :53',
            '}',
        ]
        for pppoe in (False, True):
            for uplink in ('wan', 'wan2'):
                with self.subTest(pppoe=pppoe, ipv6_uplink=uplink):
                    self.write_dual_wan_configs(pppoe=pppoe, ipv6_uplink=uplink)
                    self.assert_no_fragment()
                    self.assertEqual([line.strip() for line in self.rendered().splitlines()], expected)
                    self.assertEqual(self.fragment.read_text(encoding='ascii'), expected_rules())
                    calls = self.network_calls()
                    for interface in ('lan', 'wan', 'wan6', 'wan2', 'wan2v6'):
                        self.assertIn(f'device dev {interface}', calls)
                    self.assertEqual(calls.count('flush'), 5)
                    self.fragment.unlink()
                    self.assert_no_fragment()

    def assert_unsafe_binding_withdraws_fragment(self, error):
        # First reject with a real fragment from the prior valid config, then
        # reject from an empty state without publishing any partial output.
        for prior_fragment in (True, False):
            with self.subTest(prior_fragment=prior_fragment):
                self.assertEqual(self.fragment.exists(), prior_fragment)
                self.assertEqual(self.run_helper(1), f'r3g-dns-intercept: {error}\n')
                self.assert_no_fragment()

    def test_dual_wan_rejects_wan2_networks_moved_to_lan_zone(self):
        for interface in ('wan2', 'wan2v6'):
            with self.subTest(interface=interface):
                self.write_dual_wan_configs()
                self.rendered()
                self.replace('firewall', f"    list network '{interface}'\n", '')
                self.replace('firewall', "list network 'lan'", f"list network 'lan'\n    list network '{interface}'")
                self.assert_unsafe_binding_withdraws_fragment('unexpected network in LAN firewall zone')

    def test_dual_wan_rejects_wan2_devices_overlapping_lan(self):
        for interface, proto, old, new in (
            ('wan2', 'dhcp', 'eth0.3', 'br-lan'),
            ('wan2v6', 'dhcpv6', '@wan2', '@lan'),
        ):
            with self.subTest(interface=interface, conflicting_device=new):
                self.write_dual_wan_configs(pppoe=interface == 'wan2v6')
                self.rendered()
                # Change just one interface; the other WAN2 interface keeps
                # its original device so it cannot mask a missing check.
                section = f"config interface {interface}\n    option proto '{proto}'\n    option device "
                self.replace('network', f"{section}'{old}'", f"{section}'{new}'")
                self.runtime_devices[interface] = 'br-lan'
                self.assert_unsafe_binding_withdraws_fragment('managed LAN overlaps another interface')

    def test_runtime_collisions_are_checked_independently_of_saved_devices(self):
        for pppoe in (False, True):
            for interface in ('wan2', 'wan2v6'):
                with self.subTest(pppoe=pppoe, interface=interface):
                    self.write_dual_wan_configs(pppoe=pppoe)
                    self.rendered()
                    saved = (self.config / 'network').read_bytes()
                    self.runtime_devices[interface] = 'br-lan'
                    self.assert_unsafe_binding_withdraws_fragment('managed LAN overlaps another interface')
                    self.assertEqual((self.config / 'network').read_bytes(), saved)

    def test_missing_down_or_invalid_runtime_lan_withdraws_rules(self):
        for mode in ('missing', 'down', 'unsafe', 'loopback'):
            with self.subTest(mode=mode):
                self.write_configs()
                self.rendered()
                if mode == 'missing':
                    del self.runtime_devices['lan']
                elif mode == 'down':
                    self.runtime_down.add('lan')
                else:
                    self.runtime_devices['lan'] = 'bad;$(touch forbidden)' if mode == 'unsafe' else 'lo'
                self.assert_unsafe_binding_withdraws_fragment('no managed LAN device')
                self.assertFalse((self.base / 'forbidden').exists())
                self.assertEqual(self.network_calls()[:2], ['flush', 'up lan'])

    def test_unavailable_wan2_devices_are_not_invented_or_intercepted(self):
        for pppoe in (False, True):
            for interface in ('wan2', 'wan2v6'):
                for mode in ('missing', 'down'):
                    with self.subTest(pppoe=pppoe, interface=interface, mode=mode):
                        self.write_dual_wan_configs(pppoe=pppoe)
                        if mode == 'missing':
                            del self.runtime_devices[interface]
                        else:
                            self.runtime_down.add(interface)
                        self.assertEqual(self.rendered(), expected_rules())
                        calls = self.network_calls()
                        self.assertIn(f'up {interface}', calls)
                        self.assertNotIn(f'device dev {interface}', calls)

    def test_flush_uses_fresh_devices_and_rechecks_fresh_overlap(self):
        self.write_dual_wan_configs(pppoe=True)
        self.runtime_cached = {**self.runtime_devices, 'lan': 'br-cached', 'wan2v6': 'br-live'}
        self.runtime_devices['lan'] = 'br-live'
        self.assertEqual(self.rendered(), expected_rules('br-live'))
        self.assertEqual(self.network_calls().count('flush'), 5)
        self.runtime_devices['wan2v6'] = 'br-live'
        self.assert_unsafe_binding_withdraws_fragment('managed LAN overlaps another interface')

    def test_saved_device_change_does_not_manufacture_runtime_evidence(self):
        self.write_dual_wan_configs(pppoe=True)
        self.replace('network', "option device '@wan2'", "option device '@lan'")
        self.assertEqual(self.rendered(), expected_rules())
        self.assertEqual(self.runtime_devices['wan2v6'], 'pppoe-wan2')

    def test_static_lease_metadata_leaves_rules_and_uci_unchanged(self):
        config = self.config / 'dhcp'
        original = config.read_text(encoding='ascii')
        no_lease = original.split('config host lease1', 1)[0]
        config.write_text(no_lease, encoding='ascii')
        expected = self.rendered()
        self.assertNotIn('counter return', expected)
        for option in ('6,192.0.2.9,198.51.100.9', '6,192.0.2.9,2001:db8::53', '6,invalid;redirect'):
            with self.subTest(option=option):
                # IPv6 and malformed option 6 values exercise the renderer's
                # indifference to the data, not DHCPv4 provisioning support.
                text = original.replace('6,192.0.2.9,198.51.100.9', option)
                config.write_text(text, encoding='ascii')
                self.assertEqual(self.rendered(), expected)
                self.assertEqual(config.read_text(encoding='ascii'), text)

    def test_large_lease_table(self):
        config = self.config / 'dhcp'
        original = config.read_text(encoding='ascii')
        template = original[original.index('config host lease1'):]
        expected = self.rendered()
        with config.open('a', encoding='ascii') as writer:
            for lease in range(2, 65):
                writer.write(template.replace('lease1', f'lease{lease}')
                             .replace('10.1.0.2', f'10.1.0.{lease + 1}')
                             .replace('02:AA:00:00:00:01', f'02:AA:00:00:00:{lease:02x}'))
        self.assertEqual(self.rendered(), expected)

    def test_interception_does_not_require_a_dhcp_pool(self):
        expected = self.rendered()
        self.replace('dhcp', "config dhcp lan\n    option interface 'lan'\n", '')
        self.assertEqual(self.rendered(), expected)

    def test_second_dnsmasq_withdraws_stale_rules(self):
        self.seed_stale_fragment()
        self.replace('dhcp', 'config dhcp lan', 'config dnsmasq other\nconfig dhcp lan')
        self.assertEqual(self.run_helper(1), 'r3g-dns-intercept: expected one dnsmasq instance\n')
        self.assert_no_fragment()

    def test_disabled_and_missing_setting_remove_existing_fragment(self):
        for setting in ("option r3g_dns_intercept '0'", ''):
            with self.subTest(setting=setting):
                self.write_configs()
                self.seed_stale_fragment()
                self.replace('dhcp', "option r3g_dns_intercept '1'", setting)
                original = {f.name: f.read_bytes() for f in self.config.iterdir()}
                self.run_helper()
                self.assert_no_fragment()
                self.assertEqual({f.name: f.read_bytes() for f in self.config.iterdir()}, original)

    def test_missing_dhcp_is_safe(self):
        self.seed_stale_fragment()
        (self.config / 'dhcp').unlink()
        self.run_helper()
        self.assert_no_fragment()

    def test_missing_smartdns_is_an_error_and_withdraws_stale_rules(self):
        self.seed_stale_fragment()
        (self.config / 'smartdns').unlink()
        self.assertEqual(self.run_helper(1), 'r3g-dns-intercept: cannot read committed SmartDNS settings\n')
        self.assert_no_fragment()

    def test_dnsmasq_fallback_withdraws_stale_rules(self):
        # A legacy DNS listener, not ignored metadata on DHCP-only dnsmasq.
        self.rendered()
        self.replace('dhcp', "option port '0'", "option port '53'\n    list server '192.0.2.53'")
        self.assert_unsafe_binding_withdraws_fragment('DHCP-only bootstrap is not complete')

    def test_each_fixed53_architecture_field_is_required(self):
        for package, old, replacements, error in (
            ('dhcp', "option port '0'", ("option port '53'", ''), 'DHCP-only bootstrap is not complete'),
            ('dhcp', "option localuse '0'", ("option localuse '1'", ''), 'DHCP-only bootstrap is not complete'),
            ('dhcp', "option noresolv '1'", ("option noresolv '0'", ''), 'DHCP-only bootstrap is not complete'),
            ('dhcp', "option r3g_fixed53_bootstrap '1'",
             ("option r3g_fixed53_bootstrap 'pending'", ''), 'DHCP-only bootstrap is not complete'),
            ('smartdns', "option port '53'", ("option port '6053'", ''),
             'missing managed SmartDNS listener configuration'),
            ('smartdns', "option enabled '1'", ("option enabled '0'", ''),
             'missing managed SmartDNS listener configuration'),
            ('smartdns', "option auto_set_dnsmasq '0'", ("option auto_set_dnsmasq '1'",),
             'missing managed SmartDNS listener configuration'),
        ):
            for new in replacements:
                with self.subTest(package=package, old=old, new=new):
                    self.write_configs()
                    self.rendered()
                    self.replace(package, old, new)
                    self.assert_unsafe_binding_withdraws_fragment(error)

    def test_legacy_forwarder_metadata_is_inert_and_never_rewritten(self):
        self.replace('dhcp', "option port '0'", "option port '0'\n    list server '127.0.0.1#6053'")
        saved = (self.config / 'dhcp').read_bytes()
        self.assertEqual(self.rendered(), expected_rules())
        self.assertEqual((self.config / 'dhcp').read_bytes(), saved)
        self.seed_stale_fragment()
        self.replace('dhcp', '127.0.0.1#6053', '192.0.2.53')
        self.assertEqual(self.rendered(), expected_rules())

    def test_noncommitted_configuration_withdraws_stale_rules(self):
        for package in ('dhcp', 'network', 'firewall', 'smartdns'):
            with self.subTest(package=package):
                self.seed_stale_fragment()
                if self.real:
                    marker = self.base / 'delta' / package
                    section = {'dhcp': 'resolver', 'network': 'lan', 'firewall': 'z_lan', 'smartdns': 'resolver'}[package]
                    self.uci('set', f'{package}.{section}.r3g_test=pending')
                else:
                    marker = self.base / (package + '.changes')
                    marker.touch()
                try:
                    description = {'dhcp': 'DHCP', 'smartdns': 'SmartDNS'}.get(package, package)
                    self.assertEqual(self.run_helper(1),
                                     f'r3g-dns-intercept: cannot read committed {description} settings\n')
                    self.assert_no_fragment()
                finally:
                    marker.unlink(missing_ok=True)

    @unittest.skipUnless(os.getenv('R3G_DNS_TEST_UCI'), 'real UCI check is opt-in')
    def test_committed_anonymous_lease_tag_round_trip(self):
        expected = self.rendered()
        # Start with a lease that has no override, as for the CGI's add path.
        self.replace('dhcp', "    option r3g_dns_tag 'dns_lease1'\n    list tag 'dns_lease1'\n", '')
        config = self.config / 'dhcp'
        config.write_text(config.read_text(encoding='ascii').split('config tag dns_lease1\n')[0],
                          encoding='ascii')
        section = self.uci('add', 'dhcp', 'tag').strip()
        for key, value in (('r3g_lease_dns', '1'), ('r3g_host', 'lease1')):
            self.uci('set', f'dhcp.{section}.{key}={value}')
        self.uci('add_list', f'dhcp.{section}.dhcp_option=6,192.0.2.10')
        self.uci('add_list', f'dhcp.lease1.tag={section}')
        self.uci('set', f'dhcp.lease1.r3g_dns_tag={section}')
        self.seed_stale_fragment()
        self.run_helper(1)
        self.assert_no_fragment()
        self.uci('commit', 'dhcp')
        self.assertEqual(self.rendered(), expected)
        self.assertEqual(self.uci('get', f'dhcp.{section}.dhcp_option').strip(), '6,192.0.2.10')

    @unittest.skipUnless(os.getenv('R3G_DNS_TEST_UCI'), 'real UCI check is opt-in')
    def test_multiline_option_cannot_be_interpreted_as_lease_data(self):
        expected = self.rendered()
        self.uci('set', "dhcp.lease1.description=it's a note\n"
                 "dhcp.fake_dnsmasq=dnsmasq\n\ndhcp.lease1.ip='10.1.0.8'")
        self.uci('commit', 'dhcp')
        self.assertEqual(self.rendered(), expected)

    def test_ambiguous_networks_withdraw_stale_rules(self):
        for package, old, new, runtime_interface, error in (
            ('firewall', "list network 'guest'", "list network 'lan'", None,
             'managed LAN also belongs to a non-LAN zone'),
            ('firewall', "list network 'wan'", "list device 'br-*'", None,
             'custom firewall zone selectors'),
            ('network', "option device 'br-guest'", "option device '@lan'", 'guest',
             'managed LAN overlaps another interface'),
            ('network', "option device 'eth0.2'", "option device 'br-lan'", 'wan',
             'managed LAN overlaps another interface'),
        ):
            with self.subTest(package=package, new=new):
                self.write_configs()
                self.rendered()
                self.replace(package, old, new)
                if runtime_interface:
                    self.runtime_devices[runtime_interface] = 'br-lan'
                self.assert_unsafe_binding_withdraws_fragment(error)

    def test_bad_arguments_do_not_apply_changes(self):
        self.seed_stale_fragment()
        fragment = self.fragment.read_text(encoding='ascii')
        self.run_helper(2, 'disable')
        self.assertEqual(self.fragment.read_text(encoding='ascii'), fragment)

    @unittest.skipUnless(os.getenv('R3G_DNS_TEST_NFT') == '1', 'isolated nft check is opt-in')
    def test_nft_check_and_reload_without_fragment(self):
        self.rendered()
        include = INCLUDE.read_text(encoding='ascii').replace('/var/run/r3g-dns-intercept/', f'{self.runtime}/')
        rules = self.base / 'fw4.nft'
        rules.write_text('table inet fw4\nflush table inet fw4\ntable inet fw4 {\n' + include +
                         'chain dstnat { type nat hook prerouting priority dstnat; policy accept; }\n}\n',
                         encoding='ascii')
        commands = '''
            nft -c -f "$1"
            nft -f "$1"
            nft list table inet fw4 | grep -F 'counter packets 0 bytes 0 redirect to :53'
            # The client has a gateway, but this disposable router has no
            # route to either resolver. Check NAT even without a DNS server.
            unshare -n sleep 45 &
            peer=$!
            trap 'kill "$peer" 2>/dev/null || :' EXIT
            while [ "$(readlink /proc/$$/ns/net)" = "$(readlink /proc/$peer/ns/net)" ]; do
                kill -0 "$peer" || exit 1
                sleep 0.02
            done
            client() { nsenter -t "$peer" -n "$@"; }
            ip link add br-lan type veth peer name testlan netns "$peer"
            ip addr add 10.1.0.1/24 dev br-lan
            ip -6 addr add 2001:db8:1::1/64 dev br-lan nodad
            ip link set br-lan up
            client ip link set testlan address 02:aa:00:00:00:01 up
            client ip addr add 10.1.0.2/24 dev testlan
            client ip -6 addr add 2001:db8:1::2/64 dev testlan nodad
            client ip route add default via 10.1.0.1
            client ip -6 route add default via 2001:db8:1::1
            if ip route get 192.0.2.9 || ip -6 route get 2001:db8:8::9; then exit 1; fi
            client python3 -I - <<'PY'
            import socket
            for family, address in [(socket.AF_INET, '192.0.2.9'), (socket.AF_INET6, '2001:db8:8::9')]:
                for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
                    with socket.socket(family, kind) as s:
                        s.settimeout(2)
                        if kind == socket.SOCK_DGRAM:
                            s.sendto(b'dns test', (address, 53))
                        else:
                            try:
                                s.connect((address, 53))
                            except (ConnectionRefusedError, TimeoutError):
                                pass
            PY
            nft list chain inet fw4 r3g_dns_redirect | grep -F 'counter packets 4 bytes '
            mv "$2" "$2.removed"
            nft -c -f "$1"
            nft -f "$1"
            if nft list table inet fw4 | grep -E 'jump r3g_dns|redirect to :53'; then
                exit 1
            fi
        '''
        sudo = [] if os.geteuid() == 0 else ['sudo', '-n']
        result = subprocess.run([*sudo, 'unshare', '-n', 'sh', '-ec', textwrap.dedent(commands),
                                 'sh', rules, self.fragment],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

    @unittest.skipUnless(os.getenv('R3G_DNS_TEST_CRON') == '1', 'BusyBox crontab check is opt-in')
    def test_cron_defaults_and_cache_migration(self):
        self.fail('Unsafe legacy cron/bootstrap fixture: use only a separately reviewed fixed Linux sandbox; '
                  'this refusal is not a cron/bootstrap test pass')
        self.assertIsNotNone(self.real, 'set R3G_DNS_TEST_UCI for the cron defaults test')
        busybox = shutil.which('busybox')
        self.assertIsNotNone(busybox, 'BusyBox with the crontab applet is required')
        sudo = [] if os.geteuid() == 0 else ['sudo', '-n']
        command = shlex.join([busybox, 'crontab'])
        root_env = [*sudo, 'env', f'PATH={self.env["PATH"]}']
        if 'LD_LIBRARY_PATH' in self.env:
            root_env.append(f'LD_LIBRARY_PATH={self.env["LD_LIBRARY_PATH"]}')
        (self.base / 'uci').write_text(
            f'#!/bin/sh\nexec {shlex.quote(self.real)} -C /dev/null -c "$PWD/config" -t "$PWD/delta" "$@"\n',
            encoding='ascii')
        (self.base / 'uci').chmod(0o755)
        defaults = self.base / 'defaults'
        defaults.write_text(redirect_paths(DEFAULTS, (
            ('cron_dir=/etc/crontabs\n', 'cron_dir="$PWD/crontabs"\n'),
            ('/tmp/r3g-dns-cron.XXXXXX', '"$PWD/r3g-dns-cron.XXXXXX"'),
            ('\tcrontab ', f'\t{command} '),
        )), encoding='ascii')
        spool = self.base / 'crontabs'
        spool.mkdir()
        root = spool / 'root'
        update = spool / 'cron.update'
        entry = '0 4 * * * /usr/sbin/r3g-dns-filter refresh 2>&1 | logger -t r3g-dns-filter\n'
        other = '# retained\n5 3 * * * /bin/true'
        root.write_text(other, encoding='ascii')
        for initial, managed, expected in ((None, False, '1500'), ('8192', False, '1500'),
                                            ('2048', False, '2048'), ('8192', True, '8192')):
            with self.subTest(initial=initial, managed=managed):
                (self.config / 'dhcp').unlink(missing_ok=True)
                config = 'config dnsmasq\n'
                if initial is not None:
                    config += f"\toption cachesize '{initial}'\n"
                if managed:
                    config += "\toption r3g_dns_enabled '0'\n"
                self.fixture('dhcp', config)
                subprocess.run([*root_env, busybox, 'ash', defaults], cwd=self.base,
                               check=True, timeout=90)
                cache = subprocess.check_output([*root_env, 'uci', 'get', 'dhcp.@dnsmasq[0].cachesize'],
                                                cwd=self.base, text=True, timeout=90)
                self.assertEqual(cache.strip(), expected)
                installed = subprocess.check_output([*sudo, busybox, 'crontab', '-c', spool, '-l'],
                                                    text=True, timeout=90)
                self.assertEqual(installed, other + '\n' + entry)
                if initial is None:
                    self.assertTrue(update.is_file(), 'crontab should notify crond through cron.update')
                    update.unlink()
                else:
                    self.assertFalse(update.exists(), 'already installed jobs should be left alone')

        root.unlink()
        subprocess.run([*root_env, busybox, 'ash', defaults], cwd=self.base, check=True, timeout=90)
        self.assertEqual(subprocess.check_output([*sudo, busybox, 'crontab', '-c', spool, '-l'],
                                                 text=True, timeout=90), entry)
