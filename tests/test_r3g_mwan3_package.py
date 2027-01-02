# SPDX-License-Identifier: GPL-2.0-only
"""Offline recipe and lifecycle tests. Set R3G_MWAN3_ARCHIVE to test a local download."""

import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest


PACKAGE = Path(__file__).resolve().parents[1] / 'package/r3g-mwan3'
COMMIT = 'cdd4fc56f4de9ccf56d40d6dc04a5b6a4e5a0ae6'
HASH = 'e0367e077ae3160974d48131b0e5a2586fcf1ed8c5135b314c01972e52d61a96'
RECIPE = (PACKAGE / 'Makefile').read_text(encoding='utf-8')
PATCHES = sorted((PACKAGE / 'patches').glob('*.patch'))
ARCHIVE = os.environ.get('R3G_MWAN3_ARCHIVE')


def patched_lines():
    """Read the new side of the hunks without downloading or running upstream."""
    return '\n'.join(line[1:] for patch in PATCHES
                     for line in patch.read_text(encoding='utf-8').splitlines()
                     if line.startswith((' ', '+')) and not line.startswith('+++ '))


RELOAD_PATCHES = {'120-propagate-apply-errors.patch': 1,
                  '160-upnp-mapping-tuples.patch': 2}
RELOAD_ANCHORS = (
    'LOG notice "reload escalated to restart as table inet mwan3 not initialised"',
    'LOG notice "reload: tracker mismatch (need $_expected_trackers, have $_running_trackers) -- restarting"',
)


def reload_file_sections(test, text, expected):
    """Text only: preserve distinct file sections and hunk boundaries."""
    old, new = '--- a/files/etc/init.d/mwan3', '+++ b/files/etc/init.d/mwan3'
    lines = text.splitlines()
    test.assertEqual(lines.count(old), expected)
    test.assertEqual(lines.count(new), expected)
    sections = []
    for start, line in enumerate(lines):
        if line != old:
            continue
        test.assertEqual(lines[start + 1], new)
        end = next((i for i in range(start + 2, len(lines)) if lines[i].startswith('--- ')), len(lines))
        body = []
        for content in lines[start + 2:end]:
            if content.startswith('@@ '):
                body.append('# distinct patch hunk')
            elif content.startswith((' ', '+')):
                body.append(content[1:])
        sections.append('\n'.join(body) + '\n')
    return sections


def assert_reload_patch_contract(test, patches):
    """Check exact named packaging text, not applied code or routing behavior."""
    test.assertEqual(set(patches), set(RELOAD_PATCHES))
    for name, expected in RELOAD_PATCHES.items():
        sections = reload_file_sections(test, patches[name], expected)
        if name == '160-upnp-mapping-tuples.patch':
            # 120 already guarded both restarts. Reapplying either change to
            # the old bare stop line breaks the ordered upstream patch series.
            for anchor in RELOAD_ANCHORS:
                test.assertNotIn(anchor, patches[name])
            test.assertNotRegex(patches[name], r'(?m)^[+-]\s*(?:stop|start)(?:[ \t]|$)')
            test.assertEqual(sections[0].count('r3g_mwan29_reload_body() {\n'), 1)
            test.assertIn('reload_service() { r3g_mwan29_call restore r3g_mwan29_reload_body; }', sections[0])
            continue
        for anchor in RELOAD_ANCHORS:
            test.assertEqual(sum(section.count(anchor) for section in sections), 1, name + ': ' + anchor)
        reload_sections = [section for section in sections if all(anchor in section for anchor in RELOAD_ANCHORS)]
        test.assertEqual(len(reload_sections), 1, name)
        source = reload_sections[0]
        test.assertEqual(source.count('\n\t\tstop || return 1\n\t\tstart\n'), 2, name)
        for anchor in RELOAD_ANCHORS:
            test.assertEqual(source.count('\t\t' + anchor + '\n\t\tstop || return 1\n\t\tstart\n'), 1, name)
        if name == '120-propagate-apply-errors.patch':
            test.assertEqual(source.count('config_foreach mwan3_rebuild_iface_rules interface\n'
                                          '\t[ "$MWAN3_APPLY_FAILED" = 0 ] || return 1\n'), 1)


class Mwan3Package(unittest.TestCase):
    def test_download(self):
        for assignment in (
            'PKG_NAME:=r3g-mwan3', 'PKG_VERSION:=3.6.12', 'PKG_RELEASE:=1',
            f'PKG_SOURCE_VERSION:={COMMIT}', f'PKG_HASH:={HASH}',
            'PKG_SOURCE_URL:=https://codeload.github.com/dl12345/mwan3/tar.gz',
            'PKG_SOURCE_URL_FILE:=$(PKG_SOURCE_VERSION)',
            'PKG_SOURCE:=mwan3-$(PKG_SOURCE_VERSION).tar.gz',
            'PKG_BUILD_DIR:=$(BUILD_DIR)/mwan3-$(PKG_SOURCE_VERSION)',
            '$(eval $(call BuildPackage,r3g-mwan3))',
        ):
            self.assertIn(assignment, RECIPE.splitlines())
        self.assertNotRegex(RECIPE, r'Build/Prepare|PKG_SOURCE_PROTO|\b(?:curl|wget)\b')

    def test_default_and_install(self):
        config = PACKAGE / 'files/etc/config/mwan3'
        self.assertEqual(config.read_bytes(), b"config globals 'globals'\n"
                         b"\toption enabled '0'\n\toption mmx_mask '0x3F00'\n")
        self.assertIn('$(INSTALL_CONF) ./files/etc/config/mwan3 $(1)/etc/config/mwan3', RECIPE)
        self.assertIn('CONFLICTS:=mwan3', RECIPE)
        self.assertNotRegex(RECIPE, r'rpcd|luci|ip-tiny|mwan3\.user|uci-defaults|/(?:pre|post)(?:inst|rm)')
        for path in ('etc/init.d/mwan3', 'etc/hotplug.d/iface/25-mwan3', 'usr/sbin/mwan3',
                     'usr/sbin/mwan3rtmon', 'usr/sbin/mwan3track', 'usr/share/ucode/mwan3/common.uc',
                     'lib/mwan3/mwan3-skeleton.nft', 'lib/mwan3/*.uc'):
            self.assertIn('$(PKG_BUILD_DIR)/files/' + path, RECIPE)
        for stem in ('mwan3ct', 'mwan3ipcheck', 'sockopt_wrap'):
            self.assertIn('$(PKG_BUILD_DIR)/src/' + stem + '.c', RECIPE)
        self.assertIn('$(PKG_BUILD_DIR)/libwrap_mwan3_sockopt.so.1.0 $(1)/lib/mwan3/', RECIPE)

    def test_runtime_dependencies(self):
        deps = set(re.findall(r'\+([\w-]+)', RECIPE))
        self.assertEqual(deps, set('''ip-full libnetfilter-conntrack libmnl libnfnetlink
            kmod-nft-core kmod-nft-fib kmod-nft-nat nftables-json flock jshn jsonfilter
            netifd procd ubus uci ucode ucode-mod-rtnl ucode-mod-uloop ucode-mod-uci
            ucode-mod-ubus ucode-mod-fs ucode-mod-socket ucode-mod-log'''.split()))

    def test_gates_precede_state_changes(self):
        source = patched_lines()
        self.assertIn('if ! mwan3_should_start; then\n\t\tstop_service', source)
        self.assertIn('mv "$MWAN3_STATUS_DIR/active" "$MWAN3_STATUS_DIR/stopping" || return 1', source)
        self.assertIn('[ -f "$MWAN3_STATUS_DIR/stopping" ] || return 0', source)
        self.assertIn('reload_service() {\n\tif ! mwan3_should_start; then\n\t\tstop', source)
        self.assertIn('procd_lock\nmwan3_active || exit 0', source)
        self.assertIn('mwan3_active || return 0\n\tINTERFACE=$1', source)
        self.assertIn('cur.get("mwan3", "globals", "enabled") !== "1"', source)
        self.assertIn('!stat("/var/run/mwan3/active")', source)
        self.assertIn('start|stop|restart)\n\t\texec /etc/init.d/mwan3 "$1"', source)
        self.assertNotRegex(source, r'ubus call mwan3 |/etc/init.d/mwan3 (?:enable|disable)')

    def test_inbound_replies(self):
        source = patched_lines()
        self.assertIn('ct direction original fib daddr type local meta mark & $MMX_MASK == 0 '
                      '$(mwan3_nft_mark_expr $iface_mark $MMX_MASK)', source)
        for chain, selector in [('prerouting', 'ct status dnat '), ('output', '')]:
            prefix = f'mwan3_nft_push "add rule inet mwan3 mwan3_{chain} '
            self.assertIn(prefix + 'meta mark & $MMX_MASK == 0 ct mark & $MMX_MASK vmap { $restore_vmap }"\n\t'
                          + prefix + 'ct direction reply ' + selector + 'meta mark & $MMX_MASK != 0 return"', source)

    def test_reload_guards(self):
        patches = {name: (PACKAGE / 'patches' / name).read_text(encoding='utf-8') for name in RELOAD_PATCHES}
        assert_reload_patch_contract(self, patches)

    def test_reload_guards_reject_missing_duplicate_and_weakened_text(self):
        patches = {name: (PACKAGE / 'patches' / name).read_text(encoding='utf-8') for name in RELOAD_PATCHES}
        for name, original in patches.items():
            header = '--- a/files/etc/init.d/mwan3\n+++ b/files/etc/init.d/mwan3\n'
            positions = [match.start() for match in re.finditer(re.escape(header), original)]
            mutations = [original + header + '@@ -1,1 +1,1 @@\n context\n']
            for position in positions:
                end = original.find('\n--- ', position + len(header))
                end = len(original) if end < 0 else end + 1
                mutations.append(original[:position] + original[end:])
            if name == '120-propagate-apply-errors.patch':
                for anchor in RELOAD_ANCHORS:
                    mutations.extend((original.replace(anchor, 'BROKEN_ANCHOR'),
                                      original.replace(anchor, anchor + '\n ' + anchor)))
                matches = list(re.finditer(re.escape('+\t\tstop || return 1\n \t\tstart\n'), original))
                self.assertEqual(len(matches), 2)
                for match in matches:
                    for weakened in ('+\t\tstop\n \t\tstart\n',
                                     '+\t\tstop || return 0\n \t\tstart\n',
                                     '+\t\tstop || return 1\n'):
                        mutations.append(original[:match.start()] + weakened + original[match.end():])
                guard = (' \tconfig_foreach mwan3_rebuild_iface_rules interface\n'
                         '+\t[ "$MWAN3_APPLY_FAILED" = 0 ] || return 1')
                self.assertEqual(original.count(guard), 1)
                mutations.append(original.replace(guard, guard.replace('return 1', 'return 0')))
            else:
                for anchor in RELOAD_ANCHORS:
                    mutations.append(original + ' \t\t' + anchor + '\n-\t\tstop\n+\t\tstop || return 1\n')
                mutations.extend((original + '-\t\tstop || return 1\n+\t\tstop\n',
                                  original + '+\t\tstop || return 0\n',
                                  original.replace('r3g_mwan29_reload_body', 'wrong_body')))
            for index, changed in enumerate(mutations):
                with self.subTest(patch=name, mutation=index):
                    with self.assertRaises(AssertionError):
                        assert_reload_patch_contract(self, {**patches, name: changed})

    @unittest.skipUnless(shutil.which('sh'), 'POSIX shell required for isolated guard test')
    def test_isolated_guards(self):
        # Only pure guards, local fixtures and shell builtins. No init script,
        # service functions, hotplug handler or host UCI/network calls.
        source = patched_lines()
        guards = '\n'.join(re.search(rf'(?ms)^{name}\(\) \{{.*?^\}}$', source)[0] for name in (
            'mwan3_enabled', 'mwan3_active', 'mwan3_should_start', 'service_running', 'boot'))
        program = guards + r'''
PATH=/no-external-commands
MWAN3_STATUS_DIR=.
uci() { [ "$*" = '-q get mwan3.globals.enabled' ] && printf '%s\n' "$flag"; }
config_load() { [ "$1" = mwan3 ]; }
config_foreach() { "$1" wan; }
config_get_bool() { _e=$iface; }
start() { boot_called=1; }
for flag in '' 0 01 yes true 1; do
    boot_called=0
    boot
    wanted=0
    [ "$flag" = 1 ] && wanted=1
    [ "$boot_called" = "$wanted" ] || exit 1
    for iface in 0 1; do
        got=0
        mwan3_should_start && got=1
        [ "$got" = "$((wanted * iface))" ] || exit 2
    done
    cleanup=0
    service_running && cleanup=1
    [ "$cleanup" = "$1" ] || exit 3
    active=0
    mwan3_active && active=1
    [ "$active" = "$((wanted * cleanup))" ] || exit 4
done
'''
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, 'mmx_mask').touch()
            for marker in ('0', '1'):
                if marker == '1':
                    Path(tmp, 'active').touch()
                subprocess.run(['sh', '-s', marker], input=program, text=True, cwd=tmp, check=True)

    @unittest.skipUnless(shutil.which('sh'), 'POSIX shell required for isolated restart test')
    def test_restart_exit_codes(self):
        # rc.common discards the result of start_service and stop_service.
        # Simulate that behavior and exercise the actual completion callbacks.
        source = patched_lines()
        guards = '\n'.join(re.search(rf'(?ms)^{name}\(\) \{{.*?^\}}$', source)[0] for name in (
            'restart', 'service_stopped', 'service_started'))
        program = guards + r'''
PATH=/no-external-commands
MWAN3_STATUS_DIR=.
LOG() { :; }
mwan3_enabled() { [ "$enabled" = 1 ]; }
service_running() { [ "$running" = 1 ]; }
stop() {
    calls="${calls}S"
    [ "$cleanup" = 1 ] && running=0
    service_stopped
}
start() {
    calls="${calls}A"
    running=1
    MWAN3_START_OK=$load
    service_started
}
check() {
    calls=''; enabled=$1; running=$2; cleanup=$3; load=$4
    restart
    rc=$?
    [ "$rc:$running:$calls" = "$5" ] || exit 1
}
check 0 0 1 0 0:0:S
check 0 1 1 0 0:0:S
check 0 1 0 0 1:1:S
check 1 1 0 1 1:1:S
check 1 1 1 0 1:0:SAS
check 1 0 1 1 0:1:SA
'''
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(['sh', '-s'], input=program, text=True, cwd=tmp, check=True)

    def patched_root(self, tmp):
        self.assertEqual(hashlib.sha256(Path(ARCHIVE).read_bytes()).hexdigest(), HASH)
        with tarfile.open(ARCHIVE, 'r:gz') as archive:
            self.assertEqual(archive.pax_headers['comment'], COMMIT)
            archive.extractall(tmp, filter='data')
        root = Path(tmp, 'mwan3-' + COMMIT)
        self.assertIn('PKG_VERSION:=3.6.12\nPKG_RELEASE:=1', (root / 'Makefile').read_text())
        init = root / 'files/etc/init.d/mwan3'
        before = None
        for patch in PATCHES:
            if patch.name == '160-upnp-mapping-tuples.patch':
                before = re.search(rb'(?ms)^reload_service\(\) (\{.*?^\})$', init.read_bytes())[1]
            subprocess.run(['git', '-c', 'core.autocrlf=false', 'apply', '--whitespace=error', str(patch)],
                           cwd=root, check=True)
        after = re.search(rb'(?ms)^r3g_mwan29_reload_body\(\) (\{.*?^\})$', init.read_bytes())[1]
        self.assertEqual(after, before)
        for anchor in RELOAD_ANCHORS:
            self.assertEqual(after.count((anchor + '\n\t\tstop || return 1\n\t\tstart\n').encode()), 1)
        return root

    @unittest.skipUnless(ARCHIVE, 'set R3G_MWAN3_ARCHIVE to a local pinned source tarball')
    def test_reload_exit_codes(self):
        # Isolate only the patched function. No rc.common, service or network commands.
        with tempfile.TemporaryDirectory() as tmp:
            init = (self.patched_root(tmp) / 'files/etc/init.d/mwan3').read_text(encoding='utf-8')
            reload_fn = re.search(r'(?ms)^r3g_mwan29_reload_body\(\) \{.*?^\}$', init)[0]
            program = reload_fn + r'''
PATH=/no-external-commands
NFT=test_nft
NO_IPV6=1
MWAN3_NEED_DNSMASQ_HUP=0
MWAN3_APPLY_FAILED=1
LOG() { :; }
mwan3_should_start() { :; }
service_running() { :; }
mwan3_init() { :; }
test_nft() { [ "$scenario" != missing ]; }
stop() { calls="$calls stop"; return "$stop_rc"; }
start() { calls="$calls start"; return "$start_rc"; }
mwan3_nft_reload_start() { :; }
mwan3_ensure_nft_framework() { :; }
mwan3_render_config_ipsets() { :; }
mwan3_cleanup_orphaned_ipsets() { :; }
mwan3_set_dynamic_sets() { :; }
mwan3_set_connected_sets() { :; }
mwan3_set_custom_sets() { :; }
mwan3_rebuild_iface_nft() { :; }
mwan3_set_general_nft() { :; }
mwan3_set_policies_nft() { :; }
mwan3_set_user_rules() { :; }
mwan3_nft_reload_commit() { calls="$calls nft"; [ "$MWAN3_APPLY_FAILED" = 0 ] && [ "$scenario" != nft ]; }
mwan3_update_iface_to_table() { :; }
mwan3_set_general_rules() { [ "$scenario" != general ] || MWAN3_APPLY_FAILED=1; }
mwan3_set_member_backstops() { [ "$scenario" != backstop ] || MWAN3_APPLY_FAILED=1; }
mwan3_rebuild_iface_rules() {
    calls="$calls $1"
    [ "$scenario" != "$1" ] || MWAN3_APPLY_FAILED=1
}
config_foreach() { "$1" wan; "$1" wan2; }
config_get_bool() { enabled=1; }
config_get() { printf 'track_ip'; }
procd_running() { [ "$scenario:$2" != mismatch:track_wan2 ]; }
procd_send_signal() { calls="$calls $2"; }
mwan3_write_dnsmasq_fragments() { calls="$calls dns"; }
check() {
    scenario=$1; stop_rc=$2; start_rc=$3; calls=''
    r3g_mwan29_reload_body
    result="$?$calls"
    [ "$result" = "$4" ] || { printf '%s: got %s, wanted %s\n' "$scenario" "$result" "$4" >&2; exit 1; }
}
check nft 0 0 '1 nft'
check general 0 0 '1 nft'
check backstop 0 0 '1 nft'
check wan 0 0 '1 nft wan wan2'
check wan2 0 0 '1 nft wan wan2'
check ok 0 0 '0 nft wan wan2 rtmon_ipv4 track_wan track_wan2 dns'
check missing 1 0 '1 stop'
check missing 0 1 '1 stop start'
check missing 0 0 '0 stop start'
check mismatch 1 0 '1 nft wan wan2 rtmon_ipv4 track_wan dns stop'
check mismatch 0 1 '1 nft wan wan2 rtmon_ipv4 track_wan dns stop start'
check mismatch 0 0 '0 nft wan wan2 rtmon_ipv4 track_wan dns stop start'
'''
            subprocess.run(['sh', '-s'], input=program.encode(), cwd=tmp, check=True, timeout=10)

    @unittest.skipUnless(ARCHIVE, 'set R3G_MWAN3_ARCHIVE to a local pinned source tarball')
    def test_offline_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.patched_root(tmp)
            for path in ('etc/init.d/mwan3', 'etc/hotplug.d/iface/25-mwan3', 'usr/sbin/mwan3',
                         'usr/sbin/mwan3track', 'lib/mwan3/common.sh', 'lib/mwan3/mwan3.sh'):
                source = (root / 'files' / path).read_text(encoding='utf-8')
                self.assertNotIn('ubus call mwan3 ', source)
                subprocess.run(['sh', '-n', 'files/' + path], cwd=root, check=True)
            init = (root / 'files/etc/init.d/mwan3').read_text(encoding='utf-8')
            self.assertLess(init.index('if ! nft -f'), init.index('touch "$MWAN3_STATUS_DIR/active"'))
            self.assertIn('for _f in "$MWAN3_STATUS_DIR/table.$family."*', init)
            self.assertLess(init.index('mwan3_nft_batch_commit || return 1'), init.index('config_foreach start_tracker'))
            self.assertIn('wait "$pid" || MWAN3_APPLY_FAILED=1', init)
            self.assertIn('mwan3_ensure_nft_framework || return 1', init)
            stop = init.split('r3g_mwan29_stop_body() {', 1)[1].split('r3g_mwan29_reload_body() {', 1)[0]
            self.assertNotIn('mwan3_enabled', stop)
            self.assertLess(stop.index('"$MWAN3_STATUS_DIR/stopping" ] || return 0'), stop.index('mwan3_init'))
            self.assertIn("'delete table inet mwan3' | $NFT -f - || return 1", stop)
            hotplug = (root / 'files/etc/hotplug.d/iface/25-mwan3').read_text(encoding='utf-8')
            self.assertLess(hotplug.index('mwan3_active || exit 0'), hotplug.index('$NFT list chain'))


if __name__ == '__main__':
    unittest.main()
