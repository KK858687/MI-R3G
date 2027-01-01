#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline checks of the R3G v1 package document and synthetic OPKG lists."""

import json
import re
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/package-inventory.py'
INVENTORY = runpy.run_path(str(SCRIPT))
DOCUMENT = ROOT / 'docs/PACKAGES.zh-CN.md'


def assert_fixed53_bootstrap(test, source):
    """DNS-only textual contract; never executes bootstrap or loads its refs."""
    test.assertIn("main='dhcp.@dnsmasq[0]'\nsmart='smartdns.@smartdns[0]'", source)
    test.assertIn('''image_cache_default=0
if [ "$state" != 1 ] && ! has "$main.r3g_dns_enabled" &&
	[ "$(get "$main.cachesize")" = "$(rom_get "$main.cachesize")" ] &&
	[ "$(get "$smart.cache_size")" = "$(rom_get "$smart.cache_size")" ]; then
	case "$(rom_get "$main.cachesize")" in ''|8192) image_cache_default=1 ;; esac
fi''', source)
    test.assertIn('''	if [ "$image_cache_default" = 1 ]; then
		uci set "$smart.cache_size=1500" || refuse 'cannot retain the R3G image-default cache intent'
	fi''', source)
    test.assertEqual(source.count('$smart.cache_size=1500'), 1)
    test.assertNotRegex(source, r'(?m)^\s*uci\s+(?:-q\s+)?(?:set|add_list|delete)\s+[^\n]*'
                               r'(?:\$main[.]cachesize|dhcp[.][^\s=]+[.]cachesize)')
    for assignment in ('$main.port=0', '$main.localuse=0', '$main.noresolv=1',
                       '$smart.enabled=1', '$smart.port=53', '$smart.auto_set_dnsmasq=0'):
        test.assertIn(f'uci set "{assignment}" || refuse ', source)
    test.assertIn('0 4 * * *', source)


class Fixed53BootstrapTests(unittest.TestCase):
    def test_dns_only_first_boot_contract(self):
        source = (ROOT / 'package/r3g-ui/files/etc/uci-defaults/96-r3g-dns').read_text(encoding='utf-8')
        assert_fixed53_bootstrap(self, source)

    def test_dns_only_contract_rejects_wrong_owner_or_weakened_image_guards(self):
        source = (ROOT / 'package/r3g-ui/files/etc/uci-defaults/96-r3g-dns').read_text(encoding='utf-8')
        targets = ('image_cache_default=0', '[ "$state" != 1 ] && ! has "$main.r3g_dns_enabled"',
                   '[ "$(get "$main.cachesize")" = "$(rom_get "$main.cachesize")" ]',
                   '[ "$(get "$smart.cache_size")" = "$(rom_get "$smart.cache_size")" ]',
                   "''|8192) image_cache_default=1", '[ "$image_cache_default" = 1 ]',
                   '$smart.cache_size=1500', '$main.port=0', '$main.localuse=0', '$main.noresolv=1',
                   '$smart.enabled=1', '$smart.port=53', '$smart.auto_set_dnsmasq=0', '0 4 * * *')
        for target in targets:
            with self.subTest(target=target):
                self.assertIn(target, source)
                with self.assertRaises(AssertionError):
                    assert_fixed53_bootstrap(self, source.replace(target, 'BROKEN'))
        with self.assertRaises(AssertionError):
            assert_fixed53_bootstrap(self, source + '\nuci set "$main.cachesize=1500"\n')
        with self.assertRaises(AssertionError):
            assert_fixed53_bootstrap(self, source + '\nuci set "$smart.cache_size=1500"\n')


class PackageInventory(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.manifest = Path(temp.name) / 'image.manifest'
        self.status = Path(temp.name) / 'status'
        self.seed = Path(temp.name) / 'seed'

    def cli(self, *args):
        return subprocess.run([sys.executable, '-B', str(SCRIPT), *args], cwd=self.manifest.parent,
                              capture_output=True, check=False)

    def test_complete_chinese_inventory(self):
        doc = DOCUMENT.read_text(encoding='utf-8')
        self.assertEqual(doc, INVENTORY['render']())
        seed = (ROOT / 'config/r3g.config').read_text(encoding='utf-8')
        expected = re.findall(r'^CONFIG_PACKAGE_(.+)=y$', seed, re.M)
        rows = re.findall(r'^\| `([^`]+)` \| ([^|]+) \| ([^|]+) \|$', doc, re.M)
        self.assertCountEqual([name for name, _, _ in rows], expected)
        self.assertIn(f'显式选入 {len(expected)} 个包', doc)
        for name, category, note in rows:
            self.assertTrue(category.strip(), name)
            self.assertRegex(note, r'[\u4e00-\u9fff].*：.*[\u4e00-\u9fff]', name)
            self.assertNotIn('待核对', note, name)
        checked = self.cli('--check')
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.assertEqual(self.cli().stdout, DOCUMENT.read_bytes())

    def test_source_references_and_first_boot(self):
        doc = DOCUMENT.read_text(encoding='utf-8')
        refs = dict(re.findall(r'^\[(\w+)\]: (\S+)$', doc, re.M))
        self.assertEqual(set(re.findall(r'\]\[(\w+)\]', doc)), set(refs))
        local = {key: (DOCUMENT.parent / path).read_text(encoding='utf-8')
                 for key, path in refs.items() if path.startswith('../')}
        lock = json.loads(local['lock'])
        for url in refs.values():
            for repo in (lock['lede'], *lock['feeds']):
                if url.startswith(repo['url'].removesuffix('.git') + '/'):
                    self.assertIn('/blob/' + repo['commit'] + '/', url)
        self.assertIn('WAN2 与多 WAN | 关', doc)
        self.assertIn("option enabled '0'", local['mwan'])
        self.assertIn('mwan3_enabled || return 0', local['mwanboot'])
        self.assertIn('wireless.$1.disabled=1', local['ui'])
        self.assertIn('listen_https=$lan_ip:443', local['ui'])
        assert_fixed53_bootstrap(self, local['dns'])
        self.assertIn('0 4 * * *', local['dns'])
        self.assertIn('r3g-vpn enable', local['vpn'])
        self.assertIn('[ -e "$file" ] || continue', local['vpnboot'])
        for option in ('flow_offloading=0', 'flow_offloading_hw=0'):
            for source in (doc, local['ui'], local['prepare']):
                self.assertIn(option, source)

    def test_seed_filter_and_unreviewed_selection(self):
        self.seed.write_bytes(b'CONFIG_PACKAGE_dnsmasq=y\nCONFIG_PACKAGE_test=m\n'
                              b'# CONFIG_PACKAGE_other is not set\nCONFIG_IPV6=y\n')
        self.assertEqual(INVENTORY['selected'](self.seed), {'dnsmasq'})
        self.seed.write_bytes(b'CONFIG_PACKAGE_future-package=y\n')
        with self.assertRaisesRegex(ValueError, 'future-package'):
            INVENTORY['render'](self.seed)

    def test_wireguard_disabled_inventory_matches_seed_without_hiding_shared_packages(self):
        names = INVENTORY['selected'](ROOT / 'config/r3g.config')
        self.assertTrue({'ip-full', 'libbpf'} <= names)
        self.assertFalse({'wireguard-tools', 'kmod-wireguard'} & names)
        report = INVENTORY['render']()
        self.assertIn('| WireGuard | 构建禁用 |', report)
        rows = re.findall(r'^\| `([^`]+)` \|', report, re.M)
        self.assertNotIn('wireguard-tools', rows)
        self.assertNotIn('kmod-wireguard', rows)
        self.seed.write_bytes(b'CONFIG_PACKAGE_kmod-udptunnel4=y\nCONFIG_PACKAGE_ip-full=y\n')
        shared = INVENTORY['render'](self.seed)
        self.assertIn('| `kmod-udptunnel4` |', shared)
        self.assertIn('| `ip-full` |', shared)

    def test_manifest_separates_known_and_unknown_extras(self):
        self.manifest.write_bytes(b'kernel - 6.18.68~fixture-r1\ndnsmasq - 2.9-1\nfuture-package - 0.1\n')
        result = self.cli('--manifest', self.manifest)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = result.stdout.decode('utf-8').split('## 首次开机')[0]
        self.assertIn('匹配显式选包 1 项，额外 2 项', report)
        self.assertIn('`r3g-ui`', report)
        extra, matched = report.split('### 与显式选包匹配的包')
        self.assertIn('`kernel` | `6.18.68~fixture-r1` | 系统与启动', extra)
        self.assertIn('`future-package` | `0.1` | 待核对', extra)
        self.assertIn('`dnsmasq` | `2.9-1` | 地址分配与域名', matched)

    def test_abi_suffix_only_from_matching_installed_status(self):
        self.manifest.write_bytes(b'libuci123 - 1.0-r1\n')
        self.status.write_bytes(b'Package: libuci123\nVersion: 1.0-r1\nStatus: install ok installed\nABIVersion: 123\n')
        no_status = INVENTORY['render'](manifest=self.manifest)
        self.assertIn('`libuci123` | `1.0-r1` | 待核对', no_status)
        result = self.cli('--manifest', self.manifest, '--status', self.status)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('匹配显式选包 1 项，额外 0 项', result.stdout.decode('utf-8'))
        self.assertIn('`libuci123` | `1.0-r1` | 管理与安全连接', result.stdout.decode('utf-8'))
        for invalid in (b'libuci123 - 2\n', b'libuci - 1.0-r1\n'):
            self.manifest.write_bytes(invalid)
            with self.assertRaisesRegex(ValueError, 'status'):
                INVENTORY['installed'](self.manifest, self.status)

    def test_reject_bad_inputs(self):
        for data in (b' ', b'bad-format\n', b'dnsmasq - 1\ndnsmasq - 2\n', b'libuci - x|y\n'):
            self.manifest.write_bytes(data)
            with self.assertRaises(ValueError):
                INVENTORY['installed'](self.manifest)
        self.manifest.write_bytes(b'libuci - 1\n')
        self.status.write_bytes(b'Package: libuci\nStatus: install ok installed\nVersion: 1\nABIVersion: 23\n')
        with self.assertRaisesRegex(ValueError, 'ABIVersion'):
            INVENTORY['installed'](self.manifest, self.status)
        self.assertNotEqual(self.cli('--status', self.status).returncode, 0)
        self.assertNotEqual(self.cli('--check', '--manifest', self.manifest).returncode, 0)


if __name__ == '__main__':
    unittest.main()
