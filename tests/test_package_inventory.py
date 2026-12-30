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
        self.assertIn('cachesize=1500', local['dns'])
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
