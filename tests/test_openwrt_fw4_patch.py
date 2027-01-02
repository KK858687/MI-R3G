#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real Git application to a complete fixed official fw4 wrapper; never run it."""
import ast
import base64
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
import zlib

PROJECT = Path(__file__).resolve().parents[1]
PATCH = PROJECT / 'patches/firewall4/900-r3g-nat.patch'
BEFORE_SHA = 'c240b413a4cf80617ac1a71f601d2e0edae46b0493e3c00fbe883b2446e4a1a6'
AFTER_SHA = '6c94ef99540ffb6801aeacaed399fc795bda5d2109d293109061fb6c5d0c225a'
# Complete root/sbin/fw4 at official b6e5157527d361f99ad52eaa6da273cb0f2dfd59.
COMPRESSED = 'eJylVm1PIzcQ/pz9FXO5iJYqYQm9T+WCykE+0JejhdxJFUWVs+slFht7z/YGUsJ/78zYG/KCOKqTUNiM5+Xx88zM5u2bdKx06iZJ4qSHnoFKVbIQqkyS34/PPg7S2lk8FlamhbLyTpTlu3QqlN6rs+S385NfB+lM2NTWOi3u3u2VJrtNLkfHo+G63XnhZfJ5ePHh/HI4SJIr6ElIczlLnc+VhmvY2YHL0SlVfLIuFo2tsiZLnSyLtMjTfY73cBDC5H1lrIfR6K9BP0lyJb/fhYekhS4a2p0/P50NR230xGQymxg0/dyGo52DpCXvlYd+8oh398L6EIZ/rYKuAb176O/vY7FWKxNOYmC/DUrj1xb779ITlSmgw1cOcBAAtEcTCXhvaDgDUVVSWAfewFiCKK0U+RxKI3KZ77Up0+EhfVpJtib1m9clz410oI2PVWKRZXJO9hZOZSm9BJaCXApjMwmhoNI3UI9rF045wE6fii/xSScyynd8Mjo7/zhgHuBvOq59VULvEjrUNrAAXXjoRMFjIlRyJVbprKxzBL4dnrQemfqjDnUYCVRZpaNAMZwtHLseymqa6gUxCVkeuPBiXErUFFsfCU02Lr0NoyhrN3khNX4XKEc9nc6hEFNVzkOJWLVUzgeDQ4buJqok/kX+TMQhikq8bIFtd4JbG5/YQs2TGy2TTfhb6IPU/+CguzUqg71HdiZ0eS2OhFcqiwVKY27rai13pw/nH34ZnowGnQM4HX4+OxkOOj9+tQxlC/zEMcbRuw6cbMxi7wsPS1wCPO24BmhGJ6rwSezb3mzVq9lDPbnl+AP7jVGV22jilg8Er5fm5l88DWwYBjpOOJDaMNhNRdvn/89uF7ydB3dqPDqLvUCRtsY+2ovF2GGXWcWHYLNyuaciLxCmJmr4EHl4hF72JOQaVCt1Lq3MQzEck8xoj9vfgbTWWNdl6Lmh/bG8UqzLa625/MY2YYeAMpvI7JYwqgI2dvYh+InUQTiZQf+I3w26Lsul7WDNViiagtdckt4b/Da4iBerhHOkRBHnk2E17HLG3SZ1w+5yauhkZbjCOS6VO2NvFwhPZXLxL3bQLq8ImhF+CwU/7rhMeHj/fng+Sj45cSN/ShKAzj5c9WbX+PHlGkKzEZsLVngRSY79R/4Al2TpAnl1Q8t0GzHA2LjqidM1rSqZeTWT5Xwv2Sq7cslQ4uIpB7WC1LgzTMH9mMusFNQrvEjGNfUFt4c3dTahEM4QO2mlGNYJvPL5H6yef6b51kNYoBAyku75CKgddWYj6nchCKYml3Cn/MTUnhPg7JVz8lSENqSqtSaLmzsvp+ulo7TwgA+Pm6i1mEqiZI1mUh8Jm0lLOenoBinXTaa9kGSIP0gcA0NfhNgHFfI0BVVYFYWpdU6K4rE2IblynGJZQ23QFdoQHvD/t0EOib6GOJb7BsDs9ECfj3CF6a5XURNAjkStQynXXCCgpLgumMoro9F5znNgVeZlzmlQZaPpZbtxL+bipctF7FvXEitXppFShYqlBPqQd4N3PN/AieVo8mkb8MvmP/IPcsk='


class OpenWrtFw4PatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.git = shutil.which('git')
        if cls.git is None and os.name == 'nt':
            candidate = Path(os.environ['LOCALAPPDATA']) / 'Temp/opencode/r3g-tools/git/cmd/git.exe'
            if candidate.is_file():
                cls.git = str(candidate)
        if cls.git is None:
            raise RuntimeError('real Git is required; patch application is never mocked')
        cls.original = zlib.decompress(base64.b64decode(COMPRESSED))
        if len(cls.original) != 2965 or hashlib.sha256(cls.original).hexdigest() != BEFORE_SHA:
            raise AssertionError('complete official fw4 fixture differs')
        patch = PATCH.read_bytes()
        cls.wrapper_patch = b'--- a/root/sbin/fw4\n' + patch.split(b'--- a/root/sbin/fw4\n', 1)[1].split(b'--- a/', 1)[0]

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='r3g-fw4-text-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.wrapper = self.root / 'root/sbin/fw4'
        self.wrapper.parent.mkdir(parents=True)
        self.wrapper.write_bytes(self.original)

    def apply(self, check=False):
        command = [self.git, '-c', 'core.autocrlf=false', '-C', str(self.root), 'apply', '--whitespace=error-all']
        if check:
            command.append('--check')
        return subprocess.run([*command, '-'], input=self.wrapper_patch, capture_output=True, timeout=30)

    def test_complete_real_official_wrapper_patch_applies(self):
        result = self.apply()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(hashlib.sha256(self.wrapper.read_bytes()).hexdigest(), AFTER_SHA)

    def test_dry_run_does_not_write(self):
        before = self.wrapper.stat().st_mtime_ns
        result = self.apply(check=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.wrapper.read_bytes(), self.original)
        self.assertEqual(self.wrapper.stat().st_mtime_ns, before)

    def test_reapplication_rejected_without_overwrite(self):
        self.assertEqual(self.apply().returncode, 0)
        before = self.wrapper.read_bytes()
        stamp = self.wrapper.stat().st_mtime_ns
        self.assertNotEqual(self.apply().returncode, 0)
        self.assertEqual(self.wrapper.read_bytes(), before)
        self.assertEqual(self.wrapper.stat().st_mtime_ns, stamp)

    def test_different_stop_context_rejected_without_overwrite(self):
        data = self.original.replace(b'\t\tnft delete table inet fw4\n', b'\t\tnft flush ruleset\n', 1)
        self.assertNotEqual(data, self.original)
        self.wrapper.write_bytes(data)
        self.assertNotEqual(self.apply().returncode, 0)
        self.assertEqual(self.wrapper.read_bytes(), data)

    def test_previously_reviewed_stop_contract_is_preserved(self):
        self.assertEqual(self.apply().returncode, 0)
        stop = self.wrapper.read_bytes().split(b'\nstop() {\n', 1)[1].split(b'\nflush()', 1)[0]
        self.assertEqual(stop, b'''\t{
		flock -x 1000 || return 1

		if nft list tables inet | grep -sq "table inet fw4"; then
			nft delete table inet fw4 || return 1
			rm -f $STATE && rm -f "$SCHEDULE"
		else
			return 1
		fi
	} 1000>$LOCK
}
''')


class PrepareFw4CopyTests(unittest.TestCase):
    """Execute only the real mkdir/exclusive-copy AST in a temporary directory."""

    def setUp(self):
        source = (PROJECT / 'scripts/prepare.sh').read_text(encoding='utf-8')
        chunks = [text for text in re.findall(r"<<'PY'\n(.*?)\nPY(?:\n|$)", source, re.S)
                  if "patches = artifacts['firewall4_patches']" in text]
        self.assertEqual(len(chunks), 1)
        tree = ast.parse(chunks[0])
        branch = next(node for node in tree.body if isinstance(node, ast.If) and node.orelse)
        copies = [node for node in branch.orelse if isinstance(node, ast.For)
                  and ast.unparse(node.target) == '(key, destination)']
        self.assertEqual(len(copies), 1)
        copy = copies[0]
        index = branch.orelse.index(copy)
        mkdir = branch.orelse[index - 1]
        self.assertEqual(ast.unparse(mkdir), "(build / artifacts['FW4_PATCH_DIR']).mkdir(exist_ok=True)")
        self.assertLess(chunks[0].index("artifacts['firewall4_patches'](build, project, installed=False)"),
                        chunks[0].index(ast.get_source_segment(chunks[0], mkdir)))
        self.copy = compile(ast.Module(body=[mkdir, copy], type_ignores=[]), 'isolated-prepare-fw4-copy', 'exec')
        temporary = tempfile.TemporaryDirectory(prefix='r3g-prepare-fw4-copy-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.directory = self.root / 'package/network/config/firewall4/patches'
        self.directory.parent.mkdir(parents=True)
        self.sources = {'nat': 'patches/firewall4/900-r3g-nat.patch',
                        'dhcp': 'patches/firewall4/901-r3g-dhcp.patch'}
        self.scope = {'build': self.root, 'project': PROJECT,
                      'artifacts': {'FW4_PATCH_DIR': 'package/network/config/firewall4/patches',
                                    'FW4_PATCHES': self.sources},
                      'patches': {key: self.directory / Path(name).name for key, name in self.sources.items()}}

    def assert_copy(self):
        exec(self.copy, self.scope)
        self.assertEqual({p.name for p in self.directory.iterdir()}, {Path(n).name for n in self.sources.values()})
        for name in self.sources.values():
            self.assertEqual((self.directory / Path(name).name).read_bytes(), (PROJECT / name).read_bytes())

    def test_official_missing_directory_is_created(self):
        self.assertFalse(self.directory.exists())
        self.assert_copy()

    def test_preflight_approved_empty_directory_is_supported(self):
        self.directory.mkdir()
        self.assert_copy()

    def test_exclusive_copy_never_overwrites_existing_patch(self):
        self.directory.mkdir()
        first = next(iter(self.scope['patches'].values()))
        first.write_bytes(b'preserve preexisting bytes\n')
        with self.assertRaises(FileExistsError):
            exec(self.copy, self.scope)
        self.assertEqual(first.read_bytes(), b'preserve preexisting bytes\n')
        self.assertEqual(list(self.directory.iterdir()), [first])


if __name__ == '__main__':
    unittest.main()
