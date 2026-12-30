#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline source-archive tests; never run a build, CGI or network command."""

import importlib.util
import json
import shutil
import stat
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("r3g_package_source", ROOT / "scripts/package-source.py")
PACKAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PACKAGE)


class SourcePackageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name in PACKAGE.ROOT_FILES:
            (self.root / name).write_text("synthetic source\n", encoding="utf-8")
        for name in PACKAGE.SOURCE_DIRS:
            (self.root / name).mkdir()
        (self.root / ".github/workflows").mkdir()
        (self.root / ".github/workflows/test.yml").write_text("name: synthetic\n", encoding="utf-8")
        (self.root / "scripts/test.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (self.root / "patches/firewall4").mkdir()
        for name in (
            "config/r3g.config",
            "config/sources.lock.json",
            "docs/DESIGN.md",
            "docs/VALIDATION.md",
            "patches/firewall4/900-r3g-nat.patch",
            "patches/firewall4/901-r3g-dhcp.patch",
        ):
            shutil.copyfile(ROOT / name, self.root / name)
        self.output = self.root / "dist/source.zip"

    def test_current_inventory_omits_missing_static_pd_patch_and_helper(self):
        patch_name = "patches/odhcpd/0001-r3g-static-pd.patch"
        helper_name = "scripts/apply-odhcpd-patches.py"
        self.assertFalse((ROOT / patch_name).exists())
        self.assertFalse((ROOT / helper_name).exists())
        records = PACKAGE.snapshot(ROOT)
        self.assertIn("patches/firewall4/900-r3g-nat.patch", records)
        self.assertIn("patches/firewall4/901-r3g-dhcp.patch", records)
        self.assertNotIn(patch_name, records)
        self.assertNotIn(helper_name, records)

    def test_archive_contains_current_lock_docs_and_config_without_patch_placeholders(self):
        report = PACKAGE.package_source(self.root, self.output)
        records = {record["path"]: record for record in report["files"]}
        current_files = (
            "config/r3g.config",
            "config/sources.lock.json",
            "docs/DESIGN.md",
            "docs/VALIDATION.md",
            "patches/firewall4/900-r3g-nat.patch",
            "patches/firewall4/901-r3g-dhcp.patch",
        )
        for name in current_files:
            with self.subTest(name=name):
                self.assertIn(name, records)
        with zipfile.ZipFile(self.output) as archive:
            names = set(archive.namelist())
            for name in current_files:
                with self.subTest(name=name):
                    self.assertEqual(archive.read(name), (ROOT / name).read_bytes())
            self.assertNotIn("patches/odhcpd/0001-r3g-static-pd.patch", names)
            self.assertNotIn("scripts/apply-odhcpd-patches.py", names)

    def test_archive_is_rooted_sorted_verified_and_reproducible(self):
        first = PACKAGE.package_source(self.root, self.output)
        second = PACKAGE.package_source(self.root, self.root / "dist/second.zip")
        self.assertEqual(first["archive_sha256"], second["archive_sha256"])
        with zipfile.ZipFile(self.output) as archive:
            names = archive.namelist()
            self.assertEqual(names, sorted(names))
            self.assertIn(".github/workflows/test.yml", names)
            self.assertIn(".gitattributes", names)
            self.assertEqual(archive.getinfo("scripts/test.sh").external_attr >> 16,
                             stat.S_IFREG | 0o755)
            self.assertTrue(all(not name.startswith(("/", "../", "dist/")) for name in names))
        manifest = json.loads(self.output.with_suffix(".manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest, first)
        self.assertEqual(self.output.with_suffix(".sha256").read_text().split()[0],
                         first["archive_sha256"])

    def test_parent_traversal_is_rejected_before_creating_directories(self):
        with self.assertRaises(ValueError):
            PACKAGE.package_source(self.root, self.root / 'dist/../escaped/input.zip')
        self.assertFalse((self.root / 'escaped').exists())

    def test_existing_output_is_never_overwritten(self):
        PACKAGE.package_source(self.root, self.output)
        before = self.output.read_bytes()
        with self.assertRaises(FileExistsError):
            PACKAGE.package_source(self.root, self.output)
        self.assertEqual(self.output.read_bytes(), before)

    def test_cache_binary_and_unlisted_root_files_are_excluded(self):
        cache = self.root / "tests/__pycache__"
        cache.mkdir()
        (cache / "x.pyc").write_bytes(b"synthetic bytecode")
        (self.root / "tests/test.exe").write_bytes(b"synthetic binary")
        (self.root / "local-secret.txt").write_text("not in source allowlist", encoding="utf-8")
        records = PACKAGE.snapshot(self.root)
        self.assertFalse(any("__pycache__" in name or name.endswith(".exe") for name in records))
        self.assertNotIn("local-secret.txt", records)

    def test_secret_filename_and_private_key_material_are_rejected(self):
        path = self.root / "config/credentials"
        path.write_text("synthetic", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "filename"):
            PACKAGE.snapshot(self.root)
        path.unlink()
        marker = "-----BEGIN " + "PRIVATE KEY-----\nsynthetic\n"
        (self.root / "config/test.txt").write_text(marker, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Private-key"):
            PACKAGE.snapshot(self.root)

    def test_reparse_points_and_nonregular_files_are_rejected(self):
        fake = mock.Mock()
        fake.lstat.return_value = SimpleNamespace(
            st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x400)
        with self.assertRaisesRegex(ValueError, "reparse"):
            PACKAGE.checked_stat(fake, directory=True)
        fake.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFIFO | 0o600)
        with self.assertRaisesRegex(ValueError, "regular"):
            PACKAGE.checked_stat(fake)

    def test_source_change_aborts_and_cleans_only_new_outputs(self):
        original = PACKAGE.snapshot
        calls = 0

        def changed(root):
            nonlocal calls
            calls += 1
            result = original(root)
            if calls == 2:
                result["README.md"]["sha256"] = "0" * 64
            return result

        self.output.parent.mkdir()
        keep = self.output.parent / "user-work.txt"
        keep.write_text("keep", encoding="utf-8")
        with mock.patch.object(PACKAGE, "snapshot", side_effect=changed):
            with self.assertRaisesRegex(ValueError, "changed during"):
                PACKAGE.package_source(self.root, self.output)
        self.assertFalse(self.output.exists())
        self.assertFalse(self.output.with_suffix(".manifest.json").exists())
        self.assertEqual(keep.read_text(encoding="utf-8"), "keep")

    def test_outputs_inside_source_and_non_zip_are_rejected(self):
        for output in (self.root / "docs/source.zip", self.root / "dist/source.tar"):
            with self.subTest(output=output):
                with self.assertRaises(ValueError):
                    PACKAGE.package_source(self.root, output)


if __name__ == "__main__":
    unittest.main()
