"""Source/host tests only; no claim of native OpenWrt make or firmware success."""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import tempfile
import types
import unittest
import zlib


ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "scripts/node-host.py"
PATCH = ROOT / "patches/packages/920-r3g-node-host.patch"
API = runpy.run_path(str(HELPER))
RECIPE = "feeds/packages/lang/node/Makefile"
# Complete original 9,769-byte fixture, fetched from immutable packages commit
# 96f770111db45309b676bfb672a780ec95ef7091/lang/node/Makefile in this review.
# Compression is only test-fixture storage, not a replacement/mock recipe.
FIXTURE = zlib.decompress(base64.b64decode("""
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
"""))


class NodeHostTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="r3g-node-host-", dir=os.environ.get("R3G_NODE_HOST_TEST_TMP"))
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.build, self.project = self.root / "build", self.root / "project"
        self.recipe = self.build / RECIPE
        self.recipe.parent.mkdir(parents=True)
        self.recipe.write_bytes(FIXTURE)
        for source, relative in ((HELPER, API["HELPER"]), (PATCH, API["PATCH"])):
            target = self.project / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read_bytes())

    def apply(self):
        return API["apply"](self.build, self.project)

    def provenance(self, installed=True):
        return API["provenance"](self.build, self.project, installed=installed)

    def link(self, target, path, directory=False):
        try:
            path.symlink_to(target, target_is_directory=directory)
        except OSError as exc:
            self.skipTest("Symlink capability unavailable: " + str(exc))

    def test_full_real_fixture_identity(self):
        self.assertEqual(len(FIXTURE), 9769)
        self.assertEqual(hashlib.sha256(FIXTURE).hexdigest(), "8f23e077a0859c7219973d189572aaedd25fcb6860cc476b2932499ad24e46be")
        self.assertEqual(len(FIXTURE.splitlines()), 324)

    def test_apply_and_json_serializable_provenance(self):
        before = self.provenance(False)
        after = self.apply()
        self.assertFalse(before["installed"])
        self.assertTrue(after["installed"])
        self.assertEqual(after, self.provenance())
        self.assertEqual(after["files"][RECIPE]["sha256"], API["FEED_FILES"][RECIPE]["after"])
        json.dumps(after)

    def test_git_apply_check_and_identical_result(self):
        git = shutil.which("git")
        if not git:
            self.skipTest("Git executable unavailable; not a passing Git patch check")
        feed = self.build / "feeds/packages"
        patch = self.project / API["PATCH"]
        args = [git, "-c", "core.autocrlf=false", "apply", "--whitespace=nowarn"]
        subprocess.run(args + ["--check", str(patch)], cwd=feed, check=True, capture_output=True)
        subprocess.run(args + [str(patch)], cwd=feed, check=True, capture_output=True)
        self.assertEqual(self.recipe.read_bytes(), API["_patched"](FIXTURE, patch.read_bytes()))
        self.provenance()

    def test_duplicate_apply_rejected_without_write(self):
        self.apply()
        before = self.recipe.read_bytes()
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(self.recipe.read_bytes(), before)

    def test_wrong_provenance_state_rejected(self):
        with self.assertRaises(ValueError):
            self.provenance()
        self.apply()
        with self.assertRaises(ValueError):
            self.provenance(False)
        with self.assertRaises(ValueError):
            self.provenance("yes")

    def test_unknown_preimage_rejected_without_write(self):
        altered = FIXTURE + b"# unfamiliar work\n"
        self.recipe.write_bytes(altered)
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(self.recipe.read_bytes(), altered)

    def test_unknown_postimage_rejected(self):
        self.apply()
        self.recipe.write_bytes(self.recipe.read_bytes() + b"# changed\n")
        with self.assertRaises(ValueError):
            self.provenance()

    def test_changed_patch_rejected_without_recipe_write(self):
        path = self.project / API["PATCH"]
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(self.recipe.read_bytes(), FIXTURE)

    def test_changed_helper_rejected(self):
        path = self.project / API["HELPER"]
        path.write_bytes(path.read_bytes() + b"# changed\n")
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(self.recipe.read_bytes(), FIXTURE)

    def test_changed_version_or_archive_hash_rejected(self):
        path = self.project / API["PATCH"]
        original = path.read_bytes()
        for old, new in ((b"NODEJS_R3G_HOST_VERSION:=v24.20.0", b"NODEJS_R3G_HOST_VERSION:=v24.20.1"),
                         (API["HOST_HASHES"]["x64"].encode(), b"0" * 64),
                         (API["HOST_HASHES"]["arm64"].encode(), b"f" * 64)):
            with self.subTest(changed=old):
                changed = original.replace(old, new)
                self.assertNotEqual(changed, original)
                path.write_bytes(changed)
                with self.assertRaises(ValueError):
                    self.apply()
                self.assertEqual(self.recipe.read_bytes(), FIXTURE)
        path.write_bytes(original)

    def test_target_sections_and_original_pins_byte_identical(self):
        self.apply()
        actual = self.recipe.read_bytes()
        # Only host-dependency header and the old Host/* block may change.
        self.assertEqual(FIXTURE.split(b"HOST_BUILD_DEPENDS:=", 1)[0], actual.split(b"# R3G: FRP", 1)[0])
        middle = FIXTURE.split(b"PKG_BUILD_DEPENDS:=", 1)[1].split(b"ifeq ($(CONFIG_NODEJS_HOST_BIN)-", 1)[0]
        self.assertEqual(middle, actual.split(b"PKG_BUILD_DEPENDS:=", 1)[1].split(b"# Register before HostBuild", 1)[0])
        tail = b"define Package/node-npm/postrm\n"
        self.assertEqual(FIXTURE.split(tail, 1)[1], actual.split(tail, 1)[1])
        self.assertEqual(re.findall(rb"^PKG_(?:VERSION|HASH|SOURCE|SOURCE_URL):=.*$", FIXTURE, re.M), re.findall(rb"^PKG_(?:VERSION|HASH|SOURCE|SOURCE_URL):=.*$", actual, re.M))

    def test_host_binary_constants_are_original_feed_hashes(self):
        self.assertEqual(API["HOST_VERSION"], "v24.20.0")
        original24 = FIXTURE.split(b"ifeq ($(CONFIG_NODEJS_24),y)\n", 1)[1].split(b"else\n", 1)[0]
        for cpu, digest in API["HOST_HASHES"].items():
            self.assertIn(("NODEJS_BIN_SUM_" + cpu + ":=" + digest).encode(), original24)
        result = self.apply()
        self.assertEqual(result["host"]["npm_version"], "11.19.0")
        for cpu, archive in result["host"]["archives"].items():
            self.assertEqual(archive["sha256"], API["HOST_HASHES"][cpu])
            self.assertEqual(archive["filename"], "node-v24.20.0-linux-" + cpu + ".tar.gz")

    def test_download_registered_before_hostbuild_not_in_prepare(self):
        self.apply()
        text = self.recipe.read_text(encoding="utf-8")
        registration = "$(eval $(call Download,r3g-node-host))"
        self.assertEqual(text.count(registration), 1)
        self.assertLess(text.index(registration), text.index("$(eval $(call HostBuild))"))
        self.assertIn("DOWNLOAD_RDEP=$(HOST_STAMP_PREPARED)\n  " + registration, text)
        self.assertIn("$(eval $(call check_download_integrity))\n  host-download: $(DL_DIR)/$(NODEJS_R3G_HOST_SOURCE)\nendif\nDOWNLOAD_RDEP=$(STAMP_PREPARED)", text)
        prepare = text.split("define Host/Prepare\n", 1)[1].split("endef", 1)[0]
        self.assertNotIn("$(eval", prepare)
        self.assertLess(prepare.index("sha256sum -c -"), prepare.index("$(TAR) -xzf"))

    def test_separate_host_build_and_checks_no_source_compile(self):
        self.apply()
        text = self.recipe.read_text(encoding="utf-8")
        self.assertIn("HOST_BUILD_DIR:=$(BUILD_DIR_HOST)/node-host-$(NODEJS_R3G_HOST_VERSION)-$(NODEJS_HOST_CPU)", text)
        self.assertIn("HOST_BUILD_DEPENDS:=\n", text)
        self.assertNotIn("$(call Host/Install/Default)", text)
        self.assertIn('$(HOST_BUILD_DIR)/bin/node --version', text)
        self.assertIn('$(HOST_BUILD_DIR)/bin/npm --version', text)
        self.assertIn('$(LN) ../lib/node_modules/npm/bin/npm-cli.js $(1)/bin/npm', text)

    def test_unknown_hosts_fail_closed_outside_metadata_dump(self):
        self.apply()
        text = self.recipe.read_text(encoding="utf-8")
        block = text.split("ifeq ($(DUMP),)\n", 1)[1].split("DOWNLOAD_RDEP=$(STAMP_PREPARED)", 1)[0]
        self.assertIn("ifneq ($(HOST_OS),Linux)", block)
        self.assertIn("ifeq ($(NODEJS_HOST_CPU),)", block)
        self.assertIn("$(error R3G node/host", block)
        self.assertIn("$(filter x86_64,$(HOST_ARCH))", text)
        self.assertIn("$(filter aarch64 arm64,$(HOST_ARCH))", text)

    def test_frp_and_unrelated_feed_edits_untouched(self):
        other = self.build / "feeds/packages/net/frp/Makefile"
        other.parent.mkdir(parents=True)
        other.write_bytes(b"# Unfamiliar other-owner fixture; must not inspect or write\n")
        self.apply()
        self.assertEqual(other.read_bytes(), b"# Unfamiliar other-owner fixture; must not inspect or write\n")
        self.assertEqual(set(API["FEED_FILES"]), {RECIPE})

    def test_provenance_readonly(self):
        self.apply()
        before = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        self.provenance()
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()})

    def test_symlink_recipe_rejected(self):
        real = self.root / "outside.Makefile"
        real.write_bytes(FIXTURE)
        self.recipe.unlink()
        self.link(real, self.recipe)
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(real.read_bytes(), FIXTURE)

    def test_symlink_ancestor_rejected(self):
        parent = self.recipe.parent
        moved = parent.with_name("node-real")
        parent.rename(moved)
        self.link(moved, parent, directory=True)
        with self.assertRaises(ValueError):
            self.apply()

    def test_symlink_build_root_rejected(self):
        alias = self.root / "alias-build"
        self.link(self.build, alias, directory=True)
        with self.assertRaises(ValueError):
            API["apply"](alias, self.project)

    def test_symlink_project_root_rejected(self):
        alias = self.root / "alias-project"
        self.link(self.project, alias, directory=True)
        with self.assertRaises(ValueError):
            API["apply"](self.build, alias)

    def test_symlink_patch_rejected(self):
        path = self.project / API["PATCH"]
        path.unlink()
        self.link(PATCH, path)
        with self.assertRaises(ValueError):
            self.apply()

    def test_symlink_helper_rejected(self):
        path = self.project / API["HELPER"]
        path.unlink()
        self.link(HELPER, path)
        with self.assertRaises(ValueError):
            self.apply()

    def test_path_escape_rejected(self):
        for relative in ("../outside", "/etc/passwd", "a/../../escape", "C:/escape", "a\\escape"):
            with self.subTest(relative=relative), self.assertRaises(ValueError):
                API["_file"](self.build, relative)

    def test_reparse_attribute_rejected(self):
        with self.assertRaises(ValueError):
            API["_plain"](types.SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=0x400))

    def test_directory_instead_of_recipe_rejected(self):
        self.recipe.unlink()
        self.recipe.mkdir()
        with self.assertRaises(ValueError):
            self.apply()

    def test_exact_hunk_parser_rejects_context_or_header_changes(self):
        patch = PATCH.read_bytes()
        for changed in (patch.replace(b"a/lang/node/Makefile", b"a/../escape", 1), patch.replace(b" PKG_LICENSE_FILES:=LICENSE", b" PKG_LICENSE_FILES:=CHANGED", 1)):
            with self.assertRaises(ValueError):
                API["_patched"](FIXTURE, changed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
