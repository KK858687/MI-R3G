#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline static/provenance and real git-apply tests, NOT a Linux/LEDE build.

The compressed fixture is the exact GPL-2.0 packages recipe at the fixed feed
commit (its license comment is retained). No network, fake libraries, target
runtime or Linux Node binary is used by these tests.
"""

import base64
import hashlib
import importlib.util
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("r3g_node_host_fix", ROOT / "scripts/node-host-fix.py")
FIX = importlib.util.module_from_spec(SPEC)
with mock.patch.object(sys, "dont_write_bytecode", True):
    SPEC.loader.exec_module(FIX)

# Exact fixed-blob fixture, not a simplified Makefile.
ORIGINAL_XZ_BASE64 = (
    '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'
)


def original_recipe():
    return lzma.decompress(base64.b64decode(ORIGINAL_XZ_BASE64))


def definition(source, name):
    match = re.search(r"^define " + re.escape(name) + r"\n(.*?)^endef$", source, re.M | re.S)
    if not match:
        raise AssertionError("missing definition: " + name)
    return match[1]


@unittest.skipUnless(shutil.which("git"), "real git is required; no patch emulator is substituted")
class NodeHostFixTests(unittest.TestCase):
    def setUp(self):
        approved = Path(os.environ.get("LOCALAPPDATA", "")) / "Temp/opencode"
        self.temporary = tempfile.TemporaryDirectory(prefix="node-host-test-", dir=approved if approved.is_dir() else None)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.build = self.root / "lede"
        self.project = self.root / "project"
        self.recipe = self.build / "feeds/packages" / FIX.RECIPE
        self.recipe.parent.mkdir(parents=True)
        self.recipe.write_bytes(original_recipe())
        self.patch = self.project / FIX.PATCH
        self.patch.parent.mkdir(parents=True)
        self.patch.write_bytes((ROOT / FIX.PATCH).read_bytes())

    def install(self):
        return FIX.apply(self.build, self.project)

    def assert_no_apply(self, action, message):
        before = self.recipe.read_bytes()
        with mock.patch.object(FIX, "git_apply", side_effect=AssertionError("must not call git")):
            with self.assertRaisesRegex(ValueError, message):
                action()
        self.assertEqual(self.recipe.read_bytes(), before)

    def symlink(self, target, link, *, directory=False):
        try:
            link.symlink_to(target, target_is_directory=directory)
        except (OSError, NotImplementedError) as error:
            self.skipTest("symlink creation unavailable: " + str(error))

    def test_fixture_is_exact_fixed_original_blob_and_sha256(self):
        data = original_recipe()
        self.assertEqual(hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest(), FIX.ORIGINAL_GIT_BLOB)
        self.assertEqual(hashlib.sha256(data).hexdigest(), FIX.BEFORE_SHA256)

    def test_original_check_is_read_only_and_installed_check_rejects_original(self):
        before = self.recipe.read_bytes()
        with mock.patch.object(FIX, "git_apply", side_effect=AssertionError("read-only check")):
            record = FIX.provenance(self.build, self.project, installed=False)
            self.assertFalse(record["installed"])
            with self.assertRaisesRegex(ValueError, "after_sha256 mismatch"):
                FIX.provenance(self.build, self.project)
        self.assertEqual(self.recipe.read_bytes(), before)

    def test_real_git_check_then_apply_and_exact_installed_provenance(self):
        with mock.patch.object(FIX, "git_apply", wraps=FIX.git_apply) as calls:
            record = self.install()
        self.assertEqual([call.kwargs["check"] for call in calls.call_args_list], [True, False])
        self.assertEqual(hashlib.sha256(self.recipe.read_bytes()).hexdigest(), FIX.AFTER_SHA256)
        self.assertEqual(record, FIX.provenance(self.build, self.project))
        self.assertEqual(record["files"][FIX.RECIPE]["sha256"], FIX.AFTER_SHA256)
        json.dumps(record)

    def test_second_apply_is_noop_using_exact_installed_provenance(self):
        record = self.install()
        with mock.patch.object(FIX, "git_apply", side_effect=AssertionError("no repeated apply")):
            self.assertEqual(record, self.install())

    def test_check_original_rejects_installed_without_writes(self):
        self.install()
        self.assert_no_apply(lambda: FIX.provenance(self.build, self.project, installed=False), "before_sha256 mismatch")

    def test_unknown_original_user_bytes_fail_closed(self):
        self.recipe.write_bytes(self.recipe.read_bytes() + b"# user change\n")
        self.assert_no_apply(self.install, "before_sha256 mismatch")

    def test_unknown_installed_user_bytes_fail_closed(self):
        self.install()
        self.recipe.write_bytes(self.recipe.read_bytes() + b"# user change\n")
        self.assert_no_apply(self.install, "before_sha256 mismatch")

    def test_patch_checksum_mismatch_fail_closed(self):
        self.patch.write_bytes(self.patch.read_bytes() + b"\n")
        self.assert_no_apply(self.install, "patch SHA-256 mismatch")

    def test_patch_extra_file_injection_fail_closed(self):
        self.patch.write_bytes(self.patch.read_bytes() + b"diff --git a/net/frp/Makefile b/net/frp/Makefile\n")
        self.assert_no_apply(self.install, "patch SHA-256 mismatch")

    def test_nonboolean_installed_is_rejected(self):
        for value in (None, 0, 1, "false"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "installed must be a boolean"):
                FIX.provenance(self.build, self.project, installed=value)

    def test_record_is_independent_of_mutable_global_archive_map(self):
        record = FIX.provenance(self.build, self.project, installed=False)
        record["host_archives_sha256"]["x64"] = "bad"
        self.assertNotEqual(record, FIX.provenance(self.build, self.project, installed=False))

    def test_symlink_recipe_rejected(self):
        outside = self.root / "outside.mk"
        outside.write_bytes(self.recipe.read_bytes())
        self.recipe.unlink()
        self.symlink(outside, self.recipe)
        with self.assertRaisesRegex(ValueError, "symlink/reparse"):
            self.install()
        self.assertEqual(outside.read_bytes(), original_recipe())

    def test_symlink_recipe_parent_rejected(self):
        outside = self.root / "outside-node"
        self.recipe.parent.rename(outside)
        self.symlink(outside, self.recipe.parent, directory=True)
        with self.assertRaisesRegex(ValueError, "symlink/reparse"):
            self.install()

    def test_symlink_project_root_rejected(self):
        alias = self.root / "project-link"
        self.symlink(self.project, alias, directory=True)
        with self.assertRaisesRegex(ValueError, "symlink/reparse"):
            FIX.provenance(self.build, alias, installed=False)

    def test_symlink_patch_rejected(self):
        outside = self.root / "outside.patch"
        self.patch.rename(outside)
        self.symlink(outside, self.patch)
        with self.assertRaisesRegex(ValueError, "symlink/reparse"):
            self.install()

    def test_hardlinked_recipe_rejected(self):
        outside = self.root / "hardlink.mk"
        try:
            os.link(self.recipe, outside)
        except OSError as error:
            self.skipTest("hardlink creation unavailable: " + str(error))
        self.assert_no_apply(self.install, "hardlinked file")

    def test_parent_traversal_rejected(self):
        with self.assertRaisesRegex(ValueError, "parent traversal"):
            FIX.provenance(self.build / ".." / "lede", self.project, installed=False)

    def test_directory_recipe_rejected(self):
        self.recipe.unlink()
        self.recipe.mkdir()
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            self.install()

    def test_real_git_failure_is_not_retried_or_followed_by_write(self):
        error = subprocess.CalledProcessError(1, ["git", "apply", "--check"])
        with mock.patch.object(FIX, "git_apply", side_effect=error) as calls:
            with self.assertRaises(subprocess.CalledProcessError):
                self.install()
        self.assertEqual(calls.call_count, 1)
        self.assertEqual(self.recipe.read_bytes(), original_recipe())

    def test_cli_check_original_is_read_only_and_check_fails(self):
        args = [sys.executable, "-B", str(ROOT / "scripts/node-host-fix.py")]
        before = self.recipe.read_bytes()
        result = subprocess.run([*args, "check-original", str(self.build), str(self.project)], capture_output=True, check=True)
        self.assertFalse(json.loads(result.stdout)["installed"])
        result = subprocess.run([*args, "check", str(self.build), str(self.project)], capture_output=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"after_sha256 mismatch", result.stderr)
        self.assertEqual(self.recipe.read_bytes(), before)

    def test_target_versions_source_hash_kconfig_and_build_are_unchanged(self):
        self.install()
        original = original_recipe().decode("utf-8")
        installed = self.recipe.read_text(encoding="utf-8")
        self.assertEqual(original.split("HOST_BUILD_DEPENDS:=")[0], installed.split("HOST_BUILD_DEPENDS:=")[0])
        for name in ("Package/node/config", "Package/node", "Package/node-npm", "Build/InstallDev",
                     "Package/node/install", "Package/node-npm/install", "Package/node-npm/postrm"):
            with self.subTest(name=name):
                self.assertEqual(definition(original, name), definition(installed, name))
        self.assertEqual(original[original.index("NODEJS_CPU:="):original.index("HOST_CONFIGURE_VARS:=")],
                         installed[installed.index("NODEJS_CPU:="):installed.index("HOST_CONFIGURE_VARS:=")])

    def test_download_registered_before_hostbuild_not_during_prepare(self):
        self.install()
        installed = self.recipe.read_text(encoding="utf-8")
        registration = "$(eval $(call Download,r3g-node-host))"
        self.assertEqual(installed.count(registration), 1)
        self.assertLess(installed.index(registration), installed.index("$(eval $(call HostBuild))"))
        self.assertNotIn("$(eval", definition(installed, "Host/Prepare"))
        self.assertIn("HASH:=$(R3G_NODE_HOST_HASH_$(R3G_NODE_HOST_CPU))", definition(installed, "Download/r3g-node-host"))

    def test_host_dir_set_before_stamps_and_no_source_build_fallback(self):
        self.install()
        installed = self.recipe.read_text(encoding="utf-8")
        self.assertLess(installed.index("HOST_BUILD_DIR:="), installed.index("include $(INCLUDE_DIR)/host-build.mk"))
        self.assertIn("node-host-$(R3G_NODE_HOST_VERSION)-$(R3G_NODE_HOST_CPU)", installed)
        self.assertNotIn("Host/Install/Default", definition(installed, "Host/Install"))
        self.assertNotIn("CONFIG_NODEJS_HOST_BIN)-", installed)
        self.assertEqual(definition(installed, "Host/Compile").strip(), "")
        self.assertNotIn("./configure", definition(installed, "Host/Configure"))

    def test_host_failclosed_guards_and_no_float_or_target_dependency(self):
        self.install()
        installed = self.recipe.read_text(encoding="utf-8")
        self.assertIn("ifneq ($(HOST_OS),Linux)", installed)
        self.assertIn("ifeq ($(R3G_NODE_HOST_CPU),)", installed)
        self.assertIn("$(error R3G Node host unsupported HOST_ARCH=$(HOST_ARCH))", installed)
        host_download = definition(installed, "Download/r3g-node-host")
        self.assertNotIn("$(PKG_VERSION)", host_download)
        self.assertNotIn("CONFIG_NODEJS", host_download)
        for digest in FIX.HOST_ARCHIVES.values():
            self.assertIn(digest, installed)

    def test_host_command_substitution_has_double_expansion_escaping(self):
        self.install()
        installed = self.recipe.read_text(encoding="utf-8")
        # HostBuild/Core is expanded through eval, then recipes expand again.
        self.assertIn('"$$$$($(MKHASH) sha256 ', definition(installed, "Host/Prepare"))
        self.assertIn('"$$$$($(HOST_BUILD_DIR)/bin/node --version)"', definition(installed, "Host/Configure"))
        self.assertIn('"$$$$($(1)/bin/node --version)"', definition(installed, "Host/Install"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
