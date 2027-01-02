#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline selected-download tests on complete fixed-source fixtures.

Real git --check/apply always runs. GNU make -pn runs when available (or set
R3G_TEST_MAKE); its external includes/Download macro are isolated instrumentation,
not a fake native firmware build. A separate bounded conditional model and exact
delta checks run even on Windows without GNU make. Never fetch source archives.
"""

import base64
import hashlib
import itertools
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock
import zlib


PROJECT = Path(__file__).resolve().parents[1]
FIXTURES = runpy.run_path(str(PROJECT / "tests/test_openwrt_source_patches.py"))
BROADCOM = FIXTURES["BROADCOM"]
SMARTDNS = "net/smartdns/Makefile"
PATCH = FIXTURES["SELECTED_PATCH"]
STATES = ("", "n", "y", "m")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def registrations(text, config):
    """Bounded model of top-level guard evaluation, NOT a make interpreter.

    Only the exact ifeq/ifneq/define forms in these pinned recipes are accepted;
    unexpected syntax fails instead of silently treating it as successful make.
    Full recipe/pin checks and the optional real make test are independent.
    """
    conditions, result = [], []
    depth = 0
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("define "):
            depth += 1
            continue
        if stripped == "endef":
            depth -= 1
            if depth < 0:
                raise AssertionError("unbalanced define")
            continue
        if depth:
            continue
        if stripped.startswith(("ifneq ", "ifeq ")):
            match = re.fullmatch(r"(ifeq|ifneq) \(\$\((?:filter y m,\$\()?((?:CONFIG_)[\w-]+)\)?\),(y|)\)", stripped)
            if match is None:
                raise AssertionError("unsupported model conditional: " + stripped)
            kind, key, rhs = match.groups()
            value = config.get(key, "")
            if "filter y m," in stripped:
                value = value if value in ("y", "m") else ""
            equal = value == rhs
            conditions.append(equal if kind == "ifeq" else not equal)
        elif stripped == "else":
            conditions[-1] = not conditions[-1]
        elif stripped == "endif":
            conditions.pop()
        else:
            match = re.fullmatch(r"\$\(eval \$\(call Download,([\w-]+)\)\)", stripped)
            if match and all(conditions):
                result.append(match.group(1))
    if conditions or depth:
        raise AssertionError("unbalanced recipe")
    return result


class SelectedDownloadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixes = FIXTURES["load_script"]("download-fixes.py")
        cls.originals = {name: zlib.decompress(base64.b64decode(data))
                         for name, data in FIXTURES["COMPRESSED_ORIGINALS"].items()}
        cls.smart_original = zlib.decompress(base64.b64decode(FIXTURES["COMPRESSED_FEED_RECIPE"]))
        for name, data in cls.originals.items():
            if digest(data) != FIXTURES["EXPECTED"][name]["before_sha256"]:
                raise AssertionError("complete upstream fixture mismatch: " + name)
        if digest(cls.smart_original) != "e1dc8aaefa5cae77d40e8a4d43602ac38651e70f372598c3cd5510e66e04c179":
            raise AssertionError("complete SmartDNS fixture mismatch")
        git = shutil.which("git")
        if git is None and os.name == "nt":
            candidate = Path(os.environ["LOCALAPPDATA"]) / "Temp/opencode/r3g-tools/git/cmd/git.exe"
            if candidate.is_file():
                git = str(candidate)
        if not git:
            raise RuntimeError("real Git required")
        cls.enterClassContext(mock.patch.dict(os.environ, {"PATH": str(Path(git).parent) + os.pathsep + os.environ.get("PATH", "")}))

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="r3g-selected-", dir=os.environ.get("R3G_SOURCE_PATCH_TEST_TMP"))
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.build, self.project = self.root / "build", self.root / "project"
        for name, data in self.originals.items():
            self.put(self.build / name, data)
        self.put(self.build / "feeds/packages" / SMARTDNS, self.smart_original)
        for scope, primary in self.fixes.PATCHES.items():
            for patch in (primary, *self.fixes.ADDITIONAL_PATCHES[scope]):
                self.put(self.project / patch, (PROJECT / patch).read_bytes())

    @staticmethod
    def put(path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def snapshot(self):
        return {p.relative_to(self.build).as_posix(): p.read_bytes()
                for p in self.build.rglob("*") if p.is_file()}

    def patched(self):
        base = self.fixes.apply(self.build, self.project, "base")
        feed = self.fixes.apply(self.build, self.project, "packages")
        return base, feed

    def text(self, name):
        return (self.build / name).read_text(encoding="utf-8")

    def test_exact_broadcom_delta_retains_all_source_hashes_and_consumers(self):
        self.patched()
        expected = self.originals[BROADCOM]
        for consumer, condition in (
            (b"b43", b"ifneq ($(filter y m,$(CONFIG_PACKAGE_kmod-b43)),)\n"),
            (b"brcmsmac", b"ifneq ($(filter y m,$(CONFIG_PACKAGE_kmod-brcmsmac)),)\nifeq ($(CONFIG_BRCMSMAC_USE_FW_FROM_WL),y)\n"),
        ):
            anchor = b"$(eval $(call Download," + consumer + b"))\n"
            self.assertEqual(expected.count(anchor), 1)
            expected = expected.replace(anchor, condition + anchor + b"endif\n" * condition.count(b"if"), 1)
        self.assertEqual((self.build / BROADCOM).read_bytes(), expected)
        self.assertNotIn(b"KernelPackage/b43legacy", expected)
        self.assertIn(b"define KernelPackage/b43/install", expected)
        self.assertIn(b"define KernelPackage/brcmsmac/install", expected)
        self.assertIn(b"ifeq ($(CONFIG_BRCMSMAC_USE_FW_FROM_WL),y)", expected)

    def test_broadcom_all_consumer_switches_and_shared_source(self):
        self.patched()
        text = self.text(BROADCOM)
        for b43, brcmsmac, proprietary, brcmfmac in itertools.product(STATES, repeat=4):
            config = dict(zip(("CONFIG_PACKAGE_kmod-b43", "CONFIG_PACKAGE_kmod-brcmsmac",
                               "CONFIG_BRCMSMAC_USE_FW_FROM_WL", "CONFIG_PACKAGE_kmod-brcmfmac"),
                              (b43, brcmsmac, proprietary, brcmfmac)))
            expected = (["b43"] if b43 in ("y", "m") else [])
            if brcmsmac in ("y", "m") and proprietary == "y":
                expected.append("brcmsmac")
            with self.subTest(**config):
                self.assertEqual(registrations(text, config), expected)
        # Original bug witness: both are registered even without any consumer.
        self.assertEqual(registrations(self.originals[BROADCOM].decode(), {}), ["b43", "brcmsmac"])

    def test_b43_all_firmware_options_still_require_download_when_selected(self):
        self.patched()
        for option in ("", "4_150", "4_178", "5_10", "5_100_138", "6_30", "OPENFIRMWARE"):
            for state in STATES:
                config = {"CONFIG_PACKAGE_kmod-b43": state}
                if option:
                    key = "CONFIG_B43_" + (option if option == "OPENFIRMWARE" else "FW_" + option)
                    config[key] = "y"
                self.assertEqual(registrations(self.text(BROADCOM), config), ["b43"] if state in ("y", "m") else [])

    def test_smartdns_switches_register_at_parse_time_never_within_prepare(self):
        self.patched()
        text = self.text("feeds/packages/" + SMARTDNS)
        for state in STATES:
            self.assertEqual(registrations(text, {"CONFIG_PACKAGE_smartdns-ui": state}),
                             ["smartdns-webui"] if state in ("y", "m") else [])
        prepare = text.split("define Build/Prepare\n", 1)[1].split("\nendef", 1)[0]
        self.assertNotIn("$(call Download,", prepare)
        self.assertEqual(text.count("$(eval $(call Download,smartdns-webui))"), 1)
        for name in ("Prepare", "Compile"):
            body = text.split("define Build/" + name + "\n", 1)[1].split("\nendef", 1)[0]
            self.assertIn("ifneq ($(filter y m,$(CONFIG_PACKAGE_smartdns-ui)),)", body)

    def test_smartdns_core_and_webui_pins_unchanged(self):
        self.patched()
        text = self.text("feeds/packages/" + SMARTDNS)
        block = lambda value: value.split("define Download/smartdns-webui\n", 1)[1].split("\nendef", 1)[0]
        self.assertEqual(block(text), block(self.smart_original.decode()))
        for token in ("SMARTDNS_BASE_VERSION:=47.1", "PKG_HASH:=0a143ee81ccb7a31b7b7b0c29d6a6ee41a54331da75477719925592af124ec97",
                      "PKG_VERSION:=1.2026.v48.5.23", "WITH_UI=0 WITH_DHCP=0 WITH_ZLIB=0",
                      "piku-core.diff", "r3g-core.patch", "$(R3G_SMARTDNS_DIR)/smartdns.init",
                      "$(eval $(call BuildPackage,smartdns))"):
            self.assertIn(token, text)

    def test_additional_patch_provenance_and_original_after_rejection(self):
        original = self.fixes.provenance(self.build, self.project, "base", installed=False)
        self.assertEqual(original["additional_patches"], [{"patch": PATCH, "patch_sha256": "6b9948d5c396f9fdcf4b8cb64040ba0a0dff55147be6466705191246f62ac851"}])
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, "after_sha256 mismatch"):
            self.fixes.provenance(self.build, self.project, "base")
        self.assertEqual(self.snapshot(), before)
        self.patched()
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, "before_sha256 mismatch"):
            self.fixes.apply(self.build, self.project, "base")
        self.assertEqual(self.snapshot(), before)

    def test_changed_additional_patch_rejected_before_any_primary_writes(self):
        self.put(self.project / PATCH, (self.project / PATCH).read_bytes() + b"\n")
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, "patch SHA-256 mismatch"):
            self.fixes.apply(self.build, self.project, "base")
        self.assertEqual(self.snapshot(), before)

    def test_missing_additional_patch_rejected_before_primary_writes(self):
        (self.project / PATCH).unlink()
        before = self.snapshot()
        with self.assertRaises(FileNotFoundError):
            self.fixes.apply(self.build, self.project, "base")
        self.assertEqual(self.snapshot(), before)

    def test_invalid_additional_hunk_precheck_prevents_partial_primary_apply(self):
        payload = (self.project / PATCH).read_bytes().replace(
            b"define KernelPackage/b43\n", b"define KernelPackage/not-the-original\n", 1)
        self.put(self.project / PATCH, payload)
        before = self.snapshot()
        # Test-only trusted digest substitution reaches git's independent hunk
        # check; the real production patch hash remains fixed and unchanged.
        with mock.patch.dict(self.fixes.ADDITIONAL_PATCHES["base"], {PATCH: digest(payload)}):
            with self.assertRaises(subprocess.CalledProcessError):
                self.fixes.apply(self.build, self.project, "base")
        self.assertEqual(self.snapshot(), before)

    def test_changed_broadcom_original_and_installed_are_rejected(self):
        self.put(self.build / BROADCOM, self.originals[BROADCOM] + b"# user change\n")
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, "before_sha256 mismatch"):
            self.fixes.apply(self.build, self.project, "base")
        self.assertEqual(self.snapshot(), before)
        self.put(self.build / BROADCOM, self.originals[BROADCOM])
        self.patched()
        self.put(self.build / BROADCOM, (self.build / BROADCOM).read_bytes() + b"# changed\n")
        with self.assertRaisesRegex(ValueError, "after_sha256 mismatch"):
            self.fixes.provenance(self.build, self.project, "base")

    def real_make(self, text, config, *, smartdns=False):
        make = os.environ.get("R3G_TEST_MAKE") or shutil.which("make") or shutil.which("gmake")
        if not make:
            self.skipTest("GNU make unavailable; model tests are not native make validation")
        version = subprocess.check_output([make, "--version"], text=True)
        self.assertIn("GNU Make", version)
        # Instrument registration; no downloads, recipe execution or source builds.
        text = re.sub(r"^include .*$", "# external include omitted in isolated harness", text, flags=re.M)
        prelude = ".DEFAULT_GOAL := all\ndefine Download\nREGISTERED += $(1)\nendef\n"
        suffix = "\n"
        if smartdns:
            # Reproduce the real expansion phase that previously leaked eval.
            suffix += "define Fixture/Prepare\nprepare:\n$(Build/Prepare)\nendef\n$(eval $(Fixture/Prepare))\n"
        suffix += "$(info R3G_REGISTERED=$(strip $(REGISTERED)))\nall: ; @:\n"
        path = self.root / "fixture.mk"
        path.write_text(prelude + text + suffix, encoding="utf-8")
        run = subprocess.run([make, "-rRpn", "-f", str(path), *[f"{k}={v}" for k, v in config.items()]],
                             cwd=self.root, capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stderr)
        match = re.search(r"^R3G_REGISTERED=(.*)$", run.stdout, flags=re.M)
        self.assertIsNotNone(match)
        return match.group(1).split()

    def test_real_make_smartdns_n_y_m_and_original_regression_witness(self):
        self.patched()
        for state in STATES:
            config = {"CONFIG_PACKAGE_smartdns-ui": state}
            self.assertEqual(self.real_make(self.text("feeds/packages/" + SMARTDNS), config, smartdns=True),
                             ["smartdns-webui"] if state in ("y", "m") else [])
        self.assertEqual(self.real_make(self.smart_original.decode(), {}, smartdns=True), ["smartdns-webui"])

    def test_real_make_broadcom_all_consumers_n_y_m(self):
        self.patched()
        for b43, brcmsmac, proprietary in itertools.product(STATES, repeat=3):
            config = {"CONFIG_PACKAGE_kmod-b43": b43, "CONFIG_PACKAGE_kmod-brcmsmac": brcmsmac,
                      "CONFIG_BRCMSMAC_USE_FW_FROM_WL": proprietary}
            expected = ["b43"] if b43 in ("y", "m") else []
            if brcmsmac in ("y", "m") and proprietary == "y":
                expected.append("brcmsmac")
            self.assertEqual(self.real_make(self.text(BROADCOM), config), expected)


if __name__ == "__main__":
    unittest.main()
