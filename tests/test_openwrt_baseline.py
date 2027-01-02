#!/usr/bin/env python3
"""Offline OpenWrt source-lock/provenance contracts, not a firmware build.

No upstream execution, network, CGI, or device access. Artifact functions are
loaded from their AST in isolation, so these tests do not import an in-progress
download/vendor helper or run any production entry point.
"""

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import tempfile
import types
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parent.parent


def load_policy():
    spec = importlib.util.spec_from_file_location("baseline_policy", ROOT / "scripts/verify-config.py")
    module = importlib.util.module_from_spec(spec)
    with mock.patch("sys.dont_write_bytecode", True):
        spec.loader.exec_module(module)
    return module


class OpenWrtBaselineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = load_policy()
        cls.lock = cls.policy.load_lock(ROOT / "config/sources.lock.json")

    def check_lock(self, lock):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "sources.lock.json"
            path.write_text(json.dumps(lock), encoding="utf-8")
            return self.policy.load_lock(path)

    def test_exact_official_base_and_retained_single_custom_feed(self):
        self.assertEqual(self.lock["schema_version"], 2)
        self.assertNotIn("lede", self.lock)
        self.assertEqual(self.lock["upstream"], {
            "url": "https://github.com/openwrt/openwrt.git",
            "commit": "9b2171e9c4934faed2e074f9075c26686b55b505",
            "release_tag": "v25.12.7",
            "tag_object": "518da4126f057300c676aa27d5f722af57475eab",
            "kernel_version": "6.12.122",
        })
        self.assertEqual(len(self.lock["feeds"]), 1)
        self.assertEqual(self.lock["feeds"][0]["commit"], "96f770111db45309b676bfb672a780ec95ef7091")
        self.assertEqual(self.lock["feeds"][0]["url"], "https://github.com/coolsnowwolf/packages.git")
        self.assertTrue(self.lock["release_semantics"]["not_official_stable"])
        self.assertIn("mixed custom", self.lock["release_semantics"]["selection"])

    def test_old_schema_or_lede_key_is_rejected(self):
        for change in ("schema", "old-key", "both-keys"):
            lock = copy.deepcopy(self.lock)
            if change == "schema":
                lock["schema_version"] = 1
            elif change == "old-key":
                lock["lede"] = lock.pop("upstream")
            else:
                lock["lede"] = copy.deepcopy(lock["upstream"])
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check_lock(lock)

    def test_upstream_identity_mutations_fail_closed(self):
        for key, value in (("url", "https://github.com/coolsnowwolf/lede.git"),
                           ("commit", "0" * 40), ("release_tag", "v25.12.6"),
                           ("tag_object", "0" * 40), ("kernel_version", "6.18.68")):
            lock = copy.deepcopy(self.lock)
            lock["upstream"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check_lock(lock)
        lock = copy.deepcopy(self.lock)
        lock["upstream"]["unreviewed"] = True
        with self.assertRaises(ValueError):
            self.check_lock(lock)

    def test_extra_missing_floating_or_official_feed_is_rejected(self):
        for change in ("extra", "missing", "floating", "official"):
            lock = copy.deepcopy(self.lock)
            if change == "extra":
                lock["feeds"].append(copy.deepcopy(lock["feeds"][0]))
            elif change == "missing":
                lock["feeds"] = []
            elif change == "floating":
                lock["feeds"][0]["commit"] = "master"
            else:
                lock["feeds"][0]["url"] = "https://github.com/openwrt/packages.git"
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check_lock(lock)

    def test_hardware_and_dsa_port_contract_cannot_drift(self):
        mutations = (("device", "profile", "xiaomi_mi-router-3g-v2"),
                     ("device", "kernel_partition_bytes", 8 * 1024**2),
                     ("device", "ubi_offset", "0x600000"),
                     ("device", "ram_bytes", 128 * 1024**2),
                     ("network", "model", "swconfig"),
                     ("network", "lan_devices", ["eth0.1"]),
                     ("network", "wan_device", "eth0.2"))
        for section, key, value in mutations:
            lock = copy.deepcopy(self.lock)
            lock[section][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check_lock(lock)

    def test_opkg_is_explicit_and_apk_is_not_a_fallback(self):
        self.assertEqual(self.lock["package_manager"], {"name": "opkg", "use_apk": False})
        seed = self.policy.parse_config(ROOT / "config/r3g.config")
        self.assertEqual(seed["CONFIG_USE_APK"], "n")
        self.assertEqual(seed["CONFIG_PACKAGE_opkg"], "y")
        for manager in ({"name": "apk", "use_apk": True}, {"name": "opkg", "use_apk": 0},
                        {"name": "opkg"}, {}):
            lock = copy.deepcopy(self.lock)
            lock["package_manager"] = manager
            with self.subTest(manager=manager), self.assertRaises(ValueError):
                self.check_lock(lock)

    def test_dsa_prohibits_old_switch_packages_in_seed_and_policy(self):
        seed = self.policy.parse_config(ROOT / "config/r3g.config")
        good = {**self.policy.REQUIRED_FLAGS,
                **dict.fromkeys(("CONFIG_PACKAGE_" + name for name in self.policy.REQUIRED_CONFIG_PACKAGES), "y")}
        self.assertTrue(self.policy.verify(good)["ok"])
        for name in ("swconfig", "kmod-mt753x-switch", "shellsync"):
            self.assertNotIn(name, self.policy.REQUIRED_CONFIG_PACKAGES)
            self.assertEqual(seed.get("CONFIG_PACKAGE_" + name, "n"), "n")
            for value in ("y", "m"):
                with self.subTest(name=name, value=value):
                    self.assertFalse(self.policy.verify({**good, "CONFIG_PACKAGE_" + name: value})["ok"])

    def test_generated_package_versions_use_official_release_separator(self):
        self.assertEqual(self.policy.VPN_VERSIONS["ppp"], "2.5.2-5")
        self.assertEqual(self.policy.VPN_PACKAGE_VERSIONS["ppp"], "2.5.2-r5")
        self.assertEqual(self.policy.VPN_PACKAGE_VERSIONS["strongswan"], "6.0.7-r9")
        self.assertEqual(self.policy.MINIUPNPD_VERSION, "2.3.11-r1")
        self.assertEqual(self.policy.MWAN_PACKAGE_VERSION, "3.6.12-r1")
        self.assertEqual(self.policy.MWAN_SOURCE["version"], "3.6.12-1")
        self.assertEqual(self.policy.VPN_DEPS["ppp"], {"kmod-ppp"})

    def test_recipe_hashes_are_reviewed_not_self_signed_by_the_lock(self):
        self.assertEqual(self.lock["vpn"]["recipes_sha256"], self.policy.VPN_RECIPE_SHA256)
        for recipe in self.policy.VPN_RECIPE_SHA256:
            lock = copy.deepcopy(self.lock)
            lock["vpn"]["recipes_sha256"][recipe] = "0" * 64
            with self.subTest(recipe=recipe), self.assertRaises(ValueError):
                self.check_lock(lock)

    def test_connlimit_is_upstream_without_historical_patch_input(self):
        record = self.lock["connlimit"]
        self.assertEqual(record["implementation"], "upstream")
        self.assertNotIn("patch", record)
        self.assertNotIn("patch_sha256", record)
        self.assertEqual(record["files"], self.policy.CONNLIMIT_FILES)
        self.assertEqual(record["dependencies"], {name: sorted(deps) for name, deps in self.policy.CONNLIMIT_DEPS.items()})
        for field, value in (("implementation", "patch"), ("files", {}), ("dependencies", {}), ("modules", {})):
            lock = copy.deepcopy(self.lock)
            lock["connlimit"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check_lock(lock)

    def test_managed_inputs_retire_only_old_active_base_patch_and_archive(self):
        tree = ast.parse((ROOT / "scripts/verify-artifacts.py").read_text(encoding="utf-8"))
        inputs = next(node.value for node in tree.body if isinstance(node, ast.Assign)
                      and any(isinstance(target, ast.Name) and target.id == "INPUT_NAMES" for target in node.targets))
        names = {node.value for node in ast.walk(inputs) if isinstance(node, ast.Constant) and isinstance(node.value, str)}
        self.assertIn("patches/openwrt/910-r3g-dnsmasq-fortify.patch", names)
        self.assertIn("vendor/sources/fortify-headers-1.1.tar.zst", names)
        for retired in ("patches/lede/900-r3g-connlimit.patch", "patches/lede/910-r3g-download.patch",
                        "vendor/sources/libbpf-1.7.0.tar.xz"):
            self.assertNotIn(retired, names)
            self.assertTrue((ROOT / retired).is_file(), "Historical material must not be deleted")


class UpstreamDiffAuditTests(unittest.TestCase):
    def setUp(self):
        self.policy = load_policy()
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.build = Path(self.temporary.name).resolve()
        self.record = {"implementation": "upstream", "files": {}}
        for relative in ("include/netfilter.mk", "package/kernel/linux/modules/netfilter.mk"):
            path = self.build / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"# synthetic upstream mapping\n")
            self.record["files"][relative] = {"sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        self.changed, self.staged, self.summary = "", "", ""
        self.download = types.SimpleNamespace(BASE_FILES={"toolchain/fortify-headers/Makefile": {},
                                                          "package/network/services/dnsmasq/files/dnsmasq.init": {}},
                                              provenance=mock.Mock(return_value={}))
        policy = types.SimpleNamespace(load_lock=lambda path: {"connlimit": self.record}, sha256=self.policy.sha256)

        def require(condition, message):
            if not condition:
                raise ValueError(message)

        def regular(path):
            require(path.is_file() and not path.is_symlink(), "nonregular file")
            return path

        def git(build, *args):
            return {("diff", "--name-only", "-z"): self.changed,
                    ("diff", "--cached", "--name-only"): self.staged,
                    ("diff", "--summary"): self.summary}[args]

        source = ast.parse((ROOT / "scripts/verify-artifacts.py").read_text(encoding="utf-8"))
        selected = [node for node in source.body if isinstance(node, ast.FunctionDef)
                    and node.name in {"connlimit_provenance", "apply_connlimit_patch"}]
        self.assertEqual(len(selected), 2)
        scope = {"POLICY": policy, "DOWNLOAD_FIXES": self.download, "require": require, "regular": regular, "git": git}
        exec(compile(ast.Module(body=selected, type_ignores=[]), "isolated-provenance-contract", "exec"), scope)
        self.verify, self.apply = scope["connlimit_provenance"], scope["apply_connlimit_patch"]

    def test_legacy_apply_api_is_read_only_and_idempotent(self):
        before = {str(path): path.read_bytes() for path in self.build.rglob("*") if path.is_file()}
        for _ in range(2):
            self.assertEqual(self.apply(self.build, ROOT), self.record)
        self.assertEqual({str(path): path.read_bytes() for path in self.build.rglob("*") if path.is_file()}, before)
        self.download.provenance.assert_not_called()

    def test_only_exact_approved_base_download_diff_is_accepted(self):
        self.changed = "\0".join(self.download.BASE_FILES) + "\0"
        self.assertEqual(self.verify(self.build, ROOT, with_download_fixes=True), self.record)
        self.download.provenance.assert_called_with(self.build, ROOT, "base", installed=True)
        valid = self.changed
        for invalid in ("", valid + "other\0", next(iter(self.record["files"])) + "\0"):
            self.changed = invalid
            with self.subTest(changed=invalid), self.assertRaises(ValueError):
                self.verify(self.build, ROOT, with_download_fixes=True)
        self.changed = valid
        with self.assertRaises(ValueError):
            self.verify(self.build, ROOT, installed=False, with_download_fixes=True)

    def test_staged_mode_and_mapping_byte_drift_are_rejected(self):
        for field in ("staged", "summary"):
            setattr(self, field, "unexpected")
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.verify(self.build, ROOT)
            setattr(self, field, "")
        path = self.build / next(iter(self.record["files"]))
        path.write_bytes(b"drift\n")
        with self.assertRaises(ValueError):
            self.verify(self.build, ROOT)

    def test_download_byte_verifier_failure_is_not_ignored(self):
        self.changed = "\0".join(self.download.BASE_FILES) + "\0"
        self.download.provenance.side_effect = ValueError("download patch byte mismatch")
        with self.assertRaisesRegex(ValueError, "byte mismatch"):
            self.verify(self.build, ROOT, with_download_fixes=True)


class PreparedBaselineGuardTests(unittest.TestCase):
    def setUp(self):
        self.policy = load_policy()
        source = (ROOT / "scripts/prepare.sh").read_text(encoding="utf-8")
        snippets = [snippet for snippet in re.findall(r"<<'PY'\n(.*?)\nPY(?:\n|$)", source, re.S)
                    if "previous = json.loads(state.read_text())" in snippet and "if previous is not None:" in snippet]
        self.assertEqual(len(snippets), 1)
        self.source = snippets[0]
        tree = ast.parse(self.source)
        guards = [node for node in tree.body if isinstance(node, ast.If)
                  and ast.unparse(node.test) == "previous is not None"]
        self.assertEqual(len(guards), 1)
        self.guard = guards[0]
        # Use the real read-only prefix, stopping at the early baseline guard;
        # never evaluate later artifact imports or production preparation.
        prefix = [node for node in tree.body if node.lineno <= self.guard.lineno]
        self.prefix = compile(ast.Module(body=prefix, type_ignores=[]), "prepare.sh:baseline-guard", "exec")

    def exercise(self, previous):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            project, build = root / "project", root / "build"
            (project / "config").mkdir(parents=True)
            (project / "config/sources.lock.json").write_text(
                json.dumps({"upstream": self.policy.UPSTREAM}), encoding="utf-8")
            (build / ".r3g-build").mkdir(parents=True)
            if previous is not None:
                (build / ".r3g-build/prepared.json").write_text(json.dumps(previous), encoding="utf-8")
            before = {str(path): path.read_bytes() for path in root.rglob("*") if path.is_file()}
            with mock.patch("sys.argv", ["fixture", str(project), str(build)]), \
                    mock.patch.object(Path, "write_bytes", side_effect=AssertionError("no guard writes")), \
                    mock.patch.object(Path, "write_text", side_effect=AssertionError("no guard writes")), \
                    mock.patch("runpy.run_path", side_effect=AssertionError("no artifact loading")), \
                    mock.patch("subprocess.run", side_effect=AssertionError("no subprocess")):
                try:
                    exec(self.prefix, {})
                    result = None
                except SystemExit as exc:
                    result = str(exc)
            self.assertEqual({str(path): path.read_bytes() for path in root.rglob("*") if path.is_file()}, before)
            return result

    def test_guard_is_before_input_audit_and_artifact_loading(self):
        guard_text = ast.unparse(self.guard)
        for text in ("previous.get('schema_version') != 2", "previous.get('upstream') != expected_upstream",
                     "'lede' in previous", "('url', 'commit')"):
            self.assertIn(text, guard_text)
        self.assertLess(self.guard.end_lineno, self.source[:self.source.index("if any(not (project / name)")].count("\n") + 1)
        self.assertLess(self.source.index("Old or mismatched preparation baseline"), self.source.index("runpy.run_path"))

    def test_old_empty_wrong_or_extra_prepared_identity_is_rejected_read_only(self):
        upstream = {key: self.policy.UPSTREAM[key] for key in ("url", "commit")}
        for previous in ({}, {"schema_version": 1, "upstream": upstream},
                         {"schema_version": 2, "lede": upstream, "upstream": upstream},
                         {"schema_version": 2, "upstream": {**upstream, "commit": "0" * 40}},
                         {"schema_version": 2, "upstream": {**upstream, "unreviewed": True}}):
            with self.subTest(previous=previous):
                self.assertIn("Old or mismatched preparation baseline", self.exercise(previous))

    def test_exact_schema2_identity_or_no_previous_state_passes_guard_only(self):
        upstream = {key: self.policy.UPSTREAM[key] for key in ("url", "commit")}
        self.assertIsNone(self.exercise({"schema_version": 2, "upstream": upstream}))
        self.assertIsNone(self.exercise(None))


if __name__ == "__main__":
    unittest.main()
