"""Offline integration contracts; fixtures are not firmware or native builds."""

import ast
import importlib.util
import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parent.parent


class NodeHostIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location(
            "node_host_integration_artifacts", ROOT / "scripts/verify-artifacts.py")
        cls.artifacts = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.artifacts)

    def test_preparation_and_verifier_track_identical_inputs(self):
        source = (ROOT / "scripts/prepare.sh").read_text(encoding="utf-8")
        inputs = re.search(r"(?ms)^PROJECT_INPUTS=\(\n(.*?)^\)", source)
        self.assertIsNotNone(inputs)
        names = set(inputs[1].split())
        self.assertEqual(names, self.artifacts.INPUT_NAMES)
        self.assertTrue({"scripts/node-host-fix.py",
                         "patches/packages/920-r3g-node-host.patch"} <= names)

    def test_apply_is_between_original_validation_and_final_feed_validation(self):
        source = (ROOT / "scripts/prepare.sh").read_text(encoding="utf-8")
        snippets = re.findall(r"<<'PY'\n(.*?)\nPY(?:\n|$)", source, re.S)
        code = next(code for code in snippets if "['NODE_HOST_FIX'].apply" in code)
        ast.parse(code)
        original = "artifacts['node_host_provenance'](build, project, installed=False)"
        apply = "artifacts['NODE_HOST_FIX'].apply(build, project)"
        final = "artifacts['miniupnpd_patch'](build, project, with_download_fixes=True)"
        self.assertLess(code.index(original), code.index(apply))
        self.assertLess(code.index(apply), code.index(final, code.index(apply)))
        self.assertIn("previous.get('node_host') != artifacts['node_host_provenance'](build, project)", code)
        self.assertIn("'node_host': artifacts['node_host_provenance'](build, project)", source)

    def test_provenance_wrapper_preserves_original_and_installed_modes(self):
        for installed in (False, True):
            with self.subTest(installed=installed), mock.patch.object(
                    self.artifacts.NODE_HOST_FIX, "provenance", return_value={"checked": installed}) as leaf:
                result = self.artifacts.node_host_provenance(Path("build"), ROOT, installed=installed)
                self.assertEqual(result, {"checked": installed})
                leaf.assert_called_once_with(Path("build"), ROOT, installed=installed)

    def test_prepared_node_host_record_is_mandatory_and_exact(self):
        # Isolate the new gate while leaving its production code unmodified.
        # Reaching the following existing gate is the positive control.
        class NextGate(Exception):
            pass

        with tempfile.TemporaryDirectory(prefix="r3g-node-host-state-") as directory:
            build = Path(directory)
            state_dir = build / ".r3g-build"
            state_dir.mkdir()
            lock = {"lede": {"commit": "fixed-commit", "url": "https://example.invalid/lede.git"}}
            expected = {"patch_sha256": "fixed-test-digest", "version": "fixed-test-version"}
            state = {"schema_version": 1, "lede": lock["lede"], "download_fixes": {"offline": True}}
            for candidate in (None, {}, {**expected, "version": "changed"}, expected):
                with self.subTest(candidate=candidate):
                    current = dict(state)
                    if candidate is not None:
                        current["node_host"] = candidate
                    (state_dir / "prepared.json").write_text(json.dumps(current), encoding="utf-8")
                    with mock.patch.object(self.artifacts, "git", side_effect=[
                            lock["lede"]["commit"], lock["lede"]["url"]]), mock.patch.object(
                            self.artifacts, "download_fixes_provenance", return_value=state["download_fixes"]), \
                            mock.patch.object(self.artifacts, "node_host_provenance", return_value=expected), \
                            mock.patch.object(self.artifacts, "connlimit_provenance", side_effect=NextGate):
                        if candidate == expected:
                            with self.assertRaises(NextGate):
                                self.artifacts.check_provenance(build, ROOT, lock)
                        else:
                            with self.assertRaisesRegex(ValueError, "Node host preparation record mismatch"):
                                self.artifacts.check_provenance(build, ROOT, lock)


if __name__ == "__main__":
    unittest.main()
