#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline odhcpd source provenance contracts; no helper or build is executed."""

import copy
import importlib.util
import re
import shlex
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("r3g_odhcpd_provenance", ROOT / "scripts/verify-artifacts.py")
ARTIFACTS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ARTIFACTS)


class OdhcpdProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.build = self.root / "build"
        self.project = self.root / "project"
        self.lock = ARTIFACTS.POLICY.load_lock(ROOT / "config/sources.lock.json")
        self.metadata = self.lock["odhcpd"]
        self.odhcpd_dir = self.build / Path(self.metadata["recipe"]).parent
        self.odhcpd_dir.mkdir(parents=True)
        self.recipe = self.odhcpd_dir / "Makefile"
        self.recipe.write_bytes((ROOT / "tests/fixtures/odhcpd-pinned.Makefile").read_bytes())
        source = ARTIFACTS.POLICY.verify_odhcpd_source(self.odhcpd_dir)
        recipe_fields = (
            "source_date", "source_revision", "recipe_sha256",
            "source_mirror_hash", "selected_variant",
        )
        self.state = {
            "odhcpd": {
                **{key: self.metadata[key] for key in recipe_fields},
                **source,
            },
            "static_pd": copy.deepcopy(self.metadata["static_pd"]),
        }

    def check(self, state=None):
        return ARTIFACTS.check_odhcpd_provenance(
            self.build, self.lock, self.state if state is None else state
        )

    def test_prepare_inputs_match_artifact_gate_without_patch_or_helper(self):
        source = (ROOT / "scripts/prepare.sh").read_text(encoding="utf-8")
        matches = re.findall(r"(?ms)^PROJECT_INPUTS=\(\s*(.*?)\s*\)", source)
        self.assertEqual(len(matches), 1)
        inputs = shlex.split(matches[0], comments=True)
        self.assertEqual(len(inputs), len(set(inputs)))
        self.assertEqual(set(inputs), ARTIFACTS.INPUT_NAMES)
        self.assertFalse(any("odhcpd-patches" in name or "patches/odhcpd/" in name
                             for name in inputs))
        for name in inputs:
            path = ROOT / name
            self.assertTrue(path.is_file(), f"PROJECT_INPUTS contains nonexistent file: {name}")

    def test_exact_pinned_recipe_is_required(self):
        with mock.patch.object(ARTIFACTS.subprocess, "check_output",
                               side_effect=AssertionError("unexpected external command")):
            self.check()
        self.recipe.write_bytes(self.recipe.read_bytes() + b"# unreviewed recipe change\n")
        with self.assertRaisesRegex(ValueError, "source recipe"):
            self.check()

    def test_exact_recipe_metadata_is_required(self):
        for key, value in (
            ("source_date", "2026-01-01"),
            ("source_revision", "0" * 40),
            ("recipe_sha256", "0" * 64),
            ("source_mirror_hash", "0" * 64),
            ("selected_variant", "odhcpd"),
        ):
            state = copy.deepcopy(self.state)
            state["odhcpd"][key] = value
            with self.subTest(key=key):
                with self.assertRaisesRegex(ValueError, "odhcpd"):
                    self.check(state)
        state = copy.deepcopy(self.state)
        state["odhcpd"]["static_pd"] = copy.deepcopy(state["static_pd"])
        with self.assertRaisesRegex(ValueError, "source provenance fields only"):
            self.check(state)
        for value in (None, {}, []):
            state = copy.deepcopy(self.state)
            state["odhcpd"] = value
            with self.subTest(record=value):
                with self.assertRaisesRegex(ValueError, "odhcpd"):
                    self.check(state)

    def test_static_pd_must_remain_explicitly_deferred_and_unavailable(self):
        for change in ("missing", "changed", "false-supported", "supported-flag"):
            state = copy.deepcopy(self.state)
            if change == "missing":
                del state["static_pd"]
            elif change == "changed":
                state["static_pd"]["reason"] += " changed"
            elif change == "false-supported":
                state["static_pd"]["status"] = "supported"
            else:
                state["static_pd"]["supported"] = True
            with self.subTest(change=change):
                with self.assertRaisesRegex(ValueError, "static-PD"):
                    self.check(state)

    def test_missing_or_symlink_recipe_is_rejected(self):
        self.recipe.unlink()
        with self.assertRaisesRegex(ValueError, "source recipe"):
            self.check()
        self.recipe.write_bytes((ROOT / "tests/fixtures/odhcpd-pinned.Makefile").read_bytes())
        original = Path.is_symlink
        unsafe = self.odhcpd_dir
        with mock.patch.object(Path, "is_symlink",
                               lambda path: path == unsafe or original(path)):
            with self.assertRaisesRegex(ValueError, "symlink"):
                self.check()


if __name__ == "__main__":
    unittest.main()
