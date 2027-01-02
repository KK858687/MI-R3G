#!/usr/bin/env python3
"""Offline release opt-in contracts; no build, network or device execution.

Only the workflow text is read. The bounded conjunction model below checks the
declared gate, not GitHub's live expression engine or firmware compatibility.
"""

import ast
import itertools
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github/workflows/build.yml"
RELEASE_TERMS = frozenset({
    "github.event_name == 'workflow_dispatch'",
    "success()",
    "needs.firmware.outputs.verified == 'true'",
    "inputs.publish == true",
})


class MigrationReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = WORKFLOW.read_text(encoding="utf-8")

    def block(self, name):
        matches = re.findall(r"(?ms)^  " + re.escape(name) +
                             r":\n(.*?)(?=^  [A-Za-z_][A-Za-z0-9_-]*:|\Z)", self.source)
        self.assertEqual(len(matches), 1, "Expected one workflow block: " + name)
        return matches[0]

    def release_terms(self):
        conditions = re.findall(r"(?m)^    if: (.+)$", self.block("release"))
        self.assertEqual(len(conditions), 1)
        terms = conditions[0].split(" && ")
        # Fail closed on OR, unsupported expressions, missing/duplicate gates
        # and a quoted string instead of the typed boolean comparison.
        self.assertEqual(len(terms), len(RELEASE_TERMS))
        self.assertEqual(set(terms), RELEASE_TERMS)
        return terms

    def permits(self, event, success, verified, publish):
        values = {
            "github.event_name == 'workflow_dispatch'": event == "workflow_dispatch",
            "success()": success,
            "needs.firmware.outputs.verified == 'true'": verified == "true",
            "inputs.publish == true": publish is True,
        }
        return all(values[term] for term in self.release_terms())

    def test_publish_is_required_boolean_with_false_default(self):
        dispatch = self.block("workflow_dispatch")
        matches = re.findall(r"(?ms)^      publish:\n(.*?)(?=^      [A-Za-z_]|\Z)", dispatch)
        self.assertEqual(len(matches), 1)
        fields = re.findall(r"(?m)^        ([a-z_]+): (.+)$", matches[0])
        self.assertEqual(len(fields), 4)
        self.assertEqual(set(dict(fields)), {"description", "required", "default", "type"})
        self.assertEqual(dict(fields)["required"], "true")
        self.assertEqual(dict(fields)["default"], "false")
        self.assertEqual(dict(fields)["type"], "boolean")
        self.assertIn("explicit user authorization", dict(fields)["description"])

    def test_release_keeps_all_four_mandatory_conjuncts(self):
        self.release_terms()
        self.assertRegex(self.block("release"), r"(?m)^    needs: firmware$")

    def test_default_or_missing_publish_never_releases(self):
        for event, success, verified, publish in itertools.product(
                ("workflow_dispatch", "push", "pull_request"), (False, True),
                ("true", "false", ""), (False, None)):
            with self.subTest(event=event, success=success, verified=verified, publish=publish):
                self.assertFalse(self.permits(event, success, verified, publish))

    def test_explicit_true_still_requires_manual_success_and_verified(self):
        for event, success, verified in itertools.product(
                ("workflow_dispatch", "push", "pull_request"), (False, True),
                ("true", "false", "", "TRUE")):
            with self.subTest(event=event, success=success, verified=verified):
                expected = event == "workflow_dispatch" and success and verified == "true"
                self.assertEqual(self.permits(event, success, verified, True), expected)

    def test_only_release_has_contents_write(self):
        self.assertRegex(self.source, r"(?m)^permissions:\n  contents: read$")
        self.assertEqual(self.source.count("contents: write"), 1)
        release = self.block("release")
        self.assertRegex(release, r"(?m)^    permissions:\n      contents: write$")
        self.assertNotIn("actions/checkout", release)

    def test_verified_upload_and_exact_artifact_id_are_preserved(self):
        firmware, release = self.block("firmware"), self.block("release")
        for required in ("if: github.event_name == 'workflow_dispatch'", "needs: checks",
                         "if: success() && steps.build.outputs.verified == 'true'",
                         "verified: ${{ steps.build.outputs.verified }}",
                         "artifact_id: ${{ steps.firmware_assets.outputs.artifact-id }}",
                         "path: artifacts/run/firmware/", "if-no-files-found: error"):
            self.assertIn(required, firmware)
        for required in ("FIRMWARE_ARTIFACT_ID: ${{ needs.firmware.outputs.artifact_id }}",
                         '[[ "$FIRMWARE_ARTIFACT_ID" =~ ^[1-9][0-9]*$ ]]',
                         "artifact-ids: ${{ needs.firmware.outputs.artifact_id }}"):
            self.assertIn(required, release)

    def test_release_keeps_checksum_allowlist_and_collision_preflight(self):
        release = self.block("release")
        for required in ('require(report.get("ok") is True',
                         'require(report.get("profile") == "xiaomi_mi-router-3g"',
                         'require({entry.name for entry in entries} == expected_files',
                         'require(actual[name] == expected_digest',
                         'require((root / "SHA256SUMS").read_bytes() == manifest',
                         'git/matching-refs/tags/$tag', 'gh release create',
                         '--prerelease --latest=false'):
            self.assertIn(required, release)
        self.assertLess(release.index('require(actual[name] == expected_digest'),
                        release.index('gh release create'))
        self.assertLess(release.index('git/matching-refs/tags/$tag'),
                        release.index('gh release create'))
        for forbidden in ("--clobber", "gh release delete", "git push", "bin/targets/"):
            self.assertNotIn(forbidden, release)

    def test_checks_and_both_path_filters_include_the_new_test(self):
        checks = self.block("checks")
        for command in ("bash -n scripts/prepare.sh", "bash -n scripts/build.sh",
                        "python3 scripts/verify-config.py --self-test",
                        "python3 scripts/verify-artifacts.py --self-test",
                        "python3 -m unittest discover -s tests -p 'test_build.py' -v",
                        "python3 -m unittest discover -s tests -p 'test_migration_release.py' -v"):
            self.assertIn(command, checks)
        snippets = re.findall(r"<<'PY'\n(.*?)\n          PY(?:\n|$)", checks, re.S)
        self.assertEqual(len(snippets), 1)
        import textwrap
        syntax_check = ast.parse(textwrap.dedent(snippets[0]))
        filenames = [node.value for node in ast.walk(syntax_check)
                     if isinstance(node, ast.Constant) and isinstance(node.value, str)]
        self.assertIn("tests/test_migration_release.py", filenames)
        for trigger in ("push", "pull_request"):
            self.assertIn("      - 'tests/test_migration_release.py'", self.block(trigger))


if __name__ == "__main__":
    unittest.main()
