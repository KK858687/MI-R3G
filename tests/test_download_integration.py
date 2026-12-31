#!/usr/bin/env python3
"""Offline Git/provenance integration; no network, CGI or firmware execution."""
import ast
import copy
import importlib.util
import json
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


def load_artifacts():
    spec = importlib.util.spec_from_file_location("r3g_download_integration_artifacts",
                                                ROOT / "scripts/verify-artifacts.py")
    module = importlib.util.module_from_spec(spec)
    with mock.patch.object(sys, "dont_write_bytecode", True):
        spec.loader.exec_module(module)
    return module


class DownloadEntryTests(unittest.TestCase):
    def test_prepare_and_verifier_pin_the_same_complete_input_set(self):
        artifacts = load_artifacts()
        prepare = (ROOT / "scripts/prepare.sh").read_text(encoding="utf-8")
        body = re.search(r"(?ms)^PROJECT_INPUTS=\(\n(.*?)^\)", prepare)[1]
        self.assertEqual(set(body.split()), artifacts.INPUT_NAMES)
        for name in ("scripts/download-fixes.py", *artifacts.DOWNLOAD_FIXES.PATCHES.values()):
            self.assertIn(name, artifacts.INPUT_NAMES)
        self.assertIn("previous.get('download_fixes')", prepare)
        self.assertIn("'download_fixes': artifacts['download_fixes_provenance']", prepare)
        self.assertIn("set(previous.get('project_inputs', {})) != expected_inputs", prepare)
        for index, code in enumerate(re.findall(r"<<'PY'\n(.*?)\nPY(?:\n|$)", prepare, re.S)):
            ast.parse(code, filename="prepare:heredoc-" + str(index))

    def test_patches_apply_only_after_preflight_and_before_feed_index(self):
        prepare = (ROOT / "scripts/prepare.sh").read_text(encoding="utf-8")
        preflight = prepare.index("artifacts['download_fixes_provenance'](build, project, installed=False)")
        apply = prepare.index("artifacts['DOWNLOAD_FIXES'].apply(build, project, scope)")
        index = prepare.index("./scripts/feeds update -i packages")
        self.assertLess(preflight, apply)
        self.assertLess(apply, index)
        self.assertEqual(prepare.count("artifacts['DOWNLOAD_FIXES'].apply("), 1)
        self.assertIn("for scope in ('lede', 'packages'):", prepare)
        self.assertIn('[[ $dir != "$BUILD_DIR" && $dir != "$BUILD_DIR/feeds/packages" ]]', prepare)

    def test_build_checks_discover_the_new_regressions(self):
        workflow = (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
        self.assertEqual(workflow.count("- 'patches/packages/**'"), 2)
        self.assertEqual(workflow.count("- 'tests/test_download*.py'"), 2)
        self.assertIn("unittest discover -s tests -p 'test_download*.py' -v", workflow)
        for name in ("scripts/download-fixes.py", "tests/test_download_fixes.py",
                     "tests/test_download_integration.py"):
            self.assertIn("'" + name + "'", workflow)

    def test_porcelain_prefix_is_not_trimmed_into_an_index_change(self):
        artifacts = load_artifacts()
        expected = " M net/smartdns/Makefile\n?? net/miniupnpd/patches/900-r3g-control.patch"
        with mock.patch.object(artifacts.subprocess, "check_output", return_value=expected + "\n"):
            self.assertEqual(artifacts.git(Path("fixture"), "status", "--porcelain=v1"),
                             expected)


def available_bash():
    """Only use a real Bash interpreter, including Git for Windows' sh.exe."""
    candidates = [shutil.which("bash")]
    local = os.environ.get("LOCALAPPDATA")
    if local:
        candidates.append(str(Path(local) / "Temp/opencode/r3g-tools/git/usr/bin/sh.exe"))
    for candidate in filter(None, candidates):
        try:
            version = subprocess.run([candidate, "--version"], capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            continue
        if version.returncode == 0 and version.stdout.startswith("GNU bash,"):
            return candidate
    return None


BASH = available_bash()


@unittest.skipUnless(shutil.which("git") and BASH, "Real Git and GNU Bash required for checkout gate")
class CheckoutGateTests(unittest.TestCase):
    """Run only the production checkout gate, not prepare/build or any download.

    Tiny local Git repositories test fresh/prepared ownership decisions. No
    upstream source, make expansion, network or complete preparation is claimed.
    """
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="r3g-checkout-gate-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.build = self.root / "build"
        self.feed = self.build / "feeds/packages"
        self.other = self.root / "other"
        self.origin = "https://fixture.invalid/offline-only.git"
        for directory in (self.build, self.feed, self.other):
            directory.mkdir(parents=True)
            self.git(directory, "init", "--quiet")
            self.git(directory, "config", "core.autocrlf", "false")
            self.git(directory, "remote", "add", "origin", self.origin)
            (directory / "tracked").write_bytes(b"original\n")
            if directory == self.build:
                (directory / ".gitignore").write_bytes(b"/feeds/\n/.r3g-build/\n")
            self.git(directory, "add", ".")
            self.git(directory, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                     "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Offline gate fixture")
        prepare = (ROOT / "scripts/prepare.sh").read_text(encoding="utf-8")
        self.function = re.search(r"(?ms)^checkout_locked\(\) \{\n.*?^\}", prepare)[0]
        self.script = self.root / "gate.sh"
        # Native Git on MSYS prints drive-letter paths; use that exact canonical
        # representation at the interpreter boundary, without changing the gate.
        python = "'" + sys.executable.replace("'", "'\\''").replace("\\", "/") + "'"
        project = "'" + ROOT.as_posix().replace("'", "'\\''") + "'"
        self.script.write_text("set -Eeuo pipefail\n"
                               "python3() { " + python + ' "$@"; }\n'
                               "PROJECT_ROOT=" + project + "\n" + self.function + "\n"
                               'BUILD_DIR=$(git -C "$1" rev-parse --show-toplevel)\n'
                               'TARGET=$(git -C "$2" rev-parse --show-toplevel)\n'
                               'checkout_locked "$TARGET" "$3" "$4"\n',
                               encoding="utf-8", newline="\n")

    @staticmethod
    def git(directory, *args):
        return subprocess.check_output(["git", "-C", str(directory), *args], text=True,
                                       stderr=subprocess.PIPE, timeout=30).strip()

    def prepared(self):
        state = self.build / ".r3g-build"
        state.mkdir()
        (state / "prepared.json").write_bytes(b"{}\n")

    def gate(self, directory):
        head = self.git(directory, "rev-parse", "HEAD")
        # Slash paths are accepted by both real Bash/MSYS and native Git.
        return subprocess.run([BASH, self.script.as_posix(), self.build.as_posix(),
                               directory.as_posix(), self.origin, head],
                              text=True, capture_output=True, timeout=30)

    def test_clean_unprepared_root_and_feed_are_accepted_without_changes(self):
        for directory in (self.build, self.feed):
            with self.subTest(directory=directory.name):
                before = self.git(directory, "status", "--porcelain=v1")
                result = self.gate(directory)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.git(directory, "status", "--porcelain=v1"), before)

    def test_unprepared_dirty_root_and_feed_are_rejected_and_preserved(self):
        for directory in (self.build, self.feed):
            with self.subTest(directory=directory.name):
                (directory / "tracked").write_bytes(b"user edit\n")
                result = self.gate(directory)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Tracked changes", result.stderr)
                self.assertEqual((directory / "tracked").read_bytes(), b"user edit\n")

    def test_prepared_root_and_feed_dirty_gate_defers_to_exact_verifier(self):
        self.prepared()
        for directory in (self.build, self.feed):
            with self.subTest(directory=directory.name):
                (directory / "tracked").write_bytes(b"candidate managed edit\n")
                result = self.gate(directory)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((directory / "tracked").read_bytes(), b"candidate managed edit\n")

    def test_prepared_state_never_allows_staged_edits_or_other_dirty_checkout(self):
        self.prepared()
        (self.other / "tracked").write_bytes(b"unowned edit\n")
        result = self.gate(self.other)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Tracked changes", result.stderr)
        for directory in (self.build, self.feed):
            with self.subTest(directory=directory.name):
                (directory / "tracked").write_bytes(b"staged edit\n")
                self.git(directory, "add", "tracked")
                result = self.gate(directory)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Tracked changes", result.stderr)
                self.assertEqual(self.git(directory, "diff", "--cached", "--name-only"), "tracked")

    def test_hidden_index_flags_are_rejected_before_fresh_or_prepared_checkout(self):
        for prepared in (False, True):
            if prepared:
                self.prepared()
            for directory in (self.build, self.feed):
                for flag in ("assume-unchanged", "skip-worktree"):
                    with self.subTest(prepared=prepared, tree=directory.name, flag=flag):
                        self.git(directory, "update-index", "--" + flag, "tracked")
                        (directory / "tracked").write_bytes(b"hidden user edit\n")
                        try:
                            result = self.gate(directory)
                            self.assertNotEqual(result.returncode, 0)
                            self.assertIn("hidden Git index flags", result.stderr)
                            self.assertEqual((directory / "tracked").read_bytes(), b"hidden user edit\n")
                            self.assertIn(self.git(directory, "ls-files", "-v", "--", "tracked")[0], "hS")
                        finally:
                            self.git(directory, "update-index", "--no-" + flag, "tracked")
                            (directory / "tracked").write_bytes(b"original\n")


@unittest.skipUnless(shutil.which("git"), "Git required for real offline patch integration")
class DownloadTreeTests(unittest.TestCase):
    def setUp(self):
        self.a = load_artifacts()
        temporary = tempfile.TemporaryDirectory(prefix="r3g-download-integration-")
        self.addCleanup(temporary.cleanup)
        self.build = Path(temporary.name).resolve() / "build"
        self.build.mkdir()
        self.feed = self.build / "feeds/packages"
        self.feed.mkdir(parents=True)
        self.record = copy.deepcopy(self.a.POLICY.load_lock(ROOT / "config/sources.lock.json")["connlimit"])
        patch = (ROOT / self.record["patch"]).read_text(encoding="ascii")
        chunks = re.split(r"(?m)^--- a/([^\n]+)\n\+\+\+ b/[^\n]+\n", patch)
        self.assertEqual(set(chunks[1::2]), set(self.record["files"]))
        for name, diff in zip(chunks[1::2], chunks[2::2]):
            path = self.build / name
            path.parent.mkdir(parents=True, exist_ok=True)
            before, after = [], []
            for line in diff.splitlines():
                if line.startswith("@@"):
                    continue
                if not line.startswith("+"):
                    before.append(line[1:])
                if not line.startswith("-"):
                    after.append(line[1:])
            for state, lines in (("after", after), ("before", before)):
                path.write_bytes(("\n".join(lines) + "\n").encode("ascii"))
                self.record["files"][name][state + "_sha256"] = self.a.POLICY.sha256(path)
        for scope, base, names in (("lede", self.build, {*self.a.DOWNLOAD_FIXES.LEDE_FILES,
                                                       *self.a.DOWNLOAD_FIXES.SOURCE_RECIPES}),
                                   ("packages", self.feed, self.a.DOWNLOAD_FIXES.FEED_FILES)):
            for name in names:
                source = ROOT / "tests/fixtures/download-fixes" / scope / name
                path = base / name
                path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, path)
        (self.build / ".gitignore").write_bytes(b"/feeds/\n")
        (self.build / "other").write_bytes(b"tracked original\n")
        (self.feed / "other").write_bytes(b"tracked original\n")
        daemon = self.build / self.a.POLICY.MINIUPNPD_FEED_DIR
        daemon.mkdir(parents=True)
        shutil.copyfile(ROOT / "tests/fixtures/miniupnpd-pinned.Makefile", daemon / "Makefile")
        patches = self.build / self.a.MINIUPNPD_PATCH_DIR
        patches.mkdir()
        for name in self.a.MINIUPNPD_PINNED_PATCHES:
            (patches / name).write_bytes(b"synthetic pinned patch\n")
        for base in (self.build, self.feed):
            self.a.git(base, "init", "--quiet")
            self.a.git(base, "config", "core.autocrlf", "false")
            self.a.git(base, "add", ".")
            self.a.git(base, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                       "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Offline fixture")
        lock = mock.patch.object(self.a.POLICY, "load_lock", return_value={"connlimit": self.record})
        lock.start()
        self.addCleanup(lock.stop)
        self.a.download_fixes_provenance(self.build, ROOT, installed=False)
        self.a.apply_connlimit_patch(self.build, ROOT)
        for scope in ("lede", "packages"):
            self.a.DOWNLOAD_FIXES.apply(self.build, ROOT, scope)
        self.daemon_patch = patches / Path(self.a.MINIUPNPD_PATCH).name
        for name in self.a.MINIUPNPD_PATCHES:
            shutil.copyfile(ROOT / name, patches / Path(name).name)

    def verify_root(self):
        return self.a.connlimit_provenance(self.build, ROOT, with_download_fixes=True)

    def verify_feed(self):
        return self.a.miniupnpd_patch(self.build, ROOT, with_download_fixes=True)

    def test_complete_reviewed_patch_union_and_feed_status_pass(self):
        self.assertEqual(self.verify_root(), self.record)
        self.assertEqual(self.verify_feed(), self.daemon_patch)
        self.assertEqual(set(self.a.download_fixes_provenance(self.build, ROOT)), {"lede", "packages"})
        # The original leaf gate remains strict unless the caller explicitly
        # requests the additional, independently byte-verified patch set.
        with self.assertRaises(ValueError):
            self.a.connlimit_provenance(self.build, ROOT)
        with self.assertRaises(ValueError):
            self.a.miniupnpd_patch(self.build, ROOT)

    def test_every_managed_byte_change_is_rejected(self):
        for base, names, verify in ((self.build, self.a.DOWNLOAD_FIXES.LEDE_FILES, self.verify_root),
                                    (self.feed, self.a.DOWNLOAD_FIXES.FEED_FILES, self.verify_feed)):
            for name in names:
                with self.subTest(name=name):
                    path = base / name
                    original = path.read_bytes()
                    path.write_bytes(original + b"# unapproved byte change\n")
                    with self.assertRaises(ValueError):
                        verify()
                    path.write_bytes(original)
        self.verify_root()
        self.verify_feed()

    def test_extra_tracked_root_edit_is_not_hidden_by_download_allowlist(self):
        (self.build / "other").write_bytes(b"unapproved edit\n")
        with self.assertRaisesRegex(ValueError, "unexpected tracked LEDE"):
            self.verify_root()

    def test_assume_unchanged_and_skip_worktree_are_rejected_without_clearing_flags(self):
        for base, verify in ((self.build, self.verify_root), (self.feed, self.verify_feed)):
            for flag in ("assume-unchanged", "skip-worktree"):
                with self.subTest(tree=base.name, flag=flag):
                    path = base / "other"
                    self.a.git(base, "update-index", "--" + flag, "other")
                    try:
                        with self.assertRaisesRegex(ValueError, "hidden Git index flags"):
                            verify()  # Even clean hidden entries are unsupported.
                        path.write_bytes(b"hidden unapproved edit\n")
                        with self.assertRaisesRegex(ValueError, "hidden Git index flags"):
                            verify()
                        self.assertEqual(path.read_bytes(), b"hidden unapproved edit\n")
                        self.assertIn(self.a.git(base, "ls-files", "-v", "--", "other")[0], "hS")
                    finally:
                        self.a.git(base, "update-index", "--no-" + flag, "other")
                        path.write_bytes(b"tracked original\n")
            verify()

    def test_unsafe_git_visibility_configuration_is_rejected_without_repair(self):
        for base, verify in ((self.build, self.verify_root), (self.feed, self.verify_feed)):
            for name in ("core.sparseCheckout", "core.sparseCheckoutCone", "index.sparse",
                         "core.ignoreStat", "core.fsmonitor"):
                with self.subTest(tree=base.name, name=name):
                    self.a.git(base, "config", name, "true")
                    try:
                        with self.assertRaisesRegex(ValueError, "unsupported Git visibility setting"):
                            verify()
                        self.assertEqual(self.a.git(base, "config", "--get", name), "true")
                    finally:
                        self.a.git(base, "config", "--unset", name)
            verify()

    def test_posix_cannot_disable_worktree_executable_bit_tracking(self):
        # An explicit platform boundary, not a claim of Windows chmod support.
        with mock.patch.object(self.a, "git", side_effect=["core.filemode\nfalse\0", "false"]), \
                mock.patch.object(self.a.os, "name", "posix"):
            with self.assertRaisesRegex(ValueError, "executable-bit tracking is disabled"):
                self.a.check_git_visibility(self.build)

    def test_posix_filemode_uses_real_git_boolean_semantics_without_writing(self):
        # Real Git configurations, with only the platform branch selected in
        # memory. Actual Linux chmod is covered separately, never claimed here.
        for value, accepted in (("false", False), ("FALSE", False), ("no", False),
                                ("off", False), ("0", False), ("", False),
                                ("00", False), ("-0", False), ("true", True),
                                ("yes", True), ("1", True), ("bare", True),
                                ("absent", True), ("invalid-bool", False)):
            for base in (self.build, self.feed):
                with self.subTest(value=value, tree=base.name):
                    config = base / ".git/config"
                    original = config.read_bytes()
                    try:
                        self.a.git(base, "config", "--unset-all", "core.filemode")
                        if value == "bare":
                            with config.open("ab") as stream:
                                stream.write(b"\n[core]\n\tfilemode\n")
                        elif value != "absent":
                            self.a.git(base, "config", "core.filemode", value)
                        before = {name: (base / name).read_bytes() for name in (".git/config", ".git/index", "other")}
                        with mock.patch.object(self.a.os, "name", "posix"):
                            if accepted:
                                self.a.check_git_visibility(base)
                            else:
                                with self.assertRaisesRegex(ValueError, "executable-bit tracking"):
                                    self.a.check_git_visibility(base)
                        self.assertEqual({name: (base / name).read_bytes() for name in before}, before)
                    finally:
                        config.write_bytes(original)

    def test_posix_filemode_normalization_read_errors_fail_closed(self):
        for error in (subprocess.CalledProcessError(128, ["git"]),
                      subprocess.TimeoutExpired(["git"], 30), OSError("fixture read failure")):
            with self.subTest(error=type(error).__name__), \
                    mock.patch.object(self.a, "git", side_effect=["core.filemode\ntrue\0", error]), \
                    mock.patch.object(self.a.os, "name", "posix"):
                with self.assertRaisesRegex(ValueError, "cannot normalize Git executable-bit tracking"):
                    self.a.check_git_visibility(self.build)

    def test_staged_download_edit_is_rejected(self):
        name = next(iter(self.a.DOWNLOAD_FIXES.LEDE_FILES))
        self.a.git(self.build, "add", name)
        with self.assertRaises(ValueError):
            self.verify_root()

    def test_staged_feed_edit_is_rejected(self):
        name = next(iter(self.a.DOWNLOAD_FIXES.FEED_FILES))
        self.a.git(self.feed, "add", name)
        with self.assertRaises(ValueError):
            self.verify_feed()

    def test_extra_feed_file_is_rejected(self):
        (self.feed / "unexpected.patch").write_bytes(b"unapproved\n")
        with self.assertRaisesRegex(ValueError, "outside the managed"):
            self.verify_feed()

    def test_mode_change_is_rejected(self):
        name = next(iter(self.a.DOWNLOAD_FIXES.FEED_FILES))
        self.a.git(self.feed, "update-index", "--chmod=+x", name)
        with self.assertRaises(ValueError):
            self.verify_feed()

    @unittest.skipIf(os.name == "nt", "Windows worktree lacks POSIX executable-bit changes")
    def test_unstaged_worktree_mode_changes_are_rejected(self):
        for base, names, verify in ((self.build, self.a.DOWNLOAD_FIXES.LEDE_FILES, self.verify_root),
                                    (self.feed, self.a.DOWNLOAD_FIXES.FEED_FILES, self.verify_feed)):
            with self.subTest(tree=base.name):
                self.a.git(base, "config", "core.filemode", "true")
                name = next(iter(names))
                path = base / name
                original = path.stat().st_mode & 0o777
                try:
                    path.chmod(original ^ 0o111)
                    self.assertIn("mode change", self.a.git(base, "diff", "--summary"))
                    with self.assertRaises(ValueError):
                        verify()
                finally:
                    path.chmod(original)
                verify()


if __name__ == "__main__":
    unittest.main()
