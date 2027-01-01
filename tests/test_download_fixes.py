#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline exact-byte Git/provenance and genuine-tool download-rule tests.

No network. Complete pinned files are data; only selected patched Python AST
methods run against trusted local boundaries. GNU make tests are explicit skips
without actual GNU make/Bash, never a substitute parser. Not a firmware test.
"""

import ast
import argparse
import copy
import calendar
import contextlib
import datetime
import errno
import hashlib
import http.client
import importlib.util
import io
import json
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import types
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests/fixtures/download-fixes"
SPEC = importlib.util.spec_from_file_location("r3g_download_fixes_test", ROOT / "scripts/download-fixes.py")
FIXES = importlib.util.module_from_spec(SPEC)
with mock.patch.object(sys, "dont_write_bytecode", True):
    SPEC.loader.exec_module(FIXES)
GIT = shutil.which("git")


def actual_tool(name, environment, marker=None):
    tool = os.environ.get(environment) or shutil.which(name)
    if not tool:
        return None
    try:
        version = subprocess.run([tool, "--version"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return tool if version.returncode == 0 and (not marker or marker in version.stdout) else None


GNU_MAKE = actual_tool("make", "R3G_GNU_MAKE", "GNU Make")
BASH = actual_tool("bash", "R3G_BASH", "GNU bash")
PERL = actual_tool("perl", "R3G_PERL", "This is perl")
GNU_TAR = actual_tool("tar", "R3G_GNU_TAR", "GNU tar")
XZ = actual_tool("xz", "R3G_XZ", "XZ Utils")


class FixtureCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="r3g-download-fixes-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.build = self.root / "build"
        self.project = self.root / "project"
        shutil.copytree(FIXTURE / "lede", self.build)
        shutil.copytree(FIXTURE / "packages", self.build / "feeds/packages")
        for relative in FIXES.PATCHES.values():
            target = self.project / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, target)

    def git(self, base, *args, **kwargs):
        if not GIT:
            self.skipTest("Real local Git required; no patch parser substitute.")
        return subprocess.run([GIT, "-c", "core.autocrlf=false", "-C", str(base), *args],
                              check=True, capture_output=True, timeout=30, **kwargs)

    def initialize_git(self, scope):
        base = self.build if scope == "lede" else self.build / "feeds/packages"
        self.git(base, "init", "--quiet", "--template=")
        names = list(FIXES.LEDE_FILES) + list(FIXES.SOURCE_RECIPES) if scope == "lede" else list(FIXES.FEED_FILES)
        self.git(base, "add", "--", *names)
        self.git(base, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "--quiet", "--no-gpg-sign", "-m", "pinned original fixture")
        return base

    def install(self, scope):
        self.initialize_git(scope)
        return FIXES.apply(self.build, self.project, scope)


class ProvenanceTests(FixtureCase):
    def test_fixtures_are_complete_original_bytes_and_not_executable_downloads(self):
        for scope, files in (("lede", FIXES.LEDE_FILES), ("packages", FIXES.FEED_FILES)):
            record = FIXES.provenance(self.build, self.project, scope, installed=False)
            self.assertEqual(record["files"].keys(), files.keys())
            self.assertEqual(record["patch_sha256"], FIXES.PATCH_SHA256[scope])
            self.assertEqual(record["revision"], FIXES.LEDE_COMMIT if scope == "lede" else FIXES.PACKAGES_COMMIT)
            json.dumps(record)
        self.assertEqual(FIXES.LEDE_COMMIT, "02072f4752abbdcea6276c79f284fc016b529fc6")
        self.assertEqual(FIXES.PACKAGES_COMMIT, "96f770111db45309b676bfb672a780ec95ef7091")

    def test_patches_apply_with_real_git_and_exact_after_bytes_in_both_scopes(self):
        for scope in FIXES.PATCHES:
            with self.subTest(scope=scope):
                record = self.install(scope)
                self.assertTrue(record["installed"])
                base = self.build if scope == "lede" else self.build / "feeds/packages"
                files = FIXES.LEDE_FILES if scope == "lede" else FIXES.FEED_FILES
                changed = self.git(base, "diff", "--name-only").stdout.decode().splitlines()
                self.assertEqual(set(changed), set(files))
                for name, hashes in files.items():
                    self.assertEqual(hashlib.sha256((base / name).read_bytes()).hexdigest(), hashes["after_sha256"])
                with self.assertRaises(ValueError):
                    FIXES.apply(self.build, self.project, scope)

    def test_any_changed_before_file_refuses_before_git_or_writes(self):
        for scope, files in (("lede", FIXES.LEDE_FILES), ("packages", FIXES.FEED_FILES)):
            base = self.build if scope == "lede" else self.build / "feeds/packages"
            for name in files:
                path = base / name
                original = path.read_bytes()
                try:
                    path.write_bytes(original + b"# user change\n")
                    with self.subTest(scope=scope, name=name), mock.patch.object(FIXES, "git_apply") as apply:
                        with self.assertRaises(ValueError):
                            FIXES.apply(self.build, self.project, scope)
                        apply.assert_not_called()
                        self.assertEqual(path.read_bytes(), original + b"# user change\n")
                finally:
                    path.write_bytes(original)

    def test_any_changed_after_file_or_partial_install_refuses(self):
        self.install("lede")
        for name in FIXES.LEDE_FILES:
            path = self.build / name
            correct = path.read_bytes()
            path.write_bytes((FIXTURE / "lede" / name).read_bytes())
            try:
                with self.subTest(name=name), self.assertRaises(ValueError):
                    FIXES.provenance(self.build, self.project, "lede")
                with self.assertRaises(ValueError):
                    FIXES.apply(self.build, self.project, "lede")
            finally:
                path.write_bytes(correct)

    def test_changed_source_identity_is_not_an_allowed_tracked_edit(self):
        self.assertFalse(set(FIXES.SOURCE_RECIPES) & set(FIXES.LEDE_FILES))
        for name in FIXES.SOURCE_RECIPES:
            path = self.build / name
            original = path.read_bytes()
            try:
                path.write_bytes(original.replace(b"PKG_MIRROR_HASH:=", b"PKG_MIRROR_HASH:=0"))
                with self.subTest(name=name), self.assertRaises(ValueError):
                    FIXES.provenance(self.build, self.project, "lede", installed=False)
            finally:
                path.write_bytes(original)

    def test_wrong_patch_bytes_refuse_even_with_original_rule_bytes(self):
        for scope in FIXES.PATCHES:
            path = self.project / FIXES.PATCHES[scope]
            original = path.read_bytes()
            try:
                path.write_bytes(original + b"\n")
                with self.subTest(scope=scope), self.assertRaises(ValueError):
                    FIXES.provenance(self.build, self.project, scope, installed=False)
            finally:
                path.write_bytes(original)

    def test_unknown_scope_and_non_boolean_installed_are_rejected(self):
        for scope in ("all", "../lede", "", None):
            with self.subTest(scope=scope), self.assertRaises(ValueError):
                FIXES.provenance(self.build, self.project, scope)
        for installed in (1, 0, "false", None):
            with self.subTest(installed=installed), self.assertRaises(ValueError):
                FIXES.provenance(self.build, self.project, "lede", installed=installed)

    def test_failed_git_check_is_not_retried_and_does_not_apply(self):
        with mock.patch.object(FIXES, "git_apply", side_effect=subprocess.CalledProcessError(1, ["git", "apply"])) as apply:
            with self.assertRaises(subprocess.CalledProcessError):
                FIXES.apply(self.build, self.project, "lede")
        self.assertEqual(apply.call_count, 1)
        self.assertTrue(apply.call_args.kwargs["check"])
        FIXES.provenance(self.build, self.project, "lede", installed=False)

    def test_change_between_check_and_write_is_not_overwritten(self):
        name = next(iter(FIXES.LEDE_FILES))
        path = self.build / name
        original = path.read_bytes()
        def changed(_base, _patch, *, check):
            self.assertTrue(check)
            path.write_bytes(original + b"# changed while checking\n")
        with mock.patch.object(FIXES, "git_apply", side_effect=changed) as apply:
            with self.assertRaises(ValueError):
                FIXES.apply(self.build, self.project, "lede")
        self.assertEqual(apply.call_count, 1)
        self.assertEqual(path.read_bytes(), original + b"# changed while checking\n")

    def test_hardlinked_file_is_rejected(self):
        path = self.build / next(iter(FIXES.LEDE_FILES))
        try:
            os.link(path, self.root / "alias")
        except OSError as error:
            self.skipTest(f"Hardlinks unavailable: {error}")
        with self.assertRaises(ValueError):
            FIXES.provenance(self.build, self.project, "lede", installed=False)

    def test_symlink_leaf_and_parent_are_rejected(self):
        target = self.build / next(iter(FIXES.LEDE_FILES))
        original = target.read_bytes()
        alias = self.root / "original.txt"
        alias.write_bytes(original)
        target.unlink()
        try:
            target.symlink_to(alias)
        except OSError as error:
            target.write_bytes(original)
            self.skipTest(f"Symlink creation unavailable: {error}")
        with self.assertRaises(ValueError):
            FIXES.provenance(self.build, self.project, "lede", installed=False)
        target.unlink()
        target.write_bytes(original)
        linked = self.root / "linked-build"
        linked.symlink_to(self.build, target_is_directory=True)
        with self.assertRaises(ValueError):
            FIXES.provenance(linked, self.project, "lede", installed=False)


class RuleTextAndASTTests(FixtureCase):
    def setUp(self):
        super().setUp()
        self.install("lede")
        self.install("packages")
        self.download = (self.build / "include/download.mk").read_text(encoding="utf-8")
        self.github = (self.build / "scripts/dl_github_archive.py").read_text(encoding="utf-8")
        self.perl = (self.build / "scripts/download.pl").read_text(encoding="utf-8")

    def github_method(self, name, **extra):
        tree = ast.parse(self.github)
        cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "DownloadGitHubTarball")
        method = copy.deepcopy(next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == name))
        method.decorator_list = []
        namespace = {"ssl": ssl, "urllib": types.SimpleNamespace(error=urllib.error), "hashlib": hashlib,
                     "socket": socket, "http": http, "contextlib": contextlib, "calendar": calendar,
                     "datetime": datetime, "json": json, "time": mock.Mock(), **extra}
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and node.name in ("DownloadGitHubError", "DownloadGitHubPermanentError", "DownloadGitHubMethodUnavailable"):
                exec(compile(ast.fix_missing_locations(ast.Module(body=[copy.deepcopy(node)], type_ignores=[])),
                             "<patched-exceptions-only>", "exec"), namespace)
        request_io = copy.deepcopy(next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == "_request_io"))
        request_io.decorator_list = []
        exec(compile(ast.fix_missing_locations(ast.Module(body=[request_io, method], type_ignores=[])),
                      "<patched-method-only>", "exec"), namespace)
        return namespace

    def github_receiver(self, **extra):
        namespace = self.github_method("_request_io", **extra)
        cls = copy.deepcopy(next(node for node in ast.parse(self.github).body
                                 if isinstance(node, ast.ClassDef) and node.name == "DownloadGitHubTarball"))
        names = {"_request_io", "_make_request", "_init_commit_ts_remote_get", "_init_commit_ts",
                 "_fetch", "_make_repo_url_path", "_hash_check", "_error"}
        cls.body = [node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name in names]
        exec(compile(ast.fix_missing_locations(ast.Module(body=[cls], type_ignores=[])),
                     "<exact-patched-response-methods>", "exec"), namespace)
        return namespace, namespace["DownloadGitHubTarball"]()

    def assert_no_outer_retry(self, diagnostic):
        tree = ast.parse((ROOT / "scripts/network-retry.py").read_text(encoding="utf-8"))
        names = {"INTEGRITY", "PERMANENT", "TRANSPORT_PREFIX", "TRANSIENT"}
        nodes = [copy.deepcopy(node) for node in tree.body if
                 (isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id in names for t in node.targets)) or
                 (isinstance(node, ast.FunctionDef) and node.name == "retryable")]
        namespace = {"re": re}
        exec(compile(ast.fix_missing_locations(ast.Module(body=nodes, type_ignores=[])),
                     "<unchanged-exact-outer-retry-policy>", "exec"), namespace)
        self.assertIsNotNone(namespace["PERMANENT"].search(diagnostic), diagnostic)
        self.assertFalse(namespace["retryable"](["curl: (28) Operation timed out\n", diagnostic,
                                                "make: *** [download] Error 137\n"], "download"))

    def github_exit(self, namespace, operation):
        """Actual patched main/handler, no downloader initialization or network."""
        nodes = [copy.deepcopy(node) for node in ast.parse(self.github).body
                 if isinstance(node, ast.FunctionDef) and node.name in ("main", "cancel_download")]
        stderr = io.StringIO()
        namespace.update({"argparse": argparse, "os": os,
                          "sys": types.SimpleNamespace(stderr=stderr, exit=sys.exit),
                          "signal": mock.Mock(SIGINT=signal.SIGINT, SIGTERM=signal.SIGTERM),
                          "DownloadGitHubTarball": lambda _args: types.SimpleNamespace(download=operation)})
        exec(compile(ast.fix_missing_locations(ast.Module(body=nodes, type_ignores=[])),
                     "<exact-patched-main-and-cancellation>", "exec"), namespace)
        with mock.patch.object(sys, "argv", ["local-fixture"]):
            try:
                namespace["main"]()
            except SystemExit as error:
                return error.code, stderr.getvalue()
        return 0, stderr.getvalue()

    def test_rawgit_verifies_original_hash_before_publish_and_does_not_skip_x(self):
        rawgit = self.download.split("define DownloadMethod/rawgit\n", 1)[1].split("\nendef", 1)[0]
        self.assertIn("[0-9a-f]{64}", rawgit)
        self.assertLess(rawgit.index("$(MKHASH) sha256"), rawgit.index("mv $(TMP_DIR)/dl/$(FILE)"))
        self.assertIn('[ "$$$$r3g_hash" = "$(MIRROR_HASH)" ]', rawgit)
        self.assertIn("Hash of the git checkout archive", rawgit)
        self.assertIn("does not match", rawgit)
        # Non-fw4 keeps two sequential files: either nonzero stops
        # before hashing/publication, without relying on /bin/sh pipefail.
        self.assertIn('> "$(TMP_DIR)/dl/$(FILE).tar" &&', rawgit)
        self.assertIn('< "$(TMP_DIR)/dl/$(FILE).tar" &&', rawgit)

    def test_bad_cache_does_not_become_force_redownload(self):
        block = self.download.split("define check_download_integrity\n", 1)[1].split("\nendef", 1)[0]
        self.assertNotIn(": FORCE", block)
        self.assertIn("$(error Hash", block)

    def test_wireguard_preference_is_bound_to_filename_original_hash_and_original_url(self):
        block = self.download.split("define DownloadMethod/default\n", 1)[1].split("\nendef", 1)[0]
        self.assertIn("wireguard-tools-1.0.20250521.tar.xz", block)
        self.assertIn("b6f2628b85b1b23cc06517ec9c74f82d52c4cdbd020f3dd2f00c972a1782950e", block)
        self.assertIn("https://git.zx2c4.com/wireguard-tools/snapshot/", block)
        self.assertIn("https://sources.cdn.openwrt.org", block)

    def test_tls_request_block_uses_hostname_verification_and_finite_wait_without_network(self):
        boundary = types.SimpleNamespace(request=types.SimpleNamespace(Request=urllib.request.Request, urlopen=mock.Mock()),
                                         error=urllib.error)
        namespace, receiver = self.github_receiver(urllib=boundary)
        receiver._make_request("/repos/example/local")
        context = boundary.request.urlopen.call_args.kwargs["context"]
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertGreater(boundary.request.urlopen.call_args.kwargs["timeout"], 0)
        self.assertNotIn("_create_unverified_context", self.github)

    def test_tls_and_auth_errors_are_permanent_but_transport_can_request_verified_fallback(self):
        boundary = types.SimpleNamespace(request=types.SimpleNamespace(Request=urllib.request.Request, urlopen=mock.Mock()),
                                         error=urllib.error)
        namespace, receiver = self.github_receiver(urllib=boundary)
        permanent = namespace["DownloadGitHubPermanentError"]
        transient = namespace["DownloadGitHubError"]
        for error in (ssl.SSLCertVerificationError(1, "certificate verify failed"),
                      urllib.error.URLError(ssl.SSLCertVerificationError(1, "hostname mismatch")),
                      urllib.error.HTTPError("https://example.invalid", 401, "authentication required", {}, None),
                      urllib.error.HTTPError("https://example.invalid", 403, "forbidden", {}, None),
                      urllib.error.HTTPError("https://example.invalid", 404, "not found", {}, None),
                      urllib.error.URLError("unclassified local reason")):
            with self.subTest(error=error):
                boundary.request.urlopen.side_effect = error
                with self.assertRaises(permanent):
                    receiver._make_request("/local-fixture")
        for error in (TimeoutError("local timeout fixture"), urllib.error.URLError(TimeoutError()),
                      urllib.error.HTTPError("https://example.invalid", 503, "unavailable", {}, None)):
            with self.subTest(error=error):
                boundary.request.urlopen.side_effect = error
                with self.assertRaises(transient) as raised:
                    receiver._make_request("/local-fixture")
                self.assertNotIsInstance(raised.exception, permanent)

    def test_commit_api_does_not_hide_first_permanent_failure_with_a_second_api(self):
        namespace = self.github_method("_init_commit_ts")
        permanent = namespace["DownloadGitHubPermanentError"]
        receiver = types.SimpleNamespace(commit_ts=None, version="a" * 40,
                                         _make_repo_url_path=lambda *parts: "/".join(parts),
                                         commit_ts_cache=mock.Mock(),
                                         _init_commit_ts_remote_get=mock.Mock(side_effect=permanent("certificate failed")))
        receiver.commit_ts_cache.get.return_value = None
        with self.assertRaises(permanent):
            namespace["_init_commit_ts"](receiver)
        self.assertEqual(receiver._init_commit_ts_remote_get.call_count, 1)

    def test_body_transport_errors_use_75_at_both_real_response_read_sites_and_close(self):
        errors = (TimeoutError("body timeout"), ConnectionResetError("body reset"),
                  ssl.SSLEOFError(8, "transport EOF"), ssl.SSLZeroReturnError(6, "transport closed"),
                  http.client.IncompleteRead(b"partial"), EOFError("HTTP response EOF"))
        for phase in ("commit", "tarball"):
            for error in errors:
                with self.subTest(phase=phase, error=type(error).__name__):
                    namespace, receiver = self.github_receiver()
                    response = mock.Mock()
                    response.read.side_effect = error
                    receiver._make_request = mock.Mock(return_value=response)
                    receiver.version = "a" * 40
                    receiver.owner, receiver.repo = "local", "fixture"
                    operation = (lambda: receiver._init_commit_ts_remote_get("/local", ("committer", "date"))) if phase == "commit" else (
                        lambda: receiver._fetch(self.root / "partial.tar.gz"))
                    code, diagnostic = self.github_exit(namespace, operation)
                    self.assertEqual(code, 75, diagnostic)
                    response.close.assert_called_once_with()
                    receiver._make_request.assert_called_once()

    def test_body_tls_auth_unknown_json_and_local_writes_remain_65_and_close(self):
        errors = (ssl.SSLCertVerificationError(1, "certificate verify failed"),
                  ssl.SSLError(1, "wrong version number"), OSError("unknown local fault"),
                  urllib.error.HTTPError("https://local.invalid", 401, "authentication", {}, None))
        for phase in ("commit", "tarball"):
            for error in errors:
                with self.subTest(phase=phase, error=type(error).__name__):
                    namespace, receiver = self.github_receiver()
                    response = mock.Mock()
                    response.read.side_effect = error
                    receiver._make_request = mock.Mock(return_value=response)
                    receiver.owner, receiver.repo, receiver.version = "local", "fixture", "a" * 40
                    operation = (lambda: receiver._init_commit_ts_remote_get("/local", ("committer", "date"))) if phase == "commit" else (
                        lambda: receiver._fetch(self.root / "failed.tar.gz"))
                    code, diagnostic = self.github_exit(namespace, operation)
                    self.assertEqual(code, 65, diagnostic)
                    response.close.assert_called_once_with()
                    self.assert_no_outer_retry(diagnostic.splitlines()[-1])
        namespace, receiver = self.github_receiver()
        response = mock.Mock()
        response.read.return_value = b"not JSON"
        receiver._make_request = mock.Mock(return_value=response)
        code, _ = self.github_exit(namespace, lambda: receiver._init_commit_ts_remote_get("/local", ("committer", "date")))
        self.assertEqual(code, 65)
        response.close.assert_called_once_with()
        namespace, receiver = self.github_receiver()
        response = mock.Mock()
        receiver._make_request = mock.Mock(return_value=response)
        receiver.owner, receiver.repo, receiver.version = "local", "fixture", "a" * 40
        with mock.patch("builtins.open", side_effect=TimeoutError("LOCAL writer timed out")):
            code, diagnostic = self.github_exit(namespace, lambda: receiver._fetch(self.root / "not-written"))
        self.assertEqual(code, 65, diagnostic)
        response.close.assert_called_once_with()
        response.read.assert_not_called()
        namespace, receiver = self.github_receiver()
        response = mock.Mock()
        response.read.side_effect = [b"trusted body", b""]
        receiver._make_request = mock.Mock(return_value=response)
        receiver.owner, receiver.repo, receiver.version = "local", "fixture", "a" * 40
        writer = mock.mock_open()
        writer.return_value.write.side_effect = ConnectionResetError("LOCAL writer failed")
        with mock.patch("builtins.open", writer):
            code, diagnostic = self.github_exit(namespace, lambda: receiver._fetch(self.root / "not-written"))
        self.assertEqual(code, 65, diagnostic)
        response.close.assert_called_once_with()

    def test_successful_real_body_sites_close_responses_and_leave_entity_verification_separate(self):
        namespace, receiver = self.github_receiver()
        receiver.owner, receiver.repo, receiver.version = "local", "fixture", "a" * 40
        response = mock.Mock()
        response.read.return_value = b'{"committer":{"date":"2026-12-31T00:00:00Z"}}'
        receiver._make_request = mock.Mock(return_value=response)
        self.assertEqual(receiver._init_commit_ts_remote_get("/local", ("committer", "date")),
                         calendar.timegm((2026, 12, 31, 0, 0, 0)))
        response.close.assert_called_once_with()
        response = mock.Mock()
        response.read.side_effect = [b"untrusted-but-complete-entity", b""]
        receiver._make_request.return_value = response
        path = self.root / "entity.tar.gz"
        receiver._fetch(path)
        response.close.assert_called_once_with()
        self.assertEqual(path.read_bytes(), b"untrusted-but-complete-entity")
        receiver.hasher, receiver.xhash, receiver.source = hashlib.sha256(), "0" * 64, "entity.tar.gz"
        code, diagnostic = self.github_exit(namespace, lambda: receiver._hash_check(path))
        self.assertEqual(code, 65, diagnostic)
        self.assertIn("Wrong hash", diagnostic)

    def test_urlopen_transport_classification_matches_body_and_closes_http_errors(self):
        boundary = types.SimpleNamespace(request=types.SimpleNamespace(Request=urllib.request.Request, urlopen=mock.Mock()),
                                         error=urllib.error)
        for error in (TimeoutError(), ConnectionResetError(), ssl.SSLEOFError(8, "EOF"),
                      urllib.error.URLError(ConnectionResetError()), http.client.IncompleteRead(b"")):
            with self.subTest(error=error):
                namespace, receiver = self.github_receiver(urllib=boundary)
                boundary.request.urlopen.side_effect = error
                code, _ = self.github_exit(namespace, lambda: receiver._make_request("/local"))
                self.assertEqual(code, 75)
        for http_code, expected in ((401, 65), (403, 65), (404, 65), (429, 75), (503, 75)):
            response_body = mock.Mock()
            error = urllib.error.HTTPError("https://local.invalid", http_code, "local fixture", {}, response_body)
            namespace, receiver = self.github_receiver(urllib=boundary)
            boundary.request.urlopen.side_effect = error
            code, _ = self.github_exit(namespace, lambda: receiver._make_request("/local"))
            self.assertEqual(code, expected)
            response_body.close.assert_called_once_with()

    def test_commit_api_backoff_is_exactly_two_seconds_and_cancellation_never_requests_again(self):
        for cancellation in (None, signal.SIGINT, signal.SIGTERM):
            with self.subTest(cancellation=cancellation):
                events = []
                namespace, receiver = self.github_receiver()
                receiver.owner, receiver.repo, receiver.version = "local", "fixture", "a" * 40
                receiver.commit_ts = None
                receiver.commit_ts_cache = mock.Mock()
                receiver.commit_ts_cache.get.return_value = None
                def request(*_args):
                    events.append("request")
                    if events.count("request") == 1:
                        raise namespace["DownloadGitHubError"]("timeout")
                    return 42
                def sleep(seconds):
                    events.append(("sleep", seconds))
                    if cancellation:
                        namespace["cancel_download"](cancellation, None)
                receiver._init_commit_ts_remote_get = request
                namespace["time"].sleep.side_effect = sleep
                code, diagnostic = self.github_exit(namespace, receiver._init_commit_ts)
                self.assertEqual(code, 128 + cancellation if cancellation else 0, diagnostic)
                self.assertEqual(events, ["request", ("sleep", 2)] + ([] if cancellation else ["request"]))
                if cancellation:
                    self.assert_no_outer_retry(diagnostic.strip())
                else:
                    self.assertEqual(receiver.commit_ts, 42)
        namespace, receiver = self.github_receiver()
        receiver.owner, receiver.repo, receiver.version = "local", "fixture", "a" * 40
        receiver.commit_ts, receiver.commit_ts_cache = None, mock.Mock()
        receiver.commit_ts_cache.get.return_value = None
        receiver._init_commit_ts_remote_get = mock.Mock(side_effect=namespace["DownloadGitHubPermanentError"]("TLS failure"))
        code, _ = self.github_exit(namespace, receiver._init_commit_ts)
        self.assertEqual(code, 65)
        receiver._init_commit_ts_remote_get.assert_called_once()
        namespace["time"].sleep.assert_not_called()

    def test_submodule_path_is_fail_closed_without_batch_update_or_silent_archive(self):
        rawgit = self.download.split("define DownloadMethod/rawgit\n", 1)[1].split("\nendef", 1)[0]
        self.assertNotIn("git submodule update", rawgit)
        self.assertIn("--no-recurse-submodules", rawgit)
        self.assertIn("git ls-files --stage", rawgit)
        self.assertIn("'^160000 '", rawgit)
        self.assertLess(rawgit.index("'^160000 '"), rawgit.index('echo "Packing checkout..."'))
        tree = ast.parse(self.github)
        cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "DownloadGitHubTarball")
        download = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == "download")
        guard = next(node for node in ast.walk(download) if isinstance(node, ast.If) and isinstance(node.test, ast.Call)
                     and isinstance(node.test.func, ast.Attribute) and node.test.func.attr == "_has_submodule")
        self.assertEqual(guard.body[0].exc.func.id, "DownloadGitHubMethodUnavailable")
        # Only this structural guard may emit method-selection code 76;
        # transport/permanent classifications cannot raise it.
        raises = [node for node in ast.walk(cls) if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call)
                  and isinstance(node.exc.func, ast.Name) and node.exc.func.id == "DownloadGitHubMethodUnavailable"]
        self.assertEqual(len(raises), 1)
        self.assertIn(raises[0], guard.body)
        namespace = self.github_method("_error")
        code, diagnostic = self.github_exit(namespace, lambda: (_ for _ in ()).throw(namespace["DownloadGitHubMethodUnavailable"]("structural .gitmodules")))
        self.assertEqual(code, 76, diagnostic)

    def test_submodule_stat_errors_are_permanent_not_structural_method_selection(self):
        tree = ast.parse(self.github)
        cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "DownloadGitHubTarball")
        download = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == "download")
        guard = next(node for node in ast.walk(download) if isinstance(node, ast.If) and isinstance(node.test, ast.Call)
                     and isinstance(node.test.func, ast.Attribute) and node.test.func.attr == "_has_submodule")
        guard_code = compile(ast.fix_missing_locations(ast.Module(body=[copy.deepcopy(guard)], type_ignores=[])),
                             "<exact-patched-submodule-guard>", "exec")
        cases = (("missing", FileNotFoundError(errno.ENOENT, "absent"), None, 0),
                 ("empty", None, 0, 0), ("present", None, 7, 76),
                 ("denied", PermissionError(errno.EACCES, "denied"), None, 65),
                 ("io", OSError(errno.EIO, "local I/O failure"), None, 65),
                 ("not-directory", NotADirectoryError(errno.ENOTDIR, "bad local path"), None, 65),
                 ("loop", OSError(errno.ELOOP, "local symlink loop"), None, 65),
                 ("unknown", OSError("unknown local fault"), None, 65),
                 ("local-timeout", TimeoutError("local stat timeout"), None, 65))
        for label, error, size, expected in cases:
            with self.subTest(case=label):
                boundary = types.SimpleNamespace(path=os.path, stat=mock.Mock(side_effect=error,
                                                       return_value=types.SimpleNamespace(st_size=size)))
                namespace = self.github_method("_has_submodule", errno=errno)
                receiver = types.SimpleNamespace(_has_submodule=lambda directory: namespace["_has_submodule"](None, directory))
                def inspect_archive():
                    # Only stat is a trusted fault boundary. Execute the actual
                    # method, structural guard and main exception classification.
                    with mock.patch.dict(namespace, {"os": boundary, "self": receiver, "dir0": "local-archive"}):
                        exec(guard_code, namespace)
                code, diagnostic = self.github_exit(namespace, inspect_archive)
                self.assertEqual(code, expected, diagnostic)
                boundary.stat.assert_called_once_with(os.path.join("local-archive", ".gitmodules"))
                if expected == 65:
                    self.assertIn("error: Permanent GitHub download failure; no fallback.", diagnostic)
                    self.assert_no_outer_retry(diagnostic.splitlines()[-1])

    def test_child_signal_and_rawgit_unknown_diagnostics_override_parallel_timeout(self):
        diagnostics = ("error: Downloader terminated by signal 15; NOT retrying.",
                       "error: Download cancelled by SIGINT; NOT retrying.",
                       "error: Download cancelled by SIGTERM; NOT retrying.",
                       "error: Local download pipe failed; NOT retrying.")
        for diagnostic in diagnostics:
            self.assertIn(diagnostic.replace("15", "$signal"), self.perl)
            self.assert_no_outer_retry(diagnostic)
        for diagnostic in ("error: Cannot build or publish verified git checkout archive local.tar.xz (exit 99); NOT retrying.",
                           "error: Permanent mirror download failure (exit 143); NOT retrying.",
                           "error: Permanent GitHub method failure (exit 137); NOT retrying."):
            self.assert_no_outer_retry(diagnostic)

    def test_cache_algorithm_comes_from_original_expected_hash_and_missing_mkhash_cannot_succeed(self):
        helper = next(line for line in self.download.splitlines() if line.startswith("gen_download_hash ="))
        self.assertIn('"$${#r3g_expected}" -eq 32', helper)
        self.assertIn('$(MKHASH) md5', helper)
        self.assertIn('"$${#r3g_expected}" -eq 64', helper)
        block = self.download.split("define check_download_integrity\n", 1)[1].split("\nendef", 1)[0]
        self.assertIn("gen_download_hash,$(FILE),$$(expected_hash)", block)
        self.assertIn("$$(and $$(expected_hash),$$(filter", block)

    def test_wrong_hash_exception_and_exit_contract_preclude_successful_fallback(self):
        namespace = self.github_method("_hash_check")
        permanent = namespace["DownloadGitHubPermanentError"]
        bad = self.root / "empty-archive"
        bad.write_bytes(b"")
        receiver = types.SimpleNamespace(hasher=hashlib.sha256(), xhash="0" * 64, source="empty-archive")
        with self.assertRaises(permanent):
            namespace["_hash_check"](receiver, bad)
        tree = ast.parse(self.github)
        main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main")
        stderr = io.StringIO()
        namespace.update({"argparse": argparse, "os": os, "sys": types.SimpleNamespace(stderr=stderr, exit=sys.exit),
                          "signal": mock.Mock(SIGINT=signal.SIGINT, SIGTERM=signal.SIGTERM),
                          "cancel_download": mock.Mock()})
        exec(compile(ast.fix_missing_locations(ast.Module(body=[copy.deepcopy(main)], type_ignores=[])),
                     "<patched-exit-contract-only>", "exec"), namespace)
        for error, expected in ((permanent("Wrong hash"), 65), (permanent("certificate failed"), 65),
                                (namespace["DownloadGitHubError"]("transport timeout"), 75),
                                (ValueError("unclassified local failure"), 65)):
            with self.subTest(error=error), mock.patch.object(sys, "argv", ["local-fixture"]):
                namespace["DownloadGitHubTarball"] = mock.Mock()
                namespace["DownloadGitHubTarball"].return_value.download.side_effect = error
                with self.assertRaises(SystemExit) as raised:
                    namespace["main"]()
                self.assertEqual(raised.exception.code, expected)

    def test_perl_transfer_status_and_hash_failure_are_checked_before_publication(self):
        self.assertIn("my $fetch_status = $?;", self.perl)
        self.assertLess(self.perl.index("my $fetch_status = $?;"), self.perl.index("my $output_ok = close OUTPUT;"))
        self.assertIn('fail_permanent("Hash of the downloaded file does not match', self.perl)
        self.assertIn('fail_permanent("Hash of the local file $filename does not match', self.perl)
        self.assertIn("unless $read_ok && $writes_ok && $hash_ok && $output_ok", self.perl)
        self.assertIn('system("mv", "$target/$filename.dl", "$target/$filename") == 0', self.perl)
        self.assertNotIn('unlink "$target/$filename"', self.perl)
        self.assertIn("exit 65;", self.perl)

    def test_perl_builtin_retries_and_tls_bypass_cannot_precede_status_classification(self):
        command = self.perl.split("sub download_cmd {", 1)[1].split('} elsif ($download_tool eq "aria2c")', 1)[0]
        self.assertIn("curl -q -f", command)
        self.assertIn("--max-time 120 --retry 0", command)
        self.assertIn("wget --no-config --tries=1", command)
        self.assertNotIn("--insecure", command)
        self.assertNotIn("--no-check-certificate", command)
        select = self.perl.split("sub select_tool {", 1)[1].split("sub download_cmd", 1)[0]
        self.assertIn("unless $check_certificate", select)
        self.assertIn('$custom_tool ne "curl" && $custom_tool ne "wget"', select)
        self.assertIn("($ENV{CURL_OPTIONS} || '') ne ''", select)
        self.assertIn("($ENV{WGET_OPTIONS} || '') ne ''", select)
        self.assertIn("exit 130", self.perl)
        self.assertIn("exit 143", self.perl)


@unittest.skipUnless(BASH, "An existing actual GNU Bash is required for shell grammar checks.")
class ActualBashSyntaxTests(FixtureCase):
    def shell_environment(self):
        directories = [str(Path(tool).parent) for tool in (BASH, GIT) if tool]
        return {**os.environ, "PATH": os.pathsep.join(directories + [os.environ.get("PATH", "")])}

    def patched_download(self):
        self.install("lede")
        return (self.build / "include/download.mk").read_text(encoding="utf-8")

    def test_real_bash_backoff_waits_two_seconds_or_exits_on_int_term_without_next_request(self):
        text = self.patched_download()
        backoff = text.split("define r3g_download_backoff\n", 1)[1].split("\nendef", 1)[0].replace("$$$$", "$")
        for signame in (None, "INT", "TERM"):
            with self.subTest(signal=signame):
                events = self.root / (str(signame) + "-events")
                environment = {**self.shell_environment(), "R3G_TEST_EVENTS": str(events).replace("\\", "/")}
                # Only sleep is a trusted boundary. This minimal Git distribution
                # has no sleep.exe, so the existing Python performs the real timer;
                # for cancellation the background function
                # signals its real parent Bash during wait (not a Python signal mock).
                timer = 'exec "' + sys.executable.replace("\\", "/") + '" -c \'import time,sys;time.sleep(float(sys.argv[1]))\' "$1"; };\n'
                sleep = 'sleep() { printf "sleep %s\\n" "$1" >> "$R3G_TEST_EVENTS"; ' + (
                    'kill -s ' + signame + ' "$$"; ' if signame else '') + timer
                script = sleep + backoff + '\nprintf "request\\n" >> "$R3G_TEST_EVENTS"\n'
                output = subprocess.run([BASH, "-c", script], env=environment, capture_output=True, text=True, timeout=10)
                self.assertEqual(output.returncode, 0 if not signame else (130 if signame == "INT" else 143), output.stderr)
                self.assertEqual(events.read_text().splitlines(), ["sleep 2"] + ([] if signame else ["request"]))
                if signame:
                    self.assertIn("error: Download fallback cancelled; NOT retrying.", output.stderr)
        for block in (text.split("define wrap_mirror\n", 1)[1].split("\nendef", 1)[0],
                      text.split("define DownloadMethod/github_archive\n", 1)[1].split("\nendef", 1)[0]):
            self.assertIn("$(call r3g_download_backoff)", block)
            self.assertLess(block.index('-eq 75'), block.index("$(call r3g_download_backoff)"))

    def test_real_git_index_submodule_guard_rejects_even_without_gitmodules(self):
        text = self.patched_download()
        guard = "r3g_index=`git ls-files --stage` && {" + text.split("r3g_index=`git ls-files --stage` && {", 1)[1].split("\n\t}) &&", 1)[0] + "\n}"
        guard = guard.replace("$$$$", "$")
        self.git(self.root, "init", "--quiet", "--template=")
        (self.root / "ordinary").write_bytes(b"trusted local file\n")
        (self.root / ".gitmodules").write_bytes(b"# inert file, no submodules\n")
        self.git(self.root, "add", "ordinary", ".gitmodules")
        for gitlink in (False, True):
            with self.subTest(gitlink=gitlink):
                if gitlink:
                    self.git(self.root, "update-index", "--force-remove", ".gitmodules")
                    self.git(self.root, "update-index", "--add", "--cacheinfo", "160000," + "a" * 40 + ",child")
                output = subprocess.run([BASH, "-c", guard + '\nprintf "SAFE-PACK-REACHED\\n"\n'], cwd=self.root,
                                        env=self.shell_environment(), capture_output=True, text=True, timeout=10)
                self.assertEqual(output.returncode, 65 if gitlink else 0, output.stderr)
                self.assertEqual("SAFE-PACK-REACHED" in output.stdout, not gitlink)
                if gitlink:
                    self.assertIn("error: Git submodules", output.stderr)

    def test_exact_github_fallback_handler_distinguishes_structural_selection_from_retry(self):
        text = self.patched_download()
        block = text.split("define DownloadMethod/github_archive\n", 1)[1].split("\nendef", 1)[0]
        handler = block.split("|| ( ", 1)[1].rsplit(" );", 1)[0]
        # Execute the exact shell decision with explicit local action boundaries;
        # this is not a make parser or a multi-eval expansion claim.
        handler = handler.replace("$(call r3g_download_backoff)", "printf 'sleep 2\\n';")
        handler = handler.replace("$(call DownloadMethod/rawgit)", "printf 'rawgit\\n'").replace("$$$$", "$")
        self.assertNotIn("$(", handler)
        for code in (1, 65, 75, 76, 130, 137, 143):
            with self.subTest(code=code):
                output = subprocess.run([BASH, "-c", f"(exit {code}) || ( " + handler + " )"],
                                        env=self.shell_environment(), capture_output=True, text=True, timeout=10)
                self.assertEqual(output.returncode, 0 if code in (75, 76) else code, output.stderr)
                self.assertEqual(output.stdout.splitlines(), ["sleep 2", "rawgit"] if code == 75 else (["rawgit"] if code == 76 else []))

    def test_exact_clone_options_disable_submodule_recursion_even_if_opts_requests_it(self):
        text = self.patched_download()
        source = self.root / "super"
        source.mkdir()
        self.git(source, "init", "--quiet", "--template=")
        (source / ".gitmodules").write_text('[submodule "child"]\n\tpath = child\n\turl = ../nonexistent-local-child\n', encoding="utf-8")
        self.git(source, "add", ".gitmodules")
        self.git(source, "update-index", "--add", "--cacheinfo", "160000," + "a" * 40 + ",child")
        self.git(source, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "--quiet", "--no-gpg-sign", "-m", "trusted local gitlink")
        clone = next(line.strip().removesuffix(" && \\") for line in text.splitlines()
                     if line.strip().startswith("git -c submodule.recurse=false clone "))
        clone = clone.replace("$(if $(r3g_openwrt_rawgit_url),$(r3g_openwrt_rawgit_url),$(URL))", "$(URL)")
        clone = clone.replace("$(OPTS)", "--recurse-submodules").replace("$(URL)", '"' + str(source).replace("\\", "/") + '"')
        clone = clone.replace("$(SUBDIR)", '"' + str(self.root / "clone").replace("\\", "/") + '"')
        self.assertNotIn("$(", clone)
        output = subprocess.run([BASH, "-c", clone], env=self.shell_environment(), capture_output=True, text=True, timeout=15)
        self.assertEqual(output.returncode, 0, output.stderr)
        self.assertNotIn("Retry scheduled", output.stderr)
        self.assertFalse((self.root / "clone/child/.git").exists())

    def test_real_bash_rawgit_local_preflight_failure_is_permanent_and_preserves_status(self):
        text = self.patched_download()
        raw = text.split("define DownloadMethod/rawgit\n", 1)[1].split("\nendef", 1)[0]
        raw = raw.replace("$(if $(r3g_openwrt_rawgit_url),$(r3g_openwrt_rawgit_url),$(URL))", "$(URL)")
        # Fixed non-fw4 identity: select its unchanged sequential pack branch.
        raw = raw.replace(b'\t$(if $(r3g_firewall4_stream),$(call r3g_firewall4_stream_pack), \\\n'.decode(), '')
        raw = raw.replace(b'\trm "$(TMP_DIR)/dl/$(FILE).tar") && \\\n'.decode(), b'\trm "$(TMP_DIR)/dl/$(FILE).tar" && \\\n'.decode())
        raw = raw.replace('$(call dl_pack,$(TMP_DIR)/dl/$(FILE))', 'false')
        for expression, literal in {"$(MIRROR_HASH)": "a" * 64, "$(FILE)": "local.tar.xz",
                                    "$(TMP_DIR)": str(self.root).replace("\\", "/"), "$(SUBDIR)": "unused",
                                    "$(OPTS)": "", "$(URL)": "https://never-request.invalid",
                                    "$(VERSION)": "a" * 40, "$(TAR)": "false", "$(MKHASH)": "false",
                                    "$(DL_DIR)": str(self.root).replace("\\", "/")}.items():
            raw = raw.replace(expression, literal)
        self.assertNotIn("$(", raw)
        # The exact production shell is used with fixed arguments; a trusted
        # mkdir failure guarantees no clone/download/archive command is reached.
        output = subprocess.run([BASH, "-c", 'mkdir() { return 99; }; git() { echo UNEXPECTED-GIT >&2; return 88; };\n' + raw.replace("$$$$", "$")],
                                env=self.shell_environment(), capture_output=True, text=True, timeout=10)
        self.assertEqual(output.returncode, 99, output.stderr)
        self.assertNotIn("UNEXPECTED-GIT", output.stderr)
        self.assertIn("error: Cannot build or publish verified git checkout archive local.tar.xz (exit 99); NOT retrying.", output.stderr)

    def test_actual_cache_hash_shell_selects_original_md5_sha256_and_fails_without_tool(self):
        text = self.patched_download()
        helper = next(line for line in text.splitlines() if line.startswith("gen_download_hash ="))
        shell = helper.split("$(shell ", 1)[1][:-1]
        body = b"trusted existing cache\n"
        cache = self.root / "cache"
        cache.write_bytes(body)
        tool = self.root / "cache-hash.py"
        tool.write_text("import hashlib,sys\nfrom pathlib import Path\nprint(hashlib.new(sys.argv[1],Path(sys.argv[2]).read_bytes()).hexdigest())\n", encoding="utf-8")
        hash_tool = '"' + sys.executable.replace("\\", "/") + '" "' + str(tool).replace("\\", "/") + '"'
        for algorithm in ("md5", "sha256"):
            expected = hashlib.new(algorithm, body).hexdigest()
            for available in (True, False):
                with self.subTest(algorithm=algorithm, available=available):
                    command = shell.replace("$(2)", expected).replace("$(MKHASH)", hash_tool if available else "r3g-missing-mkhash-no-substitute")
                    command = command.replace("$(DL_DIR)/$(1)", str(cache).replace("\\", "/")).replace("$$", "$")
                    self.assertNotIn("$(", command)
                    output = subprocess.run([BASH, "-c", command], env=self.shell_environment(), capture_output=True, text=True, timeout=10)
                    if available:
                        self.assertEqual(output.returncode, 0, output.stderr)
                        self.assertEqual(output.stdout.strip(), expected)
                    else:
                        self.assertNotEqual(output.returncode, 0)
                        self.assertEqual(output.stdout.strip(), "")
                    self.assertEqual(cache.read_bytes(), body)

    def test_added_rawgit_shell_grammar_only_not_make_expansion(self):
        self.install("lede")
        text = (self.build / "include/download.mk").read_text(encoding="utf-8")
        raw = text.split("define DownloadMethod/rawgit\n", 1)[1].split("\nendef", 1)[0]
        # Fixed literal stand-ins let Bash inspect shell grammar only. This is
        # not a make parser, does not execute the fragment, and says nothing
        # about the skipped real multi-eval behavior tests below.
        raw = raw.replace("$(if $(r3g_openwrt_rawgit_url),$(r3g_openwrt_rawgit_url),$(URL))", "$(URL)")
        # Fixed non-fw4 identity: select its unchanged sequential pack branch.
        raw = raw.replace(b'\t$(if $(r3g_firewall4_stream),$(call r3g_firewall4_stream_pack), \\\n'.decode(), '')
        raw = raw.replace(b'\trm "$(TMP_DIR)/dl/$(FILE).tar") && \\\n'.decode(), b'\trm "$(TMP_DIR)/dl/$(FILE).tar" && \\\n'.decode())
        raw = raw.replace('$(call dl_pack,$(TMP_DIR)/dl/$(FILE))', 'xz -zc -7e > /fixture/output.tar.xz')
        for expression, literal in {"$(MIRROR_HASH)": "a" * 64, "$(FILE)": "fixture.tar.xz",
                                    "$(TMP_DIR)": "/fixture/tmp", "$(SUBDIR)": "fixture-source",
                                    "$(OPTS)": "", "$(URL)": "https://example.invalid/unused",
                                    "$(VERSION)": "a" * 40, "$(TAR)": "tar", "$(MKHASH)": "mkhash",
                                    "$(DL_DIR)": "/fixture/dl"}.items():
            raw = raw.replace(expression, literal)
        self.assertNotIn("$(", raw)
        raw = raw.replace("$$$$", "$")
        for context in (raw, "( " + raw + " );", "false || ( r3g_rc=$?; [ \"$r3g_rc\" -eq 75 ] || exit \"$r3g_rc\"; " + raw + " );"):
            with self.subTest(context=context[:30]):
                result = subprocess.run([BASH, "-n"], input=context + "\n", capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)


@unittest.skipUnless(PERL and os.name == "posix", "Actual Perl on POSIX required for isolated downloader execution; no Perl emulator.")
class GenuinePerlTests(FixtureCase):
    """Patched rules execute only with trusted local stand-ins and invalid URLs."""
    def setUp(self):
        super().setUp()
        self.install("lede")
        self.bin = self.root / "safe-bin"
        self.bin.mkdir()
        self.dl = self.root / "dl"
        self.dl.mkdir()
        self.requests = self.root / "requests.jsonl"
        self.body = b"trusted local download fixture\n"
        self.hash = hashlib.sha256(self.body).hexdigest()
        fake = f'''#!{sys.executable}
import json,os,signal,sys
from pathlib import Path
if '--version' in sys.argv:
    print('curl local-fixture')
    raise SystemExit(0)
requests = Path(os.environ['R3G_TEST_REQUESTS'])
previous = requests.read_text().splitlines() if requests.exists() else []
with requests.open('a') as stream:
    stream.write(json.dumps(sys.argv) + '\\n')
codes = json.loads(os.environ['R3G_TEST_CODES'])
code = codes[min(len(previous), len(codes)-1)]
if isinstance(code, str):
    os.kill(os.getpid(), getattr(signal, 'SIG' + code))
    raise SystemExit(99)
if not code:
    sys.stdout.buffer.write(bytes.fromhex(os.environ['R3G_TEST_BODY']))
raise SystemExit(code)
'''
        for name in ("curl", "wget"):
            path = self.bin / name
            path.write_text(fake, encoding="utf-8")
            path.chmod(0o755)
        mkhash = self.bin / "mkhash"
        mkhash.write_text(f'''#!{sys.executable}
import hashlib,sys
print(hashlib.new(sys.argv[1], sys.stdin.buffer.read()).hexdigest())
''', encoding="utf-8")
        mkhash.chmod(0o755)
        self.environment = {**os.environ, "PATH": str(self.bin) + os.pathsep + os.environ.get("PATH", ""),
                            "DOWNLOAD_CHECK_CERTIFICATE": "y", "DOWNLOAD_TOOL_CUSTOM": "",
                            "CURL_OPTIONS": "", "WGET_OPTIONS": "", "DOWNLOAD_MIRROR": "",
                            "TOPDIR": str(self.root), "MKHASH": str(mkhash),
                            "R3G_TEST_REQUESTS": str(self.requests)}

    def run_perl(self, codes, *, body=None, tool="", filename="fixture.tar.xz"):
        self.environment.update({"R3G_TEST_CODES": json.dumps(codes), "R3G_TEST_BODY": (self.body if body is None else body).hex(),
                                 "DOWNLOAD_TOOL_CUSTOM": tool})
        output = subprocess.run([PERL, str(self.build / "scripts/download.pl"), str(self.dl), filename,
                                 self.hash, "", "https://one.invalid", "https://two.invalid"],
                                env=self.environment, capture_output=True, text=True, timeout=15)
        requests = [json.loads(line) for line in self.requests.read_text().splitlines()] if self.requests.exists() else []
        return output, requests

    def test_gnulib_curl_budget_requires_exact_filename_hash_and_complete_url(self):
        text = (self.build / "scripts/download.pl").read_text(encoding="utf-8")
        function = "sub download_cmd {" + text.split("sub download_cmd {", 1)[1].split("\n}\n", 1)[0] + "\n}\n"
        # Run the exact Perl argv builder only, never the downloader/top-level
        # loop or any generated curl/wget command. Raw inputs remain unnormalized.
        program = ("use strict; use warnings; use Text::ParseWords;\n"
                   "my @mirrors; my $check_certificate = 1;\n"
                   "my $download_tool = shift @ARGV; my $file_hash = shift @ARGV;\n" +
                   function + "print join(chr(0), download_cmd(@ARGV));\n")
        file = "gnulib-2026.07.04~b22f5a30.tar.zst"
        hash = "d1423a784794e3e08bd03b397544821ece257aa748566386bd97219d1edf98d5"
        urls = ("https://sources.cdn.openwrt.org/" + file, "https://sources.openwrt.org/" + file)
        def command(tool, filename, expected, url):
            output = subprocess.run([PERL, "-e", program, tool, expected, url, filename],
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(output.returncode, 0, output.stderr)
            return output.stdout.split("\0")
        def curl(filename, expected, url, seconds):
            self.assertEqual(command("curl", filename, expected, url),
                             ["curl", "-q", "-f", "--connect-timeout", "20", "--max-time", str(seconds),
                              "--retry", "0", "--location", url])
        for url in urls:
            with self.subTest(exact=url):
                curl(file, hash, url, 600)
                self.assertEqual(command("wget", file, hash, url),
                                 ["wget", "--no-config", "--tries=1", "--timeout=20", "--output-document=-", url])
            for filename in ("other.tar.zst", file.replace(".zst", ".xz"), file + " another", " " + file, file + " "):
                with self.subTest(filename=filename, url=url):
                    curl(filename, hash, url, 120)
            for expected in ("0" * 64, hash.upper(), hash + " another", " " + hash, hash + " "):
                with self.subTest(hash=expected, url=url):
                    curl(file, expected, url, 120)
            for changed in (url + "?download=1", url + "#fragment", url + "/", " " + url, url + " ",
                            url + " https://example.invalid/another", url.replace("https://", "http://"),
                            url.replace(".org/", ".org.evil.invalid/"), url.replace(".org/", ".org:443/"),
                            url.replace(".org/", ".org/sources/"), url.replace(".org/", ".org//"),
                            url.replace(file, "another.tar.zst"), url.replace("~", "%7E"),
                            "https://mirror2.openwrt.org/sources/" + file):
                with self.subTest(changed_url=changed):
                    curl(file, hash, changed, 120)

    def test_gnulib_budget_keeps_first_permanent_or_hash_failure_terminal(self):
        file = "gnulib-2026.07.04~b22f5a30.tar.zst"
        hash = "d1423a784794e3e08bd03b397544821ece257aa748566386bd97219d1edf98d5"
        for index, mirror in enumerate(("https://sources.cdn.openwrt.org", "https://sources.openwrt.org")):
            for code in (22, 60, 0):
                with self.subTest(mirror=mirror, code=code):
                    if self.requests.exists():
                        self.requests.unlink()
                    target = self.root / f"gnulib-{index}-{code}"
                    target.mkdir()
                    environment = {**self.environment, "DOWNLOAD_TOOL_CUSTOM": "curl",
                                   "R3G_TEST_CODES": json.dumps([code, 0]), "R3G_TEST_BODY": self.body.hex()}
                    output = subprocess.run([PERL, str(self.build / "scripts/download.pl"), str(target), file,
                                             hash, "", mirror, "https://never-request.invalid"],
                                            env=environment, capture_output=True, text=True, timeout=15)
                    self.assertEqual(output.returncode, 65, output.stderr)
                    calls = [json.loads(line) for line in self.requests.read_text().splitlines()]
                    self.assertEqual(len(calls), 1)
                    self.assertEqual(calls[0][1:], ["-q", "-f", "--connect-timeout", "20", "--max-time", "600",
                                                  "--retry", "0", "--location", mirror + "/" + file])
                    self.assertFalse((target / file).exists())
                    self.assertNotIn("next mirror", output.stderr)
                    if code == 0:
                        self.assertIn("Hash of the downloaded file does not match", output.stderr)
                        self.assertEqual((target / (file + ".dl")).read_bytes(), self.body)
                    else:
                        self.assertIn("TLS/authentication/HTTP or unclassified download failure", output.stderr)

    def test_gnulib_timeout_keeps_existing_backoff_and_second_entity_hash_gate(self):
        file = "gnulib-2026.07.04~b22f5a30.tar.zst"
        hash = "d1423a784794e3e08bd03b397544821ece257aa748566386bd97219d1edf98d5"
        environment = {**self.environment, "DOWNLOAD_TOOL_CUSTOM": "curl",
                       "R3G_TEST_CODES": json.dumps([28, 0, 0]), "R3G_TEST_BODY": self.body.hex()}
        output = subprocess.run([PERL, str(self.build / "scripts/download.pl"), str(self.dl), file, hash, "",
                                 "https://sources.cdn.openwrt.org", "https://sources.openwrt.org",
                                 "https://never-request.invalid"],
                                env=environment, capture_output=True, text=True, timeout=15)
        self.assertEqual(output.returncode, 65, output.stderr)
        self.assertIn("Transient network download failure (tool curl exit 28); next mirror after 2s.", output.stderr)
        self.assertIn("Hash of the downloaded file does not match", output.stderr)
        calls = [json.loads(line) for line in self.requests.read_text().splitlines()]
        self.assertEqual(len(calls), 2)
        for call, mirror in zip(calls, ("https://sources.cdn.openwrt.org", "https://sources.openwrt.org")):
            self.assertEqual(call[1:], ["-q", "-f", "--connect-timeout", "20", "--max-time", "600",
                                       "--retry", "0", "--location", mirror + "/" + file])
        self.assertFalse((self.dl / file).exists())
        self.assertEqual((self.dl / (file + ".dl")).read_bytes(), self.body)


    def test_downloaded_wrong_or_empty_entity_never_reaches_next_mirror(self):
        for body in (b"", b"wrong nonempty entity"):
            with self.subTest(body=body):
                if self.requests.exists():
                    self.requests.unlink()
                output, requests = self.run_perl([0, 0], body=body)
                self.assertEqual(output.returncode, 65, output.stderr)
                self.assertEqual(len(requests), 1)
                self.assertIn("Hash of the downloaded file does not match", output.stderr)
                self.assertFalse((self.dl / "fixture.tar.xz").exists())

    def test_curl_tls_auth_http_and_unknown_failures_stop_before_second_request(self):
        for code in (22, 35, 51, 60, 67, 77, 2):
            with self.subTest(code=code):
                if self.requests.exists():
                    self.requests.unlink()
                output, requests = self.run_perl([code, 0])
                self.assertEqual(output.returncode, 65, output.stderr)
                self.assertEqual(len(requests), 1)

    def test_timeout_only_can_reach_a_hash_verified_second_mirror(self):
        output, requests = self.run_perl([28, 0])
        self.assertEqual(output.returncode, 0, output.stderr)
        self.assertEqual(len(requests), 2)
        self.assertEqual((self.dl / "fixture.tar.xz").read_bytes(), self.body)
        self.assertEqual(requests[0][requests[0].index("--retry") + 1], "0")

    def test_wrong_existing_cache_is_preserved_without_any_transfer(self):
        cache = self.dl / "fixture.tar.xz"
        cache.write_bytes(b"old incorrect cache")
        output, requests = self.run_perl([0])
        self.assertEqual(output.returncode, 65, output.stderr)
        self.assertEqual(requests, [])
        self.assertEqual(cache.read_bytes(), b"old incorrect cache")

    def test_wget_certificate_auth_and_http_exit_cannot_fallback(self):
        for code in (5, 6, 8):
            with self.subTest(code=code):
                if self.requests.exists():
                    self.requests.unlink()
                output, requests = self.run_perl([code, 0], tool="wget")
                self.assertEqual(output.returncode, 65, output.stderr)
                self.assertEqual(len(requests), 1)

    def test_child_term_and_kill_emit_permanent_marker_and_never_reach_another_mirror(self):
        for signame, code in (("TERM", 143), ("KILL", 137)):
            with self.subTest(signal=signame):
                if self.requests.exists():
                    self.requests.unlink()
                output, requests = self.run_perl([signame, 0])
                self.assertEqual(output.returncode, code, output.stderr)
                self.assertEqual(len(requests), 1)
                self.assertIn("error: Downloader terminated by signal", output.stderr)
                self.assertNotIn("next mirror", output.stderr)

    @unittest.skipUnless(GNU_MAKE and BASH, "Real GNU make and Bash required for actual Perl child signal folding.")
    def test_perl_child_signal_folded_by_parallel_make_is_not_retryable(self):
        self.environment.update({"R3G_TEST_CODES": json.dumps(["TERM", 0]), "R3G_TEST_BODY": self.body.hex()})
        makefile = self.root / "signal-folding.mk"
        makefile.write_text(f'''SHELL:={BASH}
.PHONY: all transfer other
all: transfer other
transfer:
	"{PERL}" "{self.build / 'scripts/download.pl'}" "{self.dl}" fixture.tar.xz {self.hash} "" https://one.invalid https://two.invalid
other:
	@printf 'curl: (28) Operation timed out\\n' >&2; exit 1
''', encoding="utf-8")
        output = subprocess.run([GNU_MAKE, "--no-print-directory", "-j2", "-f", str(makefile)],
                                env=self.environment, capture_output=True, text=True, timeout=15)
        self.assertEqual(output.returncode, 2, output.stderr)
        self.assertIn("Operation timed out", output.stderr)
        self.assertIn("Error 143", output.stderr)
        marker = next(line for line in output.stderr.splitlines() if line.startswith("error: Downloader terminated"))
        RuleTextAndASTTests.assert_no_outer_retry(self, marker)
        self.assertEqual(len(self.requests.read_text().splitlines()), 1)


    def squashfs_status_fixture(self):
        # Private entity path and separate stdout status, never a network call.
        script = f'''#!{sys.executable}
import json,os,signal,sys
from pathlib import Path
if '--version' in sys.argv:
    print('curl local-status-fixture')
    raise SystemExit(0)
requests = Path(os.environ['R3G_TEST_REQUESTS'])
previous = requests.read_text().splitlines() if requests.exists() else []
with requests.open('a') as stream:
    stream.write(json.dumps(sys.argv) + '\\n')
cases = json.loads(os.environ['R3G_STATUS_CASES'])
case = cases[min(len(previous), len(cases)-1)]
if case.get('hold'):
    print('STATUS-CHILD-WAITING', file=sys.stderr, flush=True)
    signal.pause()
if case.get('signal'):
    os.kill(os.getpid(), getattr(signal, 'SIG' + case['signal']))
    raise SystemExit(99)
body = bytes.fromhex(case.get('body', ''))
if '--output' in sys.argv:
    destination = Path(sys.argv[sys.argv.index('--output') + 1])
    if case.get('channel') == 'missing':
        destination.unlink()
    elif case.get('channel') == 'symlink':
        destination.unlink()
        destination.symlink_to(destination.parent / 'absent')
    elif case.get('channel') == 'mode':
        destination.chmod(0o644)
    else:
        destination.write_bytes(body)
    if '--write-out' not in sys.argv or sys.argv[sys.argv.index('--write-out') + 1] != '%{{http_code}}':
        raise SystemExit(99)
    sys.stdout.buffer.write(bytes.fromhex(case.get('status', '')))
else:
    # Nonqualified identities keep the old body-only stdout/exit contract.
    if case.get('code', 0) == 0:
        sys.stdout.buffer.write(body)
raise SystemExit(case.get('code', 0))
'''
        path = self.bin / 'curl'
        path.write_text(script, encoding='utf-8')
        path.chmod(0o755)

    def squashfs_status_run(self, cases, *, filename='squashfs4-4.6.1.tar.xz',
                            expected='fc625af657ca284d69fbc32e3bb572d0afd566cf816b7c1c1b66dda0a0c2760a',
                            mirror='https://sources.cdn.openwrt.org', environment=None):
        if self.requests.exists():
            self.requests.unlink()
        env = {**self.environment, 'DOWNLOAD_TOOL_CUSTOM': 'curl',
               'R3G_STATUS_CASES': json.dumps(cases), **(environment or {})}
        command = [PERL, str(self.build / 'scripts/download.pl'), str(self.dl), filename,
                   expected, '', mirror, 'https://sources.openwrt.org']
        output = subprocess.run(command, env=env, capture_output=True, text=True, timeout=15)
        calls = [json.loads(line) for line in self.requests.read_text().splitlines()] if self.requests.exists() else []
        return output, calls

    def test_squashfs_only_exact_503_moves_to_existing_next_mirror_then_hash_stops(self):
        self.squashfs_status_fixture()
        bad_body = b'not the original squashfs archive\n'
        output, calls = self.squashfs_status_run([
            {'code': 22, 'status': b'503'.hex()},
            {'code': 0, 'body': bad_body.hex()},
            {'code': 0, 'body': self.body.hex()},
        ])
        self.assertEqual(output.returncode, 65, output.stderr)
        self.assertEqual(len(calls), 2)
        first = calls[0][1:]
        self.assertEqual(first[:11], ['-q', '-f', '--connect-timeout', '20', '--max-time', '120',
                                     '--retry', '0', '--location', '--output', first[10]])
        self.assertEqual(first[11:], ['--write-out', '%{http_code}',
                                     'https://sources.cdn.openwrt.org/squashfs4-4.6.1.tar.xz'])
        self.assertIn('r3g-http503-', first[10])
        self.assertEqual(calls[1][1:], ['-q', '-f', '--connect-timeout', '20', '--max-time', '120',
                                       '--retry', '0', '--location',
                                       'https://sources.openwrt.org/squashfs4-4.6.1.tar.xz'])
        self.assertIn('Transient HTTP503 for pinned squashfs source; next mirror after 2s.', output.stderr)
        self.assertIn('Hash of the downloaded file does not match', output.stderr)
        self.assertEqual((self.dl / 'squashfs4-4.6.1.tar.xz.dl').read_bytes(), bad_body)
        self.assertFalse((self.dl / 'squashfs4-4.6.1.tar.xz').exists())
        self.assertEqual(list(self.dl.glob('r3g-http503-*')), [])

    def test_squashfs_status_and_entity_never_share_hash_input(self):
        self.squashfs_status_fixture()
        for body in (b'', b'entity only, not HTTP status'):
            with self.subTest(body=body):
                output, calls = self.squashfs_status_run([{'code': 0, 'status': b'200'.hex(), 'body': body.hex()}])
                self.assertEqual(output.returncode, 65, output.stderr)
                self.assertEqual(len(calls), 1)
                self.assertIn('Hash of the downloaded file does not match', output.stderr)
                self.assertEqual((self.dl / 'squashfs4-4.6.1.tar.xz.dl').read_bytes(), body)
                self.assertEqual(list(self.dl.glob('r3g-http503-*')), [])

    def test_squashfs_http_status_wrong_missing_duplicate_and_local_failures_are_terminal(self):
        self.squashfs_status_fixture()
        cases = [{'code': 22, 'status': status.hex()} for status in
                 (b'', b'503503', b'503\n', b' 503', b'503x', b'000', b'50', b'abc',
                  b'401', b'403', b'404', b'500', b'502', b'504')]
        cases += [{'code': code, 'status': b'503'.hex()} for code in (0, 2, 23, 28, 35, 60, 67)]
        cases += [{'code': 22, 'status': b'200'.hex()}]
        cases += [{'code': 22, 'status': b'503'.hex(), 'channel': kind}
                  for kind in ('missing', 'symlink', 'mode')]
        for case in cases:
            with self.subTest(case=case):
                output, calls = self.squashfs_status_run([case, {'code': 0, 'body': self.body.hex()}])
                self.assertEqual(output.returncode, 65, output.stderr)
                self.assertEqual(len(calls), 1)
                self.assertNotIn('next mirror', output.stderr)
                self.assertFalse((self.dl / 'squashfs4-4.6.1.tar.xz').exists())
                self.assertEqual(list(self.dl.glob('r3g-http503-*')), [])
        for signame, expected in (('TERM', 143), ('KILL', 137)):
            with self.subTest(signal=signame):
                output, calls = self.squashfs_status_run([{'signal': signame}, {'code': 0, 'body': self.body.hex()}])
                self.assertEqual(output.returncode, expected, output.stderr)
                self.assertEqual(len(calls), 1)
                self.assertNotIn('next mirror', output.stderr)
                self.assertFalse((self.dl / 'squashfs4-4.6.1.tar.xz').exists())
                self.assertEqual(list(self.dl.glob('r3g-http503-*')), [])

    def test_squashfs_503_identity_changes_cannot_enable_status_channel_or_retry(self):
        self.squashfs_status_fixture()
        file = 'squashfs4-4.6.1.tar.xz'
        original = 'https://sources.cdn.openwrt.org'
        changes = [{'filename': value} for value in ('another.tar.xz', file + ' another', ' ' + file, file + ' ')]
        changes += [{'expected': value} for value in ('0' * 64,
                    'FC625AF657CA284D69FBC32E3BB572D0AFD566CF816B7C1C1B66DDA0A0C2760A')]
        changes += [{'mirror': value} for value in ('http://sources.cdn.openwrt.org',
                    'https://sources.openwrt.org', original + ':443', original + '.evil.invalid',
                    original + '/sources', original + '/?query=1', ' ' + original)]
        for change in changes:
            with self.subTest(change=change):
                output, calls = self.squashfs_status_run([{'code': 22, 'status': b'503'.hex()},
                                                         {'code': 0, 'body': self.body.hex()}], **change)
                self.assertEqual(output.returncode, 65, output.stderr)
                self.assertEqual(len(calls), 1)
                self.assertNotIn('--write-out', calls[0])
                self.assertNotIn('--output', calls[0])
                self.assertNotIn('next mirror', output.stderr)

    def test_squashfs_hash_command_failure_wins_over_typed_503(self):
        self.squashfs_status_fixture()
        failure = self.bin / 'failed-hash'
        failure.write_text('#!/bin/sh\nexit 7\n', encoding='utf-8')
        failure.chmod(0o755)
        output, calls = self.squashfs_status_run([{'code': 22, 'status': b'503'.hex()}],
                                               environment={'MKHASH': str(failure)})
        self.assertEqual(output.returncode, 65, output.stderr)
        self.assertEqual(len(calls), 1)
        self.assertIn('Failed to generate file hash or save', output.stderr)
        self.assertNotIn('next mirror', output.stderr)

    def test_squashfs_bad_cache_stops_before_status_child(self):
        self.squashfs_status_fixture()
        file = self.dl / 'squashfs4-4.6.1.tar.xz'
        file.write_bytes(b'bad retained cache')
        output, calls = self.squashfs_status_run([{'code': 22, 'status': b'503'.hex()}])
        self.assertEqual(output.returncode, 65, output.stderr)
        self.assertEqual(calls, [])
        self.assertEqual(file.read_bytes(), b'bad retained cache')

    def test_squashfs_status_parser_requires_one_complete_status_and_read_success(self):
        text = (self.build / 'scripts/download.pl').read_text(encoding='utf-8')
        function = 'sub r3g_read_http_status {' + text.split('sub r3g_read_http_status {', 1)[1].split('\n}\n', 1)[0] + '\n}\n'
        program = ('use strict; use warnings;\n' + function + r'''
package BrokenStatus;
sub TIEHANDLE { bless {}, shift }
sub READ { return undef }
package main;
my $value = shift @ARGV;
my $stream;
if ($value eq 'read-error') { tie *BROKEN, 'BrokenStatus'; $stream = \*BROKEN; }
else { open $stream, '<', \$value or die $!; }
my $status = r3g_read_http_status($stream);
print defined($status) ? $status : 'INVALID';
''')
        for value, expected in (('503', '503'), ('200', '200'), ('', 'INVALID'), ('503503', 'INVALID'),
                                ('503\n', 'INVALID'), ('read-error', 'INVALID')):
            with self.subTest(value=value):
                output = subprocess.run([PERL, '-e', program, value], capture_output=True, text=True, timeout=10)
                self.assertEqual(output.returncode, 0, output.stderr)
                self.assertEqual(output.stdout, expected)

    def test_squashfs_cancel_active_status_child_or_backoff_never_requests_again(self):
        import selectors
        self.squashfs_status_fixture()
        for phase in ('status-child', 'backoff'):
            for signame in ('INT', 'TERM'):
                with self.subTest(phase=phase, signame=signame):
                    if self.requests.exists():
                        self.requests.unlink()
                    first = {'hold': True} if phase == 'status-child' else {'code': 22, 'status': b'503'.hex()}
                    env = {**self.environment, 'DOWNLOAD_TOOL_CUSTOM': 'curl',
                           'R3G_STATUS_CASES': json.dumps([first, {'code': 0, 'body': self.body.hex()}])}
                    command = [PERL, str(self.build / 'scripts/download.pl'), str(self.dl), 'squashfs4-4.6.1.tar.xz',
                               'fc625af657ca284d69fbc32e3bb572d0afd566cf816b7c1c1b66dda0a0c2760a', '',
                               'https://sources.cdn.openwrt.org', 'https://sources.openwrt.org']
                    process = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    prefix = b''
                    try:
                        marker = b'STATUS-CHILD-WAITING' if phase == 'status-child' else b'next mirror after 2s.'
                        with selectors.DefaultSelector() as selector:
                            selector.register(process.stderr, selectors.EVENT_READ)
                            while marker not in prefix:
                                self.assertTrue(selector.select(timeout=5), prefix)
                                chunk = os.read(process.stderr.fileno(), 4096)
                                self.assertTrue(chunk, prefix)
                                prefix += chunk
                        process.send_signal(getattr(signal, 'SIG' + signame))
                        stdout, stderr = process.communicate(timeout=10)
                    finally:
                        if process.poll() is None:
                            process.kill()
                            process.communicate(timeout=10)
                    self.assertEqual(process.returncode, 130 if signame == 'INT' else 143, prefix + stderr)
                    self.assertIn(b'cancelled; NOT retrying.', prefix + stderr)
                    self.assertEqual(len(self.requests.read_text().splitlines()), 1)
                    self.assertFalse((self.dl / 'squashfs4-4.6.1.tar.xz').exists())
                    self.assertEqual(list(self.dl.glob('r3g-http503-*')), [])


@unittest.skipUnless(GNU_MAKE and BASH and os.name == "posix", "Actual GNU make and Bash on POSIX required; no emulated make parser.")
class GenuineMakeTests(FixtureCase):
    def setUp(self):
        super().setUp()
        self.install("lede")
        self.install("packages")
        self.makefile = self.root / "probe.mk"
        self.dl = self.root / "dl"
        self.dl.mkdir()
        self.tmp = self.root / "tmp"
        self.tmp.mkdir()
        self.mkhash = self.root / "mkhash.py"
        self.mkhash.write_text("import hashlib,sys\nfrom pathlib import Path\nprint(hashlib.new(sys.argv[1],Path(sys.argv[2]).read_bytes()).hexdigest())\n", encoding="utf-8")

    def prelude(self):
        return f'''SHELL:={BASH}
DL_DIR:={self.dl}
TMP_DIR:={self.tmp}
MKHASH:="{sys.executable}" "{self.mkhash}"
SCRIPT_DIR:={self.root / "safe-scripts"}
TAR:=tar
ext = $(lastword $(subst ., ,$(1)))
locked = $(1)
include {self.build / "include/download.mk"}
'''

    def make(self, source, *, target="download", dry=True, cwd=None, success=True, env=None):
        self.makefile.write_text(source, encoding="utf-8")
        # Keep dry-run recipes visible; runtime assertions need executed output only.
        result = subprocess.run([GNU_MAKE, "--no-print-directory", "--no-builtin-rules", "-f", str(self.makefile),
                                 *(["-n"] if dry else ["-s"]), target], cwd=cwd or self.root,
                                 env=env, capture_output=True, text=True, timeout=45)
        if success:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def probe(self, *, url="https://github.com/libbpf/libbpf", version="v1.7.0",
              subdir="libbpf-1.7.0", file="libbpf-1.7.0.tar.xz",
              hash="c5ffaa91d22172cffb75439919876c1db8a75a82c5a2b8182db34f8867b8cab5"):
        # GNU make treats any nonempty MIRROR value, including 0, as enabled.
        return self.prelude() + f'''define Download/probe
URL:={url}
PROTO:=git
VERSION:={version}
SUBDIR:={subdir}
FILE:={file}
MIRROR_HASH:={hash}
MIRROR:=
endef
$(eval $(call Download,probe))
'''

    def test_exact_libbpf_identity_selects_rawgit_before_any_archive_request(self):
        self.assertNotIn("dl_github_archive.py", self.make(self.probe()).stdout)
        for changed in ({"url": "https://github.com/another/libbpf"}, {"version": "other"},
                        {"subdir": "other"}, {"file": "other.tar.xz"}, {"hash": "0" * 64}):
            with self.subTest(changed=changed):
                self.assertIn("dl_github_archive.py", self.make(self.probe(**changed)).stdout)

    def test_broadcom_registration_y_m_off_and_firmware_requirement(self):
        for b43 in ("", "n", "0", "y", "m"):
            for brcmsmac in ("", "y", "m"):
                for firmware in ("", "n", "y"):
                    with self.subTest(b43=b43, brcmsmac=brcmsmac, firmware=firmware):
                        text = self.prelude() + f'''CONFIG_PACKAGE_kmod-b43:={b43}
CONFIG_PACKAGE_kmod-brcmsmac:={brcmsmac}
CONFIG_BRCMSMAC_USE_FW_FROM_WL:={firmware}
download:
include {self.build / "package/kernel/mac80211/broadcom.mk"}
'''
                        output = self.make(text).stdout
                        self.assertEqual("broadcom-wl-4.150.10.5.tar.bz2" in output, b43 in ("y", "m"))
                        self.assertEqual("broadcom-wl-5.100.138.tar.bz2" in output, brcmsmac in ("y", "m") and firmware == "y")

    def test_github_permanent_exit_is_not_swallowed_by_successful_rawgit(self):
        scripts = self.root / "safe-scripts"
        scripts.mkdir()
        helper = scripts / "dl_github_archive.py"
        for code in (1, 65, 75, 76, 130, 143):
            helper.write_text(f"#!/bin/sh\nexit {code}\n", encoding="utf-8")
            helper.chmod(0o755)
            text = self.probe(url="https://github.com/example/local") + '''define DownloadMethod/rawgit
	printf 'SAFE-LOCAL-FALLBACK\\n'
endef
'''
            # Override before registration, so the normal multi-eval route is used.
            marker = text.index("define Download/probe")
            override = text[text.index("define DownloadMethod/rawgit"):]
            text = text[:marker] + override + text[marker:text.index("define DownloadMethod/rawgit")]
            output = self.make(text, dry=False, success=code in (75, 76))
            self.assertEqual("SAFE-LOCAL-FALLBACK" in output.stdout, code in (75, 76))

    def test_default_mirror_only_allows_explicit_transport_exit_to_enter_rawgit(self):
        scripts = self.root / "safe-scripts"
        scripts.mkdir()
        helper = scripts / "download.pl"
        for code in (1, 65, 75, 130, 143):
            with self.subTest(code=code):
                helper.write_text(f"#!/bin/sh\nexit {code}\n", encoding="utf-8")
                helper.chmod(0o755)
                text = self.probe(url="https://example.invalid/local.git").replace("MIRROR:=\n", "MIRROR:=1\n")
                marker = text.index("define Download/probe")
                override = "define DownloadMethod/rawgit\n\tprintf 'SAFE-LOCAL-FALLBACK\\n'\nendef\n"
                output = self.make(text[:marker] + override + text[marker:], dry=False, success=code == 75)
                self.assertEqual("SAFE-LOCAL-FALLBACK" in output.stdout, code == 75)

    def test_real_make_both_fallbacks_have_cancellable_backoff_and_permanent_failures_do_not_sleep(self):
        scripts = self.root / "safe-scripts"
        scripts.mkdir()
        safe_bin = self.root / "safe-bin"
        safe_bin.mkdir()
        events = self.root / "fallback-events"
        sleeper = safe_bin / "sleep"
        sleeper.write_text(f'''#!{sys.executable}
import os,signal,sys,time
with open(os.environ['R3G_FALLBACK_EVENTS'],'a') as stream: stream.write('sleep '+sys.argv[1]+'\\n')
if os.environ['R3G_FALLBACK_SIGNAL']:
    os.kill(os.getppid(),getattr(signal,'SIG'+os.environ['R3G_FALLBACK_SIGNAL']))
time.sleep(float(sys.argv[1]))
''', encoding="utf-8")
        sleeper.chmod(0o755)
        for method in ("github", "mirror"):
            for code, signame in ((65, ""), (75, ""), (75, "INT"), (75, "TERM")):
                with self.subTest(method=method, code=code, signal=signame):
                    if events.exists():
                        events.unlink()
                    for filename in ("download.pl", "dl_github_archive.py"):
                        helper = scripts / filename
                        helper.write_text(f"#!/bin/sh\nexit {code}\n", encoding="utf-8")
                        helper.chmod(0o755)
                    source = self.probe(url="https://github.com/local/fixture" if method == "github" else "https://local.invalid/source.git")
                    if method == "mirror":
                        source = source.replace("MIRROR:=\n", "MIRROR:=1\n")
                    insertion = source.index("define Download/probe")
                    override = "define DownloadMethod/rawgit\n\tprintf 'request\\n' >> \"$$$$R3G_FALLBACK_EVENTS\"\nendef\n"
                    environment = {**os.environ, "PATH": str(safe_bin) + os.pathsep + os.environ.get("PATH", ""),
                                   "R3G_FALLBACK_EVENTS": str(events), "R3G_FALLBACK_SIGNAL": signame}
                    output = self.make(source[:insertion] + override + source[insertion:], dry=False,
                                       success=code == 75 and not signame, env=environment)
                    self.assertEqual(events.read_text().splitlines() if events.exists() else [],
                                     [] if code == 65 else ["sleep 2"] + ([] if signame else ["request"]))
                    if code == 65 or signame:
                        self.assertIn("error:", output.stderr)

    def test_rawgit_submodule_checkout_is_refused_without_clone_attempt_or_published_archive(self):
        repo = self.root / "super"
        repo.mkdir()
        self.git(repo, "init", "--quiet", "--template=")
        self.git(repo, "update-index", "--add", "--cacheinfo", "160000," + "a" * 40 + ",child")
        self.git(repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "--quiet", "--no-gpg-sign", "-m", "local gitlink without gitmodules")
        version = self.git(repo, "rev-parse", "HEAD").stdout.decode().strip()
        source = self.probe(url=str(repo), version=version, subdir="local-super", file="super.tar.xz", hash="0" * 64)
        source = source.replace("PROTO:=git", "PROTO:=r3g_verified_rawgit")
        output = self.make(source, dry=False, success=False)
        self.assertIn("error: Git submodules", output.stderr)
        self.assertNotIn("Retry scheduled", output.stderr)
        self.assertNotIn("Packing checkout...", output.stdout)
        self.assertFalse((self.dl / "super.tar.xz").exists())

    def test_smartdns_ui_is_truly_conditional_and_never_overwrites_the_main_source(self):
        top = self.root / "top"
        include = top / "include"
        include.mkdir(parents=True)
        (top / "rules.mk").write_text("version_abbrev = $(shell printf '%.8s' '$(1)')\n", encoding="utf-8")
        (include / "package.mk").write_text("", encoding="utf-8")
        rust = self.build / "feeds/packages/lang/rust"
        rust.mkdir(parents=True)
        (rust / "rust-package.mk").write_text("", encoding="utf-8")
        recipe = self.build / "feeds/packages/net/smartdns/Makefile"
        for selected in ("", "0", "n", "y", "m"):
            with self.subTest(selected=selected):
                source = self.prelude() + f'''TOPDIR:={top}
INCLUDE_DIR:={include}
CONFIG_PACKAGE_smartdns-ui:={selected}
PKG_BUILD_DIR:={self.root / 'smartdns-build'}
download:
include {recipe}
define Download/main
FILE:=$(PKG_SOURCE)
URL:=$(PKG_SOURCE_URL)
HASH:=$(PKG_HASH)
endef
$(eval $(call Download,main))
prepare:
	$(Build/Prepare)
compile:
	$(Build/Compile)
'''
                output = self.make(source, cwd=recipe.parent).stdout
                prep = self.make(source, target="prepare", cwd=recipe.parent).stdout
                compile_output = self.make(source, target="compile", cwd=recipe.parent).stdout
                self.assertIn("smartdns-47.1.tar.gz", output)
                self.assertIn("0a143ee81ccb7a31b7b7b0c29d6a6ee41a54331da75477719925592af124ec97", output)
                self.assertEqual("smartdns-webui" in output, selected in ("y", "m"))
                self.assertEqual("smartdns-webui" in prep, selected in ("y", "m"))
                self.assertEqual("npm install" in compile_output, selected in ("y", "m"))
                if selected in ("y", "m"):
                    self.assertIn('--version="a673732fd541bbd33e3677e6315cf8a9ce3bf248"', output)
                    self.assertIn("smartdns-webui-2025.10.25~a673732f.tar.zst", prep)

    def test_wireguard_first_request_preference_requires_the_complete_exact_tuple(self):
        def source(file, hash, url):
            return self.prelude() + f'''define Download/wireguard
FILE:={file}
HASH:={hash}
URL:={url}
endef
$(eval $(call Download,wireguard))
'''
        file = "wireguard-tools-1.0.20250521.tar.xz"
        hash = "b6f2628b85b1b23cc06517ec9c74f82d52c4cdbd020f3dd2f00c972a1782950e"
        url = "https://git.zx2c4.com/wireguard-tools/snapshot/"
        original = self.make(source(file, hash, url)).stdout
        self.assertIn("https://sources.cdn.openwrt.org", original)
        self.assertNotIn(url, original)
        self.assertIn(hash, original)
        for changed in (("other.tar.xz", hash, url), (file, "0" * 64, url), (file, hash, "https://example.invalid/")):
            with self.subTest(changed=changed):
                output = self.make(source(*changed)).stdout
                self.assertNotIn("https://sources.cdn.openwrt.org", output)

    def test_erofs_first_request_uses_exact_verified_codeload_entity_and_original_hash(self):
        def source(file, hash, url, url_file=""):
            return self.prelude() + f"""define Download/erofs
FILE:={file}
HASH:={hash}
URL:={url}
URL_FILE:={url_file}
endef
$(eval $(call Download,erofs))
"""
        file = "erofs-utils-1.8.10.tar.gz"
        hash = "05eb4edebe11decce6ecb34e98d2f80c8cd283c2f2967d8ba7efd58418570514"
        url = "https://git.kernel.org/pub/scm/linux/kernel/git/xiang/erofs-utils.git/snapshot/"
        codeload = "https://codeload.github.com/erofs/erofs-utils/tar.gz/refs/tags"
        scripts = self.root / "safe-scripts"
        scripts.mkdir()
        helper = scripts / "download.pl"
        helper.write_text(f"#!{sys.executable}\nimport json,sys\nprint(json.dumps(sys.argv[1:]))\n", encoding="utf-8")
        helper.chmod(0o755)
        output = self.make(source(file, hash, url), dry=False)
        arguments = json.loads(output.stdout)
        self.assertEqual(arguments, [str(self.dl), file, hash, "v1.8.10", codeload])
        self.assertEqual(arguments[-1] + "/" + arguments[-2],
                         "https://codeload.github.com/erofs/erofs-utils/tar.gz/refs/tags/v1.8.10")
        for changed in (("other.tar.gz", hash, url), (file, "0" * 64, url),
                        (file, hash, "https://example.invalid/"),
                        (file + " other.tar.gz", hash, url),
                        (file, hash + " " + hash, url),
                        (file, hash, url + " https://example.invalid/"),
                        (file, hash, url, "another-url-file")):
            with self.subTest(changed=changed):
                commands = self.make(source(*changed)).stdout
                self.assertNotIn(codeload, commands)

    def yafut_rawgit_identity(self):
        return {"url": "https://github.com/kempniu/yafut.git",
                "version": "2b45baaf1cced47af8f22dd3acbf1df2f04c7510",
                "subdir": "yafut-2024-05-13-2b45baaf",
                "file": "yafut-2024-05-13-2b45baaf.tar.xz",
                "hash": "9cc6b4c485ce16d44b67ebf79e8bee1e07aecde112da739cf33e8714ac3842e7"}

    def test_yafut_only_complete_pinned_identity_preselects_verified_native_rawgit(self):
        identity = self.yafut_rawgit_identity()
        def source(values, url_file=""):
            probe = self.probe(**values).replace("MIRROR:=\n", "MIRROR:=1\n")
            return probe.replace("PROTO:=git\n", "PROTO:=git\nURL_FILE:=" + url_file + "\n")
        commands = self.make(source(identity)).stdout
        self.assertNotIn("download.pl", commands)
        self.assertNotIn("dl_github_archive.py", commands)
        self.assertIn("--no-recurse-submodules " + identity["url"] + " " + identity["subdir"] + " &&", commands)
        self.assertIn("checkout --no-recurse-submodules " + identity["version"], commands)
        self.assertIn("xz -zc -7e > " + str(self.tmp / "dl" / identity["file"]), commands)
        self.assertIn('= "' + identity["hash"] + '" ]', commands)
        self.assertLess(commands.index("does not match"),
                        commands.index("mv " + str(self.tmp / "dl" / identity["file"])))
        state = source(identity) + """identity:
	@printf '%s\\n' '$(URL)' '$(call dl_method,$(URL),$(PROTO))' '$(r3g_yafut_direct_github)' '$(r3g_openwrt_rawgit_url)' '$(r3g_mt76_direct_github)'
"""
        output = self.make(state, target="identity", dry=False)
        self.assertEqual(output.stdout.splitlines(), [identity["url"], "r3g_verified_rawgit", identity["hash"], "", ""])
        for field in identity:
            substituted = {"url": "https://github.com/other/yafut.git", "file": "other.tar.xz"}.get(field, "changed")
            extended = identity[field] + (" other.tar.xz" if field == "file" else " another")
            for value in (substituted, extended):
                with self.subTest(field=field, value=value):
                    changed = {**identity, field: value}
                    commands = self.make(source(changed)).stdout
                    self.assertIn("download.pl", commands)
                    self.assertLess(commands.index("download.pl"), commands.index("dl_github_archive.py"))
        with self.subTest(url_file="not-empty"):
            commands = self.make(source(identity, "another-url-file")).stdout
            self.assertIn("download.pl", commands)
            self.assertIn("dl_github_archive.py", commands)
            self.assertLess(commands.index("download.pl"), commands.index("dl_github_archive.py"))


    def test_mt76_only_complete_pinned_identity_preselects_verified_native_rawgit(self):
        identity = {"url": "https://github.com/openwrt/mt76",
                    "version": "be5ce7910521492d4a2e4ce7ee3843680a46c047",
                    "subdir": "mt76-2026-09-01-be5ce791",
                    "file": "mt76-2026-09-01-be5ce791.tar.xz",
                    "hash": "dfa29368d2c1183a40f5e6b7bf7f1659bdd33c942239c4a423493cd050286259"}
        def source(values, url_file=""):
            probe = self.probe(**values).replace("MIRROR:=\n", "MIRROR:=1\n")
            return probe.replace("PROTO:=git\n", "PROTO:=git\nURL_FILE:=" + url_file + "\n")
        commands = self.make(source(identity)).stdout
        self.assertNotIn("download.pl", commands)
        self.assertNotIn("dl_github_archive.py", commands)
        self.assertIn("--no-recurse-submodules " + identity["url"] + " " + identity["subdir"] + " &&", commands)
        self.assertIn("checkout --no-recurse-submodules " + identity["version"], commands)
        self.assertIn("xz -zc -7e > " + str(self.tmp / "dl" / identity["file"]), commands)
        self.assertIn('= "' + identity["hash"] + '" ]', commands)
        self.assertLess(commands.index("does not match"),
                        commands.index("mv " + str(self.tmp / "dl" / identity["file"])))
        state = source(identity) + """identity:
	@printf '%s\\n' '$(URL)' '$(call dl_method,$(URL),$(PROTO))' '$(r3g_mt76_direct_github)' '$(r3g_openwrt_rawgit_url)'
"""
        output = self.make(state, target="identity", dry=False)
        self.assertEqual(output.stdout.splitlines(), [identity["url"], "r3g_verified_rawgit", identity["hash"], ""])
        for field in identity:
            substituted = {"url": "https://github.com/other/mt76", "file": "other.tar.xz"}.get(field, "changed")
            extended = identity[field] + (" other.tar.xz" if field == "file" else " another")
            for value in (substituted, extended):
                with self.subTest(field=field, value=value):
                    changed = {**identity, field: value}
                    commands = self.make(source(changed)).stdout
                    self.assertIn("download.pl", commands)
                    self.assertLess(commands.index("download.pl"), commands.index("dl_github_archive.py"))
        with self.subTest(url_file="not-empty"):
            commands = self.make(source(identity, "another-url-file")).stdout
            self.assertIn("download.pl", commands)
            self.assertIn("dl_github_archive.py", commands)
            self.assertLess(commands.index("download.pl"), commands.index("dl_github_archive.py"))


    def test_mt76_explicit_helper_still_refuses_permanent_errors_without_mirror_or_rawgit(self):
        scripts = self.root / "safe-scripts"
        scripts.mkdir()
        mirror = scripts / "download.pl"
        mirror.write_text("#!/bin/sh\nprintf 'UNEXPECTED-MIRROR\\n'\nexit 0\n", encoding="utf-8")
        mirror.chmod(0o755)
        helper = scripts / "dl_github_archive.py"
        source = self.probe(url="https://github.com/openwrt/mt76",
                            version="be5ce7910521492d4a2e4ce7ee3843680a46c047",
                            subdir="mt76-2026-09-01-be5ce791", file="mt76-2026-09-01-be5ce791.tar.xz",
                            hash="dfa29368d2c1183a40f5e6b7bf7f1659bdd33c942239c4a423493cd050286259")
        source = source.replace("MIRROR:=\n", "MIRROR:=1\n")
        source = source.replace("PROTO:=git\n", "PROTO:=github_archive\n")
        insertion = source.index("define Download/probe")
        rawgit = "define DownloadMethod/rawgit\n\tprintf 'UNEXPECTED-RAWGIT\\n'\nendef\n"
        source = source[:insertion] + rawgit + source[insertion:]
        for code in (0, 65):
            with self.subTest(code=code):
                helper.write_text(f"#!/bin/sh\nprintf 'EXACT-GITHUB-REQUEST\\n'\nexit {code}\n", encoding="utf-8")
                helper.chmod(0o755)
                output = self.make(source, dry=False, success=code == 0)
                self.assertEqual(output.stdout.splitlines(), ["EXACT-GITHUB-REQUEST"])
                self.assertNotIn("UNEXPECTED-MIRROR", output.stdout)
                self.assertNotIn("UNEXPECTED-RAWGIT", output.stdout)
                if code == 65:
                    self.assertIn("Permanent GitHub method failure (exit 65); NOT retrying.", output.stderr)

    def test_fortify_default_format_uses_original_zst_hash_only_for_complete_pinned_identity(self):
        identity = {"PKG_NAME": "fortify-headers", "PKG_VERSION": "1.1", "PKG_SOURCE_PROTO": "git",
                    "PKG_SOURCE_URL": "https://github.com/jvoisin/fortify-headers.git",
                    "PKG_SOURCE_VERSION": "e3fee64643279c144efd3d6856ed4e818c0d5ca2",
                    "PKG_SOURCE_SUBDIR": "fortify-headers-1.1",
                    "PKG_MIRROR_HASH": "f2ce18b031aecbf43d18142941ece7c90691a8b4e96fbb1d5af94f24e5572dad"}
        def source(values):
            settings = "".join(name + ":=" + value + "\n" for name, value in values.items())
            return settings + self.prelude() + "$(eval $(call Download,default))\n"
        hash = identity["PKG_MIRROR_HASH"]
        file = "fortify-headers-1.1.tar.zst"
        commands = self.make(source(identity)).stdout
        self.assertIn('"' + str(self.dl) + '" "' + file + '" "' + hash + '" ""', commands)
        self.assertIn("dl_github_archive.py", commands)
        self.assertNotIn("fortify-headers-1.1.tar.xz", commands)
        automatic_subdir = dict(identity)
        del automatic_subdir["PKG_SOURCE_SUBDIR"]
        self.assertIn(file, self.make(source(automatic_subdir)).stdout)
        for field in identity:
            value = {"PKG_SOURCE_PROTO": "github_archive",
                     "PKG_SOURCE_URL": "https://github.com/other/fortify-headers.git"}.get(field, "changed")
            with self.subTest(field=field):
                changed = {**identity, field: value}
                commands = self.make(source(changed)).stdout
                self.assertIn(changed["PKG_SOURCE_SUBDIR"] + ".tar.xz", commands)
                self.assertNotIn(".tar.zst", commands)
        explicit = {**identity, "PKG_SOURCE": "explicit-source.tar.xz"}
        self.assertIn("explicit-source.tar.xz", self.make(source(explicit)).stdout)
        self.assertNotIn(".tar.zst", self.make(source(explicit)).stdout)
        scripts = self.root / "safe-scripts"
        scripts.mkdir()
        mirror = scripts / "download.pl"
        mirror.write_text(f"#!{sys.executable}\nimport json,sys\nprint(json.dumps(sys.argv[1:]))\n", encoding="utf-8")
        mirror.chmod(0o755)
        helper = scripts / "dl_github_archive.py"
        helper.write_text("#!/bin/sh\nprintf 'UNEXPECTED-GITHUB\\n' >&2\nexit 65\n", encoding="utf-8")
        helper.chmod(0o755)
        for code in (0, 65):
            with self.subTest(code=code):
                mirror.write_text(f"#!{sys.executable}\nimport json,sys\nprint(json.dumps(sys.argv[1:]))\nraise SystemExit({code})\n", encoding="utf-8")
                output = self.make(source(identity), dry=False, success=code == 0)
                self.assertEqual(json.loads(output.stdout), [str(self.dl), file, hash, ""])
                self.assertNotIn("UNEXPECTED-GITHUB", output.stderr)
                self.assertNotIn("Packing checkout...", output.stdout)
                if code == 65:
                    self.assertIn("Permanent mirror download failure (exit 65); NOT retrying.", output.stderr)

    def test_fakeroot_only_exact_identity_preselects_verified_cdn_with_original_hash(self):
        def source(file, hash, url, url_file=""):
            return self.prelude() + f"""define Download/fakeroot
FILE:={file}
HASH:={hash}
URL:={url}
URL_FILE:={url_file}
endef
$(eval $(call Download,fakeroot))
"""
        file = "fakeroot_1.36.orig.tar.gz"
        hash = "7fe3cf3daf95ee93b47e568e85f4d341a1f9ae91766b4f9a9cdc29737dea4988"
        url = "@DEBIAN/pool/main/f/fakeroot"
        cdn = "https://sources.cdn.openwrt.org"
        scripts = self.root / "safe-scripts"
        scripts.mkdir()
        helper = scripts / "download.pl"
        for code in (0, 65):
            with self.subTest(code=code):
                helper.write_text(f"#!{sys.executable}\nimport json,sys\nprint(json.dumps(sys.argv[1:]))\nraise SystemExit({code})\n", encoding="utf-8")
                helper.chmod(0o755)
                output = self.make(source(file, hash, url), dry=False, success=code == 0)
                self.assertEqual(len(output.stdout.splitlines()), 1)
                arguments = json.loads(output.stdout)
                self.assertEqual(arguments, [str(self.dl), file, hash, "", cdn])
                self.assertEqual(arguments[-1] + "/" + arguments[1],
                                 "https://sources.cdn.openwrt.org/fakeroot_1.36.orig.tar.gz")
                self.assertNotIn(url, output.stdout)
                self.assertNotIn("Packing checkout...", output.stdout)
        for changed in (("other.orig.tar.gz", hash, url), (file, "0" * 64, url),
                        (file, hash, "@DEBIAN/pool/main/f/another"),
                        (file + " other.tar.gz", hash, url),
                        (file, hash + " " + hash, url),
                        (file, hash, url + " https://example.invalid/"),
                        (file, hash, url, "another-url-file")):
            with self.subTest(changed=changed):
                commands = self.make(source(*changed)).stdout
                self.assertNotIn(cdn, commands)

    def openwrt_rawgit_identities(self):
        return (
            ({"url": "https://git.openwrt.org/project/libnl-tiny.git",
              "version": "40493a655d8caa2ccf5206dde1e733abe2920432",
              "subdir": "libnl-tiny-2025-12-02-40493a65",
              "file": "libnl-tiny-2025-12-02-40493a65.tar.xz",
              "hash": "bc237573e0d0ddf32af19445df1734774d330610167b041e034db642a6c84ff1"},
             "https://github.com/openwrt/libnl-tiny.git"),
            ({"url": "https://git.openwrt.org/project/libubox.git",
              "version": "e7608b69283d919d031d13cc8e21692503f5dbea",
              "subdir": "libubox-2026-07-21-e7608b69",
              "file": "libubox-2026-07-21-e7608b69.tar.xz",
              "hash": "a9863bb68b0dc011bfdbd70b7c294a40d4cc693677ecb90feca04215e44c76b1"},
             "https://github.com/openwrt/libubox.git"),
            ({"url": "https://git.openwrt.org/project/firmware-utils.git",
              "version": "a1d9589f1ea1b96529ac10fef5d164ff3aa03dc7",
              "subdir": "firmware-utils-2026-09-30-a1d9589f",
              "file": "firmware-utils-2026-09-30-a1d9589f.tar.xz",
              "hash": "4505add3953407dea2be34b541b2b4734fecf25174ca6242dba9e75726dc9fe1"},
             "https://github.com/openwrt/firmware-utils.git"),
            ({"url": "https://git.openwrt.org/project/udebug.git",
              "version": "75843a1bfcc99019fdb9bda8cafd28dc821c2be0",
              "subdir": "udebug-2026-07-08-75843a1b",
              "file": "udebug-2026-07-08-75843a1b.tar.xz",
              "hash": "62c6a16af9bcae87b1da402ed18d066cb90b0cf3bc0e682c0f1178100a0f11d1"},
             "https://github.com/openwrt/udebug.git"),
            ({"url": "https://git.openwrt.org/project/firewall4.git",
              "version": "18fc0ead19faf06b8ce7ec5be84957278e942dfa",
              "subdir": "firewall4-2024-12-18-18fc0ead",
              "file": "firewall4-2024-12-18-18fc0ead.tar.xz",
              "hash": "790c846317645e2325ca41c9e1d8bec6f1a4af2959cd33ac710de30b2b86f8cd"},
             "https://git.openwrt.org/project/firewall4.git"),
            ({"url": "https://git.openwrt.org/project/netifd.git",
              "version": "7901e66c5f273bceee8981bc8a0c8b0e60945f60",
              "subdir": "netifd-2025-05-23-7901e66c",
              "file": "netifd-2025-05-23-7901e66c.tar.xz",
              "hash": "82c9ffdc91822b10f08b1facb0f50192af0095362a8185002fe14be1163a5671"},
             "https://github.com/openwrt/netifd.git"),
        )

    def openwrt_rawgit_probe(self, identity, url_file=""):
        source = self.probe(**identity).replace("MIRROR:=\n", "MIRROR:=1\n")
        return source.replace("PROTO:=git\n", "PROTO:=git\nURL_FILE:=" + url_file + "\n")

    def test_openwrt_only_complete_pinned_identities_preselect_official_native_git_clones(self):
        # Failure-only command boundaries keep the malformed-FILE parse probe
        # offline and prove no mirror/helper/clone is executed before rejection.
        attempts = self.root / "invalid-pack-attempts"
        scripts = self.root / "safe-scripts"
        scripts.mkdir()
        safe_bin = self.root / "safe-bin"
        safe_bin.mkdir()
        blocker = f"#!{sys.executable}\nfrom pathlib import Path\nPath({str(attempts)!r}).write_text('UNEXPECTED-COMMAND\\n', encoding='utf-8')\nraise SystemExit(99)\n"
        for command in (scripts / "download.pl", scripts / "dl_github_archive.py", safe_bin / "git"):
            command.write_text(blocker, encoding="utf-8")
            command.chmod(0o755)
        blocked_environment = {**os.environ, "PATH": str(safe_bin) + os.pathsep + os.environ.get("PATH", "")}
        for identity, clone_url in self.openwrt_rawgit_identities():
            with self.subTest(file=identity["file"]):
                source = self.openwrt_rawgit_probe(identity)
                commands = self.make(source).stdout
                self.assertNotIn("download.pl", commands)
                self.assertNotIn("dl_github_archive.py", commands)
                self.assertNotIn("https://github.com/openwrt/firewall4.git" if identity["url"] == "https://git.openwrt.org/project/firewall4.git" else identity["url"], commands)
                self.assertIn("--no-recurse-submodules " + clone_url + " " + identity["subdir"] + " &&", commands)
                self.assertIn("checkout --no-recurse-submodules " + identity["version"], commands)
                self.assertIn("xz -zc -7e > " + str(self.tmp / "dl" / identity["file"]), commands)
                self.assertIn('= "' + identity["hash"] + '" ]', commands)
                self.assertLess(commands.index("does not match"),
                                commands.index("mv " + str(self.tmp / "dl" / identity["file"])))
                # Selection changes only the clone argument, not the recipe URL
                # or the native git method chosen from that unchanged URL.
                state = source + """identity:
	@printf '%s\\n' '$(URL)' '$(call dl_method,$(URL),$(PROTO))' '$(r3g_openwrt_rawgit_url)'
"""
                output = self.make(state, target="identity", dry=False)
                self.assertEqual(output.stdout.splitlines(), [identity["url"], "git", clone_url])
            for field in identity:
                substituted = {"url": "https://git.openwrt.org/project/another.git",
                               "version": "0" * 40, "subdir": "another-source",
                               "file": "another-source.tar.xz", "hash": "0" * 64}[field]
                extended = identity[field] + (" https://example.invalid/another.git" if field == "url" else " another")
                for value in (substituted, extended):
                    with self.subTest(file=identity["file"], field=field, value=value):
                        changed = {**identity, field: value}
                        if field == "file" and value == extended:
                            # Do not register Download or expand a pack method:
                            # inspect the actual Make selectors with all fields intact.
                            state = self.prelude() + "".join(
                                name + ":=" + current + "\n" for name, current in (
                                    ("URL", changed["url"]), ("VERSION", changed["version"]),
                                    ("SUBDIR", changed["subdir"]), ("FILE", changed["file"]),
                                    ("MIRROR_HASH", changed["hash"]), ("PROTO", "git"), ("URL_FILE", "")))
                            state += """identity:
	@printf '%s\\n' '$(URL)' '$(VERSION)' '$(SUBDIR)' '$(FILE)' '$(MIRROR_HASH)' '$(call dl_method,$(URL),$(PROTO))' '$(r3g_openwrt_rawgit_url)' '$(r3g_mt76_direct_github)'
"""
                            output = self.make(state, target="identity", dry=False, env=blocked_environment)
                            self.assertEqual(output.stdout.splitlines(), [changed["url"], changed["version"],
                                             changed["subdir"], changed["file"], changed["hash"], "git", "", ""])
                            # The same unmodified invalid filename must still be
                            # rejected by native pack selection, not accepted by
                            # relaxing the generic make success assertion.
                            output = self.make(self.openwrt_rawgit_probe(changed), dry=False,
                                               success=False, env=blocked_environment)
                            self.assertEqual(output.returncode, 2, output.stdout + output.stderr)
                            self.assertIn("ERROR: Unknown pack format for file " + str(self.tmp / "dl" / changed["file"]),
                                          output.stderr)
                            for command in ("download.pl", "dl_github_archive.py",
                                            "git -c submodule.recurse=false clone", clone_url):
                                self.assertNotIn(command, output.stdout + output.stderr)
                            self.assertFalse(attempts.exists())
                            self.assertFalse((self.tmp / "dl").exists())
                        else:
                            commands = self.make(self.openwrt_rawgit_probe(changed)).stdout
                            self.assertIn("download.pl", commands)
                            self.assertNotIn("https://github.com/openwrt/firewall4.git" if identity["url"] == "https://git.openwrt.org/project/firewall4.git" else clone_url, commands)
                            self.assertNotIn("dl_github_archive.py", commands)
                            self.assertIn("--no-recurse-submodules " + changed["url"] + " " + changed["subdir"], commands)
                            self.assertLess(commands.index("download.pl"), commands.index("Checking out files from the git repository..."))
            with self.subTest(file=identity["file"], url_file="not-empty"):
                commands = self.make(self.openwrt_rawgit_probe(identity, "another-url-file")).stdout
                self.assertIn("download.pl", commands)
                self.assertNotIn("https://github.com/openwrt/firewall4.git" if identity["url"] == "https://git.openwrt.org/project/firewall4.git" else clone_url, commands)
                self.assertNotIn("dl_github_archive.py", commands)

    def test_openwrt_exact_native_git_clone_errors_cannot_retry_or_enter_archive_helpers(self):
        scripts = self.root / "safe-scripts"
        scripts.mkdir()
        for name in ("download.pl", "dl_github_archive.py"):
            helper = scripts / name
            helper.write_text("#!/bin/sh\nprintf 'UNEXPECTED-HELPER\\n' >&2\nexit 0\n", encoding="utf-8")
            helper.chmod(0o755)
        safe_bin = self.root / "safe-bin"
        safe_bin.mkdir()
        git = safe_bin / "git"
        git.write_text(f'''#!{sys.executable}
import json,os,sys
with open(os.environ['R3G_RAWGIT_REQUESTS'],'a') as stream:
    stream.write(json.dumps(sys.argv[1:])+'\\n')
raise SystemExit(int(os.environ['R3G_RAWGIT_CODE']))
''', encoding="utf-8")
        git.chmod(0o755)
        requests = self.root / "rawgit-requests.jsonl"
        native_identities = (*self.openwrt_rawgit_identities(),
                             ({"url": "https://github.com/openwrt/mt76",
                               "version": "be5ce7910521492d4a2e4ce7ee3843680a46c047",
                               "subdir": "mt76-2026-09-01-be5ce791",
                               "file": "mt76-2026-09-01-be5ce791.tar.xz",
                               "hash": "dfa29368d2c1183a40f5e6b7bf7f1659bdd33c942239c4a423493cd050286259"},
                              "https://github.com/openwrt/mt76"),
                             (self.yafut_rawgit_identity(), "https://github.com/kempniu/yafut.git"))
        for identity, clone_url in native_identities:
            for code in (65, 128, 143):
                with self.subTest(file=identity["file"], code=code):
                    if requests.exists():
                        requests.unlink()
                    environment = {**os.environ, "PATH": str(safe_bin) + os.pathsep + os.environ.get("PATH", ""),
                                   "R3G_RAWGIT_REQUESTS": str(requests), "R3G_RAWGIT_CODE": str(code)}
                    output = self.make(self.openwrt_rawgit_probe(identity), dry=False, success=False, env=environment)
                    calls = [json.loads(line) for line in requests.read_text().splitlines()]
                    self.assertEqual(calls, [["-c", "submodule.recurse=false", "clone", "--no-recurse-submodules",
                                              clone_url, identity["subdir"]]])
                    self.assertNotIn("UNEXPECTED-HELPER", output.stdout + output.stderr)
                    self.assertNotIn("Packing checkout...", output.stdout)
                    self.assertIn("Cannot build or publish verified git checkout archive " + identity["file"] +
                                  " (exit " + str(code) + "); NOT retrying.", output.stderr)
                    self.assertFalse((self.dl / identity["file"]).exists())

    def test_openwrt_exact_identity_preserves_bad_cache_without_any_clone_or_mirror(self):
        for identity, clone_url in (*self.openwrt_rawgit_identities(),
                                    (self.yafut_rawgit_identity(), "https://github.com/kempniu/yafut.git")):
            with self.subTest(file=identity["file"]):
                cache = self.dl / identity["file"]
                cache.write_bytes(b"existing corrupt pinned archive")
                output = self.make(self.openwrt_rawgit_probe(identity), success=False)
                self.assertIn("Hash of cached file " + identity["file"] + " does not match " + identity["hash"], output.stderr)
                self.assertEqual(cache.read_bytes(), b"existing corrupt pinned archive")
                self.assertNotIn("git -c submodule.recurse=false clone", output.stdout)
                self.assertNotIn("download.pl", output.stdout)
                self.assertNotIn(clone_url, output.stdout)


    def test_wrong_cache_stops_before_retrieval_and_is_not_deleted(self):
        cache = self.dl / "libbpf-1.7.0.tar.xz"
        cache.write_bytes(b"existing corrupt cache")
        output = self.make(self.probe(), success=False)
        self.assertIn("Hash", output.stderr)
        self.assertEqual(cache.read_bytes(), b"existing corrupt cache")
        self.assertNotIn("git clone", output.stdout)

    def test_existing_md5_sha256_cache_use_original_algorithm_and_missing_mkhash_is_not_success(self):
        body = b"trusted existing local archive\n"
        for algorithm in ("md5", "sha256"):
            for available in (True, False):
                with self.subTest(algorithm=algorithm, available=available):
                    cache = self.dl / "cache.tar.xz"
                    cache.write_bytes(body)
                    source = self.prelude() + f'''define Download/cache
FILE:=cache.tar.xz
URL:=https://never-request.invalid
HASH:={hashlib.new(algorithm, body).hexdigest()}
endef
$(eval $(call Download,cache))
'''
                    if not available:
                        source = source.replace('MKHASH:="' + sys.executable + '" "' + str(self.mkhash) + '"',
                                                'MKHASH:=r3g-missing-mkhash-no-substitute')
                    output = self.make(source, success=available)
                    self.assertNotIn("download.pl", output.stdout)
                    self.assertEqual(cache.read_bytes(), body)

    def firewall4_stream_identity(self):
        return next(identity for identity, _url in self.openwrt_rawgit_identities()
                    if identity['url'] == 'https://git.openwrt.org/project/firewall4.git')

    def test_firewall4_stream_selection_requires_exact_identity_and_preserves_other_packers(self):
        identity = self.firewall4_stream_identity()
        commands = self.make(self.openwrt_rawgit_probe(identity)).stdout
        self.assertIn('mkfifo -m 600', commands)
        self.assertIn('exec 3<>', commands)
        self.assertIn('wait "$r3g_tar_pid"', commands)
        self.assertIn('wait "$r3g_xz_pid"', commands)
        self.assertNotIn('> "' + str(self.tmp / 'dl' / (identity['file'] + '.tar')) + '"', commands)
        self.assertIn('xz -zc -7e > ' + str(self.tmp / 'dl' / identity['file']), commands)
        for field in identity:
            for value in ('changed.tar.xz' if field == 'file' else 'changed', identity[field] + ' another'):
                with self.subTest(field=field, value=value):
                    changed = {**identity, field: value}
                    # Legitimate suffix keeps malformed-FILE parser rejection
                    # separate, as in the unchanged online05 identity tests.
                    if field == 'file' and ' ' in value:
                        changed[field] = identity[field] + ' another.tar.xz'
                    output = self.make(self.openwrt_rawgit_probe(changed)).stdout
                    self.assertNotIn('mkfifo -m 600', output)
        self.assertNotIn('mkfifo -m 600', self.make(self.openwrt_rawgit_probe(identity, 'not-empty')).stdout)
        for other, _url in self.openwrt_rawgit_identities():
            if other == identity:
                continue
            with self.subTest(other=other['file']):
                output = self.make(self.openwrt_rawgit_probe(other)).stdout
                self.assertNotIn('mkfifo -m 600', output)
                self.assertIn('> "' + str(self.tmp / 'dl' / (other['file'] + '.tar')) + '" &&', output)

    def firewall4_stream_boundary(self):
        # Command-boundary fixtures only: no real source clone, tar or xz, no
        # successful original archive/hash is manufactured by these fixtures.
        safe_bin = self.root / 'safe-fw4-bin'
        safe_bin.mkdir()
        events = self.root / 'fw4-events.jsonl'
        git = safe_bin / 'git'
        git.write_text(f'''#!{sys.executable}
import json,os,sys
from pathlib import Path
args = sys.argv[1:]
with open(os.environ['R3G_FW4_EVENTS'], 'a') as stream:
    stream.write(json.dumps({{'stage':'git','args':args}}) + '\\n')
if args[:2] == ['-c', 'submodule.recurse=false']:
    args = args[2:]
if args[0] == 'clone':
    path = Path(args[-1])
    path.mkdir()
    (path / '.git').mkdir()
elif args[0] == 'checkout':
    pass
elif args == ['ls-files', '--stage']:
    print('100644 ' + 'a' * 40 + ' 0\\tpayload')
elif args == ['log', '-1', '--format=@%ct']:
    print('@1734512400')
else:
    raise SystemExit(99)
''', encoding='utf-8')
        git.chmod(0o755)
        stage = safe_bin / 'pack-stage'
        stage.write_text(f'''#!{sys.executable}
import json,os,signal,stat,sys
kind = sys.argv[1]
case = os.environ['R3G_FW4_CASE']
with open(os.environ['R3G_FW4_EVENTS'], 'a') as stream:
    stream.write(json.dumps({{'stage':kind,'args':sys.argv[2:],'pid':os.getpid(),'parent':os.getppid(),
                            'fifo':stat.S_ISFIFO(os.fstat(1 if kind == 'tar' else 0).st_mode)}}) + '\\n')
if case == kind + '-hold':
    print('FW4-STAGE-WAITING', file=sys.stderr, flush=True)
    signal.pause()
if case == kind + '-signal':
    os.kill(os.getpid(), signal.SIGTERM)
    raise SystemExit(99)
if case == kind + '-error':
    raise SystemExit(7)
if kind == 'tar':
    sys.stdout.buffer.write(b'isolated non-archive payload')
else:
    sys.stdout.buffer.write(sys.stdin.buffer.read())
''', encoding='utf-8')
        stage.chmod(0o755)
        identity = self.firewall4_stream_identity()
        source = self.openwrt_rawgit_probe(identity)
        insertion = source.index('define Download/probe')
        overrides = f'TAR:="{sys.executable}" "{stage}" tar\ndl_pack/xz="{sys.executable}" "{stage}" compressor > $(1)\n'
        source = source[:insertion] + overrides + source[insertion:]
        environment = {**os.environ, 'PATH': str(safe_bin) + os.pathsep + os.environ.get('PATH', ''),
                       'R3G_FW4_EVENTS': str(events)}
        return source, environment, events, identity

    def test_firewall4_stream_stage_failures_signals_and_bad_hash_never_publish_or_retry(self):
        source, environment, events, identity = self.firewall4_stream_boundary()
        for case in ('tar-error', 'compressor-error', 'tar-signal', 'compressor-signal', 'bad-hash'):
            with self.subTest(case=case):
                if events.exists():
                    events.unlink()
                output = self.make(source, dry=False, success=False,
                                   env={**environment, 'R3G_FW4_CASE': case})
                records = [json.loads(line) for line in events.read_text().splitlines()]
                self.assertEqual(sum(row['stage'] == 'git' and 'clone' in row['args'] for row in records), 1)
                pack = [row for row in records if row['stage'] != 'git']
                # A failed producer may cause prompt cancellation before the
                # consumer fixture executes; that is a valid fail-closed race.
                stages = {row['stage'] for row in pack}
                self.assertIn('tar', stages)
                self.assertTrue(stages <= {'tar', 'compressor'}, records)
                if not case.startswith('tar-'):
                    self.assertIn('compressor', stages)
                self.assertTrue(all(row['fifo'] for row in pack), records)
                tar = next(row for row in pack if row['stage'] == 'tar')
                self.assertEqual(tar['args'], ['--numeric-owner', '--owner=0', '--group=0', '--mode=a-s',
                                              '--sort=name', '--mtime=@1734512400', '-c', identity['subdir']])
                self.assertFalse((self.dl / identity['file']).exists())
                self.assertEqual(list((self.tmp / 'dl').glob('.r3g-fw4-stream-*')), [])
                self.assertNotIn('Retry scheduled', output.stdout + output.stderr)
                self.assertNotIn('download.pl', output.stdout)
                self.assertNotIn('dl_github_archive.py', output.stdout)
                if case == 'bad-hash':
                    actual = hashlib.sha256(b'isolated non-archive payload').hexdigest()
                    self.assertIn('does not match ' + identity['hash'] + ' (got ' + actual + ')', output.stderr)
                else:
                    self.assertIn('Pinned firewall4 stream pack failed', output.stderr)

        for missing in ('tar', 'compressor'):
            with self.subTest(missing=missing):
                if events.exists():
                    events.unlink()
                missing_source = source.replace('"' + str(self.root / 'safe-fw4-bin/pack-stage') + '" ' + missing,
                                                '"' + str(self.root / 'absent-packer') + '" ' + missing)
                self.assertNotEqual(missing_source, source)
                output = self.make(missing_source, dry=False, success=False,
                                   env={**environment, 'R3G_FW4_CASE': 'bad-hash'})
                self.assertIn('Pinned firewall4 stream pack failed', output.stderr)
                self.assertFalse((self.dl / identity['file']).exists())
                self.assertEqual(list((self.tmp / 'dl').glob('.r3g-fw4-stream-*')), [])
                rows = [json.loads(line) for line in events.read_text().splitlines()]
                self.assertEqual(sum(row['stage'] == 'git' and 'clone' in row['args'] for row in rows), 1)

    def test_firewall4_stream_cancellation_reaps_both_children_and_private_fifo(self):
        import selectors
        source, environment, events, identity = self.firewall4_stream_boundary()
        for case in ('tar-hold', 'compressor-hold'):
            for signame in ('INT', 'TERM'):
                with self.subTest(case=case, signame=signame):
                    if events.exists():
                        events.unlink()
                    self.makefile.write_text(source, encoding='utf-8')
                    process = subprocess.Popen([GNU_MAKE, '--no-print-directory', '--no-builtin-rules', '-s',
                                                '-f', str(self.makefile), 'download'], cwd=self.root,
                                               env={**environment, 'R3G_FW4_CASE': case},
                                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
                    prefix = b''
                    try:
                        with selectors.DefaultSelector() as selector:
                            selector.register(process.stderr, selectors.EVENT_READ)
                            while b'FW4-STAGE-WAITING' not in prefix:
                                self.assertTrue(selector.select(timeout=5), prefix)
                                chunk = os.read(process.stderr.fileno(), 4096)
                                self.assertTrue(chunk, prefix)
                                prefix += chunk
                        rows = [json.loads(line) for line in events.read_text().splitlines()]
                        holder = next(row for row in rows if row['stage'] + '-hold' == case)
                        os.kill(holder['parent'], getattr(signal, 'SIG' + signame))
                        stdout, stderr = process.communicate(timeout=10)
                    finally:
                        if process.poll() is None:
                            os.killpg(process.pid, signal.SIGKILL)
                            process.communicate(timeout=10)
                    self.assertNotEqual(process.returncode, 0, prefix + stderr)
                    self.assertFalse((self.dl / identity['file']).exists())
                    self.assertEqual(list((self.tmp / 'dl').glob('.r3g-fw4-stream-*')), [])
                    rows = [json.loads(line) for line in events.read_text().splitlines()]
                    self.assertEqual(sum(row['stage'] == 'git' and 'clone' in row['args'] for row in rows), 1)
                    for child in (row for row in rows if row['stage'] != 'git'):
                        with self.assertRaises(ProcessLookupError):
                            os.kill(child['pid'], 0)


    def test_yafut_submodule_support_is_private_exact_and_preserves_generic_rawgit(self):
        text = (self.build / "include/download.mk").read_text(encoding="utf-8")
        generic = text.split("define DownloadMethod/rawgit\n", 1)[1].split("\nendef", 1)[0]
        self.assertEqual(hashlib.sha256(generic.encode()).hexdigest(), "b408cca780bd51b172a66d593ae0c9ccb6782ddd07478b75939877f3abff3c3f")
        special = text.split("define r3g_yafut_rawgit\n", 1)[1].split("\nendef", 1)[0]
        wrapper = text.split("define DownloadMethod/r3g_verified_rawgit\n", 1)[1].split("\nendef", 1)[0]
        self.assertEqual(wrapper.strip(), "$(if $(r3g_yafut_direct_github),$(call r3g_yafut_rawgit),$(call DownloadMethod/rawgit))")
        self.assertNotIn("define DownloadMethod/r3g_yafut", text)
        for forbidden in ("submodule update", "--recursive", "--remote", "--branch", "--insecure", "sslVerify=false"):
            self.assertNotIn(forbidden, special)
        for required in ("GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_PARAMETERS",
                         "core.hooksPath", "GIT_CONFIG_VALUE_0=/dev/null", "protocol.allow", "GIT_CONFIG_VALUE_1=never",
                         "protocol.https.allow", "http.sslVerify", "GIT_CONFIG_VALUE_3=true", "init.templateDir",
                         "git config --no-includes --file .gitmodules --list", "git submodule absorbgitdirs -- lib/yaffs2",
                         "gitdir: ../../.git/modules/yaffs2", "--numeric-owner --owner=0 --group=0 --mode=a-s --sort=name"):
            self.assertIn(required, special)
        self.assertEqual(special.count("git ls-files --stage"), 2)
        self.assertLess(special.index("Nested yafut gitlinks"), special.index("submodule absorbgitdirs"))
        self.assertLess(special.index("submodule absorbgitdirs"), special.index('echo "Packing checkout..."'))
        self.assertLess(special.index('$(MKHASH) sha256'), special.index("mv $(TMP_DIR)/dl/$(FILE)"))
        self.assertIn("rm -rf $(SUBDIR)/.git &&", special)
        self.assertNotIn("--exclude", special)
        self.assertNotIn("git archive", special)

    def test_yafut_submodule_commands_never_select_for_partial_or_extended_identity(self):
        identity = self.yafut_rawgit_identity()
        child = "https://github.com/kempniu/yaffs2.git"
        commands = self.make(self.openwrt_rawgit_probe(identity)).stdout
        self.assertIn("clone --no-checkout --no-recurse-submodules " + child + " lib/yaffs2", commands)
        self.assertIn("checkout --no-recurse-submodules 03dc2925ee6468fb6ed2c0cad4f3184ed7d3cc46", commands)
        self.assertIn("git submodule absorbgitdirs -- lib/yaffs2", commands)
        self.assertNotIn("submodule update", commands)
        for field in identity:
            substituted = {"url": "https://github.com/other/yafut.git", "file": "another.tar.xz"}.get(field, "changed")
            extended = identity[field] + (" another.tar.xz" if field == "file" else " another")
            for value in (substituted, extended):
                with self.subTest(field=field, value=value):
                    changed = {**identity, field: value}
                    commands = self.make(self.openwrt_rawgit_probe(changed)).stdout
                    self.assertNotIn(child, commands)
                    self.assertNotIn("absorbgitdirs", commands)
                    self.assertNotIn("core.hooksPath", commands)
        commands = self.make(self.openwrt_rawgit_probe(identity, "another-url-file")).stdout
        self.assertNotIn(child, commands)
        self.assertNotIn("absorbgitdirs", commands)

    def yafut_failure_boundary(self):
        safe_bin = self.root / "safe-yafut-bin"
        safe_bin.mkdir()
        git = safe_bin / "git"
        git.write_text("#!" + sys.executable + "\n" + r'''import json,os,signal,sys
from pathlib import Path
args = sys.argv[1:]
case = os.environ['R3G_YAFUT_CASE']
code = int(os.environ['R3G_YAFUT_CODE'])
parent = '2b45baaf1cced47af8f22dd3acbf1df2f04c7510'
child = '03dc2925ee6468fb6ed2c0cad4f3184ed7d3cc46'
with open(os.environ['R3G_YAFUT_REQUESTS'], 'a') as stream:
    stream.write(json.dumps({'args': args, 'cwd': str(Path.cwd()),
                            'git_config': {key: value for key, value in os.environ.items()
                                           if key.startswith('GIT_CONFIG') or key == 'GIT_TERMINAL_PROMPT'}}) + '\n')
if args[:2] == ['-c', 'submodule.recurse=false']:
    args = args[2:]
inside_child = Path.cwd().name == 'yaffs2'
def fail(phase):
    if case == phase:
        raise SystemExit(code)
if args[0] == 'clone':
    is_child = 'https://github.com/kempniu/yaffs2.git' in args
    fail('child-clone' if is_child else 'super-clone')
    if case == 'child-signal' and is_child:
        os.kill(os.getpid(), signal.SIGTERM)
    target = Path(args[-1])
    target.mkdir(parents=True, exist_ok=True)
    (target / '.git').mkdir()
    if not is_child:
        (target / 'lib').mkdir()
        if case == 'modules-symlink':
            (target / '.gitmodules').symlink_to(target / 'missing-untrusted-config')
        else:
            (target / '.gitmodules').write_text('# isolated failure boundary, not an upstream fixture\n')
elif args[:1] == ['checkout']:
    fail('child-checkout' if inside_child else 'super-checkout')
elif args == ['rev-parse', '--verify', 'HEAD']:
    print('0' * 40 if case == ('child-head' if inside_child else 'super-head') else (child if inside_child else parent))
elif args == ['ls-files', '--stage']:
    fail('child-index-error' if inside_child else 'super-index-error')
    print('100644 ' + 'a' * 40 + ' 0\tordinary')
    if inside_child:
        if case == 'nested-gitlink':
            print('160000 ' + 'b' * 40 + ' 0\tnested')
    else:
        if case != 'missing-gitlink':
            print('160000 ' + ('0' * 40 if case == 'wrong-gitlink-oid' else child) +
                  (' 1\t' if case == 'unmerged-gitlink' else ' 0\t') +
                  ('lib/other' if case == 'wrong-gitlink-path' else 'lib/yaffs2'))
        if case == 'extra-gitlink':
            print('160000 ' + 'c' * 40 + ' 0\textra')
elif args == ['config', '--no-includes', '--file', '.gitmodules', '--list']:
    fail('modules-read-error')
    print('submodule.yaffs2.path=' + ('../elsewhere' if case == 'modules-path' else 'lib/yaffs2'))
    url = 'https://github.com/kempniu/yaffs2.git'
    if case == 'modules-url':
        url = 'https://example.invalid/another.git'
    if case == 'modules-http':
        url = url.replace('https://', 'http://')
    print('submodule.yaffs2.url=' + url)
    print('submodule.yaffs2.branch=' + ('another' if case == 'modules-branch' else 'pending-upstream-patches-main'))
    if case == 'modules-duplicate':
        print('submodule.yaffs2.url=' + url)
    if case == 'modules-include':
        print('include.path=/never-read-untrusted')
    if case == 'modules-update':
        print('submodule.yaffs2.update=!untrusted-command')
elif args == ['submodule', 'absorbgitdirs', '--', 'lib/yaffs2']:
    fail('absorb-error')
    gitfile = Path('lib/yaffs2/.git')
    gitfile.rmdir()
    if case == 'gitfile-symlink':
        gitfile.symlink_to(Path('missing-untrusted-gitdir'))
    else:
        gitfile.write_text('gitdir: ' + ('/untrusted/absolute' if case == 'gitfile-content' else '../../.git/modules/yaffs2') + '\n')
else:
    print('UNEXPECTED-YAFUT-GIT-STAGE', file=sys.stderr)
    raise SystemExit(99)
''', encoding="utf-8")
        git.chmod(0o755)
        requests = self.root / "yafut-requests.jsonl"
        environment = {**os.environ, "PATH": str(safe_bin) + os.pathsep + os.environ.get("PATH", ""),
                       "R3G_YAFUT_REQUESTS": str(requests)}
        return environment, requests

    def test_yafut_rejects_custom_options_before_any_clone(self):
        environment, requests = self.yafut_failure_boundary()
        environment.update({"R3G_YAFUT_CASE": "super-clone", "R3G_YAFUT_CODE": "99"})
        source = self.openwrt_rawgit_probe(self.yafut_rawgit_identity()).replace("PROTO:=git\n", "PROTO:=git\nOPTS:=--recurse-submodules\n")
        output = self.make(source, dry=False, success=False, env=environment)
        self.assertIn("Custom yafut clone options are unsupported; NOT retrying.", output.stderr)
        self.assertFalse(requests.exists())
        self.assertNotIn("Packing checkout...", output.stdout)

    def test_yafut_fixed_submodule_layout_failures_never_pack_or_request_another_source(self):
        environment, requests = self.yafut_failure_boundary()
        cases = ("super-head", "missing-gitlink", "wrong-gitlink-path", "wrong-gitlink-oid", "unmerged-gitlink",
                 "extra-gitlink", "super-index-error", "modules-symlink", "modules-path", "modules-url", "modules-http",
                 "modules-branch", "modules-duplicate", "modules-include", "modules-update", "modules-read-error",
                 "child-head", "nested-gitlink", "child-index-error", "absorb-error", "gitfile-symlink", "gitfile-content")
        for case in cases:
            with self.subTest(case=case):
                if requests.exists():
                    requests.unlink()
                output = self.make(self.openwrt_rawgit_probe(self.yafut_rawgit_identity()), dry=False, success=False,
                                   env={**environment, "R3G_YAFUT_CASE": case, "R3G_YAFUT_CODE": "65"})
                calls = [json.loads(line) for line in requests.read_text().splitlines()]
                clones = [call for call in calls if "clone" in call["args"]]
                self.assertLessEqual(len(clones), 2)
                self.assertEqual(clones[0]["args"], ["-c", "submodule.recurse=false", "clone", "--no-recurse-submodules",
                                                     "https://github.com/kempniu/yafut.git", self.yafut_rawgit_identity()["subdir"]])
                if len(clones) == 2:
                    self.assertEqual(clones[1]["args"], ["-c", "submodule.recurse=false", "clone", "--no-checkout",
                                                         "--no-recurse-submodules", "https://github.com/kempniu/yaffs2.git", "lib/yaffs2"])
                else:
                    self.assertNotIn("Packing checkout...", output.stdout)
                if case.startswith("modules-") or case in ("super-head", "missing-gitlink", "wrong-gitlink-path",
                                                            "wrong-gitlink-oid", "unmerged-gitlink", "extra-gitlink", "super-index-error"):
                    self.assertEqual(len(clones), 1)
                for call in calls:
                    config = call["git_config"]
                    self.assertEqual(config["GIT_CONFIG_COUNT"], "0" if call["args"][0] == "config" else "7")
                    self.assertEqual(config["GIT_CONFIG_NOSYSTEM"], "1")
                    self.assertEqual(config["GIT_CONFIG_GLOBAL"], "/dev/null")
                    self.assertEqual(config["GIT_CONFIG_KEY_0"], "core.hooksPath")
                    self.assertEqual(config["GIT_CONFIG_VALUE_0"], "/dev/null")
                    self.assertEqual(config["GIT_CONFIG_KEY_3"], "http.sslVerify")
                    self.assertEqual(config["GIT_CONFIG_VALUE_3"], "true")
                    self.assertNotIn("GIT_CONFIG_PARAMETERS", config)
                self.assertIn("(exit 65); NOT retrying.", output.stderr)
                self.assertNotIn("Packing checkout...", output.stdout)
                self.assertNotIn("UNEXPECTED-YAFUT-GIT-STAGE", output.stderr)
                self.assertNotIn("Retry scheduled", output.stderr)
                self.assertNotIn("download.pl", output.stdout)
                self.assertNotIn("dl_github_archive.py", output.stdout)
                self.assertFalse((self.dl / self.yafut_rawgit_identity()["file"]).exists())

    def test_yafut_child_clone_checkout_errors_and_signal_are_terminal_without_pack(self):
        environment, requests = self.yafut_failure_boundary()
        for case, code in (*((phase, code) for phase in ("child-clone", "child-checkout") for code in (65, 128, 143)),
                           ("child-signal", 143)):
            with self.subTest(case=case, code=code):
                if requests.exists():
                    requests.unlink()
                output = self.make(self.openwrt_rawgit_probe(self.yafut_rawgit_identity()), dry=False, success=False,
                                   env={**environment, "R3G_YAFUT_CASE": case, "R3G_YAFUT_CODE": str(code)})
                calls = [json.loads(line) for line in requests.read_text().splitlines()]
                self.assertEqual(sum("clone" in call["args"] for call in calls), 2)
                self.assertEqual(calls[-1]["args"][2], "checkout" if case == "child-checkout" else "clone")
                self.assertIn("(exit " + str(code) + "); NOT retrying.", output.stderr)
                self.assertNotIn("Packing checkout...", output.stdout)
                self.assertNotIn("Retry scheduled", output.stderr)
                self.assertNotIn("UNEXPECTED-YAFUT-GIT-STAGE", output.stderr)
                self.assertFalse((self.dl / self.yafut_rawgit_identity()["file"]).exists())


    @unittest.skipUnless(GNU_TAR and XZ, "Actual GNU tar and xz required for the local verified rawgit archive fixture.")
    def test_rawgit_local_archive_hash_and_tar_compressor_failure_paths(self):
        repo = self.root / "local-source"
        repo.mkdir()
        (repo / "payload.txt").write_bytes(b"trusted local fixture payload\n")
        self.git(repo, "init", "--quiet", "--template=")
        self.git(repo, "add", "payload.txt")
        self.git(repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "--quiet", "--no-gpg-sign", "-m", "trusted local fixture")
        version = self.git(repo, "rev-parse", "HEAD").stdout.decode().strip()
        timestamp = self.git(repo, "log", "-1", "--format=@%ct").stdout.decode().strip()
        reference = self.root / "reference/local-fixture"
        reference.mkdir(parents=True)
        shutil.copyfile(repo / "payload.txt", reference / "payload.txt")
        tar = subprocess.run([GNU_TAR, "--numeric-owner", "--owner=0", "--group=0", "--mode=a-s", "--sort=name",
                              "--mtime=" + timestamp, "-c", "local-fixture"], cwd=reference.parent,
                             capture_output=True, check=True, timeout=10).stdout
        packed = subprocess.run([XZ, "-zc", "-7e"], input=tar, capture_output=True, check=True, timeout=10).stdout
        expected = hashlib.sha256(packed).hexdigest()
        failure = self.root / "fail-stage.py"
        failure.write_text("import sys\nsys.stdout.buffer.write(b'partial stage')\nraise SystemExit(2)\n", encoding="utf-8")
        for index, kind in enumerate(("valid", "wrong-hash", "tar-error", "compressor-error", "unknown-hash")):
            with self.subTest(kind=kind):
                file = f"local-{index}.tar.xz"
                text = self.probe(url=str(repo), version=version, subdir="local-fixture", file=file,
                                  hash=expected if kind not in ("wrong-hash", "unknown-hash") else ("0" * 64 if kind == "wrong-hash" else "x"))
                text = text.replace("PROTO:=git", "PROTO:=r3g_verified_rawgit")
                text = text.replace("TAR:=tar", f"TAR:={GNU_TAR}")
                insertion = text.index("define Download/probe")
                if kind == "tar-error":
                    text = text[:insertion] + f'TAR:="{sys.executable}" "{failure}"\n' + text[insertion:]
                elif kind == "compressor-error":
                    text = text[:insertion] + f'dl_pack/xz="{sys.executable}" "{failure}" > $(1)\n' + text[insertion:]
                output = self.make(text, dry=False, success=kind == "valid")
                if kind == "valid":
                    self.assertEqual((self.dl / file).read_bytes(), packed)
                else:
                    self.assertFalse((self.dl / file).exists(), output.stdout + output.stderr)
                    self.assertTrue("Hash" in output.stderr or "error: Cannot build or publish" in output.stderr)


if __name__ == "__main__":
    unittest.main()
