#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Carry the fixed DNS patches and explicit fortify archive-format selection.

This is a mixed custom firmware baseline, not an official OpenWrt image:
official OpenWrt v25.12.7 base plus the fixed coolsnowwolf packages feed.
Scopes are 'base' and 'packages'. The base patch preserves dnsmasq's normal
resolver behavior but prevents DHCP-only port=0 instances from owning the local
resolver. The unchanged packages patch retains the fixed SmartDNS Piku core.
The fortify mirror hash identifies a zstd archive; explicitly pin that format
even though official OpenWrt already defaults to zstd. This is not an upstream
format bug fix.
No source SHA256, upstream download implementation or transfer budget changes.
Checkout, project and firmware validation remain the integrating caller's job.
"""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

BASE_COMMIT = "9b2171e9c4934faed2e074f9075c26686b55b505"
PACKAGES_COMMIT = "96f770111db45309b676bfb672a780ec95ef7091"
PATCHES = {
    "base": "patches/openwrt/910-r3g-dnsmasq-fortify.patch",
    "packages": "patches/packages/910-r3g-smartdns-download.patch",
}
PATCH_SHA256 = {
    "base": "29b5648ec17783c5c0e01d1ca3cd91a0be180d22ddf8ebb0927376933a911e47",
    "packages": "763ea2179b32f65aac5a8c3868941c7930a2c3e4527f7f9f0efb61dcc743ebea",
}
BASE_FILES = {
    "toolchain/fortify-headers/Makefile": {
        "before_sha256": "f4570532953b687d21d53fd0a68cc542e9b0e578b47f30350c19f2f3aa0894cc",
        "after_sha256": "7193582dca18049c91eb889e7e1fe6315d71576af767822d2739c6c88cd703e1",
    },
    "package/network/services/dnsmasq/files/dnsmasq.init": {
        "before_sha256": "610f043921f86083ef8e28f34acc2f853145469c6ae4f2994670916bb4062a7f",
        "after_sha256": "491f4460f878d88fcc0c40c7a6b3c8358f5b88aa61fc9fc432bb8988f577fa1f",
    },
}
FEED_FILES = {
    "net/smartdns/Makefile": {
        "before_sha256": "e1dc8aaefa5cae77d40e8a4d43602ac38651e70f372598c3cd5510e66e04c179",
        "after_sha256": "feee518a9aa58655fb35a113dc351f302a7c25956d0e7cc92efbc45c1539063f",
    },
}
SOURCE_RECIPES = {}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def roots(build, project, scope):
    require(scope in PATCHES, f"unsupported task-patch scope: {scope}")
    build, project = Path(build).absolute(), Path(project).absolute()
    return (build if scope == "base" else build / "feeds/packages"), project


def provenance(build, project, scope, installed=True):
    """Describe exactly the two task patch scopes; perform no network or writes."""
    require(type(installed) is bool, "installed must be a boolean")
    base, project = roots(build, project, scope)
    patch = (project / PATCHES[scope]).read_bytes()
    digest = hashlib.sha256(patch).hexdigest()
    require(digest == PATCH_SHA256[scope], f"task-patch SHA-256 mismatch: {PATCHES[scope]}")
    files = BASE_FILES if scope == "base" else FEED_FILES
    state = "after_sha256" if installed else "before_sha256"
    records = {}
    for name, hashes in files.items():
        actual = hashlib.sha256((base / name).read_bytes()).hexdigest()
        require(actual == hashes[state], f"task-patch {state} mismatch: {name}")
        records[name] = {**hashes, "sha256": actual}
    return {"scope": scope, "installed": installed,
            "revision": BASE_COMMIT if scope == "base" else PACKAGES_COMMIT,
            "patch": PATCHES[scope], "patch_sha256": digest,
            "files": records, "source_recipes": {}}


def git_apply(base, patch, *, check):
    command = ["git", "-c", "core.autocrlf=false", "-C", str(base),
               "apply", "--whitespace=error-all"]
    if check:
        command.append("--check")
    subprocess.run([*command, "-"], input=patch, stdout=subprocess.PIPE,
                   stderr=subprocess.PIPE, check=True, timeout=30)


def apply(build, project, scope):
    """Apply only to the original task files; do not reset an existing tree."""
    provenance(build, project, scope, installed=False)
    base, project = roots(build, project, scope)
    patch = (project / PATCHES[scope]).read_bytes()
    git_apply(base, patch, check=True)
    git_apply(base, patch, check=False)
    return provenance(build, project, scope, installed=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("apply", "check", "check-original"))
    parser.add_argument("scope", choices=tuple(PATCHES))
    parser.add_argument("build", type=Path)
    parser.add_argument("project", type=Path)
    args = parser.parse_args()
    try:
        result = apply(args.build, args.project, args.scope) if args.command == "apply" else provenance(
            args.build, args.project, args.scope, installed=args.command == "check")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"task-patches: {error}\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
