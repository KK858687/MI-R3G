#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Carry the approved DNS patches and pinned fortify format correction.

The legacy filename and caller API remain to apply the DHCP-only dnsmasq guard
and the fixed SmartDNS Piku core. The fortify mirror hash identifies a zstd
archive, not LEDE's default xz file; select the original matching archive.
No source hash, upstream download implementation, transfer budget, Broadcom
recipe or yafut recipe is changed here.
Checkout, project and firmware validation remain the integrating caller's job.
"""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

LEDE_COMMIT = "02072f4752abbdcea6276c79f284fc016b529fc6"
PACKAGES_COMMIT = "96f770111db45309b676bfb672a780ec95ef7091"
PATCHES = {
    "lede": "patches/lede/910-r3g-download.patch",
    "packages": "patches/packages/910-r3g-smartdns-download.patch",
}
PATCH_SHA256 = {
    "lede": "843b75f196c1d08f7e6168e8a0c4b7bc0f68d5e10d10d539e200219512dcd438",
    "packages": "763ea2179b32f65aac5a8c3868941c7930a2c3e4527f7f9f0efb61dcc743ebea",
}
LEDE_FILES = {
    "toolchain/fortify-headers/Makefile": {
        "before_sha256": "f4570532953b687d21d53fd0a68cc542e9b0e578b47f30350c19f2f3aa0894cc",
        "after_sha256": "7193582dca18049c91eb889e7e1fe6315d71576af767822d2739c6c88cd703e1",
    },
    "package/network/services/dnsmasq/files/dnsmasq.init": {
        "before_sha256": "0a5b5719fa7a176b0754aadeac30e4e7859d4f6082ac5362ebaa6a35cb06cf6c",
        "after_sha256": "c7cfa647aa3192dd11858c1235b6a45d296e651ab2f1321803c5fa13c27bccb6",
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
    return (build if scope == "lede" else build / "feeds/packages"), project


def provenance(build, project, scope, installed=True):
    """Describe exactly the two task patch scopes; perform no network or writes."""
    require(type(installed) is bool, "installed must be a boolean")
    base, project = roots(build, project, scope)
    patch = (project / PATCHES[scope]).read_bytes()
    digest = hashlib.sha256(patch).hexdigest()
    require(digest == PATCH_SHA256[scope], f"task-patch SHA-256 mismatch: {PATCHES[scope]}")
    files = LEDE_FILES if scope == "lede" else FEED_FILES
    state = "after_sha256" if installed else "before_sha256"
    records = {}
    for name, hashes in files.items():
        actual = hashlib.sha256((base / name).read_bytes()).hexdigest()
        require(actual == hashes[state], f"task-patch {state} mismatch: {name}")
        records[name] = {**hashes, "sha256": actual}
    return {"scope": scope, "installed": installed,
            "revision": LEDE_COMMIT if scope == "lede" else PACKAGES_COMMIT,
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
