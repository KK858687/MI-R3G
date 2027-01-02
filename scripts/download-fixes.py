#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Carry the fixed DNS patches and explicit fortify archive-format selection.

This is a mixed custom firmware baseline, not an official OpenWrt image:
official OpenWrt v25.12.7 base plus the fixed coolsnowwolf packages feed.
Scopes are 'base' and 'packages'. The base patch preserves dnsmasq's normal
resolver behavior but prevents DHCP-only port=0 instances from owning the local
resolver. The packages patch retains the fixed SmartDNS Piku core and registers
its optional webui download only when selected. A separate base patch guards
the b43 and brcmsmac firmware downloads by their actual install consumers.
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
    "packages": "1d43c5fa59364b56cb4b2255f65974ced3e3baea63096a6447f8f101f54f0994",
}
ADDITIONAL_PATCHES = {
    "base": {
        "patches/openwrt/911-r3g-selected-downloads.patch":
            "6b9948d5c396f9fdcf4b8cb64040ba0a0dff55147be6466705191246f62ac851",
    },
    "packages": {},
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
    "package/kernel/mac80211/broadcom.mk": {
        "before_sha256": "62ce9c0c9634ea73d43e27504f0dc4eda177486f81781f191740183328f78ede",
        "after_sha256": "aea9080876c6e387ca73fa2a9bf354211a9fb38c6b58498764d191ffc5929e9b",
    },
}
FEED_FILES = {
    "net/smartdns/Makefile": {
        "before_sha256": "e1dc8aaefa5cae77d40e8a4d43602ac38651e70f372598c3cd5510e66e04c179",
        "after_sha256": "2992f642559498f4b939ecb7cbd58740275bb1cb22c5b21ec95094ce761bebda",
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
    additional = []
    for name, expected in ADDITIONAL_PATCHES[scope].items():
        actual = hashlib.sha256((project / name).read_bytes()).hexdigest()
        require(actual == expected, f"task-patch SHA-256 mismatch: {name}")
        additional.append({"patch": name, "patch_sha256": actual})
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
            "additional_patches": additional,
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
    # One prechecked git-apply input: no partial primary-patch installation if
    # an additional patch cannot apply. All patch/file hashes were checked above.
    for name in ADDITIONAL_PATCHES[scope]:
        patch += b"\n" + (project / name).read_bytes()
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
