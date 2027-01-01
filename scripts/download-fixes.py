#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact-byte local download-rule patches for the pinned R3G v1 build.

No network or source downloads. The integrating caller must verify the checkout
HEAD/origin and the union of ALL approved tracked/untracked changes. This leaf
module verifies only its complete fixed patch and scoped before/after bytes;
it does not relax or replace the caller's repository-wide provenance checks.
"""

import argparse
import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

LEDE_COMMIT = "02072f4752abbdcea6276c79f284fc016b529fc6"
PACKAGES_COMMIT = "96f770111db45309b676bfb672a780ec95ef7091"
PATCHES = {
    "lede": "patches/lede/910-r3g-download.patch",
    "packages": "patches/packages/910-r3g-smartdns-download.patch",
}
PATCH_SHA256 = {
    "lede": "d924f1d7fd92afd7a3850833fc957569b766a0ebaedb24e0df9f681a6577cd75",
    "packages": "e06ba7f11fc394ae0f4eaee9f66f49731f4d047cfdb1610fbfbf6e28379bfc83",
}
LEDE_FILES = {
    "include/download.mk": {
        "before_sha256": "df003dbf1ab6972af67ee9c7e9c7d1a38500317df392a1913c3286064a1b1e0d",
        "after_sha256": "a283456ca0aac6792b0dac92760603b8344d8ebbbb5305f780ab27f68b7fe536",
    },
    "scripts/dl_github_archive.py": {
        "before_sha256": "1c36e9668de221d92810d64d41c6ff8797f7795862b628433d31d92639765cb0",
        "after_sha256": "aad1cb1658873c57a3faa03b86dbd4a32d34131f0dbf2ebb5b056799e0f40874",
    },
    "scripts/download.pl": {
        "before_sha256": "b8b8a8b7002b9c2b8b73c92766ba6ea27ec35c50567952362c7a43fd2bd3b349",
        "after_sha256": "51434f27c65570303d2dc6c73e0ac38071bd4e953efac05ee1165223dbb79685",
    },
    "package/kernel/mac80211/broadcom.mk": {
        "before_sha256": "58c68eebdabd547190e97098181b0e3632ce81e8617112ae019cd9772206914a",
        "after_sha256": "be160260dab31fea71f2bd24c2184af91329fe5a6caa30082646184632b67b8d",
    },
    "package/network/services/dnsmasq/files/dnsmasq.init": {
        "before_sha256": "0a5b5719fa7a176b0754aadeac30e4e7859d4f6082ac5362ebaa6a35cb06cf6c",
        "after_sha256": "c7cfa647aa3192dd11858c1235b6a45d296e651ab2f1321803c5fa13c27bccb6",
    },
    "tools/yafut/Makefile": {
        "before_sha256": "1660a08c6f2038c6041073a799ffa8acb1d004a696a38c0523b3300442ed5cef",
        "after_sha256": "2f344a258379bda4533d641aa6c0a5130c6a3679789c1c27e8937904798357ee",
    },
}
FEED_FILES = {
    "net/smartdns/Makefile": {
        "before_sha256": "e1dc8aaefa5cae77d40e8a4d43602ac38651e70f372598c3cd5510e66e04c179",
        "after_sha256": "e624e3f0a3708a452e967fdc8ca4c1958f4cf34562c0681855433a1f3b31ab51",
    },
}
# Guard the two source identities WITHOUT making them allowed tracked edits.
SOURCE_RECIPES = {
    "toolchain/fortify-headers/Makefile": "f4570532953b687d21d53fd0a68cc542e9b0e578b47f30350c19f2f3aa0894cc",
    "package/libs/libbpf/Makefile": "6fa89f08242cb5bc1662647265606a954a2e5453d1211be3183e33c3eb7aedf9",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def checked(path, *, directory=False):
    """Reject symlinks/junctions at every ancestor, not only the leaf."""
    path = Path(path)
    require(".." not in path.parts, f"parent traversal in managed path: {path}")
    path = path.absolute()
    for parent in reversed(path.parents):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode) and
                not getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400),
                f"missing or symlink/reparse managed parent: {parent}")
    info = path.lstat()
    require(not stat.S_ISLNK(info.st_mode) and
            not getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400),
            f"symlink/reparse managed path: {path}")
    require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
            f"not a {'directory' if directory else 'single-link regular file'}: {path}")
    return path, info


def read_checked(path):
    path, before = checked(path)
    require(0 < before.st_size <= 2 * 1024 * 1024, f"invalid managed input size: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        data = stream.read(2 * 1024 * 1024 + 1)
        opened = os.fstat(stream.fileno())
    _, after = checked(path)
    identity = lambda info: (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
    require(identity(before) == identity(opened) == identity(after) and len(data) == before.st_size,
            f"managed input changed while reading: {path}")
    return data


def roots(build, project, scope):
    require(scope in PATCHES, f"unsupported download-fix scope: {scope}")
    build = checked(build, directory=True)[0]
    project = checked(project, directory=True)[0]
    base = build if scope == "lede" else checked(build / "feeds/packages", directory=True)[0]
    return base, project


def provenance(build, project, scope, installed=True):
    """Verify exact scoped bytes; no global Git diff and no writes/retries."""
    require(type(installed) is bool, "installed must be a boolean")
    base, project = roots(build, project, scope)
    patch = read_checked(project / PATCHES[scope])
    digest = hashlib.sha256(patch).hexdigest()
    require(digest == PATCH_SHA256[scope], f"download-fix patch SHA-256 mismatch: {PATCHES[scope]}")
    files = LEDE_FILES if scope == "lede" else FEED_FILES
    state = "after_sha256" if installed else "before_sha256"
    records = {}
    for name, hashes in files.items():
        actual = hashlib.sha256(read_checked(base / name)).hexdigest()
        require(actual == hashes[state], f"download-fix {state} mismatch: {name}; expected_sha256={hashes[state]}; actual_sha256={actual}")
        records[name] = {**hashes, "sha256": actual}
    recipes = {}
    if scope == "lede":
        for name, expected in SOURCE_RECIPES.items():
            actual = hashlib.sha256(read_checked(base / name)).hexdigest()
            require(actual == expected, f"download source recipe changed: {name}")
            recipes[name] = actual
    return {"scope": scope, "installed": installed,
            "revision": LEDE_COMMIT if scope == "lede" else PACKAGES_COMMIT,
            "patch": PATCHES[scope], "patch_sha256": digest,
            "files": records, "source_recipes": recipes}


def git_apply(base, patch, *, check):
    command = ["git", "-c", "core.autocrlf=false", "-C", str(base),
               "apply", "--whitespace=error-all"]
    if check:
        command.append("--check")
    subprocess.run([*command, "-"], input=patch, stdout=subprocess.PIPE,
                   stderr=subprocess.PIPE, check=True, timeout=30)


def apply(build, project, scope):
    """Require the complete original state; apply once, then verify all bytes.

    Already installed/partial/unknown states are rejected, never reset or
    overwritten. If a write fails, preserve the checkout for manual inspection.
    """
    provenance(build, project, scope, installed=False)
    base, project = roots(build, project, scope)
    patch = read_checked(project / PATCHES[scope])
    require(hashlib.sha256(patch).hexdigest() == PATCH_SHA256[scope], "download-fix patch changed before apply")
    git_apply(base, patch, check=True)
    provenance(build, project, scope, installed=False)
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
        parser.exit(1, f"download-fixes: {error}\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
