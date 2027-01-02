#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify/apply the one-file fixed Node host-tool patch, without network access.

Only explicit apply writes the pinned packages recipe. The caller owns the
checkout revision check and exclusive preparation/build lock. No target Node
option, FRP recipe, download verification implementation or source hash changes.
"""

import argparse
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import sys

PACKAGES_COMMIT = "96f770111db45309b676bfb672a780ec95ef7091"
ORIGINAL_GIT_BLOB = "38b0f3ce4faa1ea51887f06be876ed3d5b4732fe"
PATCH = "patches/packages/920-r3g-node-host.patch"
RECIPE = "lang/node/Makefile"
PATCH_SHA256 = "4b4b3309a219e6abb449f9f93776849959abc356b33ab3871a56b68887370983"
BEFORE_SHA256 = "8f23e077a0859c7219973d189572aaedd25fcb6860cc476b2932499ad24e46be"
AFTER_SHA256 = "6874e4750a25a3f8b9c85c7f0cf53c0bceda7c6328d272839d761c2b6c8f2a2f"
HOST_VERSION = "v24.20.0"
HOST_ARCHIVES = {
    "x64": "855d581f8a4eb1a8117e3426de25fe02770592febcfb31369aee1ffbfee9e8ec",
    "arm64": "3515603e2487879a39bc75716f1a2affd027500c64ba50e845cf72cb33219013",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def checked_path(path, *, directory):
    """Reject symlinks/reparse points in every component, including the roots."""
    path = Path(path).absolute()
    require(".." not in path.parts, f"parent traversal is not permitted: {path}")
    current = Path(path.anchor)
    for index, part in enumerate(path.parts):
        if index:
            current /= part
        info = current.lstat()
        require(not stat.S_ISLNK(info.st_mode) and
                not (getattr(info, "st_file_attributes", 0) & 0x400),
                f"symlink/reparse point is not permitted: {current}")
        is_directory = directory or index < len(path.parts) - 1
        require(stat.S_ISDIR(info.st_mode) if is_directory else stat.S_ISREG(info.st_mode),
                f"not a {'directory' if is_directory else 'regular file'}: {current}")
        if not is_directory:
            require(info.st_nlink == 1, f"hardlinked file is not permitted: {current}")
    return path


def roots(build, project):
    build = checked_path(build, directory=True)
    project = checked_path(project, directory=True)
    return checked_path(build / "feeds/packages", directory=True), project


def patch_bytes(project):
    patch = checked_path(project / PATCH, directory=False).read_bytes()
    require(hashlib.sha256(patch).hexdigest() == PATCH_SHA256,
            f"node-host patch SHA-256 mismatch: {PATCH}")
    # In addition to the exact hash, keep the permitted write set explicit.
    lines = patch.splitlines()
    require([line for line in lines if line.startswith(b"diff --git ")] ==
            [b"diff --git a/lang/node/Makefile b/lang/node/Makefile"] and
            [line for line in lines if line.startswith(b"--- ")] == [b"--- a/lang/node/Makefile"] and
            [line for line in lines if line.startswith(b"+++ ")] == [b"+++ b/lang/node/Makefile"],
            "node-host patch must modify only lang/node/Makefile")
    return patch


def provenance(build, project, *, installed=True):
    """Read-only exact patch and original/installed recipe provenance."""
    require(type(installed) is bool, "installed must be a boolean")
    base, project = roots(build, project)
    patch = patch_bytes(project)
    recipe = checked_path(base / RECIPE, directory=False).read_bytes()
    actual = hashlib.sha256(recipe).hexdigest()
    state = "after_sha256" if installed else "before_sha256"
    require(actual == (AFTER_SHA256 if installed else BEFORE_SHA256),
            f"node-host {state} mismatch: {RECIPE}")
    return {
        "scope": "packages", "installed": installed, "revision": PACKAGES_COMMIT,
        "patch": PATCH, "patch_sha256": hashlib.sha256(patch).hexdigest(),
        "files": {RECIPE: {"before_sha256": BEFORE_SHA256,
                           "after_sha256": AFTER_SHA256, "sha256": actual}},
        "original_git_blob": ORIGINAL_GIT_BLOB,
        "host_version": HOST_VERSION, "host_archives_sha256": dict(HOST_ARCHIVES),
    }


def git_apply(base, patch, *, check):
    command = ["git", "-c", "core.autocrlf=false", "-C", str(base),
               "apply", "--whitespace=error-all"]
    if check:
        command.append("--check")
    subprocess.run([*command, "-"], input=patch, stdout=subprocess.PIPE,
                   stderr=subprocess.PIPE, check=True, timeout=30)


def apply(build, project):
    """Apply once to exact original bytes; exact installed bytes are a no-op."""
    base, project = roots(build, project)
    patch = patch_bytes(project)
    recipe = checked_path(base / RECIPE, directory=False).read_bytes()
    if hashlib.sha256(recipe).hexdigest() == AFTER_SHA256:
        return provenance(build, project, installed=True)
    provenance(build, project, installed=False)
    git_apply(base, patch, check=True)
    # The caller holds its build lock; recheck paths/bytes before the only write.
    provenance(build, project, installed=False)
    git_apply(base, patch, check=False)
    return provenance(build, project, installed=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("apply", "check", "check-original"))
    parser.add_argument("build", type=Path)
    parser.add_argument("project", type=Path)
    args = parser.parse_args()
    try:
        result = apply(args.build, args.project) if args.command == "apply" else provenance(
            args.build, args.project, installed=args.command == "check")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"node-host: {error}\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
