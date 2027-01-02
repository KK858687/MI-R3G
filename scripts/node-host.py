#!/usr/bin/env python3
"""One exact, host-only Node recipe delta for the immutable packages feed.

No downloads, configuration writes, Git checkout/status changes or FRP edits.
The integrating owner audits the combined feed diff and records this provenance.
"""

import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import stat


FEED_COMMIT = "96f770111db45309b676bfb672a780ec95ef7091"
PATCH = "patches/packages/920-r3g-node-host.patch"
PATCH_SHA256 = "41f483bce92f2539918e71ec33f416789a324a9292e130c0053e01934b6e70f0"
HELPER = "scripts/node-host.py"
HOST_VERSION = "v24.20.0"
HOST_NPM_VERSION = "11.19.0"
HOST_URL = "https://nodejs.org/download/release/v24.20.0/"
HOST_HASHES = {
    "x64": "855d581f8a4eb1a8117e3426de25fe02770592febcfb31369aee1ffbfee9e8ec",
    "arm64": "3515603e2487879a39bc75716f1a2affd027500c64ba50e845cf72cb33219013",
}
FEED_FILES = {
    "feeds/packages/lang/node/Makefile": {
        "before": "8f23e077a0859c7219973d189572aaedd25fcb6860cc476b2932499ad24e46be",
        "after": "2a0a396c5a933d785e6de8fa5356157b68f48b5724a73dc022480f0f07d67c23",
    },
}
_LOADED_HELPER_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _plain(info, directory=False):
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("Refusing symlink/reparse point")
    if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
        raise ValueError("Expected a regular directory" if directory else "Expected a regular file")


def _file(root, relative):
    """Reject linked ancestors as well as a linked leaf, without resolve()."""
    relative = PurePosixPath(relative)
    if relative.is_absolute() or not relative.parts or ".." in relative.parts or "\\" in str(relative) or ":" in str(relative):
        raise ValueError("Unsafe relative path")
    root = Path(os.path.abspath(root))
    for ancestor in reversed((root, *root.parents)):
        _plain(ancestor.lstat(), directory=True)
    path = root
    for index, part in enumerate(relative.parts):
        path = path / part
        _plain(path.lstat(), directory=index < len(relative.parts) - 1)
    if not path.is_relative_to(root):
        raise ValueError("Path escaped root")
    return path


def _read(path):
    info = path.lstat()
    _plain(info)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        actual = os.fstat(stream.fileno())
        _plain(actual)
        if (actual.st_dev, actual.st_ino) != (info.st_dev, info.st_ino):
            raise ValueError("Input changed while opening")
        return stream.read()


def _patched(original, patch):
    """Apply only exact one-file unified hunks: no fuzz, offsets or path following."""
    lines = patch.splitlines(keepends=True)
    if lines[:2] != [b"--- a/lang/node/Makefile\n", b"+++ b/lang/node/Makefile\n"]:
        raise ValueError("Unexpected patch paths")
    source, output, cursor, index = original.splitlines(keepends=True), [], 0, 2
    while index < len(lines):
        header = re.fullmatch(rb"@@ -(\d+),(\d+) \+(\d+),(\d+) @@\n", lines[index])
        if not header:
            raise ValueError("Invalid unified hunk")
        old_start, old_count, new_start, new_count = map(int, header.groups())
        if old_start - 1 < cursor or old_start - 1 > len(source):
            raise ValueError("Invalid hunk position")
        output.extend(source[cursor:old_start - 1])
        cursor = old_start - 1
        if new_start - 1 != len(output):
            raise ValueError("Invalid new hunk position")
        removed = added = 0
        index += 1
        while index < len(lines) and not lines[index].startswith(b"@@ "):
            line = lines[index]
            if not line or line[:1] not in (b" ", b"-", b"+"):
                raise ValueError("Invalid hunk line")
            if line[:1] in (b" ", b"-"):
                if cursor >= len(source) or source[cursor] != line[1:]:
                    raise ValueError("Patch preimage mismatch")
                cursor += 1
                removed += 1
            if line[:1] in (b" ", b"+"):
                output.append(line[1:])
                added += 1
            index += 1
        if (removed, added) != (old_count, new_count):
            raise ValueError("Hunk length mismatch")
    output.extend(source[cursor:])
    return b"".join(output)


def provenance(build, project, installed=True):
    """Verify the requested exact pre/postimage and all local patch input bytes."""
    if type(installed) is not bool:
        raise ValueError("installed must be a boolean")
    helper = _read(_file(project, HELPER))
    if _sha256(helper) != _LOADED_HELPER_SHA256:
        raise ValueError("Node host helper changed after loading")
    patch = _read(_file(project, PATCH))
    if _sha256(patch) != PATCH_SHA256:
        raise ValueError("Node host patch bytes changed")
    files = {}
    for relative, hashes in FEED_FILES.items():
        actual = _sha256(_read(_file(build, relative)))
        if actual != hashes["after" if installed else "before"]:
            raise ValueError("Node host recipe changed or wrong installation state: " + relative)
        files[relative] = {**hashes, "sha256": actual}
    return {
        "schema_version": 1,
        "feed_commit": FEED_COMMIT,
        "installed": installed,
        "helper": {"path": HELPER, "bytes": len(helper), "sha256": _sha256(helper)},
        "patch": {"path": PATCH, "bytes": len(patch), "sha256": PATCH_SHA256},
        "files": files,
        "host": {
            "version": HOST_VERSION,
            "npm_version": HOST_NPM_VERSION,
            "url": HOST_URL,
            "archives": {cpu: {"filename": "node-" + HOST_VERSION + "-linux-" + cpu + ".tar.gz", "sha256": digest}
                         for cpu, digest in HOST_HASHES.items()},
            "supported_hosts": ["Linux x86_64", "Linux aarch64", "Linux arm64"],
        },
        "target_node_rules": "Unchanged; this delta does not select target Node/npm",
    }


def apply(build, project):
    """Apply exactly once to pristine node recipe bytes; unrelated feed edits ignored."""
    provenance(build, project, installed=False)
    relative, hashes = next(iter(FEED_FILES.items()))
    path = _file(build, relative)
    original = _read(path)
    patched = _patched(original, _read(_file(project, PATCH)))
    if _sha256(patched) != hashes["after"]:
        raise ValueError("Unexpected Node host patch postimage")
    # Recheck after computing the result and before opening any writable handle.
    provenance(build, project, installed=False)
    info = path.lstat()
    fd = os.open(path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "r+b") as stream:
        actual = os.fstat(stream.fileno())
        _plain(actual)
        if (actual.st_dev, actual.st_ino) != (info.st_dev, info.st_ino) or stream.read() != original:
            raise ValueError("Node recipe changed before write")
        stream.seek(0)
        stream.write(patched)
        stream.truncate()
        stream.flush()
        os.fsync(stream.fileno())
    return provenance(build, project)
