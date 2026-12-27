#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Create a development-source ZIP, never a firmware or a release assertion.

No external tools or network access. Review the source for real credentials
before use: the filename/private-key checks are not a complete secret scanner.
"""

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
ROOT_FILES = (
    ".gitattributes", ".gitignore", "AGENTS.md", "LICENSE", "README.md",
    "SECURITY.md", "THIRD_PARTY.md",
)
SOURCE_DIRS = (".github", "LICENSES", "config", "docs", "package", "patches", "scripts", "tests")
SKIP_DIRS = {
    ".git", "__pycache__", ".cache", ".pytest_cache", ".zig-cache",
    "node_modules", "build", "dist", "artifacts",
}
SKIP_SUFFIXES = {
    ".pyc", ".pyo", ".o", ".obj", ".exe", ".dll", ".pdb", ".so", ".a",
    ".bin", ".img", ".itb", ".elf", ".log", ".zip", ".tar", ".gz", ".xz",
    ".zst", ".tmp", ".swp",
}
SECRET_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".bak", ".backup"}
PRIVATE_KEY = re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
MAX_FILE_BYTES = 2 * 1024 * 1024
FIXED_TIME = (1980, 1, 1, 0, 0, 0)


def checked_stat(path, directory=False):
    info = path.lstat()
    if (stat.S_ISLNK(info.st_mode) or
            getattr(info, "st_file_attributes", 0) &
            getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)):
        raise ValueError(f"Source symlink/junction/reparse point rejected: {path}")
    if directory:
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"Source directory missing or unsafe: {path}")
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError(f"Source must be a single-link regular file: {path}")
    return info


def source_paths(root):
    checked_stat(root, directory=True)
    paths = []
    for name in ROOT_FILES:
        path = root / name
        checked_stat(path)
        paths.append(path)
    for name in SOURCE_DIRS:
        base = root / name
        checked_stat(base, directory=True)
        for directory, dirs, files in os.walk(base, followlinks=False):
            parent = Path(directory)
            checked_stat(parent, directory=True)
            kept = []
            for child in sorted(dirs):
                # Even an excluded cache may not redirect traversal.
                checked_stat(parent / child, directory=True)
                if child not in SKIP_DIRS:
                    kept.append(child)
            dirs[:] = kept
            for child in sorted(files):
                path = parent / child
                checked_stat(path)
                lower = child.lower()
                if (path.suffix.lower() in SECRET_SUFFIXES or lower == "shadow" or
                        lower == ".env" or lower.startswith(".env.") or
                        lower in {"id_rsa", "id_ed25519", "credentials", "sessions.json"}):
                    raise ValueError(f"Credential/backup-like source filename rejected: {path}")
                if path.suffix.lower() not in SKIP_SUFFIXES:
                    paths.append(path)
    paths.sort(key=lambda path: path.relative_to(root).as_posix())
    names = [path.relative_to(root).as_posix() for path in paths]
    if len({name.casefold() for name in names}) != len(names):
        raise ValueError("Case-colliding archive paths rejected.")
    return paths


def read_source(path):
    before = checked_stat(path)
    if before.st_size > MAX_FILE_BYTES:
        raise ValueError(f"Unexpectedly large source file: {path}")
    data = path.read_bytes()
    after = checked_stat(path)
    identity = lambda info: (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
    if identity(before) != identity(after) or len(data) != before.st_size:
        raise ValueError(f"Source changed while reading: {path}")
    if PRIVATE_KEY.search(data):
        raise ValueError(f"Private-key material rejected: {path}")
    return data


def snapshot(root):
    result = {}
    for path in source_paths(root):
        name = path.relative_to(root).as_posix()
        data = read_source(path)
        result[name] = {
            "path": name, "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "mode": 0o755 if data.startswith(b"#!") else 0o644,
        }
    return result


def package_source(root, output):
    root = Path(root).absolute()
    output = Path(output).absolute()
    if output.suffix.lower() != ".zip":
        raise ValueError("Output must have a .zip suffix.")
    if not output.is_relative_to(root / "dist"):
        raise ValueError("Output must be inside the repository dist directory.")
    if output in [root / name for name in ROOT_FILES]:
        raise ValueError("Output cannot replace source.")
    manifest_path = output.with_suffix(".manifest.json")
    checksum_path = output.with_suffix(".sha256")
    outputs = (output, manifest_path, checksum_path)
    if any(path.exists() or path.is_symlink() for path in outputs):
        raise FileExistsError("Refusing to overwrite an archive or its sidecars.")
    records = snapshot(root)
    output.parent.mkdir(parents=True, exist_ok=True)
    cursor = output.parent
    while True:
        checked_stat(cursor, directory=True)
        if cursor == root / "dist":
            break
        if cursor.parent == cursor or not cursor.is_relative_to(root / "dist"):
            raise ValueError("Output parent escaped the repository dist directory.")
        cursor = cursor.parent
    created = []
    try:
        with output.open("xb") as stream:
            created.append(output)
            with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED,
                                 compresslevel=9) as archive:
                for name, record in records.items():
                    data = read_source(root / name)
                    if hashlib.sha256(data).hexdigest() != record["sha256"]:
                        raise ValueError(f"Source changed before archiving: {name}")
                    entry = zipfile.ZipInfo(name, FIXED_TIME)
                    entry.create_system = 3
                    entry.external_attr = (stat.S_IFREG | record["mode"]) << 16
                    entry.compress_type = zipfile.ZIP_DEFLATED
                    archive.writestr(entry, data)
        with zipfile.ZipFile(output) as archive:
            if archive.namelist() != list(records) or archive.testzip() is not None:
                raise ValueError("Archive entry/CRC verification failed.")
            for name, record in records.items():
                if hashlib.sha256(archive.read(name)).hexdigest() != record["sha256"]:
                    raise ValueError(f"Archive content hash mismatch: {name}")
        if snapshot(root) != records:
            raise ValueError("Source tree changed during packaging; rerun after edits stop.")
        digest = hashlib.sha256(output.read_bytes()).hexdigest()
        manifest = {
            "schema": "r3g-development-source-v1",
            "device": "Xiaomi R3G v1 (MT7621, 128 MiB NAND, 256 MiB RAM)",
            "notice": "Development source only; no firmware or hardware validation implied.",
            "archive": output.name, "archive_sha256": digest,
            "files": list(records.values()),
        }
        with manifest_path.open("x", encoding="utf-8", newline="\n") as stream:
            created.append(manifest_path)
            json.dump(manifest, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
        with checksum_path.open("x", encoding="ascii", newline="\n") as stream:
            created.append(checksum_path)
            stream.write(f"{digest}  {output.name}\n")
        return manifest
    except BaseException:
        # Remove only this invocation's newly created, explicitly named files.
        for path in reversed(created):
            path.unlink()
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True,
                        help="new ZIP path, e.g. dist/r3g-lite-v1-development-source.zip")
    args = parser.parse_args()
    output = args.output if args.output.is_absolute() else ROOT / args.output
    try:
        report = package_source(ROOT, output)
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        print(f"Source packaging failed: {error}", file=sys.stderr)
        return 1
    print(f"{output}: {len(report['files'])} source files")
    print(f"SHA-256: {report['archive_sha256']}")
    print("Development source, not firmware; no upload or publishing performed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
