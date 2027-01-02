#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Seed only the pinned fortify source into build dl, offline and no-overwrite.

Mixed custom baseline: official OpenWrt v25.12.7 base and the fixed coolsnowwolf
packages feed, not an official OpenWrt image. The old libbpf-1.7.0 archive remains
historical material; official base selects libbpf 1.6.2 and is not seeded here.

The caller must already hold build.sh's build-directory lock. All vendor files,
installed recipes and existing destinations are checked before any dl write.
Publication uses exclusive hard links, not rename/replace; a later failure can
leave an already-published, verified source and is NOT a multi-file transaction.

Linux uses pinned directory descriptors and O_NOFOLLOW throughout. Windows has
path/identity and reparse-point checks for host testing, not Linux's descriptor-
relative race protection. Neither mode replaces the caller's build lock or
promises protection against arbitrary concurrent writes by the same user.
"""

import argparse
import contextlib
import hashlib
import os
from pathlib import Path
import secrets
import stat
import sys


# filename -> (installed recipe, original source SHA256, installed recipe SHA256)
# Fortify differs from the complete official v25.12.7 recipe ONLY by its explicit
# .tar.zst PKG_SOURCE line. The original source SHA256 has not been changed.
SOURCES = {
    "fortify-headers-1.1.tar.zst": (
        "toolchain/fortify-headers/Makefile",
        "f2ce18b031aecbf43d18142941ece7c90691a8b4e96fbb1d5af94f24e5572dad",
        "7193582dca18049c91eb889e7e1fe6315d71576af767822d2739c6c88cd703e1"),
}
MAX_BYTES = 16 * 1024 * 1024
BLOCK_BYTES = 1024 * 1024


def _linked(info):
    return (stat.S_ISLNK(info.st_mode) or
            bool(getattr(info, "st_file_attributes", 0) &
                 getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)))


def _identity(info):
    return info.st_dev, info.st_ino, info.st_mode


def _file_identity(info):
    # Windows path stat and CRT fstat expose different ctime semantics. Keep
    # inode/mode/size/mtime/link checks there; Linux retains change-time checks.
    return (_identity(info), info.st_size, info.st_mtime_ns,
            info.st_ctime_ns if os.name == "posix" else None,
            info.st_nlink)


def _absolute(raw):
    text = os.fspath(raw)
    if (not isinstance(text, str) or not text or "\0" in text or
            ".." in text.replace("\\", "/").split("/")):
        raise ValueError("unsafe root path")
    path = Path(text)
    if os.name == "nt" and (text.startswith(("\\\\", "//")) or
                            (path.drive and not path.is_absolute())):
        raise ValueError("unsafe Windows root path")
    path = path.absolute()
    if path == Path(path.anchor):
        raise ValueError("filesystem root is not a build/project directory")
    return path


def _parts(relative):
    # All callers use fixed relative names; do not silently normalize traversal.
    if (not isinstance(relative, str) or not relative or "\\" in relative or
            Path(relative).is_absolute() or ":" in relative or
            any(part in {"", ".", ".."} for part in relative.split("/"))):
        raise ValueError("unsafe relative path")
    return relative.split("/")


class _Directory:
    def __init__(self, path, parent, name, fd, identity):
        self.path = path
        self.parent = parent
        self.name = name
        self.fd = fd
        self.identity = identity

    def info(self, name):
        if self.fd is not None:
            return os.stat(name, dir_fd=self.fd, follow_symlinks=False)
        return (self.path / name).lstat()

    def check(self):
        if self.fd is not None and _identity(os.fstat(self.fd)) != self.identity:
            raise ValueError("directory descriptor changed: " + str(self.path))
        current = self.parent.info(self.name) if self.parent else self.path.lstat()
        if (_linked(current) or not stat.S_ISDIR(current.st_mode) or
                _identity(current) != self.identity):
            raise ValueError("directory path changed: " + str(self.path))


class _Directories:
    def __init__(self, stack):
        self.stack = stack
        self.pinned = {}

    def open(self, path):
        if path in self.pinned:
            directory = self.pinned[path]
            directory.check()
            return directory
        parent = self.open(path.parent) if path.parent != path else None
        before = parent.info(path.name) if parent else path.lstat()
        if _linked(before) or not stat.S_ISDIR(before.st_mode):
            raise ValueError("unsafe directory: " + str(path))
        fd = None
        if os.name == "posix":
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(path.name, flags, dir_fd=parent.fd) if parent else os.open(path, flags)
            self.stack.callback(os.close, fd)
            if _identity(os.fstat(fd)) != _identity(before):
                raise ValueError("directory changed while opening: " + str(path))
        directory = _Directory(path, parent, path.name, fd, _identity(before))
        directory.check()
        self.pinned[path] = directory
        return directory

    def relative(self, root, relative):
        return self.open(root.path.joinpath(*_parts(relative)))

    def check(self):
        for directory in self.pinned.values():
            directory.check()


class _Input:
    def __init__(self, directory, name, stack):
        self.directory = directory
        self.name = name
        before = directory.info(name)
        self._regular(before)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if directory.fd is not None:
            flags |= os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            fd = os.open(name, flags, dir_fd=directory.fd)
        else:
            fd = os.open(directory.path / name, flags)
        self.stream = stack.enter_context(os.fdopen(fd, "rb"))
        self.initial = _file_identity(os.fstat(self.stream.fileno()))
        if self.initial != _file_identity(before):
            raise ValueError("input changed while opening: " + name)
        self.check()

    @staticmethod
    def _regular(info):
        if (_linked(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                info.st_size < 0 or info.st_size > MAX_BYTES):
            raise ValueError("input must be a bounded, unlinked regular file")

    def check(self):
        self.directory.check()
        current = self.directory.info(self.name)
        self._regular(current)
        if (_file_identity(current) != self.initial or
                _file_identity(os.fstat(self.stream.fileno())) != self.initial):
            raise ValueError("input changed: " + self.name)

    def verify(self, expected):
        self.check()
        self.stream.seek(0)
        digest = hashlib.sha256()
        total = 0
        for block in iter(lambda: self.stream.read(BLOCK_BYTES), b""):
            total += len(block)
            if total > MAX_BYTES:
                raise ValueError("input exceeds size bound: " + self.name)
            digest.update(block)
        self.check()
        if digest.hexdigest() != expected:
            raise ValueError("SHA256 mismatch: " + self.name)


def _input(directories, root, relative, stack):
    parts = _parts(relative)
    parent = directories.open(root.path.joinpath(*parts[:-1]))
    return _Input(parent, parts[-1], stack)


class _Temporary:
    def __init__(self, directory, stack):
        self.directory = directory
        self.name = ".r3g-vendor-" + secrets.token_hex(16) + ".tmp"
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        if directory.fd is not None:
            flags |= os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(self.name, flags, 0o644, dir_fd=directory.fd)
        else:
            directory.check()
            fd = os.open(directory.path / self.name, flags, 0o644)
        self.stream = stack.enter_context(os.fdopen(fd, "w+b"))
        self.owned = _identity(os.fstat(self.stream.fileno()))

    def check(self):
        self.directory.check()
        current = self.directory.info(self.name)
        opened = os.fstat(self.stream.fileno())
        if (_linked(current) or not stat.S_ISREG(current.st_mode) or
                _identity(current) != self.owned or
                _file_identity(current) != _file_identity(opened)):
            raise ValueError("temporary path changed")

    def copy(self, source, expected):
        source.check()
        source.stream.seek(0)
        digest = hashlib.sha256()
        total = 0
        for block in iter(lambda: source.stream.read(BLOCK_BYTES), b""):
            total += len(block)
            if total > MAX_BYTES:
                raise ValueError("source exceeds size bound: " + source.name)
            self.stream.write(block)
            digest.update(block)
        source.check()
        if digest.hexdigest() != expected:
            raise ValueError("source changed during copy: " + source.name)
        self.stream.flush()
        os.fsync(self.stream.fileno())
        self.stream.seek(0)
        digest = hashlib.sha256()
        for block in iter(lambda: self.stream.read(BLOCK_BYTES), b""):
            digest.update(block)
        self.check()
        if digest.hexdigest() != expected:
            raise ValueError("temporary SHA256 mismatch: " + source.name)
        self.verified = _file_identity(os.fstat(self.stream.fileno()))

    def publish(self, filename):
        self.check()
        if _file_identity(os.fstat(self.stream.fileno())) != self.verified:
            raise ValueError("temporary changed after verification")
        # Both forms fail if destination exists, including a dangling symlink.
        # Never replace a target, and never delete a published target on error.
        if self.directory.fd is not None:
            os.link(self.name, filename, src_dir_fd=self.directory.fd,
                    dst_dir_fd=self.directory.fd, follow_symlinks=False)
        else:
            os.link(self.directory.path / self.name, self.directory.path / filename,
                    follow_symlinks=False)
        self.check()
        installed = self.directory.info(filename)
        if (_linked(installed) or not stat.S_ISREG(installed.st_mode) or
                _file_identity(installed) != _file_identity(os.fstat(self.stream.fileno()))):
            raise ValueError("published path changed: " + filename)
        if self.directory.fd is not None:
            os.fsync(self.directory.fd)

    def cleanup(self):
        # Only unlink our own random temporary inode, through its pinned parent.
        # On Windows do not touch a replacement directory reached by its path.
        if self.directory.fd is None:
            self.directory.check()
        try:
            current = self.directory.info(self.name)
        except FileNotFoundError:
            return
        if _linked(current) or _identity(current) != self.owned:
            raise ValueError("refusing to clean a replaced temporary path")
        self.stream.close()
        if self.directory.fd is not None:
            os.unlink(self.name, dir_fd=self.directory.fd)
        else:
            os.unlink(self.directory.path / self.name)


def seed(build, project):
    """Verify the fixed source/recipe; return newly published filenames.

    Imports are offline. This function never changes recipes or existing dl
    files, invokes commands, retries failures, or removes published archives.
    Source/recipe/pre-existing dl hard links are rejected as well as symlinks.
    """
    build, project = _absolute(build), _absolute(project)
    with contextlib.ExitStack() as stack:
        directories = _Directories(stack)
        build_root = directories.open(build)
        project_root = directories.open(project)
        vendor = directories.relative(project_root, "vendor/sources")
        inputs = []
        archives = {}
        for filename, (recipe, source_sha, recipe_sha) in SOURCES.items():
            source = _input(directories, vendor, filename, stack)
            source.verify(source_sha)
            archives[filename] = source
            inputs.append(source)
            installed = _input(directories, build_root, recipe, stack)
            installed.verify(recipe_sha)
            inputs.append(installed)
        try:
            build_root.info("dl")
        except FileNotFoundError:
            dl = None
        else:
            dl = directories.relative(build_root, "dl")
        pending = []
        for filename, (_, source_sha, _) in SOURCES.items():
            if dl is not None:
                try:
                    dl.info(filename)
                except FileNotFoundError:
                    pass
                else:
                    existing = _input(directories, dl, filename, stack)
                    existing.verify(source_sha)
                    inputs.append(existing)
                    continue
            pending.append(filename)

        def check_inputs():
            directories.check()
            for item in inputs:
                item.check()

        # No dl mkdir, temporary, or other dl write occurs above this point.
        check_inputs()
        if not pending:
            return ()
        if dl is None:
            if build_root.fd is not None:
                os.mkdir("dl", 0o755, dir_fd=build_root.fd)
            else:
                os.mkdir(build / "dl", 0o755)
            dl = directories.relative(build_root, "dl")
        temporary = []
        published = []
        try:
            for filename in pending:
                check_inputs()
                staged = _Temporary(dl, stack)
                temporary.append(staged)
                staged.copy(archives[filename], SOURCES[filename][1])
            # Every temporary copy must succeed before the first publication.
            check_inputs()
            for filename, staged in zip(pending, temporary):
                check_inputs()
                staged.publish(filename)
                published.append(filename)
            check_inputs()
        finally:
            failed = sys.exc_info()[0] is not None
            cleanup_error = None
            for staged in temporary:
                try:
                    staged.cleanup()
                except (OSError, ValueError) as exc:
                    cleanup_error = cleanup_error or exc
            if cleanup_error is not None and not failed:
                raise cleanup_error
        directories.check()
        if dl.fd is not None:
            os.fsync(dl.fd)
        return tuple(published)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("project", type=Path)
    args = parser.parse_args(argv)
    try:
        published = seed(args.build, args.project)
    except (OSError, ValueError) as exc:
        print("Vendor source verification/seeding failed: " + str(exc), file=sys.stderr)
        print("No existing destination was replaced; any earlier publication is retained.",
              file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Vendor source seeding cancelled; no retry.", file=sys.stderr)
        return 130
    print("Vendor source SHA256 checks passed for the pinned fortify archive; published " +
          str(len(published)) + ".")
    return 0


if __name__ == "__main__":
    sys.exit(main())
