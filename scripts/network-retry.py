#!/usr/bin/env python3
"""Cancellable retries ONLY for fixed Git fetches and OpenWrt's download target.

0 attempts means unlimited transient-network retries, not unlimited retries of
arbitrary failures. TLS verification is never disabled. Unknown failures stop.
The CLI exposes no compilation target, device write, authentication, or shell
code. Upstream make download may build host prerequisites; their errors stop.
"""

import argparse
import contextlib
import hashlib
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

# Permanent diagnostics win even if another parallel download timed out. In
# particular, never make a later attempt hide a bad hash, missing SHA or build
# configuration/compiler error. These match diagnostics of the pinned tree.
INTEGRITY = re.compile(
    r"(?:hash|checksum|sha256)[^\n]*(?:mismatch|(?:does|did) not match|invalid|failed)|"
    r"(?:failed to|cannot|could not) generate (?:file )?hash"
    r"|\bwrong hash\b",
    re.I,
)
# Recovery is deliberately bounded to reviewed recipes in the pinned official
# OpenWrt tree. Never infer a lock from a log, URL, mirror, or computed hash.
# Unknown/unnamed diagnostics still fail closed until their mapping is reviewed.
RECOVERY_RECIPES = {
    # Explicit archive-format correction; original source SHA256 is unchanged.
    "fortify-headers-1.1.tar.zst": (
        "toolchain/fortify-headers/Makefile",
        "f2ce18b031aecbf43d18142941ece7c90691a8b4e96fbb1d5af94f24e5572dad",
        "7193582dca18049c91eb889e7e1fe6315d71576af767822d2739c6c88cd703e1"),
    # Official 9b2171e9c4934faed2e074f9075c26686b55b505 uses tar.zst by
    # default. This is its own original recipe/hash, not the LEDE 1.7.0 archive.
    "libbpf-1.6.2.tar.zst": (
        "package/libs/libbpf/Makefile",
        "9620f45b4fc0ee5e0f43502634fe48fbcb34ab49d2553b7275fa92f7e02d3dc7",
        "d43646eef1fee4701e85f91111f68879ac9f33c19fbe22e52263fb942fb4c738"),
}
RECOVERABLE_HASH = re.compile(
    r"^\s*(?P<file>[A-Za-z0-9][A-Za-z0-9._+-]*): "
    r"Wrong hash \(probably caused by \.gitattributes\), "
    r"expecting (?P<expected>[0-9a-f]{64}), got [0-9a-f]{64}\s*$", re.I,
)
PERMANENT = re.compile(
    r"not our ref|couldn't find remote ref|invalid refspec|bad object|"
    r"reference is not a tree|unable to read tree|did not match any file|"
    r"repository [^\n]*not found|authentication failed|permission denied|"
    r"could not read username|host key verification failed|"
    r"certificate (?:verification failed|verify failed|has expired)|"
    r"ssl certificate problem|server certificate verification failed|"
    r"unsupported (?:ssl|tls|protocol)|wrong version number|no protocols available|no shared cipher|"
    r"(?:returned error:|http(?:/\S+)?\s+|error\s+)\s*"
    r"(?!(?:408|425|429|500|502|503|504)\b)[45][0-9]{2}\b|"
    r"no rule to make target|no targets specified|syntax error|parse error|"
    r"configuration[^\n]*(?:invalid|error|not found|not been updated)|"
    r"prerequisite[^\n]*failed|build dependency:|"
    r"(?:^|:\s)(?:fatal )?error:(?!\s*[45][0-9]{2}\b)|"
    r"undefined reference|no space left|read-only file system|"
    r"command not found|no such file or directory|cannot create|cannot open",
    re.I,
)
# make V=s prints this unexecuted guard from the pinned include/download.mk
# wrap_mirror. Match the ENTIRE guard, including repeated resolved path/file/hash
# and the still-unexpanded shell variable. Never skip a line merely because it
# contains echo, download.pl or $file_hash. Keep prefix/suffix diagnostics visible
# and keep the original log intact for final archive verification and reporting.
MIRROR_GUARD_ECHO = re.compile(
    r'&&[ \t]+\([ \t]+file_hash="\$\((?P<root>/[A-Za-z0-9_./+-]+)'
    r'/staging_dir/host/bin/mkhash sha256 "(?P=root)/dl/'
    r'(?P<file>[A-Za-z0-9][A-Za-z0-9._+~-]*)"\)";[ \t]+'
    r'\[ "\$file_hash" = "(?P<hash>[0-9a-f]{64})" \] \|\| '
    r'\[ "(?P=hash)" = "skip" \] \|\| \{[ \t]+'
    r'echo "Hash mismatch for file (?P=file): expected (?P=hash), got \$file_hash";[ \t]+'
    r'false;[ \t]+\};[ \t]+\)'
)


def checksum_diagnostic_text(line):
    """Mask only a reviewed literal shell guard, never a whole output line."""
    text, guards = MIRROR_GUARD_ECHO.subn("<literal mirror guard>", line)
    if guards:
        # The same V=s command can contain github_archive.py --hash=... and
        # tar --ignore-failed-read. The latter is a literal option, not a failed
        # checksum status. Mask only that complete token in known guard echoes;
        # every other prefix/suffix byte and all actual failure words survive.
        text = re.sub(r"(?<!\S)--ignore-failed-read(?=[ \t]|$)", "<tar read option>", text)
    return text


# Git prefixes transient messages with "fatal:" and sometimes "error:". Strip
# ONLY those transport prefixes before applying the compiler/configuration gate.
TRANSPORT_PREFIX = re.compile(r"^(?:fatal|error): (?=unable to access|rpc failed|unable to connect)", re.I)
TRANSIENT = re.compile(
    r"timed? out|timeout was reached|operation too slow|"
    r"could not resolve (?:host|proxy)|couldn't resolve (?:host|proxy)|"
    r"temporary failure in name resolution|name or service not known|"
    r"failed to connect|couldn't connect|unable to connect|connection (?:reset|refused|aborted|closed)|"
    r"network is (?:unreachable|down)|remote end hung up|early eof|"
    r"(?:returned error:|http(?:/\S+)?\s+|error\s+)\s*(?:408|425|429|500|502|503|504)\b|"
    r"(?:curl: \(|curl )(?:5|6|7|18|28|35|52|55|56|92)\b|"
    r"tls connection was non-properly terminated|recv failure|send failure",
    re.I,
)


class Cancelled(Exception):
    def __init__(self, signum=signal.SIGINT):
        self.signum = signum


def retryable(lines, mode, timed_out=False):
    """Inspect the whole attempt (not only a tail that may lose hash errors)."""
    transient = False
    for line in lines:
        text = TRANSPORT_PREFIX.sub("", checksum_diagnostic_text(line))
        if INTEGRITY.search(text) or PERMANENT.search(text):
            return False
        transient = transient or bool(TRANSIENT.search(text))
    # A fixed Git fetch is transport-only. make download can also build host
    # prerequisites, so its process deadline alone is NOT proof of a network fault.
    return transient or (mode == "fetch" and timed_out)


def stop_process(process):
    """Stop the whole Linux process group, including Git/curl/make descendants."""
    if os.name == "posix":
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGTERM)
    elif process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass
    # The direct process can exit before one of its children. Always finish the
    # isolated group, rather than leaving an orphan holding a pipe/build lock.
    if os.name == "posix":
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
    elif process.poll() is None:
        process.kill()
    process.wait()


def run_attempt(command, log, timeout):
    errors = []
    with log.open("wb") as record:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, start_new_session=os.name == "posix")

        def copy_output():
            try:
                while True:
                    block = process.stdout.read1(65536)
                    if not block:
                        break
                    record.write(block)
                    sys.stdout.buffer.write(block)
                    sys.stdout.buffer.flush()
            except (OSError, ValueError) as exc:
                errors.append(exc)
                stop_process(process)

        reader = threading.Thread(target=copy_output, daemon=True)
        reader.start()
        timed_out = False
        try:
            rc = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            stop_process(process)
            rc = 124
        except BaseException:
            stop_process(process)
            raise
        finally:
            reader.join(timeout=2)
            if reader.is_alive():
                stop_process(process)
                reader.join(timeout=5)
            # Closing a buffered pipe while another thread is stuck reading it
            # can block on its internal lock, defeating cancellation.
            if not reader.is_alive():
                process.stdout.close()
        if errors:
            raise errors[0]
        if reader.is_alive():
            raise OSError("download output reader did not stop")
    return rc, timed_out


def regular_file(root, relative):
    """No links, special files or path traversal in a recovery input."""
    path = root
    parts = Path(relative).parts
    if not parts or Path(relative).is_absolute() or any(p in {".", ".."} for p in parts):
        raise ValueError("unsafe recovery path")
    for index, part in enumerate(parts):
        path = path / part
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode) or not (stat.S_ISREG(mode) if index == len(parts) - 1 else stat.S_ISDIR(mode)):
            raise ValueError("recovery input is not a regular file: " + str(path))
    return path


@contextlib.contextmanager
def recovery_file(root, relative):
    """Pin Linux directory descriptors while reading; never follow symlinks.

    build.sh already holds the build-directory lock. This additionally rejects
    replacement during verification; it is not a lock against future writers.
    """
    path = regular_file(root, relative)

    def identity(info):
        return info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns

    with contextlib.ExitStack() as stack:
        directories = []
        if os.name == "posix":
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            parent = os.open(root, flags)
            stack.callback(os.close, parent)
            root_identity = identity(os.fstat(parent))
            for part in Path(relative).parts[:-1]:
                child = os.open(part, flags, dir_fd=parent)
                stack.callback(os.close, child)
                directories.append((parent, part, identity(os.fstat(child))))
                parent = child
            basename = Path(relative).name
            fd = os.open(basename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        else:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        stream = stack.enter_context(os.fdopen(fd, "rb"))
        before = identity(os.fstat(stream.fileno()))
        if not stat.S_ISREG(before[2]):
            raise ValueError("recovery input is not a regular file: " + relative)
        yield stream
        if identity(os.fstat(stream.fileno())) != before:
            raise ValueError("recovery input changed during verification: " + relative)
        if os.name == "posix":
            if identity(root.lstat()) != root_identity:
                raise ValueError("build directory changed during verification")
            for directory, part, initial in directories:
                if identity(os.stat(part, dir_fd=directory, follow_symlinks=False)) != initial:
                    raise ValueError("recovery directory changed during verification: " + relative)
            current = os.stat(basename, dir_fd=parent, follow_symlinks=False)
        else:
            current = regular_file(root, relative).lstat()
        if identity(current) != before:
            raise ValueError("recovery path changed during verification: " + relative)


def verify_recovered_archives(command, diagnostics, log):
    """Rehash final dl files against unchanged, literal pinned recipe SHA256s.

    This is not a general Makefile evaluator: only the reviewed simple recipes
    above are supported. Other diagnostics, overrides or ambiguous inputs stop.
    No make, network, file rewriting, hash fixup or retry is performed here.
    """
    if (len(command) != 6 or command[:2] != ["make", "-C"] or
            command[3] not in {"-j1", "-j2", "-j3", "-j4"} or
            command[4:] != ["download", "V=s"]):
        raise ValueError("no fixed download context for final SHA256 verification")
    root = Path(command[2]).absolute()
    if root.is_symlink() or not root.is_dir() or root.resolve() != root:
        raise ValueError("unsafe build directory for final SHA256 verification")
    pending = {}
    for diagnostic in diagnostics:
        match = RECOVERABLE_HASH.fullmatch(diagnostic)
        if match is None or match["file"] not in RECOVERY_RECIPES:
            raise ValueError("unmapped checksum diagnostic; final SHA256 cannot be established")
        filename, expected = match["file"], match["expected"].lower()
        if filename in pending and pending[filename] != expected:
            raise ValueError("conflicting expected SHA256 for " + filename)
        pending[filename] = expected
    verified = []
    for filename, expected in pending.items():
        recipe, locked_source, locked_recipe = RECOVERY_RECIPES[filename]
        if expected != locked_source:
            raise ValueError("diagnostic SHA256 differs from original source lock: " + filename)
        with recovery_file(root, recipe) as stream:
            if hashlib.sha256(stream.read()).hexdigest() != locked_recipe:
                raise ValueError("pinned recipe bytes changed: " + recipe)
        # V=s supplies the resolved DL_DIR/FILE/HASH tuple even under parallel
        # downloads. Require its exact correspondence; never execute log text or
        # attribute an unnamed diagnostic to the nearest command in the log.
        invocation = re.compile(r"(?<![A-Za-z0-9_./+-])" + re.escape(str(root / "scripts/download.pl")) +
                                r' "([^"\r\n]*)" "' + re.escape(filename) + r'" "([^"\r\n]*)"')
        found = False
        with log.open(encoding="utf-8", errors="replace") as stream:
            for line in stream:
                for match in invocation.finditer(line):
                    if match.groups() != (str(root / "dl"), locked_source):
                        raise ValueError("ambiguous download directory/SHA256: " + filename)
                    found = True
        if not found:
            raise ValueError("missing resolved download invocation: " + filename)
        digest = hashlib.sha256()
        with recovery_file(root, "dl/" + filename) as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        if digest.hexdigest() != expected:
            raise ValueError("final archive SHA256 mismatch: " + filename + "; expected " + expected + ", got " + digest.hexdigest())
        verified.append((filename, expected))
    if not verified:
        raise ValueError("no final archive SHA256 verification performed")
    for filename, expected in verified:
        print("Final source SHA256 verified: " + filename + " " + expected, file=sys.stderr)


def run_retry(command, mode, attempts=0, timeout=300, log=None,
              runner=run_attempt, sleeper=time.sleep):
    if attempts < 0 or timeout <= 0 or mode not in {"fetch", "download"}:
        raise ValueError("invalid retry settings")
    attempt, delay = 0, 5
    # A single scratch log is reused even during unlimited outages. The caller's
    # prepare/build log receives live output; an explicit log keeps the last try.
    with tempfile.TemporaryDirectory(prefix="r3g-network-") as temporary:
        log = Path(log) if log is not None else Path(temporary) / "last-attempt.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        while True:
            attempt += 1
            total = str(attempts) if attempts else "unlimited (Ctrl+C to cancel)"
            print(f"Read-only {mode} attempt {attempt}/{total}", flush=True)
            rc, timed_out = runner(command, log, timeout)
            if rc < 0 or rc in {130, 137, 143}:
                return 128 - rc if rc < 0 else rc
            if rc == 0:
                # A historical mirror failure is recoverable ONLY after the
                # final archive is independently rehashed against its recipe.
                diagnostics = []
                with log.open(encoding="utf-8", errors="replace") as stream:
                    for line_number, line in enumerate(stream, 1):
                        if INTEGRITY.search(checksum_diagnostic_text(line)):
                            diagnostic = line.rstrip("\r\n")
                            diagnostics.append(diagnostic)
                            print(f"Source checksum diagnostic at log line {line_number}: {diagnostic}", file=sys.stderr)
                if diagnostics:
                    try:
                        if mode != "download":
                            raise ValueError("checksum recovery is only available for download")
                        verify_recovered_archives(command, diagnostics, log)
                    except (OSError, UnicodeError, ValueError) as exc:
                        print("Final source SHA256 verification failed: " + str(exc), file=sys.stderr)
                        print("Source checksum failure was reported; refusing apparent download success.", file=sys.stderr)
                        return 1
                return 0
            with log.open(encoding="utf-8", errors="replace") as stream:
                transient = retryable(stream, mode, timed_out)
            if not transient:
                print(f"Permanent/unclassified {mode} failure (exit {rc}); NOT retrying.", file=sys.stderr)
                return rc
            if attempts and attempt >= attempts:
                print(f"Read-only {mode} failed after {attempts} attempts (exit {rc}).", file=sys.stderr)
                return rc
            print(f"Transient network failure; retry in {delay}s (Ctrl+C to cancel).", flush=True)
            sleeper(delay)
            delay = min(delay * 2, 120)


def nonnegative(raw):
    if not re.fullmatch(r"0|[1-9][0-9]{0,5}", raw):
        raise argparse.ArgumentTypeError("attempts must be 0 (unlimited) or a positive integer <= 999999")
    return int(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attempts", type=nonnegative, default=0)
    parser.add_argument("--log", type=Path)
    sub = parser.add_subparsers(dest="mode", required=True)
    fetch = sub.add_parser("fetch")
    fetch.add_argument("directory", type=Path)
    fetch.add_argument("commit")
    download = sub.add_parser("download")
    download.add_argument("directory", type=Path)
    download.add_argument("jobs", type=int, choices=range(1, 5))
    args = parser.parse_args()
    if args.mode == "fetch":
        if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
            parser.error("fetch requires a pinned 40-character commit")
        command = ["git", "-c", "credential.helper=", "-c", "http.lowSpeedLimit=1024",
                   "-c", "http.lowSpeedTime=30", "-C", str(args.directory), "fetch",
                   "--depth=1", "--no-tags", "origin", args.commit]
        timeout = 300
    else:
        command = ["make", "-C", str(args.directory), "-j" + str(args.jobs), "download", "V=s"]
        timeout = 2400

    def cancel(signum, _frame):
        raise Cancelled(signum)

    signal.signal(signal.SIGINT, cancel)
    signal.signal(signal.SIGTERM, cancel)
    try:
        return run_retry(command, args.mode, args.attempts, timeout, args.log)
    except Cancelled as exc:
        print("Read-only network operation cancelled; no further retry.", file=sys.stderr)
        return 128 + exc.signum
    except (OSError, ValueError) as exc:
        print("Read-only network operation failed: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
