#!/usr/bin/env python3
"""Cancellable retries ONLY for fixed Git fetches and LEDE's download target.

0 attempts means unlimited transient-network retries, not unlimited retries of
arbitrary failures. TLS verification is never disabled. Unknown failures stop.
The CLI exposes no compilation target, device write, authentication, or shell
code. Upstream make download may build host prerequisites; their errors stop.
"""

import argparse
import contextlib
import os
import re
import signal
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
    r"\bwrong hash\b[^\n]*\bexpecting\b[^\n]*\bgot\b|"
    r"(?:failed to|cannot|could not) generate (?:file )?hash",
    re.I,
)
PERMANENT = re.compile(
    INTEGRITY.pattern + r"|"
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
    r"all warnings being treated as errors|missing separator|"
    r"configuration[^\n]*(?:invalid|error|not found|not been updated)|"
    r"prerequisite[^\n]*failed|build dependency:|"
    r"(?:^|:\s)(?:fatal )?error:(?!\s*[45][0-9]{2}\b)|"
    r"undefined reference|no space left|read-only file system|"
    r"command not found|no such file or directory|cannot create|cannot open",
    re.I,
)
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
# A failed recursive target can be masked by a successful top-level make exit.
MAKE_FAILURE = re.compile(r"^make(?:\[[0-9]+\])?: \*\*\*")


class Cancelled(Exception):
    def __init__(self, signum=signal.SIGINT):
        self.signum = signum


def retryable(lines, mode, timed_out=False):
    """Inspect the whole attempt (not only a tail that may lose hash errors)."""
    transient = False
    for line in lines:
        text = TRANSPORT_PREFIX.sub("", line)
        if PERMANENT.search(text):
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
            outcome = f"exit {rc}; timed_out={str(timed_out).lower()}; deadline_seconds={timeout}"
            # Scan the whole log before either success or retry classification:
            # a prior mirror miss/parallel timeout must not obscure a bad hash.
            with log.open(encoding="utf-8", errors="replace") as stream:
                integrity_failure = next((line.strip() for line in stream if INTEGRITY.search(line)), None)
            if integrity_failure is not None:
                print(f"Source checksum failure was reported during {mode} attempt {attempt} "
                      f"({outcome}); NOT retrying or accepting apparent success.\n"
                      f"Integrity diagnostic: {integrity_failure}", file=sys.stderr)
                return (128 - rc if rc < 0 else rc) or 1
            if rc < 0 or rc in {130, 137, 143}:
                return 128 - rc if rc < 0 else rc
            if rc == 0:
                if mode == "download":
                    with log.open(encoding="utf-8", errors="replace") as stream:
                        make_failure = next((line.strip() for line in stream if MAKE_FAILURE.match(line)), None)
                    if make_failure is not None:
                        print(f"GNU make failure was reported during {mode} attempt {attempt} "
                              f"({outcome}); NOT retrying or accepting apparent success.\n"
                              f"Make diagnostic: {make_failure}", file=sys.stderr)
                        return 1
                return 0
            with log.open(encoding="utf-8", errors="replace") as stream:
                transient = retryable(stream, mode, timed_out)
            if not transient:
                print(f"Permanent/unclassified {mode} failure ({outcome}); NOT retrying.", file=sys.stderr)
                return rc
            if attempts and attempt >= attempts:
                print(f"Read-only {mode} failed after {attempts} attempts ({outcome}).", file=sys.stderr)
                return rc
            print(f"Transient network failure ({outcome}); retry in {delay}s (Ctrl+C to cancel).", flush=True)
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
        # Do not let unexecuted recipe text masquerade as a hash diagnostic.
        # -s suppresses make's echo, not commands' stdout/stderr; keep V=s.
        command = ["make", "-s", "-C", str(args.directory), "-j" + str(args.jobs), "download", "V=s"]
        timeout = 1200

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
