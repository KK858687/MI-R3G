#!/usr/bin/env bash
# Usage: bash scripts/build.sh [build-directory] [jobs=2]
# Optional R3G_OUTPUT_DIR chooses a NEW output directory (never wiped/reused).
# Firmware is staged only by verify-artifacts.py after all structural checks.
# Network retries are cancellable/unlimited by default, including CI. Set
# R3G_BUILD_TIMEOUT_MINUTES for an overall deadline; CI explicitly sets 240.
# Compilation is performed ONCE; compiler/configuration errors are not retried.
set -Eeuo pipefail
if [[ ${R3G_BUILD_TIMED:-0} != 1 ]]; then
    deadline=${R3G_BUILD_TIMEOUT_MINUTES:-0}
    [[ $deadline =~ ^(0|[1-9][0-9]{0,3})$ ]] || {
        echo 'R3G_BUILD_TIMEOUT_MINUTES must be 0 (none) or 1..9999.' >&2; exit 2;
    }
    if [[ ${CI:-false} == true && $deadline == 0 ]]; then
        echo 'CI requires an explicit finite R3G_BUILD_TIMEOUT_MINUTES.' >&2; exit 2;
    fi
    export R3G_BUILD_TIMED=1
    if (( deadline > 0 )); then
        command -v timeout >/dev/null || { echo 'GNU timeout is required.' >&2; exit 1; }
        exec timeout --signal=TERM --kill-after=30s "${deadline}m" bash "${BASH_SOURCE[0]}" "$@"
    fi
fi
export LC_ALL=C TZ=UTC GIT_TERMINAL_PROMPT=0
# Package-source Git commands are issued by upstream make, not by prepare.sh.
# In addition to make download's overall timeout/retries, give every child Git
# transport the same low-speed bound and disable interactive credential helpers.
export GIT_CONFIG_COUNT=3
export GIT_CONFIG_KEY_0=http.lowSpeedLimit GIT_CONFIG_VALUE_0=1024
export GIT_CONFIG_KEY_1=http.lowSpeedTime GIT_CONFIG_VALUE_1=30
export GIT_CONFIG_KEY_2=credential.helper GIT_CONFIG_VALUE_2=
unset MAKEFLAGS MFLAGS
[[ $# -le 2 ]] || { echo 'Usage: build.sh [build-directory] [jobs=2]' >&2; exit 2; }
[[ $EUID -ne 0 ]] || { echo 'Run as a normal Ubuntu user, not root.' >&2; exit 1; }
PROJECT_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
BUILD_DIR=$(realpath -m -- "${1:-$PROJECT_ROOT/build/lede}")
REQUESTED_JOBS=${2:-2}
[[ $REQUESTED_JOBS =~ ^[1-4]$ ]] || { echo 'jobs must be an integer from 1 to 4.' >&2; exit 2; }
DOWNLOAD_ATTEMPTS=${R3G_DOWNLOAD_ATTEMPTS:-0}
[[ $DOWNLOAD_ATTEMPTS =~ ^(0|[1-9][0-9]{0,5})$ ]] || {
    echo 'R3G_DOWNLOAD_ATTEMPTS must be 0 (unlimited) or a positive integer <= 999999.' >&2; exit 2;
}
OUTPUT_DIR=$(realpath -m -- "${R3G_OUTPUT_DIR:-$PROJECT_ROOT/artifacts/$(date -u +%Y%m%dT%H%M%SZ)-$$}")
case "$OUTPUT_DIR/" in
    "$BUILD_DIR/"*|"$PROJECT_ROOT/package/"*|"$PROJECT_ROOT/config/"*|"$PROJECT_ROOT/scripts/"*|"$PROJECT_ROOT/.github/"*)
        echo 'Output must be outside the LEDE tree and project source directories.' >&2; exit 1 ;;
esac
[[ ! -e $OUTPUT_DIR && ! -L $OUTPUT_DIR ]] || {
    echo "Output exists: $OUTPUT_DIR. Choose a new output path; nothing was deleted." >&2; exit 1;
}
mkdir -p -- "$OUTPUT_DIR/diagnostics"
DIAGNOSTICS="$OUTPUT_DIR/diagnostics"
exec > >(tee -a "$DIAGNOSTICS/build.log") 2>&1
VERIFIED=0
STARTED=$(date -u +%Y-%m-%dT%H:%M:%SZ)

# Preserve named metadata/logs and, only on failure/unverified exit, two bounded
# untrusted source-archive byte samples. Never copy the whole tree or raw bin/.
collect_diagnostics() {
    local rc=$?
    trap - EXIT INT TERM
    set +e
    if [[ $VERIFIED != 1 || $rc != 0 ]]; then
        python3 - "$BUILD_DIR" "$DIAGNOSTICS" "$rc" "$VERIFIED" <<'PY'
# R3G failed-source evidence: byte copies only, never accepted cache/firmware.
import contextlib, hashlib, json, os, pathlib, stat, sys

ARCHIVES = (
    ('yafut-2024-05-13-2b45baaf.tar.xz',
     '9cc6b4c485ce16d44b67ebf79e8bee1e07aecde112da739cf33e8714ac3842e7'),
    ('firewall4-2024-12-18-18fc0ead.tar.xz',
     '790c846317645e2325ca41c9e1d8bec6f1a4af2959cd33ac710de30b2b86f8cd'),
)
PER_FILE_LIMIT = 2 * 1024 * 1024
TOTAL_LIMIT = 4 * 1024 * 1024
build, out = map(pathlib.Path, sys.argv[1:3])
if sys.argv[3] == '0' and sys.argv[4] == '1':
    raise SystemExit(0)

class EvidenceError(Exception):
    pass

def directory_identity(info):
    return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)

def file_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_uid,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)

def checked_directory(path, stack):
    # Open each component relative to a held FD; do not resolve/follow links.
    if not path.is_absolute() or '..' in path.parts or len(path.parts) > 128:
        raise EvidenceError('unsafe_parent')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path.anchor, flags)
    stack.callback(os.close, fd)
    chain = []
    for part in path.parts[1:]:
        before = os.stat(part, dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISDIR(before.st_mode):
            raise EvidenceError('unsafe_parent')
        child = os.open(part, flags, dir_fd=fd)
        stack.callback(os.close, child)
        if directory_identity(before) != directory_identity(os.fstat(child)):
            raise EvidenceError('changed_parent')
        chain.append((fd, part, child))
        fd = child
    return fd, chain

def check_directories(chain):
    for parent, name, child in chain:
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (not stat.S_ISDIR(current.st_mode) or
                directory_identity(current) != directory_identity(os.fstat(child))):
            raise EvidenceError('changed_parent')

def remove_owned(directory, name, info):
    try:
        current = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return
    if stat.S_ISREG(current.st_mode) and directory_identity(current) == directory_identity(info):
        os.unlink(name, dir_fd=directory)

def publish(directory, name, data, validate):
    if name not in tuple(item[0] for item in ARCHIVES) + ('manifest.json',):
        raise EvidenceError('not_allowlisted')
    if len(data) > PER_FILE_LIMIT:
        raise EvidenceError('over_file_limit')
    # Hidden partials are never advertised as evidence. Exclusive link publishes
    # only a fully written, checked copy; no existing entry is overwritten.
    validate()
    temporary = '.' + name + '.partial'
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
    owned = os.fstat(fd)
    linked = False
    try:
        if (not stat.S_ISREG(owned.st_mode) or owned.st_nlink != 1 or
                owned.st_uid != os.geteuid()):
            raise EvidenceError('unsafe_destination')
        if os.write(fd, data) != len(data):
            raise EvidenceError('incomplete_write')
        os.fchmod(fd, 0o400)
        written = os.fstat(fd)
        if written.st_size != len(data) or written.st_nlink != 1:
            raise EvidenceError('changed_destination')
        validate()
        current = os.stat(temporary, dir_fd=directory, follow_symlinks=False)
        if file_identity(current) != file_identity(written):
            raise EvidenceError('changed_destination')
        os.link(temporary, name, src_dir_fd=directory, dst_dir_fd=directory,
                follow_symlinks=False)
        linked = True
        os.unlink(temporary, dir_fd=directory)
        final = os.fstat(fd)
        current = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if (file_identity(current) != file_identity(final) or final.st_nlink != 1 or
                final.st_size != len(data) or stat.S_IMODE(final.st_mode) != 0o400 or
                final.st_mtime_ns != written.st_mtime_ns):
            raise EvidenceError('changed_destination')
    except BaseException:
        if linked:
            remove_owned(directory, name, owned)
        raise
    finally:
        try:
            remove_owned(directory, temporary, owned)
        finally:
            os.close(fd)

def capture(record, destination, output_chain, remaining):
    try:
        with contextlib.ExitStack() as stack:
            directory, chain = checked_directory(build / 'tmp/dl', stack)
            name = record['file']
            before = os.stat(name, dir_fd=directory, follow_symlinks=False)
            record['observed_size_bytes'] = before.st_size
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or
                    before.st_uid != os.geteuid()):
                raise EvidenceError('unsafe_source')
            if before.st_size <= 0:
                raise EvidenceError('empty_source')
            if before.st_size > PER_FILE_LIMIT:
                raise EvidenceError('over_file_limit')
            if before.st_size > remaining:
                raise EvidenceError('over_total_limit')
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                         os.O_CLOEXEC, dir_fd=directory)
            stack.callback(os.close, fd)

            def validate():
                current = os.stat(name, dir_fd=directory, follow_symlinks=False)
                if (file_identity(before) != file_identity(os.fstat(fd)) or
                        file_identity(before) != file_identity(current)):
                    raise EvidenceError('changed_source')
                check_directories(chain)
                check_directories(output_chain)

            validate()
            # Exactly one bounded read of this already-produced regular file.
            # Short/truncated reads are omissions, never retried or hashed as full.
            data = os.read(fd, before.st_size)
            validate()
            if len(data) != before.st_size:
                raise EvidenceError('incomplete_read')
            digest = hashlib.sha256(data).hexdigest()
            validate()
            publish(destination, name, data, validate)
            record.update(status='captured_untrusted', size_bytes=len(data),
                          computed_sha256=digest, omission_reason=None,
                          matches_expected_mirror_sha256=digest == record['expected_mirror_sha256'])
    except FileNotFoundError:
        record['omission_reason'] = 'missing_or_removed'
    except EvidenceError as error:
        record['omission_reason'] = str(error)
    except OSError as error:
        record.update(omission_reason='io_error', error_errno=error.errno)
    return record

report = {
    'schema': 1, 'purpose': 'untrusted failed-source byte evidence only',
    'build_exit_code': int(sys.argv[3]), 'build_verified_flag': sys.argv[4] == '1',
    'artifacts_verified': False, 'accepted_as_source_or_cache': False,
    'per_file_limit_bytes': PER_FILE_LIMIT, 'total_limit_bytes': TOTAL_LIMIT,
    'captured_bytes': 0, 'source_commit_ct': None, 'uncompressed_tar_sha256': None,
    'tar_version': None, 'xz_version': None, 'encoder_flags': None,
    'entries': [dict(file=name, source_relative_path='tmp/dl/' + name,
                     expected_mirror_sha256=expected, status='omitted',
                     omission_reason='not_collected', observed_size_bytes=None,
                     size_bytes=None, computed_sha256=None,
                     matches_expected_mirror_sha256=None)
                for name, expected in ARCHIVES],
}
try:
    with contextlib.ExitStack() as stack:
        directory, chain = checked_directory(out, stack)
        os.mkdir('failed-source-archives', 0o700, dir_fd=directory)
        before = os.stat('failed-source-archives', dir_fd=directory, follow_symlinks=False)
        destination = os.open('failed-source-archives', os.O_RDONLY | os.O_DIRECTORY |
                              os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        stack.callback(os.close, destination)
        info = os.fstat(destination)
        if (directory_identity(info) != directory_identity(before) or
                info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700):
            raise EvidenceError('unsafe_destination')
        chain.append((directory, 'failed-source-archives', destination))
        check_directories(chain)
        for entry in report['entries']:
            capture(entry, destination, chain, TOTAL_LIMIT - report['captured_bytes'])
            if entry['status'] == 'captured_untrusted':
                report['captured_bytes'] += entry['size_bytes']
        publish(destination, 'manifest.json', (json.dumps(report, indent=2) + '\n').encode('utf-8'),
                lambda: check_directories(chain))
except (OSError, EvidenceError, AttributeError) as error:
    # Unsafe/missing output, unsupported no-follow operations, or failed writes
    # must not prevent the old collector from preserving the original exit/gate.
    report['manifest_status'] = 'unavailable'
    report['collector_error'] = str(error) if isinstance(error, EvidenceError) else type(error).__name__
    print('Failed-source evidence omission: ' + json.dumps(report, sort_keys=True), file=sys.stderr)
PY
        if [[ $? != 0 ]]; then
            echo 'Failed-source evidence collector failed; preserving original build result.' >&2
        fi
    fi
    python3 - "$PROJECT_ROOT" "$BUILD_DIR" "$DIAGNOSTICS" "$rc" "$VERIFIED" "$STARTED" <<'PY'
import datetime, json, pathlib, shutil, sys
project, build, out = map(pathlib.Path, sys.argv[1:4])
for source, name in [
    (project / 'config/sources.lock.json', 'sources.lock.json'),
    (project / 'config/r3g.config', 'r3g.config'),
    (build / '.config', 'build.config'),
    (build / '.r3g-build/prepared.json', 'sources.actual.json'),
    (build / '.r3g-build/config-verification.json', 'config-verification.json'),
    (build / '.r3g-build/feeds.actual.buildinfo', 'feeds.actual.buildinfo'),
    (build / '.r3g-build/source-revision.txt', 'source-revision.txt'),
]:
    if source.is_file() and not source.is_symlink(): shutil.copyfile(source, out / name)
target = build / 'bin/targets/ramips/mt7621'
for name in ('config.buildinfo', 'feeds.buildinfo', 'version.buildinfo', 'profiles.json'):
    source = target / name
    if source.is_file() and not source.is_symlink(): shutil.copyfile(source, out / name)
for source in target.glob('*.manifest'):
    if source.is_file() and not source.is_symlink(): shutil.copyfile(source, out / source.name)
for directory, label in [(build / 'logs', 'openwrt-logs'),
                         (build / '.r3g-build/logs', 'prepare-logs')]:
    if directory.is_symlink(): continue
    for source in directory.rglob('*'):
        if source.is_file() and not source.is_symlink():
            dest = out / label / source.relative_to(directory)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, dest)
(out / 'build-result.json').write_text(json.dumps({
    'exit_code': int(sys.argv[4]), 'artifacts_verified': sys.argv[5] == '1' and sys.argv[4] == '0',
    'started_at_utc': sys.argv[6], 'finished_at_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'runtime_tested': False, 'official_stable_guarantee': False,
}, indent=2) + '\n')
PY
    if [[ -n ${GITHUB_OUTPUT:-} ]]; then
        if [[ $VERIFIED == 1 && $rc == 0 ]]; then
            echo 'verified=true' >> "$GITHUB_OUTPUT"
        else
            echo 'verified=false' >> "$GITHUB_OUTPUT"
        fi
    fi
    echo "Build exit $rc; diagnostics: $DIAGNOSTICS"
    exit "$rc"
}
trap collect_diagnostics EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

disk_budget() {
    python3 - "$PROJECT_ROOT" "$BUILD_DIR" "$OUTPUT_DIR" "$1" <<'PY'
import pathlib, shutil, sys
minimum = int(sys.argv[4]) * 1024**3
for raw in sys.argv[1:4]:
    path = pathlib.Path(raw)
    while not path.exists(): path = path.parent
    free = shutil.disk_usage(path).free
    print(f'Disk budget {path}: {free / 1024**3:.1f} GiB available; need {minimum / 1024**3:.0f} GiB')
    if free < minimum:
        raise SystemExit('Insufficient free disk. Use a larger volume/runner; no system directories are removed automatically.')
PY
}
disk_budget 25
echo 'This builds a pinned LEDE snapshot, NOT a promise of official stable/security support.'
bash "$PROJECT_ROOT/scripts/prepare.sh" "$BUILD_DIR"
# Keep preparation and compilation mutually exclusive. prepare.sh releases its
# lock on return; recheck source/config provenance before accepting artifacts.
exec 9>"$BUILD_DIR.r3g.lock"
flock -n 9 || { echo 'Another prepare/build is using this checkout.' >&2; exit 1; }
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(python3 - "$BUILD_DIR/.r3g-build/prepared.json" <<'PY'
import json, sys
print(int(json.load(open(sys.argv[1]))['source_date_epoch']))
PY
)
JOBS=$(python3 - "$REQUESTED_JOBS" <<'PY'
import os, sys
from pathlib import Path
available_kib = next(int(line.split()[1]) for line in Path('/proc/meminfo').read_text().splitlines()
                     if line.startswith('MemAvailable:'))
# Reserve 1 GiB for the host; allow 2 GiB of available RAM per make job.
memory_jobs = (available_kib // 1024 - 1024) // 2048
if memory_jobs < 1: raise SystemExit('Need at least 3 GiB currently available RAM for a protected build.')
print(min(int(sys.argv[1]), os.cpu_count() or 1, memory_jobs))
PY
)
echo "Parallel jobs: $JOBS (requested $REQUESTED_JOBS, RAM/CPU capped)"
disk_budget 20

python3 "$PROJECT_ROOT/scripts/network-retry.py" --attempts "$DOWNLOAD_ATTEMPTS" \
    --log "$DIAGNOSTICS/download-last.log" download "$BUILD_DIR" "$JOBS"
disk_budget 12
make -C "$BUILD_DIR" -j"$JOBS" V=s BUILD_LOG=1 2>&1 | tee "$DIAGNOSTICS/compile.log"
python3 "$PROJECT_ROOT/scripts/verify-artifacts.py" "$BUILD_DIR" \
    --project "$PROJECT_ROOT" --lock "$PROJECT_ROOT/config/sources.lock.json" \
    --output "$OUTPUT_DIR/firmware" --report "$DIAGNOSTICS/artifact-verification.json"
VERIFIED=1
echo "Verified, allowlisted files: $OUTPUT_DIR/firmware"
echo 'Before flashing: verify bootloader/layout and back up NAND, especially factory calibration.'
