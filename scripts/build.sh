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
BUILD_DIR=$(realpath -m -- "${1:-$PROJECT_ROOT/build/openwrt-25.12.7}")
REQUESTED_JOBS=${2:-2}
[[ $REQUESTED_JOBS =~ ^[1-4]$ ]] || { echo 'jobs must be an integer from 1 to 4.' >&2; exit 2; }
DOWNLOAD_ATTEMPTS=${R3G_DOWNLOAD_ATTEMPTS:-0}
[[ $DOWNLOAD_ATTEMPTS =~ ^(0|[1-9][0-9]{0,5})$ ]] || {
    echo 'R3G_DOWNLOAD_ATTEMPTS must be 0 (unlimited) or a positive integer <= 999999.' >&2; exit 2;
}
OUTPUT_DIR=$(realpath -m -- "${R3G_OUTPUT_DIR:-$PROJECT_ROOT/artifacts/$(date -u +%Y%m%dT%H%M%SZ)-$$}")
case "$OUTPUT_DIR/" in
    "$BUILD_DIR/"*|"$PROJECT_ROOT/package/"*|"$PROJECT_ROOT/config/"*|"$PROJECT_ROOT/scripts/"*|"$PROJECT_ROOT/.github/"*)
        echo 'Output must be outside the OpenWrt tree and project source directories.' >&2; exit 1 ;;
esac
[[ ! -e $OUTPUT_DIR && ! -L $OUTPUT_DIR ]] || {
    echo "Output exists: $OUTPUT_DIR. Choose a new output path; nothing was deleted." >&2; exit 1;
}
mkdir -p -- "$OUTPUT_DIR/diagnostics"
DIAGNOSTICS="$OUTPUT_DIR/diagnostics"
exec > >(tee -a "$DIAGNOSTICS/build.log") 2>&1
VERIFIED=0
STARTED=$(date -u +%Y-%m-%dT%H:%M:%SZ)

# Always preserve only named build metadata and regular log files. Do NOT copy
# the whole build tree, signing keys, arbitrary rootfs contents, or raw bin/.
collect_diagnostics() {
    local rc=$?
    trap - EXIT INT TERM
    set +e
    python3 - "$PROJECT_ROOT" "$BUILD_DIR" "$DIAGNOSTICS" "$rc" "$VERIFIED" "$STARTED" <<'PY'
import datetime, hashlib, json, os, pathlib, stat, sys
project, build, out = map(pathlib.Path, sys.argv[1:4])
errors = []


class UnsafeSource(Exception):
    pass


def checked_stat(info, directory=False):
    # Also reject Windows junctions/reparse points in synthetic host tests.
    if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
        raise UnsafeSource('symlink or reparse point')
    if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
        raise UnsafeSource('not a directory' if directory else 'not a regular file')


def source_fd(root, relative, directory=False):
    """Never follow source links. Linux pins each parent with openat/NOFOLLOW."""
    parts = pathlib.PurePosixPath(relative).parts
    if not parts or pathlib.PurePosixPath(relative).is_absolute() or '..' in parts:
        raise UnsafeSource('invalid relative path')
    checked_stat(root.lstat(), directory=True)
    if os.open in os.supports_dir_fd and hasattr(os, 'O_NOFOLLOW'):
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = os.open(root, flags)
        try:
            for index, part in enumerate(parts):
                is_directory = directory or index < len(parts) - 1
                checked_stat(os.stat(part, dir_fd=fd, follow_symlinks=False), is_directory)
                child = os.open(part, flags if is_directory else
                                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
                os.close(fd)
                fd = child
            checked_stat(os.fstat(fd), directory)
            return fd
        except BaseException:
            os.close(fd)
            raise
    # Windows host-only fallback: inspect every component before opening;
    # production is Linux and uses the race-resistant descriptor walk above.
    path = root
    for index, part in enumerate(parts):
        path = path / part
        info = path.lstat()
        checked_stat(info, directory or index < len(parts) - 1)
    if directory:
        return None
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_BINARY', 0))
    actual = os.fstat(fd)
    if (info.st_dev, info.st_ino) != (actual.st_dev, actual.st_ino):
        os.close(fd)
        raise UnsafeSource('source changed while opening')
    return fd


def directory_entries(relative):
    fd = source_fd(build, relative, directory=True)
    try:
        with os.scandir(fd if fd is not None else build / relative) as entries:
            return sorted((entry.name, entry.is_dir(follow_symlinks=False),
                           entry.is_symlink()) for entry in entries)
    finally:
        if fd is not None:
            os.close(fd)


def problem(relative, exc):
    errors.append({'source_relative_path': relative, 'error': type(exc).__name__ + ': ' + str(exc)})


def write_json(name, value):
    try:
        # Fixed new names must never replace build.log/verifier reports or links.
        with (out / name).open('x', encoding='utf-8') as dest:
            dest.write(json.dumps(value, indent=2) + '\n')
    except Exception as exc:
        problem(name, exc)


# Write the original result before any optional collection can fail.
write_json('build-result.json', {
    'exit_code': int(sys.argv[4]), 'artifacts_verified': sys.argv[5] == '1' and sys.argv[4] == '0',
    'started_at_utc': sys.argv[6], 'finished_at_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'runtime_tested': False, 'official_stable_guarantee': False,
})


def copy_existing(root, relative, name):
    opened = False
    try:
        with os.fdopen(source_fd(root, relative), 'rb') as source:
            opened = True
            dest = out / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open('xb') as target:
                while True:
                    chunk = source.read(1024 * 1024)
                    if not chunk:
                        break
                    target.write(chunk)
    except FileNotFoundError as exc:
        if opened:
            problem(relative, exc)
        # Existing evidence can legitimately not have been generated yet.
    except Exception as exc:
        problem(relative, exc)


for root, relative, name in [
    (project, 'config/sources.lock.json', 'sources.lock.json'),
    (project, 'config/r3g.config', 'r3g.config'),
    (build, '.config', 'build.config'),
    (build, '.r3g-build/prepared.json', 'sources.actual.json'),
    (build, '.r3g-build/config-verification.json', 'config-verification.json'),
    (build, '.r3g-build/feeds.actual.buildinfo', 'feeds.actual.buildinfo'),
    (build, '.r3g-build/source-revision.txt', 'source-revision.txt'),
]:
    copy_existing(root, relative, name)
target = 'bin/targets/ramips/mt7621'
for name in ('config.buildinfo', 'feeds.buildinfo', 'version.buildinfo', 'profiles.json'):
    copy_existing(build, target + '/' + name, name)
try:
    for name, is_dir, is_link in directory_entries(target):
        if name.endswith('.manifest'):
            copy_existing(build, target + '/' + name, name)
except FileNotFoundError:
    pass
except Exception as exc:
    problem(target, exc)
for directory, label in [('logs', 'openwrt-logs'), ('.r3g-build/logs', 'prepare-logs')]:
    pending = [(directory, label)]
    while pending:
        relative, destination = pending.pop()
        try:
            for name, is_dir, is_link in directory_entries(relative):
                if is_link:
                    problem(relative + '/' + name, UnsafeSource('symlink'))
                elif is_dir:
                    pending.append((relative + '/' + name, destination + '/' + name))
                else:
                    copy_existing(build, relative + '/' + name, destination + '/' + name)
        except FileNotFoundError:
            pass
        except Exception as exc:
            problem(relative, exc)

# Fixed build graph/generator inputs only: no source glob, Config source chasing,
# package/feed trees, rootfs, keys or raw bin images. Sum of limits = 96 MiB.
# Build #218 measured config-target at 28,156,980 bytes; reallocate the same
# fixed 96 MiB budget (24/24/32/4 MiB plus twelve 1 MiB entries).
# Even all named files copied is NOT proof that all Kconfig sources were captured.
metadata = [
    ('tmp/.packageinfo', 'packageinfo', 24),
    ('tmp/.config-package.in', 'config-package.in', 24),
    ('tmp/.config-target.in', 'config-target.in', 32),
    ('tmp/.config-feeds.in', 'config-feeds.in', 1),
    ('tmp/.targetinfo', 'targetinfo', 4),
    ('Config.in', 'Config.in', 1),
    ('config/Config-build.in', 'Config-build.in', 1),
    ('config/Config-devel.in', 'Config-devel.in', 1),
    ('config/Config-images.in', 'Config-images.in', 1),
    ('config/Config-kernel.in', 'Config-kernel.in', 1),
    ('scripts/package-metadata.pl', 'package-metadata.pl', 1),
    ('scripts/metadata.pm', 'metadata.pm', 1),
    ('scripts/target-metadata.pl', 'target-metadata.pl', 1),
    ('include/toplevel.mk', 'toplevel.mk', 1),
    ('include/scan.mk', 'scan.mk', 1),
    ('include/package-dumpinfo.mk', 'package-dumpinfo.mk', 1),
]
records = []
for relative, name, mib in metadata:
    record = {'source_relative_path': relative, 'destination_relative_path': 'graph-metadata/' + name,
              'max_bytes': mib * 1024**2, 'length': None, 'sha256': None, 'status': 'error'}
    records.append(record)
    try:
        with os.fdopen(source_fd(build, relative), 'rb') as source:
            before = os.fstat(source.fileno())
            record['length'] = before.st_size
            if before.st_size > record['max_bytes']:
                record.update(status='omitted', reason='size_limit')
                problem(relative, ValueError('metadata size limit exceeded; incomplete capture'))
                continue
            data = source.read(record['max_bytes'] + 1)
            after = os.fstat(source.fileno())
            if len(data) > record['max_bytes']:
                record.update(status='omitted', length=len(data), reason='size_limit_during_read')
                problem(relative, ValueError('metadata grew beyond size limit; incomplete capture'))
                continue
            if len(data) != before.st_size or (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                raise ValueError('metadata changed during read; incomplete capture')
        record['sha256'] = hashlib.sha256(data).hexdigest()
        destination = out / 'graph-metadata'
        destination.mkdir(exist_ok=True)
        checked_stat(destination.lstat(), directory=True)
        with (destination / name).open('xb') as dest:
            dest.write(data)
        record.update(status='copied', length=len(data))
    except FileNotFoundError as exc:
        if record['length'] is None:
            record['status'] = 'missing'
        else:
            record['reason'] = type(exc).__name__ + ': ' + str(exc)
            problem(relative, exc)
    except UnsafeSource as exc:
        record.update(status='rejected', reason=str(exc))
        problem(relative, exc)
    except Exception as exc:
        record['reason'] = type(exc).__name__ + ': ' + str(exc)
        problem(relative, exc)
write_json('graph-metadata-manifest.json', {
    'schema_version': 1, 'source_root': 'BUILD_DIR',
    'named_capture_complete': all(record['status'] == 'copied' for record in records),
    'full_graph_verified': False,
    'scope': 'Fixed named inputs only; no transitive Config source discovery or graph acceptance.',
    'files': records, 'collection_errors': errors,
})
if errors:
    print('Diagnostic collection errors: ' + json.dumps(errors), file=sys.stderr)
    raise SystemExit(1)
PY
    local diagnostics_rc=$?
    if (( diagnostics_rc != 0 )); then
        echo "Diagnostic collector failed ($diagnostics_rc); preserving original build exit $rc." >&2
    fi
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
echo 'This builds custom OpenWrt 25.12.7 with a pinned LEDE packages feed, NOT an official image or hardware-test guarantee.'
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

python3 "$PROJECT_ROOT/scripts/vendor-sources.py" "$BUILD_DIR" "$PROJECT_ROOT"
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
