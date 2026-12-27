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

# Always preserve only named build metadata and regular log files. Do NOT copy
# the whole build tree, signing keys, arbitrary rootfs contents, or raw bin/.
collect_diagnostics() {
    local rc=$?
    trap - EXIT INT TERM
    set +e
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
