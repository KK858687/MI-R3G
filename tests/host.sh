#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
SRC="$ROOT/package/r3g-ui/src"
BUILD="$ROOT/build/host-tests"
VENDOR="$BUILD/vendor"
PREFIX="$BUILD/stage"
CC="${CC:-cc}"
JOBS="${JOBS:-2}"

die() {
    printf 'host-tests: %s\n' "$*" >&2
    exit 1
}

[[ "$EUID" -ne 0 ]] || die 'Run as an ordinary user, not root or sudo.'
[[ "$(uname -s)" == Linux ]] || die 'Native Linux host required (CI uses Ubuntu 24.04).'
[[ ! -e /etc/openwrt_release && ! -e /etc/openwrt_version ]] ||
    die 'Build on a development host, never on a router.'
[[ "$JOBS" =~ ^[1-9][0-9]*$ ]] || die 'JOBS must be a positive integer.'

for program in "$CC" cmake git pkg-config node python3 sh bash; do
    command -v "$program" >/dev/null 2>&1 || die "Missing command: $program (see tests/README.md)."
done
pkg-config --exists json-c || die 'Missing json-c development package.'
[[ -f "$ROOT/scripts/network-retry.py" && ! -L "$ROOT/scripts/network-retry.py" ]] ||
    die 'Missing trusted read-only network retry helper.'

# Compile/parse only. In particular, do not execute init scripts, Python helpers,
# CGI binaries, UCI, service commands, or anything under the deployed document root.
python3 - "$ROOT" <<'PY'
import ast
import pathlib
import re
import subprocess
import sys

root = pathlib.Path(sys.argv[1])
counts = {"shell": 0, "Python": 0, "JavaScript": 0}
search_roots = [root / "tests", root / "scripts", root / "package" / "r3g-ui" / "files"]
for directory in search_roots:
    if not directory.is_dir():
        continue
    for path in sorted(directory.rglob("*")):
        if not path.is_file() or path.is_symlink() or "__pycache__" in path.parts:
            continue
        with path.open("rb") as stream:
            first_line = stream.readline(256).decode("ascii", errors="replace")
        if path.suffix == ".py" or re.match(r"^#!.*\bpython(?:3(?:\.\d+)?)?(?:\s|$)", first_line):
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
            compile(tree, str(path), "exec")
            counts["Python"] += 1
        elif path.suffix in {".js", ".mjs", ".cjs"}:
            subprocess.run(["node", "--check", str(path)], check=True)
            counts["JavaScript"] += 1
        else:
            shell = re.match(r"^#!\s*(?:/\S*/)?(?:env\s+)?(bash|sh)(?:\s|$)", first_line)
            if shell or path.suffix == ".sh":
                interpreter = shell.group(1) if shell else "sh"
                subprocess.run([interpreter, "-n", str(path)], check=True)
                counts["shell"] += 1
print("Syntax checks: " + ", ".join(f"{count} {name}" for name, count in counts.items()))
PY

mkdir -p -- "$VENDOR" "$PREFIX"
read -r -a json_cflags <<< "$(pkg-config --cflags json-c)"
read -r -a json_libs <<< "$(pkg-config --libs json-c)"
common=(-std=c99 -Wall -Wextra -Werror -g -I"$SRC" "${json_cflags[@]}")
core_sources=("$ROOT/tests/test_core.c" "$SRC/json_util.c" "$SRC/validate.c" "$SRC/request.c")

printf '%s\n' 'Building/running pure host core tests (no CGI or configuration access).'
"$CC" "${common[@]}" -O2 "${core_sources[@]}" "${json_libs[@]}" -o "$BUILD/test_core"
"$BUILD/test_core"

"$CC" "${common[@]}" -O1 -fno-omit-frame-pointer \
    -fsanitize=address,undefined -fno-sanitize-recover=all \
    "${core_sources[@]}" "${json_libs[@]}" -o "$BUILD/test_core_san"
ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}detect_leaks=1:halt_on_error=1:strict_string_checks=1" \
UBSAN_OPTIONS="${UBSAN_OPTIONS:+$UBSAN_OPTIONS:}halt_on_error=1:print_stacktrace=1" \
    "$BUILD/test_core_san"

checkout_fixed() {
    local name="$1" url="$2" revision="$3" destination="$VENDOR/$1"
    if [[ -e "$destination" || -L "$destination" ]]; then
        [[ ! -L "$destination" ]] || die "Refusing a symlink vendor path: $destination"
        [[ -d "$destination/.git" ]] || die "Existing vendor path is not a checkout: $destination"
        [[ "$(git -C "$destination" rev-parse --verify HEAD)" == "$revision" ]] ||
            die "Wrong revision in $destination; refusing to reset existing files."
        [[ -z "$(git -C "$destination" status --porcelain --untracked-files=no)" ]] ||
            die "Tracked changes in $destination; refusing to overwrite them."
    else
        # Publish only a complete pinned checkout. A failed fetch leaves a unique
        # staging directory for inspection, never a broken permanent destination.
        local staging
        staging="$(mktemp -d "$VENDOR/.${name}.fetch.XXXXXX")"
        git init --quiet "$staging"
        git -C "$staging" remote add origin "$url"
        # Retry transient transport failures until cancellation/job deadline;
        # each attempt is bounded. Authentication, missing revisions, integrity
        # and unclassified errors stop immediately, never entering a retry loop.
        if ! GIT_TERMINAL_PROMPT=0 python3 "$ROOT/scripts/network-retry.py" \
                --attempts 0 --log "$BUILD/${name}-fetch.log" fetch "$staging" "$revision"; then
            die "Could not fetch $name; incomplete staging retained at $staging. Rerunning is safe."
        fi
        [[ "$(git -C "$staging" rev-parse --verify "$revision^{commit}")" == "$revision" ]] ||
            die "Fetched $name does not match $revision; staging retained at $staging"
        git -C "$staging" checkout --detach "$revision"
        # GNU mv -T -n never nests into or overwrites a concurrently created path.
        mv -T -n -- "$staging" "$destination"
        [[ ! -e "$staging" ]] || die "Vendor destination appeared; refusing to overwrite $destination"
    fi
    [[ "$(git -C "$destination" rev-parse --verify HEAD)" == "$revision" ]] ||
        die "Failed to pin $name to $revision"
}

checkout_fixed libubox https://github.com/openwrt/libubox.git e7608b69283d919d031d13cc8e21692503f5dbea
checkout_fixed uci https://github.com/openwrt/uci.git 66127cd76c5d0bd46d5a90302cc6110f53a4e2f8

cmake -S "$VENDOR/libubox" -B "$BUILD/libubox" \
    -DCMAKE_C_COMPILER="$CC" -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DCMAKE_INSTALL_PREFIX="$PREFIX" -DBUILD_LUA=OFF -DBUILD_EXAMPLES=OFF -DUNIT_TESTING=OFF
cmake --build "$BUILD/libubox" --parallel "$JOBS"
cmake --install "$BUILD/libubox"

cmake -S "$VENDOR/uci" -B "$BUILD/uci" \
    -DCMAKE_C_COMPILER="$CC" -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DCMAKE_INSTALL_PREFIX="$PREFIX" -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_PREFIX_PATH="$PREFIX" -DCMAKE_INSTALL_RPATH="$PREFIX/lib" \
    -DBUILD_LUA=OFF -DBUILD_EXAMPLES=OFF -DUNIT_TESTING=OFF
cmake --build "$BUILD/uci" --parallel "$JOBS"
cmake --install "$BUILD/uci"

for source in main.c auth.c config.c request.c status.c util.c json_util.c validate.c; do
    [[ -f "$SRC/$source" ]] || die "Backend is incomplete: missing $SRC/$source"
done

# This is a link check of the complete real backend, not a CGI smoke execution.
# Even --version is deliberately not run; no auth/config/service code is invoked.
printf '%s\n' 'Linking complete native r3g-api; the binary will NOT be executed.'
"$CC" "${common[@]}" -O2 -I"$PREFIX/include" \
    "$SRC/"*.c -L"$PREFIX/lib" "-Wl,-rpath,$PREFIX/lib" \
    -luci "${json_libs[@]}" -lcrypt -o "$BUILD/r3g-api"
printf 'Host checks passed. Compile-only CGI artifact: %s\n' "$BUILD/r3g-api"
