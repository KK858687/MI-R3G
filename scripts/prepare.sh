#!/usr/bin/env bash
# Prepare the reviewed OpenWrt 25.12.7 custom baseline as a NORMAL user.
# The sole pinned packages feed is retained from LEDE; this is not a stock image.
# Usage: bash scripts/prepare.sh [build-directory]
# No reset, clean, forced checkout, directory deletion, or floating feed update.
# Reuse is intentionally conservative: edited inputs/configuration require a new
# build directory. Keep the old directory for inspection instead of wiping it.
# R3G_FETCH_ATTEMPTS=0 (also in CI): retry transient fetch errors until Ctrl+C/TERM.
# Build/workflow deadlines can cancel retries. Permanent errors stop immediately.
set -Eeuo pipefail
export LC_ALL=C TZ=UTC GIT_TERMINAL_PROMPT=0
PROJECT_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
[[ $# -le 1 ]] || { echo 'Usage: prepare.sh [build-directory]' >&2; exit 2; }
[[ $EUID -ne 0 ]] || { echo 'Do not build OpenWrt as root.' >&2; exit 1; }
[[ -f /etc/os-release ]] || { echo 'Ubuntu 22.04/24.04 is required.' >&2; exit 1; }
# shellcheck source=/dev/null
. /etc/os-release
[[ ${ID:-} == ubuntu && ${VERSION_ID:-} =~ ^(22\.04|24\.04)$ ]] || {
    echo 'Supported build hosts: Ubuntu 22.04 or 24.04 (non-root).' >&2; exit 1;
}
for tool in git make python3 timeout flock gcc g++ perl rsync sha256sum realpath zstd; do
    command -v "$tool" >/dev/null || { echo "Missing host dependency: $tool" >&2; exit 1; }
done
BUILD_DIR=$(realpath -m -- "${1:-$PROJECT_ROOT/build/openwrt-25.12.7}")
[[ $BUILD_DIR != / && $BUILD_DIR != "$PROJECT_ROOT" && $BUILD_DIR != "$HOME" ]] || {
    echo 'Choose a dedicated build directory.' >&2; exit 1;
}
[[ $PROJECT_ROOT != "$BUILD_DIR/"* ]] || {
    echo 'The build directory must not contain the project itself.' >&2; exit 1;
}
case "$BUILD_DIR/" in
    "$PROJECT_ROOT/package/"*|"$PROJECT_ROOT/config/"*|"$PROJECT_ROOT/scripts/"*|"$PROJECT_ROOT/.github/"*|"$PROJECT_ROOT/patches/"*)
        echo 'Do not place the build tree inside source/configuration directories.' >&2; exit 1 ;;
esac
[[ ! $BUILD_DIR =~ [[:space:]] && ! $PROJECT_ROOT =~ [[:space:]] ]] || {
    echo 'OpenWrt build and project paths must not contain whitespace.' >&2; exit 1;
}
for package in r3g-ui r3g-mwan3; do
    [[ -f "$PROJECT_ROOT/package/$package/Makefile" ]] || {
        echo "Missing package/$package/Makefile; finish the custom package first." >&2; exit 1;
    }
done
PROJECT_INPUTS=(
    config/r3g.config
    config/sources.lock.json
    patches/firewall4/900-r3g-nat.patch
    patches/firewall4/901-r3g-dhcp.patch
    patches/miniupnpd/900-r3g-control.patch
    patches/miniupnpd/925-r3g-mapping-wan.patch
    package/r3g-ui/files/etc/r3g-ui/miniupnpd25.init
    package/r3g-ui/files/etc/r3g-ui/miniupnpd25.hotplug
    package/r3g-ui/files/etc/r3g-ui/miniupnpd25.firewall
    scripts/prepare.sh
    scripts/build.sh
    scripts/verify-config.py
    scripts/verify-artifacts.py
    scripts/network-retry.py
    scripts/vendor-sources.py
    vendor/sources/fortify-headers-1.1.tar.zst
    scripts/download-fixes.py
    patches/openwrt/910-r3g-dnsmasq-fortify.patch
    patches/openwrt/911-r3g-selected-downloads.patch
    scripts/node-host.py
    patches/packages/920-r3g-node-host.patch
    patches/packages/910-r3g-smartdns-download.patch
    .github/workflows/build.yml
)
LOCK="$PROJECT_ROOT/config/sources.lock.json"
VERIFY="$PROJECT_ROOT/scripts/verify-config.py"
RETRY="$PROJECT_ROOT/scripts/network-retry.py"
FETCH_ATTEMPTS=${R3G_FETCH_ATTEMPTS:-0}
[[ $FETCH_ATTEMPTS =~ ^(0|[1-9][0-9]{0,5})$ ]] || {
    echo 'R3G_FETCH_ATTEMPTS must be 0 (unlimited) or a positive integer <= 999999.' >&2; exit 2;
}
mapfile -t SOURCES < <(python3 - "$VERIFY" "$LOCK" <<'PY'
import runpy, sys
m = runpy.run_path(sys.argv[1])
lock = m['load_lock'](sys.argv[2])
for source in (lock['upstream'], lock['feeds'][0]):
    print(source['url'])
    print(source['commit'])
PY
)
[[ ${#SOURCES[@]} -eq 4 ]] || { echo 'Invalid source lock.' >&2; exit 1; }
mkdir -p -- "$(dirname -- "$BUILD_DIR")"
exec 9>"$BUILD_DIR.r3g.lock"
flock -n 9 || { echo 'Another prepare/build owns this directory.' >&2; exit 1; }

checkout_locked() {
    local dir=$1 url=$2 commit=$3 head
    if [[ -e $dir && ! -d $dir/.git ]]; then
        [[ -d $dir && ! -L $dir && -z $(find "$dir" -mindepth 1 -maxdepth 1 -print -quit) ]] || {
            echo "Refusing nonempty/non-Git directory: $dir. Choose another build directory." >&2; return 1;
        }
    fi
    [[ ! -L $dir && ! -L $dir/.git ]] || { echo "Refusing symlink checkout: $dir" >&2; return 1; }
    if [[ ! -d $dir/.git ]]; then
        git init --quiet "$dir"
        git -C "$dir" remote add origin "$url"
    fi
    [[ $(git -C "$dir" rev-parse --show-toplevel) == "$dir" &&
       $(git -C "$dir" remote get-url origin) == "$url" ]] || {
        echo "Existing Git directory/origin does not match: $dir" >&2; return 1;
    }
    # Prepared checkouts have exact managed edits. Verify their
    # exact bytes and the complete tracked diff below, before writing anything.
    if ! git -C "$dir" diff --cached --quiet ||
       { ! git -C "$dir" diff --quiet &&
         { [[ ! -f $BUILD_DIR/.r3g-build/prepared.json ]] ||
           [[ $dir != "$BUILD_DIR" && $dir != "$BUILD_DIR/feeds/packages" ]]; }; }; then
        echo "Tracked changes in $dir. Preserve them; use a new build directory." >&2; return 1;
    fi
    if head=$(git -C "$dir" rev-parse --verify HEAD 2>/dev/null); then
        [[ $head == "$commit" ]] || {
            echo "Existing HEAD $head != locked $commit. No reset performed; choose another directory." >&2; return 1;
        }
    else
        [[ -z $(git -C "$dir" ls-files --others --exclude-standard) ]] || {
            echo "Unexpected files in uninitialized checkout $dir; refusing checkout." >&2; return 1;
        }
        # Only fetch is retried; checkout/provenance failures never enter a loop.
        python3 "$RETRY" --attempts "$FETCH_ATTEMPTS" fetch "$dir" "$commit"
        # Initial checkout only, never a forced move of an existing HEAD.
        git -C "$dir" -c advice.detachedHead=false checkout --detach "$commit"
    fi
    [[ $(git -C "$dir" rev-parse HEAD) == "$commit" ]] || return 1
}

checkout_locked "$BUILD_DIR" "${SOURCES[0]}" "${SOURCES[1]}"
STATE="$BUILD_DIR/.r3g-build"

# Check ownership of every file this script might replace. A matching source
# SHA alone is not enough: ignored .config, feed config, UI and overlay may be
# valuable user work. Never merge/delete a different custom package silently.
python3 - "$PROJECT_ROOT" "$BUILD_DIR" "${PROJECT_INPUTS[@]}" <<'PY'
import hashlib, json, pathlib, runpy, subprocess, sys
project, build = map(pathlib.Path, sys.argv[1:3])
expected_inputs = set(sys.argv[3:])
for root in (build / '.r3g-build', build / 'feeds', build / 'package/feeds',
             build / 'target/linux/feeds', project / 'package/r3g-ui', project / 'package/r3g-mwan3'):
    if root.is_symlink(): raise SystemExit(f'Refusing symlink-managed directory: {root}')
state = build / '.r3g-build/prepared.json'
if state.is_symlink() or (state.exists() and not state.is_file()):
    raise SystemExit(f'Refusing unsafe preparation record: {state}')
previous = json.loads(state.read_text()) if state.is_file() else None
if previous is not None:
    lock = json.loads((project / 'config/sources.lock.json').read_text())
    expected_upstream = {key: lock['upstream'][key] for key in ('url', 'commit')}
    if previous.get('schema_version') != 2 or previous.get('upstream') != expected_upstream or 'lede' in previous:
        raise SystemExit('Old or mismatched preparation baseline; preserve it and choose a NEW build directory.')
if any(not (project / name).is_file() or (project / name).is_symlink()
       for name in expected_inputs):
    raise SystemExit('A required project build input is missing or a symlink.')
if previous and set(previous.get('project_inputs', {})) != expected_inputs:
    raise SystemExit('Prepared build input set changed. Preserve it and choose a NEW build directory.')
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def inventory(root):
    result = {}
    for p in sorted(root.rglob('*')):
        if p.is_symlink(): raise SystemExit(f'Refusing symlink in managed tree: {p}')
        if p.is_file(): result[p.relative_to(root).as_posix()] = digest(p)
    return result
if previous:
    for name, expected in previous['project_inputs'].items():
        path = project / name
        if not path.is_file() or digest(path) != expected:
            raise SystemExit(f'Input changed: {name}. Use a NEW build directory; old work is preserved.')
    if previous['ui_files'] != inventory(project / 'package/r3g-ui'):
        raise SystemExit('UI source changed; use a new build directory.')
else:
    for generated in ('build_dir', 'staging_dir', 'bin', 'tmp', '.r3g-build'):
        if (build / generated).exists():
            raise SystemExit(f'Existing unowned {generated}/; use a fresh build directory. Nothing was removed.')
config = build / '.config'
if config.exists() and (config.is_symlink() or not previous or digest(config) != previous['config_sha256']):
    raise SystemExit('Existing .config is not the recorded configuration; no overwrite performed.')
ui = build / 'package/r3g-ui'
if ui.exists() and (ui.is_symlink() or inventory(ui) != inventory(project / 'package/r3g-ui')):
    raise SystemExit('Existing OpenWrt package/r3g-ui differs; no overwrite performed.')
artifacts = runpy.run_path(str(project / 'scripts/verify-artifacts.py'))
mwan3 = artifacts['mwan3_provenance'](project)
dest = build / 'package/r3g-mwan3'
if previous and (previous.get('mwan3') != mwan3 or not dest.is_dir()):
    raise SystemExit('Prepared r3g-mwan3 inputs changed or missing; use a new build directory.')
if dest.is_symlink() or (dest.exists() and artifacts['mwan3_provenance'](build) != mwan3):
    raise SystemExit('Existing OpenWrt package/r3g-mwan3 differs; no overwrite performed.')
if previous:
    for path in (build / 'package/feeds/packages').glob('*'):
        if not path.is_symlink() or not path.resolve().is_relative_to((build / 'feeds/packages').resolve()):
            raise SystemExit(f'Unowned installed package definition {path}; use a fresh build directory.')
expected_feed = ('src-git packages https://github.com/coolsnowwolf/packages.git^'
                 '96f770111db45309b676bfb672a780ec95ef7091\n')
feeds = build / 'feeds.conf'
if feeds.is_symlink() or (feeds.exists() and feeds.read_text() != expected_feed):
    raise SystemExit('Existing feeds.conf differs; no overwrite performed.')
overlay = build / 'files'
if overlay.exists():
    if not previous or inventory(overlay) != previous['overlay_files']:
        raise SystemExit('Existing files/ overlay is not the recorded managed overlay; refusing to replace it.')
for path in (build / 'package/feeds').glob('*'):
    if path.name != 'packages':
        raise SystemExit(f'Unexpected installed feed definitions: {path}. Use a fresh build directory.')
for path in (build / 'feeds').glob('*'):
    if path.name != 'packages' and not path.name.startswith('packages.'):
        raise SystemExit(f'Unexpected cached feed: {path}. Use a fresh build directory.')
if any((build / 'target/linux/feeds').glob('*')):
    raise SystemExit('External target feeds are not permitted.')
allowed = ('package/r3g-ui/', 'package/r3g-mwan3/', '.r3g-build/', 'files/')
connlimit = artifacts['connlimit_provenance'](build, project, installed=bool(previous),
                                            with_download_fixes=bool(previous))
if previous and previous.get('connlimit') != connlimit:
    raise SystemExit('Prepared upstream ct count provenance changed; use a new build directory.')
allowed_exact = {'feeds.conf'}
if previous:
    for key, record in artifacts['firewall4_provenance'](build, project).items():
        if previous.get(key) != record:
            raise SystemExit(f'Prepared firewall4 patch record changed: {key}; use a new build directory.')
        allowed_exact.add(record['path'])
else:
    artifacts['firewall4_patches'](build, project, installed=False)
untracked = subprocess.check_output(['git', '-C', str(build), 'ls-files', '--others',
                                      '--exclude-standard', '-z']).decode().split('\0')
for path in filter(None, untracked):
    if path not in allowed_exact and not path.startswith(allowed):
        raise SystemExit(f'Untracked user file {path}; keep it and choose a new build directory.')
PY
mkdir -p -- "$STATE/logs"
# tee must not inherit fd 9: otherwise its asynchronous shutdown can briefly
# retain the lock after prepare.sh returns to build.sh.
exec > >(exec 9>&-; tee -a "$STATE/logs/prepare.log") 2>&1
echo 'Preparing OpenWrt 25.12.7 with a retained pinned packages feed: custom image, not an official build.'
checkout_locked "$BUILD_DIR/feeds/packages" "${SOURCES[2]}" "${SOURCES[3]}"
python3 - "$VERIFY" "$BUILD_DIR/package/network/services/odhcpd" <<'PY'
import runpy, sys
runpy.run_path(sys.argv[1])['verify_odhcpd_source'](sys.argv[2])
PY
python3 - "$PROJECT_ROOT" "$BUILD_DIR" <<'PY'
import json, pathlib, runpy, sys
project, build = map(pathlib.Path, sys.argv[1:])
artifacts = runpy.run_path(str(project / 'scripts/verify-artifacts.py'))
policy = artifacts['POLICY']
state = build / '.r3g-build/prepared.json'
if state.is_file():
    previous = json.loads(state.read_text())
    if previous.get('download_fixes') != artifacts['download_fixes_provenance'](build, project):
        raise SystemExit('Prepared download fixes changed; use a new build directory.')
    if previous.get('node_host') != artifacts['node_host_provenance'](build, project):
        raise SystemExit('Prepared host Node changed; use a new build directory.')
    if previous.get('miniupnpd') != artifacts['miniupnpd_provenance'](build, project, with_download_fixes=True, with_node_host=True):
        raise SystemExit('Prepared miniupnpd source or patch record changed; use a new build directory.')
    artifacts['check_miniupnpd_feed_links'](build)
    if previous.get('vpn') != artifacts['vpn_provenance'](build, policy.load_lock(project / 'config/sources.lock.json')):
        raise SystemExit('Prepared VPN source or init overlay changed; use a new build directory.')
    packageinfo = artifacts['regular'](build / 'tmp/.packageinfo')
    if previous.get('packageinfo_sha256') != policy.sha256(packageinfo):
        raise SystemExit('Prepared package metadata changed; use a new build directory.')
else:
    patches = artifacts['firewall4_patches'](build, project, installed=False)
    miniupnpd = artifacts['miniupnpd_patch'](build, project, installed=False, with_node_host=True)
    artifacts['download_fixes_provenance'](build, project, installed=False)
    artifacts['apply_connlimit_patch'](build, project)
    for scope in ('base', 'packages'):
        artifacts['DOWNLOAD_FIXES'].apply(build, project, scope)
    artifacts['NODE_HOST'].apply(build, project)
    # This pinned official tree has no firewall4 patches directory. The
    # read-only preflight above already rejects symlinks/unexpected contents.
    (build / artifacts['FW4_PATCH_DIR']).mkdir(exist_ok=True)
    for key, destination in patches.items():
        with destination.open('xb') as output:
            output.write((project / artifacts['FW4_PATCHES'][key]).read_bytes())
    for name in artifacts['MINIUPNPD_PATCHES']:
        destination = miniupnpd.parent / pathlib.Path(name).name
        with destination.open('xb') as output:
            output.write((project / name).read_bytes())
    artifacts['miniupnpd_patch'](build, project, with_download_fixes=True, with_node_host=True)
artifacts['firewall4_patches'](build, project)
artifacts['connlimit_provenance'](build, project, with_download_fixes=True)
PY
python3 - "$PROJECT_ROOT" "$BUILD_DIR" <<'PY'
import pathlib, runpy, shutil, sys
project, build = map(pathlib.Path, sys.argv[1:])
feed = ('src-git packages https://github.com/coolsnowwolf/packages.git^'
        '96f770111db45309b676bfb672a780ec95ef7091\n')
(build / 'feeds.conf').write_bytes(feed.encode())
for name in ('package/r3g-ui', 'package/r3g-mwan3'):
    dest = build / name
    if not dest.exists(): shutil.copytree(project / name, dest)
# The pinned prepare_rootfs copies files/ before postinst, then auto-enables
# every init script with the standard marker. Prevent both enable passes,
# including on the first boot image, without editing any upstream recipe.
artifacts = runpy.run_path(str(project / 'scripts/verify-artifacts.py'))
if artifacts['mwan3_provenance'](project) != artifacts['mwan3_provenance'](build):
    raise SystemExit('r3g-mwan3 copy differs from local source.')
init_dir = build / 'files/etc/init.d'
init_dir.mkdir(parents=True, exist_ok=True)
for name in artifacts['POLICY'].VPN_STOCK_INIT:
    script = init_dir / name
    if script.is_symlink(): raise SystemExit(f'Refusing symlink VPN overlay: {name}')
    script.write_bytes(artifacts['vpn_init_blocker'](name))
    script.chmod(0o755)
for destination, source in artifacts['UPNP25_OVERLAYS'].items():
    script = build / 'files' / destination
    script.parent.mkdir(parents=True, exist_ok=True)
    data = (project / source).read_bytes()
    if script.is_symlink() or (script.exists() and script.read_bytes() != data):
        raise SystemExit(f'Refusing changed UPnP25 overlay: {destination}')
    if not script.exists():
        with script.open('xb') as output: output.write(data)
    script.chmod(0o755)
overlay = build / 'files/etc/uci-defaults/99-r3g-build-offload'
overlay.parent.mkdir(parents=True, exist_ok=True)
overlay.write_bytes(b'''#!/bin/sh
# Hardware forwarding is opt-in only after testing this exact device/layout.
uci -q get 'firewall.@defaults[0]' >/dev/null || exit 1
uci -q set 'firewall.@defaults[0].flow_offloading=0' || exit 1
uci -q set 'firewall.@defaults[0].flow_offloading_hw=0' || exit 1
uci -q commit firewall || exit 1
exit 0
''')
overlay.chmod(0o755)
# Even official public OPKG repositories do not attest to this custom build ABI.
# Keep OPKG and signature checks, but do not offer ABI-incompatible packages for
# this custom kernel/image. Users must supply their exact matching signed repo.
repositories = build / 'files/etc/opkg/distfeeds.conf'
repositories.parent.mkdir(parents=True, exist_ok=True)
repositories.write_bytes(b'''# No public feeds are enabled for this custom R3G Lite build.
# Use only a signed repository produced by the exact same build/ABI.
# Official OpenWrt, ImmortalWrt and unrelated LEDE kernel packages do not match.
''')
repositories.chmod(0o644)
PY
cd -- "$BUILD_DIR"
# Kconfig can print a recursive-dependency error while make exits zero. Keep
# both complete pass logs and fail the pipeline for either that diagnostic or
# a nonzero timeout/make/tee status; configuration failures are never retried.
checked_defconfig() {
    timeout --kill-after=15s 15m make -j1 defconfig 2>&1 |
        tee "$STATE/logs/defconfig-$1.log" |
        awk '{ print } /error: recursive dependency detected/ { cycle = 1 }
             END { if (cycle) exit 1 }'
}
# Index only after applying the kernel package mapping. Reuse requires the same
# patched recipes, project inputs and byte-identical generated package metadata.
if [[ ! -f "$STATE/prepared.json" ]]; then
    # -i indexes the pinned checkout without invoking clone/pull/submodule code.
    timeout --kill-after=15s 20m ./scripts/feeds update -i packages
    timeout --kill-after=15s 20m ./scripts/feeds install -a -p packages
    timeout --kill-after=15s 15m make -j1 prepare-tmpinfo
    python3 "$VERIFY" .config --initialize --package-info tmp/.packageinfo --lock "$LOCK"
    checked_defconfig initialize
    python3 "$VERIFY" .config --prune --package-info tmp/.packageinfo --lock "$LOCK"
    checked_defconfig prune
fi
python3 "$VERIFY" .config --package-info tmp/.packageinfo --lock "$LOCK" \
    --report "$STATE/config-verification.json"

# These are actual checked-out SHAs and actual copied input hashes, not claims
# inferred from a release tag. build.sh ships them with the verified images.
python3 - "$PROJECT_ROOT" "$BUILD_DIR" "${PROJECT_INPUTS[@]}" <<'PY'
import datetime, hashlib, json, pathlib, runpy, subprocess, sys
project, build = map(pathlib.Path, sys.argv[1:3])
inputs = sys.argv[3:]
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def git(root, *args):
    return subprocess.check_output(['git', '-C', str(root), *args], text=True).strip()
def inventory(root):
    return {p.relative_to(root).as_posix(): digest(p) for p in sorted(root.rglob('*')) if p.is_file()}
policy = runpy.run_path(str(project / 'scripts/verify-config.py'))
odhcpd = policy['verify_odhcpd_source'](build / 'package/network/services/odhcpd')
lock = policy['load_lock'](project / 'config/sources.lock.json')
locked_odhcpd = lock['odhcpd']
artifacts = runpy.run_path(str(project / 'scripts/verify-artifacts.py'))
artifacts['check_miniupnpd_feed_links'](build)
mwan3 = artifacts['mwan3_provenance'](project)
if artifacts['mwan3_provenance'](build) != mwan3:
    raise SystemExit('r3g-mwan3 inputs changed during preparation.')
state = build / '.r3g-build'
record = {
    'schema_version': 2, 'prepared_at_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'upstream': {'url': git(build, 'remote', 'get-url', 'origin'), 'commit': git(build, 'rev-parse', 'HEAD')},
    'feeds': [{'name': 'packages', 'url': git(build / 'feeds/packages', 'remote', 'get-url', 'origin'),
               'commit': git(build / 'feeds/packages', 'rev-parse', 'HEAD')}],
    'source_date_epoch': int(git(build, 'show', '-s', '--format=%ct', 'HEAD')),
    'config_sha256': digest(build / '.config'),
    'packageinfo_sha256': digest(build / 'tmp/.packageinfo'),
    'project_inputs': {name: digest(project / name) for name in inputs},
    'ui_files': inventory(build / 'package/r3g-ui'), 'overlay_files': inventory(build / 'files'),
    'mwan3': mwan3,
    **artifacts['firewall4_provenance'](build, project),
    'download_fixes': artifacts['download_fixes_provenance'](build, project),
    'node_host': artifacts['node_host_provenance'](build, project),
    'connlimit': artifacts['connlimit_provenance'](build, project, with_download_fixes=True),
    'miniupnpd': artifacts['miniupnpd_provenance'](build, project, with_download_fixes=True, with_node_host=True),
    'vpn': artifacts['vpn_provenance'](build, lock),
    'odhcpd': {
        **odhcpd,
        'source_date': locked_odhcpd['source_date'],
        'selected_variant': locked_odhcpd['selected_variant'],
    },
    'static_pd': locked_odhcpd['static_pd'],
    'vendor_hnat_selected': False, 'runtime_tested': False,
    'warning': 'Custom OpenWrt 25.12.7 base with a retained pinned LEDE packages feed; not an official image or hardware-test guarantee.'
}
(state / 'prepared.json').write_text(json.dumps(record, indent=2) + '\n')
(state / 'source-revision.txt').write_text(record['upstream']['commit'] + '\n')
(state / 'feeds.actual.buildinfo').write_text(
    f"src-git packages {record['feeds'][0]['url']}^{record['feeds'][0]['commit']}\n")
print('Prepared verified configuration at', build)
PY
