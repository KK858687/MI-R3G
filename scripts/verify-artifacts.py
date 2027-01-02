#!/usr/bin/env python3
"""Fail-closed R3G v1 image checks and allowlisted publication staging.

This verifies the pinned mixed custom OpenWrt build, NOT downloaded firmware.
The full .config, installed opkg status, manifest, profile hashes, separate NAND
kernel and sysupgrade's embedded kernel must agree before anything is staged.
No archives are extracted and no unverified bin/ directory is uploaded.
"""

import argparse
import hashlib
import importlib.util
import io
import json
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zlib
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
# Running verification must not leave cache files in the user's source tree.
sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location("r3g_verify_config", Path(__file__).with_name("verify-config.py"))
POLICY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(POLICY)
DOWNLOAD_SPEC = importlib.util.spec_from_file_location(
    "r3g_download_fixes", Path(__file__).with_name("download-fixes.py"))
DOWNLOAD_FIXES = importlib.util.module_from_spec(DOWNLOAD_SPEC)
DOWNLOAD_SPEC.loader.exec_module(DOWNLOAD_FIXES)
NODE_HOST_SPEC = importlib.util.spec_from_file_location(
    "r3g_node_host", Path(__file__).with_name("node-host.py"))
NODE_HOST = importlib.util.module_from_spec(NODE_HOST_SPEC)
NODE_HOST_SPEC.loader.exec_module(NODE_HOST)
PROFILE = POLICY.PROFILE
LIMIT = 4 * 1024 * 1024
ODHCPD_RECIPE_FIELDS = (
    "source_date", "source_revision", "recipe_sha256", "source_mirror_hash",
    "selected_variant",
)
# Keep the original NAT provenance field for consumers of schema version 1.
FW4_PATCHES = {
    "firewall4_patch": "patches/firewall4/900-r3g-nat.patch",
    "firewall4_dhcp_patch": "patches/firewall4/901-r3g-dhcp.patch",
}
FW4_PATCH_DIR = "package/network/config/firewall4/patches"
MINIUPNPD_PATCH = "patches/miniupnpd/900-r3g-control.patch"
MINIUPNPD_PATCHES = (MINIUPNPD_PATCH, "patches/miniupnpd/925-r3g-mapping-wan.patch")
UPNP25_OVERLAYS = {
    "etc/init.d/miniupnpd": "package/r3g-ui/files/etc/r3g-ui/miniupnpd25.init",
    "etc/hotplug.d/iface/50-miniupnpd": "package/r3g-ui/files/etc/r3g-ui/miniupnpd25.hotplug",
    "usr/share/miniupnpd/firewall4.include": "package/r3g-ui/files/etc/r3g-ui/miniupnpd25.firewall",
}
MINIUPNPD_PATCH_DIR = POLICY.MINIUPNPD_FEED_DIR + "/patches"
MINIUPNPD_PINNED_PATCHES = {
    "010-silence-refresh-nft-cache-callback-error.patch",
    "020-fix-reenable-port-forwarding-private-ipv4.patch",
}
INPUT_NAMES = {
    *FW4_PATCHES.values(), *MINIUPNPD_PATCHES, *UPNP25_OVERLAYS.values(),
    "config/r3g.config", "config/sources.lock.json", "scripts/prepare.sh",
    "scripts/build.sh", "scripts/verify-config.py", "scripts/verify-artifacts.py",
    "scripts/network-retry.py", ".github/workflows/build.yml",
    "scripts/vendor-sources.py", "vendor/sources/fortify-headers-1.1.tar.zst",
    "scripts/download-fixes.py", "patches/openwrt/910-r3g-dnsmasq-fortify.patch",
    "patches/openwrt/911-r3g-selected-downloads.patch",
    "scripts/node-host.py", "patches/packages/920-r3g-node-host.patch",
    "patches/packages/910-r3g-smartdns-download.patch",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def regular(path, maximum=None):
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), f"missing/nonregular file: {path}")
    size = path.stat().st_size
    require(size > 0 and (maximum is None or size <= maximum), f"invalid file size: {path} ({size})")
    return path


def inventory(root):
    result = {}
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), f"symlink in managed input: {path}")
        if path.is_file():
            result[path.relative_to(root).as_posix()] = POLICY.sha256(path)
    return result


def mwan3_provenance(root):
    metadata = POLICY.verify_mwan3_recipe(root)
    directory = root / "package/r3g-mwan3"
    files = inventory(directory)
    require(directory.resolve() == directory and files.get("Makefile") == metadata["recipe_sha256"] and
            "files/etc/config/mwan3" in files and any(p.startswith("patches/") and p.endswith(".patch") for p in files),
            "incomplete or symlinked r3g-mwan3 package")
    return {**metadata, "files": files}


def check_mwan3_archive(build):
    archive = regular(build / "dl" / POLICY.MWAN_ARCHIVE, 8 * 1024 * 1024)
    require(archive.resolve() == archive and POLICY.sha256(archive) == POLICY.MWAN_SOURCE["source_sha256"],
            "r3g-mwan3 source archive hash mismatch")


def git(root, *args):
    output = subprocess.check_output(["git", "-C", str(root), *args], text=True,
                                     stderr=subprocess.PIPE, timeout=30)
    # Leading spaces are meaningful in porcelain's index/worktree status pair.
    return output.rstrip("\n") if "--porcelain=v1" in args else output.strip()


def download_fixes_provenance(build, project, *, installed=True):
    return {scope: DOWNLOAD_FIXES.provenance(build, project, scope, installed=installed)
            for scope in ("base", "packages")}


def node_host_provenance(build, project, *, installed=True):
    return NODE_HOST.provenance(build, project, installed=installed)


def connlimit_provenance(build, project, *, installed=True, with_download_fixes=False):
    """Read-only upstream mapping check plus the exact approved base diff audit.

    installed refers only to the download patch phase: connlimit itself is
    upstream in both phases and must NEVER become a tracked modification.
    """
    require(type(installed) is bool and type(with_download_fixes) is bool,
            "invalid provenance phase")
    record = POLICY.load_lock(project / "config/sources.lock.json")["connlimit"]
    require(record.get("implementation") == "upstream", "ct count must remain upstream")
    changed = git(build, "diff", "--name-only", "-z").removesuffix("\0")
    expected = set()
    if with_download_fixes:
        DOWNLOAD_FIXES.provenance(build, project, "base", installed=installed)
        if installed:
            expected.update(DOWNLOAD_FIXES.BASE_FILES)
    require(not git(build, "diff", "--cached", "--name-only") and not git(build, "diff", "--summary") and
            (set(changed.split("\0")) if changed else set()) == expected,
            "unexpected tracked OpenWrt changes outside the reviewed base download patch")
    for name, hashes in record["files"].items():
        path = regular(build / name)
        require(path.resolve() == path and POLICY.sha256(path) == hashes["sha256"],
                f"ct count Makefile changed or symlinked: {name}")
    return record


def apply_connlimit_patch(build, project):
    """Legacy caller API: verify the upstream implementation without any write."""
    return connlimit_provenance(build, project, installed=False)


def firewall4_patches(build, project, *, installed=True):
    """Allow the pinned Git series followed by the exact ordered project patches."""
    for base, relative in ((project, PurePosixPath("patches/firewall4")),
                           (build, PurePosixPath(FW4_PATCH_DIR).parent)):
        directory = base
        for part in relative.parts:
            directory /= part
            require(directory.is_dir() and not directory.is_symlink(),
                    f"missing/symlink firewall4 directory: {directory}")
    sources = {key: regular(project / name, 65536) for key, name in FW4_PATCHES.items()}
    names = [source.name for source in sources.values()]
    directory = build / FW4_PATCH_DIR
    # This exact official commit has no firewall4 patches directory or series.
    # ls-tree on the parent works even when that child is absent; do not swallow
    # Git errors or accept an arbitrary new upstream patch sequence.
    tracked = git(build, "ls-tree", "--name-only", "HEAD", "--", FW4_PATCH_DIR)
    require(names == sorted(set(names)) and not tracked,
            "unexpected pinned firewall4 patch order")
    expected = set(names) if installed else set()
    require(not directory.is_symlink(), "symlink firewall4 patch directory")
    if not directory.exists():
        require(not installed, "missing installed firewall4 patch directory")
        return {key: directory / source.name for key, source in sources.items()}
    require(directory.is_dir(), "non-directory firewall4 patches")
    require({p.name for p in directory.iterdir()} == expected,
            "missing or unexpected firewall4 patches; preserve this tree and use a new directory")
    for name in expected:
        regular(directory / name)
    targets = {key: directory / source.name for key, source in sources.items()}
    if installed:
        for key, target in targets.items():
            require(POLICY.sha256(target) == POLICY.sha256(sources[key]),
                    f"installed firewall4 patch changed: {target.name}")
    return targets


def firewall4_provenance(build, project):
    return {key: {"path": target.relative_to(build).as_posix(), "sha256": POLICY.sha256(target)}
            for key, target in firewall4_patches(build, project).items()}


def miniupnpd_patch(build, project, *, installed=True, with_download_fixes=False, with_node_host=False):
    """Check the exact pinned feed plus explicitly verified project changes."""
    POLICY.verify_miniupnpd_source(build)
    source = project / MINIUPNPD_PATCH
    for directory in (source.parent.parent, source.parent, build / MINIUPNPD_PATCH_DIR):
        require(directory.is_dir() and not directory.is_symlink(),
                f"missing/symlink miniupnpd patch directory: {directory}")
    for name in MINIUPNPD_PATCHES:
        regular(project / name, 262144)
    directory = build / MINIUPNPD_PATCH_DIR
    target = directory / source.name
    feed = build / "feeds/packages"
    relative = directory.relative_to(feed).as_posix()
    tracked = set(git(feed, "ls-tree", "--name-only", "HEAD:" + relative).splitlines())
    require(tracked == MINIUPNPD_PINNED_PATCHES and all(name < source.name for name in tracked),
            "unexpected pinned miniupnpd patch order")
    targets = {Path(name).name: directory / Path(name).name for name in MINIUPNPD_PATCHES}
    expected_status = {"?? " + p.relative_to(feed).as_posix() for p in targets.values()} if installed else set()
    if with_download_fixes:
        DOWNLOAD_FIXES.provenance(build, project, "packages", installed=installed)
        if installed:
            expected_status.update(" M " + name for name in DOWNLOAD_FIXES.FEED_FILES)
    if with_node_host:
        node_host_provenance(build, project, installed=installed)
        if installed:
            expected_status.update(" M " + PurePosixPath(name).relative_to("feeds/packages").as_posix()
                                   for name in NODE_HOST.FEED_FILES)
    actual_status = git(feed, "-c", "core.quotePath=false", "status", "--porcelain=v1",
                        "--untracked-files=all", "--ignored=matching")
    require(set(actual_status.splitlines()) == expected_status,
            "packages feed contains changes outside the managed miniupnpd patch, or the patch is missing")
    expected = tracked | (set(targets) if installed else set())
    require({p.name for p in directory.iterdir()} == expected,
            "missing or unexpected miniupnpd patch files; use a new build directory")
    for name in expected:
        regular(directory / name)
    if installed:
        for name in MINIUPNPD_PATCHES:
            require(POLICY.sha256(targets[Path(name).name]) == POLICY.sha256(project / name),
                    "installed miniupnpd patch changed: " + name)
    return target


def check_miniupnpd_feed_links(build):
    feed = build / "feeds/packages"
    directory = build / "package/feeds/packages"
    for path in (directory.parent, directory):
        require(path.is_dir() and not path.is_symlink(), f"missing/symlink installed feed directory: {path}")
    for name, target in ((POLICY.MINIUPNPD_PACKAGE, build / POLICY.MINIUPNPD_FEED_DIR),
                         ("libcap-ng", feed / "libs/libcap-ng")):
        link = directory / name
        require(link.is_symlink() and link.resolve() == target.resolve() == target and target.is_dir(),
                f"wrong or missing installed feed link: {name}")


def vpn_init_blocker(name):
    """No init marker: prepare_rootfs must skip the late, unconditional enable pass.

    default_postinst also sources each script via rc.common during offline
    installation. In that case action is set and the arguments are shifted.
    """
    require(name in POLICY.VPN_STOCK_INIT, "unexpected stock VPN service")
    return f'''#!/bin/sh
# R3G Lite manages VPN processes directly. Never start the packaged service.
case "${{action:-${{1:-}}}}" in
    disable|enable)
        rm -f "${{IPKG_INSTROOT:-}}"/etc/rc.d/S??{name} "${{IPKG_INSTROOT:-}}"/etc/rc.d/K??{name} || exit 1
        [ "${{action:-${{1:-}}}}" = disable ] || [ -n "${{IPKG_INSTROOT:-}}" ] || exit 1
        exit 0 ;;
    stop|shutdown) exit 0 ;;
    *) exit 1 ;;
esac
'''.encode("ascii")


def vpn_provenance(build, lock):
    for name, digest in lock["vpn"]["recipes_sha256"].items():
        recipe = regular(build / name, 1024 * 1024)
        require(recipe.resolve() == recipe and POLICY.sha256(recipe) == digest,
                f"VPN recipe changed or symlinked: {name}")
    for name in POLICY.VPN_FEED_DIRS:
        target = build / "feeds/packages" / name
        link = build / "package/feeds/packages" / target.name
        require(link.is_symlink() and link.resolve() == target, f"wrong or missing VPN feed link: {name}")
    for name in POLICY.VPN_STOCK_INIT:
        path = regular(build / "files/etc/init.d" / name, 4096)
        require(path.resolve() == path and path.read_bytes() == vpn_init_blocker(name),
                f"VPN init overlay missing or changed: {name}")
    return lock["vpn"]


def miniupnpd_provenance(build, project, *, with_download_fixes=False, with_node_host=False):
    target = miniupnpd_patch(build, project, with_download_fixes=with_download_fixes,
                           with_node_host=with_node_host)
    overlays = {}
    for destination, source in UPNP25_OVERLAYS.items():
        a, b = regular(build / "files" / destination), regular(project / source)
        require(a.read_bytes() == b.read_bytes(), "UPnP25 overlay changed: " + destination)
        overlays[destination] = POLICY.sha256(b)
    return {
        **POLICY.verify_miniupnpd_source(build),
        "patch": {"path": target.relative_to(build).as_posix(), "sha256": POLICY.sha256(target)},
        "additional_patches": {name: POLICY.sha256(project / name) for name in MINIUPNPD_PATCHES if name != MINIUPNPD_PATCH},
        "mapping25_overlays": overlays,
    }


def check_odhcpd_provenance(build, lock, state):
    """Verify pinned odhcpd recipe provenance and preserve deferred PD status."""
    metadata = lock["odhcpd"]
    record = state.get("odhcpd")
    require(isinstance(record, dict), "missing odhcpd source preparation record")
    require(set(record) == set(ODHCPD_RECIPE_FIELDS),
            "odhcpd preparation record must contain source provenance fields only")
    require(all(isinstance(metadata.get(key), str) and metadata[key]
                for key in ODHCPD_RECIPE_FIELDS),
            "incomplete pinned odhcpd source recipe metadata")
    require(all(record.get(key) == metadata[key] for key in ODHCPD_RECIPE_FIELDS),
            "odhcpd source recipe preparation mismatch")
    static_pd = metadata.get("static_pd")
    require(isinstance(static_pd, dict) and static_pd.get("status") == "deferred" and
            isinstance(static_pd.get("reason"), str) and bool(static_pd["reason"].strip()),
            "pinned static-PD status must remain deferred/unavailable")
    require(state.get("static_pd") == static_pd,
            "prepared static-PD status mismatch")

    recipe = PurePosixPath(metadata["recipe"])
    require(not recipe.is_absolute() and ".." not in recipe.parts and
            recipe.name == "Makefile", "unsafe pinned odhcpd recipe path")
    package_dir = build
    for part in recipe.parts[:-1]:
        package_dir = package_dir / part
        require(package_dir.is_dir() and not package_dir.is_symlink(),
                "missing/symlink odhcpd source directory")
    source = POLICY.verify_odhcpd_source(package_dir)
    require(all(metadata.get(key) == value and record.get(key) == value
                for key, value in source.items()),
            "odhcpd source recipe preparation mismatch")
    require("static_pd" not in record, "static-PD status must be recorded at the preparation top level")
    return {key: record[key] for key in ODHCPD_RECIPE_FIELDS}


def check_provenance(build, project, lock):
    state = json.loads(regular(build / ".r3g-build/prepared.json").read_text())
    require(state.get("schema_version") == 2 and "lede" not in state, "unrecognized preparation record")
    require(state["upstream"]["commit"] == lock["upstream"]["commit"] == git(build, "rev-parse", "HEAD"),
            "actual OpenWrt commit does not match lock/preparation")
    require(state["upstream"]["url"] == lock["upstream"]["url"] == git(build, "remote", "get-url", "origin"),
            "OpenWrt origin does not match lock")
    require(state.get("download_fixes") == download_fixes_provenance(build, project),
            "download fixes preparation record mismatch")
    require(state.get("node_host") == node_host_provenance(build, project),
            "host Node preparation record mismatch")
    require(state.get("connlimit") == connlimit_provenance(build, project, with_download_fixes=True) == lock["connlimit"],
            "ct count patch preparation record mismatch")
    require(len(state["feeds"]) == 1, "unexpected recorded feeds")
    feed, expected = state["feeds"][0], lock["feeds"][0]
    feed_dir = build / "feeds/packages"
    require(feed["name"] == "packages" and feed["commit"] == expected["commit"] == git(feed_dir, "rev-parse", "HEAD"),
            "packages feed commit mismatch")
    require(feed["url"] == expected["url"] == git(feed_dir, "remote", "get-url", "origin"), "feed origin mismatch")
    require(state.get("miniupnpd") == miniupnpd_provenance(build, project, with_download_fixes=True, with_node_host=True),
            "miniupnpd source and patch preparation record mismatch")
    require(state.get("vpn") == vpn_provenance(build, lock), "VPN source or overlay preparation record mismatch")
    require(state["config_sha256"] == POLICY.sha256(build / ".config"), "configuration changed since preparation")
    require(state.get("packageinfo_sha256") == POLICY.sha256(regular(build / "tmp/.packageinfo")),
            "package metadata changed since preparation")
    require(set(state["project_inputs"]) == INPUT_NAMES, "incomplete/unexpected project input provenance")
    for name, digest in state["project_inputs"].items():
        require(PurePosixPath(name).is_absolute() is False and ".." not in PurePosixPath(name).parts,
                "unsafe project input path in preparation record")
        require(POLICY.sha256(regular(project / name)) == digest, f"project input changed: {name}")
    for key, record in firewall4_provenance(build, project).items():
        require(state.get(key) == record, f"firewall4 patch preparation record mismatch: {key}")
    check_odhcpd_provenance(build, lock, state)
    require(inventory(project / "package/r3g-ui") == state["ui_files"] == inventory(build / "package/r3g-ui"),
            "UI inputs changed since preparation")
    require(mwan3_provenance(project) == state.get("mwan3") == mwan3_provenance(build),
            "r3g-mwan3 source inputs changed since preparation")
    check_mwan3_archive(build)
    require(inventory(build / "files") == state["overlay_files"], "rootfs overlay changed since preparation")
    require((build / "feeds.conf").read_text().strip() == lock["feed_syntax"], "unexpected feeds enabled")
    for path in (build / "package/feeds").glob("*"):
        require(path.name == "packages", "unexpected installed feed: " + path.name)
    for path in (build / "package/feeds/packages").glob("*"):
        require(path.is_symlink() and path.resolve().is_relative_to((build / "feeds/packages").resolve()),
                "feed definition does not point into pinned packages: " + path.name)
    check_miniupnpd_feed_links(build)
    require(not any((build / "target/linux/feeds").glob("*")), "external target feed selected")
    require(int(state["source_date_epoch"]) == int(git(build, "show", "-s", "--format=%ct", "HEAD")),
            "source epoch mismatch")
    return state


def parse_manifest(path):
    packages = {}
    for number, line in enumerate(regular(path, 2 * 1024 * 1024).read_text().splitlines(), 1):
        if not line.strip():
            continue
        match = re.fullmatch(r"([A-Za-z0-9_+.-]+) - (\S+)", line)
        require(match is not None, f"malformed manifest line {number}")
        require(match[1] not in packages, f"duplicate manifest package: {match[1]}")
        packages[match[1]] = match[2]
    require(bool(packages), "empty manifest")
    return packages


def parse_status(path):
    """OPKG preserves ABIVersion, but its status writer drops SourceName.

    Description/maintainer text from package metadata is not guaranteed to be
    UTF-8.  Decode replacement text for paragraph parsing, then validate every
    field that participates in publication against the ASCII manifest and
    package-name grammar below.  A bad byte in irrelevant prose must not abort
    an otherwise valid image check; a bad byte in package identity/version
    still fails closed.
    """
    result = {}
    text = regular(path, 16 * 1024 * 1024).read_bytes().decode("utf-8", errors="replace")
    for paragraph in re.split(r"\n\s*\n", text):
        fields = {}
        for line in paragraph.splitlines():
            if line and not line[0].isspace() and ":" in line:
                key, _, value = line.partition(":")
                require(key not in fields, f"duplicate opkg status field: {key}")
                fields[key] = value.strip()
        if not fields or "installed" not in fields.get("Status", "").split():
            continue
        name = fields.get("Package", "")
        require(re.fullmatch(r"[A-Za-z0-9_+.-]+", name) is not None and name not in result,
                "invalid/duplicate installed package")
        # errors="replace" is intentional for prose, but never let a damaged
        # status Version become U+FFFD and later compare equal to a manifest
        # that happens to contain the literal replacement character.
        version = fields.get("Version", "")
        require(bool(version) and "\ufffd" not in version,
                f"invalid installed package version: {name}")
        abi_version = fields.get("ABIVersion", "")
        require("\ufffd" not in abi_version,
                f"invalid installed package ABI version: {name}")
        result[name] = fields
    require(bool(result), "no installed opkg status entries")
    return result


def check_installed(manifest, status):
    require(set(manifest) == set(status), "manifest package set differs from installed rootfs status")
    sources, provides, source_names = set(), set(status), {}
    for name, fields in status.items():
        version = fields.get("Version", "")
        expected_version = manifest[name]
        require("\ufffd" not in version and "\ufffd" not in expected_version and
                version == expected_version,
                f"manifest/rootfs version mismatch: {name}")
        # include/feeds.mk FormatABISuffix is written verbatim as ABIVersion in
        # IPK control and retained by this pinned OPKG's pkg_print_status().
        # Remove only that exact suffix; do not guess using startswith(lib...).
        suffix = fields.get("ABIVersion", "")
        source = name
        if suffix:
            require(re.fullmatch(r"[A-Za-z0-9_+.~-]+", suffix) is not None and
                    name.endswith(suffix) and len(name) > len(suffix), f"invalid ABI suffix: {name}")
            source = name[:-len(suffix)]
        sources.add(source)
        source_names.setdefault(source, set()).add(name)
        for candidate in (name, source):
            require(not POLICY.forbidden_package(candidate),
                    f"forbidden installed package: {candidate}")
        for provide in fields.get("Provides", "").split(","):
            match = re.match(r"\s*([A-Za-z0-9_+.-]+)", provide)
            if match:
                provides.add(match[1])
                require(match[1] != "miniupnpd" or name == POLICY.MINIUPNPD_PACKAGE,
                        f"unexpected installed miniupnpd provider: {name}")
                require(match[1] not in {"mwan3", POLICY.MWAN_PACKAGE},
                        f"unexpected installed mwan3 provider: {name}")
                require(not match[1].startswith(("wireguard", "kmod-wireguard")),
                        f"disabled WireGuard installed provider: {name}")
    required = POLICY.REQUIRED_PACKAGES | POLICY.MINIUPNPD_DEPS
    require(required <= sources,
            "required packages absent from manifest/rootfs: " + ", ".join(sorted(required - sources)))
    daemon = POLICY.MINIUPNPD_PACKAGE
    require(manifest.get(daemon) == POLICY.MINIUPNPD_VERSION and source_names[daemon] == {daemon},
            "unexpected miniupnpd installed package version or ABI name")
    require("miniupnpd" in provides, "miniupnpd virtual provide missing from installed package")
    for name, version in POLICY.VPN_PACKAGE_VERSIONS.items():
        require(source_names[name] == {name} and manifest.get(name) == version,
                f"unexpected VPN installed package version or ABI name: {name}")
    require("ip" in {value.strip() for value in status["ip-full"].get("Provides", "").split(",")},
            "strongswan requires the installed ip-full provider of ip")
    require(source_names[POLICY.MWAN_PACKAGE] == {POLICY.MWAN_PACKAGE} and
            manifest.get(POLICY.MWAN_PACKAGE) == POLICY.MWAN_PACKAGE_VERSION,
            "unexpected r3g-mwan3 installed version or ABI name")
    network_deps = {**POLICY.VPN_DEPS, **POLICY.MWAN_RUNTIME_DEPS,
                    "r3g-ui": POLICY.VPN_UI_DEPS | {POLICY.MWAN_PACKAGE}}
    # OPKG keys include ABI suffixes (e.g. libnetfilter-conntrack3), while the
    # reviewed dependency graph is keyed by unsuffixed package names.
    direct = {name: set() for name in status}
    for name, fields in status.items():
        for dependency in fields.get("Depends", "").split(","):
            if not dependency.strip():
                continue
            alternatives = []
            for alternative in dependency.split("|"):
                match = re.match(r"\s*([A-Za-z0-9_+.-]+)(?:\s|$)", alternative)
                require(match is not None, f"unsupported installed dependency: {name}: {dependency}")
                require(not match[1].startswith(("wireguard", "kmod-wireguard")),
                        f"disabled WireGuard installed dependency: {name}: {match[1]}")
                alternatives.append(match[1])
            require(any(dep in provides for dep in alternatives), f"installed dependency missing: {name}: {dependency}")
            if len(alternatives) == 1:
                direct[name].add(alternatives[0])
    for source in sorted(POLICY.MINIUPNPD_DEPS):
        require(bool(source_names[source] & direct[daemon]),
                f"miniupnpd installed dependency declaration missing: {source}")
    for name in sorted(POLICY.CONNLIMIT_PACKAGES):
        require(source_names[name] == {name}, f"unexpected ct count installed package name: {name}")
    for name, dependencies in POLICY.CONNLIMIT_DEPS.items():
        for dependency in sorted(dependencies | {"kernel"}):
            require(dependency in direct[name], f"ct count installed dependency declaration missing: {name}: {dependency}")
    for name, dependencies in network_deps.items():
        require(len(source_names[name]) == 1, f"ambiguous installed ABI for {name}")
        installed, = source_names[name]
        for dependency in sorted(dependencies):
            accepted = {"ip", "ip-full"} if dependency == "ip" else source_names[dependency]
            require(bool(direct[installed] & accepted), f"installed dependency declaration missing: {name}: {dependency}")
    return sources


def revision_matches(value):
    # getver.sh uses Git's automatic %h width and a revision count relative to a
    # historical commit. Our detached depth=1 fetch legitimately emits r0-<7hex>;
    # a reused full checkout can emit r0+N-<hash>. Full 40-character provenance is
    # checked separately; never assume the release builder's history/abbrev size.
    match = re.fullmatch(r"r[0-9]+(?:\+[0-9]+)?-([0-9a-f]{7,40})", value)
    return match is not None and POLICY.COMMIT.startswith(match[1])


def check_uimage(path, maximum=LIMIT):
    path = regular(path, maximum)
    with path.open("rb") as stream:
        header = stream.read(64)
        require(len(header) == 64, "truncated uImage header")
        magic, hcrc, _, size, _, _, dcrc, os_id, arch, kind, compression, _ = struct.unpack(">7I4B32s", header)
        require(magic == 0x27051956, "kernel is not a legacy uImage")
        require(zlib.crc32(header[:4] + b"\0" * 4 + header[8:]) == hcrc, "uImage header CRC mismatch")
        require(0 < size == path.stat().st_size - 64, "uImage payload length mismatch")
        require((os_id, arch, kind, compression) == (5, 5, 2, 0),
                "uImage must be Linux/MIPS/kernel/uncompressed loader for this R3G baseline")
        crc = 0
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            crc = zlib.crc32(block, crc)
        require(crc == dcrc, "uImage payload CRC mismatch")


def check_fwtool(path, supported_devices=None):
    """Check the real append-metadata format used by sysupgrade -T, not a filename.

    fwtool 04cd252e uses a big-endian 16-byte FWx0 trailer and CRC32 with
    initial ~0 and no final xor. A signature chunk is optional; checking its
    container CRC is NOT signature authentication or proof of a trusted signer.
    """
    with path.open("rb") as stream:
        end = path.stat().st_size
        for index in range(2):  # Optional signature, then the required metadata.
            require(end >= 16, "sysupgrade missing fwtool trailer")
            stream.seek(end - 16)
            trailer = stream.read(16)
            magic, expected_crc, kind, size = struct.unpack(">IIB3xI", trailer)
            require(magic == 0x46577830 and trailer[9:12] == b"\0" * 3,
                    "invalid/missing sysupgrade fwtool trailer")
            maximum = 1024 if kind == 0 else 30 * 1024 + 8
            require(16 < size <= maximum + 16 and size <= end, "invalid fwtool chunk size")
            stream.seek(0)
            remaining, crc = end - 16, 0
            while remaining:
                block = stream.read(min(remaining, 1024 * 1024))
                require(bool(block), "truncated fwtool image")
                crc = zlib.crc32(block, crc)
                remaining -= len(block)
            require((crc ^ 0xFFFFFFFF) == expected_crc, "fwtool CRC mismatch")
            stream.seek(end - size)
            payload = stream.read(size - 16)
            end -= size
            if kind == 0:
                require(index == 0, "unexpected duplicate fwtool signature")
                continue
            require(kind == 1 and payload[:8] == b"\0" * 8, "invalid fwtool metadata header/type")
            metadata = json.loads(payload[8:])
            require(isinstance(metadata, dict), "sysupgrade metadata must be an object")
            require(metadata.get("metadata_version") == "1.1" and metadata.get("compat_version") == "1.1",
                    "wrong sysupgrade metadata/compatibility version")
            version = metadata.get("version", {})
            require(isinstance(version, dict), "sysupgrade version metadata must be an object")
            require(version.get("target") == "ramips/mt7621" and version.get("board") == PROFILE,
                    "wrong sysupgrade metadata target/board")
            require(revision_matches(version.get("revision", "")), "sysupgrade metadata revision mismatch")
            compatible = metadata.get("new_supported_devices", [])
            require(isinstance(compatible, list) and "xiaomi,mi-router-3g" in compatible and
                    all(isinstance(name, str) and "v2" not in name for name in compatible),
                    "wrong sysupgrade metadata supported devices")
            if supported_devices is not None:
                require(set(compatible) == set(supported_devices), "profile/fwtool supported devices differ")
            return end
    raise ValueError("sysupgrade missing fwtool metadata")


def check_sysupgrade(path, kernel, supported_devices=None):
    """A 12 MiB sysupgrade is not a 12 MiB kernel: inspect the tar member."""
    prefix = "sysupgrade-" + PROFILE
    tar_size = check_fwtool(path, supported_devices)
    with tarfile.open(path, mode="r:") as archive:
        entries = {}
        for index, member in enumerate(archive):
            require(index < 16, "unexpectedly large sysupgrade member list")
            name = member.name.rstrip("/")
            parts = PurePosixPath(name)
            require(not parts.is_absolute() and ".." not in parts.parts and
                    (name == prefix or name.startswith(prefix + "/")), "wrong/unsafe sysupgrade board directory")
            require(member.isdir() or member.isfile(), "sysupgrade may not contain symlinks/devices")
            require(member.offset_data + member.size <= tar_size, "sysupgrade member overlaps fwtool metadata")
            require(name not in entries, "duplicate sysupgrade member")
            entries[name] = member
        require(set(entries) <= {prefix, *(prefix + "/" + name for name in ("CONTROL", "kernel", "root"))},
                "unexpected sysupgrade member")
        for name in ("CONTROL", "kernel", "root"):
            require(prefix + "/" + name in entries, f"sysupgrade missing {name}")
        control = entries[prefix + "/CONTROL"]
        require(control.isfile() and control.size <= 4096, "invalid sysupgrade CONTROL")
        require(archive.extractfile(control).read().strip() == ("BOARD=" + PROFILE).encode(), "wrong sysupgrade board")
        embedded = entries[prefix + "/kernel"]
        require(embedded.isfile() and 0 < embedded.size <= LIMIT, "embedded kernel exceeds 4 MiB partition")
        require(hashlib.sha256(archive.extractfile(embedded).read()).hexdigest() == POLICY.sha256(kernel),
                "embedded kernel differs from separate kernel1.bin")
        root = entries[prefix + "/root"]
        require(root.isfile() and root.size > 0, "invalid sysupgrade root filesystem")
        require(root.offset_data + root.size <= tar_size, "sysupgrade root overlaps fwtool metadata")
        require(archive.extractfile(root).read(4) == b"hsqs", "sysupgrade root is not squashfs")
        return embedded.size


def check_images(directory):
    profiles_path = regular(directory / "profiles.json", 4 * 1024 * 1024)
    profiles = json.loads(profiles_path.read_text())
    require(profiles.get("target") == "ramips/mt7621", "wrong profiles target")
    require(profiles.get("arch_packages") == "mipsel_24kc", "wrong package architecture")
    require(revision_matches(profiles.get("version_code", "")), "profiles source revision mismatch")
    require(set(profiles.get("profiles", {})) == {PROFILE}, "profiles must contain ONLY R3G v1, not v2/other devices")
    profile = profiles["profiles"][PROFILE]
    compatible = profile.get("supported_devices", [])
    require("xiaomi,mi-router-3g" in compatible and not any("v2" in name for name in compatible), "wrong device compatible")
    prefix = profile.get("image_prefix", "")
    require(prefix.startswith("openwrt-") and prefix.endswith("ramips-mt7621-" + PROFILE) and
            re.fullmatch(r"[A-Za-z0-9_+.~-]+", prefix), "unexpected image prefix")
    images, seen_types = [], {}
    for image in profile.get("images", []):
        name, kind, fs = image.get("name", ""), image.get("type"), image.get("filesystem")
        allowed = {
            ("kernel1", "squashfs"): prefix + "-squashfs-kernel1.bin",
            ("rootfs0", "squashfs"): prefix + "-squashfs-rootfs0.bin",
            ("sysupgrade", "squashfs"): prefix + "-squashfs-sysupgrade.bin",
            ("kernel", "initramfs"): prefix + "-initramfs-kernel.bin",
        }
        require((kind, fs) in allowed and name == allowed[(kind, fs)], "unexpected/wrong-device image: " + name)
        require(kind not in seen_types, "duplicate image type: " + str(kind))
        path = regular(directory / name, 128 * 1024 * 1024)
        require(re.fullmatch(r"[0-9a-f]{64}", image.get("sha256", "")) is not None, "invalid profile hash")
        require(POLICY.sha256(path) == image["sha256"], "image/profile SHA256 mismatch: " + name)
        seen_types[kind] = path
        images.append(path)
    require({"kernel1", "rootfs0", "sysupgrade"} <= set(seen_types), "missing separate NAND/sysupgrade images")
    kernel = regular(seen_types["kernel1"], LIMIT)
    regular(seen_types["rootfs0"], 0x7580000)
    check_uimage(kernel)
    if "kernel" in seen_types:
        check_uimage(seen_types["kernel"], 128 * 1024 * 1024)
    with seen_types["rootfs0"].open("rb") as stream:
        require(stream.read(4) == b"UBI#", "rootfs0 is not a UBI image")
    for path in directory.iterdir():
        if path.suffix in {".bin", ".itb", ".img"}:
            require(path in images, "unlisted/stale/wrong-device image exists: " + path.name)
    embedded_size = check_sysupgrade(seen_types["sysupgrade"], kernel, compatible)
    return profiles_path, images, kernel.stat().st_size, embedded_size


def check_runtime_repositories(root):
    directory = root / "etc/opkg"
    require(directory.is_dir() and not directory.is_symlink(),
            "runtime OPKG configuration directory is missing or unsafe")
    paths = sorted(directory.glob("*.conf"))
    path = regular(directory / "distfeeds.conf", 65536)
    active = []
    for candidate in paths:
        regular(candidate, 65536)
        for number, line in enumerate(candidate.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.strip()
            if stripped and not stripped.startswith("#") and re.match(r"^src(?:/gz)?\s+", stripped):
                active.append(f"{candidate.name}:{number}")
    require(not active,
            "unrelated runtime OPKG feeds must not be enabled in this custom image: " +
            ", ".join(active))
    return path


def check_miniupnpd_default(build, root):
    # OpenWrt may register the init links during image assembly. The pinned init
    # gates process startup on UCI; compare the rootfs UCI file to the feed.
    shipped = regular(root / "etc/config/upnpd", 65536).read_bytes()
    pinned = regular(build / POLICY.MINIUPNPD_FEED_DIR / "files/upnpd.config", 65536).read_bytes()
    require(shipped == pinned and
            re.findall(rb"(?m)^[ \t]*option[ \t]+enabled[ \t]+(\S+)[ \t]*\r?$", shipped) == [b"0"],
            "miniupnpd rootfs UCI default must match the pinned disabled configuration")


VPN_MODULES = {
    "kmod-ppp": ("CONFIG_PPP", "ppp_generic.ko"),
    # Official kmod-pppox uses CONFIG_PPPOE; the owner is still kmod-pppox.
    "kmod-pppox": ("CONFIG_PPPOE", "pppox.ko"),
    "kmod-mppe": ("CONFIG_PPP_MPPE", "ppp_mppe.ko"),
    "kmod-pptp": ("CONFIG_PPTP", "pptp.ko"),
    "kmod-gre": ("CONFIG_NET_IPGRE_DEMUX", "gre.ko"),
    "kmod-l2tp": ("CONFIG_L2TP", "l2tp_core.ko"),
    "kmod-pppol2tp": ("CONFIG_PPPOL2TP", "l2tp_ppp.ko"),
    "kmod-ipsec": ("CONFIG_XFRM_USER", "xfrm_user.ko"),
    "kmod-ipsec4": ("CONFIG_INET_ESP", "esp4.ko"),
    "kmod-ipsec6": ("CONFIG_INET6_ESP", "esp6.ko"),
    "kmod-crypto-gcm": ("CONFIG_CRYPTO_GCM", "gcm.ko"),
    "kmod-crypto-seqiv": ("CONFIG_CRYPTO_SEQIV", "seqiv.ko"),
    "kmod-nft-xfrm": ("CONFIG_NFT_XFRM", "nft_xfrm.ko"),
}
VPN_PROGRAMS = {
    "ppp": "usr/sbin/pppd", "pptpd": "usr/sbin/pptpd", "xl2tpd": "usr/sbin/xl2tpd",
    "frpc": "usr/bin/frpc", "frps": "usr/bin/frps", "jsonfilter": "usr/bin/jsonfilter",
    "ip-full": "usr/libexec/ip-full", "resolveip": "usr/bin/resolveip",
    "coreutils-stat": "usr/libexec/stat-coreutils",
    "strongswan-charon": "usr/lib/ipsec/charon", "strongswan-swanctl": "usr/sbin/swanctl",
}
VPN_PLUGINS = {
    "ppp-mod-pptp": "usr/lib/pppd/2.5.2/pptp.so",
    "ppp-mod-pppol2tp": "usr/lib/pppd/2.5.2/pppol2tp.so",
    "strongswan": "usr/lib/ipsec/plugins/libstrongswan-nonce.so",
    **{"strongswan-mod-" + name: f"usr/lib/ipsec/plugins/libstrongswan-{name}.so"
       for name in POLICY.STRONGSWAN_PLUGINS},
}
VPN_PROJECT_FILES = {
    "etc/init.d/r3g-vpn": True,
    "etc/uci-defaults/99-r3g-vpn": True,
    "usr/share/firewall4/templates/r3g-vpn.uc": False,
    **dict.fromkeys((f"usr/libexec/r3g-vpn/{name}" for name in
                     ("frp", "pptp", "ppp-common", "l2tp", "ikev2", "wireguard", "ipsec")), True),
}


def check_ui_file(root, project, relative, feature, executable):
    check_owned_file(root, "r3g-ui", relative, feature)
    path = regular(root / relative, 256 * 1024)
    require((not executable or sys.platform == "win32" or path.stat().st_mode & 0o111) and
            path.read_bytes() == regular(project / "package/r3g-ui/files" / relative, 256 * 1024).read_bytes(),
            f"{feature} file differs from project content or permissions: {relative}")


def check_vpn_init(root, project):
    directory = root / "etc/rc.d"
    require(directory.is_dir() and directory.resolve() == directory, "missing or symlinked VPN rc.d directory")
    blocked = set(POLICY.VPN_STOCK_INIT) | {"ipsec"}
    for entry in directory.iterdir():
        if entry.name.startswith(("S", "K")):
            service = re.sub(r"^[SK][0-9]*", "", entry.name)
            require(service not in blocked and (not entry.is_symlink() or
                    (entry.readlink().name not in blocked and entry.resolve().name not in blocked)),
                    f"stock VPN rc.d entry present: {entry.name}")
    for name in POLICY.VPN_STOCK_INIT:
        init = regular(root / "etc/init.d" / name, 4096)
        require(init.resolve() == init and init.read_bytes() == vpn_init_blocker(name),
                f"stock VPN init not blocked: {name}")
    legacy = root / "etc/init.d/ipsec"
    require(not legacy.exists() and not legacy.is_symlink(), "unexpected stock ipsec init script")
    require(not any((root / "etc/r3g-ui").glob("vpn-*.json")), "unexpected preconfigured VPN profile")
    for relative, executable in VPN_PROJECT_FILES.items():
        check_ui_file(root, project, relative, "VPN", executable)
    for name in ("S96r3g-vpn", "K10r3g-vpn"):
        link = directory / name
        require(link.is_symlink() and link.readlink().as_posix() == "../init.d/r3g-vpn",
                f"missing or invalid VPN startup entry: {name}")


def check_vpn_binaries(root):
    for package, relative in [*VPN_PROGRAMS.items(), ("pptpd", "usr/sbin/pptpctrl"), *VPN_PLUGINS.items()]:
        check_owned_file(root, package, relative, "VPN", shared=package in VPN_PLUGINS)


def check_wireguard_disabled(root, version):
    """Bounded absence checks; inspect names only and never follow symlinks.

    Check the standard executable locations, the installed OPKG info directory,
    the module tree (including nested/compressed modules), and final Kconfig.
    The project WG helper is a separate denial entry point, not the wg utility.
    """
    for relative in ("bin", "sbin", "usr/bin", "usr/sbin", "usr/libexec"):
        directory = root / relative
        require(not directory.is_symlink() and
                (not directory.exists() or directory.resolve() == directory),
                f"unsafe WireGuard executable directory: {relative}")
        for name in ("wg", "wg-quick"):
            path = directory / name
            require(not path.exists() and not path.is_symlink(),
                    f"disabled WireGuard executable present: {relative}/{name}")
    for relative in ("usr/lib/opkg/info", "lib/modules"):
        directory = root / relative
        require(not directory.is_symlink() and
                (not directory.exists() or directory.resolve() == directory),
                f"unsafe WireGuard audit directory: {relative}")
        pending, count = [directory] if directory.exists() else [], 0
        while pending:
            for path in pending.pop().iterdir():
                count += 1
                require(count <= 8192, f"WireGuard absence audit exceeds 8192 entries: {relative}")
                name = path.name
                blocked = (name.startswith(("wireguard", "kmod-wireguard")) if relative.endswith("info")
                           else name in {"wireguard.ko", "wireguard.ko.gz", "wireguard.ko.xz", "wireguard.ko.zst"})
                require(not blocked, f"disabled WireGuard artifact present: {path.relative_to(root).as_posix()}")
                # Module subdirectories must not conceal an unchecked tree.
                if relative == "lib/modules":
                    require(not path.is_symlink(), f"symlink in WireGuard module audit: {path}")
                    if path.is_dir():
                        pending.append(path)
    linux = root.parent / "linux-ramips_mt7621" / ("linux-" + version)
    symbols = regular(linux / ".config", 4 * 1024 * 1024).read_bytes().splitlines()
    require(not any(line in {b"CONFIG_WIREGUARD=y", b"CONFIG_WIREGUARD=m"} for line in symbols),
            "disabled WireGuard kernel configuration selected")


def check_owned_file(root, package, relative, feature, *, shared=None):
    path = regular(root / relative)
    require(path.resolve() == path, f"symlink in {feature} file path: {relative}")
    if shared is not None:
        with path.open("rb") as stream:
            header = stream.read(52)
        # MIPS32 LE executables may be PIE. Shared libraries must be ET_DYN.
        valid_types = {(3, 8)} if shared else {(2, 8), (3, 8)}
        require(len(header) == 52 and header[:7] == b"\x7fELF\x01\x01\x01" and
                struct.unpack_from("<HH", header, 16) in valid_types,
                f"invalid {feature} MIPS binary: {relative}")
    listing = regular(root / "usr/lib/opkg/info" / (package + ".list"), 1024 * 1024)
    require(listing.resolve() == listing and ("/" + relative).encode() in listing.read_bytes().splitlines(),
            f"{feature} file absent from installed file list: {package}: {relative}")


MWAN_MODULES = {
    "kmod-nf-conntrack-netlink": ("CONFIG_NF_CT_NETLINK", "nf_conntrack_netlink.ko"),
    "kmod-nft-fib": ("CONFIG_NFT_FIB_INET", "nft_fib_inet.ko"),
    "kmod-nft-nat": ("CONFIG_NFT_NAT", "nft_nat.ko"),
}
MWAN_CORE_MODULES = {
    "nft_ct": ("CONFIG_NFT_CT", "nft_ct.ko"),
    "nft_numgen": ("CONFIG_NFT_NUMGEN", "nft_numgen.ko"),
}
MWAN_FILES = {
    "usr/sbin/mwan3ct": False, "usr/bin/mwan3ipcheck": False, "lib/mwan3/libwrap_mwan3_sockopt.so.1.0": True,
    **dict.fromkeys(("etc/config/mwan3", "etc/init.d/mwan3", "etc/hotplug.d/iface/25-mwan3", "usr/sbin/mwan3",
                     "usr/sbin/mwan3track", "usr/sbin/mwan3rtmon", "lib/mwan3/common.sh", "lib/mwan3/mwan3.sh",
                     "lib/mwan3/mwan3-skeleton.nft", "usr/share/ucode/mwan3/common.uc",
                     "lib/mwan3/mwan3-create-iface-route.uc", "lib/mwan3/mwan3-get-addr.uc",
                     "lib/mwan3/mwan3-list-routes.uc", "lib/mwan3/mwan3-manage-rules.uc")),
}

# OpenWrt registers rc.common services during image assembly. Stock upstream
# scripts must not replace the local opt-in boot and interface-event guards.
MWAN_GUARDS = {
    "etc/init.d/mwan3": (b"boot() {\n\tmwan3_enabled || return 0", b"if ! mwan3_should_start; then\n\t\tstop_service"),
    "lib/mwan3/common.sh": (b'[ "$(uci -q get mwan3.globals.enabled)" = 1 ]',
                           b'[ -f "$MWAN3_STATUS_DIR/active" ] && mwan3_enabled'),
    "etc/hotplug.d/iface/25-mwan3": (b"mwan3_active || exit 0",),
}


def check_mwan3_rootfs(root, project):
    for relative, shared in MWAN_FILES.items():
        check_owned_file(root, POLICY.MWAN_PACKAGE, relative, "multi-WAN", shared=shared)
    for package in POLICY.MWAN_UCODE:
        check_owned_file(root, package, "usr/lib/ucode/" + package.removeprefix("ucode-mod-") + ".so",
                         "multi-WAN", shared=True)
    config = regular(root / "etc/config/mwan3", 65536).read_bytes()
    require(config == regular(project / "package/r3g-mwan3/files/etc/config/mwan3", 65536).read_bytes() and
            re.findall(rb"(?m)^[ \t]*option[ \t]+enabled[ \t]+(\S+)[ \t]*$", config) == [b"'0'"],
            "r3g-mwan3 rootfs must ship the disabled project configuration")
    for relative, guards in MWAN_GUARDS.items():
        script = regular(root / relative, 256 * 1024).read_bytes()
        require(all(guard in script for guard in guards), f"missing r3g-mwan3 startup guard: {relative}")
    for relative in ("usr/share/rpcd/ucode/mwan3", "sbin/rpcd", "usr/sbin/rpcd", "usr/libexec/ip-tiny",
                     "usr/sbin/iptables", "usr/sbin/ip6tables", "usr/sbin/xtables-nft-multi", "usr/sbin/xtables-legacy-multi"):
        path = root / relative
        require(not path.exists() and not path.is_symlink(), f"unexpected multi-WAN runtime file: {relative}")
    ping = root / "bin/ping"
    require(ping.is_symlink() and ping.readlink().as_posix() in ("busybox", "/bin/busybox"),
            "multi-WAN requires the pinned BusyBox /bin/ping applet link")
    check_owned_file(root, "busybox", "bin/busybox", "multi-WAN probe", shared=False)
    check_ui_file(root, project, "usr/sbin/r3g-ddns-update", "DDNS", True)
    check_ui_file(root, project, "lib/preinit/99_20_r3g_ntp", "NTP", False)
    check_ui_file(root, project, "etc/uci-defaults/94-r3g-ntp", "NTP", True)


def check_connlimit_modules(root, version):
    return check_modules(root, version, "ct count", {
        name: (mapping["kconfig"], mapping["file"]) for name, mapping in POLICY.CONNLIMIT_MODULES.items()})


def check_modules(root, version, feature, mappings, owners=None):
    """An unavailable kmod may yield an empty IPK. Check Kbuild and rootfs evidence."""
    linux = root.parent / "linux-ramips_mt7621" / ("linux-" + version)
    config = regular(linux / ".config", 4 * 1024 * 1024)
    symbols = config.read_bytes().splitlines()
    result = {}
    for package, (symbol, filename) in mappings.items():
        key = symbol.encode("ascii")
        values = [s for s in symbols if s.startswith((key + b"=", b"# " + key + b" "))]
        # The generic kernel config builds AES and GCM in. GCM can also
        # become modular; all other reviewed modules must have actual files.
        if package == "kmod-crypto-gcm":
            require(b"CONFIG_CRYPTO_AES=y" in symbols, "missing built-in AES for ESP")
            if values == [key + b"=y"]:
                result[package] = {"kconfig": symbol + "=y"}
                continue
        require(values == [key + b"=m"], f"{feature} kernel configuration mismatch: {package}")
        relative = f"lib/modules/{version}/{filename}"
        module = regular(root / relative, 4 * 1024 * 1024)
        data = module.read_bytes()
        # ELF32, little-endian, ET_REL, EM_MIPS.
        require(module.resolve() == module and len(data) >= 52 and data[:7] == b"\x7fELF\x01\x01\x01" and
                struct.unpack_from("<HH", data, 16) == (1, 8), f"invalid {feature} MIPS module: {module}")
        owner = (owners or {}).get(package, package)
        listing = regular(root / "usr/lib/opkg/info" / (owner + ".list"), 1024 * 1024)
        require(listing.resolve() == listing and ("/" + relative).encode() in listing.read_bytes().splitlines(),
                f"{feature} module absent from installed file list: {package}")
        result[package] = {"path": relative, "sha256": POLICY.sha256(module), "kconfig": symbol + "=m"}
    return result


def verify_build(build, project, lock_path):
    lock = POLICY.load_lock(lock_path)
    regular(build / ".config")
    config = POLICY.parse_config(build / ".config")
    packageinfo = regular(build / "tmp/.packageinfo")
    config_report = POLICY.verify(config, POLICY.parse_packageinfo(packageinfo),
                                  POLICY.parse_config(project / "config/r3g.config"))
    require(config_report["ok"], "; ".join(config_report["errors"]))
    provenance = check_provenance(build, project, lock)
    directory = build / "bin/targets/ramips/mt7621"
    profiles, images, kernel_size, embedded_size = check_images(directory)
    require(json.loads(profiles.read_text()).get("source_date_epoch") == provenance["source_date_epoch"],
            "profiles source epoch mismatch")
    if config.get("CONFIG_TARGET_ROOTFS_INITRAMFS") == "y":
        require(any(path.name.endswith("-initramfs-kernel.bin") for path in images),
                "initramfs was selected but the RAM-boot artifact is missing")
    manifests = list(directory.glob("*.manifest"))
    require(len(manifests) == 1, "exactly one installed manifest is required")
    manifest = manifests[0]
    require(manifest.name in {"openwrt-ramips-mt7621.manifest",
                              json.loads(profiles.read_text())["profiles"][PROFILE]["image_prefix"] + ".manifest"},
            "unexpected manifest filename")
    statuses = list((build / "build_dir").glob("target-*/root-ramips/usr/lib/opkg/status"))
    require(len(statuses) == 1, "exactly one preserved root-ramips opkg status is required")
    repositories = check_runtime_repositories(statuses[0].parents[3])
    check_miniupnpd_default(build, statuses[0].parents[3])
    installed = parse_manifest(manifest)
    sources = check_installed(installed, parse_status(statuses[0]))
    modules = check_connlimit_modules(statuses[0].parents[3], lock["upstream"]["kernel_version"])
    root = statuses[0].parents[3]
    check_wireguard_disabled(root, lock["upstream"]["kernel_version"])
    check_vpn_init(root, project)
    check_vpn_binaries(root)
    check_mwan3_rootfs(root, project)
    mwan_modules = check_modules(root, lock["upstream"]["kernel_version"], "multi-WAN", MWAN_MODULES)
    mwan_modules.update(check_modules(root, lock["upstream"]["kernel_version"], "multi-WAN", MWAN_CORE_MODULES,
                                      dict.fromkeys(MWAN_CORE_MODULES, "kmod-nft-core")))
    mwan_kconfig = root.parent / "linux-ramips_mt7621" / ("linux-" + lock["upstream"]["kernel_version"]) / ".config"
    require(b"CONFIG_IP_MULTIPLE_TABLES=y" in regular(mwan_kconfig, 4 * 1024 * 1024).read_bytes().splitlines(),
            "multi-WAN requires IPv4 policy routing in the final kernel configuration")
    symbols = regular(mwan_kconfig, 4 * 1024 * 1024).read_bytes().splitlines()
    require(all((flag + "=y").encode() in symbols for flag in POLICY.DSA_KERNEL_FLAGS),
            "R3G v1 requires the built-in official MT7530 DSA kernel configuration")
    vpn_modules = check_modules(root, lock["upstream"]["kernel_version"], "VPN", VPN_MODULES)
    require(installed.get("kernel", "").startswith(lock["upstream"]["kernel_version"] + "~") or
            installed.get("kernel", "").startswith(lock["upstream"]["kernel_version"] + "-"), "unexpected kernel package version")
    files = {p.name: p for p in [profiles, manifest, *images]}
    for name in ("config.buildinfo", "feeds.buildinfo", "version.buildinfo"):
        files[name] = regular(directory / name, 4 * 1024 * 1024)
    # Standard feeds.buildinfo uses short SHAs; the additional actual file keeps
    # full SHAs. Refuse missing or additional feeds in the standard metadata too.
    feed_lines = [line for line in files["feeds.buildinfo"].read_text().splitlines()
                  if line.strip() and not line.startswith("#")]
    require(len(feed_lines) == 1, "unexpected feeds.buildinfo feed list")
    match = re.fullmatch(r"src-git packages https://github\.com/coolsnowwolf/packages\.git\^([0-9a-f]{7,40})", feed_lines[0])
    require(match is not None and POLICY.FEED_COMMIT.startswith(match[1]), "feeds.buildinfo revision mismatch")
    require(revision_matches(files["version.buildinfo"].read_text().strip()), "version.buildinfo source revision mismatch")
    for name, path in {
        "build.config": build / ".config", "r3g.config": project / "config/r3g.config",
        "sources.lock.json": lock_path, "sources.actual.json": build / ".r3g-build/prepared.json",
        "source-revision.txt": build / ".r3g-build/source-revision.txt",
        "feeds.actual.buildinfo": build / ".r3g-build/feeds.actual.buildinfo",
        "rootfs-packages.status": statuses[0],
        "runtime-distfeeds.conf": repositories,
    }.items():
        files[name] = regular(path)
    report = {
        "ok": True, "profile": PROFILE, "target": "ramips/mt7621",
        "upstream_commit": provenance["upstream"]["commit"], "feeds": provenance["feeds"],
        "network": lock["network"], "package_manager": lock["package_manager"],
        **{key: provenance[key] for key in FW4_PATCHES},
        "odhcpd": provenance["odhcpd"],
        "download_fixes": provenance["download_fixes"],
        "node_host": provenance["node_host"],
        "miniupnpd": provenance["miniupnpd"],
        "connlimit": provenance["connlimit"], "connlimit_rootfs_modules": modules,
        "vpn": provenance["vpn"], "vpn_rootfs_modules": vpn_modules,
        "mwan3": provenance["mwan3"], "mwan3_rootfs_modules": mwan_modules,
        "static_pd": provenance["static_pd"],
        "kernel_partition_limit_bytes": LIMIT, "kernel1_bytes": kernel_size,
        "sysupgrade_embedded_kernel_bytes": embedded_size,
        "ubi_partition_limit_bytes": 0x7580000,
        "sysupgrade_fwtool_metadata_verified": True, "uimage_crc_verified": True,
        "image_signature_authenticated": False,
        "runtime_public_package_feeds_enabled": False,
        "installed_packages": len(installed), "installed_source_packages": sorted(sources),
        "configuration": config_report,
        "files_sha256": {name: POLICY.sha256(path) for name, path in sorted(files.items())},
        "runtime_tested": False,
        "warning": "Structural build checks only. Verify stock/Breed boot offsets and backup NAND before flashing. Initramfs is RAM-boot only. No official stable guarantee.",
        "profiles_note": "profiles.default_packages lists source defaults, NOT the installed package set; the manifest and rootfs status were audited instead.",
    }
    return report, files


def stage(output, report, files):
    require(not output.exists(), "output directory already exists; use a new empty output path")
    output.parent.mkdir(parents=True, exist_ok=True)
    # Only remove our own temporary directory on failure. Never clean a user's
    # output tree, and expose the firmware directory only after ALL checks pass.
    with tempfile.TemporaryDirectory(prefix=".r3g-verified-", dir=output.parent) as temporary:
        pending = Path(temporary) / "firmware"
        pending.mkdir()
        for name, source in files.items():
            shutil.copyfile(source, pending / name)
            require(POLICY.sha256(pending / name) == report["files_sha256"][name], "file changed while staging: " + name)
        (pending / "verification.json").write_text(json.dumps(report, indent=2) + "\n")
        sums = "".join(f"{POLICY.sha256(p)}  {p.name}\n" for p in sorted(pending.iterdir()))
        (pending / "SHA256SUMS").write_text(sums)
        pending.rename(output)


def self_test():
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        kernel = root / "kernel1.bin"
        data = b"synthetic-test-kernel"
        header = struct.pack(">7I4B32s", 0x27051956, 0, 1, len(data), 0x80001000,
                             0x80001000, zlib.crc32(data), 5, 5, 2, 0, b"synthetic test")
        header = header[:4] + struct.pack(">I", zlib.crc32(header)) + header[8:]
        kernel.write_bytes(header + data)
        image = root / "sysupgrade.bin"
        def make_image(board=PROFILE, payload=None):
            with tarfile.open(image, "w") as archive:
                for name, data in {"CONTROL": ("BOARD=" + board + "\n").encode(),
                                   "kernel": kernel.read_bytes() if payload is None else payload,
                                   "root": b"hsqs-test-rootfs"}.items():
                    member = tarfile.TarInfo("sysupgrade-" + board + "/" + name)
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
            metadata = {
                "metadata_version": "1.1", "compat_version": "1.1",
                "new_supported_devices": ["xiaomi,mi-router-3g"],
                "supported_devices": ["legacy migration warning"],
                "version": {"target": "ramips/mt7621", "board": board, "revision": "r0-9b2171e9"},
            }
            content = image.read_bytes() + b"\0" * 8 + json.dumps(metadata).encode()
            trailer = struct.pack(">IIB3xI", 0x46577830, zlib.crc32(content) ^ 0xFFFFFFFF, 1,
                                  24 + len(json.dumps(metadata).encode()))
            image.write_bytes(content + trailer)
        make_image()
        assert check_sysupgrade(image, kernel) == kernel.stat().st_size
        for board, payload in [(PROFILE + "-v2", None), (PROFILE, b"wrong"), (PROFILE, b"x" * (LIMIT + 1))]:
            make_image(board, payload)
            try:
                check_sysupgrade(image, kernel)
            except ValueError:
                pass
            else:
                raise AssertionError("invalid sysupgrade accepted")
        manifest = root / "test.manifest"
        manifest.write_text("opkg - 1\nopkg - 2\n")
        try:
            parse_manifest(manifest)
        except ValueError:
            pass
        else:
            raise AssertionError("duplicate manifest accepted")
        # Exercise the complete publication gate with synthetic fixture files.
        # Git and the external OpenWrt checkout are simulated. This also tests
        # OPKG's retained ABI fields, package lists and the rootfs kmod gate.
        project, build = root / "project", root / "build"
        project.mkdir()
        build.mkdir()
        input_names = sorted(INPUT_NAMES)
        for name in input_names:
            dest = project / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            if name in MINIUPNPD_PATCHES:
                dest.write_bytes(b"synthetic miniupnpd patch\n")
            else:
                shutil.copyfile(ROOT / name, dest)
        for directory in (project / "package/r3g-ui", build / "package/r3g-ui"):
            directory.mkdir(parents=True, exist_ok=True)
            (directory / "Makefile").write_text("# synthetic test package\n")
            for relative in (*VPN_PROJECT_FILES, "lib/preinit/99_20_r3g_ntp", "etc/uci-defaults/94-r3g-ntp"):
                path = directory / "files" / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"# fixture project file\n")
            updater_source = directory / "files/usr/sbin/r3g-ddns-update"
            updater_source.parent.mkdir(parents=True)
            updater_source.write_bytes(b"#!/bin/sh\n# fixture DDNS updater\n")
        for directory in (project, build):
            shutil.copytree(ROOT / "package/r3g-mwan3", directory / "package/r3g-mwan3")
        for source in UPNP25_OVERLAYS.values():
            path = build / source
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(project / source, path)
        (build / "files").mkdir()
        (build / "files/test-defaults").write_text("# synthetic overlay\n")
        for destination, source in UPNP25_OVERLAYS.items():
            path = build / "files" / destination
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(project / source, path)
        seed = POLICY.parse_config(project / "config/r3g.config")
        config = {**seed, **POLICY.REQUIRED_FLAGS,
                  **{"CONFIG_PACKAGE_" + name: "y" for name in
                     POLICY.REQUIRED_CONFIG_PACKAGES | POLICY.MINIUPNPD_DEPS}}
        (build / ".config").write_bytes("".join(
            f"# {key} is not set\n" if value == "n" else f"{key}={value}\n"
            for key, value in sorted(config.items())).encode())
        selected = {key[len("CONFIG_PACKAGE_"):] for key, value in config.items()
                    if key.startswith("CONFIG_PACKAGE_") and value == "y"}
        fixture_dependencies = {
            name: " ".join(dep if name == "r3g-ui" and dep in {"ppp", "pptpd", "miniupnpd-nftables", "strongswan", "curl", "ddns-scripts", "ddns-scripts-cloudflare", "ddns-scripts-dnspod", "firewall4", "libustream-openssl", "openssl-util", "smartdns", "strongswan-mod-openssl", "strongswan-swanctl"} else "+" + dep
                           for dep in sorted(dependencies))
            for name, dependencies in POLICY.REQUIRED_RUNTIME_DEPENDENCIES.items()
        }
        fixture_dependencies["smartdns"] = "+libopenssl"
        fixture_dependencies["libcurl"] = "+LIBCURL_OPENSSL:libopenssl +ca-bundle"
        daemon = POLICY.MINIUPNPD_PACKAGE
        (build / "tmp").mkdir()
        metadata_lines = []
        for name in sorted(selected):
            repository, source = POLICY.MINIUPNPD_PACKAGE_ORIGINS.get(
                name, ("packages" if name in POLICY.FEED_PACKAGES else "base", f"package/test/{name}/Makefile"))
            origin = f"Repository: {repository}\n"
            if name in POLICY.VPN_PACKAGE_RECIPES:
                source = POLICY.VPN_PACKAGE_RECIPES[name]
            if name in POLICY.MWAN_RECIPES:
                source = POLICY.MWAN_RECIPES[name]
            if name == POLICY.MWAN_PACKAGE:
                origin += f"Version: {POLICY.MWAN_PACKAGE_VERSION}\n"
            if name in POLICY.VPN_PACKAGE_VERSIONS:
                origin += f"Version: {POLICY.VPN_PACKAGE_VERSIONS[name]}\n"
            if name == "kmod-nft-xfrm":
                origin += "Kernel-Config: CONFIG_NFT_XFRM\n"
            if name in POLICY.CONNLIMIT_PACKAGES:
                source, origin = POLICY.KERNEL_RECIPE, ""
            if name in POLICY.CONNLIMIT_MODULES:
                origin += f"Kernel-Config: {POLICY.CONNLIMIT_MODULES[name]['kconfig']}\n"
            miniupnpd_fields = (f"Version: {POLICY.MINIUPNPD_VERSION}\nBuild-Variant: nftables\n"
                                 "Provides: @miniupnpd-nftables-any miniupnpd\n") if name == daemon else "Provides: \n"
            if name == "ip-full":
                miniupnpd_fields = "Provides: @ip-full-any ip\n"
            metadata_lines.append(f"Source-Makefile: {source}\nPackage: {name}\n{origin}"
                                  f"Depends: +libc {fixture_dependencies.get(name, '')}\n{miniupnpd_fields}@@\n")
        (build / "tmp/.packageinfo").write_text("".join(metadata_lines))
        state_dir = build / ".r3g-build"
        state_dir.mkdir()
        lock = POLICY.load_lock(project / "config/sources.lock.json")
        (build / "feeds.conf").write_text(lock["feed_syntax"] + "\n")
        odhcpd_dir = build / PurePosixPath(lock["odhcpd"]["recipe"]).parent
        odhcpd_dir.mkdir(parents=True)
        # The inline bytes are a fixed official recipe fixture, not generated
        # expected hashes or a weakened production source check.
        odhcpd_fixture = '''#
# Copyright (C) 2013-2025 OpenWrt.org
#
# This is free software, licensed under the GNU General Public License v2.
# See /LICENSE for more information.
#

include $(TOPDIR)/rules.mk

PKG_NAME:=odhcpd
PKG_RELEASE:=1

PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL=$(PROJECT_GIT)/project/odhcpd.git
PKG_MIRROR_HASH:=b4a6f6754ac36696f3488781c061db1832385186cc60e54a0ee07d817a2cae23
PKG_SOURCE_DATE:=2026-12-14
PKG_SOURCE_VERSION:=f2d9ebda9e0c3c4d6c725157ea8f09587103a7c5

PKG_MAINTAINER:=Álvaro Fernández Rojas <noltari@gmail.com>
PKG_LICENSE:=GPL-2.0

PKG_ASLR_PIE_REGULAR:=1

include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/cmake.mk

define Package/odhcpd/default
  SECTION:=net
  CATEGORY:=Network
  DEPENDS:=+libjson-c +libubox +libuci +libubus +libnl-tiny
endef

define Package/odhcpd/default/description
 odhcpd is a daemon for serving and relaying IP management protocols to
 configure clients and downstream routers. It tries to follow the RFC 6204
 requirements for IPv6 home routers.
endef

define Package/odhcpd
  $(Package/odhcpd/default)
  TITLE:=OpenWrt DHCPv4/DHCPv6/NDP/RA server
  VARIANT:=full
endef

define Package/odhcpd/description
 $(Package/odhcpd/default/description)

 This is a variant with support for RA, DHCPv4 and DHCPv6. It can also be used
 to relay RA, DHCPv6 and NDP messages between routed (non-bridged) interfaces
 in case no delegated prefixes are available.
endef

define Package/odhcpd-ipv6only
  $(Package/odhcpd/default)
  TITLE:=OpenWrt DHCPv6/NDP/RA server (without DHCPv4)
  VARIANT:=ipv6only
  DEPENDS+=@IPV6
endef

define Package/odhcpd-ipv6only/description
 $(Package/odhcpd/default/description)

 This is a variant with support for RA and DHCPv6. It can also be used to
 relay RA, DHCPv6 and NDP messages between routed (non-bridged) interfaces
 in case no delegated prefixes are available.
endef

CMAKE_OPTIONS += -DUBUS=1

ifeq ($(BUILD_VARIANT),full)
  CMAKE_OPTIONS += -DDHCPV4_SUPPORT=1
endif

define Package/odhcpd/install
\t$(INSTALL_DIR) $(1)/usr/sbin/
\t$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/sbin/odhcpd $(1)/usr/sbin/
\t$(INSTALL_BIN) ./files/odhcpd-update $(1)/usr/sbin/
\t$(INSTALL_DIR) $(1)/etc/init.d
\t$(INSTALL_BIN) ./files/odhcpd.init $(1)/etc/init.d/odhcpd
\t$(INSTALL_DIR) $(1)/etc/uci-defaults
\t$(INSTALL_BIN) ./files/odhcpd.defaults $(1)/etc/uci-defaults/15_odhcpd
endef

Package/odhcpd-ipv6only/install = $(Package/odhcpd/install)

$(eval $(call BuildPackage,odhcpd))
$(eval $(call BuildPackage,odhcpd-ipv6only))
'''
        (odhcpd_dir / "Makefile").write_bytes(odhcpd_fixture.encode("utf-8"))
        odhcpd_source = POLICY.verify_odhcpd_source(odhcpd_dir)
        patch_dir = build / FW4_PATCH_DIR
        patch_dir.mkdir(parents=True)
        patches = {key: patch_dir / Path(name).name for key, name in FW4_PATCHES.items()}
        for key, patch in patches.items():
            shutil.copyfile(project / FW4_PATCHES[key], patch)
        miniupnpd_patch_dir = build / MINIUPNPD_PATCH_DIR
        miniupnpd_patch_dir.mkdir(parents=True)
        feed = build / "feeds/packages"
        miniupnpd_dir = miniupnpd_patch_dir.parent
        cap_ng = feed / "libs/libcap-ng"
        cap_ng.mkdir(parents=True)
        shutil.copyfile(ROOT / "tests/fixtures/miniupnpd-pinned.Makefile", miniupnpd_dir / "Makefile")
        for name in MINIUPNPD_PINNED_PATCHES:
            (miniupnpd_patch_dir / name).write_bytes(b"synthetic tracked patch\n")
        daemon_patch = miniupnpd_patch_dir / Path(MINIUPNPD_PATCH).name
        for name in MINIUPNPD_PATCHES:
            shutil.copyfile(project / name, miniupnpd_patch_dir / Path(name).name)
        default_config = miniupnpd_dir / "files/upnpd.config"
        default_config.parent.mkdir()
        default_config.write_bytes(b"config upnpd config\n\toption enabled 0\n")
        state = {
            "schema_version": 2,
            "connlimit": lock["connlimit"],
            "download_fixes": {scope: {"fixture": "synthetic provenance"}
                               for scope in ("base", "packages")},
            "node_host": {"fixture": "synthetic host Node provenance"},
            "vpn": lock["vpn"],
            "mwan3": mwan3_provenance(project),
            **{key: {"path": patch.relative_to(build).as_posix(), "sha256": POLICY.sha256(patch)}
               for key, patch in patches.items()},
            "upstream": {"url": lock["upstream"]["url"], "commit": POLICY.COMMIT},
            "feeds": [{key: lock["feeds"][0][key] for key in ("name", "url", "commit")}],
            "config_sha256": POLICY.sha256(build / ".config"),
            "packageinfo_sha256": POLICY.sha256(build / "tmp/.packageinfo"),
            "project_inputs": {name: POLICY.sha256(project / name) for name in input_names},
            "ui_files": inventory(project / "package/r3g-ui"),
            "overlay_files": inventory(build / "files"), "source_date_epoch": 1,
            "odhcpd": {
                **{key: lock["odhcpd"][key] for key in (
                    "source_date", "source_revision", "recipe_sha256",
                    "source_mirror_hash", "selected_variant",
                )},
                **odhcpd_source,
            },
            "static_pd": lock["odhcpd"]["static_pd"],
            "miniupnpd": {
                **POLICY.verify_miniupnpd_source(build),
                "patch": {"path": daemon_patch.relative_to(build).as_posix(),
                          "sha256": POLICY.sha256(daemon_patch)},
                "additional_patches": {name: POLICY.sha256(project / name) for name in MINIUPNPD_PATCHES if name != MINIUPNPD_PATCH},
                "mapping25_overlays": {destination: POLICY.sha256(project / source)
                                       for destination, source in UPNP25_OVERLAYS.items()},
            },
        }
        (state_dir / "prepared.json").write_text(json.dumps(state))
        (state_dir / "source-revision.txt").write_text(POLICY.COMMIT + "\n")
        (state_dir / "feeds.actual.buildinfo").write_text(lock["feed_syntax"] + "\n")
        target = build / "bin/targets/ramips/mt7621"
        target.mkdir(parents=True)
        image_prefix = "openwrt-ramips-mt7621-" + PROFILE
        image_entries = []
        make_image()  # Restore the valid synthetic sysupgrade.
        for kind, data in [("kernel1", kernel.read_bytes()), ("rootfs0", b"UBI#test"),
                           ("sysupgrade", image.read_bytes())]:
            name = image_prefix + "-squashfs-" + kind + ".bin"
            (target / name).write_bytes(data)
            image_entries.append({"type": kind, "filesystem": "squashfs", "name": name,
                                  "sha256": POLICY.sha256(target / name)})
        initramfs_name = image_prefix + "-initramfs-kernel.bin"
        (target / initramfs_name).write_bytes(kernel.read_bytes())
        image_entries.append({"type": "kernel", "filesystem": "initramfs", "name": initramfs_name,
                              "sha256": POLICY.sha256(target / initramfs_name)})
        profiles = {"target": "ramips/mt7621", "arch_packages": "mipsel_24kc", "version_code": "r0-9b2171e9",
                    "source_date_epoch": 1,
                    "default_packages": ["luci", "default-settings"],
                    "profiles": {PROFILE: {"image_prefix": image_prefix,
                                "supported_devices": ["xiaomi,mi-router-3g"], "images": image_entries}}}
        (target / "profiles.json").write_text(json.dumps(profiles))
        status_lines, manifest_lines = [], []
        abi_names = {"libubus": "12345", "libjson-c": "12345", "libuuid": "1",
                     "libmnl": "0", "libnftnl": "11", "libnfnetlink": "0", "libucode": "20230711",
                     "libnetfilter-conntrack": "3", "libbpf": "1"}
        network_deps = {**POLICY.VPN_DEPS, **POLICY.MWAN_RUNTIME_DEPS,
                        "r3g-ui": POLICY.VPN_UI_DEPS | {POLICY.MWAN_PACKAGE}}
        for name in sorted(selected | POLICY.IMPLICIT_PACKAGES):
            abi_name = name + abi_names.get(name, "")
            version = {"kernel": "6.12.122-1-test", daemon: POLICY.MINIUPNPD_VERSION}.get(name, "1-test")
            version = POLICY.VPN_PACKAGE_VERSIONS.get(name, version)
            if name == POLICY.MWAN_PACKAGE:
                version = POLICY.MWAN_PACKAGE_VERSION
            abi_field = f"ABIVersion: {abi_names[name]}\n" if name in abi_names else ""
            daemon_fields = ("Provides: miniupnpd\nDepends: " + ", ".join(
                dep + abi_names.get(dep, "") for dep in sorted(POLICY.MINIUPNPD_DEPS)) + "\n") if name == daemon else ""
            if name in POLICY.CONNLIMIT_DEPS:
                daemon_fields = "Depends: kernel (= 6.12.122-1-test), " + ", ".join(sorted(POLICY.CONNLIMIT_DEPS[name])) + "\n"
            if name in network_deps:
                daemon_fields = "Depends: " + ", ".join(
                    dep + abi_names.get(dep, "") for dep in sorted(network_deps[name])) + "\n"
            if name == "ip-full":
                daemon_fields += "Provides: ip\n"
            status_lines.append(f"Package: {abi_name}\n{abi_field}Version: {version}\n"
                                f"{daemon_fields}Status: install user installed\n\n")
            manifest_lines.append(f"{abi_name} - {version}\n")
        status_path = build / "build_dir/target-test/root-ramips/usr/lib/opkg/status"
        status_path.parent.mkdir(parents=True)
        status_path.write_text("".join(status_lines))
        rootfs = status_path.parents[3]
        config_file = rootfs.parent / "linux-ramips_mt7621/linux-6.12.122/.config"
        config_file.parent.mkdir(parents=True)
        modules = {**VPN_MODULES, **MWAN_MODULES, **MWAN_CORE_MODULES}
        config_file.write_bytes(b"CONFIG_NETFILTER_CONNCOUNT=m\nCONFIG_NFT_CONNLIMIT=m\nCONFIG_CRYPTO_AES=y\nCONFIG_IP_MULTIPLE_TABLES=y\n" +
                                b"".join((flag + "=y\n").encode() for flag in POLICY.DSA_KERNEL_FLAGS) +
                                b"".join((symbol + "=m\n").encode() for symbol in sorted({s for s, _ in modules.values()})))
        (status_path.parent / "info").mkdir()
        for package, filename in {**{name: m["file"] for name, m in POLICY.CONNLIMIT_MODULES.items()},
                                  **{name: m[1] for name, m in modules.items()}}.items():
            module = rootfs / "lib/modules/6.12.122" / filename
            module.parent.mkdir(parents=True, exist_ok=True)
            module.write_bytes(struct.pack("<16sHH32x", b"\x7fELF\x01\x01\x01", 1, 8))
            owner = "kmod-nft-core" if package in MWAN_CORE_MODULES else package
            listing = status_path.parent / "info" / (owner + ".list")
            with listing.open("a") as stream:
                stream.write("/" + module.relative_to(rootfs).as_posix() + "\n")
        for package, relative in {**VPN_PROGRAMS, **VPN_PLUGINS}.items():
            binary = rootfs / relative
            binary.parent.mkdir(parents=True, exist_ok=True)
            binary.write_bytes(struct.pack("<16sHH32x", b"\x7fELF\x01\x01\x01", 3, 8))
            (status_path.parent / "info" / (package + ".list")).write_text("/" + relative + "\n")
        shutil.copyfile(rootfs / "usr/sbin/pptpd", rootfs / "usr/sbin/pptpctrl")
        (status_path.parent / "info/pptpd.list").write_text("/usr/sbin/pptpd\n/usr/sbin/pptpctrl\n")
        (rootfs / "etc/rc.d").mkdir(parents=True)
        (rootfs / "etc/init.d").mkdir()
        for name in POLICY.VPN_STOCK_INIT:
            (rootfs / "etc/init.d" / name).write_bytes(vpn_init_blocker(name))
        (rootfs / "etc/uci-defaults").mkdir()
        project_files = {**VPN_PROJECT_FILES, "lib/preinit/99_20_r3g_ntp": False, "etc/uci-defaults/94-r3g-ntp": True}
        for relative, executable in project_files.items():
            path = rootfs / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(project / "package/r3g-ui/files" / relative, path)
            path.chmod(0o755 if executable else 0o644)
        for name in ("S96r3g-vpn", "K10r3g-vpn"):
            (rootfs / "etc/rc.d" / name).symlink_to("../init.d/r3g-vpn")
        repository_path = status_path.parents[3] / "etc/opkg/distfeeds.conf"
        repository_path.parent.mkdir(parents=True)
        repository_path.write_text("# Synthetic fixture: public repositories disabled.\n")
        upnpd = status_path.parents[3] / "etc/config/upnpd"
        upnpd.parent.mkdir()
        shutil.copyfile(default_config, upnpd)
        for relative, shared in MWAN_FILES.items():
            path = rootfs / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            if shared is None:
                path.write_bytes(b"synthetic multi-WAN file\n" + b"\n".join(MWAN_GUARDS.get(relative, ())))
            else:
                shutil.copyfile(rootfs / "usr/sbin/pptpd", path)
        shutil.copyfile(project / "package/r3g-mwan3/files/etc/config/mwan3", rootfs / "etc/config/mwan3")
        (status_path.parent / "info/r3g-mwan3.list").write_text("".join("/" + path + "\n" for path in MWAN_FILES))
        updater = "usr/sbin/r3g-ddns-update"
        shutil.copyfile(project / "package/r3g-ui/files" / updater, rootfs / updater)
        (rootfs / updater).chmod(0o755)
        (status_path.parent / "info/r3g-ui.list").write_text("".join(f"/{path}\n" for path in (*project_files, updater)))
        launcher = rootfs / "bin/busybox"
        launcher.parent.mkdir()
        shutil.copyfile(rootfs / "usr/sbin/pptpd", launcher)
        (rootfs / "bin/ping").symlink_to("busybox")
        (status_path.parent / "info/busybox.list").write_text("/bin/busybox\n/bin/ping\n")
        (rootfs / "usr/lib/ucode").mkdir()
        for name in POLICY.MWAN_UCODE:
            relative = "usr/lib/ucode/" + name.removeprefix("ucode-mod-") + ".so"
            shutil.copyfile(rootfs / "usr/sbin/pptpd", rootfs / relative)
            (status_path.parent / "info" / (name + ".list")).write_text("/" + relative + "\n")
        (target / "openwrt-ramips-mt7621.manifest").write_text("".join(manifest_lines))
        (target / "config.buildinfo").write_bytes((build / ".config").read_bytes())
        (target / "feeds.buildinfo").write_text("src-git packages " + lock["feeds"][0]["url"] + "^96f7701\n")
        (target / "version.buildinfo").write_text("r0-9b2171e9\n")
        original_git = git
        original_connlimit = connlimit_provenance
        original_download_fixes = download_fixes_provenance
        original_download_leaf = DOWNLOAD_FIXES.provenance
        original_node_host = node_host_provenance
        original_vpn = vpn_provenance
        original_mwan_archive = check_mwan3_archive
        original_check_links = check_miniupnpd_feed_links
        git_status = "\n".join(sorted({*("?? " + (miniupnpd_patch_dir / Path(name).name).relative_to(feed).as_posix()
                                        for name in MINIUPNPD_PATCHES),
                                     *(" M " + name for name in DOWNLOAD_FIXES.FEED_FILES),
                                     *(" M " + PurePosixPath(name).relative_to("feeds/packages").as_posix()
                                       for name in NODE_HOST.FEED_FILES)}))

        def fixture_git(directory, *args):
            if directory == build and args == ("ls-tree", "--name-only", "HEAD", "--", FW4_PATCH_DIR):
                return ""
            if directory == feed and args[:2] == ("ls-tree", "--name-only"):
                return "\n".join(sorted(MINIUPNPD_PINNED_PATCHES))
            if directory == feed and args[:3] == ("-c", "core.quotePath=false", "status"):
                return git_status
            if args == ("rev-parse", "HEAD"):
                return POLICY.COMMIT if directory == build else POLICY.FEED_COMMIT
            if args == ("remote", "get-url", "origin"):
                return lock["upstream"]["url"] if directory == build else lock["feeds"][0]["url"]
            if args == ("show", "-s", "--format=%ct", "HEAD"):
                return "1"
            if args[0] in {"diff", "status"}:
                return ""
            raise AssertionError("unexpected Git operation in fixture")

        globals()["git"] = fixture_git
        globals()["connlimit_provenance"] = lambda directory, project, **options: lock["connlimit"]
        globals()["download_fixes_provenance"] = lambda directory, project: state["download_fixes"]
        DOWNLOAD_FIXES.provenance = lambda directory, project, scope, **options: state["download_fixes"][scope]
        fixture_node_host = dict(state["node_host"])
        globals()["node_host_provenance"] = lambda directory, project, **options: fixture_node_host
        globals()["vpn_provenance"] = lambda directory, metadata: lock["vpn"]
        globals()["check_mwan3_archive"] = lambda directory: None  # Offline; no upstream tarball in this fixture.
        # The Windows test runner may lack permission to create symlinks. Link
        # ownership is checked by preparation and by production verification.
        globals()["check_miniupnpd_feed_links"] = lambda directory: None
        try:
            report, files = verify_build(build, project, project / "config/sources.lock.json")
            assert report["ok"] and report["runtime_tested"] is False
            assert report["static_pd"] == lock["odhcpd"]["static_pd"]
            assert "static_pd" not in report["odhcpd"]
            for key in ("firewall4_patch", "firewall4_dhcp_patch"):
                assert report[key] == state[key]
            assert report["miniupnpd"] == state["miniupnpd"]
            assert report["connlimit"] == state["connlimit"]
            assert report["download_fixes"] == state["download_fixes"]
            assert report["node_host"] == state["node_host"]
            for bad in (None, {}, {"fixture": "changed host Node provenance"}):
                (state_dir / "prepared.json").write_text(json.dumps({**state, "node_host": bad}))
                try:
                    check_provenance(build, project, lock)
                except ValueError as exc:
                    assert "host Node" in str(exc)
                else:
                    raise AssertionError("host Node preparation record drift accepted")
            (state_dir / "prepared.json").write_text(json.dumps(state))
            assert report["connlimit_rootfs_modules"].keys() == POLICY.CONNLIMIT_MODULES.keys()
            assert report["vpn_rootfs_modules"].keys() == POLICY.VPN_KMODS
            assert report["vpn"] == state["vpn"]
            assert report["mwan3"] == state["mwan3"]
            assert report["mwan3_rootfs_modules"].keys() == (MWAN_MODULES | MWAN_CORE_MODULES).keys()
            for path in (rootfs / "etc/config/mwan3", rootfs / "usr/lib/ucode/rtnl.so",
                         *(rootfs / name for name in MWAN_GUARDS),
                         rootfs / "lib/modules/6.12.122/nft_fib_inet.ko", rootfs / "usr/lib/opkg/info/r3g-mwan3.list",
                         rootfs / "usr/sbin/mwan3ct", rootfs / "usr/sbin/r3g-ddns-update",
                         rootfs / "lib/modules/6.12.122/nft_numgen.ko", next((build / "package/r3g-mwan3/patches").glob("*.patch"))):
                original_bytes = path.read_bytes()
                path.write_bytes(b"drift")
                try:
                    verify_build(build, project, project / "config/sources.lock.json")
                except ValueError as exc:
                    assert any(label in str(exc) for label in ("mwan3", "multi-WAN", "DDNS"))
                else:
                    raise AssertionError(f"multi-WAN drift accepted: {path.name}")
                path.write_bytes(original_bytes)
            for path in (rootfs / "usr/sbin/pptpctrl", rootfs / VPN_PLUGINS["strongswan-mod-openssl"],
                         rootfs / "usr/lib/opkg/info/ppp.list"):
                original_bytes = path.read_bytes()
                path.write_bytes(b"drift")
                try:
                    verify_build(build, project, project / "config/sources.lock.json")
                except ValueError as exc:
                    assert "VPN" in str(exc)
                else:
                    raise AssertionError(f"VPN rootfs drift accepted: {path.name}")
                path.write_bytes(original_bytes)
            for relative in ("usr/bin/wg", "lib/modules/6.12.122/wireguard.ko",
                             "usr/lib/opkg/info/wireguard-tools.list"):
                path = rootfs / relative
                path.write_bytes(b"disabled WG leakage fixture")
                try:
                    verify_build(build, project, project / "config/sources.lock.json")
                except ValueError as exc:
                    assert "WireGuard" in str(exc)
                else:
                    raise AssertionError(f"disabled WG artifact accepted: {relative}")
                path.unlink()
            for bad_status in ("", "M  net/other/Makefile", git_status + "\n?? net/extra",
                               git_status + "\n!! net/ignored"):
                expected_status, git_status = git_status, bad_status
                try:
                    check_provenance(build, project, lock)
                except ValueError as exc:
                    assert "packages feed contains changes" in str(exc)
                else:
                    raise AssertionError("unexpected feed changes accepted")
                git_status = expected_status
            for changed in (daemon_patch, miniupnpd_dir / "Makefile", upnpd):
                original_bytes = changed.read_bytes()
                changed.write_bytes(b"drift\n")
                try:
                    verify_build(build, project, project / "config/sources.lock.json")
                except ValueError as exc:
                    assert "miniupnpd" in str(exc)
                else:
                    raise AssertionError(f"miniupnpd provenance drift accepted: {changed.name}")
                changed.write_bytes(original_bytes)
            for key, patch in patches.items():
                for change in ("edit", "extra", "missing", "record"):
                    extra = patch_dir / "series"
                    if change == "edit":
                        patch.write_bytes(b"drift")
                    elif change == "extra":
                        extra.write_text(patch.name)
                    elif change == "record":
                        (state_dir / "prepared.json").write_text(json.dumps({**state, key: None}))
                    else:
                        patch.unlink()
                    try:
                        check_provenance(build, project, lock)
                    except ValueError as exc:
                        assert "firewall4" in str(exc)
                    else:
                        raise AssertionError(f"firewall4 patch drift accepted: {key}, {change}")
                    if extra.exists():
                        extra.unlink()
                    shutil.copyfile(project / FW4_PATCHES[key], patch)
                    (state_dir / "prepared.json").write_text(json.dumps(state))
            published = root / "published"
            stage(published, report, files)
            assert (published / "SHA256SUMS").is_file()
            try:
                stage(published, report, files)
            except ValueError:
                pass
            else:
                raise AssertionError("existing publication directory overwritten")
            packageinfo = build / "tmp/.packageinfo"
            original_metadata = packageinfo.read_text()
            for name in sorted(POLICY.FEED_PACKAGES):
                for location in ("base", ""):
                    changed = original_metadata.replace(
                        f"Package: {name}\nRepository: packages\n",
                        f"Package: {name}\n" + (f"Repository: {location}\n" if location else ""))
                    assert changed != original_metadata
                    packageinfo.write_text(changed)
                    try:
                        verify_build(build, project, project / "config/sources.lock.json")
                    except ValueError as exc:
                        assert "reviewed feed package" in str(exc) and name in str(exc)
                    else:
                        raise AssertionError("synthetic feed package with wrong/missing ownership accepted: " + name)
            packageinfo.write_text(original_metadata)
            installed_manifest = parse_manifest(target / "openwrt-ramips-mt7621.manifest")
            installed_status = parse_status(status_path)
            assert POLICY.ALLOWED_PINNED_DDNS_PACKAGES <= check_installed(installed_manifest, installed_status)
            missing_cases = (POLICY.ALLOWED_PINNED_DDNS_PACKAGES | POLICY.IMPLICIT_PACKAGES | POLICY.CONNLIMIT_PACKAGES |
                             POLICY.VPN_PACKAGES | POLICY.MWAN_PACKAGES | {daemon} | POLICY.MINIUPNPD_DEPS)
            for name in sorted(dep + abi_names.get(dep, "") for dep in missing_cases):
                missing_manifest, missing_status = dict(installed_manifest), dict(installed_status)
                del missing_manifest[name]
                del missing_status[name]
                try:
                    check_installed(missing_manifest, missing_status)
                except ValueError as exc:
                    expected_name = next((source for source, suffix in abi_names.items()
                                          if name == source + suffix), name)
                    assert "required packages absent" in str(exc) and expected_name in str(exc)
                else:
                    raise AssertionError("missing required package accepted: " + name)
            for name in ("ddns", "ddns-scripts-utils", "ddns-scripts-dnspod-v3",
                         "mwan3", "iptables-nft", "ip6tables", "libiptext6", "rpcd-mod-ucode", "ip-tiny",
                         "ddns-scripts-cloudflare-extra", "ddns-scripts-aliyun",
                         "miniupnpd", "miniupnpd-iptables", "miniupnpd-nftables-extra", "luci-app-ddns", "firewall"):
                try:
                    check_installed({**installed_manifest, name: "1-test"},
                                    {**installed_status, name: {"Version": "1-test"}})
                except ValueError as exc:
                    assert "forbidden installed package" in str(exc) and name in str(exc)
                else:
                    raise AssertionError("forbidden installed package accepted: " + name)
            profiles["profiles"][PROFILE + "-v2"] = profiles["profiles"][PROFILE]
            (target / "profiles.json").write_text(json.dumps(profiles))
            try:
                verify_build(build, project, project / "config/sources.lock.json")
            except ValueError:
                pass
            else:
                raise AssertionError("v2 profile accepted")
        finally:
            globals()["git"] = original_git
            globals()["connlimit_provenance"] = original_connlimit
            globals()["download_fixes_provenance"] = original_download_fixes
            DOWNLOAD_FIXES.provenance = original_download_leaf
            globals()["node_host_provenance"] = original_node_host
            globals()["vpn_provenance"] = original_vpn
            globals()["check_mwan3_archive"] = original_mwan_archive
            globals()["check_miniupnpd_feed_links"] = original_check_links
    print("verify-artifacts: self-tests passed (synthetic images, not a firmware build)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", nargs="?", type=Path, default=ROOT / "build/openwrt-25.12.7")
    parser.add_argument("--project", type=Path, default=ROOT)
    parser.add_argument("--lock", type=Path, default=ROOT / "config/sources.lock.json")
    parser.add_argument("--output", type=Path, help="New directory for verified, allowlisted publishable files")
    parser.add_argument("--report", type=Path, help="Diagnostic JSON; written even when verification fails")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    report = {"ok": False, "runtime_tested": False}
    try:
        report, files = verify_build(args.build_dir.resolve(), args.project.resolve(), args.lock.resolve())
        if args.output:
            stage(args.output.resolve(), report, files)
        print("Verified R3G v1 build artifacts; no flash/boot/radio test is claimed.")
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, subprocess.SubprocessError) as exc:
        report = {"ok": False, "errors": [str(exc)], "runtime_tested": False}
        print("Artifact verification failed: " + str(exc), file=sys.stderr)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + "\n")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
