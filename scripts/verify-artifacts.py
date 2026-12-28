#!/usr/bin/env python3
"""Fail-closed R3G v1 image checks and allowlisted publication staging.

This verifies a local LEDE build, NOT an arbitrary firmware downloaded elsewhere.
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
PROFILE = POLICY.PROFILE
LIMIT = 4 * 1024 * 1024
ODHCPD_RECIPE_FIELDS = (
    "source_date", "source_revision", "recipe_sha256", "source_mirror_hash",
    "selected_variant",
)
INPUT_NAMES = {
    "config/r3g.config", "config/sources.lock.json", "scripts/prepare.sh",
    "scripts/build.sh", "scripts/verify-config.py", "scripts/verify-artifacts.py",
    "scripts/network-retry.py", ".github/workflows/build.yml",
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


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True,
                                   stderr=subprocess.PIPE, timeout=30).strip()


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
    require(state.get("schema_version") == 1, "unrecognized preparation record")
    require(state["lede"]["commit"] == lock["lede"]["commit"] == git(build, "rev-parse", "HEAD"),
            "actual LEDE commit does not match lock/preparation")
    require(state["lede"]["url"] == lock["lede"]["url"] == git(build, "remote", "get-url", "origin"),
            "LEDE origin does not match lock")
    require(not git(build, "diff", "--name-only") and not git(build, "diff", "--cached", "--name-only"),
            "tracked LEDE source changed since preparation")
    require(len(state["feeds"]) == 1, "unexpected recorded feeds")
    feed, expected = state["feeds"][0], lock["feeds"][0]
    feed_dir = build / "feeds/packages"
    require(feed["name"] == "packages" and feed["commit"] == expected["commit"] == git(feed_dir, "rev-parse", "HEAD"),
            "packages feed commit mismatch")
    require(feed["url"] == expected["url"] == git(feed_dir, "remote", "get-url", "origin"), "feed origin mismatch")
    require(not git(feed_dir, "status", "--porcelain", "--untracked-files=all"), "packages feed has local changes")
    require(state["config_sha256"] == POLICY.sha256(build / ".config"), "configuration changed since preparation")
    require(set(state["project_inputs"]) == INPUT_NAMES, "incomplete/unexpected project input provenance")
    for name, digest in state["project_inputs"].items():
        require(PurePosixPath(name).is_absolute() is False and ".." not in PurePosixPath(name).parts,
                "unsafe project input path in preparation record")
        require(POLICY.sha256(regular(project / name)) == digest, f"project input changed: {name}")
    check_odhcpd_provenance(build, lock, state)
    require(inventory(project / "package/r3g-ui") == state["ui_files"] == inventory(build / "package/r3g-ui"),
            "UI inputs changed since preparation")
    require(inventory(build / "files") == state["overlay_files"], "rootfs overlay changed since preparation")
    require((build / "feeds.conf").read_text().strip() == lock["feed_syntax"], "unexpected feeds enabled")
    for path in (build / "package/feeds").glob("*"):
        require(path.name == "packages", "unexpected installed feed: " + path.name)
    for path in (build / "package/feeds/packages").glob("*"):
        require(path.is_symlink() and path.resolve().is_relative_to((build / "feeds/packages").resolve()),
                "feed definition does not point into pinned packages: " + path.name)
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
    sources, provides = set(), set(status)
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
        for candidate in (name, source):
            require(not POLICY.forbidden_package(candidate),
                    f"forbidden installed package: {candidate}")
        for provide in fields.get("Provides", "").split(","):
            match = re.match(r"\s*([A-Za-z0-9_+.-]+)", provide)
            if match:
                provides.add(match[1])
    require(POLICY.REQUIRED_PACKAGES <= sources,
            "required packages absent from manifest/rootfs: " + ", ".join(sorted(POLICY.REQUIRED_PACKAGES - sources)))
    for name, fields in status.items():
        for dependency in fields.get("Depends", "").split(","):
            if not dependency.strip():
                continue
            alternatives = []
            for alternative in dependency.split("|"):
                match = re.match(r"\s*([A-Za-z0-9_+.-]+)(?:\s|$)", alternative)
                require(match is not None, f"unsupported installed dependency: {name}: {dependency}")
                alternatives.append(match[1])
            require(any(dep in provides for dep in alternatives), f"installed dependency missing: {name}: {dependency}")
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
    installed = parse_manifest(manifest)
    sources = check_installed(installed, parse_status(statuses[0]))
    require(installed.get("kernel", "").startswith(lock["lede"]["kernel_version"] + "~") or
            installed.get("kernel", "").startswith(lock["lede"]["kernel_version"] + "-"), "unexpected kernel package version")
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
        "lede_commit": provenance["lede"]["commit"], "feeds": provenance["feeds"],
        "odhcpd": provenance["odhcpd"],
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
                "version": {"target": "ramips/mt7621", "board": board, "revision": "r8441-02072f475"},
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
        # Git is mocked here only: no network, cross-compiler or real firmware
        # is involved. This also tests OPKG's actual retained ABI fields.
        project, build = root / "project", root / "build"
        project.mkdir()
        build.mkdir()
        input_names = sorted(INPUT_NAMES)
        for name in input_names:
            dest = project / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, dest)
        for directory in (project / "package/r3g-ui", build / "package/r3g-ui"):
            directory.mkdir(parents=True)
            (directory / "Makefile").write_text("# synthetic test package\n")
        (build / "files").mkdir()
        (build / "files/test-defaults").write_text("# synthetic overlay\n")
        seed = POLICY.parse_config(project / "config/r3g.config")
        config = {**seed, **POLICY.REQUIRED_FLAGS,
                  **{"CONFIG_PACKAGE_" + name: "y" for name in POLICY.REQUIRED_CONFIG_PACKAGES}}
        (build / ".config").write_bytes("".join(
            f"# {key} is not set\n" if value == "n" else f"{key}={value}\n"
            for key, value in sorted(config.items())).encode())
        selected = {key[len("CONFIG_PACKAGE_"):] for key, value in config.items()
                    if key.startswith("CONFIG_PACKAGE_") and value == "y"}
        fixture_dependencies = {
            name: " ".join("+" + dep for dep in sorted(dependencies))
            for name, dependencies in POLICY.REQUIRED_RUNTIME_DEPENDENCIES.items()
        }
        fixture_dependencies["smartdns"] = "+libopenssl"
        fixture_dependencies["libcurl"] = "+LIBCURL_OPENSSL:libopenssl +ca-bundle"
        (build / "tmp").mkdir()
        (build / "tmp/.packageinfo").write_text("".join(
            f"Package: {name}\n"
            f"Repository: {'packages' if name in POLICY.FEED_PACKAGES else 'base'}\n"
            f"Depends: +libc {fixture_dependencies.get(name, '')}\n"
            "Provides: \n@@\n" for name in sorted(selected)))
        state_dir = build / ".r3g-build"
        state_dir.mkdir()
        lock = POLICY.load_lock(project / "config/sources.lock.json")
        (build / "feeds.conf").write_text(lock["feed_syntax"] + "\n")
        odhcpd_dir = build / PurePosixPath(lock["odhcpd"]["recipe"]).parent
        odhcpd_dir.mkdir(parents=True)
        shutil.copyfile(ROOT / "tests/fixtures/odhcpd-pinned.Makefile",
                        odhcpd_dir / "Makefile")
        odhcpd_source = POLICY.verify_odhcpd_source(odhcpd_dir)
        state = {
            "schema_version": 1,
            "lede": {"url": lock["lede"]["url"], "commit": POLICY.COMMIT},
            "feeds": [{key: lock["feeds"][0][key] for key in ("name", "url", "commit")}],
            "config_sha256": POLICY.sha256(build / ".config"),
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
        profiles = {"target": "ramips/mt7621", "arch_packages": "mipsel_24kc", "version_code": "r8441-02072f475",
                    "source_date_epoch": 1,
                    "default_packages": ["luci", "default-settings"],
                    "profiles": {PROFILE: {"image_prefix": image_prefix,
                                "supported_devices": ["xiaomi,mi-router-3g"], "images": image_entries}}}
        (target / "profiles.json").write_text(json.dumps(profiles))
        status_lines, manifest_lines = [], []
        for name in sorted(selected | POLICY.IMPLICIT_PACKAGES):
            abi_name = name + "12345" if name in {"libubus", "libjson-c"} else name
            version = "6.18.68-1-test" if name == "kernel" else "1-test"
            abi_field = "ABIVersion: 12345\n" if abi_name != name else ""
            status_lines.append(f"Package: {abi_name}\n{abi_field}Version: {version}\n"
                                "Status: install user installed\n\n")
            manifest_lines.append(f"{abi_name} - {version}\n")
        status_path = build / "build_dir/target-test/root-ramips/usr/lib/opkg/status"
        status_path.parent.mkdir(parents=True)
        status_path.write_text("".join(status_lines))
        repository_path = status_path.parents[3] / "etc/opkg/distfeeds.conf"
        repository_path.parent.mkdir(parents=True)
        repository_path.write_text("# Synthetic fixture: public repositories disabled.\n")
        (target / "openwrt-ramips-mt7621.manifest").write_text("".join(manifest_lines))
        (target / "config.buildinfo").write_bytes((build / ".config").read_bytes())
        (target / "feeds.buildinfo").write_text("src-git packages " + lock["feeds"][0]["url"] + "^96f7701\n")
        (target / "version.buildinfo").write_text("r8441-02072f475\n")
        original_git = git

        def fixture_git(directory, *args):
            if args == ("rev-parse", "HEAD"):
                return POLICY.COMMIT if directory == build else POLICY.FEED_COMMIT
            if args == ("remote", "get-url", "origin"):
                return lock["lede"]["url"] if directory == build else lock["feeds"][0]["url"]
            if args == ("show", "-s", "--format=%ct", "HEAD"):
                return "1"
            if args[0] in {"diff", "status"}:
                return ""
            raise AssertionError("unexpected Git operation in fixture")

        globals()["git"] = fixture_git
        try:
            report, files = verify_build(build, project, project / "config/sources.lock.json")
            assert report["ok"] and report["runtime_tested"] is False
            assert report["static_pd"] == lock["odhcpd"]["static_pd"]
            assert "static_pd" not in report["odhcpd"]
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
            for name in sorted(POLICY.ALLOWED_PINNED_DDNS_PACKAGES | POLICY.IMPLICIT_PACKAGES):
                missing_manifest, missing_status = dict(installed_manifest), dict(installed_status)
                del missing_manifest[name]
                del missing_status[name]
                try:
                    check_installed(missing_manifest, missing_status)
                except ValueError as exc:
                    assert "required packages absent" in str(exc) and name in str(exc)
                else:
                    raise AssertionError("missing required DDNS package accepted: " + name)
            for name in ("ddns", "ddns-scripts-utils", "ddns-scripts-dnspod-v3",
                         "ddns-scripts-cloudflare-extra", "ddns-scripts-aliyun",
                         "miniupnpd", "miniupnpd-nftables", "luci-app-ddns", "firewall"):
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
    print("verify-artifacts: self-tests passed (synthetic images, not a firmware build)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", nargs="?", type=Path, default=ROOT / "build/lede")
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
