#!/usr/bin/env python3
"""Normalize and audit LEDE Kconfig without third-party Python modules.

--initialize disables *all* discovered package defaults before importing the
seed. --prune is a second pass after defconfig, not a substitute for defconfig.
The default mode never edits the configuration. Dependency auditing uses LEDE's
generated .packageinfo, including virtual providers and conditional Depends.
The pinned BusyBox baseline supplies sysntpd; its DEFAULT_NTPD and
DEFAULT_FEATURE_NTPD_SERVER symbols are required, while a separate ntpd
package is rejected.
"""

import argparse
import datetime
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROFILE = "xiaomi_mi-router-3g"
COMMIT = "02072f4752abbdcea6276c79f284fc016b529fc6"
FEED_COMMIT = "96f770111db45309b676bfb672a780ec95ef7091"
ODHCPD_COMMIT = "68f382690bfaec56d5b1f31c3c31c48bcb642e3a"
ODHCPD_RECIPE_SHA256 = "3ff02d1591f355ee23064a2f78c8242ab14245d21e9e98bc98425940f7859cbe"
ODHCPD_MIRROR_HASH = "a9b94e0214226e5d9a4870df72e0a5ee4686c2738622f3aa9b8730af8e6fb89e"
STATIC_PD_REASON = (
    "No verified path prevents reserved-prefix collisions or skips reserved subnet slots "
    "in dynamic IA_PD allocation."
)
BLOCKED_PACKAGES = {"kmod-nf-conncount", "kmod-nft-connlimit"}
USER_PACKAGES = set("""
base-files busybox dropbear uci netifd opkg fstools mtd libc libgcc dnsmasq
smartdns firewall4 odhcpd-ipv6only odhcp6c ppp ppp-mod-pppoe kmod-ipt-offload
ddns-scripts ddns-scripts-services ddns-scripts-cloudflare ddns-scripts-dnspod
curl libcurl
""".split())
PLATFORM_PACKAGES = set("""
procd ubus ubusd libubus libubox libuci libjson-c logd jsonfilter
fwtool ubi-utils uboot-envtools swconfig kmod-mt753x-switch kmod-mt7603
kmod-mt76x2 kmod-mt76-core kmod-mac80211 kmod-cfg80211 iw wireless-regdb
hostapd-common wpad-openssl kmod-usb3 kmod-usb-ledtrig-usbport
kmod-leds-gpio kmod-gpio-button-hotplug kmod-nft-offload nftables-json
r3g-ui uhttpd libustream-openssl libopenssl openssl-util ca-bundle
uclient-fetch urandom-seed urngd
""".split())
# The pinned package/kernel/linux/Makefile builds this virtual OPKG package
# unconditionally and omits it from DUMP=1. It has no package Kconfig symbol.
IMPLICIT_PACKAGES = {"kernel"}
REQUIRED_CONFIG_PACKAGES = USER_PACKAGES | PLATFORM_PACKAGES
REQUIRED_PACKAGES = REQUIRED_CONFIG_PACKAGES | IMPLICIT_PACKAGES
# The full package scan of the locked LEDE tree/installed packages feed emits
# these four duplicate names. R3G v1 uses neither this Qualcomm firmware nor
# these Realtek switch drivers. Keep the symbols disabled and require the exact
# reviewed pair of source paths whenever any of these names occurs.
ATH11K_FIRMWARE_SOURCES = frozenset({
    "package/firmware/ath11k-firmware/Makefile", "package/firmware/linux-firmware/Makefile",
})
DUPLICATE_PACKAGE_SOURCES = {
    "ath11k-firmware-ipq5018": ATH11K_FIRMWARE_SOURCES,
    "ath11k-firmware-ipq8074": ATH11K_FIRMWARE_SOURCES,
    "ath11k-firmware-qcn9074": ATH11K_FIRMWARE_SOURCES,
    "kmod-dsa-rtl837x": frozenset({
        "package/kernel/rtl837x/Makefile", "package/kernel/rtl837x-dsa/Makefile",
    }),
}
PACKAGE_NAME = re.compile(r"[A-Za-z0-9_+.-]+")
FEED_PACKAGES = {
    "smartdns", "ddns-scripts", "ddns-scripts-services",
    "ddns-scripts-cloudflare", "ddns-scripts-dnspod", "curl", "libcurl",
}
ALLOWED_PINNED_DDNS_PACKAGES = {
    "ddns-scripts", "ddns-scripts-services",
    "ddns-scripts-cloudflare", "ddns-scripts-dnspod",
}
# Exact declarations reviewed in the fixed LEDE tree, packages feed's
# net/ddns-scripts and net/curl recipes, and this project's CGI/init package.
# Generated metadata must include these edges, not merely select both packages.
REQUIRED_RUNTIME_DEPENDENCIES = {
    "r3g-ui": set("""
        uhttpd libustream-openssl openssl-util libuci libjson-c ubus uci
        netifd dnsmasq firewall4 odhcpd-ipv6only procd ddns-scripts
        ddns-scripts-services ddns-scripts-cloudflare ddns-scripts-dnspod
        smartdns curl ca-bundle
    """.split()),
    "ddns-scripts": {"ddns-scripts-services"},
    "ddns-scripts-cloudflare": {"ddns-scripts", "curl"},
    "ddns-scripts-dnspod": {"ddns-scripts", "curl"},
    "curl": {"libcurl"},
    "libcurl": {"libopenssl", "ca-bundle"},
}
REQUIRED_FLAGS = {
    "CONFIG_TARGET_ramips": "y",
    "CONFIG_TARGET_ramips_mt7621": "y",
    "CONFIG_TARGET_ramips_mt7621_DEVICE_" + PROFILE: "y",
    # The fixed LEDE package maps these DEFAULT symbols to BusyBox's
    # CONFIG_NTPD and CONFIG_FEATURE_NTPD_SERVER when CUSTOM is disabled.
    "CONFIG_BUSYBOX_DEFAULT_NTPD": "y",
    "CONFIG_BUSYBOX_DEFAULT_FEATURE_NTPD_SERVER": "y",
    **dict.fromkeys(("CONFIG_BUSYBOX_DEFAULT_" + applet for applet in (
        "FLOCK", "CROND", "CRONTAB", "NSLOOKUP", "FEATURE_NSLOOKUP_BIG",
        "IP", "FEATURE_IP_ROUTE", "TIMEOUT", "SHA256SUM",
    )), "y"),
    "CONFIG_IPV6": "y",
    "CONFIG_NAND_SUPPORT": "y",
    "CONFIG_TARGET_ROOTFS_SQUASHFS": "y",
    "CONFIG_JSON_OVERVIEW_IMAGE_INFO": "y",
    "CONFIG_SIGNED_PACKAGES": "y",
    "CONFIG_SIGNATURE_CHECK": "y",
    "CONFIG_DOWNLOAD_CHECK_CERTIFICATE": "y",
    "CONFIG_LIBCURL_OPENSSL": "y",
    "CONFIG_LIBCURL_HTTP": "y",
    "CONFIG_LIBCURL_PROXY": "y",
}
OFF_FLAGS = set("""
CONFIG_USE_APK CONFIG_ALL CONFIG_ALL_KMODS CONFIG_ALL_NONSHARED CONFIG_BUILDBOT
CONFIG_SDK CONFIG_IB CONFIG_TARGET_MULTI_PROFILE CONFIG_TARGET_ALL_PROFILES
CONFIG_TARGET_PER_DEVICE_ROOTFS CONFIG_CLEAN_IPKG
CONFIG_BUSYBOX_CUSTOM
CONFIG_LIBCURL_MBEDTLS CONFIG_LIBCURL_WOLFSSL CONFIG_LIBCURL_GNUTLS CONFIG_LIBCURL_NOSSL
""".split())
# Broad denied families. Exact DDNS exceptions belong only to
# forbidden_package(), shared by config normalization and artifact checks.
FORBIDDEN = re.compile(
    r"^(luci|rpcd|apk|libapk|default-settings|ddns|miniupnp|upnpd|ntpd|ntpclient|ttyd|"
    r"adblock|adguard|simple-adblock|https-dns-proxy|"
    r"turboacc|nlbwmon|arpbind|vlmcsd|vsftpd|"
    r"openvpn|wireguard|kmod-wireguard|tailscale|zerotier|"
    r"shadowsocks|ssr-plus|v2ray|xray|sing-box|trojan|passwall|"
    r"px5g|libustream-mbedtls|libustream-wolfssl|libmbedtls|libwolfssl|"
    r"uhttpd-mod-|smartdns-ui|dnsmasq-full|dnsmasq-dhcpv6|firewall3|kmod-mediatek-hnat)"
)
ASSIGN = re.compile(r"^(CONFIG_[A-Za-z0-9_+.-]+)=(.*)$")
UNSET = re.compile(r"^# (CONFIG_[A-Za-z0-9_+.-]+) is not set$")


def forbidden_package(name):
    """Shared DDNS allowlist and blocked-package policy for all build gates."""
    return name in BLOCKED_PACKAGES or name in DUPLICATE_PACKAGE_SOURCES or name == "firewall" or (
        name not in ALLOWED_PINNED_DDNS_PACKAGES and bool(FORBIDDEN.match(name)))


def sha256(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def parse_config(path):
    data = Path(path).read_bytes()
    if b"\r" in data or data.startswith(b"\xef\xbb\xbf"):
        raise ValueError(f"{path}: use UTF-8 without BOM and LF, not CRLF")
    result = {}
    for number, line in enumerate(data.decode("utf-8").splitlines(), 1):
        match = ASSIGN.fullmatch(line) or UNSET.fullmatch(line)
        if not match:
            if line.strip() and not line.startswith("#"):
                raise ValueError(f"{path}:{number}: malformed Kconfig line")
            continue
        key = match[1]
        value = match[2] if line.startswith("CONFIG_") else "n"
        if key in result:
            raise ValueError(f"{path}:{number}: duplicate {key}")
        result[key] = value
    return result


def verify_odhcpd_source(package_dir):
    """Check exact pinned upstream recipe bytes before accepting its provenance."""
    package_dir = Path(package_dir)
    recipe = package_dir / "Makefile"
    if (package_dir.is_symlink() or not package_dir.is_dir() or
            recipe.is_symlink() or not recipe.is_file() or
            sha256(recipe) != ODHCPD_RECIPE_SHA256):
        raise ValueError("odhcpd source recipe differs from the exact pinned LEDE Makefile")
    return {
        "source_revision": ODHCPD_COMMIT,
        "recipe_sha256": ODHCPD_RECIPE_SHA256,
        "source_mirror_hash": ODHCPD_MIRROR_HASH,
    }


def load_lock(path):
    lock = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(lock, dict):
        raise ValueError("source lock must be a JSON object")
    for name in ("device", "lede", "tls", "release_semantics"):
        if not isinstance(lock.get(name), dict):
            raise ValueError("source lock section must be an object: " + name)
    device = {
        "profile": PROFILE, "compatible": "xiaomi,mi-router-3g", "target": "ramips/mt7621",
        "nand_bytes": 134217728, "ram_bytes": 268435456,
        "kernel_partition_bytes": 4194304, "ubi_partition_bytes": 0x7580000,
        "kernel_offset": "0x600000", "ubi_offset": "0xa00000",
    }
    if (lock.get("schema_version") != 1 or
            lock.get("lede", {}).get("commit") != COMMIT or
            lock.get("lede", {}).get("url") != "https://github.com/coolsnowwolf/lede.git" or
            lock.get("lede", {}).get("release_tag") != "ramips-mt7621-2026.12.19-4.1" or
            lock.get("lede", {}).get("kernel_version") != "6.18.68" or
            any(lock.get("device", {}).get(key) != value for key, value in device.items())):
        raise ValueError("source lock does not describe the reviewed R3G v1 baseline")
    feeds = lock.get("feeds", [])
    expected_feed = {
        "name": "packages", "type": "src-git", "enabled": True,
        "url": "https://github.com/coolsnowwolf/packages.git", "commit": FEED_COMMIT,
    }
    if (not isinstance(feeds, list) or len(feeds) != 1 or not isinstance(feeds[0], dict) or
            any(feeds[0].get(key) != value for key, value in expected_feed.items())):
        raise ValueError("only the reviewed, pinned packages feed may be enabled")
    if lock.get("feed_syntax") != f"src-git packages {expected_feed['url']}^{FEED_COMMIT}":
        raise ValueError("feed syntax must match the reviewed packages commit")
    if lock.get("tls", {}).get("packages") != [
            "wpad-openssl", "libustream-openssl", "openssl-util"]:
        raise ValueError("TLS policy must use the single OpenSSL combination")
    if lock.get("release_semantics", {}).get("not_official_stable") is not True:
        raise ValueError("source lock must not claim official stable guarantees")
    odhcpd = lock.get("odhcpd")
    if (not isinstance(odhcpd, dict) or
            odhcpd.get("recipe") != "package/network/services/odhcpd/Makefile" or
            odhcpd.get("source_date") != "2026-06-28" or
            odhcpd.get("source_revision") != ODHCPD_COMMIT or
            odhcpd.get("recipe_sha256") != ODHCPD_RECIPE_SHA256 or
            odhcpd.get("source_mirror_hash") != ODHCPD_MIRROR_HASH or
            odhcpd.get("selected_variant") != "odhcpd-ipv6only"):
        raise ValueError("odhcpd metadata must match its exact pinned upstream package source")
    static_pd = odhcpd.get("static_pd")
    if (not isinstance(static_pd, dict) or
            set(static_pd) != {"status", "reason"} or
            static_pd.get("status") != "deferred" or
            not isinstance(static_pd.get("reason"), str) or
            not static_pd["reason"].strip()):
        raise ValueError("static-PD metadata must contain only deferred status and a nonempty reason")
    connlimit = lock.get("connlimit")
    if (not isinstance(connlimit, dict) or
            connlimit.get("feature") != "nft ct count connection limit" or
            connlimit.get("status") != "blocked" or
            connlimit.get("candidate_package") != "kmod-nft-connlimit" or
            connlimit.get("required_package") != "kmod-nf-conncount" or
            connlimit.get("reviewed_files") != [
                "package/kernel/linux/modules/netfilter.mk", "include/netfilter.mk"] or
            not isinstance(connlimit.get("blocker"), str) or not connlimit["blocker"].strip()):
        raise ValueError("ct count must remain explicitly blocked pending pinned Kconfig/module closure")
    datetime.date.fromisoformat(lock["checked_at_utc"])
    return lock


def parse_packageinfo(path):
    """Read ASCII machine fields; LEDE dumps untranslated recipe prose as bytes."""
    packages, seen, current, source = {}, {}, None, ""
    in_prose = False
    fields = {b"Depends": "Depends", b"Provides": "Provides", b"Repository": "Repository"}
    for raw in Path(path).read_bytes().split(b"\n"):
        line = raw.rstrip(b"\r")
        if line == b"@@":
            current, in_prose = None, False
            continue
        if in_prose:
            continue
        key, sep, value = line.partition(b":")
        if not sep:
            continue
        if key == b"Source-Makefile":
            source, current = value.strip().decode("ascii"), None
        elif key == b"Package":
            name = value.strip().decode("ascii")
            if not PACKAGE_NAME.fullmatch(name):
                raise ValueError(f"invalid package name in metadata: {name!r}")
            current = {}
            prior = seen.setdefault(name, set())
            expected = DUPLICATE_PACKAGE_SOURCES.get(name)
            if (prior and (expected is None or source in prior)) or (expected and source not in expected):
                raise ValueError(f"duplicate package metadata: {name}")
            prior.add(source)
            packages.setdefault(name, current)
        elif key == b"Config" or (key == b"Description" and current is not None):
            in_prose = True
        elif current is not None and key in fields:
            field = fields[key]
            if field in current:
                raise ValueError(f"duplicate {field} field in package metadata: {name}")
            try:
                current[field] = value.strip().decode("ascii")
            except UnicodeDecodeError as exc:
                raise ValueError(f"invalid ASCII metadata for {name}: {field}") from exc
    for name, expected in DUPLICATE_PACKAGE_SOURCES.items():
        if name in seen:
            if seen[name] != expected:
                raise ValueError(f"duplicate package metadata: {name}: incomplete reviewed source pair")
            # Keep the symbol for normalization, with no ambiguous metadata
            # available to the dependency or origin audits.
            packages[name] = {}
    if not packages:
        raise ValueError(f"empty package metadata: {path}")
    return packages


def condition_value(expression, config):
    """Small Kconfig boolean parser; unsupported syntax fails closed, never eval()."""
    tokens = re.findall(r"&&|\|\||!|\(|\)|[A-Za-z0-9_+.-]+", expression)
    if "".join(tokens) != expression:
        raise ValueError(f"unsupported dependency condition: {expression}")
    pos = 0

    def atom():
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError(f"truncated dependency condition: {expression}")
        token = tokens[pos]
        pos += 1
        if token == "!":
            return not atom()
        if token == "(":
            value = disjunction()
            if pos >= len(tokens) or tokens[pos] != ")":
                raise ValueError(f"unbalanced dependency condition: {expression}")
            pos += 1
            return value
        if token in {"&&", "||", ")"}:
            raise ValueError(f"invalid dependency condition: {expression}")
        return token == "y" or config.get("CONFIG_" + token, "n") in {"y", "m"}

    def conjunction():
        nonlocal pos
        value = atom()
        while pos < len(tokens) and tokens[pos] == "&&":
            pos += 1
            right = atom()  # Always consume tokens, even on short-circuit values.
            value = value and right
        return value

    def disjunction():
        nonlocal pos
        value = conjunction()
        while pos < len(tokens) and tokens[pos] == "||":
            pos += 1
            right = conjunction()
            value = value or right
        return value

    result = disjunction()
    if pos != len(tokens):
        raise ValueError(f"trailing dependency tokens: {expression}")
    return result


def audit_dependencies(config, packages):
    selected = {k[len("CONFIG_PACKAGE_"):] for k, v in config.items()
                if k.startswith("CONFIG_PACKAGE_") and v == "y"}
    available = selected | IMPLICIT_PACKAGES
    for name in selected:
        for provide in packages.get(name, {}).get("Provides", "").split():
            available.add(provide.lstrip("@"))
    checked, errors = 0, []
    for name in sorted(selected):
        # PACKAGE_* feature toggles also exist; only real package stanzas have Depends.
        if name not in packages:
            continue
        declared = set()
        for token in packages[name].get("Depends", "").split():
            token = token.lstrip("+")
            if token.startswith("@"):
                continue  # Kconfig constraint, not an installed package.
            if ":" in token:
                condition, token = token.rsplit(":", 1)
                if not condition_value(condition, config):
                    continue
            if not PACKAGE_NAME.fullmatch(token):
                raise ValueError(f"unsupported runtime dependency {name}: {token}")
            declared.add(token)
            checked += 1
            if token not in available:
                errors.append(f"dependency closure: {name} requires {token}=y (or a selected provider)")
        for dependency in sorted(REQUIRED_RUNTIME_DEPENDENCIES.get(name, set()) - declared):
            errors.append(f"runtime dependency declaration missing: {name} requires {dependency}")
    return checked, errors


def audit_package_origins(config, packages):
    """The packages feed must never override reviewed base package definitions."""
    errors = []
    for name in sorted(IMPLICIT_PACKAGES & packages.keys()):
        errors.append(f"unexpected package metadata for implicit package: {name}")
    for name in sorted(REQUIRED_CONFIG_PACKAGES):
        if name not in packages:
            errors.append(f"required package definition missing: {name}")
        elif name in FEED_PACKAGES:
            if packages[name].get("Repository") != "packages":
                errors.append(f"reviewed feed package must come from pinned packages feed: {name}")
        elif packages[name].get("Repository", "base") != "base":
            errors.append(f"reviewed base/custom package overridden by feed: {name}")
    for key, value in config.items():
        if not key.startswith("CONFIG_PACKAGE_") or value != "y":
            continue
        name = key[len("CONFIG_PACKAGE_"):]
        repository = packages.get(name, {}).get("Repository")
        if repository is not None and repository not in {"base", "packages"}:
            errors.append(f"unapproved package repository: {name}: {repository}")
    return errors


def verify(config, packages=None, seed=None):
    errors = [f"{key} must be {value}, got {config.get(key, 'absent')}"
              for key, value in REQUIRED_FLAGS.items() if config.get(key) != value]
    errors += [f"{key} must be disabled" for key in sorted(OFF_FLAGS)
               if config.get(key, "n") != "n"]
    for name in sorted(REQUIRED_CONFIG_PACKAGES):
        if config.get("CONFIG_PACKAGE_" + name) != "y":
            errors.append(f"required package {name} must be y, not m/n/absent")
    enabled = {k[len("CONFIG_PACKAGE_"):] for k, v in config.items()
               if k.startswith("CONFIG_PACKAGE_") and v in {"y", "m"}}
    errors += [f"forbidden package selected: {name}" for name in sorted(enabled)
               if forbidden_package(name)]
    targets = [k for k, v in config.items()
               if k.startswith("CONFIG_TARGET_") and "_DEVICE_" in k and v == "y"]
    if targets != ["CONFIG_TARGET_ramips_mt7621_DEVICE_" + PROFILE]:
        errors.append(f"exactly the R3G v1 device must be selected: {targets}")
    devices = [k for k, v in config.items()
               if k.startswith("CONFIG_TARGET_DEVICE_") and v == "y"]
    if devices:
        errors.append("multi-profile device selections are not allowed")
    if seed is not None:
        for key, value in seed.items():
            if value != "n" and config.get(key) != value:
                errors.append(f"seed request not satisfied: {key}={value}")
            elif value == "n" and config.get(key, "n") != "n":
                errors.append(f"seed exclusion reselected: {key}")
    checked = 0
    if packages is not None:
        checked, dependency_errors = audit_dependencies(config, packages)
        errors += dependency_errors + audit_package_origins(config, packages)
    return {
        "ok": not errors, "errors": errors, "profile": PROFILE,
        "selected_package_symbols": sorted(enabled),
        "runtime_dependency_edges_checked": checked,
        "dependency_metadata_supplied": packages is not None,
        "vendor_hnat_selected": "kmod-mediatek-hnat" in enabled,
        "tls": "OpenSSL", "runtime_tested": False,
    }


def normalize(path, seed_path, packageinfo, initialize):
    seed = parse_config(seed_path)
    for name in sorted(DUPLICATE_PACKAGE_SOURCES):
        if seed.get("CONFIG_PACKAGE_" + name, "n") != "n":
            raise ValueError(f"seed selects forbidden package with duplicate metadata: {name}")
    packages = parse_packageinfo(packageinfo)
    config = {} if initialize else parse_config(path)
    if initialize:
        # This is stronger than only cancelling luci: every default is explicit n.
        config.update({"CONFIG_PACKAGE_" + name: "n" for name in packages})
        generated = Path(packageinfo).parent / ".config-package.in"
        if generated.is_file():
            for name in re.findall(rb"^\s*config\s+(PACKAGE_[A-Za-z0-9_+.-]+)\s*$",
                                    generated.read_bytes(), re.M):
                config["CONFIG_" + name.decode("ascii")] = "n"
    for name in packages:
        if forbidden_package(name):
            config["CONFIG_PACKAGE_" + name] = "n"
    # Keep seed's explicit negatives and build options, not stale defaults.
    config.update(seed)
    text = "# Generated from config/r3g.config; expand with make defconfig.\n"
    text += "".join(f"# {k} is not set\n" if v == "n" else f"{k}={v}\n"
                    for k, v in sorted(config.items()))
    Path(path).write_bytes(text.encode("utf-8"))


def self_test():
    good = {**REQUIRED_FLAGS, **{"CONFIG_PACKAGE_" + p: "y" for p in REQUIRED_CONFIG_PACKAGES}}
    assert verify(good)["ok"]
    for key, value in [("CONFIG_BUSYBOX_CUSTOM", "y"),
                       ("CONFIG_BUSYBOX_DEFAULT_NTPD", "n"),
                       ("CONFIG_BUSYBOX_DEFAULT_FEATURE_NTPD_SERVER", "n"),
                       ("CONFIG_PACKAGE_ntpd", "y"),
                       ("CONFIG_PACKAGE_luci-base", "m"),
                       ("CONFIG_PACKAGE_rpcd", "y"), ("CONFIG_USE_APK", "y"),
                       ("CONFIG_PACKAGE_kmod-mediatek-hnat", "y"),
                       ("CONFIG_PACKAGE_dnsmasq", "m"),
                       ("CONFIG_PACKAGE_ddns-tools", "y"),
                       ("CONFIG_PACKAGE_ddns-scripts-dnspod-v3", "y"),
                        ("CONFIG_PACKAGE_ddns-scripts-aliyun", "y"),
                        ("CONFIG_PACKAGE_ddns-scripts-cloudflare-extra", "y"),
                        ("CONFIG_PACKAGE_kmod-nf-conncount", "y"),
                        ("CONFIG_PACKAGE_kmod-nft-connlimit", "y"),
                       ("CONFIG_LIBCURL_OPENSSL", "n"),
                       ("CONFIG_LIBCURL_PROXY", "n"),
                       ("CONFIG_LIBCURL_NOSSL", "y"),
                       ("CONFIG_TARGET_ramips_mt7621_DEVICE_xiaomi_mi-router-3g-v2", "y")]:
        assert not verify({**good, key: value})["ok"], key
    assert all(not forbidden_package(name) for name in ALLOWED_PINNED_DDNS_PACKAGES)
    assert all(FORBIDDEN.match(name) for name in ALLOWED_PINNED_DDNS_PACKAGES)
    assert all(forbidden_package(name) for name in (
        "ddns", "ddns-scripts-utils", "ddns-scripts-dnspod-v3", "ntpd",
        "ddns-scripts-cloudflare-extra", "ddns-scripts-aliyun",
        "kmod-nf-conncount", "kmod-nft-connlimit",
        "miniupnpd", "miniupnpd-nftables", "luci-app-ddns", "firewall"))
    seed = parse_config(ROOT / "config/r3g.config")
    assert all(seed.get(key) == "y" for key in (
        "CONFIG_BUSYBOX_DEFAULT_NTPD",
        "CONFIG_BUSYBOX_DEFAULT_FEATURE_NTPD_SERVER"))
    assert seed.get("CONFIG_BUSYBOX_CUSTOM", "n") == "n"
    assert all(seed.get("CONFIG_PACKAGE_" + name) == "n" for name in BLOCKED_PACKAGES)
    ui_depends = REQUIRED_RUNTIME_DEPENDENCIES["r3g-ui"]
    assert ui_depends <= REQUIRED_PACKAGES
    assert all(seed.get("CONFIG_PACKAGE_" + name) == "y" for name in ui_depends)
    makefile = (ROOT / "package/r3g-ui/Makefile").read_text(encoding="utf-8")
    stanza = re.search(r"^define Package/r3g-ui\n(.*?)^endef$", makefile, re.M | re.S)
    assert stanza, "r3g-ui package definition missing"
    declaration = re.search(r"^\s*DEPENDS:=(.*)$", stanza[1].replace("\\\n", " "), re.M)
    assert declaration and set(declaration[1].split()) == {"+" + name for name in ui_depends}
    assert not any(token.lstrip("+").startswith(("ntpd", "ntpclient"))
                   for token in declaration[1].split())
    packages = {
        name: {"Repository": "packages" if name in FEED_PACKAGES else "base",
               "Depends": " ".join("+" + dep for dep in sorted(REQUIRED_RUNTIME_DEPENDENCIES.get(name, set())))}
        for name in REQUIRED_CONFIG_PACKAGES
    }
    packages["libcurl"]["Depends"] = "+LIBCURL_OPENSSL:libopenssl +ca-bundle"
    assert verify(good, packages)["ok"]
    for name, dependencies in REQUIRED_RUNTIME_DEPENDENCIES.items():
        for dependency in dependencies:
            tokens = packages[name]["Depends"].split()
            changed = {**packages, name: {**packages[name], "Depends": " ".join(
                token for token in tokens if token.lstrip("+").rsplit(":", 1)[-1] != dependency)}}
            assert any("runtime dependency declaration missing: " + name in error
                       for error in verify(good, changed)["errors"])
            assert any("dependency closure: " + name in error for error in
                       audit_dependencies({**good, "CONFIG_PACKAGE_" + dependency: "n"}, packages)[1])
    for name in FEED_PACKAGES:
        for repository in ("base", "", "untrusted", None):
            metadata = dict(packages[name])
            if repository is None:
                del metadata["Repository"]
            else:
                metadata["Repository"] = repository
            changed = {**packages, name: metadata}
            assert any("reviewed feed package" in error and name in error
                       for error in audit_package_origins(good, changed))
    for name in ui_depends - FEED_PACKAGES:
        changed = {**packages, name: {**packages[name], "Repository": "packages"}}
        assert any("base/custom package overridden" in error and name in error
                   for error in audit_package_origins(good, changed))
    fixture = {**good, "CONFIG_PACKAGE_consumer": "y"}
    packages = {"consumer": {"Depends": "+uhttpd +IPV6:libuci +!IPV6:no-ipv6 +@DRIVER_11AC_SUPPORT"}}
    assert not audit_dependencies(fixture, packages)[1]
    assert audit_dependencies({**fixture, "CONFIG_PACKAGE_uhttpd": "n"}, packages)[1]
    assert condition_value("(IPV6&&!USE_APK)||TARGET_foo", good)
    assert not condition_value("!IPV6||USE_APK", good)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "config"
        metadata = Path(tmp) / ".packageinfo"
        untrusted_odhcpd = Path(tmp) / "odhcpd"
        untrusted_odhcpd.mkdir()
        (untrusted_odhcpd / "Makefile").write_text(
            "PKG_SOURCE_VERSION:=" + ODHCPD_COMMIT + "\n", encoding="utf-8")
        try:
            verify_odhcpd_source(untrusted_odhcpd)
        except ValueError:
            pass
        else:
            raise AssertionError("revision text without exact pinned recipe bytes accepted")
        metadata.write_bytes(b"Source-Makefile: package/test/Makefile\n\n"
                             b"Package: test\nDepends: +libc +@PCI_SUPPORT\nProvides: virtual-test\n@@\n"
                             b"Package: luci-app-test\nDepends: +test\n@@\n")
        parsed = parse_packageinfo(metadata)
        assert parsed["test"]["Provides"] == "virtual-test"
        normalize(path, ROOT / "config/r3g.config", metadata, True)
        normalized = parse_config(path)
        assert normalized["CONFIG_PACKAGE_luci-app-test"] == "n"
        assert normalized["CONFIG_PACKAGE_test"] == "n"
        assert normalized["CONFIG_PACKAGE_r3g-ui"] == "y"
        path.write_bytes(b"CONFIG_X=y\nCONFIG_X=y\n")
        try:
            parse_config(path)
        except ValueError:
            pass
        else:
            raise AssertionError("duplicate symbols accepted")
        path.write_bytes(b"CONFIG_X=y\r\n")
        try:
            parse_config(path)
        except ValueError:
            pass
        else:
            raise AssertionError("CRLF accepted")
    lock = load_lock(ROOT / "config/sources.lock.json")
    assert lock["odhcpd"]["source_revision"] == ODHCPD_COMMIT
    assert lock["connlimit"]["status"] == "blocked"
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sources.lock.json"
        for section, key, value in [
                ("odhcpd", "source_date", "2026-06-29"),
                ("odhcpd", "source_revision", "0" * 40),
                ("odhcpd", "recipe_sha256", "0" * 64),
                ("odhcpd", "source_mirror_hash", "0" * 64),
                ("odhcpd", "selected_variant", "odhcpd"),
                ("odhcpd.static_pd", "status", "supported"),
                ("odhcpd.static_pd", "reason", ""),
                ("odhcpd.static_pd", "availability", "available"),
                ("connlimit", "status", "supported"),
                ("connlimit", "blocker", "")]:
            changed = json.loads(json.dumps(lock))
            target = changed
            for part in section.split("."):
                target = target[part]
            target[key] = value
            path.write_text(json.dumps(changed), encoding="utf-8")
            try:
                load_lock(path)
            except ValueError:
                pass
            else:
                raise AssertionError(f"unreviewed {section}.{key} accepted")
    print("verify-config: self-tests passed (not a firmware build)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", nargs="?", type=Path)
    parser.add_argument("--lock", type=Path, default=ROOT / "config/sources.lock.json")
    parser.add_argument("--seed", type=Path, default=ROOT / "config/r3g.config")
    parser.add_argument("--package-info", type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--initialize", action="store_true")
    modes.add_argument("--prune", action="store_true")
    modes.add_argument("--self-test", action="store_true")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    report = {"ok": False}
    try:
        load_lock(args.lock)
        if args.self_test:
            self_test()
            return 0
        if args.config is None:
            parser.error("configuration path is required")
        if args.initialize or args.prune:
            if args.package_info is None:
                parser.error("normalization requires --package-info")
            normalize(args.config, args.seed, args.package_info, args.initialize)
            print("Configuration normalized; make defconfig and verify must follow.")
            return 0
        config = parse_config(args.config)
        packages = parse_packageinfo(args.package_info) if args.package_info else None
        report = verify(config, packages, parse_config(args.seed))
        report["config_sha256"] = sha256(args.config)
        report["source_lock_sha256"] = sha256(args.lock)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        report = {"ok": False, "errors": [str(exc)]}
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for error in report.get("errors", []):
        print("ERROR: " + error, file=sys.stderr)
    if report["ok"]:
        print("Configuration verified; dependency metadata " +
              ("checked." if args.package_info else "NOT supplied (policy check only)."))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
