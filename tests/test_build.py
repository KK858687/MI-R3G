#!/usr/bin/env python3
"""Offline build-gate regressions, NOT a LEDE/make or firmware test.

Only Python's standard library and temporary synthetic data are used. Importing
this module does not fetch sources, start a process, or touch device state.
"""

import ast
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


def load_script(name):
    spec = importlib.util.spec_from_file_location("r3g_test_" + name.replace("-", "_"), ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    # No __pycache__ is left in the source tree, including when tests discover us.
    with mock.patch.object(sys, "dont_write_bytecode", True):
        spec.loader.exec_module(module)
    return module


def uimage(data=b"synthetic MIPS loader", arch=5, kind=2, compression=0):
    header = struct.pack(">7I4B32s", 0x27051956, 0, 1, len(data), 0x80001000, 0x80001000,
                         zlib.crc32(data), 5, arch, kind, compression, b"synthetic fixture")
    return header[:4] + struct.pack(">I", zlib.crc32(header)) + header[8:] + data


def fwtool_chunk(data, payload, kind=1):
    content = data + payload
    # Independent bitwise implementation of the upstream fwtool CRC accumulator
    # (initial ~0, reflected polynomial, no final xor), not the verifier's zlib.
    crc = 0xFFFFFFFF
    for byte in content:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0xEDB88320 if crc & 1 else 0)
    return content + struct.pack(">IIB3xI", 0x46577830, crc,
                                 kind, len(payload) + 16)


def metadata(board="xiaomi_mi-router-3g", devices=None):
    return {
        "metadata_version": "1.1", "compat_version": "1.1",
        "new_supported_devices": devices if devices is not None else ["xiaomi,mi-router-3g"],
        "supported_devices": ["synthetic legacy migration warning"],
        "version": {"target": "ramips/mt7621", "board": board, "revision": "r0-9b2171e9"},
    }


def sysupgrade(kernel, info=None, root=b"hsqs-synthetic-not-a-filesystem", extra=None):
    archive_data = io.BytesIO()
    with tarfile.open(fileobj=archive_data, mode="w") as archive:
        entries = {"CONTROL": b"BOARD=xiaomi_mi-router-3g\n", "kernel": kernel, "root": root}
        entries.update(extra or {})
        for name, data in entries.items():
            member = tarfile.TarInfo("sysupgrade-xiaomi_mi-router-3g/" + name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return fwtool_chunk(archive_data.getvalue(), b"\0" * 8 + json.dumps(info or metadata()).encode())


class BuildPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = load_script("verify-config")

    def test_repository_seed_satisfies_package_policy(self):
        seed = self.policy.parse_config(ROOT / "config/r3g.config")
        # Kconfig, NOT this fixture, must still establish the actual dependency
        # closure on Linux. Here we test the literal reviewed seed contract only.
        report = self.policy.verify({**self.policy.REQUIRED_FLAGS,
                                     **{"CONFIG_PACKAGE_" + p: "y" for p in self.policy.REQUIRED_CONFIG_PACKAGES}, **seed}, seed=seed)
        self.assertTrue(report["ok"], report["errors"])

    def test_permanent_configuration_conflicts_are_rejected(self):
        good = {**self.policy.REQUIRED_FLAGS,
                **{"CONFIG_PACKAGE_" + p: "y" for p in self.policy.REQUIRED_CONFIG_PACKAGES}}
        for key, value in [("CONFIG_USE_APK", "y"), ("CONFIG_SIGNATURE_CHECK", "n"),
                           ("CONFIG_PACKAGE_luci-base", "m"), ("CONFIG_PACKAGE_rpcd", "y"),
                           ("CONFIG_PACKAGE_kmod-mediatek-hnat", "y"),
                           ("CONFIG_PACKAGE_kmod-dsa-rtl837x", "m"),
                           ("CONFIG_PACKAGE_firewall4", "m"), ("CONFIG_PACKAGE_kmod-nft-offload", "n"),
                           ("CONFIG_TARGET_ramips_mt7621_DEVICE_xiaomi_mi-router-3g-v2", "y")]:
            with self.subTest(key=key):
                self.assertFalse(self.policy.verify({**good, key: value})["ok"])

    def test_lock_pins_flash_layout_kernel_and_feed_syntax(self):
        lock = self.policy.load_lock(ROOT / "config/sources.lock.json")
        for section, key, value in [("device", "target", "ramips/mt7620"),
                                    ("device", "ubi_partition_bytes", 128 * 1024**2),
                                    ("device", "kernel_offset", "0x200000"),
                                    ("upstream", "kernel_version", "7.0"),
                                    (None, "feed_syntax", lock["feed_syntax"] + "bad")]:
            with self.subTest(key=key), tempfile.TemporaryDirectory() as temporary:
                changed = copy.deepcopy(lock)
                (changed[section] if section else changed)[key] = value
                path = Path(temporary) / "lock.json"
                path.write_text(json.dumps(changed), encoding="utf-8")
                with self.assertRaises(ValueError):
                    self.policy.load_lock(path)

    def test_static_pd_is_deferred_and_cannot_be_claimed_available(self):
        lock = self.policy.load_lock(ROOT / "config/sources.lock.json")
        odhcpd = lock["odhcpd"]
        self.assertEqual(odhcpd["recipe"], "package/network/services/odhcpd/Makefile")
        self.assertEqual(odhcpd["source_date"], "2026-12-14")
        self.assertEqual(odhcpd["source_revision"], self.policy.ODHCPD_COMMIT)
        self.assertEqual(odhcpd["recipe_sha256"], self.policy.ODHCPD_RECIPE_SHA256)
        self.assertEqual(odhcpd["source_mirror_hash"], self.policy.ODHCPD_MIRROR_HASH)
        self.assertEqual(odhcpd["selected_variant"], "odhcpd-ipv6only")
        self.assertNotIn("local_patch", odhcpd)
        self.assertNotIn("apply_helper", odhcpd)
        self.assertEqual(set(odhcpd["static_pd"]), {"status", "reason"})
        self.assertEqual(odhcpd["static_pd"]["status"], "deferred")
        self.assertTrue(odhcpd["static_pd"]["reason"].strip())

        for key, value in (("status", "supported"), ("reason", ""), ("availability", "available")):
            with self.subTest(key=key), tempfile.TemporaryDirectory() as temporary:
                changed = copy.deepcopy(lock)
                changed["odhcpd"]["static_pd"][key] = value
                path = Path(temporary) / "lock.json"
                path.write_text(json.dumps(changed), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "static-PD"):
                    self.policy.load_lock(path)

    def test_description_text_cannot_replace_package_dependency_or_origin(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / ".packageinfo"
            path.write_bytes(b"Source-Makefile: package/test/Makefile\nPackage: test\n"
                             b"Depends: +libc\nRepository: base\nDescription: It\xa1\xafs\n"
                             b"Repository: untrusted\nDepends: +wrong\nPackage: not-real\n@@\n"
                             b"Config:\n\t# \xa1\xaf\nPackage: also-not-real\n@@\n"
                             b"Package: next\nDepends: +test\n@@\n")
            parsed = self.policy.parse_packageinfo(path)
            self.assertEqual(set(parsed), {"test", "next"})
            self.assertEqual(parsed["test"]["Depends"], "+libc")
            self.assertEqual(parsed["test"]["Repository"], "base")
            self.assertEqual(parsed["next"]["Source-Makefile"], "package/test/Makefile")

    def test_non_ascii_package_policy_fields_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / ".packageinfo"
            for line in (b"Package: bad\xa1", b"Depends: libc\xa1", b"Provides: libc\xa1",
                         b"Repository: base\xa1", b"Source-Makefile: bad\xa1/Makefile",
                         b"Version: 1.0-\xa1", b"Build-Variant: nft\xa1", b"Kernel-Config: CONFIG_BAD\xa1"):
                with self.subTest(line=line), self.assertRaises(ValueError):
                    path.write_bytes(b"Package: test\n" + line + b"\n@@\n")
                    self.policy.parse_packageinfo(path)

    def test_old_duplicate_exceptions_are_not_carried_into_official_baseline(self):
        firmware = ("package/firmware/ath11k-firmware/Makefile",
                    "package/firmware/linux-firmware/Makefile")
        cases = {**dict.fromkeys(("ath11k-firmware-ipq5018", "ath11k-firmware-ipq8074",
                                 "ath11k-firmware-qcn9074"), firmware),
                 "kmod-dsa-rtl837x": ("package/kernel/rtl837x/Makefile",
                                     "package/kernel/rtl837x-dsa/Makefile")}
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / ".packageinfo"

            def stanza(name, source, fields="Depends: +libc\nProvides: @virtual\n"):
                return f"Source-Makefile: {source}\nPackage: {name}\n{fields}@@\n"

            for name, (a, b) in cases.items():
                changed = "package/elsewhere/Makefile"
                for sources in ((a, b), (b, a), (a,), (b,), (changed,), (a, a),
                                (a, changed), (changed, b), (a, b, a), (a, b, changed)):
                    with self.subTest(name=name, sources=sources):
                        path.write_bytes("".join(stanza(name, source) for source in sources).encode("ascii"))
                        if len(sources) == 1:
                            self.assertIn(name, self.policy.parse_packageinfo(path))
                        else:
                            with self.assertRaisesRegex(ValueError, "duplicate package metadata"):
                                self.policy.parse_packageinfo(path)
                with self.subTest(name=name, malformed_second_record=True):
                    path.write_bytes((stanza(name, a) + stanza(name, b, "Depends: +libc\nDepends: +test\n")).encode("ascii"))
                    with self.assertRaisesRegex(ValueError, "duplicate package metadata"):
                        self.policy.parse_packageinfo(path)
            path.write_bytes((stanza("ath11k-firmware-other", firmware[0]) +
                              stanza("ath11k-firmware-other", firmware[1])).encode("ascii"))
            with self.assertRaisesRegex(ValueError, "duplicate package metadata"):
                self.policy.parse_packageinfo(path)

    def test_duplicate_package_selection_is_forbidden_and_pruned(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / ".config"
            seed = Path(temporary) / "seed"
            metadata = Path(temporary) / ".packageinfo"
            for name in sorted(self.policy.DISABLED_FOREIGN_PACKAGES):
                key = "CONFIG_PACKAGE_" + name
                metadata.write_bytes("".join(
                    f"Source-Makefile: {source}\nPackage: {name}\n@@\n"
                    for source in ["package/unused/Makefile"]).encode("ascii"))
                for value in ("y", "m"):
                    with self.subTest(name=name, value=value):
                        selection = f"{key}={value}\n".encode("ascii")
                        self.assertIn(f"forbidden package selected: {name}",
                                      self.policy.verify({key: value})["errors"])
                        seed.write_bytes(selection)
                        path.write_bytes(selection)
                        for initialize in (False, True):
                            with self.assertRaisesRegex(ValueError, "seed selects forbidden package"):
                                self.policy.normalize(path, seed, metadata, initialize)
                            self.assertEqual(path.read_bytes(), selection)
                        seed.write_bytes(b"")
                        self.policy.normalize(path, seed, metadata, False)
                        self.assertEqual(self.policy.parse_config(path)[key], "n")

    def test_kernel_dependency_is_implicit_at_config_time(self):
        config = {"CONFIG_PACKAGE_test-module": "y"}
        self.assertEqual(self.policy.audit_dependencies(config, {"test-module": {"Depends": "+kernel"}}), (1, []))
        self.assertIn("unexpected package metadata for implicit package: kernel",
                      self.policy.audit_package_origins(config, {"kernel": {}}))
        self.assertNotIn("CONFIG_PACKAGE_kernel", self.policy.parse_config(ROOT / "config/r3g.config"))
        self.assertIn("kernel", self.policy.REQUIRED_PACKAGES)

    def test_virtual_conditional_dependency_closure(self):
        config = {"CONFIG_PACKAGE_consumer": "y", "CONFIG_PACKAGE_provider": "y", "CONFIG_IPV6": "y"}
        packages = {"consumer": {"Depends": "+(IPV6&&!USE_APK):virtual +!IPV6:unused +@PCI_SUPPORT"},
                    "provider": {"Provides": "@virtual"}}
        self.assertEqual(self.policy.audit_dependencies(config, packages), (1, []))
        self.assertTrue(self.policy.audit_dependencies({**config, "CONFIG_PACKAGE_provider": "m"}, packages)[1])

    def test_unknown_dependency_syntax_fails_closed(self):
        for expression in ("IPV6=1", "IPV6 || USE_APK", "(IPV6", "IPV6||"):
            with self.subTest(expression=expression), self.assertRaises(ValueError):
                self.policy.condition_value(expression, {})

    def test_upnp_keeps_only_the_nftables_variant(self):
        seed = self.policy.parse_config(ROOT / "config/r3g.config")
        self.assertEqual(seed.get("CONFIG_PACKAGE_" + self.policy.MINIUPNPD_PACKAGE), "y")
        for name in ("miniupnpd", "miniupnpd-iptables", "miniupnpd-nftables-extra", "upnpd"):
            with self.subTest(name=name):
                self.assertTrue(self.policy.forbidden_package(name))
                self.assertIn(f"forbidden package selected: {name}",
                              self.policy.verify({**seed, "CONFIG_PACKAGE_" + name: "m"})["errors"])

    def reviewed_packages(self):
        policy = self.policy
        daemon = policy.MINIUPNPD_PACKAGE
        names = policy.REQUIRED_CONFIG_PACKAGES | policy.MINIUPNPD_DEPS
        config = dict.fromkeys(("CONFIG_PACKAGE_" + name for name in names), "y")
        packages = {name: {"Repository": "packages" if name in policy.FEED_PACKAGES else "base"}
                    for name in names}
        for name, (repo, makefile) in policy.MINIUPNPD_PACKAGE_ORIGINS.items():
            packages[name].update({"Repository": repo, "Source-Makefile": makefile})
        for name, recipe in {**policy.VPN_PACKAGE_RECIPES, **policy.MWAN_RECIPES}.items():
            packages[name]["Source-Makefile"] = recipe
        for name, version in policy.VPN_PACKAGE_VERSIONS.items():
            packages[name]["Version"] = version
        packages[policy.MWAN_PACKAGE]["Version"] = policy.MWAN_PACKAGE_VERSION
        packages["ip-full"]["Provides"] = "@ip-full-any ip"
        packages["kmod-nft-xfrm"]["Kernel-Config"] = "CONFIG_NFT_XFRM"
        for name in policy.CONNLIMIT_PACKAGES:
            packages[name] = {"Source-Makefile": "package/kernel/linux/Makefile"}
        packages["kmod-nf-conncount"]["Kernel-Config"] = "CONFIG_NETFILTER_CONNCOUNT"
        packages["kmod-nft-connlimit"]["Kernel-Config"] = "CONFIG_NFT_CONNLIMIT"
        for name, dependencies in policy.REQUIRED_RUNTIME_DEPENDENCIES.items():
            packages[name]["Depends"] = " ".join(
                dep if name == "r3g-ui" and dep in {"ppp", "pptpd", "miniupnpd-nftables", "strongswan", "curl", "ddns-scripts", "ddns-scripts-cloudflare", "ddns-scripts-dnspod", "firewall4", "libustream-openssl", "openssl-util", "smartdns", "strongswan-mod-openssl", "strongswan-swanctl"} else "+" + dep
                for dep in sorted(dependencies))
        packages[daemon].update({"Version": "2.3.11-r1", "Build-Variant": "nftables",
                                "Provides": "@miniupnpd-nftables-any miniupnpd"})
        self.assertEqual(policy.audit_package_origins(config, packages), [])
        self.assertEqual(policy.audit_dependencies(config, packages)[1], [])
        return config, packages

    def test_ui_recipe_preserves_all_selects_except_fourteen_reviewed_ordinary_prerequisites(self):
        source = (ROOT / "package/r3g-ui/Makefile").read_text(encoding="utf-8")
        stanzas = re.findall(r"^define Package/r3g-ui\n(.*?)^endef$", source, re.M | re.S)
        self.assertEqual(len(stanzas), 1)
        declarations = re.findall(r"^[ \t]*DEPENDS:=(.*)$", stanzas[0].replace("\\\n", " "), re.M)
        self.assertEqual(len(declarations), 1)
        ordinary = {"ppp", "pptpd", "miniupnpd-nftables", "strongswan", "curl", "ddns-scripts", "ddns-scripts-cloudflare", "ddns-scripts-dnspod", "firewall4", "libustream-openssl", "openssl-util", "smartdns", "strongswan-mod-openssl", "strongswan-swanctl"}
        self.assertEqual(set(self.policy.UI_ORDINARY_DEPENDENCIES), ordinary)
        expected = sorted(name if name in ordinary else "+" + name
                          for name in self.policy.REQUIRED_RUNTIME_DEPENDENCIES["r3g-ui"])
        self.assertEqual(sorted(declarations[0].split()), expected)
        seed = self.policy.parse_config(ROOT / "config/r3g.config")
        for name in self.policy.REQUIRED_RUNTIME_DEPENDENCIES["r3g-ui"]:
            self.assertEqual(seed["CONFIG_PACKAGE_" + name], "y", name)

    def test_ui_ordinary_prerequisites_cannot_be_missing_modular_or_disabled(self):
        seed = self.policy.parse_config(ROOT / "config/r3g.config")
        good = {**self.policy.REQUIRED_FLAGS,
                **dict.fromkeys(("CONFIG_PACKAGE_" + name for name in self.policy.REQUIRED_CONFIG_PACKAGES), "y")}
        for name in ("ppp", "pptpd", "miniupnpd-nftables", "strongswan", "curl", "ddns-scripts", "ddns-scripts-cloudflare", "ddns-scripts-dnspod", "firewall4", "libustream-openssl", "openssl-util", "smartdns", "strongswan-mod-openssl", "strongswan-swanctl"):
            key = "CONFIG_PACKAGE_" + name
            for value in (None, "m", "n"):
                with self.subTest(package=name, value=value):
                    changed = {k: v for k, v in good.items() if k != key}
                    if value is not None:
                        changed[key] = value
                    errors = self.policy.verify(changed, seed=seed)["errors"]
                    self.assertIn(f"required package {name} must be y, not m/n/absent", errors)
                    self.assertIn(f"seed request not satisfied: {key}=y", errors)

    def test_generated_provides_requires_exact_self_marker_and_provider(self):
        config, packages = self.reviewed_packages()
        for name, marker, provider in (("ip-full", "@ip-full-any", "ip"),
                                       ("miniupnpd-nftables", "@miniupnpd-nftables-any", "miniupnpd")):
            valid = marker + " " + provider
            self.assertEqual(packages[name]["Provides"], valid)
            invalid = ("", marker, provider, provider + " " + marker,
                       valid + " " + provider, valid + " " + marker,
                       "@foreign-any " + provider, marker + " @" + provider,
                       "@" + marker + " " + provider, valid + " extra",
                       valid + " @foreign-any", marker.replace("-any", "") + " " + provider)
            for value in invalid:
                with self.subTest(package=name, provides=value):
                    changed = {**packages, name: {**packages[name], "Provides": value}}
                    self.assertTrue(any(name in error for error in
                                        self.policy.audit_package_origins(config, changed)))
            for whitespace in (valid, "\t" + marker + "  " + provider + "\t"):
                changed = {**packages, name: {**packages[name], "Provides": whitespace}}
                self.assertEqual(self.policy.audit_package_origins(config, changed), [])

    def test_vpn_selection_versions_and_exact_exceptions(self):
        policy = self.policy
        config, packages = self.reviewed_packages()
        seed = policy.parse_config(ROOT / "config/r3g.config")
        for name in policy.VPN_PACKAGES:
            key = "CONFIG_PACKAGE_" + name
            self.assertEqual(seed[key], "y")
            with self.subTest(name=name):
                self.assertIn(f"required package {name} must be y, not m/n/absent",
                              policy.verify({**policy.REQUIRED_FLAGS, **config, key: "m"}, packages)["errors"])
        for name in ("wireguard-tools", "kmod-wireguard"):
            self.assertTrue(policy.FORBIDDEN.match(name))
            self.assertTrue(policy.forbidden_package(name))
        for name in ("wireguard", "wireguard-tools-extra", "kmod-wireguard-extra", "strongswan-full",
                     "strongswan-mod-stroke", "strongswan-ipsec", "strongswan-mod-updown", "openvpn",
                     "ip-tiny", "strongswan-mod-attr", "ppp-multilink", "node", "python3"):
            self.assertTrue(policy.forbidden_package(name), name)
        for name in policy.VPN_PACKAGE_VERSIONS:
            for key in ("Version", "Source-Makefile"):
                changed = {**packages, name: {**packages[name], key: "wrong"}}
                self.assertTrue(any(name in e for e in policy.audit_package_origins(config, changed)))

    def test_vpn_conditional_deps_ip_provider_and_xfrm(self):
        policy = self.policy
        config, packages = self.reviewed_packages()
        config["CONFIG_IPV6"] = "y"
        packages["strongswan"]["Depends"] = ("+libpthread +!TARGET_airoha_an7581:ip +TARGET_airoha_an7581:ip-full "
                                             "+kmod-ipsec +kmod-ipsec4 +IPV6:kmod-ipsec6")
        # Disabled recipes may still occur in scanner metadata, never selections.
        packages["wireguard-tools"] = {"Depends": "+!BUSYBOX_CONFIG_IP:ip +!BUSYBOX_CONFIG_FEATURE_IP_LINK:ip +kmod-wireguard"}
        packages["strongswan-mod-openssl"]["Depends"] = "strongswan +PACKAGE_strongswan-mod-openssl:libopenssl"
        self.assertEqual(policy.audit_dependencies(config, packages)[1], [])
        packages["ip-full"].pop("Provides")
        self.assertTrue(any("requires ip=y" in e for e in policy.audit_dependencies(config, packages)[1]))
        packages["kmod-nft-xfrm"]["Kernel-Config"] = "CONFIG_XFRM_USER"
        self.assertIn("VPN Kernel-Config mismatch: kmod-nft-xfrm", policy.audit_package_origins(config, packages))

    def test_mwan3_selection_and_package_origins(self):
        p = self.policy
        config, packages = self.reviewed_packages()
        seed = p.parse_config(ROOT / "config/r3g.config")
        self.assertEqual(p.MWAN_UCODE, {"ucode-mod-" + module for module in
                                      ("rtnl", "uloop", "uci", "ubus", "fs", "socket", "log")})
        for name in p.MWAN_PACKAGES | {"kmod-ipt-offload", "coreutils-stat"}:
            self.assertEqual(seed["CONFIG_PACKAGE_" + name], "y")
            self.assertFalse(p.forbidden_package(name))
        for name in ("mwan3", "mwan3-nft", "rpcd", "rpcd-mod-ucode", "iptables", "ip6tables",
                     "iptables-nft", "iptables-mod-extra", "xtables-nft", "libiptext-nft", "libip4tc",
                     "libip6tc", "libxtables", "ip-tiny", "strongswan-mod-attr"):
            self.assertIn(f"forbidden package selected: {name}",
                          p.verify({**config, **p.REQUIRED_FLAGS, "CONFIG_PACKAGE_" + name: "m"})["errors"])
        for name in p.MWAN_RECIPES:
            changed = {**packages, name: {**packages[name], "Source-Makefile": "package/feeds/packages/mwan3/Makefile"}}
            self.assertTrue(any(f"origin mismatch: {name}:" in e for e in p.audit_package_origins(config, changed)))
        packages[p.MWAN_PACKAGE]["Version"] = "3.6.12-r2"
        self.assertIn("r3g-mwan3 version mismatch", p.audit_package_origins(config, packages))
        packages["netifd"]["Provides"] = "mwan3"
        self.assertIn("unexpected mwan3 provider selected: netifd", p.audit_package_origins(config, packages))

    def test_mwan3_recipe_pins_and_exact_dependencies(self):
        p = self.policy
        lock = p.load_lock(ROOT / "config/sources.lock.json")["mwan3"]
        source = (ROOT / lock["recipe"]).read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            recipe = Path(tmp) / lock["recipe"]
            recipe.parent.mkdir(parents=True)
            recipe.write_bytes(source.encode())
            self.assertEqual(p.verify_mwan3_recipe(tmp), {**lock, "recipe_sha256": p.sha256(recipe)})
            for original, changed in ((lock["commit"], "0" * 40), (lock["source_sha256"], "0" * 64),
                                      ("PKG_VERSION:=3.6.12", "PKG_VERSION:=3.6.13"), ("PKG_RELEASE:=1", "PKG_RELEASE:=2"),
                                      ("codeload.github.com", "example.invalid"), ("CONFLICTS:=mwan3", ""),
                                      ("+ip-full", "+ip-tiny"), ("+ucode-mod-socket", ""), ("+jshn", "+jshn +rpcd"),
                                      ("PKG_HASH:=", "PKG_HASH:=skip\nPKG_HASH:=")):
                self.assertIn(original, source)
                recipe.write_bytes(source.replace(original, changed).encode())
                with self.subTest(original=original), self.assertRaisesRegex(ValueError, "r3g-mwan3"):
                    p.verify_mwan3_recipe(tmp)

    def test_connlimit_requires_concrete_kmods_and_scanned_kconfig(self):
        policy = self.policy
        config, packages = self.reviewed_packages()
        seed = policy.parse_config(ROOT / "config/r3g.config")
        for name in ("kmod-nft-connlimit", "kmod-nf-conncount", "kmod-nft-core", "kmod-nf-conntrack"):
            key = "CONFIG_PACKAGE_" + name
            self.assertEqual(seed[key], "y")
            for value in ("n", "m"):
                with self.subTest(name=name, value=value):
                    result = policy.verify({**policy.REQUIRED_FLAGS, **config, key: value}, packages)
                    self.assertIn(f"required package {name} must be y, not m/n/absent", result["errors"])
            for field, value in (("Repository", "packages"), ("Source-Makefile", "package/other/Makefile")):
                changed = {**packages, name: {**packages[name], field: value}}
                self.assertTrue(any(name in e for e in policy.audit_package_origins(config, changed)))
        for name, deps in (("kmod-nft-connlimit", {"kmod-nft-core", "kmod-nf-conncount"}),
                           ("kmod-nf-conncount", {"kmod-nf-conntrack"})):
            for value in ("", "CONFIG_NFT_LIMIT", packages[name]["Kernel-Config"] + "=n"):
                changed = {**packages, name: {**packages[name], "Kernel-Config": value}}
                self.assertIn(f"ct count Kernel-Config mismatch: {name}", policy.audit_package_origins(config, changed))
            for dep in deps:
                changed = {**packages, name: {**packages[name], "Depends": " ".join(deps - {dep})}}
                self.assertIn(f"runtime dependency declaration missing: {name} requires {dep}",
                              policy.audit_dependencies(config, changed)[1])

    def test_connlimit_rejects_stale_xtables_mapping_from_package_scan(self):
        config, packages = self.reviewed_packages()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / ".packageinfo"
            for shared, depends, valid in (("", "+kmod-nf-conncount", True),
                                           (" CONFIG_NETFILTER_CONNCOUNT", "+kmod-nf-conncount", False),
                                           ("", "", False)):
                path.write_text(f"Source-Makefile: package/kernel/linux/Makefile\nPackage: kmod-ipt-conntrack-extra\n"
                                f"Depends: +kmod-ipt-conntrack {depends}\n"
                                f"Kernel-Config: CONFIG_NETFILTER_XT_MATCH_CONNLIMIT{shared}\n@@\n")
                scan = {**packages, **self.policy.parse_packageinfo(path)}
                self.assertEqual(not self.policy.audit_package_origins(config, scan), valid)

    def test_upnp_requires_exact_metadata_and_concrete_dependency_edges(self):
        policy = self.policy
        daemon = policy.MINIUPNPD_PACKAGE
        config, packages = self.reviewed_packages()
        for field, value in (("Version", "2.3.11-2"), ("Build-Variant", "iptables"), ("Provides", ""),
                             ("Source-Makefile", "package/network/services/miniupnpd/Makefile")):
            with self.subTest(field=field):
                changed = {**packages, daemon: {**packages[daemon], field: value}}
                self.assertTrue(any(daemon in e for e in policy.audit_package_origins(config, changed)))
        for dep in policy.MINIUPNPD_DEPS:
            with self.subTest(dependency=dep):
                changed = {**packages, daemon: {**packages[daemon], "Depends": " ".join(
                    "+" + name for name in sorted(policy.MINIUPNPD_DEPS - {dep}))}}
                self.assertIn(f"runtime dependency declaration missing: {daemon} requires {dep}",
                              policy.audit_dependencies(config, changed)[1])
                alternative = {**config, "CONFIG_PACKAGE_" + dep: "m", "CONFIG_PACKAGE_other": "y"}
                changed = {**packages, "other": {"Provides": f"{dep} @miniupnpd"}}
                errors = policy.audit_package_origins(alternative, changed)
                self.assertIn(f"miniupnpd requires the concrete package {dep}=y", errors)
                self.assertIn("unexpected miniupnpd provider selected: other", errors)
        self.assertIn("unexpected miniupnpd provider selected: other", policy.audit_package_origins(
            {**config, "CONFIG_PACKAGE_other": "m"}, {**packages, "other": {"Provides": "miniupnpd"}}))


class WireGuardDisabledTests(unittest.TestCase):
    """Pure-memory package policy and bounded rootfs-name absence checks."""
    @classmethod
    def setUpClass(cls):
        cls.policy = load_script("verify-config")
        cls.artifacts = load_script("verify-artifacts")

    def good_config(self):
        return {**self.policy.REQUIRED_FLAGS,
                **dict.fromkeys(("CONFIG_PACKAGE_" + name for name in self.policy.REQUIRED_CONFIG_PACKAGES), "y")}

    def test_wireguard_y_m_and_dependency_reselection_are_rejected(self):
        good = self.good_config()
        self.assertTrue(self.policy.verify(good)["ok"])
        for name in self.policy.WIREGUARD_PACKAGES:
            key = "CONFIG_PACKAGE_" + name
            self.assertNotIn(name, self.policy.REQUIRED_PACKAGES)
            for value in ("y", "m"):
                with self.subTest(name=name, value=value):
                    errors = self.policy.verify({**good, key: value}, seed={key: "n"})["errors"]
                    self.assertIn("forbidden package selected: " + name, errors)
                    self.assertIn("seed exclusion reselected: " + key, errors)
            for token in (name, "+" + name, "+IPV6:" + name):
                with self.subTest(dependency=token):
                    config = {**good, "CONFIG_PACKAGE_consumer": "y", "CONFIG_PACKAGE_alias": "y"}
                    packages = {"consumer": {"Depends": token}, "alias": {"Provides": name}}
                    errors = self.policy.audit_dependencies(config, packages)[1]
                    self.assertIn(f"disabled WireGuard dependency: consumer requires {name}", errors)
                    self.assertIn("disabled WireGuard provider selected: alias",
                                  self.policy.audit_package_origins(config, packages))

    def test_shared_crypto_and_tunnel_dependencies_remain_legal(self):
        good = self.good_config()
        for name in self.policy.WIREGUARD_DEPS:
            with self.subTest(name=name):
                self.assertNotIn(name, self.policy.REQUIRED_PACKAGES)
                self.assertFalse(self.policy.forbidden_package(name))
                config = {**good, "CONFIG_PACKAGE_consumer": "y", "CONFIG_PACKAGE_" + name: "y"}
                self.assertTrue(self.policy.verify(config)["ok"])
                self.assertEqual(self.policy.audit_dependencies(config, {"consumer": {"Depends": "+" + name}}), (1, []))
        self.assertTrue({"ip-full", "libbpf"} <= self.policy.REQUIRED_PACKAGES)

    def test_wireguard_normalization_refuses_seed_requests_and_prunes_stale_selections(self):
        metadata = {name: {} for name in self.policy.WIREGUARD_PACKAGES | self.policy.WIREGUARD_DEPS}
        for initialize in (False, True):
            for name in self.policy.WIREGUARD_PACKAGES:
                for value in ('y', 'm'):
                    with self.subTest(initialize=initialize, name=name, value=value):
                        with mock.patch.object(self.policy, 'parse_config', return_value={'CONFIG_PACKAGE_' + name: value}), \
                                mock.patch.object(self.policy, 'parse_packageinfo', return_value=metadata), \
                                mock.patch.object(Path, 'write_bytes') as write:
                            with self.assertRaisesRegex(ValueError, 'seed selects forbidden package'):
                                self.policy.normalize('config', 'seed', 'metadata', initialize)
                            write.assert_not_called()
            seed = {'CONFIG_PACKAGE_' + name: 'n' for name in self.policy.WIREGUARD_PACKAGES}
            seed.update({'CONFIG_PACKAGE_ip-full': 'y', 'CONFIG_PACKAGE_libbpf': 'y'})
            stale = {'CONFIG_PACKAGE_' + name: 'y' for name in metadata}
            with mock.patch.object(self.policy, 'parse_config', side_effect=lambda path: seed if str(path) == 'seed' else stale), \
                    mock.patch.object(self.policy, 'parse_packageinfo', return_value=metadata), \
                    mock.patch.object(Path, 'is_file', return_value=False), \
                    mock.patch.object(Path, 'write_bytes') as write:
                self.policy.normalize('config', 'seed', 'metadata', initialize)
                data = write.call_args.args[0]
                for name in self.policy.WIREGUARD_PACKAGES:
                    self.assertIn(('# CONFIG_PACKAGE_' + name + ' is not set\n').encode(), data)
                for name in ('ip-full', 'libbpf'):
                    self.assertIn(('CONFIG_PACKAGE_' + name + '=y\n').encode(), data)
                if not initialize:
                    for name in self.policy.WIREGUARD_DEPS:
                        self.assertIn(('CONFIG_PACKAGE_' + name + '=y\n').encode(), data)

    def test_wireguard_installed_packages_aliases_and_dependencies_are_rejected(self):
        case = ArtifactGateTests()
        case.artifacts = self.artifacts
        status, _ = case.reviewed_status()

        def check(packages):
            return self.artifacts.check_installed({name: fields["Version"] for name, fields in packages.items()}, packages)

        self.assertTrue(check(status))
        for name in sorted(self.policy.WIREGUARD_PACKAGES | {"wireguard-tools-extra", "kmod-wireguard-extra"}):
            for suffix in ("", "123"):
                with self.subTest(package=name, suffix=suffix), self.assertRaisesRegex(ValueError, "forbidden installed package"):
                    check({**status, name + suffix: {"Version": "1", "ABIVersion": suffix}})
        for name in self.policy.WIREGUARD_PACKAGES:
            with self.subTest(provider=name), self.assertRaisesRegex(ValueError, "disabled WireGuard installed provider"):
                check({**status, "alias": {"Version": "1", "Provides": name}})
            with self.subTest(dependency=name), self.assertRaisesRegex(ValueError, "disabled WireGuard installed dependency"):
                check({**status, "consumer": {"Version": "1", "Depends": name + " | libc"}})

    def absence_fixture(self, entries=None, symbols=b"# CONFIG_WIREGUARD is not set\n"):
        """Mock only the Path surface consumed by check_wireguard_disabled."""
        from pathlib import PurePosixPath
        entries = dict(entries or {})
        directories = {"", "usr/lib/opkg/info", "lib/modules/6.18.68"}
        for relative in entries:
            directories.update(str(parent) for parent in PurePosixPath(relative).parents if str(parent) != ".")
        reads = []

        class MemoryPath:
            def __init__(self, value):
                self.value = PurePosixPath(value)
            def __truediv__(self, value):
                return MemoryPath(self.value / value)
            @property
            def parent(self):
                return MemoryPath(self.value.parent)
            @property
            def name(self):
                return self.value.name
            def __eq__(self, other):
                return isinstance(other, MemoryPath) and self.value == other.value
            def __str__(self):
                return str(self.value)
            def as_posix(self):
                return self.value.as_posix()
            def relative_to(self, other):
                return MemoryPath(self.value.relative_to(other.value))
            def relative(self):
                return self.value.relative_to('/fixture/root').as_posix()
            def is_symlink(self):
                return entries.get(self.relative()) == 'symlink'
            def exists(self):
                return self.relative() in directories or entries.get(self.relative()) == 'file'
            def is_dir(self):
                return self.relative() in directories and not self.is_symlink()
            def resolve(self):
                parts = self.relative().split('/')
                if any(entries.get('/'.join(parts[:i])) == 'symlink' for i in range(1, len(parts) + 1)):
                    return MemoryPath('/escaped')
                return self
            def iterdir(self):
                prefix = self.relative().rstrip('/') + '/'
                for relative in sorted(directories | entries.keys()):
                    if relative.startswith(prefix) and '/' not in relative[len(prefix):]:
                        yield MemoryPath('/fixture/root/' + relative)
            def read_bytes(self):
                reads.append(self.as_posix())
                return symbols

        root = MemoryPath('/fixture/root')
        with mock.patch.object(self.artifacts, 'regular', side_effect=lambda path, maximum=None: path):
            self.artifacts.check_wireguard_disabled(root, '6.18.68')
        self.assertEqual(reads, ['/fixture/linux-ramips_mt7621/linux-6.18.68/.config'])

    def test_wireguard_absence_accepts_only_non_wg_names(self):
        self.absence_fixture({'usr/libexec/r3g-vpn/wireguard': 'file',
                              'usr/bin/ip': 'file', 'lib/modules/6.18.68/udp_tunnel.ko': 'file',
                              'usr/lib/opkg/info/ip-full.list': 'file'})
        self.assertNotIn('wireguard-tools', self.artifacts.VPN_PROGRAMS)
        self.assertNotIn('kmod-wireguard', self.artifacts.VPN_MODULES)

    def test_wireguard_executable_module_package_files_and_symlinks_are_rejected(self):
        paths = [f'{directory}/{name}' for directory in ('bin', 'sbin', 'usr/bin', 'usr/sbin', 'usr/libexec')
                 for name in ('wg', 'wg-quick')]
        paths += [f'lib/modules/6.18.68/kernel/net/wireguard/{name}' for name in
                  ('wireguard.ko', 'wireguard.ko.gz', 'wireguard.ko.xz', 'wireguard.ko.zst')]
        paths += [f'usr/lib/opkg/info/{name}.{extension}' for name in ('wireguard-tools', 'kmod-wireguard')
                  for extension in ('list', 'control', 'postinst')]
        for relative in paths:
            for kind in ('file', 'symlink'):
                with self.subTest(path=relative, kind=kind), self.assertRaisesRegex(ValueError, 'WireGuard'):
                    self.absence_fixture({relative: kind})

    def test_wireguard_kernel_selection_unsafe_ancestors_and_audit_limit_are_rejected(self):
        for value in (b'y', b'm'):
            with self.subTest(symbol=value), self.assertRaisesRegex(ValueError, 'kernel configuration'):
                self.absence_fixture(symbols=b'CONFIG_WIREGUARD=' + value + b'\n')
        for relative in ('usr', 'usr/bin', 'usr/lib/opkg', 'lib/modules', 'lib/modules/6.18.68/kernel'):
            with self.subTest(ancestor=relative), self.assertRaisesRegex(ValueError, 'WireGuard'):
                self.absence_fixture({relative: 'symlink'})
        with self.assertRaisesRegex(ValueError, 'exceeds 8192'):
            self.absence_fixture({f'lib/modules/6.18.68/filler{i}.ko': 'file' for i in range(8193)})


class NetworkRetryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.retry = load_script("network-retry")

    def test_recovery_mapping_keeps_original_official_archive_and_recipe_hashes(self):
        self.assertEqual(self.retry.RECOVERY_RECIPES, {
            "fortify-headers-1.1.tar.zst": (
                "toolchain/fortify-headers/Makefile",
                "f2ce18b031aecbf43d18142941ece7c90691a8b4e96fbb1d5af94f24e5572dad",
                "7193582dca18049c91eb889e7e1fe6315d71576af767822d2739c6c88cd703e1"),
            "libbpf-1.6.2.tar.zst": (
                "package/libs/libbpf/Makefile",
                "9620f45b4fc0ee5e0f43502634fe48fbcb34ab49d2553b7275fa92f7e02d3dc7",
                "d43646eef1fee4701e85f91111f68879ac9f33c19fbe22e52263fb942fb4c738"),
        })

    def test_transient_transport_diagnostics(self):
        for message in ["fatal: unable to access 'https://example.invalid': Connection timed out",
                        "fatal: unable to access 'https://example.invalid': The requested URL returned error: 503",
                        "error: RPC failed; curl 56 Recv failure: Connection was reset",
                        "curl: (28) Operation timed out after 30000 milliseconds",
                        "wget: unable to resolve host address: Temporary failure in name resolution",
                        "ERROR 429: Too Many Requests."]:
            with self.subTest(message=message):
                self.assertTrue(self.retry.retryable([message], "fetch"))

    def test_permanent_or_unknown_errors_never_retry(self):
        errors = ["fatal: remote error: upload-pack: not our ref 0123",
                  "fatal: couldn't find remote ref 0123", "fatal: invalid refspec 'bad'",
                  "Hash of the downloaded file does not match (file: bad, requested: good)",
                  "Hash of the local file x does not match", "Checksum mismatch",
                  "sha256sum: WARNING: 1 computed checksum did NOT match",
                  "Could not generate file hash", "Failed to generate hash for file.tar.xz",
                  "fatal: unable to access url: The requested URL returned error: 404",
                  "fatal: Authentication failed", "SSL certificate problem: certificate has expired",
                  "src/test.c:9:2: error: unknown type name 'foo'", "cc1: fatal error: header.h: No such file or directory",
                  "make: *** No rule to make target 'download'. Stop.", "No space left on device"]
        for error in errors:
            with self.subTest(error=error):
                # A parallel timeout must not hide a permanent error.
                self.assertFalse(self.retry.retryable(["Connection timed out", error], "download"))
                self.assertFalse(self.retry.retryable([error], "fetch"))
        self.assertFalse(self.retry.retryable(["An unclassified local failure"], "download"))

    def test_deadline_only_proves_transport_failure_for_git_fetch(self):
        self.assertTrue(self.retry.retryable([], "fetch", timed_out=True))
        self.assertFalse(self.retry.retryable([], "download", timed_out=True))
        self.assertFalse(self.retry.retryable(["Hash mismatch"], "fetch", timed_out=True))

    def exercise(self, sequence, attempts=0, sleeper=None):
        invocations, delays = [], []

        def runner(command, log, timeout):
            rc, text = sequence[len(invocations)]
            invocations.append(tuple(command))
            log.write_text(text, encoding="utf-8")
            return rc, False

        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = self.retry.run_retry(["read-only-fixture"], "download", attempts=attempts,
                                      runner=runner, sleeper=sleeper or delays.append)
        return rc, invocations, delays

    def test_unlimited_default_outlasts_old_six_attempt_cap(self):
        rc, calls, delays = self.exercise([(2, "Connection timed out")] * 12 + [(0, "fixture success")])
        self.assertEqual(rc, 0)
        self.assertEqual(len(calls), 13)
        self.assertEqual(delays, [5, 10, 20, 40, 80] + [120] * 7)

    def test_explicit_finite_override_remains_supported(self):
        rc, calls, delays = self.exercise([(2, "Connection timed out")] * 6, attempts=3)
        self.assertEqual((rc, len(calls), delays), (2, 3, [5, 10]))

    def test_unlimited_mode_stops_on_authentication_compilation_and_unknown_failures(self):
        for error in ("fatal: Authentication failed", "Checksum mismatch", "configuration invalid",
                      "src/test.c:9:2: error: unknown type name 'foo'", "An unclassified local failure"):
            with self.subTest(error=error):
                rc, calls, delays = self.exercise([(2, error), (0, "must not run")])
                self.assertEqual((rc, len(calls), delays), (2, 1, []))

    def test_hash_failure_does_not_reach_a_later_success(self):
        rc, calls, delays = self.exercise([(2, "Connection timed out\nHash mismatch"), (0, "must not run")])
        self.assertEqual((rc, len(calls), delays), (2, 1, []))

    def test_upstream_zero_exit_cannot_hide_a_checksum_failure(self):
        rc, calls, delays = self.exercise([(0, "Hash of the downloaded file does not match\nlater mirror success")])
        self.assertEqual((rc, len(calls), delays), (1, 1, []))

    def test_cancellation_during_backoff_does_not_retry(self):
        def cancel(_delay):
            raise self.retry.Cancelled()

        with self.assertRaises(self.retry.Cancelled):
            self.exercise([(2, "Connection timed out"), (0, "must not run")], sleeper=cancel)

    def test_signal_exit_codes_are_never_retried(self):
        for code in (-15, 130, 137, 143):
            with self.subTest(code=code):
                rc, calls, delays = self.exercise([(code, "Connection timed out")])
                self.assertIn(rc, (130, 137, 143))
                self.assertEqual((len(calls), delays), (1, []))

    def test_posix_cancel_finishes_the_group_even_if_direct_child_exited(self):
        process = mock.Mock(pid=12345)
        process.poll.return_value = 0
        process.wait.return_value = 0
        # Calls are mocked on Windows; real Linux signal/process-group behavior
        # remains a CI execution item, not a claim made by this contract test.
        with mock.patch.object(self.retry.os, "name", "posix"), \
                mock.patch.object(self.retry.os, "killpg", create=True) as killpg, \
                mock.patch.object(self.retry.signal, "SIGKILL", 9, create=True):
            self.retry.stop_process(process)
        self.assertEqual(killpg.call_args_list, [mock.call(12345, self.retry.signal.SIGTERM), mock.call(12345, 9)])

    def test_cli_allows_only_locked_fetch_and_download(self):
        sha = "0" * 40
        with mock.patch.object(self.retry.signal, "signal"), \
                mock.patch.object(sys, "argv", ["retry", "--attempts", "6", "fetch", "fixture", sha]), \
                mock.patch.object(self.retry, "run_retry", return_value=0) as run:
            self.assertEqual(self.retry.main(), 0)
            command, mode, attempts, timeout, _log = run.call_args.args
            self.assertEqual(command[-6:], ["fixture", "fetch", "--depth=1", "--no-tags", "origin", sha])
            self.assertEqual((mode, attempts, timeout), ("fetch", 6, 300))
        for args in (["compile", "fixture"], ["exec", "fixture"], ["fetch", "fixture", "master"],
                     ["--attempts", "-1", "download", "fixture", "2"]):
            with self.subTest(args=args), mock.patch.object(sys, "argv", ["retry", *args]), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as failure:
                self.retry.main()
            self.assertEqual(failure.exception.code, 2)

    def test_cli_defaults_and_explicit_zero_keep_attempt_deadlines_in_ci(self):
        sha = "0" * 40
        for attempt_args in ([], ["--attempts", "0"]):
            for arguments, mode, timeout in ((["fetch", "fixture", sha], "fetch", 300),
                                             (["download", "fixture", "2"], "download", 2400)):
                with self.subTest(attempt_args=attempt_args, mode=mode), \
                        mock.patch.dict(self.retry.os.environ, {"CI": "true"}), \
                        mock.patch.object(self.retry.signal, "signal"), \
                        mock.patch.object(sys, "argv", ["retry", *attempt_args, *arguments]), \
                        mock.patch.object(self.retry, "run_retry", return_value=0) as run:
                    self.assertEqual(self.retry.main(), 0)
                    command, actual_mode, attempts, actual_timeout, _log = run.call_args.args
                    self.assertEqual((actual_mode, attempts, actual_timeout), (mode, 0, timeout))
                    if mode == "fetch":
                        self.assertEqual(command[-6:], ["fixture", "fetch", "--depth=1", "--no-tags", "origin", sha])
                        self.assertIn("credential.helper=", command)
                    else:
                        self.assertEqual(command, ["make", "-C", "fixture", "-j2", "download", "V=s"])

    def test_runner_times_out_a_safe_local_child(self):
        # This is only a private Python child waiting on an event, not Git, make,
        # any device command or a timing-sensitive network test.
        with tempfile.TemporaryDirectory() as temporary:
            result = self.retry.run_attempt([sys.executable, "-c", "import threading; threading.Event().wait()"],
                                            Path(temporary) / "attempt.log", 0.1)
            self.assertEqual(result, (124, True))

    def test_runner_copies_all_safe_child_output_to_the_attempt_log(self):
        with tempfile.TemporaryDirectory() as temporary:
            log = Path(temporary) / "attempt.log"
            console = io.BytesIO()
            with mock.patch.object(self.retry.sys, "stdout", mock.Mock(buffer=console)):
                rc, timed_out = self.retry.run_attempt([sys.executable, "-c", "print('safe fixture output')"], log, 10)
            self.assertEqual((rc, timed_out), (0, False))
            self.assertEqual(log.read_bytes(), console.getvalue())
            self.assertIn(b"safe fixture output", log.read_bytes())

    @staticmethod
    def build224_integrity_diagnostics():
        return (
            "Hash of the downloaded file does not match (file: "
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855, requested: "
            "b6f2628b85b1b23cc06517ec9c74f82d52c4cdbd020f3dd2f00c972a1782950e) - deleting download.",
            "fortify-headers-1.1.tar.xz: Wrong hash (probably caused by .gitattributes), expecting "
            "f2ce18b031aecbf43d18142941ece7c90691a8b4e96fbb1d5af94f24e5572dad, got "
            "ceab7f3bc13170445f79bb68caced109ca2f93378156fa580d4a4e4204e6cd3c",
            "libbpf-1.7.0.tar.xz: Wrong hash (probably caused by .gitattributes), expecting "
            "c5ffaa91d22172cffb75439919876c1db8a75a82c5a2b8182db34f8867b8cab5, got "
            "3bab9c817f936286a2ce0d1bb218ec96631d352c9d0d9247658c1a6b14b58500",
        )

    def diagnostic_output(self, text):
        calls, delays = [], []

        def runner(command, log, timeout):
            calls.append(tuple(command))
            log.write_bytes(text.encode("utf-8"))
            return 0, False

        stderr = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
            rc = self.retry.run_retry(["read-only-fixture"], "download", runner=runner,
                                      sleeper=delays.append)
        return rc, calls, delays, stderr.getvalue()

    def test_build224_real_integrity_diagnostics_reject_zero_exit(self):
        for diagnostic in self.build224_integrity_diagnostics():
            with self.subTest(diagnostic=diagnostic):
                rc, calls, delays = self.exercise([(0, diagnostic + "\nlater mirror success\n")])
                self.assertEqual((rc, len(calls), delays), (1, 1, []))

    def test_build224_real_integrity_diagnostics_win_over_parallel_timeout(self):
        for diagnostic in self.build224_integrity_diagnostics():
            for text in ("Connection timed out\n" + diagnostic, diagnostic + "\nConnection timed out"):
                with self.subTest(diagnostic=diagnostic, text=text):
                    for mode in ("download", "fetch"):
                        self.assertFalse(self.retry.retryable(text.splitlines(), mode, timed_out=True))
                    rc, calls, delays = self.exercise([(2, text), (0, "must not run")])
                    self.assertEqual((rc, len(calls), delays), (2, 1, []))

    def test_integrity_output_preserves_exact_lines_and_all_diagnostics(self):
        first, second, third = self.build224_integrity_diagnostics()
        text = "unrelated parallel package\n  " + first + "  \n\n" + second + "\nother output\n" + third + "\n"
        rc, calls, delays, output = self.diagnostic_output(text)
        self.assertEqual((rc, len(calls), delays), (1, 1, []))
        for number, diagnostic in ((2, "  " + first + "  "), (4, second), (6, third)):
            self.assertIn(f"Source checksum diagnostic at log line {number}: {diagnostic}\n", output)
        self.assertEqual(output.count("Source checksum diagnostic at log line "), 3)
        self.assertEqual(output.count(
            "Source checksum failure was reported; refusing apparent download success.\n"), 1)
        self.assertNotIn("unrelated parallel package", output)

    def test_integrity_scan_keeps_early_failure_and_reads_a_long_tail(self):
        early, late, _ = self.build224_integrity_diagnostics()
        text = "preamble\n" + early + "\n" + "later mirror success\n" * 20000 + late + "\n"
        rc, calls, delays, output = self.diagnostic_output(text)
        self.assertEqual((rc, len(calls), delays), (1, 1, []))
        self.assertIn("Source checksum diagnostic at log line 2: " + early + "\n", output)
        self.assertIn("Source checksum diagnostic at log line 20003: " + late + "\n", output)
        self.assertEqual(output.count("Source checksum diagnostic at log line "), 2)

    def test_integrity_line_numbers_follow_universal_newline_log_reading(self):
        first, second, third = self.build224_integrity_diagnostics()
        text = "progress\r" + first + "\r\nnext progress\r" + second + "\n\n" + third + "\r\n"
        rc, calls, delays, output = self.diagnostic_output(text)
        self.assertEqual((rc, len(calls), delays), (1, 1, []))
        for number, diagnostic in ((2, first), (4, second), (6, third)):
            self.assertIn(f"Source checksum diagnostic at log line {number}: {diagnostic}\n", output)

    @staticmethod
    def mirror_guard_echo(root="/build/openwrt", filename="source.tar.zst", digest="a" * 64):
        return (
            '&& ( file_hash="$(' + root + '/staging_dir/host/bin/mkhash sha256 "' + root + '/dl/' + filename + '")"; '
            '[ "$file_hash" = "' + digest + '" ] || [ "' + digest + '" = "skip" ] || { '
            'echo "Hash mismatch for file ' + filename + ': expected ' + digest + ', got $file_hash"; false; }; )')

    def test_literal_mirror_guard_is_not_an_emitted_checksum_failure(self):
        guard = self.mirror_guard_echo()
        line = "SHELL= flock /build/tmp/.source.flock -c 'download command " + guard + "    '\n"
        with mock.patch.object(self.retry, "verify_recovered_archives") as verify:
            rc, calls, delays, output = self.diagnostic_output(line)
        self.assertEqual((rc, len(calls), delays, output), (0, 1, [], ""))
        verify.assert_not_called()
        self.assertEqual(self.retry.checksum_diagnostic_text(line),
                         "SHELL= flock /build/tmp/.source.flock -c 'download command <literal mirror guard>    '\n")
        rc, calls, delays = self.exercise([(2, line + "Connection timed out"), (0, line)])
        self.assertEqual((rc, len(calls), delays), (0, 2, [5]))
        for error in ("src/test.c:1: error: invalid type", "fatal: Authentication failed"):
            with self.subTest(error=error):
                rc, calls, delays = self.exercise([(2, line + error + "\nConnection timed out")])
                self.assertEqual((rc, len(calls), delays), (2, 1, []))

    def test_build291_complete_verbose_recipe_echo(self):
        # Full observed erofs-utils command from Build291 download-last.log,
        # with its common absolute build root factored out, never executed.
        root = "/home/runner/work/MI-R3G/MI-R3G/build/openwrt-25.12.7"
        line = r'''SHELL= flock ROOT/tmp/.erofs-utils-1.8.10.tar.zst.flock -c '  	ROOT/scripts/download.pl "ROOT/dl" "erofs-utils-1.8.10.tar.zst" "a21d244aee8cb216ac4436bf7f790e75fca113ea9a5512c8e4ac530c4983ef32" "" || (  	echo "Checking out files from the git repository..."; mkdir -p ROOT/tmp/dl && cd ROOT/tmp/dl && rm -rf erofs-utils-1.8.10 && [ \! -d erofs-utils-1.8.10 ] && git clone  https://git.kernel.org/pub/scm/linux/kernel/git/xiang/erofs-utils.git erofs-utils-1.8.10 && (cd erofs-utils-1.8.10 && git checkout 51b5939b5f783221310d25146e6a2019ba8129b6) && export TAR_TIMESTAMP=`cd erofs-utils-1.8.10 && git log -1 --no-show-signature --format='\''@%ct'\''` && echo "Generating formal git archive (apply .gitattributes rules)" && (cd erofs-utils-1.8.10 && git config core.abbrev 8 && git archive --format=tar HEAD --output=../erofs-utils-1.8.10.tar.git) &&  tar --numeric-owner --owner=0 --group=0 --ignore-failed-read -C erofs-utils-1.8.10 -f erofs-utils-1.8.10.tar.git -r .git .gitmodules 2>/dev/null  && rm -rf erofs-utils-1.8.10 && mkdir erofs-utils-1.8.10 && tar -C erofs-utils-1.8.10 -xf erofs-utils-1.8.10.tar.git && (cd erofs-utils-1.8.10 && git submodule update --init --recursive --  && rm -rf .git .gitmodules) && echo "Packing checkout..." && 	tar --numeric-owner --owner=0 --group=0 --mode=a-s --sort=name ${TAR_TIMESTAMP:+--mtime="$TAR_TIMESTAMP"} -c erofs-utils-1.8.10 | 	zstd -T0 --ultra -20 -c > ROOT/tmp/dl/erofs-utils-1.8.10.tar.zst && mv ROOT/tmp/dl/erofs-utils-1.8.10.tar.zst ROOT/dl/ && rm -rf erofs-utils-1.8.10;  )  '''.replace("ROOT", root)
        line += self.mirror_guard_echo(root, "erofs-utils-1.8.10.tar.zst",
                                       "a21d244aee8cb216ac4436bf7f790e75fca113ea9a5512c8e4ac530c4983ef32") + "    '\n"
        self.assertEqual(len(self.retry.MIRROR_GUARD_ECHO.findall(line)), 1)
        rc, calls, delays, output = self.diagnostic_output(line)
        self.assertEqual((rc, len(calls), delays, output), (0, 1, [], ""))

    def test_literal_guard_does_not_hide_adjacent_or_wrapped_real_diagnostics(self):
        guard = self.mirror_guard_echo()
        for diagnostic in ("Hash mismatch", "download: Hash mismatch for source.tar.zst",
                           "Hash mismatch for source.tar.zst: $file_hash", "Checksum mismatch"):
            for text in (guard + diagnostic, diagnostic + guard,
                         guard + "\r\n" + diagnostic, diagnostic + "\n" + guard,
                         guard + "\n" + "progress\n" * 20000 + diagnostic):
                with self.subTest(diagnostic=diagnostic, suffix=text.endswith(diagnostic)):
                    rc, calls, delays, output = self.diagnostic_output(text)
                    self.assertEqual((rc, len(calls), delays), (1, 1, []))
                    self.assertIn(diagnostic, output)
                    self.assertFalse(self.retry.retryable(["Connection timed out", text], "download"))

    def test_tilde_guard_and_github_hash_option_do_not_imply_failed_checksum(self):
        # Additional Build291 shapes: git snapshot filenames contain '~';
        # github_archive's --hash argument precedes tar --ignore-failed-read.
        guard = self.mirror_guard_echo(filename="firmware-utils-2026.12.07~97cc2ff9.tar.zst")
        line = 'github_archive.py --hash="' + "a" * 64 + '" || ( tar --ignore-failed-read -r .git ) ' + guard
        rc, calls, delays, output = self.diagnostic_output(line)
        self.assertEqual((rc, len(calls), delays, output), (0, 1, [], ""))
        for failure in ("Hash mismatch", "Checksum failed", "sha256 verification failed",
                        "cc1: error: invalid type", "fatal: Authentication failed"):
            for text in (failure + " " + line, line + " " + failure):
                with self.subTest(failure=failure, prefix=text.startswith(failure)):
                    self.assertFalse(self.retry.retryable([text, "Connection timed out"], "download"))
                    if self.retry.INTEGRITY.search(failure):
                        self.assertEqual(self.diagnostic_output(text)[0], 1)
        # An unreviewed line has no token exemption, including malformed flags.
        for text in ('hash --ignore-failed-read', line.replace('--ignore-failed-read ', '--ignore-failed-read-bad ')):
            self.assertIsNotNone(self.retry.INTEGRITY.search(self.retry.checksum_diagnostic_text(text)))

    def test_only_complete_consistent_literal_mirror_guard_is_masked(self):
        guard = self.mirror_guard_echo()
        variants = (guard.replace('false;', 'true;'), guard[:-1], guard[3:],
                    guard.replace('got $file_hash', 'got ' + 'b' * 64),
                    guard.replace('/dl/source.tar.zst', '/dl/other.tar.zst'),
                    guard.replace('expected ' + 'a' * 64, 'expected ' + 'b' * 64),
                    guard.replace('"skip"', '"other"'),
                    'echo "Hash mismatch for file source.tar.zst: expected ' + 'a' * 64 + ', got $file_hash"')
        for text in variants:
            with self.subTest(text=text):
                self.assertEqual(self.retry.checksum_diagnostic_text(text), text)
                rc, calls, delays, _ = self.diagnostic_output(text)
                self.assertEqual((rc, len(calls), delays), (1, 1, []))
                self.assertFalse(self.retry.retryable([text, "Connection timed out"], "download"))

    def test_wrong_hash_detection_is_conservative_but_recovery_stays_strict(self):
        diagnostic = self.build224_integrity_diagnostics()[1]
        expected, actual = "a" * 32, "b" * 32
        md5 = f"archive.tar.xz: Wrong hash (probably caused by .gitattributes), expecting {expected}, got {actual}"
        self.assertIsNotNone(self.retry.INTEGRITY.search(md5))
        self.assertIsNotNone(self.retry.INTEGRITY.search(diagnostic.upper()))
        for text in ("Wrong hash", "Wrong hash (probably caused by .gitattributes)",
                      diagnostic.split(", got ")[0], diagnostic[:-1], diagnostic + "0",
                      diagnostic + " not an upstream diagnostic",
                      diagnostic.rsplit(", got ", 1)[0] + ", got nonhex"):
            with self.subTest(text=text):
                self.assertIsNotNone(self.retry.INTEGRITY.search(text))
                self.assertIsNone(self.retry.RECOVERABLE_HASH.fullmatch(text))
                rc, calls, delays, _ = self.diagnostic_output(text)
                self.assertEqual((rc, len(calls), delays), (1, 1, []))
                self.assertFalse(self.retry.retryable(["Connection timed out", text], "download"))
        self.assertIsNone(self.retry.INTEGRITY.search("command --hash=" + "a" * 64))

    def test_404_fallback_success_is_distinct_from_failed_attempt(self):
        error = "curl: (22) The requested URL returned error: 404"
        rc, calls, delays, output = self.diagnostic_output(error + "\nlater mirror success\n")
        self.assertEqual((rc, len(calls), delays, output), (0, 1, [], ""))
        rc, calls, delays = self.exercise([(2, error + "\nConnection timed out"), (0, "must not run")])
        self.assertEqual((rc, len(calls), delays), (2, 1, []))

    def test_timeout_only_backoff_and_cancellation_remain_separate_from_hash_failures(self):
        rc, calls, delays = self.exercise([(2, "Connection timed out")] * 2 + [(0, "mirror success")])
        self.assertEqual((rc, len(calls), delays), (0, 3, [5, 10]))
        slept = []

        def cancel(delay):
            slept.append(delay)
            raise self.retry.Cancelled()

        with self.assertRaises(self.retry.Cancelled):
            self.exercise([(2, "Connection timed out"), (0, "must not run")], sleeper=cancel)
        self.assertEqual(slept, [5])

    @contextlib.contextmanager
    def recovered_archive_fixture(self, count=1):
        # These are independent synthetic locks, never replacements for real
        # source pins. Only ordinary temporary file bytes are hashed/read.
        with tempfile.TemporaryDirectory(prefix="r3g-final-hash-test-") as temporary:
            root = Path(temporary).resolve()
            (root / "dl").mkdir()
            entries = {}
            for index in range(count):
                filename = f"synthetic-source-{index}.tar.xz"
                content = b"synthetic archive bytes, not firmware\n" + str(index).encode()
                expected = hashlib.sha256(content).hexdigest()
                relative = f"package/synthetic-{index}/Makefile"
                recipe = root / relative
                recipe.parent.mkdir(parents=True)
                recipe_bytes = f"PKG_NAME:=synthetic-{index}\nPKG_HASH:={expected}\n".encode()
                recipe.write_bytes(recipe_bytes)
                archive = root / "dl" / filename
                archive.write_bytes(content)
                entries[filename] = {
                    "archive": archive, "recipe": recipe, "expected": expected,
                    "lock": (relative, expected, hashlib.sha256(recipe_bytes).hexdigest()),
                    "diagnostic": (
                        filename + ": Wrong hash (probably caused by .gitattributes), expecting "
                        + expected + ", got " + "0" * 64),
                    "invocation": (
                        str(root / "scripts/download.pl") + ' "' + str(root / "dl")
                        + '" "' + filename + '" "' + expected + '"'),
                }
            yield root, entries

    def exercise_archive_recovery(self, root, entries, text, code=0, mode="download"):
        calls, delays = [], []
        command = ["make", "-C", str(root), "-j4", "download", "V=s"]
        locks = {filename: entry["lock"] for filename, entry in entries.items()}
        original_pins = dict(self.retry.RECOVERY_RECIPES)
        before = {str(path.relative_to(root)): path.read_bytes()
                  for path in root.rglob("*") if path.is_file()}
        directories = {str(path.relative_to(root)) for path in root.rglob("*") if path.is_dir()}

        def runner(actual_command, log, timeout):
            calls.append(tuple(actual_command))
            self.assertEqual(actual_command, command)
            self.assertEqual(len(calls), 1, "integrity recovery must not start another attempt")
            log.write_text(text, encoding="utf-8")
            return code, False

        stderr = io.StringIO()
        with mock.patch.dict(self.retry.RECOVERY_RECIPES, locks, clear=True), \
                mock.patch.object(self.retry.subprocess, "Popen", side_effect=AssertionError("no real process allowed")), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
            rc = self.retry.run_retry(command, mode, runner=runner, sleeper=delays.append)
            self.assertEqual(self.retry.RECOVERY_RECIPES, locks)
        self.assertEqual(self.retry.RECOVERY_RECIPES, original_pins)
        self.assertEqual({str(path.relative_to(root)): path.read_bytes()
                          for path in root.rglob("*") if path.is_file()}, before)
        self.assertEqual({str(path.relative_to(root)) for path in root.rglob("*") if path.is_dir()}, directories)
        self.assertEqual((len(calls), delays), (1, []))
        return rc, stderr.getvalue()

    def test_final_archive_sha256_recovers_a_historical_wrong_hash(self):
        with self.recovered_archive_fixture() as (root, entries):
            filename, entry = next(iter(entries.items()))
            text = entry["invocation"] + "\n" + entry["diagnostic"] + "\nlater mirror success\n"
            rc, output = self.exercise_archive_recovery(root, entries, text)
            self.assertEqual(rc, 0)
            self.assertIn("Source checksum diagnostic at log line 2: " + entry["diagnostic"], output)
            self.assertIn("Final source SHA256 verified: " + filename + " " + entry["expected"], output)
            self.assertNotIn("refusing apparent download success", output)

    def test_literal_guard_keeps_final_archive_verification_mandatory(self):
        for valid in (True, False):
            with self.subTest(valid=valid), self.recovered_archive_fixture() as (root, entries):
                filename, entry = next(iter(entries.items()))
                echo = self.mirror_guard_echo(filename=filename, digest=entry["expected"])
                text = echo + "\n" + entry["invocation"] + "\n" + entry["diagnostic"] + "\n"
                if not valid:
                    entry["archive"].write_bytes(b"wrong final archive")
                rc, output = self.exercise_archive_recovery(root, entries, text)
                self.assertEqual(rc, 0 if valid else 1)
                self.assertEqual(output.count("Source checksum diagnostic at log line "), 1)
                self.assertIn("Source checksum diagnostic at log line 3: " + entry["diagnostic"], output)
                self.assertEqual("Final source SHA256 verified:" in output, valid)

    def test_final_archive_recovery_rejects_missing_wrong_or_nonregular_files(self):
        for state in ("missing", "mismatch", "directory"):
            with self.subTest(state=state), self.recovered_archive_fixture() as (root, entries):
                entry = next(iter(entries.values()))
                if state == "mismatch":
                    entry["archive"].write_bytes(b"still the wrong archive")
                else:
                    entry["archive"].unlink()
                    if state == "directory":
                        entry["archive"].mkdir()
                rc, output = self.exercise_archive_recovery(
                    root, entries, entry["invocation"] + "\n" + entry["diagnostic"] + "\n")
                self.assertEqual(rc, 1)
                self.assertIn("Final source SHA256 verification failed:", output)
                self.assertNotIn("Final source SHA256 verified:", output)

    def test_final_archive_recovery_rejects_unknown_partial_md5_and_unmapped_diagnostics(self):
        for kind in ("unknown", "partial", "md5", "unmapped"):
            with self.subTest(kind=kind), self.recovered_archive_fixture() as (root, entries):
                filename, entry = next(iter(entries.items()))
                extra = {
                    "unknown": "Checksum mismatch",
                    "partial": entry["diagnostic"].split(": ", 1)[1],
                    "md5": entry["diagnostic"].replace(entry["expected"], "a" * 32).replace("0" * 64, "b" * 32),
                    "unmapped": entry["diagnostic"].replace(filename, "unmapped-source.tar.xz", 1),
                }[kind]
                text = entry["invocation"] + "\n" + entry["diagnostic"] + "\n" + extra + "\n"
                rc, output = self.exercise_archive_recovery(root, entries, text)
                self.assertEqual(rc, 1)
                self.assertIn("Final source SHA256 verification failed:", output)
                self.assertNotIn("Final source SHA256 verified:", output)

    def test_final_archive_recovery_requires_unchanged_recipe_and_original_expected_sha256(self):
        for kind in ("recipe-changed", "expected-not-locked", "conflicting-expectations"):
            with self.subTest(kind=kind), self.recovered_archive_fixture() as (root, entries):
                entry = next(iter(entries.values()))
                text = entry["invocation"] + "\n" + entry["diagnostic"] + "\n"
                if kind == "recipe-changed":
                    entry["recipe"].write_bytes(entry["recipe"].read_bytes() + b"# metadata changed\n")
                elif kind == "expected-not-locked":
                    text = text.replace(entry["diagnostic"], entry["diagnostic"].replace(entry["expected"], "f" * 64))
                else:
                    text += entry["diagnostic"].replace(entry["expected"], "f" * 64) + "\n"
                rc, output = self.exercise_archive_recovery(root, entries, text)
                self.assertEqual(rc, 1)
                self.assertIn("Final source SHA256 verification failed:", output)
                self.assertNotIn("Final source SHA256 verified:", output)

    def test_final_archive_recovery_requires_the_exact_resolved_download_invocation(self):
        for kind in ("absent", "wrong-directory", "wrong-sha256", "mixed-invocations"):
            with self.subTest(kind=kind), self.recovered_archive_fixture() as (root, entries):
                entry = next(iter(entries.values()))
                invocation = entry["invocation"]
                if kind == "absent":
                    invocation = "later mirror success"
                elif kind == "wrong-directory":
                    invocation = invocation.replace(str(root / "dl"), str(root / "another-dl"))
                elif kind == "wrong-sha256":
                    invocation = invocation.replace(entry["expected"], "f" * 64)
                else:
                    invocation += "\n" + invocation.replace(str(root / "dl"), str(root / "another-dl"))
                rc, output = self.exercise_archive_recovery(root, entries, invocation + "\n" + entry["diagnostic"] + "\n")
                self.assertEqual(rc, 1)
                self.assertIn("Final source SHA256 verification failed:", output)
                self.assertNotIn("Final source SHA256 verified:", output)

    def test_final_archive_recovery_requires_every_affected_package_to_match(self):
        for complete in (True, False):
            with self.subTest(complete=complete), self.recovered_archive_fixture(2) as (root, entries):
                if not complete:
                    list(entries.values())[1]["archive"].write_bytes(b"second archive remains incorrect")
                text = "\n".join(entry["invocation"] + "\n" + entry["diagnostic"] for entry in entries.values()) + "\n"
                rc, output = self.exercise_archive_recovery(root, entries, text)
                self.assertEqual(rc, 0 if complete else 1)
                self.assertEqual(output.count("Source checksum diagnostic at log line "), 2)
                self.assertEqual(output.count("Final source SHA256 verified:"), 2 if complete else 0)

    def test_final_archive_recovery_cannot_hide_nonzero_make_or_fetch_failures(self):
        for code, mode in ((2, "download"), (0, "fetch")):
            with self.subTest(code=code, mode=mode), self.recovered_archive_fixture() as (root, entries):
                entry = next(iter(entries.values()))
                text = entry["invocation"] + "\nConnection timed out\n" + entry["diagnostic"] + "\n"
                rc, output = self.exercise_archive_recovery(root, entries, text, code=code, mode=mode)
                self.assertEqual(rc, code if code else 1)
                self.assertNotIn("Final source SHA256 verified:", output)

    def test_final_archive_recovery_scans_both_early_diagnostics_and_a_long_tail(self):
        with self.recovered_archive_fixture(2) as (root, entries):
            first, second = entries.values()
            text = (first["diagnostic"] + "\n" + first["invocation"] + "\n"
                    + "later mirror success\n" * 20000 + second["invocation"] + "\n" + second["diagnostic"] + "\n")
            rc, output = self.exercise_archive_recovery(root, entries, text)
            self.assertEqual(rc, 0)
            self.assertIn("Source checksum diagnostic at log line 1: " + first["diagnostic"], output)
            self.assertIn("Source checksum diagnostic at log line 20004: " + second["diagnostic"], output)
            self.assertEqual(output.count("Final source SHA256 verified:"), 2)

    @unittest.skipUnless(os.name == "posix", "Linux descriptor/symlink recovery checks run in CI")
    def test_final_archive_recovery_refuses_symlink_inputs(self):
        for kind in ("archive", "parent", "recipe"):
            with self.subTest(kind=kind), self.recovered_archive_fixture() as (root, entries):
                entry = next(iter(entries.values()))
                if kind == "parent":
                    (root / "dl").rename(root / "actual-dl")
                    (root / "dl").symlink_to(root / "actual-dl", target_is_directory=True)
                else:
                    path = entry[kind]
                    saved = path.with_name(path.name + ".saved")
                    path.rename(saved)
                    path.symlink_to(saved)
                with self.assertRaises(ValueError):
                    relative = entry["lock"][0] if kind == "recipe" else "dl/" + entry["archive"].name
                    with self.retry.recovery_file(root, relative):
                        self.fail("symlink input must not open")

    @unittest.skipUnless(os.name == "posix", "Linux descriptor replacement checks run in CI")
    def test_final_archive_recovery_detects_path_replacement_during_read(self):
        with self.recovered_archive_fixture() as (root, entries):
            entry = next(iter(entries.values()))
            with self.assertRaisesRegex(ValueError, "changed during verification"):
                with self.retry.recovery_file(root, "dl/" + entry["archive"].name) as stream:
                    content = stream.read()
                    entry["archive"].unlink()
                    entry["archive"].write_bytes(content)


class ArtifactGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.artifacts = load_script("verify-artifacts")

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.kernel = self.root / "kernel1.bin"
        self.kernel.write_bytes(uimage())
        self.image = self.root / "sysupgrade.bin"

    def test_status_parser_tolerates_non_utf8_description_but_not_identity_fields(self):
        status = self.root / "opkg.status"
        status.write_bytes(
            b"Package: sample-package\n"
            b"Version: 1.0-1\n"
            b"Status: install user installed\n"
            b"Description: vendor text \xa1 with a legacy encoding\n"
            b"Maintainer: vendor \xfe text in a legacy encoding\n\n"
        )
        parsed = self.artifacts.parse_status(status)
        self.assertEqual(parsed["sample-package"]["Version"], "1.0-1")
        self.assertIn("\ufffd", parsed["sample-package"]["Description"])
        self.assertIn("\ufffd", parsed["sample-package"]["Maintainer"])

        status.write_bytes(
            b"Package: sample-\xa1\n"
            b"Version: 1.0-1\n"
            b"Status: install user installed\n\n"
        )
        with self.assertRaisesRegex(ValueError, "invalid/duplicate installed package"):
            self.artifacts.parse_status(status)

        status.write_bytes(
            b"Package: sample-package\n"
            b"Version: 1.0-\xa1\n"
            b"Status: install user installed\n\n"
        )
        with self.assertRaises((UnicodeError, ValueError),
                               msg="Invalid UTF-8 in an installed package Version must be rejected."):
            self.artifacts.parse_status(status)

    def test_status_version_replacement_cannot_match_manifest_literal_replacement_character(self):
        status = self.root / "opkg.status"
        required = sorted(self.artifacts.POLICY.REQUIRED_PACKAGES)
        valid_paragraphs = [
            f"Package: {name}\nVersion: 1.0\nStatus: install user installed"
            for name in required
        ]
        status.write_bytes(
            ("\n\n".join(valid_paragraphs) + "\n\n").encode("ascii")
            + b"Package: sample-package\n"
            + b"Version: 1.0-\xa1\n"
            + b"Status: install user installed\n\n"
        )

        # Even if a parser uses replacement decoding, its result must not be
        # allowed to authenticate a manifest that literally contains U+FFFD.
        try:
            parsed = self.artifacts.parse_status(status)
        except (UnicodeError, ValueError):
            return
        manifest = {name: "1.0" for name in required}
        manifest["sample-package"] = "1.0-\ufffd"
        with self.assertRaisesRegex(ValueError, "version"):
            self.artifacts.check_installed(manifest, parsed)

    def reviewed_status(self):
        policy = self.artifacts.POLICY
        daemon = policy.MINIUPNPD_PACKAGE
        suffixes = {"libmnl": "0", "libnftnl": "11", "libuuid": "1", "libnetfilter-conntrack": "3",
                    "libnfnetlink": "0", "libbpf": "1", "libucode": "20230711"}
        status = {name + suffixes.get(name, ""): {"Version": "1-test", "ABIVersion": suffixes.get(name, "")}
                  for name in policy.REQUIRED_PACKAGES | policy.MINIUPNPD_DEPS}
        dependencies = {name: name + suffixes.get(name, "") for name in policy.MINIUPNPD_DEPS}
        status[daemon] = {"Version": "2.3.11-r1", "Provides": "miniupnpd",
                          "Depends": ", ".join(sorted(dependencies.values()))}
        for name, deps in policy.CONNLIMIT_DEPS.items():
            status[name]["Depends"] = ", ".join(sorted(deps | {"kernel"}))
        for name, version in policy.VPN_PACKAGE_VERSIONS.items():
            status[name]["Version"] = version
        status[policy.MWAN_PACKAGE]["Version"] = policy.MWAN_PACKAGE_VERSION
        status["ip-full"]["Provides"] = "ip"
        for name, deps in {**policy.VPN_DEPS, **policy.MWAN_RUNTIME_DEPS,
                           "r3g-ui": policy.VPN_UI_DEPS | {policy.MWAN_PACKAGE}}.items():
            status[name + suffixes.get(name, "")]["Depends"] = ", ".join(
                dep + suffixes.get(dep, "") for dep in sorted(deps))
        return status, dependencies

    def test_installed_vpn_requires_exact_versions_and_dependencies(self):
        policy = self.artifacts.POLICY
        status, _ = self.reviewed_status()

        def check(packages):
            return self.artifacts.check_installed({name: fields["Version"] for name, fields in packages.items()}, packages)

        self.assertTrue(policy.VPN_PACKAGES <= check(status))
        for name in policy.VPN_PACKAGE_VERSIONS:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "VPN installed package version"):
                check({**status, name: {**status[name], "Version": "wrong"}})
        for name, deps in {**policy.VPN_DEPS, "r3g-ui": policy.VPN_UI_DEPS | {policy.MWAN_PACKAGE}}.items():
            for dep in deps:
                with self.subTest(name=name, dep=dep), self.assertRaisesRegex(ValueError, f"{name}: {dep}"):
                    check({**status, name: {**status[name], "Depends": ", ".join(deps - {dep})}})

    def test_installed_upnp_version_provider_and_dependency_declarations(self):
        policy = self.artifacts.POLICY
        daemon = policy.MINIUPNPD_PACKAGE
        status, dependencies = self.reviewed_status()

        def check(packages):
            return self.artifacts.check_installed({name: fields["Version"] for name, fields in packages.items()}, packages)

        self.assertTrue(policy.MINIUPNPD_DEPS <= check(status))
        for name, deps in policy.CONNLIMIT_DEPS.items():
            for dep in deps | {"kernel"}:
                with self.subTest(name=name, missing=dep), self.assertRaisesRegex(ValueError, f"{name}: {dep}"):
                    check({**status, name: {**status[name], "Depends": ", ".join(sorted((deps | {"kernel"}) - {dep}))}})
        for field, value in (("Version", "2.3.11-2"), ("Provides", "")):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "miniupnpd"):
                check({**status, daemon: {**status[daemon], field: value}})
        for dep, installed in dependencies.items():
            with self.subTest(dependency=dep), self.assertRaisesRegex(ValueError, f"dependency declaration missing: {dep}"):
                check({**status, daemon: {**status[daemon], "Depends": ", ".join(
                    sorted(set(dependencies.values()) - {installed}))}})
        with self.assertRaisesRegex(ValueError, "unexpected installed miniupnpd provider"):
            check({**status, "other-daemon": {"Version": "1-test", "Provides": "miniupnpd"}})

    def test_mwan3_installed_version_provider_and_abi_dependencies(self):
        a = self.artifacts
        status, _ = self.reviewed_status()

        def check(packages):
            return a.check_installed({name: fields["Version"] for name, fields in packages.items()}, packages)

        self.assertTrue(a.POLICY.MWAN_PACKAGES <= check(status))
        with self.assertRaisesRegex(ValueError, "r3g-mwan3 installed version"):
            check({**status, "r3g-mwan3": {**status["r3g-mwan3"], "Version": "3.6.12-2"}})
        with self.assertRaisesRegex(ValueError, "unexpected installed mwan3 provider"):
            check({**status, "other-daemon": {"Version": "1", "Provides": "mwan3"}})
        for name in ("r3g-mwan3", "libnetfilter-conntrack3", "ip-full", "ucode", *a.POLICY.MWAN_UCODE):
            deps = set(status[name]["Depends"].split(", "))
            for dep in deps:
                with self.subTest(name=name, missing=dep), self.assertRaisesRegex(ValueError, "dependency declaration missing"):
                    check({**status, name: {**status[name], "Depends": ", ".join(deps - {dep})}})

    def test_mwan3_archive_content_and_package_inventory(self):
        a = self.artifacts
        build = self.root.resolve()
        archive = build / "dl" / a.POLICY.MWAN_ARCHIVE
        archive.parent.mkdir()
        with self.assertRaisesRegex(ValueError, "missing/nonregular"):
            a.check_mwan3_archive(build)
        archive.write_bytes(b"synthetic archive fixture")
        with self.assertRaisesRegex(ValueError, "source archive hash mismatch"):
            a.check_mwan3_archive(build)
        with mock.patch.dict(a.POLICY.MWAN_SOURCE, source_sha256=a.POLICY.sha256(archive)):
            a.check_mwan3_archive(build)
        package = build / "package/r3g-mwan3"
        shutil.copytree(ROOT / "package/r3g-mwan3", package)
        self.assertEqual(a.mwan3_provenance(build), a.mwan3_provenance(ROOT))
        (package / "files/etc/config/mwan3").unlink()
        with self.assertRaisesRegex(ValueError, "incomplete"):
            a.mwan3_provenance(build)

    def test_vpn_init_rejects_stock_scripts_links_and_defaults_drift(self):
        a = self.artifacts
        root = self.root / "root-ramips"
        rc = root / "etc/rc.d"
        rc.mkdir(parents=True)
        project = self.root / "package/r3g-ui/files"
        for base in (root, project):
            for relative, executable in a.VPN_PROJECT_FILES.items():
                file = base / relative
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(b"# synthetic project file\n")
                file.chmod(0o755 if executable else 0o644)
        ownership = root / "usr/lib/opkg/info/r3g-ui.list"
        ownership.parent.mkdir(parents=True)
        ownership.write_text("".join(f"/{relative}\n" for relative in a.VPN_PROJECT_FILES))
        for name in a.POLICY.VPN_STOCK_INIT:
            (root / "etc/init.d" / name).write_bytes(a.vpn_init_blocker(name))
            self.assertNotIn(b"#!/bin/sh /etc/rc.common", a.vpn_init_blocker(name))
        for name in ("S96r3g-vpn", "K10r3g-vpn"):
            (rc / name).symlink_to("../init.d/r3g-vpn")
        a.check_vpn_init(root, self.root)
        (rc / "S96r3g-vpn").unlink()
        with self.assertRaisesRegex(ValueError, "VPN startup entry"):
            a.check_vpn_init(root, self.root)
        (rc / "S96r3g-vpn").symlink_to("../init.d/r3g-vpn")
        profile = root / "etc/r3g-ui/vpn-frp-server.json"
        profile.parent.mkdir()
        profile.write_bytes(b'{"enabled":true}')
        with self.assertRaisesRegex(ValueError, "preconfigured VPN profile"):
            a.check_vpn_init(root, self.root)
        profile.unlink()
        for name in a.POLICY.VPN_STOCK_INIT:
            path = root / "etc/init.d" / name
            path.write_bytes(b"#!/bin/sh /etc/rc.common\nSTART=99\n")
            with self.assertRaisesRegex(ValueError, "not blocked"):
                a.check_vpn_init(root, self.root)
            path.write_bytes(a.vpn_init_blocker(name))
            for prefix in ("S60", "S99", "K10"):
                link = rc / (prefix + name)
                link.write_bytes(b"bad startup entry")
                with self.assertRaisesRegex(ValueError, "stock VPN rc.d"):
                    a.check_vpn_init(root, self.root)
                link.unlink()
        (project / "etc/uci-defaults/99-r3g-vpn").write_bytes(b"changed\n")
        with self.assertRaisesRegex(ValueError, "VPN file differs.*first|VPN file differs.*99-r3g-vpn"):
            a.check_vpn_init(root, self.root)

    def test_vpn_provenance_rejects_recipe_feed_link_or_overlay_drift(self):
        a = self.artifacts
        build = self.root.resolve()
        lock = a.POLICY.load_lock(ROOT / "config/sources.lock.json")
        for relative in a.POLICY.VPN_RECIPES:
            recipe = build / relative
            recipe.parent.mkdir(parents=True, exist_ok=True)
            recipe.write_bytes(relative.encode())
            lock["vpn"]["recipes_sha256"][relative] = a.POLICY.sha256(recipe)
        init = build / "files/etc/init.d"
        init.mkdir(parents=True)
        for name in a.POLICY.VPN_STOCK_INIT:
            (init / name).write_bytes(a.vpn_init_blocker(name))
        links = build / "package/feeds/packages"
        links.mkdir(parents=True)
        for name in a.POLICY.VPN_FEED_DIRS:
            target = build / "feeds/packages" / name
            try:
                (links / target.name).symlink_to(target, target_is_directory=True)
            except OSError as exc:
                if getattr(exc, "winerror", None) == 1314:
                    self.skipTest("Windows developer mode or symlink permission required")
                raise
        self.assertEqual(a.vpn_provenance(build, lock), lock["vpn"])
        for changed in (init / "frps", build / "feeds/packages/net/frp/Makefile"):
            original = changed.read_bytes()
            changed.write_bytes(b"drift")
            with self.assertRaisesRegex(ValueError, "VPN"):
                a.vpn_provenance(build, lock)
            changed.write_bytes(original)
        (links / "frp").unlink()
        with self.assertRaisesRegex(ValueError, "VPN feed link"):
            a.vpn_provenance(build, lock)

    @unittest.skipUnless(shutil.which("sh"), "POSIX shell needed for isolated overlay check")
    def test_vpn_blockers_disable_offline_postinst_and_refuse_start(self):
        rc = self.root / "etc/rc.d"
        rc.mkdir(parents=True)
        other = rc / "S99r3g-vpn"
        other.touch()
        for name in self.artifacts.POLICY.VPN_STOCK_INIT:
            script = self.root / name
            script.write_bytes(self.artifacts.vpn_init_blocker(name))
            for cmd in (f'action=enable; . ./{name}', f'sh ./{name} disable'):
                for prefix in ("S99", "K10"):
                    (rc / (prefix + name)).touch()
                subprocess.run(["sh", "-c", 'export IPKG_INSTROOT="$PWD"; ' + cmd], cwd=self.root, check=True)
                self.assertEqual(list(rc.iterdir()), [other])
            for action in ("start", "boot", "reload", "restart", "enabled"):
                result = subprocess.run(["sh", "-c", f'export IPKG_INSTROOT="$PWD"; sh ./{name} {action}'], cwd=self.root)
                self.assertEqual(result.returncode, 1)

    def test_vpn_modules_accept_builtin_gcm_but_require_aes_and_xfrm_module(self):
        a = self.artifacts
        root = self.root / "root-ramips"
        config = root.parent / "linux-ramips_mt7621/linux-6.18.68/.config"
        config.parent.mkdir(parents=True)
        gcm = {"kmod-crypto-gcm": a.VPN_MODULES["kmod-crypto-gcm"]}
        config.write_bytes(b"CONFIG_CRYPTO_GCM=y\n")
        with self.assertRaisesRegex(ValueError, "AES"):
            a.check_modules(root, "6.18.68", "VPN", gcm)
        config.write_bytes(b"CONFIG_CRYPTO_GCM=y\nCONFIG_CRYPTO_AES=y\nCONFIG_NFT_XFRM=m\n")
        self.assertEqual(a.check_modules(root, "6.18.68", "VPN", gcm)["kmod-crypto-gcm"]["kconfig"], "CONFIG_CRYPTO_GCM=y")
        with self.assertRaisesRegex(ValueError, "nft_xfrm.ko"):
            a.check_modules(root, "6.18.68", "VPN", {"kmod-nft-xfrm": a.VPN_MODULES["kmod-nft-xfrm"]})

    def test_connlimit_rootfs_requires_kernel_symbols_mips_objects_and_ownership(self):
        root = self.root / "root-ramips"
        config = root.parent / "linux-ramips_mt7621/linux-6.18.68/.config"
        config.parent.mkdir(parents=True)
        config.write_bytes(b"CONFIG_NFT_CONNLIMIT=m\nCONFIG_NETFILTER_CONNCOUNT=m\n")
        check = self.artifacts.check_connlimit_modules
        bad_files = [(config, config.read_bytes().replace(b"=m", b"=y"))]
        for name, filename in (("kmod-nft-connlimit", "nft_connlimit.ko"), ("kmod-nf-conncount", "nf_conncount.ko")):
            obj = root / "lib/modules/6.18.68" / filename
            obj.parent.mkdir(parents=True, exist_ok=True)
            obj.write_bytes(struct.pack("<16sHH32x", b"\x7fELF\x01\x01\x01", 1, 8))
            listing = root / "usr/lib/opkg/info" / (name + ".list")
            listing.parent.mkdir(parents=True, exist_ok=True)
            listing.write_bytes(("/lib/modules/6.18.68/" + filename + "\n").encode())
            bad_files.extend(((obj, b"empty kmod"), (obj, struct.pack("<16sHH32x", b"\x7fELF\x01\x01\x01", 1, 3)),
                              (listing, b"/lib/modules/6.18.68/other.ko\n")))
        self.assertEqual(set(check(root, "6.18.68")), {"kmod-nft-connlimit", "kmod-nf-conncount"})
        for path, wrong in bad_files:
            with self.subTest(path=path):
                original = path.read_bytes()
                path.unlink()
                with self.assertRaises(ValueError):
                    check(root, "6.18.68")
                path.write_bytes(wrong)
                with self.assertRaises(ValueError):
                    check(root, "6.18.68")
                path.write_bytes(original)

    @unittest.skipUnless(shutil.which("git"), "Git is needed for the firewall4 patch series check")
    def test_firewall4_provenance_requires_both_patches_and_no_upstream_series(self):
        artifacts = self.artifacts
        build = self.root / "build"
        directory = build / artifacts.FW4_PATCH_DIR
        directory.mkdir(parents=True)
        (directory.parent / "Makefile").write_bytes(b"# synthetic recipe\n")
        git = artifacts.git
        git(build, "init", "--quiet")

        def commit_fixture():
            git(build, "-c", "core.autocrlf=false", "add", ".")
            git(build, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Fixture")

        commit_fixture()
        targets = artifacts.firewall4_patches(build, ROOT, installed=False)
        self.assertEqual([target.name for target in targets.values()],
                         ["900-r3g-nat.patch", "901-r3g-dhcp.patch"])
        expected = {}
        for key, target in targets.items():
            with self.assertRaisesRegex(ValueError, "missing or unexpected firewall4"):
                artifacts.firewall4_provenance(build, ROOT)
            source = ROOT / "patches/firewall4" / target.name
            shutil.copyfile(source, target)
            expected[key] = {"path": target.relative_to(build).as_posix(), "sha256": artifacts.POLICY.sha256(source)}
        self.assertEqual(artifacts.firewall4_provenance(build, ROOT), expected)
        with self.assertRaisesRegex(ValueError, "missing or unexpected firewall4"):
            artifacts.firewall4_patches(build, ROOT, installed=False)
        for target in targets.values():
            target.unlink()
        (directory / "900-upstream.patch").write_bytes(b"out of order\n")
        commit_fixture()
        with self.assertRaisesRegex(ValueError, "unexpected pinned firewall4 patch order"):
            artifacts.firewall4_patches(build, ROOT, installed=False)

    @unittest.skipUnless(shutil.which("git"), "Git is needed for the OpenWrt working tree check")
    def test_connlimit_preparation_accepts_only_reviewed_unstaged_diff(self):
        artifacts = self.artifacts
        git = artifacts.git
        build = self.root / "build"
        build.mkdir()
        git(build, "init", "--quiet")
        git(build, "config", "core.autocrlf", "false")
        record = artifacts.POLICY.load_lock(ROOT / "config/sources.lock.json")["connlimit"]
        # Private synthetic recipes test diff/phase boundaries, not real source
        # acceptance. The separate source-lock tests bind exact upstream hashes.
        for name in record["files"]:
            path = build / name
            path.parent.mkdir(parents=True)
            path.write_bytes(b"# synthetic upstream connlimit recipe\n")
            record["files"][name] = {"sha256": artifacts.POLICY.sha256(path)}
        other = build / "other"
        other.write_bytes(b"original\n")
        git(build, "add", ".")
        git(build, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Fixture")
        with mock.patch.object(artifacts.POLICY, "load_lock", return_value={"connlimit": record}):
            verify = artifacts.connlimit_provenance
            verify(build, ROOT, installed=False)
            self.assertEqual(verify(build, ROOT), record)
            self.assertEqual(artifacts.apply_connlimit_patch(build, ROOT), record)
            self.assertEqual(verify(build, ROOT), record)
            # The legacy API is now an idempotent read-only check, not git apply.
            self.assertEqual(artifacts.apply_connlimit_patch(build, ROOT), record)
            for path in (other, *(build / name for name in record["files"])):
                original = path.read_bytes()
                path.write_bytes(original + b"edited\n")
                with self.assertRaises(ValueError):
                    verify(build, ROOT)
                path.write_bytes(original)
            other.write_bytes(b"staged drift\n")
            git(build, "add", "other")
            with self.assertRaises(ValueError):
                verify(build, ROOT)

    def test_upnp_rootfs_must_keep_disabled_feed_default(self):
        build, root = self.root / "build", self.root / "root"
        pinned = build / self.artifacts.POLICY.MINIUPNPD_FEED_DIR / "files/upnpd.config"
        installed = root / "etc/config/upnpd"
        for path in (pinned, installed):
            path.parent.mkdir(parents=True)
            path.write_bytes(b"config upnpd config\n\toption enabled\t\t0\n\toption enable_natpmp 1\n")
        self.artifacts.check_miniupnpd_default(build, root)
        for modified in (b"\toption enabled 1\n", b"\toption enabled 0\n\toption enabled 1\n",
                         b"\toption enable_upnp 1\n"):
            with self.subTest(modified=modified):
                installed.write_bytes(b"config upnpd config\n" + modified)
                with self.assertRaisesRegex(ValueError, "pinned disabled configuration"):
                    self.artifacts.check_miniupnpd_default(build, root)
                pinned.write_bytes(installed.read_bytes())
                with self.assertRaisesRegex(ValueError, "pinned disabled configuration"):
                    self.artifacts.check_miniupnpd_default(build, root)

    @unittest.skipUnless(shutil.which("git"), "Git is needed for the feed working tree check")
    def test_upnp_preparation_allows_only_the_exact_extra_feed_patch(self):
        build, project = self.root / "build", self.root / "project"
        feed = build / "feeds/packages"
        patch_dir = build / self.artifacts.MINIUPNPD_PATCH_DIR
        patch_dir.mkdir(parents=True)
        recipe = patch_dir.parent / "Makefile"
        shutil.copyfile(ROOT / "tests/fixtures/miniupnpd-pinned.Makefile", recipe)
        for name in self.artifacts.MINIUPNPD_PINNED_PATCHES:
            (patch_dir / name).write_bytes(b"pinned patch fixture\n")
        ignore = feed / ".gitignore"
        ignore.write_bytes(b"*.scratch\n")
        node_recipe = feed / "lang/node/Makefile"
        node_recipe.parent.mkdir(parents=True)
        node_recipe.write_bytes(b"# synthetic unmodified host recipe\n")
        source = project / self.artifacts.MINIUPNPD_PATCH
        source.parent.mkdir(parents=True)
        source.write_bytes(b"local patch fixture\n")
        for name in self.artifacts.MINIUPNPD_PATCHES:
            patch = project / name
            if patch != source:
                shutil.copyfile(ROOT / name, patch)
        git = self.artifacts.git
        git(feed, "init", "--quiet")
        git(feed, "-c", "core.autocrlf=false", "add", ".")
        git(feed, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Fixture")
        fn = self.artifacts.miniupnpd_patch
        target = fn(build, project, installed=False)
        self.assertEqual(target, patch_dir / source.name)
        self.assertFalse(target.exists())
        with self.assertRaisesRegex(ValueError, "patch is missing"):
            fn(build, project)
        for name in self.artifacts.MINIUPNPD_PATCHES:
            shutil.copyfile(project / name, patch_dir / Path(name).name)
        self.assertEqual(fn(build, project), target)
        # This fixture tests only the combined feed-status boundary. The host
        # helper's real fixed recipe/preimage validation has separate tests.
        node_recipe.write_bytes(b"# synthetic reviewed host recipe change\n")
        with self.assertRaisesRegex(ValueError, "outside the managed"):
            fn(build, project)
        with mock.patch.object(self.artifacts.NODE_HOST, "FEED_FILES", {"feeds/packages/lang/node/Makefile": {}}), \
                mock.patch.object(self.artifacts, "node_host_provenance", return_value={}) as node_check:
            self.assertEqual(fn(build, project, with_node_host=True), target)
            node_check.assert_called_once_with(build, project, installed=True)
            node_check.side_effect = ValueError("host recipe postimage mismatch")
            with self.assertRaisesRegex(ValueError, "host recipe postimage mismatch"):
                fn(build, project, with_node_host=True)
            node_check.side_effect = None
            other = feed / "unexpected-host-change"
            other.write_bytes(b"unexpected\n")
            with self.assertRaisesRegex(ValueError, "outside the managed"):
                fn(build, project, with_node_host=True)
            other.unlink()
        node_recipe.write_bytes(b"# synthetic unmodified host recipe\n")
        with self.assertRaisesRegex(ValueError, "outside the managed"):
            fn(build, project, installed=False)
        for name in ("other.patch", "unexpected.scratch"):
            with self.subTest(file=name):
                extra = feed / name
                extra.write_bytes(b"unexpected artifact\n")
                with self.assertRaisesRegex(ValueError, "outside the managed"):
                    fn(build, project)
                extra.unlink()
        target.write_bytes(b"changed patch\n")
        with self.assertRaisesRegex(ValueError, "installed miniupnpd patch changed"):
            fn(build, project)
        shutil.copyfile(source, target)
        ignore.write_bytes(b"*.scratch\nseries\n")
        with self.assertRaisesRegex(ValueError, "outside the managed"):
            fn(build, project)

    def test_actual_uimage_header_and_payload_crc(self):
        self.artifacts.check_uimage(self.kernel)
        for offset in (4, 17, 64):
            with self.subTest(offset=offset):
                data = bytearray(uimage())
                data[offset] ^= 1
                self.kernel.write_bytes(data)
                with self.assertRaises(ValueError):
                    self.artifacts.check_uimage(self.kernel)

    def test_wrong_uimage_arch_or_compression_is_not_published(self):
        for params in ({"arch": 2}, {"kind": 3}, {"compression": 3}):
            with self.subTest(params=params):
                self.kernel.write_bytes(uimage(**params))
                with self.assertRaises(ValueError):
                    self.artifacts.check_uimage(self.kernel)

    def test_uimage_payload_length_and_4mib_partition_limit(self):
        self.kernel.write_bytes(uimage() + b"trailing junk")
        with self.assertRaises(ValueError):
            self.artifacts.check_uimage(self.kernel)
        self.kernel.write_bytes(uimage(b"x" * (self.artifacts.LIMIT - 63)))
        with self.assertRaises(ValueError):
            self.artifacts.check_uimage(self.kernel)

    def test_sysupgrade_fwtool_metadata_and_embedded_kernel_agree(self):
        self.image.write_bytes(sysupgrade(self.kernel.read_bytes()))
        self.assertEqual(self.artifacts.check_sysupgrade(self.image, self.kernel), self.kernel.stat().st_size)

    def test_tar_control_alone_is_not_an_upgrade_compatibility_check(self):
        self.image.write_bytes(sysupgrade(self.kernel.read_bytes(), metadata(board="xiaomi_mi-router-3g-v2")))
        with self.assertRaisesRegex(ValueError, "target/board"):
            self.artifacts.check_sysupgrade(self.image, self.kernel)

    def test_metadata_revision_target_and_compatibility_version(self):
        for change in ({"compat_version": "1.0"}, {"version": {"target": "ramips/mt7620"}},
                       {"version": {**metadata()["version"], "revision": "r8441-deadbeef0"}},
                       {"new_supported_devices": ["xiaomi,mi-router-3g-v2"]}):
            with self.subTest(change=change):
                info = {**metadata(), **change}
                self.image.write_bytes(sysupgrade(self.kernel.read_bytes(), info))
                with self.assertRaises(ValueError):
                    self.artifacts.check_sysupgrade(self.image, self.kernel)

    def test_fwtool_metadata_cannot_be_missing_or_corrupted(self):
        good = sysupgrade(self.kernel.read_bytes())
        for data in (good[:10240], good[:-1], good[:-20] + b"bad!" + good[-16:], good + b"trailing junk"):
            with self.subTest(length=len(data)):
                self.image.write_bytes(data)
                with self.assertRaises(ValueError):
                    self.artifacts.check_sysupgrade(self.image, self.kernel)

    def test_optional_signature_container_is_not_claimed_authenticated(self):
        self.image.write_bytes(fwtool_chunk(sysupgrade(self.kernel.read_bytes()), b"synthetic NOT a signature", kind=0))
        self.assertEqual(self.artifacts.check_sysupgrade(self.image, self.kernel), self.kernel.stat().st_size)

    def test_profile_and_fwtool_compatible_lists_must_agree(self):
        self.image.write_bytes(sysupgrade(self.kernel.read_bytes()))
        with self.assertRaisesRegex(ValueError, "profile/fwtool"):
            self.artifacts.check_sysupgrade(self.image, self.kernel, ["xiaomi,mi-router-3g", "mir3g"])

    def test_wrong_embedded_kernel_root_or_archive_path_rejected(self):
        for params in ({"kernel": b"wrong"}, {"root": b"not squashfs"},
                       {"extra": {"../unsafe": b"no"}}):
            with self.subTest(params=params):
                self.image.write_bytes(sysupgrade(**{"kernel": self.kernel.read_bytes(), **params}))
                with self.assertRaises(ValueError):
                    self.artifacts.check_sysupgrade(self.image, self.kernel)

    def test_revision_must_be_an_actual_locked_git_version_not_a_substring(self):
        for good in ("r0-9b2171e", "r0-9b2171e9", "r0+8441-9b2171e9", "r8441-" + self.artifacts.POLICY.COMMIT):
            self.assertTrue(self.artifacts.revision_matches(good))
        for bad in ("garbage9b2171e9", "r8441-9b2171e9-dirty", "r0-9b2171e9ffff", "r0-9b2171", "r0-02072f475"):
            self.assertFalse(self.artifacts.revision_matches(bad))

    def test_unrelated_runtime_repository_fails_publication(self):
        repository = self.root / "etc/opkg/distfeeds.conf"
        repository.parent.mkdir(parents=True)
        repository.write_text("# Public package feeds intentionally disabled.\n", encoding="utf-8")
        self.artifacts.check_runtime_repositories(self.root)
        repository.write_text("src/gz unrelated http://repo.invalid/packages\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "runtime OPKG"):
            self.artifacts.check_runtime_repositories(self.root)
        repository.write_text("# Public package feeds intentionally disabled.\n", encoding="utf-8")
        custom = repository.with_name("customfeeds.conf")
        custom.write_text("src/gz custom http://repo.invalid/custom\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "runtime OPKG"):
            self.artifacts.check_runtime_repositories(self.root)
        custom.unlink()

    def test_full_synthetic_publication_gate(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.artifacts.self_test()


@unittest.skipUnless(shutil.which("git"), "Git is needed to apply the miniupnpd patch")
class MiniupnpdStandaloneTests(unittest.TestCase):
    """Apply the test-related hunks to the pinned nftables Makefile contexts."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.makefile = self.root / "Makefile.linux_nft"
        # Only the relevant upstream contexts are needed. Keep the final
        # dependency include at EOF, as it is in miniupnpd 2.3.11.
        self.makefile.write_bytes(b"""include $(SRCDIR)/gitrev.mk
include $(SRCDIR)/objects.mk

# sources in the netfilter_nft/ directory
NETFILTEROBJS = nftnlrdr.o nftpinhole.o nfct_get.o nftnlrdr_misc.o

ALLOBJS = $(BASEOBJS) $(LNXOBJS) $(NETFILTEROBJS) $(OTHEROBJS)

include $(SRCDIR)/common.mk
-include $(wildcard $(DEPFILES))
""")
        for name in load_script("verify-artifacts").MINIUPNPD_PATCHES:
            subprocess.run(["git", "-c", "core.autocrlf=false", "apply", "--no-index",
                            "--whitespace=error-all", "--include=Makefile.linux_nft",
                            "--include=test_r3g_*.c", "--include=r3g_wan28.h", str(ROOT / name)],
                           cwd=self.root, check=True, timeout=10)

    def test_daemon_and_standalone_prerequisites_are_separate(self):
        lines = self.makefile.read_text().splitlines()
        self.assertEqual([line for line in lines if line.startswith("NETFILTEROBJS")],
                         ["NETFILTEROBJS = nftnlrdr.o nftpinhole.o nfct_get.o nftnlrdr_misc.o "
                          "r3g_control.o r3g_acl.o r3g_wan28.o"])
        self.assertEqual([line for line in lines if "test_r3g_" in line], [
            "OTHEROBJS += test_r3g_wan28.o test_r3g_nft.o",
            "testupnpdescgen testminissdp: test_r3g_wan28.o",
            "testportinuse teststun: test_r3g_wan28.o test_r3g_nft.o upnppermissions.o",
        ])
        self.assertIn("teststun: getifaddr.o", lines)
        self.assertFalse(any(line.startswith(("miniupnpd:", "TESTS ", "EXECUTABLES ")) for line in lines))
        nft = (self.root / "test_r3g_nft.c").read_text()
        for callback in ("r3g_wan28_init", "r3g_delete_mapping", "upnp_event_var_change_notify"):
            self.assertRegex(nft, rf"(?m)^{callback}\([^)]*\)\n\{{[^}}]*\babort\(\);\n\}}")
        self.assertTrue(nft.endswith("#endif\n"))

    @unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("cc"),
                         "Linux C compiler required for the standalone WAN fixture")
    def test_fixture_keeps_upstream_description_inputs_and_skips_only_wan2(self):
        probe = r"""
#include "r3g_wan28.h"
#include <assert.h>
#include <string.h>
int main(void) {
    char ip[INET_ADDRSTRLEN];
    assert(r3g_wan28_current() && r3g_wan28_get(0) == r3g_wan28_get(1));
    assert(!strcmp(r3g_wan28_ifname(1), "eth0") && r3g_wan28_line("eth0") == 1);
    assert(!r3g_wan28_get(2) && !r3g_wan28_ifname(2) && !r3g_wan28_line(NULL));
    assert(r3g_wan28_count(1) == 42 && r3g_wan28_count(2) < 0);
    assert(!r3g_wan28_external(1, ip, sizeof(ip)) && !strcmp(ip, "1.2.3.4"));
    assert(r3g_wan28_external(2, ip, sizeof(ip)) < 0 && !ip[0]);
    assert(r3g_wan28_external(1, ip, 1) < 0 && !ip[0]);
    assert(!r3g_wan28_ssdp_skip("uuid:wan1"));
    assert(r3g_wan28_ssdp_skip(r3g_wan28_uuid_wan));
    assert(r3g_wan28_ssdp_skip(r3g_wan28_uuid_wcd));
    return 0;
}
"""
        subprocess.run(["cc", "-std=c99", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror",
                        "-o", "probe", "test_r3g_wan28.c", "-x", "c", "-"],
                       input=probe.encode(), cwd=self.root, check=True, timeout=20)
        subprocess.run(["./probe"], cwd=self.root, check=True, timeout=5)


class BuildScriptContractTests(unittest.TestCase):
    def checked_defconfig_function(self):
        source = (ROOT / "scripts/prepare.sh").read_text(encoding="utf-8")
        functions = re.findall(r"(?m)^checked_defconfig\(\) \{\n.*?^\}", source, re.S)
        self.assertEqual(len(functions), 1)
        self.assertEqual(re.findall(r"(?m)^    checked_defconfig (\w+)$", source), ["initialize", "prune"])
        self.assertEqual(source.count("make -j1 defconfig"), 1)
        self.assertIn('tee "$STATE/logs/defconfig-$1.log"', functions[0])
        self.assertIn("/error: recursive dependency detected/ { cycle = 1 }", functions[0])
        self.assertIn("END { if (cycle) exit 1 }", functions[0])
        self.assertIn("set -Eeuo pipefail", source)
        return functions[0]

    def test_both_defconfig_passes_have_fatal_cycle_detection_and_separate_logs(self):
        self.checked_defconfig_function()

    @unittest.skipUnless(shutil.which("awk"), "awk required for the actual cycle-filter fixture")
    def test_actual_defconfig_awk_filter_rejects_current_recursive_diagnostic(self):
        function = self.checked_defconfig_function()
        filters = re.findall(r"awk '(.*?)'", function, re.S)
        self.assertEqual(len(filters), 1)
        for text, expected in (("configuration written\n", 0), ("", 0),
                               ("tmp/.config-package.in:2179:error: recursive dependency detected!\n", 1),
                               ("before\ntmp/.config-package.in:2179:error: recursive dependency detected!\nafter\n", 1)):
            with self.subTest(text=text):
                run = subprocess.run([shutil.which("awk"), filters[0]], input=text,
                                     capture_output=True, text=True, timeout=10)
                self.assertEqual(run.returncode, expected, run.stderr)
                self.assertEqual(run.stdout, text)

    @unittest.skipUnless((os.environ.get("R3G_TEST_BASH") or shutil.which("bash")) and
                         all(shutil.which(tool) for tool in ("awk", "tee")),
                         "Bash, awk and tee required for isolated defconfig pipeline fixture")
    def test_defconfig_pipeline_rejects_zero_status_cycles_and_nonzero_make_without_retry(self):
        function = self.checked_defconfig_function()
        # This executes only the extracted pipeline against a shell-function
        # timeout/make stand-in. No LEDE, network, services or real /etc access.
        prefix = '''set -Eeuo pipefail
STATE="$PWD"
mkdir logs
timeout() {
    printf '%s\\n' "$*" >> invocations
    printf '%s\\n' "$FIXTURE_OUTPUT" >&"$FIXTURE_FD"
    return "$FIXTURE_STATUS"
}
'''
        for phase in ("initialize", "prune"):
            for status, output, fd, success in (
                    (0, "configuration written", 1, True),
                    (0, "tmp/.config-package.in:2179:error: recursive dependency detected!", 1, False),
                    (0, "tmp/.config-package.in:2179:error: recursive dependency detected!", 2, False),
                    (2, "configuration failed", 2, False),
                    (124, "", 1, False)):
                with self.subTest(phase=phase, status=status, fd=fd, output=output), tempfile.TemporaryDirectory() as tmp:
                    bash = os.environ.get("R3G_TEST_BASH") or shutil.which("bash")
                    run = subprocess.run([bash, "-c", prefix + function + "\nchecked_defconfig " + phase],
                                         cwd=tmp, capture_output=True, text=True, timeout=10,
                                         env={**os.environ, "FIXTURE_STATUS": str(status),
                                              "FIXTURE_OUTPUT": output, "FIXTURE_FD": str(fd)})
                    self.assertEqual(run.returncode == 0, success, run.stderr)
                    root = Path(tmp)
                    self.assertEqual((root / "invocations").read_text().splitlines(),
                                     ["--kill-after=15s 15m make -j1 defconfig"])
                    self.assertEqual([path.name for path in (root / "logs").iterdir()],
                                     ["defconfig-" + phase + ".log"])
                    self.assertEqual((root / "logs" / ("defconfig-" + phase + ".log")).read_text(), output + "\n")

    def test_tests_workflow_requires_manual_dispatch(self):
        workflow = (ROOT / ".github/workflows/test.yml").read_text(encoding="utf-8")
        # Check the trigger block in its current mapping form without adding a YAML dependency.
        blocks = re.findall(r"(?ms)^on:([^\n]*\n.*?)(?=^[^ \t\n#]|\Z)", workflow)
        self.assertEqual(len(blocks), 1, "The Tests workflow must define one trigger block.")
        lines = [line.split("#", 1)[0].rstrip() for line in blocks[0].splitlines()]
        self.assertEqual([line for line in lines if line], ["  workflow_dispatch:"])

    def workflow_step_script(self, name):
        workflow = (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
        lines = workflow.splitlines()
        step = next(index for index, line in enumerate(lines)
                    if line.strip() == "- name: " + name)
        step_indent = len(lines[step]) - len(lines[step].lstrip())
        step_end = next(
            (index for index in range(step + 1, len(lines))
             if lines[index].strip().startswith("- name: ")
             and len(lines[index]) - len(lines[index].lstrip()) == step_indent),
            len(lines),
        )
        run = next(index for index in range(step + 1, step_end)
                   if lines[index].strip() == "run: |")
        run_indent = len(lines[run]) - len(lines[run].lstrip())
        self.assertEqual(run_indent, step_indent + 2,
                         "The run literal scalar must be nested directly under this workflow step.")
        block = []
        for line in lines[run + 1:step_end]:
            if line.strip() and len(line) - len(line.lstrip()) <= run_indent:
                break
            block.append(line)
        nonempty = [line for line in block if line.strip()]
        self.assertTrue(nonempty, "The static-check workflow step must have a run block.")
        # YAML's implicit literal-block indentation is the indentation of its
        # first non-empty content line. Every later non-empty line must preserve
        # it; otherwise the YAML-normalized shell script changes or the scalar
        # terminates before the heredoc body.
        yaml_indent = min(len(line) - len(line.lstrip()) for line in nonempty)
        self.assertEqual(yaml_indent, run_indent + 2,
                         "The block must use the YAML literal-scalar indentation.")
        self.assertEqual(len(lines[run + 1]) - len(lines[run + 1].lstrip()), yaml_indent,
                         "The first normalized run line defines the literal-scalar indentation.")
        self.assertTrue(all(len(line) - len(line.lstrip()) >= yaml_indent
                            for line in nonempty),
                        "Every non-empty YAML scalar line must remain inside the run block.")
        script = "\n".join(
            line[yaml_indent:] if line.strip() else ""
            for line in block
        )
        return script

    def test_build_workflow_python_heredoc_survives_yaml_indentation_and_parses(self):
        script = self.workflow_step_script("Syntax, LF and verifier regression tests")
        snippets = re.findall(
            r"(?m)^python3 - <<'PY'\n([\s\S]*?)\nPY(?=\n|$)", script
        )
        self.assertEqual(len(snippets), 1,
                         "The YAML-normalized workflow must expose exactly one Python heredoc.")
        ast.parse(snippets[0], filename=".github/workflows/build.yml:checks-python-heredoc")

    def test_release_is_separate_manual_verified_and_least_privilege(self):
        source = (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
        release = re.search(r"^  release:\n.*?(?=^  [a-z_]+:\n|\Z)", source, re.M | re.S)[0]
        firmware = re.search(r"^  firmware:\n.*?(?=^  [a-z_]+:\n|\Z)", source, re.M | re.S)[0]
        self.assertRegex(source, r"(?m)^permissions:\n  contents: read$")
        self.assertEqual(source.count("contents: write"), 1)
        self.assertIn("contents: write", release)
        self.assertIn("needs: firmware", release)
        self.assertIn("github.event_name == 'workflow_dispatch'", release)
        self.assertIn("needs.firmware.outputs.verified == 'true'", release)
        self.assertIn("actions/download-artifact@v4", release)
        self.assertIn("artifact-ids: ${{ needs.firmware.outputs.artifact_id }}", release)
        self.assertIn("merge-multiple: true", release)
        self.assertIn("steps.firmware_assets.outputs.artifact-id", firmware)
        self.assertIn("steps.build.outputs.verified", firmware)
        self.assertIn("id: firmware_assets", firmware)
        self.assertNotIn("actions/checkout", release)
        self.assertIn("GH_TOKEN: ${{ github.token }}", release)
        script = self.workflow_step_script("Publish verified firmware to GitHub Releases")
        self.assertNotIn("${{", script, "Do not inject workflow expressions into shell source")
        self.assertIn('tag="r3g-v1-dev-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"', script)
        for required in ('gh release create', '--repo "$GITHUB_REPOSITORY"', '--target "$GITHUB_SHA"',
                         '--prerelease', '--latest=false', '--notes-file', '"${assets[@]}"'):
            self.assertIn(required, script)
        for forbidden in ('--clobber', 'gh release delete', 'git push', 'artifacts/run/diagnostics', 'bin/targets/'):
            self.assertNotIn(forbidden, script)
        self.assertLess(script.index('python3 -'), script.index('gh release create'))
        self.assertLess(script.index('gh api --method GET'), script.index('gh release create'))
        self.assertIn('git/matching-refs/tags/$tag', script)
        self.assertIn('[[ "$existing_ref" == "refs/tags/$tag" ]]', script)
        self.assertIn('FIRMWARE_ARTIFACT_ID: ${{ needs.firmware.outputs.artifact_id }}', release)
        self.assertIn('$FIRMWARE_ARTIFACT_ID', script)
        self.assertIn('R3G v1', script)
        self.assertIn('v2', script)

    def test_release_preflight_checks_only_exact_verified_staged_assets(self):
        script = self.workflow_step_script("Publish verified firmware to GitHub Releases")
        snippets = re.findall(r"(?m)^python3 - <<'PY'\n([\s\S]*?)\nPY(?=\n|$)", script)
        self.assertEqual(len(snippets), 1)
        code = snippets[0]
        ast.parse(code)
        artifact_gate = load_script("verify-artifacts")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = root / 'fixture.bin'
            fixture.write_bytes(b'Synthetic release-gate input, NOT firmware.\n')
            report = {'ok': True, 'profile': 'xiaomi_mi-router-3g',
                      'files_sha256': {fixture.name: artifact_gate.POLICY.sha256(fixture)}}
            asset_dir = root / 'release-assets'

            def check():
                return subprocess.run([sys.executable, '-B', '-c', code], cwd=root,
                                      capture_output=True, text=True, timeout=10)

            self.assertNotEqual(check().returncode, 0, 'Missing assets must fail before publication')
            artifact_gate.stage(asset_dir, report, {fixture.name: fixture})
            # Releases downloads Ubuntu-produced artifacts. Windows text writes
            # translate LF; make this fixture match Linux without relaxing the gate.
            sums = asset_dir / 'SHA256SUMS'
            sums.write_bytes(sums.read_bytes().replace(b'\r\n', b'\n'))
            run = check()
            self.assertEqual(run.returncode, 0, run.stderr)
            originals = {p.name: p.read_bytes() for p in asset_dir.iterdir()}

            def restore():
                for name, data in originals.items():
                    (asset_dir / name).write_bytes(data)

            for name in originals:
                with self.subTest(tampered=name):
                    (asset_dir / name).write_bytes(originals[name] + b'changed')
                    self.assertNotEqual(check().returncode, 0)
                    restore()
                with self.subTest(missing=name):
                    (asset_dir / name).unlink()
                    self.assertNotEqual(check().returncode, 0)
                    restore()
            for name in ('extra.log', '.private', 'unverified-directory'):
                with self.subTest(extra=name):
                    path = asset_dir / name
                    if name.endswith('directory'):
                        path.mkdir()
                    else:
                        path.write_bytes(b'not allowlisted')
                    self.assertNotEqual(check().returncode, 0)
                    path.rmdir() if path.is_dir() else path.unlink()
            for field, value in [('ok', False), ('ok', 1), ('profile', 'xiaomi_mi-router-3g-v2'),
                                 ('files_sha256', {}), ('files_sha256', {'../fixture.bin': '0' * 64}),
                                 ('files_sha256', {fixture.name: '0' * 64}),
                                 ('files_sha256', {fixture.name: 'A' * 64}),
                                 ('files_sha256', {'verification.json': '0' * 64})]:
                with self.subTest(field=field, value=value):
                    changed = {**report, field: value}
                    (asset_dir / 'verification.json').write_text(json.dumps(changed), encoding='utf-8')
                    # Recompute checksum file so malformed reports do not pass
                    # merely because the file-set/hash validation is present.
                    (asset_dir / 'SHA256SUMS').write_bytes(''.join(
                        f'{artifact_gate.POLICY.sha256(p)}  {p.name}\n'
                        for p in sorted(asset_dir.iterdir()) if p.name != 'SHA256SUMS').encode('ascii'))
                    self.assertNotEqual(check().returncode, 0)
                    restore()
            duplicate = '{"ok": false, ' + json.dumps(report)[1:]
            (asset_dir / 'verification.json').write_text(duplicate, encoding='utf-8')
            (asset_dir / 'SHA256SUMS').write_bytes(''.join(
                f'{artifact_gate.POLICY.sha256(p)}  {p.name}\n'
                for p in sorted(asset_dir.iterdir()) if p.name != 'SHA256SUMS').encode('ascii'))
            self.assertNotEqual(check().returncode, 0, 'Duplicate JSON keys must not be silently accepted')

    @unittest.skipUnless(sys.platform == 'linux', 'Linux symlink semantics for release assets')
    def test_release_preflight_rejects_symlink_assets_and_root(self):
        script = self.workflow_step_script("Publish verified firmware to GitHub Releases")
        code = re.findall(r"(?m)^python3 - <<'PY'\n([\s\S]*?)\nPY(?=\n|$)", script)[0]
        artifact_gate = load_script('verify-artifacts')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = root / 'fixture.bin'
            fixture.write_bytes(b'Not a firmware image.')
            report = {'ok': True, 'profile': 'xiaomi_mi-router-3g',
                      'files_sha256': {fixture.name: artifact_gate.POLICY.sha256(fixture)}}
            assets = root / 'release-assets'
            artifact_gate.stage(assets, report, {fixture.name: fixture})

            def check():
                return subprocess.run([sys.executable, '-B', '-c', code], cwd=root,
                                      capture_output=True, text=True, timeout=10).returncode

            self.assertEqual(check(), 0)
            (assets / fixture.name).unlink()
            (assets / fixture.name).symlink_to(fixture)
            self.assertNotEqual(check(), 0)
            (assets / fixture.name).unlink()
            shutil.copyfile(fixture, assets / fixture.name)
            assets.rename(root / 'real-assets')
            assets.symlink_to(root / 'real-assets', target_is_directory=True)
            self.assertNotEqual(check(), 0)

    @unittest.skipUnless(shutil.which('bash'), 'Bash required for offline gh shell-contract fixture')
    def test_release_tag_collision_or_lookup_failure_never_calls_create(self):
        script = self.workflow_step_script('Publish verified firmware to GitHub Releases')
        fragment = script[script.index('tag="r3g-v1-dev-'):]
        prefix = '''set -euo pipefail
GITHUB_REPOSITORY=owner/example
GITHUB_SHA=0123456789abcdef0123456789abcdef01234567
GITHUB_RUN_ID=12345
GITHUB_RUN_ATTEMPT=2
FIRMWARE_ARTIFACT_ID=67890
GITHUB_STEP_SUMMARY=summary.txt
GITHUB_OUTPUT=output.txt
notes_file=notes.txt
assets=(release-assets/fixture.bin)
gh() {
    printf '%s\\n' "$*" >> gh-calls.txt
    if [[ "$1" == api ]]; then
        printf '%s' "$MOCK_REFS"
        return "$MOCK_LOOKUP_STATUS"
    fi
    printf 'https://github.com/owner/example/releases/tag/r3g-v1-dev-12345-2\\n'
    return "$MOCK_CREATE_STATUS"
}
'''
        exact = 'refs/tags/r3g-v1-dev-12345-2'
        for refs, lookup, create, expected, publications in [
                ('', 0, 0, 0, 1), (exact + '-other\n', 0, 0, 0, 1),
                (exact, 0, 0, 1, 0), (exact + '-other\n' + exact + '\n', 0, 0, 1, 0),
                ('', 1, 0, 1, 0), ('', 4, 0, 4, 0), ('', 0, 2, 2, 1)]:
            with self.subTest(refs=refs, lookup=lookup, create=create), tempfile.TemporaryDirectory() as tmp:
                # gh is a shell function, so this fixture cannot perform a real
                # GitHub read or write, even when the host happens to have gh.
                run = subprocess.run(['bash', '-c', prefix + fragment], cwd=tmp, capture_output=True,
                                     text=True, timeout=10, env={**os.environ,
                                     'MOCK_REFS': refs, 'MOCK_LOOKUP_STATUS': str(lookup),
                                     'MOCK_CREATE_STATUS': str(create)})
                self.assertEqual(run.returncode, expected, run.stderr)
                calls = (Path(tmp) / 'gh-calls.txt').read_text().splitlines()
                self.assertEqual(sum(line.startswith('release create ') for line in calls), publications)
                self.assertEqual(sum(line.startswith('api ') for line in calls), 1)
                self.assertIn(exact.rsplit('/', 1)[1], (Path(tmp) / 'summary.txt').read_text())

    def test_actual_prepare_generator_disables_offload_and_public_runtime_feeds(self):
        source = (ROOT / "scripts/prepare.sh").read_text(encoding="utf-8")
        snippets = [code for code in re.findall(r"<<'PY'\n(.*?)\nPY(?:\n|$)", source, re.S)
                    if "# Hardware forwarding is opt-in" in code]
        self.assertEqual(len(snippets), 1)
        a = load_script("verify-artifacts")
        with tempfile.TemporaryDirectory() as temporary:
            project, build = Path(temporary) / "project", Path(temporary) / "build"
            package = project / "package/r3g-ui"
            package.mkdir(parents=True)
            (package / "Makefile").write_text("# Synthetic package fixture only\n", encoding="utf-8")
            for name in a.UPNP25_OVERLAYS.values():
                path = project / name
                path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, path)
            shutil.copytree(ROOT / "package/r3g-mwan3", project / "package/r3g-mwan3")
            (project / "scripts").mkdir()
            for name in ("verify-config.py", "verify-artifacts.py", "download-fixes.py", "node-host.py"):
                shutil.copyfile(ROOT / "scripts" / name, project / "scripts" / name)
            build.mkdir()
            # Execute only this file-generation snippet against private fixtures;
            # it does not invoke shell/UCI, make, Git or any router/development /etc.
            with mock.patch.object(sys, "argv", ["fixture", str(project), str(build)]):
                exec(compile(snippets[0], "prepare.sh:overlay-fixture", "exec"), {})
            init = build / "files/etc/init.d"
            self.assertEqual({p.name for p in init.iterdir()}, {"frpc", "frps", "miniupnpd", "pptpd", "swanctl", "xl2tpd"})
            for path in init.iterdir():
                self.assertEqual(path.read_bytes(),
                                 (project / a.UPNP25_OVERLAYS["etc/init.d/miniupnpd"]).read_bytes()
                                 if path.name == "miniupnpd" else a.vpn_init_blocker(path.name))
            defaults = (build / "files/etc/uci-defaults/99-r3g-build-offload").read_bytes()
            self.assertIn(b".flow_offloading=0", defaults)
            self.assertIn(b".flow_offloading_hw=0", defaults)
            repository = (build / "files/etc/opkg/distfeeds.conf").read_text(encoding="utf-8")
            self.assertTrue(repository)
            self.assertTrue(all(not line.strip() or line.startswith("#") for line in repository.splitlines()))
            self.assertTrue((build / "package/r3g-ui/Makefile").is_file())
            self.assertEqual(a.mwan3_provenance(project), a.mwan3_provenance(build))

    def test_python_shell_heredocs_and_lf_are_parseable(self):
        names = ["scripts/prepare.sh", "scripts/build.sh", "tests/host.sh", "scripts/network-retry.py",
                 "scripts/package-source.py", "scripts/verify-config.py", "scripts/verify-artifacts.py",
                 "tests/test_build.py", "tests/test_package_source.py",
                  "config/r3g.config", "config/sources.lock.json", ".github/workflows/build.yml",
                  ".github/workflows/test.yml"]
        for name in names:
            with self.subTest(name=name):
                data = (ROOT / name).read_bytes()
                self.assertNotIn(b"\r", data)
                self.assertFalse(data.startswith(b"\xef\xbb\xbf"))
                text = data.decode("utf-8")
                if name.endswith(".py"):
                    ast.parse(text, filename=name)
                for index, code in enumerate(re.findall(r"<<'PY'\n(.*?)\nPY(?:\n|$)", text, re.S)):
                    ast.parse(code, filename=name + ":python-" + str(index))

    def test_local_and_ci_use_unlimited_read_only_retries_with_overall_deadlines(self):
        workflow = (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
        for variable, value in [("R3G_FETCH_ATTEMPTS", "0"), ("R3G_DOWNLOAD_ATTEMPTS", "0"),
                                ("R3G_BUILD_TIMEOUT_MINUTES", "240")]:
            self.assertRegex(workflow, variable + r": '" + value + "'")
        prepare = (ROOT / "scripts/prepare.sh").read_text(encoding="utf-8")
        build = (ROOT / "scripts/build.sh").read_text(encoding="utf-8")
        host = (ROOT / "tests/host.sh").read_text(encoding="utf-8")
        host_workflow = (ROOT / ".github/workflows/test.yml").read_text(encoding="utf-8")
        self.assertIn("${R3G_FETCH_ATTEMPTS:-0}", prepare)
        self.assertIn("${R3G_DOWNLOAD_ATTEMPTS:-0}", build)
        strategy = json.loads((ROOT / "config/sources.lock.json").read_text(encoding="utf-8"))["feed_strategy"]
        self.assertIn("R3G_FETCH_ATTEMPTS=0 means unlimited locally and in CI", strategy)
        self.assertIn("overall job/build deadline", strategy)
        self.assertNotIn("CI requires an explicit finite R3G_FETCH_ATTEMPTS", prepare)
        self.assertNotIn("CI requires an explicit finite R3G_DOWNLOAD_ATTEMPTS", build)
        self.assertEqual(re.findall(r"--attempts\s+(\d+)", host), ["0"])
        self.assertIn("CI requires an explicit finite R3G_BUILD_TIMEOUT_MINUTES", build)
        self.assertIn('exec timeout --signal=TERM --kill-after=30s "${deadline}m"', build)
        firmware = re.search(r"^  firmware:\n.*?(?=^  [a-z_]+:\n|\Z)", workflow, re.M | re.S)[0]
        job, = map(int, re.findall(r"(?m)^    timeout-minutes: (\d+)$", firmware))
        setup, compile_step = map(int, re.findall(r"(?m)^        timeout-minutes: (\d+)$", firmware))
        self.assertEqual((job, setup, compile_step), (330, 60, 242))
        self.assertGreaterEqual(job, setup + compile_step + 8, "Reserve time for checkout and uploads")
        host_script = self.workflow_step_script("Host dependencies (no broad system cleanup)")
        self.assertEqual(host_script.count("apt-get"), 2)
        deadlines = re.findall(
            r"(?m)^timeout --kill-after=15s (\d+)m sudo apt-get -o Acquire::Retries=3 (update|install)\b",
            host_script,
        )
        self.assertEqual(deadlines, [("10", "update"), ("45", "install")])
        self.assertGreaterEqual(setup, sum(int(minutes) for minutes, _ in deadlines) + 5)
        self.assertRegex(host_workflow, r"(?m)^    timeout-minutes: 20$")
        self.assertNotIn("compile-serial.log", build)
        self.assertEqual(build.count('make -C "$BUILD_DIR"'), 1, "Compilation must not have an automatic retry")


class VendorSourcesTests(unittest.TestCase):
    """Offline vendor-seeding checks using private, synthetic bytes only."""

    NAMES = ("fortify-headers-1.1.tar.zst", "libbpf-1.7.0.tar.xz")
    RECIPES = ("toolchain/fortify-headers/Makefile", "package/libs/libbpf/Makefile")

    @classmethod
    def setUpClass(cls):
        cls.vendor = load_script("vendor-sources")

    @contextlib.contextmanager
    def fixture(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            project, build = root / "project", root / "build"
            sources = project / "vendor/sources"
            sources.mkdir(parents=True)
            build.mkdir()
            mapping, payloads = {}, {}
            for index, (name, recipe_name) in enumerate(zip(self.NAMES, self.RECIPES)):
                payload = ("synthetic archive fixture %d; not upstream source\n" % index).encode()
                digest = hashlib.sha256(payload).hexdigest()
                recipe = ("# Synthetic recipe; never passed to make\nPKG_SOURCE:=%s\n"
                          "PKG_MIRROR_HASH:=%s\n" % (name, digest)).encode()
                path = build / recipe_name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(recipe)
                (sources / name).write_bytes(payload)
                payloads[name] = payload
                mapping[name] = (recipe_name, digest, hashlib.sha256(recipe).hexdigest())
            with mock.patch.object(self.vendor, "SOURCES", mapping), \
                    mock.patch.object(subprocess, "run", side_effect=AssertionError("no subprocess in vendor fixture")) as run, \
                    mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no subprocess in vendor fixture")) as popen:
                yield root, project, build, payloads
                run.assert_not_called()
                popen.assert_not_called()

    def assert_no_download_files(self, build):
        directory = build / "dl"
        if directory.exists():
            self.assertEqual(list(directory.iterdir()), [])

    def expect_seed_failure(self, project, build):
        # No production exception type is prescribed; a failed seed must not
        # return normally, even when the failure happens during installation.
        with self.assertRaises(Exception):
            self.vendor.seed(build, project)

    def test_real_mapping_keeps_reviewed_archive_hashes_and_recipe_identity(self):
        mapping = self.vendor.SOURCES
        # Production seeds only fortify for this official base. Keep the
        # two-source SYNTHETIC fixture below to retain every multi-file safety
        # regression (partial publication, second-input failure, no overwrite).
        self.assertEqual(set(mapping), {self.NAMES[0]})
        self.assertEqual(mapping[self.NAMES[0]], (
            self.RECIPES[0],
            "f2ce18b031aecbf43d18142941ece7c90691a8b4e96fbb1d5af94f24e5572dad",
            "7193582dca18049c91eb889e7e1fe6315d71576af767822d2739c6c88cd703e1"))

    def test_both_correct_sources_seed_exact_bytes_and_are_idempotent(self):
        with self.fixture() as (_, project, build, payloads):
            self.vendor.seed(build, project)
            before = {}
            for name, payload in payloads.items():
                path = build / "dl" / name
                self.assertEqual(path.read_bytes(), payload)
                before[name] = (path.stat().st_ino, path.stat().st_mtime_ns)
            self.assertEqual({p.name for p in (build / "dl").iterdir()}, set(self.NAMES))
            self.vendor.seed(build, project)
            for name, payload in payloads.items():
                path = build / "dl" / name
                self.assertEqual(path.read_bytes(), payload)
                self.assertEqual((path.stat().st_ino, path.stat().st_mtime_ns), before[name])

    def test_missing_second_source_leaves_no_download_additions(self):
        with self.fixture() as (_, project, build, _):
            (project / "vendor/sources" / self.NAMES[1]).unlink()
            self.expect_seed_failure(project, build)
            self.assert_no_download_files(build)

    def test_wrong_second_source_leaves_no_download_additions(self):
        with self.fixture() as (_, project, build, _):
            (project / "vendor/sources" / self.NAMES[1]).write_bytes(b"wrong synthetic bytes")
            self.expect_seed_failure(project, build)
            self.assert_no_download_files(build)

    def test_either_recipe_mismatch_fails_before_any_download_addition(self):
        for recipe_name in self.RECIPES:
            with self.subTest(recipe=recipe_name), self.fixture() as (_, project, build, _):
                (build / recipe_name).write_bytes(b"changed synthetic recipe\n")
                self.expect_seed_failure(project, build)
                self.assert_no_download_files(build)

    def test_either_missing_recipe_fails_before_any_download_addition(self):
        for recipe_name in self.RECIPES:
            with self.subTest(recipe=recipe_name), self.fixture() as (_, project, build, _):
                (build / recipe_name).unlink()
                self.expect_seed_failure(project, build)
                self.assert_no_download_files(build)

    def test_wrong_existing_target_is_never_overwritten_or_partially_seeded(self):
        for name in self.NAMES:
            with self.subTest(name=name), self.fixture() as (_, project, build, _):
                directory = build / "dl"
                directory.mkdir()
                target = directory / name
                target.write_bytes(b"existing wrong synthetic target")
                before = target.stat()
                self.expect_seed_failure(project, build)
                self.assertEqual(target.read_bytes(), b"existing wrong synthetic target")
                self.assertEqual(target.stat().st_ino, before.st_ino)
                self.assertEqual(target.stat().st_mtime_ns, before.st_mtime_ns)
                self.assertEqual({p.name for p in directory.iterdir()}, {name})

    def test_correct_existing_target_is_kept_while_other_source_is_seeded(self):
        for name in self.NAMES:
            with self.subTest(name=name), self.fixture() as (_, project, build, payloads):
                directory = build / "dl"
                directory.mkdir()
                target = directory / name
                target.write_bytes(payloads[name])
                before = target.stat()
                self.vendor.seed(build, project)
                self.assertEqual(target.stat().st_ino, before.st_ino)
                self.assertEqual(target.stat().st_mtime_ns, before.st_mtime_ns)
                self.assertEqual({p.name for p in directory.iterdir()}, set(self.NAMES))
                for other, payload in payloads.items():
                    self.assertEqual((directory / other).read_bytes(), payload)

    def test_source_and_recipe_preflight_is_not_skipped_for_existing_targets(self):
        for problem in ("source", "recipe"):
            with self.subTest(problem=problem), self.fixture() as (_, project, build, payloads):
                (build / "dl").mkdir()
                for name, payload in payloads.items():
                    (build / "dl" / name).write_bytes(payload)
                if problem == "source":
                    (project / "vendor/sources" / self.NAMES[1]).unlink()
                else:
                    (build / self.RECIPES[1]).write_bytes(b"changed synthetic recipe")
                self.expect_seed_failure(project, build)
                for name, payload in payloads.items():
                    self.assertEqual((build / "dl" / name).read_bytes(), payload)

    @unittest.skipUnless(sys.platform == "linux", "Linux inode identity contract")
    def test_installed_archives_are_independent_copies_not_vendor_hardlinks(self):
        with self.fixture() as (_, project, build, payloads):
            self.vendor.seed(build, project)
            for name, payload in payloads.items():
                source = project / "vendor/sources" / name
                installed = build / "dl" / name
                self.assertNotEqual((source.stat().st_dev, source.stat().st_ino),
                                    (installed.stat().st_dev, installed.stat().st_ino))
                installed.write_bytes(b"changed private download-cache fixture")
                self.assertEqual(source.read_bytes(), payload)

    def test_link_failure_is_not_reported_as_success_and_cleans_temporary_files(self):
        with self.fixture() as (_, project, build, _):
            with mock.patch.object(self.vendor.os, "link", side_effect=OSError("synthetic link failure")) as link:
                self.expect_seed_failure(project, build)
            self.assertTrue(link.called)
            self.assert_no_download_files(build)

    def test_link_failure_preserves_an_already_correct_target(self):
        with self.fixture() as (_, project, build, payloads):
            (build / "dl").mkdir()
            target = build / "dl" / self.NAMES[0]
            target.write_bytes(payloads[self.NAMES[0]])
            before = target.stat()
            with mock.patch.object(self.vendor.os, "link", side_effect=OSError("synthetic link failure")):
                self.expect_seed_failure(project, build)
            self.assertEqual(target.read_bytes(), payloads[self.NAMES[0]])
            self.assertEqual((target.stat().st_ino, target.stat().st_mtime_ns),
                             (before.st_ino, before.st_mtime_ns))
            self.assertEqual({p.name for p in (build / "dl").iterdir()}, {self.NAMES[0]})

    @unittest.skipUnless(sys.platform == "linux", "Linux no-follow directory-fd contract")
    def test_symlinked_download_directory_is_rejected_without_outside_writes(self):
        with self.fixture() as (root, project, build, _):
            outside = root / "outside"
            outside.mkdir()
            (build / "dl").symlink_to(outside, target_is_directory=True)
            self.expect_seed_failure(project, build)
            self.assertEqual(list(outside.iterdir()), [])

    @unittest.skipUnless(sys.platform == "linux", "Linux no-follow source contract")
    def test_symlinked_source_file_is_rejected_even_when_bytes_are_correct(self):
        for name in self.NAMES:
            with self.subTest(name=name), self.fixture() as (root, project, build, payloads):
                outside = root / "outside-source"
                outside.write_bytes(payloads[name])
                source = project / "vendor/sources" / name
                source.unlink()
                source.symlink_to(outside)
                self.expect_seed_failure(project, build)
                self.assert_no_download_files(build)
                self.assertEqual(outside.read_bytes(), payloads[name])

    @unittest.skipUnless(sys.platform == "linux", "Linux no-follow source-parent contract")
    def test_symlinked_source_parents_are_rejected(self):
        for relative in ("vendor", "vendor/sources"):
            with self.subTest(parent=relative), self.fixture() as (root, project, build, _):
                parent = project / relative
                outside = root / "outside-parent"
                parent.rename(outside)
                parent.symlink_to(outside, target_is_directory=True)
                self.expect_seed_failure(project, build)
                self.assert_no_download_files(build)

    @unittest.skipUnless(sys.platform == "linux", "Linux no-follow recipe contract")
    def test_symlinked_recipe_files_and_parents_are_rejected(self):
        for recipe_name in self.RECIPES:
            for parent_link in (False, True):
                with self.subTest(recipe=recipe_name, parent_link=parent_link), self.fixture() as (root, project, build, _):
                    path = build / recipe_name
                    path = path.parent if parent_link else path
                    outside = root / "outside-recipe"
                    path.rename(outside)
                    path.symlink_to(outside, target_is_directory=parent_link)
                    self.expect_seed_failure(project, build)
                    self.assert_no_download_files(build)

    @unittest.skipUnless(sys.platform == "linux", "Linux no-follow target contract")
    def test_symlinked_existing_target_is_rejected_even_when_bytes_are_correct(self):
        for name in self.NAMES:
            with self.subTest(name=name), self.fixture() as (root, project, build, payloads):
                outside = root / "outside-target"
                outside.write_bytes(payloads[name])
                (build / "dl").mkdir()
                (build / "dl" / name).symlink_to(outside)
                self.expect_seed_failure(project, build)
                self.assertEqual(outside.read_bytes(), payloads[name])
                self.assertEqual({p.name for p in (build / "dl").iterdir()}, {name})

    def test_build_seeds_vendors_under_lock_before_download(self):
        source = (ROOT / "scripts/build.sh").read_text(encoding="utf-8")
        lines = source.splitlines()
        seed_lines = [index for index, line in enumerate(lines)
                      if "vendor-sources.py" in line and not line.lstrip().startswith("#")]
        self.assertEqual(len(seed_lines), 1)
        seed_index = seed_lines[0]
        self.assertRegex(lines[seed_index], r"python3\s+.*vendor-sources\.py")
        self.assertIn('"$BUILD_DIR"', lines[seed_index])
        self.assertIn('"$PROJECT_ROOT"', lines[seed_index])
        lock_lines = [index for index, line in enumerate(lines)
                      if re.search(r"\bflock\b", line) and not line.lstrip().startswith("#")]
        self.assertTrue(lock_lines)
        self.assertLess(min(lock_lines), seed_index)
        downloads = [index for index, line in enumerate(lines)
                     if "network-retry.py" in line
                     and re.search(r"\bdownload\b", " ".join(lines[index:index + 2]))
                     and not line.lstrip().startswith("#")]
        self.assertTrue(downloads)
        self.assertLess(seed_index, min(downloads))

    def test_prepare_and_verifier_track_helper_and_active_vendor_archive(self):
        required = {"scripts/vendor-sources.py", "vendor/sources/" + self.NAMES[0],
                    "scripts/download-fixes.py",
                    "patches/openwrt/910-r3g-dnsmasq-fortify.patch",
                    "patches/openwrt/911-r3g-selected-downloads.patch",
                    "patches/packages/910-r3g-smartdns-download.patch",
                    "scripts/node-host.py", "patches/packages/920-r3g-node-host.patch"}
        prepare = (ROOT / "scripts/prepare.sh").read_text(encoding="utf-8")
        verifier = (ROOT / "scripts/verify-artifacts.py").read_text(encoding="utf-8")
        # prepare's embedded Python and the standalone verifier must both bind
        # the bytes to prepared-state identity, not merely mention them in docs.
        inputs = re.search(r"(?ms)^PROJECT_INPUTS=\(\n(.*?)^\)", prepare)
        self.assertIsNotNone(inputs)
        self.assertTrue(required <= set(inputs[1].split()))
        self.assertNotIn("vendor/sources/" + self.NAMES[1], inputs[1].split())
        self.assertIn('"${PROJECT_INPUTS[@]}"', prepare)
        self.assertIn("'project_inputs': {name: digest(project / name) for name in inputs}", prepare)
        groups = [("verify-artifacts.py", [verifier])]
        for label, texts in groups:
            assignments = []
            for text in texts:
                for node in ast.walk(ast.parse(text)):
                    if isinstance(node, ast.Assign) and any(
                            isinstance(target, ast.Name) and target.id == "INPUT_NAMES" for target in node.targets):
                        assignments.append(node.value)
            self.assertTrue(assignments, label + " must declare INPUT_NAMES")
            names = set()
            for value in assignments:
                names.update(node.value for node in ast.walk(value)
                             if isinstance(node, ast.Constant) and isinstance(node.value, str))
            self.assertTrue(required <= names, (label, sorted(required - names)))
            self.assertNotIn("vendor/sources/" + self.NAMES[1], names)

    def test_present_vendor_archives_match_original_reviewed_hashes(self):
        expected = {
            self.NAMES[0]: "f2ce18b031aecbf43d18142941ece7c90691a8b4e96fbb1d5af94f24e5572dad",
            self.NAMES[1]: "c5ffaa91d22172cffb75439919876c1db8a75a82c5a2b8182db34f8867b8cab5",
        }
        paths = {name: ROOT / "vendor/sources" / name for name in expected}
        if not all(path.is_file() for path in paths.values()):
            self.skipTest("real vendor archives not both present; no fetch or fixture substitution")
        for name, digest in expected.items():
            with self.subTest(name=name):
                self.assertFalse(paths[name].is_symlink())
                self.assertEqual(hashlib.sha256(paths[name].read_bytes()).hexdigest(), digest)


if __name__ == "__main__":
    unittest.main()
