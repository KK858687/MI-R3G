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
import stat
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
        "version": {"target": "ramips/mt7621", "board": board, "revision": "r8441-02072f475"},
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
                                    ("lede", "kernel_version", "7.0"),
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
        self.assertEqual(odhcpd["source_date"], "2026-06-28")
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

    def test_only_the_reviewed_pairs_may_duplicate_unused_packages(self):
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
                        if set(sources) == {a, b} and len(sources) == 2:
                            self.assertEqual(self.policy.parse_packageinfo(path), {name: {}})
                        else:
                            with self.assertRaisesRegex(ValueError, "duplicate package metadata"):
                                self.policy.parse_packageinfo(path)
                with self.subTest(name=name, malformed_second_record=True):
                    path.write_bytes((stanza(name, a) + stanza(name, b, "Depends: +libc\nDepends: +test\n")).encode("ascii"))
                    with self.assertRaisesRegex(ValueError, "duplicate Depends field"):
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
            for name, sources in self.policy.DUPLICATE_PACKAGE_SOURCES.items():
                key = "CONFIG_PACKAGE_" + name
                metadata.write_bytes("".join(
                    f"Source-Makefile: {source}\nPackage: {name}\n@@\n"
                    for source in sorted(sources)).encode("ascii"))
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
        packages[policy.MWAN_PACKAGE]["Version"] = policy.MWAN_SOURCE["version"]
        packages["ip-full"]["Provides"] = "ip"
        packages["kmod-nft-xfrm"]["Kernel-Config"] = "CONFIG_NFT_XFRM"
        for name in policy.CONNLIMIT_PACKAGES:
            packages[name] = {"Source-Makefile": "package/kernel/linux/Makefile"}
        packages["kmod-nf-conncount"]["Kernel-Config"] = "CONFIG_NETFILTER_CONNCOUNT"
        packages["kmod-nft-connlimit"]["Kernel-Config"] = "CONFIG_NFT_CONNLIMIT"
        for name, dependencies in policy.REQUIRED_RUNTIME_DEPENDENCIES.items():
            packages[name]["Depends"] = " ".join("+" + dep for dep in sorted(dependencies))
        packages[daemon].update({"Version": "2.3.11-1", "Build-Variant": "nftables", "Provides": "miniupnpd"})
        self.assertEqual(policy.audit_package_origins(config, packages), [])
        self.assertEqual(policy.audit_dependencies(config, packages)[1], [])
        return config, packages

    def test_lede_buildpackage_generated_provides(self):
        policy = self.policy
        config, packages = self.reviewed_packages()
        # Pinned include/package.mk prepends @$(1)-any before Dumpinfo/Package.
        with tempfile.TemporaryDirectory() as tmp:
            scan = Path(tmp) / '.packageinfo'
            scan.write_bytes(b'Package: ip-full\nProvides: @ip-full-any ip\n@@\n'
                             b'Package: miniupnpd-nftables\nProvides: @miniupnpd-nftables-any miniupnpd\n@@\n')
            for name, fields in policy.parse_packageinfo(scan).items():
                packages[name].update(fields)
        self.assertEqual(policy.audit_package_origins(config, packages), [])
        self.assertEqual(policy.audit_dependencies(config, packages)[1], [])
        for name, virtual in [('ip-full', 'ip'), (policy.MINIUPNPD_PACKAGE, 'miniupnpd')]:
            alias = f'@{name}-any'
            for invalid in (alias, f'@other-any {virtual}', f'{alias} {alias} {virtual}',
                            f'{alias} @{virtual}', f'{alias} {virtual} extra', f'{virtual} {virtual}'):
                with self.subTest(package=name, provides=invalid):
                    changed = {**packages, name: {**packages[name], 'Provides': invalid}}
                    self.assertTrue(any(name in err for err in policy.audit_package_origins(config, changed)))

    def test_ui_depends_on_ppp_without_selecting_it_via_pptpd(self):
        policy = self.policy
        seed = policy.parse_config(ROOT / 'config/r3g.config')
        source = (ROOT / 'package/r3g-ui/Makefile').read_text(encoding='utf-8')
        tokens = re.search(r'^\s*DEPENDS:=(.*)$', source.replace('\\\n', ' '), re.M)[1].split()
        for name in ('ppp', 'pptpd'):
            self.assertIn(name, tokens)
            self.assertNotIn('+' + name, tokens)
            self.assertIn(name, policy.REQUIRED_RUNTIME_DEPENDENCIES['r3g-ui'])
        for name in ('ppp', 'pptpd', 'ppp-mod-pppoe', 'ppp-mod-pptp', 'ppp-mod-pppol2tp', 'xl2tpd', 'r3g-ui'):
            self.assertEqual(seed['CONFIG_PACKAGE_' + name], 'y')
        config, packages = self.reviewed_packages()
        packages['r3g-ui']['Depends'] = ' '.join(tokens)
        self.assertEqual(policy.audit_dependencies(config, packages)[1], [])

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
            self.assertFalse(policy.forbidden_package(name))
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
        packages["wireguard-tools"]["Depends"] = "+!BUSYBOX_CONFIG_IP:ip +!BUSYBOX_CONFIG_FEATURE_IP_LINK:ip +kmod-wireguard"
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
        packages[p.MWAN_PACKAGE]["Version"] = "3.6.12-2"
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


class NetworkRetryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.retry = load_script("network-retry")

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

    def download_attempt_log(self):
        return (ROOT / "tests/fixtures/ci-download-52866267218.txt").read_text(encoding="utf-8")

    def test_user_download_integrity_failure_is_not_retryable_even_at_deadline(self):
        lines = self.download_attempt_log().splitlines()
        self.assertEqual(sum("Wrong hash" in line for line in lines), 2)
        self.assertEqual(sum("Hash of the downloaded file does not match" in line for line in lines), 1)
        self.assertFalse(self.retry.retryable(lines, "download", timed_out=True))
        self.assertFalse(self.retry.retryable(lines, "download", timed_out=False))
        self.assertFalse(self.retry.retryable(lines, "fetch", timed_out=True))

    def test_download_fixture_is_in_the_source_package_inventory(self):
        package = load_script("package-source")
        self.assertIn(ROOT / "tests/fixtures/ci-download-52866267218.txt", package.source_paths(ROOT))

    def test_download_deadline_still_requires_positive_transport_evidence(self):
        for lines in ([], ["curl: (22) The requested URL returned error: 404"],
                      ["make: *** [include/toplevel.mk:203: download] Terminated"],
                      ["make: *** [include/toplevel.mk:203: download] Terminated", "unclassified failure"]):
            with self.subTest(lines=lines):
                self.assertFalse(self.retry.retryable(lines, "download", timed_out=True))

    def test_prior_mirror_miss_never_hides_permanent_or_completed_target_failure(self):
        # A synthetic mirror miss has no provable recovery attribution. Keep
        # fail-closed without depending on the unrelated checksum in the CI log.
        original = ["curl: (22) The requested URL returned error: 404", "Connection timed out"]
        for error in ("Hash of the downloaded file does not match",
                      "src/prerequisite.c:5:1: error: unknown type name 'foo'",
                      "fatal: Authentication failed", "HTTP/1.1 403 Forbidden",
                      "SSL certificate problem: certificate has expired",
                      "fatal: unable to access url: The requested URL returned error: 404",
                      "No space left on device", "cannot open build input",
                      "make[3]: *** [Makefile:42: download] Error 2",
                      "make: *** [include/toplevel.mk:203: download] Error 1",
                      "curl: (22) The requested URL returned error: 404; src/a.c: error: failed"):
            for lines in ([error, *original], [*original, error]):
                with self.subTest(error=error, first=lines[0] == error):
                    self.assertFalse(self.retry.retryable(lines, "download", timed_out=True))

    def test_user_download_timeout_preserves_exit_and_reports_checksum_without_retry(self):
        calls, delays = [], []
        sequence = [(124, True, self.download_attempt_log()), (0, False, "must not run")]

        def runner(command, log, timeout):
            rc, timed_out, text = sequence[len(calls)]
            calls.append((tuple(command), timeout))
            log.write_text(text, encoding="utf-8")
            return rc, timed_out

        command = ["make", "-C", "fixture", "-j2", "download", "V=s"]
        diagnostic = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(diagnostic):
            rc = self.retry.run_retry(command, "download", timeout=1200, runner=runner, sleeper=delays.append)
        self.assertEqual(rc, 124)
        self.assertEqual(calls, [(tuple(command), 1200)])
        self.assertEqual(delays, [])
        self.assertIn("Source checksum failure", diagnostic.getvalue())
        self.assertIn("fortify-headers-1.1.tar.xz: Wrong hash", diagnostic.getvalue())
        self.assertIn("exit 124", diagnostic.getvalue())
        self.assertIn("timed_out=true", diagnostic.getvalue())
        self.assertIn("deadline_seconds=1200", diagnostic.getvalue())
        self.assertIn("NOT retrying", diagnostic.getvalue())

    def exercise(self, sequence, attempts=0, sleeper=None, timed_out=False, diagnostic=None, timeout=300):
        invocations, delays = [], []

        def runner(command, log, timeout):
            rc, text = sequence[len(invocations)]
            invocations.append(tuple(command))
            log.write_text(text, encoding="utf-8")
            return rc, timed_out

        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(diagnostic or io.StringIO()):
            rc = self.retry.run_retry(["read-only-fixture"], "download", attempts=attempts,
                                      timeout=timeout, runner=runner, sleeper=sleeper or delays.append)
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

    def test_upstream_zero_exit_cannot_hide_a_terminal_make_download_failure(self):
        text = ("make[2]: *** [Makefile:42: fixture.tar.xz] Error 65\n"
                "ERROR: fixture failed to build.\n"
                "make[1]: *** [Makefile:99: download] Error 1\n")
        rc, calls, delays = self.exercise([(0, text), (0, "must not run")])
        self.assertNotEqual(rc, 0)
        self.assertEqual((len(calls), delays), (1, []))

    def test_successful_download_probe_noise_is_not_reclassified_as_failure(self):
        rc, calls, delays = self.exercise([(0, "/bin/sh: fixture-gcc: command not found\n"
                                             "fixture download complete")])
        self.assertEqual((rc, len(calls), delays), (0, 1, []))

    def test_each_ci_integrity_event_wins_over_success_and_parallel_timeout(self):
        errors = [line for line in self.download_attempt_log().splitlines()
                  if "Wrong hash" in line or "Hash of the downloaded file does not match" in line]
        self.assertEqual(len(errors), 3)
        for error in errors:
            for code, timed_out, expected in ((0, False, 1), (2, False, 2), (124, True, 124)):
                with self.subTest(error=error, code=code):
                    diagnostic = io.StringIO()
                    # No 404 or other permanent error may accidentally make this
                    # pass. A far-away final timeout also tests whole-log scanning.
                    text = error + "\n" + "fixture progress\n" * 10000 + "Connection timed out\nlater mirror success"
                    rc, calls, delays = self.exercise([(code, text), (0, "must not run")],
                                                      timed_out=timed_out, diagnostic=diagnostic, timeout=1200)
                    self.assertEqual((rc, len(calls), delays), (expected, 1, []))
                    self.assertIn("Source checksum failure", diagnostic.getvalue())
                    self.assertIn(error, diagnostic.getvalue())
                    self.assertIn(f"exit {code}", diagnostic.getvalue())
                    self.assertIn(f"timed_out={str(timed_out).lower()}", diagnostic.getvalue())
                    self.assertIn("deadline_seconds=1200", diagnostic.getvalue())

    def test_werror_and_make_parse_errors_are_not_hidden_by_parallel_timeout(self):
        for error in ("cc1: all warnings being treated as errors", "Makefile:42: *** missing separator. Stop."):
            for text in (error + "\nConnection timed out", "Connection timed out\n" + error):
                with self.subTest(text=text):
                    self.assertFalse(self.retry.retryable(text.splitlines(), "download", timed_out=True))
                    rc, calls, delays = self.exercise([(124, text), (0, "must not run")], timed_out=True)
                    self.assertEqual((rc, len(calls), delays), (124, 1, []))

    def test_unclassified_download_deadline_reports_its_own_attempt_limit(self):
        diagnostic = io.StringIO()
        rc, calls, delays = self.exercise([(124, ""), (0, "must not run")], timed_out=True,
                                          diagnostic=diagnostic, timeout=1200)
        self.assertEqual((rc, len(calls), delays), (124, 1, []))
        self.assertIn("exit 124", diagnostic.getvalue())
        self.assertIn("timed_out=true", diagnostic.getvalue())
        self.assertIn("deadline_seconds=1200", diagnostic.getvalue())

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
                                             (["download", "fixture", "2"], "download", 1200)):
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
                        self.assertNotIn("-s", command)
                    else:
                        self.assertEqual(command, ["make", "-s", "-C", "fixture", "-j2", "download", "V=s"])

    def test_cli_silent_download_keeps_jobs_attempts_deadline_and_cancellation(self):
        # V=s is not make's -s: recipe echoes can contain an unexecuted hash error.
        for jobs in range(1, 5):
            for signum in (None, self.retry.signal.SIGINT, self.retry.signal.SIGTERM):
                with self.subTest(jobs=jobs, signum=signum), \
                        mock.patch.object(self.retry.signal, "signal") as signals, \
                        mock.patch.object(sys, "argv", ["retry", "--attempts", "6",
                                                      "download", "fixture", str(jobs)]), \
                        mock.patch.object(self.retry, "run_retry") as run, \
                        contextlib.redirect_stderr(io.StringIO()):
                    def attempt(*_args):
                        if signum is not None:
                            handlers = dict(call.args for call in signals.call_args_list)
                            handlers[signum](signum, None)
                        return 7

                    run.side_effect = attempt
                    self.assertEqual(self.retry.main(), 7 if signum is None else 128 + signum)
                    run.assert_called_once_with(
                        ["make", "-s", "-C", "fixture", "-j" + str(jobs), "download", "V=s"],
                        "download", 6, 1200, None)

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
        status[daemon] = {"Version": "2.3.11-1", "Provides": "miniupnpd",
                          "Depends": ", ".join(sorted(dependencies.values()))}
        for name, deps in policy.CONNLIMIT_DEPS.items():
            status[name]["Depends"] = ", ".join(sorted(deps | {"kernel"}))
        for name, version in policy.VPN_PACKAGE_VERSIONS.items():
            status[name]["Version"] = version
        status[policy.MWAN_PACKAGE]["Version"] = policy.MWAN_SOURCE["version"]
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
    def test_firewall4_provenance_requires_both_patches_after_the_pinned_series(self):
        artifacts = self.artifacts
        build = self.root / "build"
        directory = build / artifacts.FW4_PATCH_DIR
        directory.mkdir(parents=True)
        (directory / "001-pinned.patch").write_bytes(b"upstream patch fixture\n")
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

    @unittest.skipUnless(shutil.which("git"), "Git is needed for the LEDE working tree check")
    def test_connlimit_preparation_accepts_only_reviewed_unstaged_diff(self):
        artifacts = self.artifacts
        git = artifacts.git
        build = self.root / "build"
        build.mkdir()
        git(build, "init", "--quiet")
        git(build, "config", "core.autocrlf", "false")
        record = artifacts.POLICY.load_lock(ROOT / "config/sources.lock.json")["connlimit"]
        # Derive a minimal offline input from the actual patch context, then
        # exercise git apply and reuse without embedding the two full recipes.
        patch = (ROOT / record["patch"]).read_text(encoding="ascii")
        chunks = re.split(r"(?m)^--- a/([^\n]+)\n\+\+\+ b/[^\n]+\n", patch)
        self.assertEqual(set(chunks[1::2]), set(record["files"]))
        for name, diff in zip(chunks[1::2], chunks[2::2]):
            path = build / name
            path.parent.mkdir(parents=True)
            before, after = [], []
            for line in diff.splitlines():
                if line.startswith("@@"):
                    continue
                if not line.startswith("+"):
                    before.append(line[1:])
                if not line.startswith("-"):
                    after.append(line[1:])
            for state, lines in (("after", after), ("before", before)):
                path.write_bytes(("\n".join(lines) + "\n").encode())
                record["files"][name][state + "_sha256"] = artifacts.POLICY.sha256(path)
        other = build / "other"
        other.write_bytes(b"original\n")
        git(build, "add", ".")
        git(build, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Fixture")
        with mock.patch.object(artifacts.POLICY, "load_lock", return_value={"connlimit": record}):
            verify = artifacts.connlimit_provenance
            verify(build, ROOT, installed=False)
            with self.assertRaises(ValueError):
                verify(build, ROOT)
            self.assertEqual(artifacts.apply_connlimit_patch(build, ROOT), record)
            self.assertEqual(verify(build, ROOT), record)
            with self.assertRaises(ValueError):
                artifacts.apply_connlimit_patch(build, ROOT)
            for path in (other, *(build / name for name in record["files"])):
                original = path.read_bytes()
                path.write_bytes(original + b"edited\n")
                with self.assertRaises(ValueError):
                    verify(build, ROOT)
                path.write_bytes(original)
            git(build, "add", "include/netfilter.mk")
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
        for good in ("r0-02072f4", "r0-02072f475", "r0+8441-02072f475", "r8441-" + self.artifacts.POLICY.COMMIT):
            self.assertTrue(self.artifacts.revision_matches(good))
        for bad in ("garbage02072f475", "r8441-02072f475-dirty", "r0-02072f475ffff", "r0-02072f"):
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


@unittest.skipUnless(sys.platform == 'linux', 'Real Linux dir_fd/O_NOFOLLOW evidence semantics')
class FailedSourceEvidenceTests(unittest.TestCase):
    # These are isolated synthetic byte-evidence fixtures, not source archives,
    # tar/xz decodes, original MIRROR_HASH successes or firmware build results.
    ARCHIVES = {
        'yafut-2024-05-13-2b45baaf.tar.xz':
            '9cc6b4c485ce16d44b67ebf79e8bee1e07aecde112da739cf33e8714ac3842e7',
        'firewall4-2024-12-18-18fc0ead.tar.xz':
            '790c846317645e2325ca41c9e1d8bec6f1a4af2959cd33ac710de30b2b86f8cd',
    }

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='r3g-source-evidence-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.script = (ROOT / 'scripts/build.sh').read_text(encoding='utf-8')
        blocks = re.findall(r"<<'PY'\n(.*?)\nPY(?:\n|$)", self.script, re.S)
        selected = [code for code in blocks if '# R3G failed-source evidence:' in code]
        self.assertEqual(len(selected), 1)
        self.code = selected[0]

    def fixture(self, label='case'):
        build = self.root / label / 'build'
        (build / 'tmp/dl').mkdir(parents=True)
        out = self.root / label / 'diagnostics'
        out.mkdir()
        return build, out

    def populate(self, build):
        bodies = {name: b'Synthetic untrusted bytes, NOT an archive: ' + name.encode() + b'\n'
                  for name in self.ARCHIVES}
        for name, data in bodies.items():
            (build / 'tmp/dl' / name).write_bytes(data)
        return bodies

    def collect(self, build, out, rc=65, verified=0):
        namespace = {}
        diagnostic = io.StringIO()
        with mock.patch.object(sys, 'argv', ['evidence-fixture', str(build), str(out), str(rc), str(verified)]), \
                contextlib.redirect_stderr(diagnostic):
            try:
                # Execute only the actual collector heredoc against the private
                # fixture. Never invoke build.sh, make, Git, tar/xz or a router.
                exec(compile(self.code, 'build.sh:failed-source-evidence-fixture', 'exec'), namespace)
            except SystemExit as error:
                self.assertEqual(error.code, 0)
        return namespace, diagnostic.getvalue()

    def manifest(self, out):
        return json.loads((out / 'failed-source-archives/manifest.json').read_text(encoding='utf-8'))

    def test_only_exact_failed_source_bytes_are_copied_and_hashed_as_untrusted(self):
        build, out = self.fixture()
        bodies = self.populate(build)
        (build / 'tmp/dl/unapproved.tar.xz').write_bytes(b'never collect')
        (build / 'tmp/dl/private.key').write_bytes(b'private fixture; never collect')
        (build / 'dl').mkdir()
        (build / 'dl' / next(iter(self.ARCHIVES))).write_bytes(b'cache is not evidence input')
        with mock.patch.object(Path, 'rglob', side_effect=AssertionError('No recursive evidence scan')):
            self.collect(build, out)
        report = self.manifest(out)
        destination = out / 'failed-source-archives'
        self.assertEqual({path.name for path in destination.iterdir()}, {*self.ARCHIVES, 'manifest.json'})
        self.assertEqual(report['captured_bytes'], sum(map(len, bodies.values())))
        self.assertFalse(report['accepted_as_source_or_cache'])
        self.assertFalse(report['artifacts_verified'])
        self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o700)
        for entry in report['entries']:
            name, data = entry['file'], bodies[entry['file']]
            self.assertEqual(entry['source_relative_path'], 'tmp/dl/' + name)
            self.assertEqual(entry['expected_mirror_sha256'], self.ARCHIVES[name])
            self.assertEqual(entry['status'], 'captured_untrusted')
            self.assertEqual(entry['size_bytes'], len(data))
            self.assertEqual(entry['computed_sha256'], hashlib.sha256(data).hexdigest())
            self.assertFalse(entry['matches_expected_mirror_sha256'])
            self.assertEqual((destination / name).read_bytes(), data)
            self.assertEqual((build / 'tmp/dl' / name).read_bytes(), data)
            self.assertEqual(stat.S_IMODE((destination / name).stat().st_mode), 0o400)

    def test_verified_success_skips_all_source_reads_and_evidence_output(self):
        build, out = self.fixture()
        self.populate(build)
        with mock.patch.object(os, 'read', side_effect=AssertionError('Success must not read failed sources')):
            self.collect(build, out, rc=0, verified=1)
        self.assertEqual(list(out.iterdir()), [])

    def test_failed_or_unverified_status_is_recorded_without_raising_verification(self):
        for index, (rc, verified) in enumerate(((0, 0), (1, 0), (65, 0), (130, 0), (143, 0), (1, 1))):
            with self.subTest(rc=rc, verified=verified):
                build, out = self.fixture(str(index))
                self.populate(build)
                self.collect(build, out, rc, verified)
                report = self.manifest(out)
                self.assertEqual(report['build_exit_code'], rc)
                self.assertEqual(report['build_verified_flag'], bool(verified))
                self.assertFalse(report['artifacts_verified'])

    def test_missing_empty_and_oversized_sources_are_omitted_without_read_or_retry(self):
        first, second = self.ARCHIVES
        for case in ('missing', 'empty', 'oversized'):
            with self.subTest(case=case):
                build, out = self.fixture(case)
                if case != 'missing':
                    (build / 'tmp/dl' / first).write_bytes(b'' if case == 'empty' else b'x' * (2 * 1024**2 + 1))
                with mock.patch.object(os, 'read', side_effect=AssertionError('Unsafe size must not be read')):
                    self.collect(build, out)
                report = self.manifest(out)
                records = {entry['file']: entry for entry in report['entries']}
                self.assertEqual(report['captured_bytes'], 0)
                self.assertEqual(records[first]['omission_reason'],
                                 {'missing': 'missing_or_removed', 'empty': 'empty_source',
                                  'oversized': 'over_file_limit'}[case])
                self.assertEqual(records[second]['omission_reason'], 'missing_or_removed')
                for entry in records.values():
                    self.assertEqual(entry['status'], 'omitted')
                    self.assertIsNone(entry['computed_sha256'])
                    self.assertIsNone(entry['size_bytes'])
                self.assertEqual([p.name for p in (out / 'failed-source-archives').iterdir()], ['manifest.json'])

    def test_two_mib_each_four_mib_total_and_one_finite_read_per_source(self):
        build, out = self.fixture()
        for name in self.ARCHIVES:
            (build / 'tmp/dl' / name).write_bytes(b'x' * (2 * 1024**2))
        read = os.read
        with mock.patch.object(os, 'read', wraps=read) as reads:
            self.collect(build, out)
        self.assertEqual([call.args[1] for call in reads.call_args_list], [2 * 1024**2] * 2)
        report = self.manifest(out)
        self.assertEqual(report['captured_bytes'], 4 * 1024**2)
        self.assertEqual(report['per_file_limit_bytes'], 2 * 1024**2)
        self.assertEqual(report['total_limit_bytes'], 4 * 1024**2)

    def test_symlink_in_any_build_parent_is_rejected_without_following(self):
        for label, relative in (('build-link', ''), ('tmp-link', 'tmp'), ('dl-link', 'tmp/dl')):
            with self.subTest(parent=label):
                build, out = self.fixture(label)
                self.populate(build)
                path = build / relative
                moved = path.with_name(path.name + '-real')
                path.rename(moved)
                path.symlink_to(moved, target_is_directory=True)
                with mock.patch.object(os, 'read', side_effect=AssertionError('No symlink traversal')):
                    self.collect(build, out)
                self.assertTrue(all(row['omission_reason'] == 'unsafe_parent'
                                    for row in self.manifest(out)['entries']))

    def test_symlink_nonregular_and_hardlinked_leaves_are_never_read(self):
        name = next(iter(self.ARCHIVES))
        for case in ('symlink', 'directory', 'fifo', 'hardlink'):
            with self.subTest(case=case):
                build, out = self.fixture(case)
                path = build / 'tmp/dl' / name
                other = self.root / (case + '-outside')
                other.write_bytes(b'not allowed through a link')
                if case == 'symlink':
                    path.symlink_to(other)
                elif case == 'directory':
                    path.mkdir()
                elif case == 'fifo':
                    os.mkfifo(path)
                else:
                    os.link(other, path)
                with mock.patch.object(os, 'read', side_effect=AssertionError('Unsafe leaf must not be read')):
                    self.collect(build, out)
                entry = self.manifest(out)['entries'][0]
                self.assertEqual(entry['omission_reason'], 'unsafe_source')
                self.assertIsNone(entry['computed_sha256'])
                self.assertFalse((out / 'failed-source-archives' / name).exists())

    def test_unsafe_or_preexisting_output_is_not_reused_or_overwritten(self):
        for case in ('output-link', 'child-link', 'existing-child'):
            with self.subTest(case=case):
                build, out = self.fixture(case)
                self.populate(build)
                other = out.with_name('untouched-output')
                other.mkdir()
                sentinel = other / 'sentinel'
                sentinel.write_bytes(b'preserve')
                if case == 'output-link':
                    out.rmdir()
                    out.symlink_to(other, target_is_directory=True)
                elif case == 'child-link':
                    (out / 'failed-source-archives').symlink_to(other, target_is_directory=True)
                else:
                    (out / 'failed-source-archives').mkdir()
                    (out / 'failed-source-archives/sentinel').write_bytes(b'preserve')
                with mock.patch.object(os, 'read', side_effect=AssertionError('Unsafe output cannot trigger reads')):
                    _namespace, diagnostic = self.collect(build, out)
                self.assertIn('"manifest_status": "unavailable"', diagnostic)
                self.assertEqual(sentinel.read_bytes(), b'preserve')
                self.assertEqual([p.name for p in other.iterdir()], ['sentinel'])

    def test_short_read_is_omitted_not_hashed_as_a_complete_archive(self):
        build, out = self.fixture()
        name = next(iter(self.ARCHIVES))
        (build / 'tmp/dl' / name).write_bytes(b'longer than one byte')
        with mock.patch.object(os, 'read', return_value=b'x') as reads:
            self.collect(build, out)
        reads.assert_called_once()
        entry = self.manifest(out)['entries'][0]
        self.assertEqual(entry['omission_reason'], 'incomplete_read')
        self.assertIsNone(entry['computed_sha256'])
        self.assertFalse((out / 'failed-source-archives' / name).exists())

    def test_changed_truncated_or_replaced_source_is_rejected_after_single_read(self):
        name = next(iter(self.ARCHIVES))
        read = os.read
        for case in ('rewrite', 'truncate', 'replace', 'grow'):
            with self.subTest(case=case):
                build, out = self.fixture(case)
                path = build / 'tmp/dl' / name
                path.write_bytes(b'original byte snapshot')
                def changed(fd, count):
                    data = read(fd, count)
                    if case == 'replace':
                        path.rename(path.with_name('unapproved-replaced-source'))
                        path.write_bytes(data)
                    else:
                        path.write_bytes({'rewrite': b'x' * len(data), 'truncate': b'',
                                          'grow': data + b'changed'}[case])
                    return data
                with mock.patch.object(os, 'read', side_effect=changed) as reads:
                    self.collect(build, out)
                reads.assert_called_once()
                entry = self.manifest(out)['entries'][0]
                self.assertEqual(entry['omission_reason'], 'changed_source')
                self.assertIsNone(entry['computed_sha256'])
                self.assertFalse((out / 'failed-source-archives' / name).exists())

    def test_parent_swap_and_change_during_copy_never_publish_partial_evidence(self):
        name = next(iter(self.ARCHIVES))
        for case in ('parent-swap', 'change-during-write'):
            with self.subTest(case=case):
                build, out = self.fixture(case)
                path = build / 'tmp/dl' / name
                payload = b'private snapshot boundary fixture'
                path.write_bytes(payload)
                read, write = os.read, os.write
                def change_parent(fd, count):
                    data = read(fd, count)
                    path.parent.rename(path.parent.with_name('dl-old'))
                    path.parent.mkdir()
                    return data
                def change_source(fd, data):
                    result = write(fd, data)
                    if data == payload:
                        path.write_bytes(b'changed while writing copy')
                    return result
                patch = mock.patch.object(os, 'read', side_effect=change_parent) if case == 'parent-swap' else \
                    mock.patch.object(os, 'write', side_effect=change_source)
                with patch:
                    self.collect(build, out)
                report = self.manifest(out)
                self.assertEqual(report['captured_bytes'], 0)
                self.assertEqual(report['entries'][0]['omission_reason'],
                                 'changed_parent' if case == 'parent-swap' else 'changed_source')
                self.assertEqual([p.name for p in (out / 'failed-source-archives').iterdir()], ['manifest.json'])

    def test_local_copy_failure_preserves_source_and_records_omission(self):
        build, out = self.fixture()
        bodies = self.populate(build)
        first = next(iter(self.ARCHIVES))
        write = os.write
        def fail_source_write(fd, data):
            if data == bodies[first]:
                raise OSError(28, 'synthetic no-space failure')
            return write(fd, data)
        with mock.patch.object(os, 'write', side_effect=fail_source_write):
            self.collect(build, out)
        entry = self.manifest(out)['entries'][0]
        self.assertEqual(entry['omission_reason'], 'io_error')
        self.assertEqual(entry['error_errno'], 28)
        self.assertIsNone(entry['computed_sha256'])
        self.assertEqual((build / 'tmp/dl' / first).read_bytes(), bodies[first])
        self.assertFalse((out / 'failed-source-archives' / first).exists())
        self.assertFalse(any(p.name.endswith('.partial') for p in (out / 'failed-source-archives').iterdir()))

    def test_unknown_tar_xz_fields_stay_null_and_publish_refuses_other_names_or_size(self):
        build, out = self.fixture()
        namespace, _diagnostic = self.collect(build, out)
        report = self.manifest(out)
        for key in ('source_commit_ct', 'uncompressed_tar_sha256', 'tar_version', 'xz_version', 'encoder_flags'):
            self.assertIsNone(report[key])
        with mock.patch.object(os, 'open', side_effect=AssertionError('Reject before opening output')):
            with self.assertRaisesRegex(namespace['EvidenceError'], 'not_allowlisted'):
                namespace['publish'](-1, '../private.key', b'x', lambda: None)
            with self.assertRaisesRegex(namespace['EvidenceError'], 'over_file_limit'):
                namespace['publish'](-1, next(iter(self.ARCHIVES)), b'x' * (2 * 1024**2 + 1), lambda: None)
        # The remaining-total guard must reject before reading even if a future
        # caller has already consumed its budget. Existing allowlist is not extended.
        name = next(iter(self.ARCHIVES))
        (build / 'tmp/dl' / name).write_bytes(b'over remaining budget')
        entry = dict(report['entries'][0])
        with mock.patch.object(os, 'read', side_effect=AssertionError('Do not read over total budget')):
            namespace['capture'](entry, -1, [], 1)
        self.assertEqual(entry['omission_reason'], 'over_total_limit')
        self.assertIsNone(entry['computed_sha256'])

    @unittest.skipUnless(shutil.which('bash') and shutil.which('python3'), 'Bash/Python for private EXIT fixture')
    def test_actual_exit_collector_preserves_original_status_and_verified_gate_on_diagnostic_failure(self):
        start = self.script.index('collect_diagnostics() {\n')
        end = self.script.index('\ntrap collect_diagnostics EXIT', start)
        collector = self.script[start:end]
        for index, (rc, verified, fail_python) in enumerate(
                ((0, 1, False), (0, 0, False), (65, 0, False), (130, 0, False),
                 (143, 0, False), (1, 1, False), (65, 0, True), (0, 1, True))):
            with self.subTest(rc=rc, verified=verified, fail_python=fail_python):
                build, out = self.fixture(str(index))
                self.populate(build)
                project = self.root / str(index) / 'project'
                project.mkdir()
                output = self.root / str(index) / 'github-output'
                source = 'set -Eeuo pipefail\n' + collector + '\n'
                if fail_python:
                    source += 'python3() { return 79; }\n'
                source += '''PROJECT_ROOT=$1
BUILD_DIR=$2
DIAGNOSTICS=$3
VERIFIED=$4
GITHUB_OUTPUT=$5
STARTED=synthetic-fixture
trap collect_diagnostics EXIT
exit "$6"
'''
                run = subprocess.run(['bash', '-c', source, 'fixture', str(project), str(build), str(out),
                                      str(verified), str(output), str(rc)], capture_output=True, text=True, timeout=10)
                self.assertEqual(run.returncode, rc, run.stderr)
                self.assertEqual(output.read_text().strip(),
                                 'verified=true' if rc == 0 and verified == 1 else 'verified=false')
                if not fail_python:
                    result = json.loads((out / 'build-result.json').read_text())
                    self.assertEqual(result['exit_code'], rc)
                    self.assertEqual(result['artifacts_verified'], rc == 0 and verified == 1)
                if rc == 0 and verified == 1:
                    self.assertFalse((out / 'failed-source-archives').exists())
                if fail_python and not verified:
                    self.assertIn('preserving original build result', run.stderr)


class BuildScriptContractTests(unittest.TestCase):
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
            for name in ("verify-config.py", "verify-artifacts.py", "download-fixes.py"):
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

    @unittest.skipUnless(shutil.which("bash") and shutil.which("awk"), "Bash and awk required")
    def test_defconfig_rejects_cycle_even_when_make_writes_config_and_exits_zero(self):
        source = (ROOT / "scripts/prepare.sh").read_text(encoding="utf-8")
        self.assertEqual(source.count("\n    checked_defconfig\n"), 2)
        function = re.search(r"^checked_defconfig\(\) \{.*?^\}", source, re.M | re.S)[0]
        script = "set -euo pipefail\ntimeout() { cat >&2; return \"$result\"; }\n" + function + "\nresult=$1\nchecked_defconfig"
        ok = "# configuration written to .config\n"
        cycle = "tmp/.config-package.in:2179:error: recursive dependency detected!\n"
        for output, status, expected in [(ok, 0, 0), (cycle + ok, 0, 1), (ok, 2, 2)]:
            with self.subTest(output=output, status=status):
                run = subprocess.run(["bash", "-c", script, "fixture", str(status)], input=output,
                                     capture_output=True, text=True, timeout=10)
                self.assertEqual(run.returncode, expected, run.stderr)
                self.assertEqual(run.stdout, output)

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
        self.assertRegex(workflow, r"(?m)^    timeout-minutes: 275$")
        self.assertRegex(workflow, r"(?m)^        timeout-minutes: 242$")
        self.assertRegex(host_workflow, r"(?m)^    timeout-minutes: 20$")
        self.assertNotIn("compile-serial.log", build)
        self.assertEqual(build.count('make -C "$BUILD_DIR"'), 1, "Compilation must not have an automatic retry")


if __name__ == "__main__":
    unittest.main()
