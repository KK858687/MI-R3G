#!/usr/bin/env python3
"""Normalize and audit the pinned custom OpenWrt Kconfig without third-party modules.

--initialize disables *all* discovered package defaults before importing the
seed. --prune is a second pass after defconfig, not a substitute for defconfig.
The default mode never edits the configuration. Dependency auditing uses OpenWrt's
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
COMMIT = "9b2171e9c4934faed2e074f9075c26686b55b505"
UPSTREAM = {
    "url": "https://github.com/openwrt/openwrt.git", "commit": COMMIT,
    "release_tag": "v25.12.7", "tag_object": "518da4126f057300c676aa27d5f722af57475eab",
    "kernel_version": "6.12.122",
}
FEED_COMMIT = "96f770111db45309b676bfb672a780ec95ef7091"
ODHCPD_COMMIT = "f2d9ebda9e0c3c4d6c725157ea8f09587103a7c5"
ODHCPD_RECIPE_SHA256 = "7a12a0e5f62d2109624d96232e2467a58023fd669518cb2960bd74ef0d64d215"
ODHCPD_MIRROR_HASH = "b4a6f6754ac36696f3488781c061db1832385186cc60e54a0ee07d817a2cae23"
ODHCPD_SOURCE_DATE = "2026-12-14"
NETWORK = {"model": "dsa", "lan_devices": ["lan1", "lan2"], "wan_device": "wan"}
DSA_KERNEL_FLAGS = ("CONFIG_NET_DSA", "CONFIG_NET_DSA_MT7530",
                    "CONFIG_NET_DSA_MT7530_MDIO", "CONFIG_NET_DSA_TAG_MTK")
MINIUPNPD_PACKAGE = "miniupnpd-nftables"
MINIUPNPD_VERSION = "2.3.11-r1"
MINIUPNPD_FEED_DIR = "feeds/packages/net/miniupnpd-nftables"
MINIUPNPD_RECIPE_SHA256 = "6a14560845929e263a95f0495c665931ece46ce0e2862763bcc368e30cad6511"
MINIUPNPD_SOURCE_SHA256 = "91994b127da735b2c97f19992e34420648c0e8c4ace8a4bcb0596e7685c48678"
# Canonical definitions seen by the pinned OpenWrt scanner after feeds install.
MINIUPNPD_PACKAGE_ORIGINS = {
    MINIUPNPD_PACKAGE: ("packages", "package/feeds/packages/miniupnpd-nftables/Makefile"),
    "flock": ("base", "package/utils/util-linux/Makefile"),
    "libcap-ng": ("packages", "package/feeds/packages/libcap-ng/Makefile"),
    "libmnl": ("base", "package/libs/libmnl/Makefile"),
    "libnftnl": ("base", "package/libs/libnftnl/Makefile"),
    "libuuid": ("base", "package/utils/util-linux/Makefile"),
}
MINIUPNPD_DEPS = frozenset(MINIUPNPD_PACKAGE_ORIGINS) - {MINIUPNPD_PACKAGE}
STATIC_PD_REASON = (
    "No verified path prevents reserved-prefix collisions or skips reserved subnet slots "
    "in dynamic IA_PD allocation."
)
# These mappings are already in the official tree. Never apply the historical
# LEDE patch to them; both files must remain byte-identical to this commit.
CONNLIMIT_FILES = {
    "include/netfilter.mk": {
        "sha256": "d5f65fb518b7db5aa2260eb48bd2a8a13834660c1fbe901278540b509f046497",
    },
    "package/kernel/linux/modules/netfilter.mk": {
        "sha256": "48715a10f3fb3945a1bc9262f0b4297240669719ee19bb651df268d821988700",
    },
}
CONNLIMIT_MODULES = {
    "kmod-nf-conncount": {"kconfig": "CONFIG_NETFILTER_CONNCOUNT", "file": "nf_conncount.ko"},
    "kmod-nft-connlimit": {"kconfig": "CONFIG_NFT_CONNLIMIT", "file": "nft_connlimit.ko"},
}
CONNLIMIT_DEPS = {
    "kmod-nf-conncount": {"kmod-nf-conntrack"},
    "kmod-nft-connlimit": {"kmod-nft-core", "kmod-nf-conncount"},
}
CONNLIMIT_PACKAGES = set(CONNLIMIT_MODULES).union(*CONNLIMIT_DEPS.values())
KERNEL_RECIPE = "package/kernel/linux/Makefile"
MWAN_PACKAGE = "r3g-mwan3"
MWAN_SOURCE = {
    "package": MWAN_PACKAGE, "recipe": "package/r3g-mwan3/Makefile", "version": "3.6.12-1",
    "url": "https://github.com/dl12345/mwan3",
    "commit": "cdd4fc56f4de9ccf56d40d6dc04a5b6a4e5a0ae6",
    "source_sha256": "e0367e077ae3160974d48131b0e5a2586fcf1ed8c5135b314c01972e52d61a96",
}
MWAN_ARCHIVE = "mwan3-" + MWAN_SOURCE["commit"] + ".tar.gz"
MWAN_PACKAGE_VERSION = "3.6.12-r1"
MWAN_UCODE = {"ucode-mod-" + name for name in "rtnl uloop uci ubus fs socket log".split()}
MWAN_DEPS = set("""
ip-full libnetfilter-conntrack libmnl libnfnetlink kmod-nft-core kmod-nft-fib kmod-nft-nat
nftables-json flock jshn jsonfilter netifd procd ubus uci ucode
""".split()) | MWAN_UCODE
MWAN_RECIPES = {
    MWAN_PACKAGE: MWAN_SOURCE["recipe"],
    **dict.fromkeys(MWAN_UCODE | {"ucode", "libucode"}, "package/utils/ucode/Makefile"),
    **dict.fromkeys({"jshn", "libblobmsg-json"}, "package/libs/libubox/Makefile"),
    **dict.fromkeys({"kmod-nft-fib", "kmod-nft-nat", "kmod-nf-conntrack-netlink"}, KERNEL_RECIPE),
    "libnetfilter-conntrack": "package/libs/libnetfilter-conntrack/Makefile",
    "libnfnetlink": "package/libs/libnfnetlink/Makefile",
    "libbpf": "package/libs/libbpf/Makefile",
    "flock": "package/utils/util-linux/Makefile",
    "nftables-json": "package/network/utils/nftables/Makefile",
}
MWAN_PACKAGES = MWAN_DEPS | MWAN_RECIPES.keys() | {"libnl-tiny"}
MWAN_RUNTIME_DEPS = {
    MWAN_PACKAGE: MWAN_DEPS,
    "ip-full": {"libnl-tiny", "libbpf"},
    "libnetfilter-conntrack": {"libnfnetlink", "kmod-nf-conntrack-netlink", "libmnl"},
    "jshn": {"libjson-c", "libubox", "libblobmsg-json"},
    "ucode": {"libucode"},
    **{name: {"ucode"} for name in MWAN_UCODE},
    "ucode-mod-rtnl": {"ucode", "libnl-tiny", "libubox"},
    "ucode-mod-ubus": {"ucode", "libubus", "libblobmsg-json"},
    "ucode-mod-uci": {"ucode", "libuci"},
    "ucode-mod-uloop": {"ucode", "libubox"},
    "ucode-mod-log": {"ucode", "libubox"},
}
VPN_VERSIONS = {"ppp": "2.5.2-5", "iproute2": "6.18.0-2", "frp": "0.70.1-2",
                "pptpd": "1.5.0-4", "xl2tpd": "1.3.18-1", "strongswan": "6.0.7-9",
                "wireguard-tools": "1.0.20260223-1", "coreutils": "9.3-1"}
VPN_RECIPE_SHA256 = {
    "package/network/services/ppp/Makefile": "47adcb31c210d0af80484e8fb53e29ce35d2ff1de75077a153d22c45a35504cd",
    "package/network/utils/iproute2/Makefile": "15249b0f9e14584c7961b7ca8104285f87969789df53f1697f874d9b22844f6f",
    "package/network/utils/wireguard-tools/Makefile": "37e49c8adfe08cb0dccee73c8872decaeb0fe7b9338cdb96d434784466890da3",
    "package/kernel/linux/modules/netsupport.mk": "aefad35856c76bd021589fe6d909c1ab4dbe7ad40c370d4202e3041338abe5cb",
    "package/kernel/linux/modules/crypto.mk": "be3a744d1acc14b3ee0eb0f6202744e667604eff4351207a830b0c8d2fab54d0",
    "feeds/packages/utils/coreutils/Makefile": "28f3d4f09ed80173619fa4ddbc1446482744237c65bee178df70e57b5dc39d33",
    "feeds/packages/net/frp/Makefile": "f38dff3008fd0993d9aa6a108ea2036e14b78b1c98a034b39a0818204ee3499b",
    "feeds/packages/net/pptpd/Makefile": "fa001e7e47b228d4b904a669d473ba37b7b1a391b3ef9a8117694b6817d1019c",
    "feeds/packages/net/xl2tpd/Makefile": "d3f7c7caf2b33d38656993e3a9b7faa55b3f6dfabc1921b06a09fea2c4049fb3",
    "feeds/packages/net/strongswan/Makefile": "0f9310440832f2c745d72c5f70ffe7be58ff769a522c51aace955a85f4ba6711",
}
VPN_STOCK_INIT = ("frpc", "frps", "pptpd", "swanctl", "xl2tpd")
VPN_FEED_DIRS = ("net/frp", "net/pptpd", "net/strongswan", "net/xl2tpd", "utils/coreutils")
VPN_RECIPES = {
    "package/network/services/ppp/Makefile", "package/network/utils/iproute2/Makefile",
    "package/network/utils/wireguard-tools/Makefile",
    "package/kernel/linux/modules/netsupport.mk", "package/kernel/linux/modules/crypto.mk",
    *(f"feeds/packages/{name}/Makefile" for name in VPN_FEED_DIRS),
}
STRONGSWAN_PLUGINS = set("""
vici kernel-netlink socket-default openssl random kdf
""".split())
STRONGSWAN_PACKAGES = {"strongswan", "strongswan-charon", "strongswan-swanctl"} | {
    "strongswan-mod-" + name for name in STRONGSWAN_PLUGINS}
VPN_FEED_PACKAGES = STRONGSWAN_PACKAGES | {"frpc", "frps", "pptpd", "xl2tpd"}
VPN_PPP_PACKAGES = {"ppp", "ppp-mod-pptp", "ppp-mod-pppol2tp"}
WIREGUARD_PACKAGES = {"wireguard-tools", "kmod-wireguard"}
WIREGUARD_DEPS = {"kmod-crypto-lib-chacha20poly1305", "kmod-crypto-lib-curve25519", "kmod-udptunnel4", "kmod-udptunnel6"}
VPN_UI_DEPS = VPN_FEED_PACKAGES | VPN_PPP_PACKAGES | {
    "jsonfilter", "resolveip", "ip-full", "coreutils-stat", "kmod-crypto-gcm", "kmod-crypto-seqiv", "kmod-nft-xfrm"}
VPN_KMODS = set("""
kmod-ppp kmod-pppox kmod-mppe kmod-gre kmod-pptp kmod-l2tp kmod-pppol2tp
kmod-ipsec kmod-ipsec4 kmod-ipsec6 kmod-crypto-gcm kmod-crypto-seqiv kmod-nft-xfrm
""".split())
VPN_PACKAGES = VPN_UI_DEPS | VPN_KMODS | {"libpthread", "coreutils", "coreutils-stat"}
VPN_PACKAGE_SOURCES = {
    **dict.fromkeys(VPN_PPP_PACKAGES, "ppp"), **dict.fromkeys(STRONGSWAN_PACKAGES, "strongswan"),
    "ip-full": "iproute2", "frpc": "frp", "frps": "frp", "pptpd": "pptpd", "xl2tpd": "xl2tpd",
    "coreutils": "coreutils", "coreutils-stat": "coreutils",
}
VPN_PACKAGE_VERSIONS = {name: "-r".join(VPN_VERSIONS[source].rsplit("-", 1))
                        for name, source in VPN_PACKAGE_SOURCES.items()}
VPN_PACKAGE_RECIPES = {
    **{name: f"package/feeds/packages/{VPN_PACKAGE_SOURCES[name]}/Makefile"
       for name in VPN_FEED_PACKAGES | {"coreutils", "coreutils-stat"}},
    **dict.fromkeys(VPN_PPP_PACKAGES, "package/network/services/ppp/Makefile"),
    **dict.fromkeys(VPN_KMODS, KERNEL_RECIPE),
    "jsonfilter": "package/utils/jsonfilter/Makefile",
    "ip-full": "package/network/utils/iproute2/Makefile",
    "resolveip": "package/network/utils/resolveip/Makefile",
}
VPN_DEPS = {
    "coreutils-stat": {"coreutils"},
    "ppp": {"kmod-ppp"},
    "ppp-mod-pptp": {"kmod-pptp", "kmod-mppe", "resolveip"},
    "ppp-mod-pppol2tp": {"kmod-pppol2tp"},
    "pptpd": {"kmod-ppp", "kmod-gre", "kmod-mppe", "ppp"},
    "xl2tpd": {"ppp-mod-pppol2tp", "resolveip"},
    "kmod-pppox": {"kmod-ppp"}, "kmod-mppe": {"kmod-ppp"},
    "kmod-pptp": {"kmod-ppp", "kmod-pppox", "kmod-gre"},
    "kmod-pppol2tp": {"kmod-ppp", "kmod-pppox", "kmod-l2tp"},
    "kmod-nft-xfrm": {"kmod-nft-core"},
    "strongswan": {"libpthread", "ip", "kmod-ipsec", "kmod-ipsec4", "kmod-ipsec6"},
    **{name: {"strongswan"} for name in STRONGSWAN_PACKAGES - {"strongswan"}},
    "strongswan-swanctl": {"strongswan", "strongswan-mod-vici"},
    "strongswan-mod-openssl": {"strongswan", "libopenssl"},
}
USER_PACKAGES = set("""
base-files busybox dropbear uci netifd opkg fstools mtd libc libgcc dnsmasq
smartdns firewall4 odhcpd-ipv6only odhcp6c ppp ppp-mod-pppoe kmod-ipt-offload
ddns-scripts ddns-scripts-services ddns-scripts-cloudflare ddns-scripts-dnspod
curl libcurl
""".split())
USER_PACKAGES.add(MINIUPNPD_PACKAGE)
PLATFORM_PACKAGES = set("""
procd ubus ubusd libubus libubox libuci libjson-c logd jsonfilter
fwtool ubi-utils uboot-envtools kmod-mt7603
kmod-mt76x2 kmod-mt76-core kmod-mac80211 kmod-cfg80211 iw wireless-regdb
hostapd-common wpad-openssl kmod-usb3 kmod-usb-ledtrig-usbport
kmod-leds-gpio kmod-gpio-button-hotplug kmod-nft-offload nftables-json
r3g-ui uhttpd libustream-openssl libopenssl openssl-util ca-bundle
uclient-fetch urandom-seed urngd
""".split())
# The pinned package/kernel/linux/Makefile builds this virtual OPKG package
# unconditionally and omits it from DUMP=1. It has no package Kconfig symbol.
IMPLICIT_PACKAGES = {"kernel"}
REQUIRED_CONFIG_PACKAGES = USER_PACKAGES | PLATFORM_PACKAGES | CONNLIMIT_PACKAGES | VPN_PACKAGES | MWAN_PACKAGES
REQUIRED_PACKAGES = REQUIRED_CONFIG_PACKAGES | IMPLICIT_PACKAGES
# No duplicate-source exceptions from the old LEDE tree carry into this
# baseline. Unknown duplicate metadata must stop the scan, even if unselected.
DUPLICATE_PACKAGE_SOURCES = {}
DISABLED_FOREIGN_PACKAGES = {
    "ath11k-firmware-ipq5018", "ath11k-firmware-ipq8074", "ath11k-firmware-qcn9074",
    "kmod-dsa-rtl837x", "swconfig", "kmod-mt753x-switch", "shellsync",
}
PACKAGE_NAME = re.compile(r"[A-Za-z0-9_+.-]+")
FEED_PACKAGES = {
    "smartdns", "ddns-scripts", "ddns-scripts-services",
    "ddns-scripts-cloudflare", "ddns-scripts-dnspod", "curl", "libcurl",
    MINIUPNPD_PACKAGE, "libcap-ng", *VPN_FEED_PACKAGES, "coreutils", "coreutils-stat",
}
ALLOWED_PINNED_DDNS_PACKAGES = {
    "ddns-scripts", "ddns-scripts-services",
    "ddns-scripts-cloudflare", "ddns-scripts-dnspod",
}
# Exact declarations reviewed in the fixed OpenWrt tree, retained packages feed's
# DDNS, curl, VPN and miniupnpd-nftables recipes, and this project's CGI/init package.
# Generated metadata must include these edges, not merely select both packages.
REQUIRED_RUNTIME_DEPENDENCIES = {
    "r3g-ui": set("""
        uhttpd libustream-openssl openssl-util libuci libjson-c ubus uci
        netifd dnsmasq firewall4 odhcpd-ipv6only procd ddns-scripts
        ddns-scripts-services ddns-scripts-cloudflare ddns-scripts-dnspod
        smartdns curl ca-bundle
    """.split()) | {MINIUPNPD_PACKAGE, MWAN_PACKAGE} | VPN_UI_DEPS,
    "ddns-scripts": {"ddns-scripts-services"},
    "ddns-scripts-cloudflare": {"ddns-scripts", "curl"},
    "ddns-scripts-dnspod": {"ddns-scripts", "curl"},
    "curl": {"libcurl"},
    "libcurl": {"libopenssl", "ca-bundle"},
    MINIUPNPD_PACKAGE: MINIUPNPD_DEPS,
    **CONNLIMIT_DEPS,
    **VPN_DEPS,
    **MWAN_RUNTIME_DEPS,
}
# These remain runtime prerequisites and explicit seed selections. Selecting
# ppp/pptpd closes the reduced PPP cycle; selecting miniupnpd-nftables closes
# Build206's remaining cycle through imported kmod-ppp and the NSS/iptables graph.
# Selecting strongswan closes Build212's alternate return through updown.
# Build218's supplied generated metadata adds ten reviewed return roots through
# NSS/KTLS/OpenSSL (including DDNS siblings and conditional swanctl). Keep the
# exact set ordinary, all 45 non-WG seed requests and runtime dependencies mandatory.
# These reviewed directions do not establish complete native graph acceptance.
UI_ORDINARY_DEPENDENCIES = frozenset({
    "ppp", "pptpd", "miniupnpd-nftables", "strongswan",
    "curl", "ddns-scripts", "ddns-scripts-cloudflare", "ddns-scripts-dnspod",
    "firewall4", "libustream-openssl", "openssl-util", "smartdns",
    "strongswan-mod-openssl", "strongswan-swanctl",
})
# Pinned include/package.mk prepends this exact self marker before dumping the
# recipe's Provides. This is scanner metadata, not installed OPKG status syntax.
GENERATED_PROVIDES = {
    "ip-full": ("@ip-full-any", "ip"),
    MINIUPNPD_PACKAGE: ("@miniupnpd-nftables-any", "miniupnpd"),
}
REQUIRED_FLAGS = {
    "CONFIG_TARGET_ramips": "y",
    "CONFIG_TARGET_ramips_mt7621": "y",
    "CONFIG_TARGET_ramips_mt7621_DEVICE_" + PROFILE: "y",
    # Hidden DEFAULT_* symbols are upstream defaults, not user overrides.
    # CUSTOM makes the package consume these configurable CONFIG_* symbols.
    "CONFIG_BUSYBOX_CUSTOM": "y",
    "CONFIG_BUSYBOX_CONFIG_NTPD": "y",
    "CONFIG_BUSYBOX_CONFIG_FEATURE_NTPD_SERVER": "y",
    **dict.fromkeys(("CONFIG_BUSYBOX_CONFIG_" + applet for applet in (
        "FLOCK", "CROND", "CRONTAB", "NSLOOKUP", "FEATURE_NSLOOKUP_BIG",
        "IP", "FEATURE_IP_ROUTE", "TIMEOUT", "SHA256SUM", "SETSID", "MKTEMP", "HEXDUMP",
        "PING", "PING6", "FEATURE_FANCY_PING", "INSTALL_APPLET_SYMLINKS",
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
CONFIG_STRONGSWAN_INCLUDE_INSECURE
CONFIG_LIBCURL_MBEDTLS CONFIG_LIBCURL_WOLFSSL CONFIG_LIBCURL_GNUTLS CONFIG_LIBCURL_NOSSL
""".split())
# Broad denied families. Exact exceptions belong only to
# forbidden_package(), shared by config normalization and artifact checks.
FORBIDDEN = re.compile(
    r"^(luci|rpcd|apk|libapk|default-settings|ddns|miniupnp|upnpd|ntpd|ntpclient|ttyd|"
    r"adblock|adguard|simple-adblock|https-dns-proxy|"
    r"turboacc|nlbwmon|arpbind|vlmcsd|vsftpd|"
    r"openvpn|wireguard|kmod-wireguard|tailscale|zerotier|"
    r"mwan3|iptables|ip6tables|xtables|libxtables|libip4tc|libip6tc|libiptc|libiptext|"
    r"shadowsocks|ssr-plus|v2ray|xray|sing-box|trojan|passwall|"
    r"px5g|libustream-mbedtls|libustream-wolfssl|libmbedtls|libwolfssl|"
    r"uhttpd-mod-|smartdns-ui|dnsmasq-full|dnsmasq-dhcpv6|firewall3|kmod-mediatek-hnat)"
)
ASSIGN = re.compile(r"^(CONFIG_[A-Za-z0-9_+.-]+)=(.*)$")
UNSET = re.compile(r"^# (CONFIG_[A-Za-z0-9_+.-]+) is not set$")


def forbidden_package(name):
    """Shared package family allowlist and blocked-package policy."""
    if name.startswith("strongswan-"):
        return name not in STRONGSWAN_PACKAGES
    if name in {"ip-tiny", "ppp-multilink", "node", "node-npm", "python3", "golang"}:
        return True
    return name in DISABLED_FOREIGN_PACKAGES or name == "firewall" or (
        name not in ALLOWED_PINNED_DDNS_PACKAGES and name != MINIUPNPD_PACKAGE and bool(FORBIDDEN.match(name)))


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
        raise ValueError("odhcpd source recipe differs from the exact pinned OpenWrt Makefile")
    return {
        "source_revision": ODHCPD_COMMIT,
        "recipe_sha256": ODHCPD_RECIPE_SHA256,
        "source_mirror_hash": ODHCPD_MIRROR_HASH,
    }


def verify_mwan3_recipe(root):
    """Check the local codeload recipe without evaluating Makefile code."""
    recipe = Path(root) / MWAN_SOURCE["recipe"]
    if recipe.is_symlink() or recipe.parent.is_symlink() or not recipe.is_file():
        raise ValueError("missing or symlinked r3g-mwan3 recipe")
    text = recipe.read_text(encoding="utf-8")
    version, release = MWAN_SOURCE["version"].rsplit("-", 1)
    expected = {
        "PKG_NAME": MWAN_PACKAGE, "PKG_VERSION": version, "PKG_RELEASE": release,
        "PKG_SOURCE_VERSION": MWAN_SOURCE["commit"], "PKG_HASH": MWAN_SOURCE["source_sha256"],
        "PKG_SOURCE_URL": "https://codeload.github.com/dl12345/mwan3/tar.gz",
        "PKG_SOURCE_URL_FILE": "$(PKG_SOURCE_VERSION)", "PKG_SOURCE": "mwan3-$(PKG_SOURCE_VERSION).tar.gz",
        "PKG_BUILD_DIR": "$(BUILD_DIR)/mwan3-$(PKG_SOURCE_VERSION)",
    }
    for key, value in expected.items():
        matches = re.findall(rf"^[ \t]*(?:override[ \t]+)?{key}[ \t]*([:+?]?=)(.*)$", text, re.M)
        if matches != [(":=", value)]:
            raise ValueError(f"r3g-mwan3 recipe mismatch: {key}")
    stanza = re.findall(r"^define Package/r3g-mwan3\n(.*?)^endef$", text.replace("\\\n", " "), re.M | re.S)
    deps = re.findall(r"^[ \t]*DEPENDS:=(.*)$", stanza[0], re.M) if len(stanza) == 1 else []
    if len(deps) != 1 or sorted(deps[0].split()) != sorted("+" + name for name in MWAN_DEPS):
        raise ValueError("r3g-mwan3 recipe differs from reviewed runtime dependencies")
    if re.findall(r"^[ \t]*CONFLICTS:=(.*)$", stanza[0], re.M) != ["mwan3"]:
        raise ValueError("r3g-mwan3 must conflict with stock mwan3")
    return {**MWAN_SOURCE, "recipe_sha256": sha256(recipe)}


def verify_miniupnpd_source(build):
    """Check the exact recipe from the locked packages checkout."""
    directory = Path(build)
    for part in MINIUPNPD_FEED_DIR.split("/"):
        directory /= part
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError(f"missing/symlink miniupnpd source directory: {directory}")
    recipe = directory / "Makefile"
    if recipe.is_symlink() or not recipe.is_file() or sha256(recipe) != MINIUPNPD_RECIPE_SHA256:
        raise ValueError("miniupnpd source recipe differs from the exact pinned packages Makefile")
    return {
        "package": MINIUPNPD_PACKAGE,
        "version": MINIUPNPD_VERSION,
        "recipe": MINIUPNPD_FEED_DIR + "/Makefile",
        "recipe_sha256": MINIUPNPD_RECIPE_SHA256,
        "source_sha256": MINIUPNPD_SOURCE_SHA256,
    }


def load_lock(path):
    lock = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(lock, dict):
        raise ValueError("source lock must be a JSON object")
    for name in ("device", "upstream", "tls", "release_semantics"):
        if not isinstance(lock.get(name), dict):
            raise ValueError("source lock section must be an object: " + name)
    device = {
        "profile": PROFILE, "compatible": "xiaomi,mi-router-3g", "target": "ramips/mt7621",
        "nand_bytes": 134217728, "ram_bytes": 268435456,
        "kernel_partition_bytes": 4194304, "ubi_partition_bytes": 0x7580000,
        "kernel_offset": "0x600000", "ubi_offset": "0xa00000",
    }
    if (type(lock.get("schema_version")) is not int or lock["schema_version"] != 2 or "lede" in lock or
            lock["upstream"] != UPSTREAM or
            any(lock.get("device", {}).get(key) != value for key, value in device.items())):
        raise ValueError("source lock does not describe the reviewed R3G v1 baseline")
    if (lock.get("network") != NETWORK or
            lock.get("package_manager") != {"name": "opkg", "use_apk": False} or
            lock["package_manager"]["use_apk"] is not False):
        raise ValueError("source lock must select the reviewed DSA and explicit OPKG baseline")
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
            odhcpd.get("source_date") != ODHCPD_SOURCE_DATE or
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
    if lock.get("connlimit") != {
            "feature": "nft ct count connection limit", "status": "selected",
            "implementation": "upstream", "files": CONNLIMIT_FILES, "modules": CONNLIMIT_MODULES,
            "dependencies": {name: sorted(deps) for name, deps in CONNLIMIT_DEPS.items()}}:
        raise ValueError("ct count must match the pinned upstream files and module mappings")
    vpn = lock.get("vpn")
    if (not isinstance(vpn, dict) or vpn.get("versions") != VPN_VERSIONS or
            vpn.get("stock_init_disabled") != list(VPN_STOCK_INIT) or
            vpn.get("recipes_sha256") != VPN_RECIPE_SHA256 or set(VPN_RECIPE_SHA256) != VPN_RECIPES):
        raise ValueError("VPN recipe set, versions or disabled service list differs from the reviewed baseline")
    if lock.get("mwan3") != MWAN_SOURCE:
        raise ValueError("r3g-mwan3 must use the reviewed dl12345/mwan3 archive")
    datetime.date.fromisoformat(lock["checked_at_utc"])
    return lock


def parse_packageinfo(path):
    """Read ASCII machine fields; untranslated recipe prose may contain raw bytes."""
    packages, seen, current, source = {}, {}, None, ""
    in_prose = False
    fields = {field.encode("ascii"): field for field in
              ("Depends", "Provides", "Repository", "Version", "Build-Variant", "Kernel-Config")}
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
            if source:
                current["Source-Makefile"] = source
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
            if token.startswith(("wireguard", "kmod-wireguard")):
                errors.append(f"disabled WireGuard dependency: {name} requires {token}")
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
    for name in sorted(REQUIRED_CONFIG_PACKAGES | FEED_PACKAGES):
        if name not in packages:
            errors.append(f"required package definition missing: {name}")
        elif name in FEED_PACKAGES:
            if packages[name].get("Repository") != "packages":
                errors.append(f"reviewed feed package must come from pinned packages feed: {name}")
        elif packages[name].get("Repository", "base") != "base":
            errors.append(f"reviewed base/custom package overridden by feed: {name}")
    for key, value in config.items():
        if not key.startswith("CONFIG_PACKAGE_") or value not in {"y", "m"}:
            continue
        name = key[len("CONFIG_PACKAGE_"):]
        repository = packages.get(name, {}).get("Repository")
        if value == "y" and repository is not None and repository not in {"base", "packages"}:
            errors.append(f"unapproved package repository: {name}: {repository}")
        if name != MINIUPNPD_PACKAGE and "miniupnpd" in {
                item.lstrip("@") for item in packages.get(name, {}).get("Provides", "").split()}:
            errors.append(f"unexpected miniupnpd provider selected: {name}")
        if {"mwan3", MWAN_PACKAGE} & {item.lstrip("@") for item in packages.get(name, {}).get("Provides", "").split()}:
            errors.append(f"unexpected mwan3 provider selected: {name}")
        if any(item.lstrip("@").startswith(("wireguard", "kmod-wireguard"))
               for item in packages.get(name, {}).get("Provides", "").split()):
            errors.append(f"disabled WireGuard provider selected: {name}")
    for name, (repository, recipe) in MINIUPNPD_PACKAGE_ORIGINS.items():
        if config.get("CONFIG_PACKAGE_" + name) != "y":
            errors.append(f"miniupnpd requires the concrete package {name}=y")
        fields = packages.get(name, {})
        if fields.get("Repository") != repository or fields.get("Source-Makefile") != recipe:
            errors.append(f"miniupnpd package origin mismatch: {name}: expected {repository}, {recipe}")
    # KernelPackage marks kmods nonshared: the scanner omits Repository.
    for name, recipe in VPN_PACKAGE_RECIPES.items():
        fields = packages.get(name, {})
        if fields.get("Source-Makefile") != recipe:
            errors.append(f"VPN package origin mismatch: {name}: expected {recipe}")
        if name in VPN_PACKAGE_VERSIONS and fields.get("Version") != VPN_PACKAGE_VERSIONS[name]:
            errors.append(f"VPN package version mismatch: {name}")
    if tuple(packages.get("ip-full", {}).get("Provides", "").split()) != GENERATED_PROVIDES["ip-full"]:
        errors.append("ip-full must provide ip for strongswan")
    for name, recipe in MWAN_RECIPES.items():
        if packages.get(name, {}).get("Source-Makefile") != recipe:
            errors.append(f"multi-WAN package origin mismatch: {name}: expected {recipe}")
    if packages.get(MWAN_PACKAGE, {}).get("Version") != MWAN_PACKAGE_VERSION:
        errors.append("r3g-mwan3 version mismatch")
    if packages.get("kmod-nft-xfrm", {}).get("Kernel-Config", "").split() != ["CONFIG_NFT_XFRM"]:
        errors.append("VPN Kernel-Config mismatch: kmod-nft-xfrm")
    for name in sorted(CONNLIMIT_PACKAGES):
        fields = packages.get(name, {})
        if fields.get("Source-Makefile") != KERNEL_RECIPE or fields.get("Repository", "base") != "base":
            errors.append(f"ct count package origin mismatch: {name}: expected {KERNEL_RECIPE}")
        if name in CONNLIMIT_MODULES and fields.get("Kernel-Config", "").split() != [CONNLIMIT_MODULES[name]["kconfig"]]:
            errors.append(f"ct count Kernel-Config mismatch: {name}")
    extra = packages.get("kmod-ipt-conntrack-extra")
    if extra is not None and (extra.get("Source-Makefile") != KERNEL_RECIPE or
                              "+kmod-nf-conncount" not in extra.get("Depends", "").split() or
                              "CONFIG_NETFILTER_CONNCOUNT" in extra.get("Kernel-Config", "").split()):
        errors.append("kmod-ipt-conntrack-extra must use the separate kmod-nf-conncount package")
    daemon = packages.get(MINIUPNPD_PACKAGE, {})
    for field, expected in (("Version", MINIUPNPD_VERSION), ("Build-Variant", "nftables")):
        if daemon.get(field) != expected:
            errors.append(f"{MINIUPNPD_PACKAGE} metadata {field} must be {expected}")
    if tuple(daemon.get("Provides", "").split()) != GENERATED_PROVIDES[MINIUPNPD_PACKAGE]:
        errors.append(f"{MINIUPNPD_PACKAGE} metadata Provides must be " +
                      " ".join(GENERATED_PROVIDES[MINIUPNPD_PACKAGE]))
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
    for key, value in seed.items():
        if key.startswith("CONFIG_PACKAGE_") and value != "n" and forbidden_package(key[15:]):
            raise ValueError(f"seed selects forbidden package: {key[15:]}")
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
    for name in WIREGUARD_PACKAGES:
        for value in ("y", "m"):
            assert not verify({**good, "CONFIG_PACKAGE_" + name: value})["ok"]
    for name in WIREGUARD_DEPS:
        assert not forbidden_package(name)  # Shared crypto/UDP dependencies remain legal.
        assert verify({**good, "CONFIG_PACKAGE_" + name: "y"})["ok"]
    for key in REQUIRED_FLAGS:
        if key.startswith("CONFIG_BUSYBOX_"):
            for value in ("n", "m"):
                assert not verify({**good, key: value})["ok"], key
            missing = {name: value for name, value in good.items() if name != key}
            assert not verify(missing)["ok"], key
    for key, value in [("CONFIG_PACKAGE_ntpd", "y"),
                       ("CONFIG_PACKAGE_luci-base", "m"),
                       ("CONFIG_PACKAGE_rpcd", "y"), ("CONFIG_USE_APK", "y"),
                       ("CONFIG_PACKAGE_kmod-mediatek-hnat", "y"),
                       ("CONFIG_PACKAGE_dnsmasq", "m"),
                       ("CONFIG_PACKAGE_ddns-tools", "y"),
                       ("CONFIG_PACKAGE_ddns-scripts-dnspod-v3", "y"),
                        ("CONFIG_PACKAGE_ddns-scripts-aliyun", "y"),
                        ("CONFIG_PACKAGE_ddns-scripts-cloudflare-extra", "y"),
                        ("CONFIG_PACKAGE_kmod-nf-conncount", "n"),
                        ("CONFIG_PACKAGE_kmod-nft-connlimit", "m"),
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
         "miniupnpd", "miniupnpd-iptables", "miniupnpd-nftables-extra", "luci-app-ddns", "firewall"))
    assert not forbidden_package(MINIUPNPD_PACKAGE)
    seed = parse_config(ROOT / "config/r3g.config")
    assert all(seed.get(key) == "y" for key in (
        "CONFIG_BUSYBOX_CONFIG_NTPD",
        "CONFIG_BUSYBOX_CONFIG_FEATURE_NTPD_SERVER",
        "CONFIG_BUSYBOX_CONFIG_TIMEOUT"))
    assert seed.get("CONFIG_BUSYBOX_CUSTOM") == "y"
    assert all(seed.get("CONFIG_PACKAGE_" + name) == "y" for name in CONNLIMIT_PACKAGES)
    assert all(seed.get("CONFIG_PACKAGE_" + name) == "y" for name in VPN_PACKAGES)
    assert all(seed.get("CONFIG_PACKAGE_" + name) == "n" for name in WIREGUARD_PACKAGES)
    assert all("CONFIG_PACKAGE_" + name not in seed for name in WIREGUARD_DEPS)
    assert all(seed.get("CONFIG_PACKAGE_" + name) == "y" for name in MWAN_PACKAGES)
    verify_mwan3_recipe(ROOT)
    ui_depends = REQUIRED_RUNTIME_DEPENDENCIES["r3g-ui"]
    assert ui_depends <= REQUIRED_PACKAGES
    assert all(seed.get("CONFIG_PACKAGE_" + name) == "y" for name in ui_depends)
    makefile = (ROOT / "package/r3g-ui/Makefile").read_text(encoding="utf-8")
    stanza = re.search(r"^define Package/r3g-ui\n(.*?)^endef$", makefile, re.M | re.S)
    assert stanza, "r3g-ui package definition missing"
    declaration = re.search(r"^\s*DEPENDS:=(.*)$", stanza[1].replace("\\\n", " "), re.M)
    assert declaration and sorted(declaration[1].split()) == sorted(
        name if name in UI_ORDINARY_DEPENDENCIES else "+" + name for name in ui_depends)
    assert not any(token.lstrip("+").startswith(("ntpd", "ntpclient"))
                   for token in declaration[1].split())
    packages = {
        name: {"Repository": "packages" if name in FEED_PACKAGES else "base",
               "Depends": " ".join("+" + dep for dep in sorted(REQUIRED_RUNTIME_DEPENDENCIES.get(name, set())))}
        for name in REQUIRED_CONFIG_PACKAGES
    }
    packages["libcurl"]["Depends"] = "+LIBCURL_OPENSSL:libopenssl +ca-bundle"
    packages["r3g-ui"]["Depends"] = declaration[1].strip()
    for name, recipe in {**VPN_PACKAGE_RECIPES, **MWAN_RECIPES}.items():
        packages[name]["Source-Makefile"] = recipe
    for name, version in VPN_PACKAGE_VERSIONS.items():
        packages[name]["Version"] = version
    packages[MWAN_PACKAGE]["Version"] = MWAN_PACKAGE_VERSION
    packages["ip-full"]["Provides"] = "@ip-full-any ip"
    packages["kmod-nft-xfrm"]["Kernel-Config"] = "CONFIG_NFT_XFRM"
    for name in CONNLIMIT_PACKAGES:
        packages[name].pop("Repository")
        packages[name]["Source-Makefile"] = KERNEL_RECIPE
    for name, mapping in CONNLIMIT_MODULES.items():
        packages[name]["Kernel-Config"] = mapping["kconfig"]
    for name, (repository, recipe) in MINIUPNPD_PACKAGE_ORIGINS.items():
        packages.setdefault(name, {}).update({"Repository": repository, "Source-Makefile": recipe})
    packages[MINIUPNPD_PACKAGE].update({"Version": MINIUPNPD_VERSION, "Build-Variant": "nftables",
                                       "Provides": "@miniupnpd-nftables-any miniupnpd"})
    good.update({"CONFIG_PACKAGE_" + name: "y" for name in MINIUPNPD_DEPS})
    assert verify(good, packages)["ok"]
    for name, expected in GENERATED_PROVIDES.items():
        for invalid in ("", expected[1], expected[0], " ".join(reversed(expected)),
                        " ".join(expected + (expected[1],)),
                        " ".join(expected + (expected[0],)),
                        "@foreign-any " + expected[1], " ".join(expected + ("extra",))):
            changed = {**packages, name: {**packages[name], "Provides": invalid}}
            assert any(name in error for error in audit_package_origins(good, changed))
    for name, dependencies in REQUIRED_RUNTIME_DEPENDENCIES.items():
        for dependency in dependencies:
            tokens = packages[name]["Depends"].split()
            changed = {**packages, name: {**packages[name], "Depends": " ".join(
                token for token in tokens if token.lstrip("+").rsplit(":", 1)[-1] != dependency)}}
            assert any("runtime dependency declaration missing: " + name in error
                       for error in verify(good, changed)["errors"])
            provider = "ip-full" if dependency == "ip" else dependency
            assert any("dependency closure: " + name in error for error in
                       audit_dependencies({**good, "CONFIG_PACKAGE_" + provider: "n"}, packages)[1])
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
    assert lock["connlimit"]["implementation"] == "upstream"
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sources.lock.json"
        for section, key, value in [
                ("odhcpd", "source_date", "2026-12-15"),
                ("odhcpd", "source_revision", "0" * 40),
                ("odhcpd", "recipe_sha256", "0" * 64),
                ("odhcpd", "source_mirror_hash", "0" * 64),
                ("odhcpd", "selected_variant", "odhcpd"),
                ("odhcpd.static_pd", "status", "supported"),
                ("odhcpd.static_pd", "reason", ""),
                ("odhcpd.static_pd", "availability", "available"),
                ("connlimit", "status", "supported"),
                ("vpn", "stock_init_disabled", []), ("vpn", "recipes_sha256", {}), ("vpn", "versions", {}),
                ("mwan3", "commit", "0" * 40), ("mwan3", "source_sha256", "0" * 64),
                ("connlimit", "implementation", "patch"),
                ("connlimit", "files", {}), ("connlimit", "modules", {})]:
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
        verify_mwan3_recipe(ROOT)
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
