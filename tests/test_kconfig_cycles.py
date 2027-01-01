#!/usr/bin/env python3
"""Offline partial reduced-graph regressions for PPP and Build206/212/218 paths.

The reduced graphs cover legacy pinned PPP/PPTPD constraints and the nine edges
reported by Build206/212 and Build218's witnessed returns, not the complete LEDE graph.
Build218 projects witnessed nodes only: omitted roots/includes remain unknown,
not completed synthetic leaves or evidence of native/full-graph acceptance. Tests
deliberately
do not evaluate .config values: disabled symbols still participate in Kconfig
recursion checks. These tests do not run the pinned Perl generator or a firmware build.

Optionally set R3G_KCONFIG_CONF to the pinned LEDE scripts/config/conf executable
to check the same reduced Kconfig fixture with the real parser. No downloads or
tool builds are performed by these tests.
"""

import os
import re
import runpy
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
POLICY = runpy.run_path(str(ROOT / "scripts/verify-config.py"))
UI_DEPS = sorted(POLICY["REQUIRED_RUNTIME_DEPENDENCIES"]["r3g-ui"])
ROUND3_ORDINARY = {"ppp", "pptpd", "miniupnpd-nftables", "strongswan"}
BUILD218_RETURN_ROOTS = {
    "curl", "ddns-scripts", "ddns-scripts-cloudflare", "ddns-scripts-dnspod",
    "firewall4", "libustream-openssl", "openssl-util", "smartdns",
    "strongswan-mod-openssl", "strongswan-swanctl",
}
REVIEWED_ORDINARY = ROUND3_ORDINARY | BUILD218_RETURN_ROOTS
UI_TOKENS = sorted(name if name in REVIEWED_ORDINARY else "+" + name for name in UI_DEPS)
# Historical snapshots are independent of the new candidate's fourteen directions.
HISTORICAL_UI_DEPS = sorted(set(UI_DEPS) | {"wireguard-tools", "kmod-wireguard"})
MAIN1DDA6E9_TOKENS = sorted(name if name in ROUND3_ORDINARY else "+" + name for name in HISTORICAL_UI_DEPS)
MAIN20B0934_TOKENS = sorted("+strongswan" if token == "strongswan" else token for token in MAIN1DDA6E9_TOKENS)
MAIN18291B4_TOKENS = sorted("+miniupnpd-nftables" if name == "miniupnpd-nftables" else name
                           for name in MAIN20B0934_TOKENS)

# Legacy PPP diagnostic: r3g-ui depends on ppp, while ppp is selected by r3g-ui.
# The pinned PPP plugins constrain ppp||ppp-multilink. Selecting them imports
# that constraint into r3g-ui; pinned pptpd itself selects ppp.
PINNED_CYCLE_KCONFIG = """mainmenu "Reduced R3G dependency fixture"

config PACKAGE_ppp
    tristate "ppp"

config PACKAGE_ppp-multilink
    tristate "ppp-multilink"

config PACKAGE_pptpd
    tristate "pptpd"
    select PACKAGE_ppp

config PACKAGE_ppp-mod-pptp
    tristate "ppp-mod-pptp"
    depends on PACKAGE_ppp || PACKAGE_ppp-multilink

config PACKAGE_ppp-mod-pppol2tp
    tristate "ppp-mod-pppol2tp"
    depends on PACKAGE_ppp || PACKAGE_ppp-multilink

"""


# Source: Build206/run53089043364 at main18291b4e8d7b9ed17c820ad58fb5edc95741ff10,
# complete raw log, tmp/.config-package.in lines 82644,82587,83467,83486,2179,
# 29969,28397,28303,30089. These are graph-equivalent reduced symbol references,
# NOT the full generated expressions or a reproduction of the pinned package graph.
# The UI's imported kmod-ppp prerequisite is supplied separately below, exactly
# as reported; this fixture does not claim which selected package imported it.
BUILD206_CYCLE_EDGES = (
    ("iptables", "ip6tables"),
    ("ip6tables", "miniupnpd-iptables"),
    ("miniupnpd-iptables", "miniupnpd-nftables"),
    ("miniupnpd-nftables", "r3g-ui"),
    ("r3g-ui", "kmod-ppp"),
    ("kmod-ppp", "kmod-qca-nss-drv-l2tpv2"),
    ("kmod-qca-nss-drv-l2tpv2", "kmod-qca-nss-drv"),
    ("kmod-qca-nss-drv", "kmod-qca-nss-ecm"),
    ("kmod-qca-nss-ecm", "iptables"),
)
BUILD206_NSS_UPNP_KCONFIG = """config PACKAGE_iptables
    tristate "iptables"

config PACKAGE_ip6tables
    tristate "ip6tables"
    select PACKAGE_iptables

config PACKAGE_miniupnpd-iptables
    tristate "miniupnpd-iptables"
    select PACKAGE_ip6tables
    depends on PACKAGE_miniupnpd-nftables

config PACKAGE_kmod-qca-nss-drv-l2tpv2
    tristate "QCA NSS L2TPv2"
    select PACKAGE_kmod-ppp
    depends on PACKAGE_kmod-qca-nss-drv

config PACKAGE_kmod-qca-nss-drv
    tristate "QCA NSS driver"

config PACKAGE_kmod-qca-nss-ecm
    tristate "QCA NSS ECM"
    select PACKAGE_kmod-qca-nss-drv
    depends on PACKAGE_iptables

"""


# Source: Build212/run53102195708 at main20b09347e8f5259f66d086d1235f517295def7af,
# complete raw log, tmp/.config-package.in lines 82644,82587,91595,90507,2179,
# 29969,28397,28303,30089. This is only the nine observed structural references,
# not all updown/strongswan dependencies or the full generated expressions.
# The combined fixture retains Build206's branch and the imported kmod-ppp edge.
BUILD212_CYCLE_EDGES = (
    ("iptables", "ip6tables"),
    ("ip6tables", "strongswan-mod-updown"),
    ("strongswan-mod-updown", "strongswan"),
    ("strongswan", "r3g-ui"),
    ("r3g-ui", "kmod-ppp"),
    ("kmod-ppp", "kmod-qca-nss-drv-l2tpv2"),
    ("kmod-qca-nss-drv-l2tpv2", "kmod-qca-nss-drv"),
    ("kmod-qca-nss-drv", "kmod-qca-nss-ecm"),
    ("kmod-qca-nss-ecm", "iptables"),
)
BUILD212_STRONGSWAN_KCONFIG = """config PACKAGE_strongswan
    tristate "strongswan"

config PACKAGE_strongswan-mod-updown
    tristate "strongswan-mod-updown"
    depends on PACKAGE_strongswan
    select PACKAGE_ip6tables

"""


# Build218/run53106157690, project main1dda6e9044681510420af7ccada9a7b2609eba2b.
# Actual artifact18387439343 ZIP SHA256:
# c2897c73f304aaa11f3b0e78a666dd6f29138e923034b16f20cac681bc76a3d8
# config-package.in 4340565B SHA256:
# aee7c6dbfdae6f30d5b2aca9054011b21bfd1ff1c336ac00620abd6f343428fd
# packageinfo 5211571B SHA256:
# c3686249fd8adddb0639b93f645a1d2e8208d612ba3f76bdc092f7c11b5d3636
# Full native graph remains unavailable (target input/includes missing). These
# are witnessed property projections, NOT a generated candidate or full closure.
BUILD218_NATIVE_EDGES = (
    ("PACKAGE_r3g-ui", "PACKAGE_kmod-ppp"),
    ("PACKAGE_kmod-ppp", "PACKAGE_kmod-qca-nss-drv-l2tpv2"),
    ("PACKAGE_kmod-qca-nss-drv-l2tpv2", "PACKAGE_kmod-qca-nss-drv"),
    ("PACKAGE_kmod-qca-nss-drv", "PACKAGE_kmod-qca-nss-ecm"),
    ("PACKAGE_kmod-qca-nss-ecm", "PACKAGE_kmod-tls"),
    ("PACKAGE_kmod-tls", "OPENSSL_KTLS"),
    ("OPENSSL_KTLS", "PACKAGE_libopenssl"),
    ("PACKAGE_libopenssl", "PACKAGE_bind-libs"),
    ("PACKAGE_bind-libs", "PACKAGE_bind-client"),
    ("PACKAGE_bind-client", "PACKAGE_ddns-scripts-nsupdate"),
    ("PACKAGE_ddns-scripts-nsupdate", "PACKAGE_ddns-scripts"),
    ("PACKAGE_ddns-scripts", "PACKAGE_r3g-ui"),
)
# Stanza/property line origins: UI2179/2203; QCA28397/28303/30089;
# ECM30095; BIND67592/84467; nsupdate84830/84836/84837. KTLS's two
# properties are known from native raw lines4084/4085, NOT a captured include.
BUILD218_NATIVE_PROPERTIES = {
    "PACKAGE_kmod-ppp": (),
    "PACKAGE_kmod-qca-nss-drv-l2tpv2": (
        "select PACKAGE_kmod-ppp",
        "depends on !(PACKAGE_kmod-qca-nss-drv) || (TARGET_qualcommax)"),
    "PACKAGE_kmod-qca-nss-drv": (),
    "PACKAGE_kmod-qca-nss-ecm": (
        "select PACKAGE_kmod-qca-nss-drv",
        "depends on !(PACKAGE_kmod-tls) || PACKAGE_kmod-tls"),
    "PACKAGE_kmod-tls": (),
    "OPENSSL_KTLS": ("select PACKAGE_kmod-tls", "depends on PACKAGE_libopenssl"),
    "PACKAGE_libopenssl": (),
    "PACKAGE_bind-libs": ("select PACKAGE_libopenssl",),
    "PACKAGE_bind-client": ("select PACKAGE_bind-libs",),
    "PACKAGE_ddns-scripts-nsupdate": (
        "select PACKAGE_bind-client", "depends on PACKAGE_ddns-scripts"),
    "PACKAGE_ddns-scripts": (),
}
# Additional actual property lines: ECM30107, libcurl69476, curl81962,
# Cloudflare84671/84672, DNSPod84716/84717, nikki98825/98826,
# libustream75050, openssl-util114481, SmartDNS86154,
# openssl-plugin91319, swanctl91714. Preserve conditional text verbatim.
BUILD218_RETURN_PROPERTIES = {
    "PACKAGE_kmod-qca-nss-ecm": ("select PACKAGE_kmod-ppp",),
    "PACKAGE_libcurl": ("select PACKAGE_libopenssl if LIBCURL_OPENSSL",),
    "PACKAGE_curl": ("select PACKAGE_libcurl",),
    "PACKAGE_ddns-scripts-cloudflare": (
        "select PACKAGE_curl", "depends on PACKAGE_ddns-scripts"),
    "PACKAGE_ddns-scripts-dnspod": (
        "select PACKAGE_curl", "depends on PACKAGE_ddns-scripts"),
    "PACKAGE_nikki": ("select PACKAGE_curl", "depends on PACKAGE_firewall4"),
    "PACKAGE_firewall4": (),
    "PACKAGE_libustream-openssl": ("select PACKAGE_libopenssl",),
    "PACKAGE_openssl-util": ("select PACKAGE_libopenssl",),
    "PACKAGE_smartdns": ("select PACKAGE_libopenssl",),
    "PACKAGE_strongswan-mod-openssl": ("select PACKAGE_libopenssl",),
    "PACKAGE_strongswan-swanctl": (
        "select PACKAGE_strongswan-mod-openssl if TARGET_airoha_an7581",),
}
BUILD218_UNRESOLVED_EXTERNALS = {"LIBCURL_OPENSSL", "TARGET_airoha_an7581", "TARGET_qualcommax"}
BUILD218_COMMON_PATH = (
    "PACKAGE_r3g-ui", "PACKAGE_kmod-ppp", "PACKAGE_kmod-qca-nss-ecm",
    "PACKAGE_kmod-tls", "OPENSSL_KTLS", "PACKAGE_libopenssl",
)
BUILD218_RETURN_TAILS = {
    "curl": ("PACKAGE_libcurl", "PACKAGE_curl"),
    "ddns-scripts": ("PACKAGE_bind-libs", "PACKAGE_bind-client",
                     "PACKAGE_ddns-scripts-nsupdate", "PACKAGE_ddns-scripts"),
    "ddns-scripts-cloudflare": ("PACKAGE_libcurl", "PACKAGE_curl", "PACKAGE_ddns-scripts-cloudflare"),
    "ddns-scripts-dnspod": ("PACKAGE_libcurl", "PACKAGE_curl", "PACKAGE_ddns-scripts-dnspod"),
    "firewall4": ("PACKAGE_libcurl", "PACKAGE_curl", "PACKAGE_nikki", "PACKAGE_firewall4"),
    "libustream-openssl": ("PACKAGE_libustream-openssl",),
    "openssl-util": ("PACKAGE_openssl-util",),
    "smartdns": ("PACKAGE_smartdns",),
    "strongswan-mod-openssl": ("PACKAGE_strongswan-mod-openssl",),
    "strongswan-swanctl": ("PACKAGE_strongswan-mod-openssl", "PACKAGE_strongswan-swanctl"),
}


def package_graph(text):
    """Read direct property references in our reduced fixtures, NOT full Kconfig.

    Every config (including non-PACKAGE OPENSSL_KTLS) switches current. Keep
    select conditions structurally referenced; do not evaluate disabled values.
    """
    graph, current = {}, None
    for line in text.splitlines():
        line = line.strip()
        match = re.fullmatch(r"(?:menuconfig|config) ([A-Za-z_][A-Za-z0-9_+.-]*)", line)
        if match:
            current = match[1]
            graph.setdefault(current, set())
            continue
        if line.startswith(("config ", "menuconfig ", "source ", "menu ", "choice", "if ")) or line in {
                "endmenu", "endchoice", "endif"}:
            current = None
            continue
        if current and line.startswith("depends on "):
            for symbol in re.findall(r"[A-Za-z_][A-Za-z0-9_+.-]*", line[len("depends on "):]):
                if symbol in {"y", "m", "n"}:
                    continue
                graph.setdefault(symbol, set())
                graph[current].add(symbol)
        elif current and line.startswith("select "):
            symbol = line.split()[1]
            graph.setdefault(symbol, set()).add(current)
            if " if " in line:
                for condition in re.findall(r"[A-Za-z_][A-Za-z0-9_+.-]*", line.split(" if ", 1)[1]):
                    if condition not in {"y", "m", "n"}:
                        graph.setdefault(condition, set())
                        graph[symbol].add(condition)
    return graph


def cycle_path(graph):
    visited, active, stack = set(), set(), []

    def visit(symbol):
        if symbol in active:
            return stack[stack.index(symbol):] + [symbol]
        if symbol in visited:
            return []
        visited.add(symbol)
        active.add(symbol)
        stack.append(symbol)
        for dependency in sorted(graph[symbol]):
            cycle = visit(dependency)
            if cycle:
                return cycle
        stack.pop()
        active.remove(symbol)
        return []

    for symbol in sorted(graph):
        cycle = visit(symbol)
        if cycle:
            return cycle
    return []


def recipe_tokens(root):
    """Test-local exact mixed contract; does not invent production verifier APIs."""
    try:
        source = (Path(root) / "package/r3g-ui/Makefile").read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError("r3g-ui package recipe missing or unreadable") from exc
    stanzas = re.findall(r"^define Package/r3g-ui\n(.*?)^endef$", source, re.M | re.S)
    if len(stanzas) != 1:
        raise ValueError("one r3g-ui package stanza required")
    assignments = re.findall(r"^[ \t]*DEPENDS[ \t]*([:+?]?=)(.*)$",
                             stanzas[0].replace("\\\n", " "), re.M)
    if len(assignments) != 1 or assignments[0][0] != ":=":
        raise ValueError("one DEPENDS:= assignment required")
    tokens = assignments[0][1].split()
    if sorted(tokens) != UI_TOKENS:
        raise ValueError("exact mixed UI dependency contract required")
    return sorted(tokens)


def ui_kconfig(tokens, imported_prerequisites=()):
    # Only model relevant directionality. Unmodeled prerequisite closures are
    # synthetic leaves; this does not claim full native Kconfig acceptance.
    text = "config PACKAGE_r3g-ui\n    tristate \"r3g-ui\"\n    select PACKAGE_libc\n"
    for token in tokens:
        text += ("    select PACKAGE_" + token[1:] if token.startswith("+") else
                 "    depends on PACKAGE_" + token) + "\n"
    text += "    depends on PACKAGE_ppp || PACKAGE_ppp-multilink\n"
    for name in imported_prerequisites:
        text += "    depends on PACKAGE_" + name + "\n"
    return text + "\n"


def fixed_ui_kconfig():
    return ui_kconfig(recipe_tokens(ROOT))


def complete_fixture(ui):
    """Complete reduced fixture syntax, NOT real missing package prerequisites."""
    text = PINNED_CYCLE_KCONFIG + ui
    defined = set(re.findall(r"^config (PACKAGE_[A-Za-z0-9_+.-]+)$", text, re.M))
    referenced = set(re.findall(r"PACKAGE_[A-Za-z0-9_+.-]+", text))
    for symbol in sorted(referenced - defined):
        text += f'config {symbol}\n    tristate "{symbol}"\n\n'
    return text


def latest206_fixture(tokens):
    return complete_fixture(ui_kconfig(tokens, ("kmod-ppp",)) + BUILD206_NSS_UPNP_KCONFIG)


def latest212_fixture(tokens):
    return complete_fixture(ui_kconfig(tokens, ("kmod-ppp",)) +
                            BUILD206_NSS_UPNP_KCONFIG + BUILD212_STRONGSWAN_KCONFIG)


def build218_properties(tokens, extended):
    """Project ONLY witnessed nodes; never auto-complete omitted root closures."""
    properties = dict(BUILD218_NATIVE_PROPERTIES)
    if extended:
        for symbol, lines in BUILD218_RETURN_PROPERTIES.items():
            properties[symbol] = properties.get(symbol, ()) + lines
    projected_roots = BUILD218_RETURN_ROOTS if extended else {"ddns-scripts"}
    selected = {token.lstrip("+"): token.startswith("+") for token in tokens}
    if not projected_roots <= selected.keys():
        raise ValueError("missing Build218 projected root token")
    properties["PACKAGE_r3g-ui"] = ("depends on PACKAGE_kmod-ppp",) + tuple(
        ("select PACKAGE_" if selected[name] else "depends on PACKAGE_") + name
        for name in sorted(projected_roots))
    return properties


def latest218_fixture(tokens, extended=True):
    # No complete_fixture(): other direct roots, full properties of the named
    # packages and the external condition definitions remain UNKNOWN.
    text = 'mainmenu "Partial Build218 witnessed properties, not full Kconfig"\n\n'
    for symbol, properties in build218_properties(tokens, extended).items():
        kind = "bool" if symbol == "OPENSSL_KTLS" else "tristate"
        text += f'config {symbol}\n    {kind} "{symbol}"\n'
        text += "".join("    " + line + "\n" for line in properties) + "\n"
    return text


def require_build218_witnesses(text, tokens, extended=True):
    """Reject missing definitions/properties BEFORE a local no-cycle assertion.

    Exact witnessed statements (including conditions) must remain in their own
    stanza. This is fixture-integrity checking, NOT native graph validation.
    """
    expected = build218_properties(tokens, extended)
    blocks = re.findall(r"(?ms)^config ([A-Za-z0-9_+.-]+)\n(.*?)(?=^config |\Z)", text)
    if len(blocks) != len(expected) or {name for name, _ in blocks} != set(expected):
        raise ValueError("incomplete observed Build218 fixture definitions")
    for name, block in blocks:
        kind = "bool" if name == "OPENSSL_KTLS" else "tristate"
        if block.splitlines().count(f'    {kind} "{name}"') != 1:
            raise ValueError("incomplete observed Build218 fixture type: " + name)
        statements = tuple(line.strip() for line in block.splitlines()
                           if line.strip().startswith(("depends on ", "select ")))
        if statements != expected[name]:
            raise ValueError("incomplete observed Build218 fixture properties: " + name)
    graph = package_graph(text)
    for a, b in BUILD218_NATIVE_EDGES[:-1]:
        if b not in graph.get(a, set()):
            raise ValueError("incomplete observed Build218 native edge: " + a + " -> " + b)
    if extended:
        for tail in BUILD218_RETURN_TAILS.values():
            path = BUILD218_COMMON_PATH + tail
            for a, b in zip(path, path[1:]):
                if b not in graph.get(a, set()):
                    raise ValueError("incomplete observed Build218 return edge: " + a + " -> " + b)
    return graph


class KconfigCycleTests(unittest.TestCase):
    def write_recipe(self, root, declaration):
        path = Path(root) / "package/r3g-ui/Makefile"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("define Package/r3g-ui\n  " + declaration + "\nendef\n", encoding="utf-8")
        return path

    def test_repository_uses_exact_fourteen_reviewed_ordinary_prerequisites(self):
        self.assertEqual(recipe_tokens(ROOT), UI_TOKENS)
        self.assertEqual(set(POLICY["UI_ORDINARY_DEPENDENCIES"]), REVIEWED_ORDINARY)

    def test_all_ui_prerequisites_still_have_explicit_seed_selections(self):
        seed = POLICY["parse_config"](ROOT / "config/r3g.config")
        for name in UI_DEPS:
            with self.subTest(package=name):
                self.assertEqual(seed.get("CONFIG_PACKAGE_" + name), "y")
                self.assertFalse(POLICY["forbidden_package"](name))

    def test_any_change_to_reviewed_dependency_direction_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            for token in UI_TOKENS:
                with self.subTest(dependency=token):
                    tokens = [((item[1:] if item.startswith("+") else "+" + item)
                               if item == token else item) for item in UI_TOKENS]
                    self.write_recipe(temporary, "DEPENDS:=" + " ".join(tokens))
                    with self.assertRaisesRegex(ValueError, "mixed UI dependency contract"):
                        recipe_tokens(temporary)

    def test_recipe_requires_exact_dependency_set_and_assignment(self):
        good = " ".join(UI_TOKENS)
        invalid = ["", " ".join(UI_TOKENS[1:]), good + " " + UI_TOKENS[0], good + " iptables",
                   " ".join(UI_DEPS), " ".join("+" + name for name in UI_DEPS),
                   good.replace("miniupnpd-nftables", "IPV6:miniupnpd-nftables")]
        with tempfile.TemporaryDirectory() as temporary:
            for tokens in invalid:
                with self.subTest(tokens=tokens):
                    self.write_recipe(temporary, "DEPENDS:=" + tokens)
                    with self.assertRaises(ValueError):
                        recipe_tokens(temporary)
            for assignment in ("=", "+=", "?="):
                with self.subTest(assignment=assignment):
                    self.write_recipe(temporary, "DEPENDS" + assignment + good)
                    with self.assertRaises(ValueError):
                        recipe_tokens(temporary)
            self.write_recipe(temporary, "DEPENDS:=" + good + "\n  DEPENDS+=+iptables")
            with self.assertRaises(ValueError):
                recipe_tokens(temporary)

    def test_recipe_continuations_preserve_mixed_dependencies(self):
        with tempfile.TemporaryDirectory() as temporary:
            self.write_recipe(temporary, "DEPENDS:=" + (" \\" + "\n           ").join(UI_TOKENS))
            self.assertEqual(recipe_tokens(temporary), UI_TOKENS)

    def test_missing_or_duplicate_recipe_stanza_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(ValueError):
                recipe_tokens(temporary)
            recipe = self.write_recipe(temporary, "DEPENDS:=" + " ".join(UI_TOKENS))
            recipe.write_text(recipe.read_text(encoding="utf-8") * 2, encoding="utf-8")
            with self.assertRaises(ValueError):
                recipe_tokens(temporary)

    def test_metadata_and_normalization_preserve_current_mixed_declaration(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config, seed, metadata = (root / name for name in (".config", "seed", ".packageinfo"))
            seed.write_bytes("".join("CONFIG_PACKAGE_" + name + "=y\n"
                                     for name in ["r3g-ui", *UI_DEPS]).encode("ascii"))
            declaration = "+libc " + " ".join(UI_TOKENS)
            metadata.write_bytes(("Source-Makefile: package/r3g-ui/Makefile\nPackage: r3g-ui\n"
                                  "Depends: " + declaration + "\n@@\n").encode("ascii"))
            parsed = POLICY["parse_packageinfo"](metadata)
            self.assertEqual(parsed["r3g-ui"]["Depends"].split(), declaration.split())
            for initialize in (False, True):
                with self.subTest(initialize=initialize):
                    config.write_bytes(b"# private normalization fixture\n")
                    POLICY["normalize"](config, seed, metadata, initialize)
                    normalized = POLICY["parse_config"](config)
                    for name in ["r3g-ui", *UI_DEPS]:
                        self.assertEqual(normalized["CONFIG_PACKAGE_" + name], "y")

    def test_losing_an_ordinary_seed_selection_is_still_rejected_after_normalization(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config, seed, metadata = (root / name for name in (".config", "seed", ".packageinfo"))
            metadata.write_bytes("".join(
                "Package: " + name + "\nDepends: " +
                (" ".join(UI_TOKENS) if name == "r3g-ui" else "") + "\n@@\n"
                for name in ["r3g-ui", *UI_DEPS]).encode("ascii"))
            for missing in sorted(REVIEWED_ORDINARY):
                seed.write_bytes("".join("CONFIG_PACKAGE_" + name + "=y\n"
                    for name in ["r3g-ui", *UI_DEPS] if name != missing).encode("ascii"))
                for initialize in (False, True):
                    with self.subTest(missing=missing, initialize=initialize):
                        config.write_bytes(b"# empty normalization fixture\n")
                        POLICY["normalize"](config, seed, metadata, initialize)
                        normalized = POLICY["parse_config"](config)
                        self.assertNotEqual(normalized.get("CONFIG_PACKAGE_" + missing), "y")
                        self.assertIn(f"required package {missing} must be y, not m/n/absent",
                                      POLICY["verify"](normalized)["errors"])

    def test_mixed_dependencies_keep_runtime_closure_enforcement(self):
        selected = {"CONFIG_PACKAGE_" + name: "y" for name in ["r3g-ui", "libc", *UI_DEPS]}
        packages = {"r3g-ui": {"Depends": "+libc " + " ".join(UI_TOKENS)}}
        checked, errors = POLICY["audit_dependencies"](selected, packages)
        self.assertEqual(errors, [])
        self.assertEqual(checked, len(UI_DEPS) + 1)
        for name in UI_DEPS:
            with self.subTest(package=name):
                _, errors = POLICY["audit_dependencies"]({**selected, "CONFIG_PACKAGE_" + name: "n"}, packages)
                self.assertIn("dependency closure: r3g-ui requires " + name + "=y (or a selected provider)", errors)

    def test_legacy_direct_ppp_selection_cycle_is_detected(self):
        graph = package_graph(complete_fixture(ui_kconfig(["+" + name for name in UI_DEPS])))
        cycle = cycle_path(graph)
        self.assertIn("PACKAGE_ppp", graph["PACKAGE_r3g-ui"])
        self.assertIn("PACKAGE_r3g-ui", graph["PACKAGE_ppp"])
        self.assertTrue({"PACKAGE_r3g-ui", "PACKAGE_ppp"} <= set(cycle))
        # Removing selected values does not remove structural graph edges.
        self.assertTrue(cycle_path(graph))

    def test_changing_ppp_alone_leaves_pptpd_selection_cycle(self):
        tokens = ["+pptpd" if token == "pptpd" else token for token in MAIN1DDA6E9_TOKENS]
        graph = package_graph(complete_fixture(ui_kconfig(tokens)))
        self.assertEqual(set(cycle_path(graph)), {"PACKAGE_r3g-ui", "PACKAGE_ppp", "PACKAGE_pptpd"})

    def test_reviewed_ui_edges_break_legacy_reduced_ppp_cycle_without_hiding_packages(self):
        old = package_graph(complete_fixture(ui_kconfig(["+" + name for name in UI_DEPS])))
        fixed = package_graph(complete_fixture(ui_kconfig(MAIN1DDA6E9_TOKENS)))
        self.assertTrue(set(old) <= set(fixed))
        self.assertEqual(cycle_path(fixed), [])
        self.assertEqual(fixed["PACKAGE_r3g-ui"], {"PACKAGE_ppp", "PACKAGE_pptpd", "PACKAGE_ppp-multilink",
                                                "PACKAGE_miniupnpd-nftables", "PACKAGE_strongswan"})
        for token in MAIN1DDA6E9_TOKENS:
            if token.startswith("+"):
                self.assertIn("PACKAGE_r3g-ui", fixed["PACKAGE_" + token[1:]])

    def test_main18291b4_passed_legacy_model_but_build206_nine_edges_still_cycle(self):
        self.assertEqual(cycle_path(package_graph(complete_fixture(ui_kconfig(MAIN18291B4_TOKENS)))), [])
        graph = package_graph(latest206_fixture(MAIN18291B4_TOKENS))
        for source, dependency in BUILD206_CYCLE_EDGES:
            with self.subTest(source=source, dependency=dependency):
                self.assertIn("PACKAGE_" + dependency, graph["PACKAGE_" + source])
        self.assertEqual(set(cycle_path(graph)), {"PACKAGE_" + source for source, _ in BUILD206_CYCLE_EDGES})

    def test_candidate_breaks_known_build206_cycle_without_dropping_symbols_or_other_selects(self):
        old = package_graph(latest206_fixture(MAIN18291B4_TOKENS))
        # Preserve the round2 one-edge proof at its exact three-ordinary state.
        fixed = package_graph(latest206_fixture(MAIN20B0934_TOKENS))
        self.assertTrue(cycle_path(old))
        self.assertEqual(cycle_path(fixed), [])
        self.assertEqual(set(old), set(fixed))
        # Preserve the imported prerequisite; do not hide the symptom or QCA nodes.
        self.assertIn("PACKAGE_kmod-ppp", fixed["PACKAGE_r3g-ui"])
        for symbol in old:
            before, after = set(old[symbol]), set(fixed[symbol])
            if symbol == "PACKAGE_miniupnpd-nftables":
                before.remove("PACKAGE_r3g-ui")
            if symbol == "PACKAGE_r3g-ui":
                after.remove("PACKAGE_miniupnpd-nftables")
            self.assertEqual(before, after, symbol)
        self.assertEqual({t.lstrip("+") for t in MAIN18291B4_TOKENS},
                         {t.lstrip("+") for t in UI_TOKENS} | {"wireguard-tools", "kmod-wireguard"})

    def test_build206_recursion_is_structural_even_with_all_defaults_disabled(self):
        for value in ("n", "m", "y"):
            for tokens, cyclic in ((MAIN18291B4_TOKENS, True), (MAIN1DDA6E9_TOKENS, False)):
                with self.subTest(default=value, cyclic=cyclic):
                    text = re.sub(r'(?m)^(    tristate "[^"]+")$', r'\1\n    default ' + value,
                                  latest206_fixture(tokens))
                    self.assertEqual(bool(cycle_path(package_graph(text))), cyclic)

    def test_flipping_only_upnp_back_to_select_restores_known_build206_cycle_and_fails_recipe_contract(self):
        tokens = ["+miniupnpd-nftables" if t == "miniupnpd-nftables" else t for t in MAIN1DDA6E9_TOKENS]
        self.assertEqual(set(tokens) ^ set(MAIN1DDA6E9_TOKENS), {"miniupnpd-nftables", "+miniupnpd-nftables"})
        self.assertTrue(cycle_path(package_graph(latest206_fixture(tokens))))
        # It must also fail in the combined model with strongswan still ordinary.
        self.assertEqual(set(cycle_path(package_graph(latest212_fixture(tokens)))),
                         {"PACKAGE_" + source for source, _ in BUILD206_CYCLE_EDGES})
        with tempfile.TemporaryDirectory() as temporary:
            self.write_recipe(temporary, "DEPENDS:=" + " ".join(tokens))
            with self.assertRaisesRegex(ValueError, "mixed UI dependency contract"):
                recipe_tokens(temporary)

    def test_main20b0934_passes_build206_model_but_build212_nine_edges_still_cycle(self):
        self.assertEqual(cycle_path(package_graph(latest206_fixture(MAIN20B0934_TOKENS))), [])
        graph = package_graph(latest212_fixture(MAIN20B0934_TOKENS))
        for source, dependency in BUILD212_CYCLE_EDGES:
            with self.subTest(source=source, dependency=dependency):
                self.assertIn("PACKAGE_" + dependency, graph["PACKAGE_" + source])
        self.assertEqual(set(cycle_path(graph)), {"PACKAGE_" + source for source, _ in BUILD212_CYCLE_EDGES})

    def test_four_ordinary_break_known_build212_cycle_without_dropping_symbols_or_other_selects(self):
        old = package_graph(latest212_fixture(MAIN20B0934_TOKENS))
        fixed = package_graph(latest212_fixture(MAIN1DDA6E9_TOKENS))
        self.assertTrue(cycle_path(old))
        self.assertEqual(cycle_path(fixed), [])  # Only this combined reduced graph.
        self.assertEqual(set(old), set(fixed))
        self.assertIn("PACKAGE_kmod-ppp", fixed["PACKAGE_r3g-ui"])
        self.assertIn("PACKAGE_miniupnpd-nftables", fixed["PACKAGE_r3g-ui"])
        for symbol in old:
            before, after = set(old[symbol]), set(fixed[symbol])
            if symbol == "PACKAGE_strongswan":
                before.remove("PACKAGE_r3g-ui")
            if symbol == "PACKAGE_r3g-ui":
                after.remove("PACKAGE_strongswan")
            self.assertEqual(before, after, symbol)
        self.assertEqual(len(HISTORICAL_UI_DEPS), 47)
        self.assertEqual(len([token for token in MAIN1DDA6E9_TOKENS if token.startswith("+")]), 43)
        self.assertEqual({t.lstrip("+") for t in MAIN20B0934_TOKENS},
                         {t.lstrip("+") for t in UI_TOKENS} | {"wireguard-tools", "kmod-wireguard"})

    def test_flipping_only_strongswan_back_to_select_restores_build212_cycle_and_fails_recipe_contract(self):
        tokens = ["+strongswan" if t == "strongswan" else t for t in MAIN1DDA6E9_TOKENS]
        self.assertEqual(sorted(tokens), MAIN20B0934_TOKENS)
        self.assertEqual(set(cycle_path(package_graph(latest212_fixture(tokens)))),
                         {"PACKAGE_" + source for source, _ in BUILD212_CYCLE_EDGES})
        with tempfile.TemporaryDirectory() as temporary:
            self.write_recipe(temporary, "DEPENDS:=" + " ".join(tokens))
            with self.assertRaisesRegex(ValueError, "mixed UI dependency contract"):
                recipe_tokens(temporary)

    def test_build212_recursion_is_structural_even_with_all_defaults_disabled(self):
        for value in ("n", "m", "y"):
            for tokens, cyclic in ((MAIN20B0934_TOKENS, True), (MAIN1DDA6E9_TOKENS, False)):
                with self.subTest(default=value, cyclic=cyclic):
                    text = re.sub(r'(?m)^(    tristate "[^"]+")$', r'\1\n    default ' + value,
                                  latest212_fixture(tokens))
                    self.assertEqual(bool(cycle_path(package_graph(text))), cyclic)

    def test_build218_exact_fourteen_directions_keep_45_non_wg_packages_and_31_selects(self):
        self.assertEqual(len(UI_TOKENS), 45)
        self.assertEqual(len(REVIEWED_ORDINARY), 14)
        self.assertEqual(len([t for t in UI_TOKENS if t.startswith("+")]), 31)
        self.assertEqual(len([t for t in MAIN1DDA6E9_TOKENS if t.startswith("+")]), 43)
        self.assertEqual({t.lstrip("+") for t in UI_TOKENS},
                         {t.lstrip("+") for t in MAIN1DDA6E9_TOKENS} - {"wireguard-tools", "kmod-wireguard"})
        self.assertEqual({t.lstrip("+") for t in set(UI_TOKENS) ^ set(MAIN1DDA6E9_TOKENS)},
                         BUILD218_RETURN_ROOTS | {"wireguard-tools", "kmod-wireguard"})
        self.assertEqual(set(BUILD218_RETURN_TAILS), BUILD218_RETURN_ROOTS)

    def test_fourteen_candidate_retains_only_partial_legacy_206_212_no_cycle_results(self):
        for text in (complete_fixture(fixed_ui_kconfig()), latest206_fixture(UI_TOKENS), latest212_fixture(UI_TOKENS)):
            self.assertEqual(cycle_path(package_graph(text)), [])  # Only the three old reduced inputs.

    def test_build218_all_45_non_wg_required_seed_and_runtime_edges_remain_mandatory(self):
        seed = POLICY["parse_config"](ROOT / "config/r3g.config")
        good = {**POLICY["REQUIRED_FLAGS"], **seed,
                **{"CONFIG_PACKAGE_" + name: "y" for name in POLICY["REQUIRED_CONFIG_PACKAGES"]}}
        for name in UI_DEPS:
            key = "CONFIG_PACKAGE_" + name
            for value in (None, "m", "n"):
                with self.subTest(package=name, selected=value):
                    changed = {k: v for k, v in good.items() if k != key}
                    if value is not None:
                        changed[key] = value
                    errors = POLICY["verify"](changed, seed=seed)["errors"]
                    self.assertIn(f"required package {name} must be y, not m/n/absent", errors)
                    self.assertIn(f"seed request not satisfied: {key}=y", errors)
            with self.subTest(package=name, missing_runtime_declaration=True):
                declaration = " ".join(t for t in UI_TOKENS if t.lstrip("+") != name)
                _, errors = POLICY["audit_dependencies"](good, {"r3g-ui": {"Depends": declaration}})
                self.assertIn("runtime dependency declaration missing: r3g-ui requires " + name, errors)

    def test_build218_every_missing_duplicate_or_conditional_root_token_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            for token in UI_TOKENS:
                for replacement in (None, [token, token], ["IPV6:" + token.lstrip("+")]):
                    with self.subTest(token=token, replacement=replacement):
                        changed = [t for t in UI_TOKENS if t != token]
                        changed.extend(replacement or [])
                        self.write_recipe(temporary, "DEPENDS:=" + " ".join(changed))
                        with self.assertRaisesRegex(ValueError, "mixed UI dependency contract"):
                            recipe_tokens(temporary)

    def test_non_package_config_switches_current_without_leaking_dependencies(self):
        graph = package_graph('config PACKAGE_kmod-tls\n    tristate "tls"\n'
                              'config OPENSSL_KTLS\n    bool "ktls"\n'
                              '    select PACKAGE_kmod-tls\n    depends on PACKAGE_libopenssl\n')
        self.assertEqual(graph["OPENSSL_KTLS"], {"PACKAGE_libopenssl"})
        self.assertEqual(graph["PACKAGE_kmod-tls"], {"OPENSSL_KTLS"})
        self.assertNotIn("PACKAGE_OPENSSL_KTLS", graph)

    def test_build218_four_ordinary_native_projection_preserves_all_exact_12_edges(self):
        graph = require_build218_witnesses(latest218_fixture(MAIN1DDA6E9_TOKENS, False),
                                           MAIN1DDA6E9_TOKENS, False)
        # The exact raw L2TP condition also references the unavailable target
        # symbol; retain it rather than simplify the property to a package edge.
        self.assertEqual({(a, b) for a, targets in graph.items() for b in targets},
                         set(BUILD218_NATIVE_EDGES) | {
                             ("PACKAGE_kmod-qca-nss-drv-l2tpv2", "TARGET_qualcommax")})
        self.assertEqual(len(BUILD218_NATIVE_EDGES), 12)
        self.assertEqual(set(cycle_path(graph)), {a for a, _ in BUILD218_NATIVE_EDGES})
        self.assertIn("OPENSSL_KTLS", graph)
        self.assertNotIn("PACKAGE_OPENSSL_KTLS", graph)

    def test_build218_native_projection_cycle_is_structural_for_n_m_y_defaults(self):
        for value in ("n", "m", "y"):
            with self.subTest(default=value):
                text = re.sub(r'(?m)^(    (?:bool|tristate) "[^"]+")$',
                              r'\1\n    default ' + value,
                              latest218_fixture(MAIN1DDA6E9_TOKENS, False))
                graph = require_build218_witnesses(text, MAIN1DDA6E9_TOKENS, False)
                self.assertTrue(cycle_path(graph))

    def test_build218_ten_return_roots_have_complete_witnesses_in_original_four_state(self):
        graph = require_build218_witnesses(latest218_fixture(MAIN1DDA6E9_TOKENS), MAIN1DDA6E9_TOKENS)
        for root, tail in BUILD218_RETURN_TAILS.items():
            with self.subTest(root=root):
                path = BUILD218_COMMON_PATH + tail + ("PACKAGE_r3g-ui",)
                for a, b in zip(path, path[1:]):
                    self.assertIn(b, graph[a])
        self.assertTrue(cycle_path(graph))

    def test_build218_single_ddns_flip_still_keeps_all_other_nine_return_witnesses(self):
        tokens = ["ddns-scripts" if t == "+ddns-scripts" else t for t in MAIN1DDA6E9_TOKENS]
        graph = require_build218_witnesses(latest218_fixture(tokens), tokens)
        self.assertNotIn("PACKAGE_r3g-ui", graph["PACKAGE_ddns-scripts"])
        remaining = set()
        for root, tail in BUILD218_RETURN_TAILS.items():
            if root == "ddns-scripts":
                continue
            path = BUILD218_COMMON_PATH + tail + ("PACKAGE_r3g-ui",)
            for a, b in zip(path, path[1:]):
                self.assertIn(b, graph[a])
            remaining.add(root)
        self.assertEqual(remaining, BUILD218_RETURN_ROOTS - {"ddns-scripts"})
        self.assertEqual(len(remaining), 9)
        self.assertTrue(cycle_path(graph))

    def test_build218_candidate_only_changes_ten_ui_directions_in_partial_projection(self):
        old = require_build218_witnesses(latest218_fixture(MAIN1DDA6E9_TOKENS), MAIN1DDA6E9_TOKENS)
        candidate = require_build218_witnesses(latest218_fixture(recipe_tokens(ROOT)), UI_TOKENS)
        self.assertEqual(set(old), set(candidate))
        self.assertTrue(cycle_path(old))
        self.assertEqual(cycle_path(candidate), [])  # PARTIAL WITNESSES ONLY, not native/full graph.
        for symbol in old:
            before, after = set(old[symbol]), set(candidate[symbol])
            if symbol in {"PACKAGE_" + name for name in BUILD218_RETURN_ROOTS}:
                before.remove("PACKAGE_r3g-ui")
            if symbol == "PACKAGE_r3g-ui":
                after -= {"PACKAGE_" + name for name in BUILD218_RETURN_ROOTS}
            self.assertEqual(before, after, symbol)
        self.assertIn("PACKAGE_kmod-ppp", candidate["PACKAGE_r3g-ui"])

    def test_build218_restoring_each_single_return_select_still_fails(self):
        for root, tail in BUILD218_RETURN_TAILS.items():
            with self.subTest(root=root):
                tokens = ["+" + root if t == root else t for t in UI_TOKENS]
                graph = require_build218_witnesses(latest218_fixture(tokens), tokens)
                path = BUILD218_COMMON_PATH + tail + ("PACKAGE_r3g-ui",)
                for a, b in zip(path, path[1:]):
                    self.assertIn(b, graph[a])
                self.assertTrue(cycle_path(graph))
                with tempfile.TemporaryDirectory() as temporary:
                    self.write_recipe(temporary, "DEPENDS:=" + " ".join(tokens))
                    with self.assertRaisesRegex(ValueError, "mixed UI dependency contract"):
                        recipe_tokens(temporary)

    def test_build218_missing_any_observed_node_or_statement_is_not_a_passing_fixture(self):
        for tokens in (MAIN1DDA6E9_TOKENS, UI_TOKENS):
            text = latest218_fixture(tokens)
            properties = build218_properties(tokens, True)
            blocks = re.findall(r"(?ms)^config ([A-Za-z0-9_+.-]+)\n(.*?)(?=^config |\Z)", text)
            for name, block in blocks:
                whole = "config " + name + "\n" + block
                with self.subTest(node=name, removed=True), self.assertRaisesRegex(ValueError, "incomplete observed"):
                    require_build218_witnesses(text.replace(whole, "", 1), tokens)
                for statement in properties[name]:
                    with self.subTest(node=name, statement=statement), self.assertRaisesRegex(ValueError, "incomplete observed"):
                        changed = whole.replace("    " + statement + "\n", "", 1)
                        require_build218_witnesses(text.replace(whole, changed, 1), tokens)
            with self.assertRaisesRegex(ValueError, "incomplete observed"):
                require_build218_witnesses(text.replace("OPENSSL_KTLS", "PACKAGE_OPENSSL_KTLS"), tokens)

    def test_build218_conditional_properties_are_preserved_and_external_closures_unknown(self):
        text = latest218_fixture(UI_TOKENS)
        graph = require_build218_witnesses(text, UI_TOKENS)
        definitions = set(re.findall(r"(?m)^config ([A-Za-z0-9_+.-]+)$", text))
        self.assertEqual(set(graph) - definitions, BUILD218_UNRESOLVED_EXTERNALS)
        # Do not turn missing includes or unmodeled direct roots into completed leaves.
        self.assertNotIn("PACKAGE_uhttpd", graph)
        self.assertNotIn("PACKAGE_libc", graph)
        for statement in ("select PACKAGE_libopenssl if LIBCURL_OPENSSL",
                          "select PACKAGE_strongswan-mod-openssl if TARGET_airoha_an7581",
                          "depends on !(PACKAGE_kmod-tls) || PACKAGE_kmod-tls"):
            self.assertIn(statement, text)
            with self.assertRaisesRegex(ValueError, "incomplete observed"):
                require_build218_witnesses(text.replace(statement, statement.split(" if ")[0] + " # changed"), UI_TOKENS)

    def test_prepare_keeps_both_fatal_cycle_gates(self):
        source = (ROOT / "scripts/prepare.sh").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"(?m)^    checked_defconfig (\w+)$", source), ["initialize", "prune"])
        self.assertIn("/error: recursive dependency detected/ { cycle = 1 }", source)
        self.assertIn("END { if (cycle) exit 1 }", source)

    def test_restoring_any_wireguard_recipe_dependency_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            for name in ("wireguard-tools", "kmod-wireguard"):
                for token in (name, "+" + name, "+IPV6:" + name):
                    with self.subTest(token=token):
                        self.write_recipe(temporary, "DEPENDS:=" + " ".join([*UI_TOKENS, token]))
                        with self.assertRaisesRegex(ValueError, "mixed UI dependency contract"):
                            recipe_tokens(temporary)

    def test_wireguard_seed_exclusions_reject_y_and_m_without_banning_shared_dependencies(self):
        seed = POLICY["parse_config"](ROOT / "config/r3g.config")
        for name in ("wireguard-tools", "kmod-wireguard"):
            key = "CONFIG_PACKAGE_" + name
            self.assertEqual(seed[key], "n")
            for value in ("y", "m"):
                with self.subTest(package=name, value=value):
                    errors = POLICY["verify"]({**seed, key: value}, seed=seed)["errors"]
                    self.assertIn("forbidden package selected: " + name, errors)
                    self.assertIn("seed exclusion reselected: " + key, errors)
        for name in POLICY["WIREGUARD_DEPS"]:
            self.assertNotIn("CONFIG_PACKAGE_" + name, seed)
            self.assertFalse(POLICY["forbidden_package"](name))

    @unittest.skipUnless(os.environ.get("R3G_KCONFIG_CONF"), "set R3G_KCONFIG_CONF for the pinned native Kconfig parser")
    def test_legacy_and_build206_212_reduced_fixtures_with_supplied_native_kconfig(self):
        executable = str(Path(os.environ["R3G_KCONFIG_CONF"]).resolve(strict=True))
        with tempfile.TemporaryDirectory() as temporary:
            cases = (
                ("legacy-all-selected", complete_fixture(ui_kconfig(["+" + name for name in UI_DEPS])), True, False),
                ("legacy-ppp-only-ordinary", complete_fixture(ui_kconfig([
                    "+pptpd" if t == "pptpd" else t for t in MAIN1DDA6E9_TOKENS])), True, False),
                ("legacy-candidate", complete_fixture(ui_kconfig(MAIN1DDA6E9_TOKENS)), False, True),
                ("build206-main18291b4-all-n", latest206_fixture(MAIN18291B4_TOKENS), True, False),
                ("build206-main18291b4-seeded", latest206_fixture(MAIN18291B4_TOKENS), True, True),
                ("build206-round2-three-ordinary", latest206_fixture(MAIN20B0934_TOKENS), False, True),
                ("build206-candidate", latest206_fixture(MAIN1DDA6E9_TOKENS), False, True),
                ("build212-main20b0934-all-n", latest212_fixture(MAIN20B0934_TOKENS), True, False),
                ("build212-main20b0934-seeded", latest212_fixture(MAIN20B0934_TOKENS), True, True),
                ("build212-four-ordinary", latest212_fixture(MAIN1DDA6E9_TOKENS), False, True),
                ("build212-upnp-only-reverted", latest212_fixture([
                    "+miniupnpd-nftables" if t == "miniupnpd-nftables" else t for t in MAIN1DDA6E9_TOKENS]), True, True),
                ("fourteen-candidate-legacy", complete_fixture(fixed_ui_kconfig()), False, True),
                ("fourteen-candidate-build206", latest206_fixture(recipe_tokens(ROOT)), False, True),
                ("fourteen-candidate-build212", latest212_fixture(recipe_tokens(ROOT)), False, True),
            )
            for label, text, cyclic, selected in cases:
                root = Path(temporary) / label
                root.mkdir()
                (root / "Kconfig").write_bytes(text.encode("ascii"))
                symbols = set(re.findall(r"^config (PACKAGE_[A-Za-z0-9_+.-]+)$", text, re.M))
                seed = {symbol: "n" for symbol in symbols}
                if selected:
                    seed.update({"PACKAGE_" + name: "y" for name in ["r3g-ui", "libc", *UI_DEPS]})
                (root / "seed").write_bytes("".join(
                    f"# CONFIG_{symbol} is not set\n" if value == "n" else f"CONFIG_{symbol}=y\n"
                    for symbol, value in sorted(seed.items())).encode("ascii"))
                process = subprocess.run([executable, "--defconfig=seed", "Kconfig"], cwd=root,
                                         env={**os.environ, "KCONFIG_CONFIG": ".config"},
                                         capture_output=True, text=True, timeout=30)
                output = process.stdout + process.stderr
                if cyclic:
                    self.assertIn("recursive dependency detected", output)
                else:
                    self.assertEqual(process.returncode, 0, output)
                    self.assertNotIn("recursive dependency detected", output)
                    config = POLICY["parse_config"](root / ".config")
                    for name in ["r3g-ui", *UI_DEPS]:
                        self.assertEqual(config.get("CONFIG_PACKAGE_" + name), "y")


if __name__ == "__main__":
    unittest.main()
