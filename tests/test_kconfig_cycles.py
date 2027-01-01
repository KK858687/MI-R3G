#!/usr/bin/env python3
"""Offline reduced-graph regressions for PPP and Build206/212 NSS return paths.

The reduced graphs cover legacy pinned PPP/PPTPD constraints and the nine edges
reported by Build206 and Build212, not the complete LEDE package graph. They deliberately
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
REVIEWED_ORDINARY = {"ppp", "pptpd", "miniupnpd-nftables", "strongswan"}
UI_TOKENS = sorted(name if name in REVIEWED_ORDINARY else "+" + name for name in UI_DEPS)
MAIN20B0934_TOKENS = sorted("+strongswan" if token == "strongswan" else token for token in UI_TOKENS)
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


def package_graph(text):
    """Read only the direct select/depends edges in this reduced fixture."""
    graph, current = {}, None
    for line in text.splitlines():
        match = re.fullmatch(r"config (PACKAGE_[A-Za-z0-9_+.-]+)", line)
        if match:
            current = match[1]
            graph.setdefault(current, set())
            continue
        line = line.strip()
        if current and line.startswith("depends on "):
            for symbol in re.findall(r"PACKAGE_[A-Za-z0-9_+.-]+", line):
                graph.setdefault(symbol, set())
                graph[current].add(symbol)
        elif current and line.startswith("select "):
            symbol = line.split()[1]
            graph.setdefault(symbol, set()).add(current)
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


class KconfigCycleTests(unittest.TestCase):
    def write_recipe(self, root, declaration):
        path = Path(root) / "package/r3g-ui/Makefile"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("define Package/r3g-ui\n  " + declaration + "\nendef\n", encoding="utf-8")
        return path

    def test_repository_uses_exact_four_reviewed_ordinary_prerequisites(self):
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
        tokens = ["+pptpd" if token == "pptpd" else token for token in UI_TOKENS]
        graph = package_graph(complete_fixture(ui_kconfig(tokens)))
        self.assertEqual(set(cycle_path(graph)), {"PACKAGE_r3g-ui", "PACKAGE_ppp", "PACKAGE_pptpd"})

    def test_reviewed_ui_edges_break_legacy_reduced_ppp_cycle_without_hiding_packages(self):
        old = package_graph(complete_fixture(ui_kconfig(["+" + name for name in UI_DEPS])))
        fixed = package_graph(complete_fixture(fixed_ui_kconfig()))
        self.assertTrue(set(old) <= set(fixed))
        self.assertEqual(cycle_path(fixed), [])
        self.assertEqual(fixed["PACKAGE_r3g-ui"], {"PACKAGE_ppp", "PACKAGE_pptpd", "PACKAGE_ppp-multilink",
                                                "PACKAGE_miniupnpd-nftables", "PACKAGE_strongswan"})
        for token in UI_TOKENS:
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
                         {t.lstrip("+") for t in UI_TOKENS})

    def test_build206_recursion_is_structural_even_with_all_defaults_disabled(self):
        for value in ("n", "m", "y"):
            for tokens, cyclic in ((MAIN18291B4_TOKENS, True), (UI_TOKENS, False)):
                with self.subTest(default=value, cyclic=cyclic):
                    text = re.sub(r'(?m)^(    tristate "[^"]+")$', r'\1\n    default ' + value,
                                  latest206_fixture(tokens))
                    self.assertEqual(bool(cycle_path(package_graph(text))), cyclic)

    def test_flipping_only_upnp_back_to_select_restores_known_build206_cycle_and_fails_recipe_contract(self):
        tokens = ["+miniupnpd-nftables" if t == "miniupnpd-nftables" else t for t in UI_TOKENS]
        self.assertEqual(set(tokens) ^ set(UI_TOKENS), {"miniupnpd-nftables", "+miniupnpd-nftables"})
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
        fixed = package_graph(latest212_fixture(recipe_tokens(ROOT)))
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
        self.assertEqual(len(UI_TOKENS), 47)
        self.assertEqual(len([token for token in UI_TOKENS if token.startswith("+")]), 43)
        self.assertEqual({t.lstrip("+") for t in MAIN20B0934_TOKENS},
                         {t.lstrip("+") for t in UI_TOKENS})

    def test_flipping_only_strongswan_back_to_select_restores_build212_cycle_and_fails_recipe_contract(self):
        tokens = ["+strongswan" if t == "strongswan" else t for t in UI_TOKENS]
        self.assertEqual(sorted(tokens), MAIN20B0934_TOKENS)
        self.assertEqual(set(cycle_path(package_graph(latest212_fixture(tokens)))),
                         {"PACKAGE_" + source for source, _ in BUILD212_CYCLE_EDGES})
        with tempfile.TemporaryDirectory() as temporary:
            self.write_recipe(temporary, "DEPENDS:=" + " ".join(tokens))
            with self.assertRaisesRegex(ValueError, "mixed UI dependency contract"):
                recipe_tokens(temporary)

    def test_build212_recursion_is_structural_even_with_all_defaults_disabled(self):
        for value in ("n", "m", "y"):
            for tokens, cyclic in ((MAIN20B0934_TOKENS, True), (UI_TOKENS, False)):
                with self.subTest(default=value, cyclic=cyclic):
                    text = re.sub(r'(?m)^(    tristate "[^"]+")$', r'\1\n    default ' + value,
                                  latest212_fixture(tokens))
                    self.assertEqual(bool(cycle_path(package_graph(text))), cyclic)

    def test_prepare_keeps_both_fatal_cycle_gates(self):
        source = (ROOT / "scripts/prepare.sh").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"(?m)^    checked_defconfig (\w+)$", source), ["initialize", "prune"])
        self.assertIn("/error: recursive dependency detected/ { cycle = 1 }", source)
        self.assertIn("END { if (cycle) exit 1 }", source)

    @unittest.skipUnless(os.environ.get("R3G_KCONFIG_CONF"), "set R3G_KCONFIG_CONF for the pinned native Kconfig parser")
    def test_legacy_and_build206_212_reduced_fixtures_with_supplied_native_kconfig(self):
        executable = str(Path(os.environ["R3G_KCONFIG_CONF"]).resolve(strict=True))
        with tempfile.TemporaryDirectory() as temporary:
            cases = (
                ("legacy-all-selected", complete_fixture(ui_kconfig(["+" + name for name in UI_DEPS])), True, False),
                ("legacy-ppp-only-ordinary", complete_fixture(ui_kconfig([
                    "+pptpd" if t == "pptpd" else t for t in UI_TOKENS])), True, False),
                ("legacy-candidate", complete_fixture(fixed_ui_kconfig()), False, True),
                ("build206-main18291b4-all-n", latest206_fixture(MAIN18291B4_TOKENS), True, False),
                ("build206-main18291b4-seeded", latest206_fixture(MAIN18291B4_TOKENS), True, True),
                ("build206-round2-three-ordinary", latest206_fixture(MAIN20B0934_TOKENS), False, True),
                ("build206-candidate", latest206_fixture(recipe_tokens(ROOT)), False, True),
                ("build212-main20b0934-all-n", latest212_fixture(MAIN20B0934_TOKENS), True, False),
                ("build212-main20b0934-seeded", latest212_fixture(MAIN20B0934_TOKENS), True, True),
                ("build212-four-ordinary", latest212_fixture(recipe_tokens(ROOT)), False, True),
                ("build212-upnp-only-reverted", latest212_fixture([
                    "+miniupnpd-nftables" if t == "miniupnpd-nftables" else t for t in UI_TOKENS]), True, True),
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
