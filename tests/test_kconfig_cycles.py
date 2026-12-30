#!/usr/bin/env python3
"""Offline dependency-direction regressions, not a full LEDE/firmware build.

The reduced graph quotes the first cycle from CI 52810020779-1. It deliberately
does not evaluate .config values: disabled symbols still participate in Kconfig
recursion checks. This graph fixture is not a replacement for the pinned Perl
metadata generator, the two checked defconfig passes, or a target build.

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

# These are the relevant generated edges recorded in the user's diagnostic ZIP,
# not a reconstruction of the complete (unavailable) tmp/.packageinfo file.
PINNED_CYCLE_KCONFIG = """mainmenu "Reduced R3G dependency fixture"

config PACKAGE_iptables
    tristate "iptables"

config PACKAGE_ip6tables
    tristate "ip6tables"
    select PACKAGE_iptables

config PACKAGE_miniupnpd-iptables
    tristate "miniupnpd-iptables"
    select PACKAGE_ip6tables
    depends on m || (PACKAGE_miniupnpd-nftables != y)

config PACKAGE_miniupnpd-nftables
    tristate "miniupnpd-nftables"

config PACKAGE_kmod-ppp
    tristate "kmod-ppp"

config PACKAGE_kmod-qca-nss-drv-l2tpv2
    tristate "kmod-qca-nss-drv-l2tpv2"
    select PACKAGE_kmod-ppp
    depends on PACKAGE_kmod-qca-nss-drv

config PACKAGE_kmod-qca-nss-drv
    tristate "kmod-qca-nss-drv"

config PACKAGE_kmod-qca-nss-ecm
    tristate "kmod-qca-nss-ecm"
    select PACKAGE_kmod-qca-nss-drv
    depends on PACKAGE_iptables

"""
OLD_UI_KCONFIG = """config PACKAGE_r3g-ui
    tristate "r3g-ui"
    select PACKAGE_libc
    select PACKAGE_miniupnpd-nftables
    depends on PACKAGE_kmod-ppp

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


def fixed_ui_kconfig():
    # A plain dependency does not recursively import the dependency's own
    # prerequisites in pinned mconf_depends(). PKG_FIXUP_DEPENDS adds +libc.
    dependencies = POLICY["verify_ui_recipe"](ROOT)
    text = "config PACKAGE_r3g-ui\n    tristate \"r3g-ui\"\n    select PACKAGE_libc\n"
    text += "".join("    depends on PACKAGE_" + name + "\n" for name in dependencies)
    return text + "\n"


def complete_fixture(ui):
    text = PINNED_CYCLE_KCONFIG + ui
    defined = set(re.findall(r"^config (PACKAGE_[A-Za-z0-9_+.-]+)$", text, re.M))
    referenced = set(re.findall(r"PACKAGE_[A-Za-z0-9_+.-]+", text))
    for symbol in sorted(referenced - defined):
        text += f'config {symbol}\n    tristate "{symbol}"\n\n'
    return text


class KconfigCycleTests(unittest.TestCase):
    def write_recipe(self, root, declaration):
        path = Path(root) / "package/r3g-ui/Makefile"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("define Package/r3g-ui\n  " + declaration + "\nendef\n", encoding="utf-8")
        return path

    def test_repository_uses_only_ordinary_concrete_ui_prerequisites(self):
        self.assertEqual(sorted(POLICY["verify_ui_recipe"](ROOT)), UI_DEPS)

    def test_all_ui_prerequisites_still_have_explicit_seed_selections(self):
        seed = POLICY["parse_config"](ROOT / "config/r3g.config")
        for name in UI_DEPS:
            with self.subTest(package=name):
                self.assertEqual(seed.get("CONFIG_PACKAGE_" + name), "y")
                self.assertFalse(POLICY["forbidden_package"](name))

    def test_every_reverse_select_is_rejected_before_kconfig(self):
        with tempfile.TemporaryDirectory() as temporary:
            for name in UI_DEPS:
                with self.subTest(package=name):
                    tokens = [("+" if dependency == name else "") + dependency for dependency in UI_DEPS]
                    self.write_recipe(temporary, "DEPENDS:=" + " ".join(tokens))
                    with self.assertRaisesRegex(ValueError, "ordinary runtime prerequisites"):
                        POLICY["verify_ui_recipe"](temporary)

    def test_recipe_requires_exact_dependency_set_and_assignment(self):
        good = " ".join(UI_DEPS)
        invalid = ["", " ".join(UI_DEPS[1:]), good + " " + UI_DEPS[0], good + " iptables",
                   good.replace("miniupnpd-nftables", "IPV6:miniupnpd-nftables")]
        with tempfile.TemporaryDirectory() as temporary:
            for tokens in invalid:
                with self.subTest(tokens=tokens):
                    self.write_recipe(temporary, "DEPENDS:=" + tokens)
                    with self.assertRaises(ValueError):
                        POLICY["verify_ui_recipe"](temporary)
            for assignment in ("=", "+=", "?="):
                with self.subTest(assignment=assignment):
                    self.write_recipe(temporary, "DEPENDS" + assignment + good)
                    with self.assertRaises(ValueError):
                        POLICY["verify_ui_recipe"](temporary)
            self.write_recipe(temporary, "DEPENDS:=" + good + "\n  DEPENDS+=+iptables")
            with self.assertRaises(ValueError):
                POLICY["verify_ui_recipe"](temporary)

    def test_recipe_continuations_preserve_plain_dependencies(self):
        with tempfile.TemporaryDirectory() as temporary:
            self.write_recipe(temporary, "DEPENDS:=" + (" \\" + "\n           ").join(UI_DEPS))
            self.assertEqual(POLICY["verify_ui_recipe"](temporary), UI_DEPS)

    def test_missing_or_duplicate_recipe_stanza_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(ValueError):
                POLICY["verify_ui_recipe"](temporary)
            recipe = self.write_recipe(temporary, "DEPENDS:=" + " ".join(UI_DEPS))
            recipe.write_text(recipe.read_text(encoding="utf-8") * 2, encoding="utf-8")
            with self.assertRaises(ValueError):
                POLICY["verify_ui_recipe"](temporary)

    def test_metadata_allows_only_pinned_implicit_libc_select(self):
        plain = " ".join(UI_DEPS)
        for declaration in (plain, "+libc " + plain):
            POLICY["verify_ui_metadata"]({"r3g-ui": {"Depends": declaration}})
        invalid = ["", plain + " libc", "+libc +libc " + plain, plain + " +iptables",
                   " ".join(UI_DEPS[1:]), plain + " " + UI_DEPS[0],
                   plain.replace("ppp ", "IPV6:ppp ")]
        invalid += [" ".join(("+" if name == dependency else "") + name for name in UI_DEPS)
                    for dependency in UI_DEPS]
        for declaration in invalid:
            with self.subTest(declaration=declaration), self.assertRaisesRegex(ValueError, "ordinary runtime prerequisites"):
                POLICY["verify_ui_metadata"]({"r3g-ui": {"Depends": declaration}})

    def test_normalization_does_not_write_after_stale_mixed_metadata(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config, seed, metadata = (root / name for name in (".config", "seed", ".packageinfo"))
            config.write_bytes(b"# existing work must remain unchanged\n")
            seed.write_bytes(b"")
            old = " ".join(name if name in {"ppp", "pptpd"} else "+" + name for name in UI_DEPS)
            metadata.write_bytes(("Source-Makefile: package/r3g-ui/Makefile\nPackage: r3g-ui\n"
                                  "Depends: +libc " + old + "\n@@\n").encode("ascii"))
            for initialize in (False, True):
                with self.subTest(initialize=initialize), self.assertRaises(ValueError):
                    POLICY["normalize"](config, seed, metadata, initialize)
                self.assertEqual(config.read_bytes(), b"# existing work must remain unchanged\n")

    def test_plain_dependencies_keep_runtime_closure_enforcement(self):
        selected = {"CONFIG_PACKAGE_" + name: "y" for name in ["r3g-ui", "libc", *UI_DEPS]}
        packages = {"r3g-ui": {"Depends": "+libc " + " ".join(UI_DEPS)}}
        checked, errors = POLICY["audit_dependencies"](selected, packages)
        self.assertEqual(errors, [])
        self.assertEqual(checked, len(UI_DEPS) + 1)
        for name in UI_DEPS:
            with self.subTest(package=name):
                _, errors = POLICY["audit_dependencies"]({**selected, "CONFIG_PACKAGE_" + name: "n"}, packages)
                self.assertIn("dependency closure: r3g-ui requires " + name + "=y (or a selected provider)", errors)

    def test_diagnostic_cycle_includes_unselected_iptables_and_nss(self):
        graph = package_graph(complete_fixture(OLD_UI_KCONFIG))
        cycle = cycle_path(graph)
        self.assertEqual(set(cycle), {"PACKAGE_" + name for name in (
            "iptables", "ip6tables", "miniupnpd-iptables", "miniupnpd-nftables", "r3g-ui", "kmod-ppp",
            "kmod-qca-nss-drv-l2tpv2", "kmod-qca-nss-drv", "kmod-qca-nss-ecm")})
        seed = POLICY["parse_config"](ROOT / "config/r3g.config")
        for symbol in cycle:
            if symbol not in {"PACKAGE_r3g-ui", "PACKAGE_miniupnpd-nftables", "PACKAGE_kmod-ppp"}:
                self.assertEqual(seed.get("CONFIG_" + symbol, "n"), "n")
        # Removing selected values does not remove structural graph edges.
        self.assertTrue(cycle_path(graph))

    def test_plain_ui_edges_break_reduced_cycle_without_hiding_packages(self):
        old = package_graph(complete_fixture(OLD_UI_KCONFIG))
        fixed = package_graph(complete_fixture(fixed_ui_kconfig()))
        self.assertTrue(set(old) <= set(fixed))
        self.assertEqual(cycle_path(fixed), [])
        self.assertEqual(fixed["PACKAGE_r3g-ui"], {"PACKAGE_" + name for name in UI_DEPS})
        self.assertIn("PACKAGE_miniupnpd-nftables", fixed["PACKAGE_miniupnpd-iptables"])
        self.assertIn("PACKAGE_iptables", fixed["PACKAGE_kmod-qca-nss-ecm"])

    def test_prepare_checks_recipe_before_checkout_and_keeps_both_cycle_gates(self):
        source = (ROOT / "scripts/prepare.sh").read_text(encoding="utf-8")
        self.assertLess(source.index("m['verify_ui_recipe'](m['ROOT'])"),
                        source.index('checkout_locked "$BUILD_DIR"'))
        self.assertEqual(source.count("\n    checked_defconfig\n"), 2)
        self.assertIn("/error: recursive dependency detected/ { cycle = 1 }", source)
        self.assertIn("END { if (cycle) exit 1 }", source)

    @unittest.skipUnless(os.environ.get("R3G_KCONFIG_CONF"), "set R3G_KCONFIG_CONF for the pinned native Kconfig parser")
    def test_reduced_fixture_with_supplied_native_kconfig(self):
        executable = str(Path(os.environ["R3G_KCONFIG_CONF"]).resolve(strict=True))
        with tempfile.TemporaryDirectory() as temporary:
            for label, ui in (("old", OLD_UI_KCONFIG), ("fixed", fixed_ui_kconfig())):
                root = Path(temporary) / label
                root.mkdir()
                text = complete_fixture(ui)
                (root / "Kconfig").write_bytes(text.encode("ascii"))
                symbols = set(re.findall(r"^config (PACKAGE_[A-Za-z0-9_+.-]+)$", text, re.M))
                seed = {symbol: "n" for symbol in symbols}
                if label == "fixed":
                    seed.update({"PACKAGE_" + name: "y" for name in ["r3g-ui", "libc", *UI_DEPS]})
                (root / "seed").write_bytes("".join(
                    f"# CONFIG_{symbol} is not set\n" if value == "n" else f"CONFIG_{symbol}=y\n"
                    for symbol, value in sorted(seed.items())).encode("ascii"))
                process = subprocess.run([executable, "--defconfig=seed", "Kconfig"], cwd=root,
                                         env={**os.environ, "KCONFIG_CONFIG": ".config"},
                                         capture_output=True, text=True, timeout=30)
                output = process.stdout + process.stderr
                if label == "old":
                    self.assertIn("recursive dependency detected", output)
                else:
                    self.assertEqual(process.returncode, 0, output)
                    self.assertNotIn("recursive dependency detected", output)
                    config = POLICY["parse_config"](root / ".config")
                    for name in ["r3g-ui", *UI_DEPS]:
                        self.assertEqual(config.get("CONFIG_PACKAGE_" + name), "y")


if __name__ == "__main__":
    unittest.main()
