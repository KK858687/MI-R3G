"""Real patch application and test-only WAN fixture contracts, not target links."""

import hashlib
from collections import defaultdict
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests/fixtures/miniupnpd-test-bindings"
PATCH = ROOT / "patches/miniupnpd/930-r3g-test-wan-bindings.patch"
BASE_PATCH = ROOT / "patches/miniupnpd/925-r3g-mapping-wan.patch"
# Exact original miniupnpd-2.3.11 release archive members, not regenerated code.
# Archive SHA256: 91994b127da735b2c97f19992e34420648c0e8c4ace8a4bcb0596e7685c48678
ORIGINAL_SHA256 = {
    "LICENSE": "ae63874b77b3d9c58ab99b2d116d83dca5f8c79d3f7d16d6bf7c23068f640fb5",
    "Makefile.linux_nft": "b5cf1b8aa08b2798382970fa79534d91f9fac686ffc4c9a7b06552fcff2b3ad3",
    "common.mk": "8925176613c22f29f3e7daa963765ced3b294178207a9c3368da046999b29210",
    "testupnpdescgen.c": "6ec188fe799beaff1ae11e13d01975b926d5d8506d872bb975ebfa80957f470b",
    "testminissdp.c": "38598960ed0d8c82042b9bc0d9f719f4f4694b70d31483fd4dbbdf16fee4b91a",
    "testssdppktgen.c": "961ffcdbd7508f181285b32b63ccf2989dfeb025604aa086afb5363464264dfc",
    "testportinuse.c": "bcad45c8215ed9a95c465f1bcd82f237f60c75799be2bfaf5a3ad7cea1424c65",
    "teststun.c": "0797cb5f1e94c3634e16cb0778860ac905f40c53c952493bafb10be783c3fa78",
    "objects.mk": "286d720b7e781eb347a371be3de9c1905fb7274235aa72e147bc0f43ca9a2bbf",
    "upnpglobalvars.c": "936e559143eb4b5189a5f3441e57ffcfdf64fa3a1ca28b531a92df27e30bcf21",
    "upnpglobalvars.h": "44d2410e0a970b9e2c905abcc509cf842ba963bd9d5dea4ae167270ac395efed",
    "miniupnpd.c": "620cf13e5e62dffbdbba9f94eacb61b0891549c43ade0546e774f6f40b846444",
    "linux/ifacewatcher.c": "96a98bf832a384c3e7a9ecd458b6fcdc112f6d668d040651f14ab76226045a08",
}
TEST_SYMBOLS = {
    "testupnpdescgen.c": {
        "r3g_wan28_get", "r3g_wan28_ifname", "r3g_wan28_current",
        "r3g_wan28_count", "r3g_wan28_external",
        "r3g_wan28_uuid_wan", "r3g_wan28_uuid_wcd",
    },
    "testminissdp.c": {
        "r3g_wan28_get", "r3g_wan28_ssdp_skip",
        "r3g_wan28_uuid_wan", "r3g_wan28_uuid_wcd",
    },
}


def added_file(patch, name):
    """Obtain the actual complete header added by 925, never a mock header."""
    tail = patch.split("+++ b/" + name + "\n", 1)[1]
    block = re.split(r"(?m)^--- ", tail, maxsplit=1)[0]
    count = int(re.search(r"@@ -0,0 \+1,(\d+) @@", block)[1])
    lines = [line[1:] for line in block.splitlines() if line.startswith("+")]
    if len(lines) != count:
        raise ValueError("incomplete added source file: " + name)
    return "\n".join(lines) + "\n"


def fixture_block(source):
    begin = source.index("/* TEST-ONLY WAN bindings:")
    end = source.index("/* END TEST-ONLY WAN bindings. */", begin)
    return source[begin:end]


def signature(source, name):
    match = re.search(
        r"(const\s+struct\s+r3g_wan28\s*\*|const\s+char\s*\*|int)\s*"
        + re.escape(name) + r"\s*\(([^)]*)\)", source)
    if not match:
        raise AssertionError("missing typed signature: " + name)
    return tuple(re.sub(r"\s+", "", value) for value in match.groups())


class MakeObjects:
    """Expand this source's object-list subset, never run make/shell or ignore it.

    Includes and nested variable/filter-out expansion are evaluated. Conditions
    are deliberately a union (including TESTS=1); this is not a config evaluator.
    Unsupported syntax in an object expression raises rather than guessing.
    """

    def __init__(self, root):
        self.root = Path(root)
        self.variables = {"SRCDIR": "."}
        self.rules = defaultdict(list)
        self.includes = set()
        self.missing_includes = set()
        self.read(self.root / "Makefile.linux_nft")

    def expand(self, value, stack=()):
        while "$(" in value:
            begin = value.index("$(")
            depth, end = 1, begin + 2
            while depth and end < len(value):
                depth += (value[end] == "(") - (value[end] == ")")
                end += 1
            if depth:
                raise ValueError("unbalanced make expression")
            inner = value[begin + 2:end - 1]
            if inner.startswith("filter-out "):
                pattern, body = inner[len("filter-out "):].split(",", 1)
                patterns = self.expand(pattern, stack).split()
                words = self.expand(body, stack).split()
                if any("%" in word for word in patterns):
                    raise ValueError("unsupported make pattern")
                replacement = " ".join(word for word in words if word not in patterns)
            elif re.fullmatch(r"\w+", inner):
                if inner in stack:
                    raise ValueError("cyclic make variable")
                replacement = self.expand(self.variables.get(inner, ""), stack + (inner,))
            else:
                raise ValueError("unsupported make object expression: " + inner)
            value = value[:begin] + replacement + value[end:]
        return value

    def read(self, path):
        path = path.resolve()
        if path in self.includes:
            return
        if not path.is_file():
            self.missing_includes.add(path.name)
            return
        self.includes.add(path)
        for line in path.read_text(encoding="utf-8").replace("\\\n", " ").splitlines():
            if line.startswith("\t"):
                continue
            line = line.split("#", 1)[0].strip()
            if line.startswith("include "):
                for name in self.expand(line[8:]).split():
                    self.read(self.root / name)
                continue
            assignment = re.match(r"^(\w+)\s*([:+?]?=)\s*(.*)$", line)
            if assignment:
                name, operator, value = assignment.groups()
                if operator == "+=":
                    self.variables[name] = self.variables.get(name, "") + " " + value
                elif operator != "?=" or name not in self.variables:
                    relevant = name in {"SRCDIR", "BASEOBJS", "LNXOBJS", "NETFILTEROBJS",
                                        "OTHEROBJS", "ALLOBJS", "EXECUTABLES"}
                    self.variables[name] = self.expand(value) if operator == ":=" and relevant else value
                continue
            rule = re.match(r"^([\w-]+(?:\s+[\w-]+)*):\s*(.*)$", line)
            if rule:
                for target in rule[1].split():
                    self.rules[target].append(rule[2])

    def objects(self, target):
        words = self.expand(" ".join(self.rules[target])).split()
        if any("$" in word for word in words):
            raise ValueError("unexpanded object expression")
        return set(word for word in words if word.endswith(".o"))

    def enabled_tests(self):
        return [word for word in self.expand(self.variables["EXECUTABLES"]).split()
                if word.startswith("test")]


def without_comments(source):
    return re.sub(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
                  lambda match: '""' if match[0][0] in "\"'" else " ", source, flags=re.S)


def c_surface(source):
    """Token/depth-based external definitions and declarations, not a C linker.

    Preprocessor branches are conservatively unioned. Initializers, aggregates,
    static definitions, prototypes, function bodies and comma declarations are
    distinguished; strings/comments cannot create pretend symbol definitions.
    """
    source = without_comments(source)
    source = re.sub(r"(?m)^[ \t]*#.*$", "", source.replace("\\\n", " "))
    tokens = re.findall(r"[A-Za-z_]\w*|\d+|[^\s]", source)
    definitions, declarations = {}, {}

    def declaration(segment):
        if not segment or "typedef" in segment:
            return
        groups, group, depth = [], [], 0
        for token in segment:
            if token == "," and not depth:
                groups.append(group)
                group = []
            else:
                group.append(token)
            depth += token in ("(", "[", "{")
            depth -= token in (")", "]", "}")
        groups.append(group)
        base = None
        for group in groups:
            head = group[:group.index("=")] if "=" in group else group
            if "(" in head:
                continue  # prototype or macro declaration, not a data definition
            identifiers, depth = [], 0
            for i, token in enumerate(head):
                if token in ("[", "{"):
                    depth += 1
                elif token in ("]", "}"):
                    depth -= 1
                elif not depth and re.fullmatch(r"[A-Za-z_]\w*", token):
                    identifiers.append((i, token))
            if not identifiers:
                continue
            index, name = identifiers[-1]
            if (index == 0 and base is None) or (index == 1 and head[0] in ("struct", "union", "enum")):
                continue
            if base is None:
                base = [token for token in head[:index] if token not in ("extern", "static")]
            record = {"kind": "variable", "type": "".join(base)}
            if "extern" in segment:
                declarations[name] = record
            elif "static" not in segment:
                definitions[name] = record

    begin, i = 0, 0
    while i < len(tokens):
        token = tokens[i]
        if token == ";":
            declaration(tokens[begin:i])
            begin = i + 1
        elif token == "{":
            prefix = tokens[begin:i]
            function = bool(prefix and prefix[-1] == ")" and "=" not in prefix)
            if function and "(" in prefix:
                opening = prefix.index("(")
                name = prefix[opening - 1]
                if "static" not in prefix and re.fullmatch(r"[A-Za-z_]\w*", name):
                    definitions[name] = {"kind": "function", "type": "".join(prefix[:opening - 1])}
            depth = 1
            i += 1
            while i < len(tokens) and depth:
                depth += (tokens[i] == "{") - (tokens[i] == "}")
                i += 1
            if function:
                begin = i
            continue
        i += 1
    return {"definitions": definitions, "extern_variables": declarations}


def recursive_local_includes(root, entry):
    """Follow actual quoted includes, including .inc and their nested headers."""
    root = Path(root).resolve()
    visited, missing = set(), set()

    def visit(path):
        path = path.resolve()
        if path in visited:
            return
        if not path.is_relative_to(root):
            raise ValueError("local include escaped source tree")
        visited.add(path)
        source = re.sub(r"/\*.*?\*/|//[^\n]*", "", path.read_text(encoding="utf-8"), flags=re.S)
        for name in re.findall(r'(?m)^\s*#\s*include\s*"([^"\n]+)"', source):
            candidates = (path.parent / name, root / name)
            child = next((candidate for candidate in candidates if candidate.is_file()), None)
            if child is None:
                missing.add(name)
            else:
                visit(child)
    visit(Path(entry))
    return visited, missing


def audit_real_tree(root):
    """Static closure evidence for full checksum-pinned, patched archive sources.

    This checks project-defined objects/data and excluded-main exports. It does
    not preprocess conditional branches, resolve external libraries or link.
    """
    root = Path(root)
    make = MakeObjects(root)
    daemon = make.objects("miniupnpd")
    main_exports = c_surface((root / "miniupnpd.c").read_text(encoding="utf-8"))["definitions"]
    wan_interface = set(re.findall(r"\br3g_wan28_\w+\b", (root / "r3g_wan28.h").read_text(encoding="utf-8")))
    result = {"level": "static source audit, NOT a compiler/link result",
              "enabled_tests": make.enabled_tests(), "targets": {}}
    for target in ("testportinuse", "teststun"):
        objects = make.objects(target)
        expected = (daemon - {"miniupnpd.o"}) | {target + ".o"}
        if objects != expected:
            raise AssertionError("not the real daemon-minus-main closure: " + target)
        providers, declarations, implementation_text, all_files, missing = defaultdict(list), {}, [], set(), set()
        for obj in sorted(objects):
            candidates = [root / directory / (obj[:-2] + ".c")
                          for directory in ("", "linux", "netfilter_nft")]
            sources = [path for path in candidates if path.is_file()]
            if len(sources) != 1:
                raise AssertionError("ambiguous/missing source: " + obj)
            files, absent = recursive_local_includes(root, sources[0])
            all_files |= files
            missing |= absent
            for path in files:
                surface = c_surface(path.read_text(encoding="utf-8"))
                declarations.update(surface["extern_variables"])
                for name, record in surface["definitions"].items():
                    providers[name].append({"object": obj, "file": path.relative_to(root).as_posix(), **record})
                if path.suffix in (".c", ".inc"):
                    implementation_text.append(without_comments(path.read_text(encoding="utf-8")))
        identifiers = set(re.findall(r"\b[A-Za-z_]\w*\b", "\n".join(implementation_text)))
        duplicate_data = {name: records for name, records in providers.items()
                          if len({record["object"] for record in records}) > 1
                          and any(record["kind"] == "variable" for record in records)}
        absent_data = sorted((set(declarations) & identifiers) - set(providers))
        absent_main = sorted((set(main_exports) & identifiers) - set(providers) - {"main"})
        if duplicate_data or absent_data or absent_main:
            raise AssertionError({"target": target, "duplicate_data": duplicate_data,
                                  "unprovided_extern_data": absent_data,
                                  "referenced_excluded_main_exports": absent_main})
        if {record["object"] for record in providers["main"]} != {target + ".o"}:
            raise AssertionError("integration target must have exactly its own main")
        wan_providers = {name: providers.get(name, []) for name in sorted(wan_interface)}
        for name, records in wan_providers.items():
            if {record["file"] for record in records} != {"r3g_wan28.c"}:
                raise AssertionError("WAN binding must use its real implementation: " + name)
        signal = "should_send_public_address_change_notif"
        if providers[signal][0]["type"] != main_exports[signal]["type"]:
            raise AssertionError("wrong excluded-main signal flag type")
        result["targets"][target] = {
            "objects": sorted(objects), "object_count": len(objects),
            "recursive_local_files": sorted(path.relative_to(root).as_posix() for path in all_files),
            "missing_generated_local_includes": sorted(missing),
            "public_data_provider_count": sum(any(record["kind"] == "variable" for record in records)
                                              for records in providers.values()),
            "duplicate_data": duplicate_data, "unprovided_referenced_extern_data": absent_data,
            "unprovided_referenced_main_exports": absent_main,
            "signal_flag_provider": providers[signal],
            "main_provider": providers["main"],
            "public_wan_binding_providers": wan_providers,
            "excluded_main_exports": main_exports,
        }
    return result


class UpnpTestBindingsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.git = shutil.which("git")
        cls.header = added_file(BASE_PATCH.read_text(encoding="utf-8"), "r3g_wan28.h")

    def worktree(self):
        directory = tempfile.TemporaryDirectory(prefix="r3g-upnp-test-bindings-")
        self.addCleanup(directory.cleanup)
        path = Path(directory.name)
        for name in ORIGINAL_SHA256:
            (path / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(FIXTURES / name, path / name)
        return path

    def git_apply(self, directory, check=False):
        if not self.git:
            self.skipTest("requires real git on PATH")
        command = [self.git, "apply", "--whitespace=error-all"]
        if check:
            command.append("--check")
        return subprocess.run(command + [str(PATCH)], cwd=directory,
                              text=True, capture_output=True, timeout=30)

    def applied(self):
        directory = self.worktree()
        if not self.git:
            self.skipTest("requires real git on PATH")
        for name in ("900-r3g-control.patch", "925-r3g-mapping-wan.patch"):
            result = subprocess.run([self.git, "apply", "--include=Makefile.linux_nft",
                                     str(PATCH.parent / name)], cwd=directory,
                                    text=True, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
        for check in (True, False):
            result = self.git_apply(directory, check)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "", "no offsets/whitespace warnings accepted")
        return directory

    def test_exact_original_archive_fixtures(self):
        self.assertEqual({p.relative_to(FIXTURES).as_posix() for p in FIXTURES.rglob("*") if p.is_file()},
                         set(ORIGINAL_SHA256))
        for name, expected in ORIGINAL_SHA256.items():
            with self.subTest(name=name):
                self.assertEqual(hashlib.sha256((FIXTURES / name).read_bytes()).hexdigest(), expected)

    def test_real_git_apply_changes_only_four_test_sources_and_two_target_rules(self):
        directory = self.applied()
        changed = {name for name in ORIGINAL_SHA256
                   if (directory / name).read_bytes() != (FIXTURES / name).read_bytes()}
        allowed = set(TEST_SYMBOLS) | {"testportinuse.c", "teststun.c", "Makefile.linux_nft"}
        self.assertEqual(changed, allowed)
        patch_paths = re.findall(r"(?m)^\+\+\+ b/(.+)$", PATCH.read_text(encoding="utf-8"))
        self.assertEqual(set(patch_paths), allowed)
        self.assertEqual(len(patch_paths), 5)
        for name in TEST_SYMBOLS:
            source = (directory / name).read_text(encoding="utf-8")
            self.assertIn('#include "r3g_wan28.h"', source)
            block = fixture_block(source)
            self.assertNotRegex(block, r"\b(?:open|fopen|socket|sendto|system|r3g_wan28_init)\s*\(")
        for name in set(ORIGINAL_SHA256) - allowed:
            self.assertEqual((directory / name).read_bytes(), (FIXTURES / name).read_bytes())

    def test_changed_original_context_is_rejected(self):
        directory = self.worktree()
        source = directory / "testupnpdescgen.c"
        source.write_text(source.read_text(encoding="utf-8").replace('#include "getifaddr.h"', '#include "other.h"'))
        self.assertNotEqual(self.git_apply(directory, True).returncode, 0)

    def test_reapplication_is_rejected(self):
        self.assertNotEqual(self.git_apply(self.applied(), True).returncode, 0)

    def test_definitions_match_real_925_header_prototypes(self):
        directory = self.applied()
        for name, expected in TEST_SYMBOLS.items():
            with self.subTest(name=name):
                block = fixture_block((directory / name).read_text(encoding="utf-8"))
                self.assertRegex(block, r'\.ifname\s*=\s*"eth0"\s*,\s*\.ifindex\s*=\s*1\b')
                definitions = set(re.findall(
                    r"\b(r3g_wan28_\w+)\s*(?:\([^)]*\)\s*\{|\[42\]\s*=)", block))
                self.assertEqual(definitions, expected)
                for symbol in expected:
                    if "_uuid_" in symbol:
                        self.assertRegex(self.header, re.escape(symbol) + r"\[42\]")
                        value = re.search(re.escape(symbol) + r'\[42\] = "([^"]+)"', block)[1]
                        self.assertEqual(len(value), 41)
                    else:
                        self.assertEqual(signature(block, symbol), signature(self.header, symbol))

    def test_scan_all_eleven_enabled_test_closures(self):
        directory = self.applied()
        make = MakeObjects(directory)
        original = MakeObjects(FIXTURES)
        self.assertEqual(make.enabled_tests(), original.enabled_tests())
        self.assertEqual(len(make.enabled_tests()), 11)
        self.assertIn((directory / "objects.mk").resolve(), make.includes)
        self.assertIn((directory / "common.mk").resolve(), make.includes)
        daemon = make.objects("miniupnpd")
        self.assertTrue({"miniupnpd.o", "r3g_control.o", "r3g_acl.o", "r3g_wan28.o"} <= daemon)
        self.assertEqual(daemon, original.objects("miniupnpd") |
                         {"r3g_control.o", "r3g_acl.o", "r3g_wan28.o"})
        patch_text = PATCH.read_text(encoding="utf-8")
        make_hunk = patch_text.split("+++ b/Makefile.linux_nft\n", 1)[1].split("--- a/", 1)[0]
        additions = [line[1:] for line in make_hunk.splitlines() if line.startswith("+")]
        self.assertEqual(additions, [
            "# Test-only integration closure: real engine objects, never the daemon main.",
            "testportinuse: testportinuse.o $(filter-out miniupnpd.o,$(BASEOBJS)) \\",
            "\t$(LNXOBJS) $(NETFILTEROBJS)",
            "teststun: teststun.o $(filter-out miniupnpd.o,$(BASEOBJS)) \\",
            "\t$(LNXOBJS) $(NETFILTEROBJS)",
        ])
        for target in make.enabled_tests():
            with self.subTest(target=target):
                objects = make.objects(target)
                if target in ("testportinuse", "teststun"):
                    self.assertEqual(objects, (daemon - {"miniupnpd.o"}) | {target + ".o"})
                    self.assertNotIn("miniupnpd.o", objects)
                else:
                    self.assertEqual(objects, original.objects(target))
        packet = (FIXTURES / "testssdppktgen.c").read_text(encoding="utf-8")
        self.assertNotRegex(packet, r'#include\s+"[^"\n]+\.c"')
        self.assertEqual(make.objects("testssdppktgen"), {"testssdppktgen.o"})
        # Detect accidental reintroduction of the daemon entry point after expansion.
        path = directory / "Makefile.linux_nft"
        path.write_text(path.read_text(encoding="utf-8").replace("filter-out miniupnpd.o,", "filter-out missing.o,"))
        self.assertIn("miniupnpd.o", MakeObjects(directory).objects("teststun"))

    def test_integration_globals_use_real_provider_and_exact_signal_type(self):
        directory = self.applied()
        production = c_surface((directory / "upnpglobalvars.c").read_text(encoding="utf-8"))["definitions"]
        main = c_surface((directory / "miniupnpd.c").read_text(encoding="utf-8"))["definitions"]
        watcher = c_surface((directory / "linux/ifacewatcher.c").read_text(encoding="utf-8"))["extern_variables"]
        signal = "should_send_public_address_change_notif"
        for target in ("testportinuse", "teststun"):
            source = (directory / (target + ".c")).read_text(encoding="utf-8")
            surface = c_surface(source)["definitions"]
            self.assertEqual(set(surface), {"main", signal})
            self.assertFalse(set(surface) & set(production))
            self.assertEqual(surface[signal], main[signal])
            self.assertEqual(surface[signal], watcher[signal])
            self.assertEqual(surface[signal]["type"], "volatilesig_atomic_t")
            self.assertNotRegex(source, r"\br3g_(?:wan28|mwan|mapping|redirect)\w*\s*\([^)]*\)\s*\{")
            # A reintroduced real-source duplicate is actually identified as data.
            bad = c_surface(source + "\nint runtime_flags = 0;\n")["definitions"]
            self.assertIn("runtime_flags", set(bad) & set(production))

    def test_static_audit_follows_nested_inc_and_distinguishes_declarations(self):
        directory = self.worktree()
        (directory / "one.inc").write_text('#include "nested/two.h"\nint real_data = 0;\n')
        (directory / "nested").mkdir()
        (directory / "nested/two.h").write_text('#include "../one.inc"\nextern int missing_data;\n')
        (directory / "entry.c").write_text('#include "one.inc"\n')
        files, missing = recursive_local_includes(directory, directory / "entry.c")
        self.assertEqual({path.relative_to(directory).as_posix() for path in files},
                         {"entry.c", "one.inc", "nested/two.h"})
        self.assertFalse(missing)
        surface = c_surface('extern int declared_only;\nstatic int private_data;\n'
                            'const char *literal = "int bogus = 0;";\n'
                            'struct pair { int member; };\n'
                            'int real_data = 0, second = 1;\n'
                            'int prototype(void);\nint actual(void) { int local = 0; return local; }\n')
        self.assertEqual(set(surface["definitions"]), {"literal", "real_data", "second", "actual"})
        self.assertEqual(set(surface["extern_variables"]), {"declared_only"})
        with self.assertRaisesRegex(ValueError, "unsupported"):
            MakeObjects(directory).expand("$(shell do-not-execute)")

    def test_linux_host_fixture_blocks_compile_run_and_reject_bad_prototype(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("real Linux host compiler required; Windows checks are static only")
        compiler = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        if not compiler:
            self.skipTest("no real Linux host C compiler on PATH")
        directory = self.applied()
        (directory / "r3g_wan28.h").write_text(self.header)
        for name in TEST_SYMBOLS:
            source = (directory / name).read_text(encoding="utf-8")
            prefix = ('#include <assert.h>\n#include <limits.h>\n#include <string.h>\n'
                      '#include <arpa/inet.h>\n#include "r3g_wan28.h"\n')
            assertions = ('assert(r3g_wan28_get(0) == r3g_wan28_get(1));\n'
                          'assert(r3g_wan28_get(1)->ifindex == 1);\n'
                          'assert(!strcmp(r3g_wan28_get(1)->ifname, "eth0"));\n'
                          'assert(!r3g_wan28_get(2) && !r3g_wan28_get(UINT_MAX));\n'
                          'assert(strlen(r3g_wan28_uuid_wan) == 41);\n'
                          'assert(strcmp(r3g_wan28_uuid_wan, r3g_wan28_uuid_wcd));\n')
            if name == "testupnpdescgen.c":
                # Reuse the exact existing upstream fake bodies, not library substitutes.
                prefix += 'const char *ext_if_name = "eth0";\n#define UNUSED(x) (void)(x)\n'
                for function in ("getifaddr", "upnp_get_portmapping_number_of_entries"):
                    prefix += re.search(r"(?s)int " + function + r"\([^)]*\)\n\{.*?\n\}", source)[0] + "\n"
                assertions += ('char address[INET_ADDRSTRLEN];\n'
                               'assert(!strcmp(r3g_wan28_ifname(1), "eth0"));\n'
                               'assert(!r3g_wan28_ifname(2));\n'
                               'assert(r3g_wan28_current() == 1);\n'
                               'assert(r3g_wan28_count(1) == 42 && r3g_wan28_count(2) == -1);\n'
                               'assert(!r3g_wan28_external(1, address, sizeof(address)));\n'
                               'assert(!strcmp(address, "1.2.3.4"));\n'
                               'assert(r3g_wan28_external(2, address, sizeof(address)) == -1 && !address[0]);\n'
                               'address[0] = \'x\';\n'
                               'assert(r3g_wan28_external(1, address, 1) == -1 && !address[0]);\n'
                               'address[0] = \'x\';\n'
                               'assert(r3g_wan28_external(1, address, 0) == -1 && address[0] == \'x\');\n'
                               'assert(r3g_wan28_external(1, NULL, sizeof(address)) == -1);\n')
            else:
                assertions += ('assert(r3g_wan28_ssdp_skip(r3g_wan28_uuid_wan));\n'
                               'assert(r3g_wan28_ssdp_skip(r3g_wan28_uuid_wcd));\n'
                               'assert(!r3g_wan28_ssdp_skip("uuid:WAN1"));\n'
                               'assert(!r3g_wan28_ssdp_skip(NULL));\n')
            unit = directory / (name + "-unit.c")
            binary = directory / (name + "-unit")
            unit.write_text(prefix + fixture_block(source) + '\nint main(void) {\n' + assertions + '\nreturn 0;\n}\n')
            command = [compiler, "-std=c99", "-D_DEFAULT_SOURCE", "-Wall", "-Wextra", "-Werror",
                       "-Wstrict-prototypes", "-pedantic", str(unit), "-o", str(binary)]
            result = subprocess.run(command, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            subprocess.run([str(binary)], check=True, capture_output=True, timeout=30)
            bad = self.header.replace("const struct r3g_wan28 *r3g_wan28_get(", "int r3g_wan28_get(")
            self.assertNotEqual(bad, self.header)
            (directory / "r3g_wan28.h").write_text(bad)
            result = subprocess.run(command, capture_output=True, text=True, timeout=60)
            self.assertNotEqual(result.returncode, 0, "incompatible real-header prototype must fail")
            (directory / "r3g_wan28.h").write_text(self.header)


if __name__ == "__main__":
    unittest.main()
