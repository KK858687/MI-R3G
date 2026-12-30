"""Run the DNS rule helper with all paths and external services isolated."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "package/r3g-ui/files/usr/sbin/r3g-dns-filter"
DEFAULTS = ROOT / "package/r3g-ui/files/etc/uci-defaults"
MIGRATION = DEFAULTS / "97-r3g-ui-cgi-timeout-v1"
T = "https://list.example.org/black.txt"
W = "https://list.example.org/white.txt"

MOCK = r'''
import json
import os
from pathlib import Path
import sys

root = Path(os.environ['FILTER_TEST_ROOT'])
name = Path(sys.argv[1]).name
args = sys.argv[2:]
fixture = json.loads((root / 'fixture').read_text())
with (root / 'calls').open('a') as log:
    log.write(json.dumps([name, *args]) + '\n')

if name == 'uci':
    assert args == ['-q', 'show', str(root / 'uci-config/smartdns') + '.@smartdns[0]']
    reads = sum(json.loads(line)[0] == 'uci' for line in (root / 'calls').read_text().splitlines())
    if reads > 1:
        if 'changed' in fixture:
            fixture['uci'] = fixture['changed']['uci']
    data = fixture['uci']
    print(data, end='')
elif name == 'nslookup':
    assert len(args) == 2 and args[0] == '-type=A' and args[1].endswith('.')
    print('Server: 192.168.1.1\nAddress: 192.168.1.1:53\n\nNon-authoritative answer:')
    for ip in fixture.get('addresses', ['93.184.216.34']):
        print('Name: list.example.org\nAddress: ' + ip)
elif name == 'ip':
    if args[:3] == ['-4', 'route', 'get']:
        print(fixture.get('route', args[3] + ' via 198.51.100.1 dev wan src 198.51.100.50'))
    else:
        assert args == ['-4', 'route', 'show', 'default']
        print('default via 198.51.100.1 dev wan')
elif name == 'curl':
    assert args[0] == '-q'
    assert {'--no-location', '--ipv4', '--globoff', '--fail'} <= set(args)
    for option, value in {'--max-time': '12', '--max-filesize': '1048576', '--max-redirs': '0',
                          '--proto': '=https', '--noproxy': '*', '--proxy': '',
                          '--cacert': str(root / 'ca.pem'), '--write-out': '%{http_code}'}.items():
        assert args[args.index(option) + 1] == value
    assert '--insecure' not in args
    url = args[args.index('--url') + 1]
    host = url[8:].split('/', 1)[0].split('?', 1)[0]
    assert args[args.index('--resolve') + 1] == host + ':443:93.184.216.34'
    download = fixture['bodies'][url]
    attempts = sum(json.loads(line)[0] == 'curl' and json.loads(line)[-1] == url
                   for line in (root / 'calls').read_text().splitlines())
    if attempts == 1 and download.get('timeout_once'):
        sys.exit(28)
    if 'error' in download:
        sys.exit(download['error'])
    body = download.get('body', '').encode('utf-8')
    Path(args[args.index('--output') + 1]).write_bytes(body)
    if fixture.get('create_pending'):
        (root / fixture['create_pending']).touch()
    print(download.get('status', '200'), end='')
elif name == 'smartdns':
    assert args == ['restart']
    assert (root / 'smartdns/r3g-filter.conf').is_file()
    for fd in (8, 9):
        try:
            os.fstat(fd)
        except OSError:
            pass
        else:
            raise AssertionError(f'lock descriptor {fd} was inherited')
    if fixture.get('restart_delay'):
        import time
        time.sleep(fixture['restart_delay'])
    sys.exit(fixture.get('restart_status', 0))
else:
    raise AssertionError(name)
'''


class DnsFilterTests(unittest.TestCase):
    def setUp(self):
        if os.name != "posix" or not all(shutil.which(x) for x in ("sh", "flock", "timeout")):
            self.skipTest("requires Linux shell and flock; production paths are never used")
        temp = tempfile.TemporaryDirectory(prefix="r3g-test-dns-")
        self.addCleanup(temp.cleanup)
        self.root = root = Path(temp.name)
        for name in ("bin", "lock", "tmp", "smartdns", "runtime", "rollback", "uci-config"):
            (root / name).mkdir(mode=0o700)
        (root / "lock").chmod(0o1777)  # pinned LEDE /etc/init.d/boot
        mock = root / "mock.py"
        mock.write_text(MOCK, encoding="utf-8")
        for name in ("uci", "nslookup", "ip", "curl", "smartdns"):
            app = root / "bin" / name
            app.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{mock}" "$0" "$@"\n', encoding="utf-8")
            app.chmod(0o700)
        self.runner = ["sh"]
        if busybox := os.getenv("R3G_DNS_TEST_BUSYBOX"):
            binary = shutil.which("busybox" if busybox == "1" else busybox)
            self.assertIsNotNone(binary)
            binary = str(Path(binary).absolute())
            self.runner = [binary, "sh"]
            applets = subprocess.check_output([binary, "--list"], text=True).splitlines()
            for name in ("awk", "cat", "cmp", "date", "flock", "grep", "head", "id", "ln", "ls", "mktemp", "mv", "rm",
                         "sha256sum", "sleep", "sort", "timeout", "tr", "wc"):
                # Ubuntu's distro BusyBox lacks flock. An explicitly supplied
                # build must provide all applets, including flock.
                if busybox == "1" and name == "flock" and name not in applets:
                    continue
                self.assertIn(name, applets)
                (root / "bin" / name).symlink_to(binary)
        # Change exact path assignments in a private copy. No production path is
        # reachable, even if invoked as root or if a test aborts unexpectedly.
        source = HELPER.read_text(encoding="utf-8")
        for original, replacement in {
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin": f'PATH="{root / "bin"}:/usr/bin:/bin"',
            "config_dir=/etc/smartdns": f'config_dir="{root / "smartdns"}"',
            "lock_dir=/var/lock": f'lock_dir="{root / "lock"}"',
            "scratch_dir=/tmp": f'scratch_dir="{root / "tmp"}"',
            "runtime_dir=/tmp/r3g-ui": f'runtime_dir="{root / "runtime"}"',
            "rollback_dir=/etc/r3g-ui/rollback": f'rollback_dir="{root / "rollback"}"',
            "service=/etc/init.d/smartdns": f'service="{root / "bin/smartdns"}"',
            "ca_bundle=/etc/ssl/certs/ca-certificates.crt": f'ca_bundle="{root / "ca.pem"}"',
            "section='/etc/config/smartdns.@smartdns[0]'": f'section="{root / "uci-config/smartdns"}.@smartdns[0]"',
        }.items():
            self.assertEqual(source.count(original + "\n"), 1)
            source = source.replace(original + "\n", replacement + "\n")
        # BusyBox can prefer internal applets to PATH entries. Keep the
        # resolver and route fixtures isolated even with that option enabled.
        for name, count in (("nslookup -type=A", 1), ("ip -4 route", 2)):
            self.assertEqual(source.count(name), count)
            source = source.replace(name, f'"{root / "bin"}"/{name}')
        # The local resolver mock starts a Python interpreter. Leave room for
        # that startup on loaded CI runners; keep the production ceiling fixed.
        self.assertEqual(source.count("    lookup_seconds=5\n"), 1)
        self.assertIn('timeout -k 1 "$lookup_seconds" ', source)
        self.assertIn('[ "$remaining" -ge "$lookup_seconds" ] || lookup_seconds=$remaining', source)
        source = source.replace("    lookup_seconds=5\n", "    lookup_seconds=30\n")
        self.script = root / "helper"
        self.script.write_text(source, encoding="utf-8")
        self.config = root / "smartdns/r3g-filter.conf"

    @staticmethod
    def uci(*, black_urls=(), white_urls=(), black_disabled=(), white_disabled=(), black=(), white=(),
            enabled="1", named=False, force_aaaa=None):
        section = "smartdns.main" if named else "smartdns.@smartdns[0]"
        options = [f"{section}=smartdns", f"{section}.enabled='{enabled}'"]
        if force_aaaa is not None:
            options.append(f"{section}.force_aaaa_soa='{force_aaaa}'")
        for key, values in {
            "blacklist_urls": black_urls, "whitelist_urls": white_urls,
            "blacklist_disabled_urls": black_disabled, "whitelist_disabled_urls": white_disabled,
            "blacklist_domains": black, "whitelist_domains": white,
        }.items():
            if values:
                options.append(f"{section}.r3g_{key}=" + " ".join(f"'{v}'" for v in values))
        return "\n".join(options) + "\n"

    def run_helper(self, mode, *args, body=None, old=None, ok=True, code=None, uci=None, **extra):
        if old is not None:
            self.config.write_text(old, encoding="utf-8")
        (self.root / "calls").write_text("", encoding="utf-8")
        fixture = dict(uci=uci or self.uci(), bodies=body or {}, **extra)
        (self.root / "fixture").write_text(json.dumps(fixture), encoding="utf-8")
        run = subprocess.run([*self.runner, str(self.script), mode, *args], check=False,
                             env=dict(os.environ, FILTER_TEST_ROOT=str(self.root)),
                              capture_output=True, text=True, timeout=180)
        self.assertEqual(run.returncode == 0, ok, (run.stdout, run.stderr))
        if code is not None:
            self.assertEqual(run.returncode, code, run.stderr)
        self.assertEqual(list((self.root / "tmp").iterdir()), [])
        self.calls = [json.loads(line) for line in (self.root / "calls").read_text().splitlines()]
        self.stdout = run.stdout
        if mode != "status" or not ok:
            self.assertEqual(self.stdout, "")
        return self.config.read_text() if self.config.is_file() else None, [call[0] for call in self.calls]

    def status(self, uci):
        _, calls = self.run_helper("status", uci=uci)
        self.assertEqual(calls, ["uci"])
        rows = {}
        for row in self.stdout.splitlines():
            category, url, count, epoch = row.split("\t")
            self.assertIn(category, ("blacklist", "whitelist"))
            self.assertNotIn((category, url), rows)
            rows[category, url] = (int(count), int(epoch))
        self.assertLessEqual(len(rows), 30)
        return rows

    def test_offline_empty_and_manual_suffix_precedence(self):
        config, calls = self.run_helper("apply", uci=self.uci(black=["Example.org", "ads.safe.example.org",
                                                                   "blocked.net", "child.blocked.net"],
                                                             white=["safe.example.org", "blocked.net"], named=True))
        self.assertEqual(config.splitlines()[1:], ["address /example.org/#", "address /safe.example.org/-"])
        self.assertEqual(calls, ["uci"])
        config, calls = self.run_helper("apply")
        self.assertTrue(config.startswith("#"))
        self.assertEqual(len(config.splitlines()), 1)
        self.assertEqual(calls, ["uci"])

    def test_refresh_cache_persistence_and_removed_url(self):
        uci = self.uci(black_urls=[T, T], white_urls=[W])
        bodies = {T: {"body": " # comment\r\n\tEXAMPLE.ORG. \r\nsub.safe.example.org\nexample.org\n"},
                  W: {"body": "safe.example.org\n"}}
        config, calls = self.run_helper("refresh", uci=uci, body=bodies)
        self.assertEqual(calls.count("curl"), 2)
        self.assertEqual(calls.count("smartdns"), 1)
        self.assertIn("address /example.org/#\naddress /safe.example.org/-", config)
        self.assertNotIn(T, config)
        self.assertIn(hashlib.sha256(T.encode()).hexdigest(), config)
        before = config
        config, calls = self.run_helper("refresh", uci=uci, body=bodies)
        self.assertEqual([line for line in config.splitlines() if not line.startswith("# r3g-meta ")],
                         [line for line in before.splitlines() if not line.startswith("# r3g-meta ")])
        self.assertEqual(calls.count("smartdns"), 1)
        config, calls = self.run_helper("apply", uci=self.uci(black_urls=[T], black=["manual.org"]))
        self.assertEqual(calls, ["uci"])
        self.assertIn("address /example.org/#\naddress /manual.org/#", config)
        self.assertNotIn("safe.example.org/-", config)
        self.assertNotIn(hashlib.sha256(W.encode()).hexdigest(), config)

    def test_disabled_apply_prunes_only_the_last_reference_and_replaces_include(self):
        initial = self.uci(black_urls=[T, W], white_disabled=[T])
        old, _ = self.run_helper("refresh", uci=initial,
                                 body={T: {"body": "shared.example.org\n"},
                                       W: {"body": "removed.example.org\n"}})
        retained = self.status(initial)["whitelist", T]
        disabled = self.uci(white_disabled=[T], enabled="0")
        with self.config.open() as previous:
            new, calls = self.run_helper("apply", uci=disabled)
            self.assertNotEqual(os.fstat(previous.fileno()).st_ino, self.config.stat().st_ino)
            self.assertEqual(previous.read(), old)
        self.assertEqual(calls, ["uci"])
        self.assertNotIn("address /", new)
        self.assertNotIn(hashlib.sha256(W.encode()).hexdigest(), new)
        self.assertEqual(self.status(disabled), {("whitelist", T): retained})
        empty, calls = self.run_helper("apply", uci=self.uci(enabled="0"))
        self.assertEqual(calls, ["uci"])
        self.assertEqual(len(empty.splitlines()), 1)

    def test_cache_only_change_restarts_on_schedule(self):
        uci = self.uci(black=["example.org"], black_urls=[T])
        first, _ = self.run_helper("apply", uci=uci)
        second, calls = self.run_helper("refresh", uci=uci, body={T: {"body": "sub.example.org\n"}})
        self.assertNotEqual(first, second)
        self.assertEqual(calls.count("smartdns"), 1)

    def test_custom_only_refresh_restarts_even_with_unchanged_include(self):
        uci = self.uci(black=["example.org"], white=["safe.example.org"])
        first, calls = self.run_helper("refresh", uci=uci)
        self.assertEqual(calls, ["uci", "uci", "smartdns"])
        self.assertIn("address /example.org/#", first)
        self.assertIn("address /safe.example.org/-", first)
        ino = self.config.stat().st_ino
        second, calls = self.run_helper("refresh", uci=uci)
        self.assertEqual(first, second)
        self.assertEqual(ino, self.config.stat().st_ino)
        self.assertEqual(calls, ["uci", "uci", "smartdns"])
        _, calls = self.run_helper("refresh", uci=self.uci(white=["safe.example.org"]))
        self.assertEqual(calls, ["uci", "uci", "smartdns"])

    def test_force_aaaa_soa_exception_on_apply_and_refresh(self):
        for mode, value, suffix in (("apply", "1", "-4"), ("refresh", "yes", "-4"),
                                    ("apply", None, "-"), ("refresh", "0", "-")):
            with self.subTest(mode=mode, value=value):
                uci = self.uci(black=["example.org"], white=["safe.example.org"], force_aaaa=value)
                config, calls = self.run_helper(mode, uci=uci)
                self.assertEqual(config.splitlines()[1:], ["address /example.org/#",
                                                           f"address /safe.example.org/{suffix}"])
                self.assertEqual(calls, ["uci"] if mode == "apply" else ["uci", "uci", "smartdns"])

    def test_smartdns_whitelist_a_aaaa_and_srv(self):
        binary = os.getenv("R3G_DNS_TEST_SMARTDNS")
        if not binary:
            self.skipTest("set R3G_DNS_TEST_SMARTDNS to a native SmartDNS 47.1 binary")
        self.assertIn("47.1", subprocess.check_output([binary, "-v"], text=True, stderr=subprocess.STDOUT))
        dig = shutil.which("dig")
        self.assertIsNotNone(dig)

        def reserve_port():
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.addCleanup(sock.close)
            sock.bind(("127.0.0.1", 0))
            return sock

        def start(name, sock, rules):
            port = sock.getsockname()[1]
            path = self.root / f"{name}.conf"
            path.write_text(f"bind 127.0.0.1:{port}\nlog-file {self.root / (name + '.log')}\n"
                            f"cache-size 0\nserve-expired no\ndualstack-ip-selection no\n"
                            f"speed-check-mode none\n{rules}", encoding="utf-8")
            sock.close()
            with (self.root / f"{name}.stdout").open("w") as log:
                proc = subprocess.Popen([binary, "-f", "-c", str(path), "-p", "-"],
                                        cwd=self.root, stdout=log, stderr=subprocess.STDOUT)
            self.addCleanup(stop, proc)
            return port, proc

        def stop(proc):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=10)

        def query(port, name, qtype):
            return subprocess.check_output([dig, "@127.0.0.1", "-p", str(port), "+time=2", "+tries=5",
                                            "+noall", "+answer", "+comments", name, qtype],
                                           text=True, timeout=30)

        upstream_sock, off_sock, on_sock = reserve_port(), reserve_port(), reserve_port()
        upstream, _ = start("upstream", upstream_sock,
                            "address /example.org/203.0.113.20,2001:db8::20\n"
                            "address /sibling.net/203.0.113.21,2001:db8::21\n"
                            "srv-record /srv.ads.example.org/target.example.org,443,0,0\n"
                            "srv-record /srv.safe.example.org/target.example.org,443,0,0\n")
        for force, sock in ((False, off_sock), (True, on_sock)):
            with self.subTest(force_aaaa_soa=force):
                self.run_helper("apply", uci=self.uci(black=["example.org"], white=["safe.example.org"],
                                                      force_aaaa="1" if force else "0"))
                managed = self.root / "managed.conf"
                managed.write_text(f"conf-file {self.config}\n", encoding="utf-8")
                port, process = start(f"filter-{int(force)}", sock, f"server 127.0.0.1:{upstream}\n"
                                      f"conf-file {managed}\nforce-AAAA-SOA {'yes' if force else 'no'}\n")
                try:
                    for name in ("example.org", "ads.example.org"):
                        for qtype in ("A", "AAAA"):
                            self.assertIn("status: NXDOMAIN", query(port, name, qtype))
                    for name in ("safe.example.org", "deep.safe.example.org"):
                        self.assertIn("203.0.113.20", query(port, name, "A"))
                        ipv6 = query(port, name, "AAAA")
                        self.assertIn("status: NOERROR", ipv6)
                        self.assertEqual("2001:db8::20" in ipv6, not force, ipv6)
                    sibling = query(port, "sibling.net", "AAAA")
                    self.assertIn("status: NOERROR", sibling)
                    self.assertEqual("2001:db8::21" in sibling, not force, sibling)
                    for name in ("srv.ads.example.org", "srv.safe.example.org"):
                        self.assertIn("target.example.org.", query(port, name, "SRV"))
                finally:
                    stop(process)

    def test_empty_source_is_deliberate_rule_removal(self):
        uci = self.uci(black_urls=[T])
        self.run_helper("refresh", uci=uci, body={T: {"body": "block.example.org\n"}})
        config, calls = self.run_helper("refresh", uci=uci, body={T: {"body": "# empty rule source\n"}})
        self.assertNotIn("address", config)
        self.assertIn("smartdns", calls)
        count, epoch = self.status(uci)["blacklist", T]
        self.assertEqual(count, 0)
        self.assertGreater(epoch, 0)

    def test_metadata_lifecycle_and_shared_exact_url(self):
        uci = self.uci(black_urls=[T], white_disabled=[T, W])
        start = int(time.time())
        config, calls = self.run_helper("refresh", uci=uci,
                                        body={T: {"body": "EXAMPLE.Org.\nexample.org\nx.example.org\n"}})
        self.assertEqual(calls.count("curl"), 1)
        active = self.status(uci)
        self.assertEqual(set(active), {("blacklist", T), ("whitelist", T)})
        count, epoch = active["blacklist", T]
        self.assertEqual(count, 2)  # includes the descendant omitted from the final rule set
        self.assertLessEqual(start, epoch)
        self.assertLessEqual(epoch, int(time.time()))
        self.assertEqual(active["whitelist", T], (count, epoch))
        self.assertIn("address /example.org/#", config)
        self.assertNotIn("address /x.example.org/#", config)

        disabled = self.uci(black_disabled=[T], white_disabled=[T, W], enabled="0")
        config, calls = self.run_helper("apply", uci=disabled)
        self.assertEqual(calls, ["uci"])
        self.assertNotIn("address /", config)
        self.assertEqual(self.status(disabled), active)
        again, calls = self.run_helper("refresh", uci=disabled)
        self.assertEqual((again, calls), (config, ["uci"]))

        cron = self.uci(black_urls=[W], white_disabled=[T])
        self.run_helper("refresh", uci=cron, body={W: {"body": ""}})
        self.assertEqual([call[-1] for call in self.calls if call[0] == "curl"], [W])
        self.assertEqual(self.status(cron)["whitelist", T], (2, epoch))

        config, _ = self.run_helper("apply", uci=self.uci(white_disabled=[W]))
        self.assertNotIn(hashlib.sha256(T.encode()).hexdigest(), config)
        self.assertEqual(self.status(uci), {("whitelist", W): self.status(cron)["blacklist", W]})

    def test_refresh_one_merges_other_records_and_rolls_back_metadata(self):
        uci = self.uci(black_urls=[T], white_urls=[W])
        initial, _ = self.run_helper("refresh", uci=uci,
                                     body={T: {"body": "old.example.org\n"}, W: {"body": "safe.example.org\n"}})
        # Seed recognizable prior timestamps so the test need not wait for a
        # clock tick or assume two successes cannot share an epoch second.
        seeded = "\n".join(line.rsplit(" ", 1)[0] + " 123" if line.startswith("# r3g-meta ") else line
                           for line in initial.splitlines()) + "\n"
        self.config.write_text(seeded)
        final, calls = self.run_helper("refresh-one", "blacklist", T, uci=uci,
                                       body={T: {"body": "example.org\na.example.org\n"}})
        self.assertEqual(calls, ["uci", "nslookup", "ip", "ip", "curl", "uci", "smartdns"])
        self.assertEqual([call[-1] for call in self.calls if call[0] == "curl"], [T])
        self.assertIn("address /safe.example.org/-", final)
        current = self.status(uci)
        self.assertEqual(current["whitelist", W], (1, 123))
        self.assertEqual(current["blacklist", T][0], 2)
        self.assertGreater(current["blacklist", T][1], 123)

        for options, code, restarts in (({"body": {T: {"error": 60}}}, 5, 0),
                                       ({"body": {T: {"body": ""}}, "restart_status": 1}, 1, 1)):
            config, calls = self.run_helper("refresh-one", "blacklist", T, uci=uci, ok=False,
                                            code=code, **options)
            self.assertEqual(calls.count("smartdns"), restarts)
            self.assertEqual(config, final)
            self.assertEqual(self.status(uci), current)

    def test_refresh_one_requires_exact_active_membership(self):
        uci = self.uci(black_urls=[T], white_disabled=[T])
        for category, url, settings, code, calls in (
            ("blacklist", T.upper(), uci, 4, ["uci"]),
            ("blacklist", W, uci, 4, ["uci"]),
            ("whitelist", T, uci, 4, ["uci"]),
            ("blacklist", T, self.uci(black_urls=[T], enabled="0"), 4, ["uci"]),
            ("invalid", T, uci, 2, []),
        ):
            with self.subTest(category=category, url=url, uci=settings):
                result = self.run_helper("refresh-one", category, url, uci=settings, ok=False, code=code)
                self.assertEqual(result, (None, calls))
        result = self.run_helper("refresh-one", "blacklist", T, uci=uci,
                                 changed={"uci": self.uci(black_disabled=[T])},
                                 body={T: {"body": "example.org\n"}}, ok=False, code=1)
        self.assertEqual(result, (None, ["uci", "nslookup", "ip", "ip", "curl", "uci"]))

    def test_status_legacy_bounded_and_validated(self):
        uci = self.uci(black_urls=[T])
        key = hashlib.sha256(T.encode()).hexdigest()
        old = f"# r3g-cache {key} example.org\naddress /example.org/#\n"
        self.config.write_text(old)
        self.assertEqual(self.status(uci), {})
        config, _ = self.run_helper("apply", uci=uci)
        self.assertIn("address /example.org/#", config)
        for bad in (old + f"# r3g-meta {key} 0 123\n", old + f"# r3g-meta {key} 1 bad\n",
                    old + f"# r3g-meta {key} 1 123\n# r3g-meta {key} 1 123\n",
                    old + f"# r3g-meta {key} 1 123\n" + "#" * (4194304 + 1)):
            self.run_helper("status", uci=uci, old=bad, ok=False, code=1)

    def test_status_thirty_rows_and_combined_list_limit(self):
        urls = [f"https://example.org/{i}" for i in range(15)]
        self.config.write_text("".join(f"# r3g-meta {hashlib.sha256(url.encode()).hexdigest()} 0 123\n"
                                       for url in urls))
        uci = self.uci(black_urls=urls[:2], black_disabled=urls[2:], white_disabled=urls)
        self.assertEqual(self.status(uci), {(category, url): (0, 123)
                                           for category in ("blacklist", "whitelist") for url in urls})
        for overflow in (self.uci(black_urls=urls, black_disabled=[T]),
                         self.uci(white_urls=urls[:2], white_disabled=urls[1:])):
            _, calls = self.run_helper("refresh", uci=overflow, ok=False, code=1)
            self.assertEqual(calls, ["uci"])

    def test_real_uci_ignores_staged_changes(self):
        binary = os.getenv("R3G_DNS_TEST_UCI")
        if not binary:
            self.skipTest("set R3G_DNS_TEST_UCI to a native pinned UCI binary")
        binary = str(Path(binary).resolve())
        conf = self.root / "uci-config"
        staged = self.root / "staged"
        staged.mkdir()
        (conf / "smartdns").write_text("config smartdns 'main'\n option enabled '1'\n"
                                       f" list r3g_blacklist_urls '{T}'\n")
        (staged / "smartdns").write_text("smartdns.main.enabled='0'\n")
        options = [binary, "-c", str(conf), "-p", str(staged), "-q", "show"]
        self.assertIn(".enabled='0'", subprocess.check_output([*options, "smartdns.@smartdns[0]"],
                                                               text=True))
        self.assertIn(".enabled='1'", subprocess.check_output([*options, str(conf / "smartdns") + ".@smartdns[0]"],
                                                               text=True))
        mock = self.root / "bin/uci"
        mock.write_text(f'#!/bin/sh\nexec "{binary}" -c "{conf}" -p "{staged}" "$@"\n')
        config, calls = self.run_helper("refresh-one", "blacklist", T, body={T: {"body": "example.org\n"}})
        self.assertEqual(calls, ["nslookup", "ip", "ip", "curl", "smartdns"])
        self.assertIn("address /example.org/#", config)
        self.run_helper("status")
        self.assertRegex(self.stdout, rf"^blacklist\t{T}\t1\t[1-9][0-9]*\n$")

    def test_failed_source_retains_whole_previous_file(self):
        uci = self.uci(black_urls=[T], white_urls=[W])
        old, _ = self.run_helper("refresh", uci=uci, body={T: {"body": "old.org\n"}, W: {"body": ""}})
        for invalid in ({"error": 60}, {"status": "302"}, {"body": "address /example.org/#\n"},
                        {"body": "0.0.0.0 example.org\n"}, {"body": "# bad\x00\n"},
                        {"body": "# bad\u2603\n"}, {"body": "#" * 513 + "\n"},
                        {"body": "\n" * 12289}, {"body": "abc.org\n" * 8193},
                        {"body": "#" * 1048577}):
            with self.subTest(invalid=str(invalid)[:40]):
                config, calls = self.run_helper("refresh", uci=uci, ok=False,
                                                body={T: {"body": "new.org\n"}, W: invalid})
                self.assertEqual(config, old)
                self.assertNotIn("smartdns", calls)

    def test_only_timeouts_are_retried(self):
        uci = self.uci(black_urls=[T])
        config, calls = self.run_helper("refresh", uci=uci,
                                        body={T: {"timeout_once": True, "body": "example.org\n"}})
        self.assertIn("address /example.org/#", config)
        self.assertEqual(calls.count("curl"), 2)
        _, calls = self.run_helper("refresh", uci=uci, body={T: {"error": 60}}, ok=False)
        self.assertEqual(calls.count("curl"), 1)

    def test_invalid_settings_never_invoke_dns_or_network(self):
        url_cases = ["http://example.org/a", "https://example.org:443/a", "https://example.org/a#x",
                     "https://user@example.org/a", "https://127.0.0.1/a", "https://example.local/a",
                     "https://a.HOME.ARPA/a", "https://example.9abc/a", "https://example.invalid/a",
                     "https://example.org./a", "https://ex..org/a", "https://example.org/a[%20]",
                     "https://example.org/a%Z1", "https://example.org/a,b", "https://example.org\\evil",
                     "https://example.org/" + "a" * 500, "https://example.org/a' 'x"]
        for uci in [*(self.uci(black_urls=[url]) for url in url_cases), self.uci(black_urls=[T] * 16),
                     self.uci(black_urls=[T], force_aaaa="invalid"),
                     self.uci(white=["x.org"] * 65), self.uci(black=["example.org/conf-file"]),
                     self.uci(black=["1.2.3.4"]), self.uci(black=["example.org."])]:
            with self.subTest(uci=uci[:220]):
                config, calls = self.run_helper("refresh", uci=uci, ok=False, old="# previous\n")
                self.assertEqual(calls, ["uci"])
                self.assertEqual(config, "# previous\n")

    def test_valid_subscription_url_without_path_and_with_query(self):
        urls = ["https://List.example.org", "https://list.example.org?test=a%20b&next=/file"]
        _, calls = self.run_helper("refresh", uci=self.uci(black_urls=urls),
                                   body={url: {"body": "block.example.org\n"} for url in urls})
        self.assertEqual(calls.count("curl"), 2)

    def test_public_endpoint_and_route_policy(self):
        uci = self.uci(black_urls=[T])
        for ip in ("10.5.1.1", "100.127.1.1", "127.0.0.1", "169.254.169.254", "192.0.2.1",
                   "192.168.1.20", "198.18.1.2", "203.0.113.30", "224.0.0.1", "::1"):
            with self.subTest(ip=ip):
                _, calls = self.run_helper("refresh", uci=uci, ok=False, addresses=["93.184.216.34", ip])
                self.assertNotIn("curl", calls)
        for route in ("local 93.184.216.34 dev lo", "93.184.216.34 dev br-lan",
                      "93.184.216.34 via 192.168.1.9 dev wan"):
            with self.subTest(route=route):
                _, calls = self.run_helper("refresh", uci=uci, ok=False, route=route)
                self.assertNotIn("curl", calls)

    def test_settings_changed_or_disabled(self):
        uci = self.uci(black_urls=[T])
        old = "# previous\n"
        config, calls = self.run_helper("refresh", uci=uci, body={T: {"body": "example.org\n"}},
                                        changed={"uci": self.uci(white=["example.org"])}, old=old, ok=False)
        self.assertEqual(config, old)
        self.assertNotIn("smartdns", calls)
        for skipped in (self.uci(black_urls=[T], enabled="0"), self.uci()):
            config, calls = self.run_helper("refresh", uci=skipped)
            self.assertEqual(config, old)
            self.assertEqual(calls, ["uci"])
        unchanged = self.uci(black=["example.org"])
        config, calls = self.run_helper("refresh", uci=unchanged, ok=False,
                                        changed={"uci": self.uci(black=["example.org"], enabled="0")})
        self.assertEqual(config, old)
        self.assertEqual(calls, ["uci", "uci"])
        config, calls = self.run_helper("refresh", uci=unchanged, ok=False,
                                        changed={"uci": self.uci(black=["example.org"], force_aaaa="1")})
        self.assertEqual(config, old)
        self.assertEqual(calls, ["uci", "uci"])

    def test_pending_operations_after_download_preserve_previous_rules(self):
        for sentinel in ("runtime/apply.json", "runtime/reboot", "rollback/marker.json"):
            with self.subTest(sentinel=sentinel):
                config, calls = self.run_helper("refresh", uci=self.uci(black_urls=[T]),
                                                body={T: {"body": "example.org\n"}},
                                                create_pending=sentinel, old="# previous\n", ok=False)
                self.assertEqual(config, "# previous\n")
                self.assertEqual(calls, ["uci", "nslookup", "ip", "ip", "curl"])
                (self.root / sentinel).unlink()

    def test_unsafe_refresh_lock_paths_prevent_publish(self):
        lock = self.root / "lock/r3g-ui.lock"
        sentinel = self.root / "sentinel"
        sentinel.write_text("untouched\n")
        lock.symlink_to(sentinel)
        uci = self.uci(black=["example.org"])
        for change in (None, 0o644, 0o600):
            with self.subTest(mode=change):
                if change is not None:
                    lock.unlink()
                    lock.hardlink_to(sentinel)
                    lock.chmod(change)
                config, calls = self.run_helper("refresh", uci=uci, old="# previous\n", ok=False)
                self.assertEqual(config, "# previous\n")
                self.assertEqual(sentinel.read_text(), "untouched\n")
                self.assertEqual(calls, ["uci"])

    def test_locked_refresh_and_cgi_do_not_publish(self):
        import fcntl
        for name, expected in (("r3g-dns-filter.lock", []), ("r3g-ui.lock", ["uci"])):
            with self.subTest(name=name), (self.root / "lock" / name).open("a") as lock:
                os.fchmod(lock.fileno(), 0o600)
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                config, calls = self.run_helper("refresh", uci=self.uci(black=["example.org"]),
                                                old="# previous\n", ok=False)
                self.assertEqual(config, "# previous\n")
                self.assertEqual(calls, expected)

    def test_restart_error_restores_old_file_without_retry(self):
        config, calls = self.run_helper("refresh", uci=self.uci(black_urls=[T]),
                                        body={T: {"body": "example.org\n"}},
                                        restart_status=1, old="# previous\n", ok=False)
        self.assertEqual(config, "# previous\n")
        self.assertEqual(calls.count("smartdns"), 1)
        self.assertEqual(list(self.config.parent.iterdir()), [self.config])

    def test_restart_timeout_restores_rules_and_cache_metadata(self):
        uci = self.uci(black_urls=[T])
        old, _ = self.run_helper("refresh", uci=uci, body={T: {"body": "old.example.org\n"}})
        metadata = self.status(uci)
        source = self.script.read_text(encoding="utf-8")
        self.assertEqual(source.count('timeout -k 2 20 "$service" restart'), 1)
        self.script.write_text(source.replace('timeout -k 2 20 "$service" restart',
                                              'timeout -k 2 3 "$service" restart'), encoding="utf-8")
        restored, calls = self.run_helper("refresh-one", "blacklist", T, uci=uci,
                                          body={T: {"body": "new.example.org\n"}},
                                          restart_delay=30, ok=False, code=1)
        self.assertEqual(restored, old)
        self.assertEqual(calls.count("smartdns"), 1)
        self.assertEqual(self.status(uci), metadata)
        self.assertEqual(list(self.config.parent.iterdir()), [self.config])

    def test_failed_first_restart_removes_new_include(self):
        config, calls = self.run_helper("refresh", uci=self.uci(black=["example.org"]),
                                        restart_status=1, ok=False)
        self.assertIsNone(config)
        self.assertEqual(calls.count("smartdns"), 1)

    def test_apply_refuses_symlink(self):
        sentinel = self.root / "sentinel"
        sentinel.write_text("untouched\n")
        self.config.symlink_to(sentinel)
        self.run_helper("apply", uci=self.uci(black=["example.org"]), ok=False)
        self.assertTrue(self.config.is_symlink())
        self.assertEqual(sentinel.read_text(), "untouched\n")


class DnsTimeoutTests(unittest.TestCase):
    def test_fresh_timeout_migration_packaging_and_daily_update(self):
        self.assertIn("uci_set 'uhttpd.main.script_timeout=120'", (DEFAULTS / "95-r3g-ui").read_text())
        package = (DEFAULTS.parents[2] / "Makefile").read_text()
        self.assertIn(f"$(1)/etc/uci-defaults/{MIGRATION.name}", package)
        schedule = (DEFAULTS / "96-r3g-dns").read_text()
        self.assertIn("entry='0 4 * * * /usr/sbin/r3g-dns-filter refresh 2>&1 | logger -t r3g-dns-filter'", schedule)

    @unittest.skipUnless(os.name == "posix" and shutil.which("sh"), "requires a POSIX shell")
    def test_migration_scope_and_live_reload(self):
        script = MIGRATION.read_text(encoding="utf-8")
        self.assertEqual(script.count("/etc/init.d/uhttpd"), 2)
        script = script.replace("/etc/init.d/uhttpd", "fixture_service")
        prelude = r'''
uci() {
    case "$*" in
        '-q get /etc/config/uhttpd.main') printf '%s\n' "$KIND" ;;
        '-q get /etc/config/uhttpd.main.json_script') printf '%s\n' "$HEADERS" ;;
        '-q get /etc/config/uhttpd.main.cgi_prefix') printf '%s\n' "$PREFIX" ;;
        '-q get /etc/config/uhttpd.main.home') printf '%s\n' "$HOME_DIR" ;;
        '-q get /etc/config/uhttpd.main.script_timeout') printf '%s\n' "$LIMIT" ;;
        'set /etc/config/uhttpd.main.script_timeout=120')
            printf 'write\n'; [ "$WRITE_OK" = 1 ] ;;
        *) printf 'unexpected uci: %s\n' "$*"; exit 77 ;;
    esac
}
fixture_service() {
    printf '%s\n' "$1"
    case "$1" in
        running) [ "$RUNNING" = 1 ] ;;
        reload) [ "$RELOAD_OK" = 1 ] ;;
        *) exit 77 ;;
    esac
}
logger() { printf 'logger\n'; }
'''
        baseline = dict(os.environ, KIND="uhttpd", HEADERS="/etc/r3g-ui/headers.json",
                        PREFIX="/cgi-bin", HOME_DIR="/www", LIMIT="30", WRITE_OK="1",
                        RUNNING="1", RELOAD_OK="1")
        for overrides, expected_code, expected_calls in (
                ({}, 0, ["write", "running", "reload"]),
                ({"RUNNING": "0"}, 0, ["write", "running"]),
                ({"RELOAD_OK": "0"}, 0, ["write", "running", "reload", "logger"]),
                ({"WRITE_OK": "0"}, 1, ["write", "logger"]),
                ({"LIMIT": "120"}, 0, []), ({"LIMIT": "60"}, 0, []),
                ({"KIND": "cert"}, 0, []), ({"HEADERS": ""}, 0, []),
                ({"PREFIX": "/other-cgi"}, 0, []), ({"HOME_DIR": "/other"}, 0, [])):
            with self.subTest(overrides=overrides):
                run = subprocess.run(["sh", "-c", prelude + script], env=baseline | overrides,
                                     capture_output=True, text=True, timeout=10)
                self.assertEqual(run.returncode, expected_code, run.stderr)
                self.assertEqual(run.stdout.splitlines(), expected_calls)


if __name__ == "__main__":
    unittest.main()
