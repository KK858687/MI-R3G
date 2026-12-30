"""Compile and exercise the independent selector without using any kernel sockets."""

import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / 'tests/fixtures/upnp_outlet_selector.c'
PATCH = ROOT / 'patches/miniupnpd/910-r3g-outlet-selector.patch'


def source_files():
    text = PATCH.read_text(encoding='utf-8')
    blocks = re.split(r'^diff --git a/(r3g_outlet\.[ch]) b/\1\n', text, flags=re.MULTILINE)
    if blocks[0] or len(blocks) != 5:
        raise ValueError('unexpected selector patch structure')
    files = {}
    for filename, block in zip(blocks[1::2], blocks[2::2]):
        prefix, lines = block.split('@@ -0,0 +1,', 1)
        count, body = lines.split(' @@\n', 1)
        additions = body.splitlines()
        if ('--- /dev/null\n+++ b/' + filename + '\n' not in prefix or
                int(count) != len(additions) or any(not line.startswith('+') for line in additions)):
            raise ValueError('invalid new-file patch hunk')
        files[filename] = '\n'.join(line[1:] for line in additions) + '\n'
    return files


class OutletSelector(unittest.TestCase):
    def test_patch_and_outlet_contract(self):
        files = source_files()
        self.assertEqual(set(files), {'r3g_outlet.c', 'r3g_outlet.h'})
        header, code = files['r3g_outlet.h'], files['r3g_outlet.c']
        self.assertIn('R3G_OUTLET_WAN1_SEEN UINT32_C(0x01000000)', header)
        self.assertIn('R3G_OUTLET_WAN2_SEEN UINT32_C(0x02000000)', header)
        self.assertIn('r3g_outlet_select(struct in_addr client, uint16_t port,\n'
                      '                                  int proto);', header)
        self.assertIn('R3G_OUTLET_UNPROVEN', code)
        self.assertNotIn('ATTR_REPL_IPV4', code)
        self.assertNotIn('ATTR_REPL_PORT', code)
        self.assertNotIn('IPCTNL_MSG_CT_DELETE', code)
        self.assertIn('IPCTNL_MSG_CT_GET', code)
        self.assertIn('NFCT_FILTER_DUMP_TUPLE', code)
        self.assertIn('SOCK_NONBLOCK | SOCK_CLOEXEC', code)
        self.assertIn('NLM_F_DUMP_INTR', code)
        self.assertIn('MSG_TRUNC', code)
        self.assertIn('sender.nl_pid', code)
        self.assertIn('ret == 1 && now >= 0 && now < deadline', code)

    @unittest.skipUnless(os.name == 'posix', 'requires Linux target libraries')
    def test_real_library_fixture(self):
        compiler = shutil.which('cc')
        pkg_config = shutil.which('pkg-config')
        if not compiler or not pkg_config:
            self.skipTest('requires cc and pkg-config')
        flags = subprocess.run([pkg_config, '--cflags', '--libs', 'libmnl',
                                'libnetfilter_conntrack >= 1.1.0'],
                               capture_output=True, text=True, timeout=10)
        if flags.returncode:
            self.skipTest('requires development packages for libmnl and libnetfilter_conntrack >= 1.1.0')
        with tempfile.TemporaryDirectory(prefix='r3g-outlet-selector-') as temp:
            work = Path(temp)
            for name, text in source_files().items():
                (work / name).write_text(text, encoding='utf-8')
            binary = work / 'selector-test'
            subprocess.run([compiler, '-D_GNU_SOURCE', '-std=c99', '-Wall', '-Wextra',
                            '-Wstrict-prototypes', '-Werror', '-I', str(work), str(FIXTURE),
                            '-o', str(binary), *shlex.split(flags.stdout)],
                           cwd=work, check=True, timeout=60)
            subprocess.run([str(binary)], cwd=work, check=True, timeout=10)
