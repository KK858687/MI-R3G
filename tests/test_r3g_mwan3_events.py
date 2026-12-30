# SPDX-License-Identifier: GPL-2.0-only
"""Isolated tests of patched mwan3. No host network or service commands.

Set R3G_MWAN3_ARCHIVE to the pinned tarball. git and a POSIX shell are
needed; optionally set R3G_UCODE_WASM and R3G_NODE for ucode fixture tests.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest


PATCHES = Path(__file__).resolve().parents[1] / 'package/r3g-mwan3/patches'
ARCHIVE = os.getenv('R3G_MWAN3_ARCHIVE')
UCODE = os.getenv('R3G_UCODE_WASM')
NODE = os.getenv('R3G_NODE') or shutil.which('node')
SHELL = shutil.which('sh')
HOTPLUG = 'etc/hotplug.d/iface/25-mwan3'
LIB = 'lib/mwan3/mwan3.sh'
COMMON = 'lib/mwan3/common.sh'
TRACK = 'usr/sbin/mwan3track'


@unittest.skipUnless(ARCHIVE and SHELL and shutil.which('git'), 'needs source archive, git and sh')
class Events(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        archive = Path(ARCHIVE)
        if hashlib.sha256(archive.read_bytes()).hexdigest() != 'e0367e077ae3160974d48131b0e5a2586fcf1ed8c5135b314c01972e52d61a96':
            raise AssertionError('wrong source archive')
        tmp = tempfile.TemporaryDirectory(prefix='mwan3-events-')
        cls.addClassCleanup(tmp.cleanup)
        with tarfile.open(archive) as tar:
            tar.extractall(tmp.name, filter='data')
        root = Path(tmp.name, 'mwan3-cdd4fc56f4de9ccf56d40d6dc04a5b6a4e5a0ae6')
        for p in sorted(PATCHES.glob('*.patch')):
            subprocess.run(['git', 'apply', '--whitespace=error', '-'], cwd=root,
                           input=p.read_bytes(), check=True, timeout=10)
        cls.files = root / 'files'

    def source(self, file):
        return (self.files / file).read_text(encoding='utf-8')

    def functions(self, file, *names):
        text = self.source(file)
        return '\n'.join(re.search(rf'(?ms)^{name}\(\)[ \t]*\n?\{{.*?^\}}$', text)[0]
                         for name in names)

    def shell(self, script, expected=0, **env):
        with tempfile.TemporaryDirectory() as tmp:
            r = subprocess.run([SHELL, '-s'], input=script, cwd=tmp, text=True,
                               capture_output=True, timeout=12, env={**os.environ, **env})
        self.assertEqual(r.returncode, expected, r.stdout + r.stderr)
        return r.stdout.splitlines()

    def hotplug(self, action, *opts, extra='', **env):
        # Execute the exact event body, replacing absolute source imports with
        # fixtures. All writes land in the per-test temporary directory.
        code = '\n'.join(l for l in self.source(HOTPLUG).splitlines() if not l.startswith('. '))
        fixtures = r'''
MWAN3_STATUS_DIR=state
MWAN3TRACK_STATUS_DIR=track
NFT=test_nft
MWAN3_MANAGE_RULES=test_rules
mkdir -p state/iface_state track/wan2
printf '%s\n' "${STATE:-online}" > state/iface_state/wan2
[ -z "$QUEUED" ] || printf '%s\n' "$QUEUED" > state/event.wan2
[ -z "$GENERATION" ] || printf '%s\n' "$GENERATION" > state/generation.wan2
show() { printf '%s\n' "$*"; }
check() { show "$*"; [ "$FAIL" != "$1" ]; }
LOG() { :; }
test_nft() { [ "$FAIL" != missing-table ]; }
test_rules() { check "$@"; }
procd_lock() { :; }
mwan3_init() { :; }
mwan3_active() { return 0; }
config_get_bool() { enabled=1; }
config_get() { eval "$1=\$4"; }
mwan3_set_user_iface_rules() { :; }
network_flush_cache() { show refresh; }
network_is_up() { [ "$LINK" != down ]; }
network_get_device() { DEVICE=new-dev; }
mwan3_get_true_iface() { true_iface=$2; }
mwan3_get_iface_id() { tid=2; }
mwan3_update_peer_track_ip() { :; }
mwan3_set_general_rules() { :; }
procd_running() { return 0; }
procd_send_signal() { check "signal-$3"; }
mwan3_create_iface_nft() { check ingress "$@"; }
mwan3_create_iface_rules() { check rules "$@"; }
mwan3_create_iface_route() { check routes "$@"; }
mwan3_delete_iface_rules() { check delete-rules "$@"; }
mwan3_delete_iface_route() { check delete-routes "$@"; }
mwan3_delete_iface_nft() { check delete-ingress "$@"; }
mwan3_get_iface_hotplug_state() { cat "state/iface_state/$1"; }
mwan3_apply_iface_policy() { check "policy-$2" && printf '%s\n' "$2" > "state/iface_state/$1"; }
mwan3_set_iface_hotplug_state() { printf '%s\n' "$2" > "state/iface_state/$1"; }
mwan3_flush_worse_metric_sticky() { show snap; }
mwan3_flush_unreplied_conntrack() { show unreplied; }
mwan3_flush_conntrack() { show flush "$@"; }
trap 'show "applied=$(cat state/iface_state/wan2)"; if [ -f state/event.wan2 ]; then show "pending=$(cat state/event.wan2)"; fi' EXIT
'''
        # Managed tracker always starts offline; replace initial_state default in fixture.
        fixtures += r'''
config_get() { [ "$1" != initial_state ] || { initial_state=offline; return; }; eval "$1=\$4"; }
'''
        defaults = dict(ACTION=action, INTERFACE='wan2', DEVICE='old-dev', IFUPDATE_ADDRESSES='',
                        IFUPDATE_ROUTES='', IFUPDATE_DATA='', MWAN3_STARTUP='', MWAN3_RETRY='', MWAN3_QUEUED='',
                        LINK='', STATE='online', FAIL='', QUEUED='', FIRSTCONNECT='', MWAN3_SHUTDOWN='',
                        GENERATION='', MWAN3_FROM_TRACKER='', MWAN3_GENERATION='', MWAN3_POLICY_APPLIED='')
        return self.shell(fixtures + '\n' + extra + '\n' + code, *opts, **{**defaults, **env})

    def test_syntax(self):
        for file in (HOTPLUG, COMMON, LIB, TRACK):
            subprocess.run([SHELL, '-n'], input=self.source(file), text=True, check=True, timeout=10)

    def test_delayed_lan_restores_source_rule_without_tracking(self):
        # Use the actual source-interface lookup, renderer and batch functions.
        extra = self.functions(LIB, 'mwan3_set_user_iface_rules', 'mwan3_set_user_rules',
                               'mwan3_set_user_nft_rule') + '\n' + self.functions(
            COMMON, 'mwan3_nft_batch_start', 'mwan3_nft_push', 'mwan3_nft_batch_commit') + r'''
NO_IPV6=1
MMX_MASK=0x3F00
MWAN3_NFT_BATCH=state/batch
MWAN3_BATCH_DEPTH=0
MWAN3_APPLY_FAILED=0
mwan3_active() { [ "$FAIL" != inactive ]; }
config_get_bool() { if [ "$2" = r3g_lan ]; then eval "$1=1"; else eval "$1=0"; fi; }
config_get() {
    case "$3" in
        src_iface) src_iface=$RULE_SOURCE ;;
        use_policy) use_policy=r3g_both ;;
        family) family=ipv4 ;;
        *) eval "$1=\$4" ;;
    esac
}
config_foreach() { [ "$2" = rule ] && "$1" r3g_lan; }
network_flush_cache() { :; }
network_get_device() { [ "$2" = lan ] && [ -n "$BRIDGE" ] && eval "$1=\$BRIDGE"; }
exec 3>&1
test_nft() {
    case "$1:$5" in
        list:mwan3_prerouting) [ "$FAIL" != missing-table ] ;;
        list:mwan3_rules) printf '%s\n' "$EXISTING" ;;
        -f:*)
            [ "$FAIL" != commit ] || return 1
            printf 'commit\n' >&3
            grep '^add rule ' "$2" >&3 || :
            ;;
    esac
}
trap 'if [ -e state/event.lan ] || [ -e state/generation.lan ] || [ -e state/iface_state/lan ]; then exit 9; fi' EXIT
if [ "$LATE" = 1 ]; then
    # Initial render runs before netifd exposes the bridge device.
    BRIDGE='' mwan3_set_user_rules || exit 8
fi
'''

        def event(action='ifup', expected=0, **env):
            defaults = dict(INTERFACE='lan', DEVICE='br-old', BRIDGE='br-lan', EXISTING='',
                            LATE='', RULE_SOURCE='lan')
            return self.hotplug(action, expected, extra=extra, **{**defaults, **env})

        restored = ['commit', 'add rule inet mwan3 mwan3_rules  iifname "br-lan" meta nfproto ipv4 '
                    'meta mark & 0x3F00 == 0 jump mwan3_policy_r3g_both']
        self.assertEqual(event(BRIDGE=''), [])
        self.assertEqual(event(DEVICE='', LATE='1'), ['commit', *restored])
        self.assertEqual(event('ifup', EXISTING='iifname "br-old"'), restored)
        self.assertEqual(event('ifupdate', IFUPDATE_ADDRESSES='1', EXISTING='iifname "br-old"'), restored)
        self.assertEqual(event(EXISTING='iifname "br-lan"'), [])
        self.assertEqual(event(RULE_SOURCE='guest'), [])
        self.assertEqual(event(MWAN3_STARTUP='init'), [])
        self.assertEqual(event(FAIL='inactive'), [])
        self.assertEqual(event(FAIL='missing-table'), [])
        self.assertEqual(event(FAIL='commit', expected=1), [])
        self.assertEqual(event(MWAN3_RETRY='1'), [])
        for action in ('ifdown', 'connected', 'disconnected'):
            self.assertEqual(event(action), [])

    def test_address_and_route_updates_use_current_device_and_notify_tracker(self):
        for flag in ('IFUPDATE_ADDRESSES', 'IFUPDATE_ROUTES'):
            with self.subTest(flag=flag):
                self.assertEqual(self.hotplug('ifupdate', **{flag: '1'}), [
                    'refresh', 'policy-offline', 'flush wan2 ifupdate', 'delete-routes wan2',
                    'routes wan2', 'rules wan2 new-dev', 'ingress wan2 new-dev',
                    'signal-USR2', 'applied=offline',
                ])
        self.assertEqual(self.hotplug('ifupdate', IFUPDATE_DATA='1'), ['applied=online'])

    def test_failed_withdrawal_preserves_routing_and_queues_teardown(self):
        self.assertEqual(self.hotplug('ifdown', 1, FAIL='policy-offline'), [
            'policy-offline', 'signal-USR1', 'applied=online', 'pending=ifdown',
        ])
        self.assertEqual(self.hotplug('ifdown', QUEUED='ifdown', MWAN3_RETRY='1', MWAN3_QUEUED='ifdown'), [
            'policy-offline', 'flush wan2 ifdown', 'delete-rules wan2', 'delete-routes wan2',
            'delete-ingress wan2', 'signal-USR1', 'applied=offline',
        ])
        self.assertEqual(self.hotplug('ifdown', QUEUED='ifupdate', MWAN3_RETRY='1', MWAN3_QUEUED='ifdown'), [
            'applied=online', 'pending=ifupdate',
        ])
        self.assertEqual(self.hotplug('ifupdate', 1, IFUPDATE_ADDRESSES='1', FAIL='missing-table'), [
            'signal-USR2', 'applied=online', 'pending=ifupdate',
        ])
        self.assertEqual(self.hotplug('ifupdate', 1, IFUPDATE_ADDRESSES='1', LINK='down'), [
            'refresh', 'signal-USR2', 'applied=online', 'pending=ifupdate',
        ])

    def test_failed_recovery_does_not_publish_online(self):
        for failed, last in (('routes', 'routes wan2'), ('rules', 'rules wan2 new-dev'),
                             ('ingress', 'ingress wan2 new-dev'), ('check-route', 'check-route 4 2 new-dev'),
                             ('policy-online', 'policy-online')):
            with self.subTest(failed=failed):
                out = self.hotplug('connected', 1, FAIL=failed, STATE='offline')
                self.assertEqual(out[-2:], [last, 'applied=offline'])
                self.assertNotIn('snap', out)
        self.assertEqual(self.hotplug('connected', STATE='offline')[-4:], [
            'snap', 'unreplied', 'flush wan2 connected', 'applied=online',
        ])
        self.assertEqual(self.hotplug('connected', 1, STATE='offline', LINK='down'), ['refresh', 'applied=offline'])

    def test_stale_probe_cannot_publish_online_after_link_update(self):
        self.assertEqual(self.hotplug('connected', 1, STATE='offline', GENERATION='5',
                                      MWAN3_FROM_TRACKER='1', MWAN3_GENERATION='4'), ['applied=offline'])
        self.assertEqual(self.hotplug('connected', STATE='offline', GENERATION='5',
                                      MWAN3_FROM_TRACKER='1', MWAN3_GENERATION='5')[-1], 'applied=online')
        self.assertEqual(self.hotplug('connected', STATE='online', MWAN3_POLICY_APPLIED='1'), ['applied=online'])
        self.assertEqual(self.hotplug('disconnected', 1, STATE='online', GENERATION='5',
                                      MWAN3_FROM_TRACKER='1', MWAN3_GENERATION='4'), ['applied=online'])

    def test_tracker_rebind_and_policy_reconciliation(self):
        funcs = self.functions(TRACK, 'disconnected', 'connected', 'firstconnect',
                               'link_generation', 'reconcile_iface')
        out = self.shell(funcs + r'''
MWAN3_STATUS_DIR=state
MWAN3TRACK_STATUS_DIR=track
INTERFACE=wan2
mkdir -p state/iface_state track/wan2
printf 'online\n' > state/iface_state/wan2
printf '100\n' > track/wan2/TIME
network_flush_cache() { :; }
network_get_device() { DEVICE=new-dev; }
network_is_up() { return 0; }
mwan3_get_true_iface() { true_iface=wan2; }
config_get() { STATUS=offline; }
mwan3_get_src_ip() { SRC_IP=192.0.2.2; }
started() { :; }
get_uptime() { printf '101\n'; }
LOG() { :; }
env() { printf '%s\n' "$*"; return 1; }
SRC_IP=192.0.2.1
STATUS=online
firstconnect
[ ! -s track/wan2/TIME ] || exit 9
printf '%s\n' "$STATUS $SRC_IP"
reconcile_iface || :
reconcile_iface || :
printf 'offline\n' > state/iface_state/wan2
reconcile_iface
printf 'ifup\n' > state/event.wan2
reconcile_iface || :
''')
        self.assertEqual(out[0], 'offline 192.0.2.2')
        self.assertEqual(out[1], out[2])
        self.assertIn('ACTION=disconnected', out[1])
        self.assertIn('ACTION=ifup', out[3])
        self.assertIn('MWAN3_RETRY=1 MWAN3_QUEUED=ifup', out[3])
        self.assertEqual(len(out), 4)

    def test_nft_failure_keeps_published_state(self):
        funcs = self.functions(COMMON, 'mwan3_nft_batch_start', 'mwan3_nft_batch_commit', 'mwan3_nft_push')
        funcs += '\n' + self.functions(LIB, 'mwan3_get_iface_hotplug_state', 'mwan3_apply_iface_policy')
        out = self.shell(funcs + r'''
mkdir -p state/iface_state
printf 'offline\n' > state/iface_state/wan2
MWAN3_STATUS_DIR=state
MWAN3_NFT_BATCH=state/batch
MWAN3_BATCH_DEPTH=0
NFT=test_nft
LOG() { :; }
mwan3_set_policies_nft() {
    mwan3_nft_push "$(mwan3_get_iface_hotplug_state wan2)"
    [ "$RENDER_FAIL" != 1 ] || MWAN3_APPLY_FAILED=1
}
mwan3_delete_iface_map_entries() { :; }
test_nft() {
    printf 'commit: %s / published: %s\n' "$(cat "$2")" "$(cat state/iface_state/wan2)" >&3
    [ "$COMMIT_FAIL" != 1 ]
}
exec 3>&1
RENDER_FAIL=1
mwan3_apply_iface_policy wan2 online && exit 1
RENDER_FAIL=0 COMMIT_FAIL=1
mwan3_apply_iface_policy wan2 online && exit 2
[ -f state/iface_state/wan2.pending ] || exit 4
cat state/iface_state/wan2
COMMIT_FAIL=0
mwan3_apply_iface_policy wan2 online || exit 3
[ ! -e state/iface_state/wan2.pending ] || exit 5
cat state/iface_state/wan2
''')
        self.assertEqual(out, ['commit: online / published: offline', 'offline',
                               'commit: online / published: offline', 'online'])

    def test_cleanup_uses_only_owned_family_and_handles_empty_table(self):
        funcs = self.functions(LIB, 'mwan3_delete_iface_route', 'mwan3_delete_iface_rules')
        out = self.shell(funcs + r'''
mkdir -p state
: > state/table.ipv4.2
MWAN3_STATUS_DIR=state
MWAN3_MANAGE_RULES=test_rules
NO_IPV6=0
IP4=ip4
IP6=ip6
MMX_MASK=0x3f00
MWAN3_IIF_RULE_BASE=1000
MWAN3_FWMARK_RULE_BASE=2000
MWAN3_UNREACHABLE_RULE_BASE=3000
MWAN3_INTERFACE_MAX=60
config_get() { family=$FAMILY; }
mwan3_get_iface_id() { id=2; }
mwan3_id2mask() { printf '0x200'; }
ip4() { printf 'v4 %s\n' "$*"; }
ip6() { printf 'v6 %s\n' "$*"; }
test_rules() { printf '%s\n' "$*"; [ "$1" != has-table ] || return "$HAS"; }
FAMILY=ipv4 HAS=0
mwan3_delete_iface_rules wan2 || exit 1
mwan3_delete_iface_route wan2 || exit 2
HAS=1
mwan3_delete_iface_route wan2 || exit 3
HAS=2
mwan3_delete_iface_route wan2 && exit 4
FAMILY=ipv6 HAS=0
mwan3_delete_iface_rules wan2 || exit 5
mwan3_delete_iface_route wan2 || exit 6
''')
        self.assertEqual(out, ['delete-iface 2 1000 2000 0x3f00 3063 4 0x200', 'has-table 4 2',
                               'v4 route flush table 2', 'has-table 4 2', 'has-table 4 2'])

    def ucode(self, source):
        driver = r'''
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
const {default: load} = await import(pathToFileURL(process.argv[1]));
const w = await load({printErr: () => {}});
const src = readFileSync(0, 'utf8');
const ptr = w._malloc(Buffer.byteLength(src)+1);
w.stringToUTF8(src, ptr, Buffer.byteLength(src)+1);
w._ucode_run(ptr);
const err = w.UTF8ToString(w._ucode_get_error());
if (err) throw Error(err);
console.log(w.UTF8ToString(w._ucode_get_output()));
'''
        r = subprocess.run([NODE, '--input-type=module', '-e', driver, str(Path(UCODE).resolve())],
                           input=source, text=True, capture_output=True, check=False, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    @unittest.skipUnless(UCODE and NODE, 'set R3G_UCODE_WASM and provide Node')
    def test_rule_cleanup_ucrtnl_family_and_selectors(self):
        script = self.source('lib/mwan3/mwan3-manage-rules.uc')
        script = re.sub(r'(?m)^(#!.*|import .*)\n', '', script).replace('ARGV[', 'args[')
        result = self.ucode(r'''
let args = ["delete-iface", "2", "1000", "2000", "0x3f00", "3063", "4", "0x200"];
let calls = [];
let rtnl = {
    const: {AF_INET:2, AF_INET6:10, NLM_F_DUMP:768, RTM_GETRULE:34, RTM_DELRULE:33,
            FR_ACT_TO_TBL:1},
    error: () => null,
    request: (cmd, flags, payload) => {
        push(calls, [cmd, payload]);
        // Pinned rtnl doesn't decode the name in FRA_IFNAME reliably.
        if (cmd == 34 && payload.family == 2) return [
            {table:2, action:1, priority:1002},
            {table:2, action:1, priority:2002, fwmark:512, fwmask:16128},
            {table:2, action:1, priority:2002, fwmark:768, fwmask:16128},
            {table:2, action:1, priority:3063, src:"192.0.2.2/32"},
            {table:10, action:1, priority:1002},
        ];
        return null;
    }
};
function log_open() {}
''' + script + '\nprint(calls);')
        self.assertEqual(result[0], [34, {'family': 2}])
        self.assertEqual([(cmd, payload['family'], payload['table'], payload['priority'])
                          for cmd, payload in result[1:]],
                         [(33, 2, 2, 1002), (33, 2, 2, 2002), (33, 2, 2, 3063)])
        self.assertEqual(result[2][1]['fwmark'], 512)

    @unittest.skipUnless(UCODE and NODE, 'set R3G_UCODE_WASM and provide Node')
    def test_route_setup_needs_netifd_and_propagates_rtnl_errors(self):
        script = self.source('lib/mwan3/mwan3-create-iface-route.uc')
        script = re.sub(r'(?m)^(#!.*|import .*)\n', '', script).replace('ARGV[', 'args[')
        setup = r'''
let args = ["4", "2", "0"];
let i = 0, fail, calls, errors;
let uci = {cursor: () => ({
    load: () => true, get: () => null, unload: () => true,
    foreach: (pkg, type, cb) => {
        cb({".name":"wan", enabled:"1"}); cb({".name":"wan2", enabled:"1"});
    },
})};
let ubus = {connect: () => fail == "netifd" ? null : ({
    call: () => ({interface:[{interface:"wan", l3_device:"wan-dev"},
                             {interface:"wan2", l3_device:"wan2-dev"}]}),
    disconnect: () => null,
})};
let rtnl = {const: {RTM_GETROUTE:26, RTM_NEWROUTE:24, NLM_F_DUMP:768, NLM_F_CREATE:1024,
                   NLM_F_REPLACE:256, RT_TABLE_MAIN:254, AF_INET:2, AF_INET6:10},
    request: (cmd, flags, payload) => {
        push(calls, [cmd, payload]);
        if (cmd == 26) return fail == "dump" ? false : [
            {family:2, table:254, oif:"wan-dev", gateway:"192.0.2.1"},
            {family:2, table:254, oif:"wan2-dev", gateway:"198.51.100.1"},
        ];
        return fail != "add";
    },
    error: () => fail == "dump" || (fail == "add" && length(calls) > 1) ? "fixture error" : null,
};
function log_open() {}
function log_msg(l, m) { push(errors, m); }
'''
        result = self.ucode(setup + '\nfunction run() {\n' + script.replace('exit(1);', 'return 1;') + r'''
    return 0;
}
let results = {};
for (fail in ["netifd", "dump", "add", ""]) {
    calls = [];
    errors = [];
    let rc = run();
    results[fail] = {rc, calls, errors};
}
print(results);
''')
        self.assertEqual(result['netifd']['calls'], [])
        self.assertEqual([r['rc'] for r in result.values()], [1, 1, 1, 0])
        self.assertEqual(len(result['dump']['calls']), 1)
        self.assertEqual(result['']['calls'][1], [24, {'family': 2, 'table': 2,
                                                      'oif': 'wan2-dev', 'gateway': '198.51.100.1'}])
        self.assertEqual(len(result['']['calls']), 2)

    def test_startup_uses_managed_destination_set_and_aborts_on_dump_failure(self):
        funcs = self.functions(COMMON, 'mwan3_nft_batch_start', 'mwan3_nft_batch_commit', 'mwan3_nft_push')
        funcs += '\n' + self.functions(LIB, 'mwan3_set_connected_sets', 'mwan3_set_connected_ipv4',
                                        'mwan3_set_connected_ipv6')
        out = self.shell(funcs + r'''
MWAN3_NFT_BATCH=batch
MWAN3_BATCH_DEPTH=0
MWAN3_LIST_ROUTES=list_routes
NFT=commit
NO_IPV6=0
list_routes() {
    [ "$FAIL" != "$1:$2" ] || return 1
    [ "$2" != managed ] || printf '203.0.113.10/32\n'
}
commit() { cat "$2" >&3; }
exec 3>&1
FAIL=6:main
mwan3_set_connected_sets && exit 1
MWAN3_APPLY_FAILED=0 FAIL=''
mwan3_set_connected_sets
''')
        self.assertEqual(out, ['flush set inet mwan3 mwan3_static_v4',
                               'add element inet mwan3 mwan3_static_v4 { 203.0.113.10/32 }',
                               'flush set inet mwan3 mwan3_connected_v4',
                               'add element inet mwan3 mwan3_connected_v4 { 224.0.0.0/3 }',
                               'flush set inet mwan3 mwan3_connected_v6'])

    @unittest.skipUnless(UCODE and NODE, 'set R3G_UCODE_WASM and provide Node')
    def test_managed_bypass_selects_only_matching_installed_routes(self):
        source = self.source('usr/share/ucode/mwan3/common.uc')
        # Pure selector from the shipped module. All inputs are fixture data.
        source = re.sub(r'(?m)^(import|export) .*\n', '', source)
        result = self.ucode(source + r'''
let row = {r3g_managed:"1", disabled:"0", interface:"wan2", target:"203.0.113.10",
           netmask:"255.255.255.255", gateway:"192.0.2.1", metric:"13"};
let route = {family:2, table:254, type:1, protocol:4, dst:"203.0.113.10/32",
             oif:"eth0.3", gateway:"192.0.2.1", priority:13};
let dev = {wan2:"eth0.3"};
let test = (r, s, d) => select_managed_ipv4_routes([s ?? row], d ?? dev, r);
print({
    host: test([route, route]),
    removed: test([]),
    wrong_device: test([{...route, oif:"eth0.2"}]),
    wrong_gateway: test([{...route, gateway:"192.0.2.254"}]),
    wrong_metric: test([{...route, priority:12}]),
    foreign_table: test([{...route, table:2}]),
    kernel_route: test([{...route, protocol:2}]),
    disabled: test([route], {...row, disabled:"1"}),
    foreign: test([route], {...row, r3g_managed:"0"}),
    down: test([route], row, {}),
    broad: test([{...route, dst:"128.0.0.0/1"}], {...row, target:"128.0.0.0", netmask:"128.0.0.0"}),
    broad_quarter: test([{...route, dst:"192.0.0.0/2"}], {...row, target:"192.0.0.0", netmask:"192.0.0.0"}),
    lan_host: test([{...route, oif:"br-lan", gateway:null, priority:null}],
                   {...row, interface:"lan", gateway:null, metric:"0"}, {lan:"br-lan"}),
    source_specific: test([{...route, src:"192.0.2.0/24"}]),
    missing_metric: test([route], {...row, metric:null}),
    default_route: managed_ipv4_prefix("0.0.0.0", "0.0.0.0"),
    malformed: managed_ipv4_prefix("203.0.113.10", "255.0.255.0"),
    noncanonical: managed_ipv4_prefix("203.0.113.10", "255.255.255.0")
});
''')
        self.assertEqual(result, dict(host=['203.0.113.10/32'], removed=[], wrong_device=[],
                                     wrong_gateway=[], wrong_metric=[], foreign_table=[], kernel_route=[],
                                     disabled=[], foreign=[], down=[], broad=['128.0.0.0/1'],
                                     broad_quarter=['192.0.0.0/2'], lan_host=['203.0.113.10/32'],
                                     source_specific=[], missing_metric=[],
                                     default_route=None, malformed=None, noncanonical=None))

    @unittest.skipUnless(UCODE and NODE, 'set R3G_UCODE_WASM and provide Node')
    def test_rtmon_retries_failed_batch_and_removes_deleted_host_route(self):
        text = self.source('usr/sbin/mwan3rtmon')
        fn = re.search(r'(?ms)^function populate_connected_set\(\) \{.*?^\}$', text)[0]
        result = self.ucode(r'''
const AF_INET = 2, RT_TABLE_MAIN = 254;
let family_num = AF_INET, last_connected_fingerprint = "";
let managed = ["203.0.113.10/32"], batches = [], flags = [];
function get_all_routes() { return []; }
function managed_ipv4_routes(routes) { return managed; }
function nft_batch(cmds) { push(batches, cmds); return length(batches) > 1; }
''' + fn + r'''
populate_connected_set(); // failure must leave the batch eligible
push(flags, last_connected_fingerprint);
populate_connected_set(); // same snapshot, succeeds
populate_connected_set(); // unchanged and committed, do nothing
managed = [];            // route removed
populate_connected_set();
print({flags, batches});
''')
        add = 'add element inet mwan3 mwan3_static_v4 { 203.0.113.10/32 }'
        self.assertEqual(result['flags'], [''])
        self.assertEqual(len(result['batches']), 3)
        self.assertEqual(result['batches'][0], result['batches'][1])
        self.assertIn(add, result['batches'][1])
        self.assertIn('flush set inet mwan3 mwan3_static_v4', result['batches'][2])
        self.assertNotIn(add, result['batches'][2])


if __name__ == '__main__':
    unittest.main()
