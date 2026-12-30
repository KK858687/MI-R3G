"""Exercise the patched miniupnpd ACL module with a fake clock and I/O.

No daemon, socket, firewall, or production lease file is opened. The MIPS
compile of the complete patched sources is a separate build check.
"""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


PATCH = (Path(__file__).resolve().parents[1] / 'patches/miniupnpd/900-r3g-control.patch').read_text('utf-8')


def added_file(name):
    section = PATCH.split(f'+++ b/{name}\n', 1)[1].split('\ndiff --git ', 1)[0]
    return '\n'.join(line[1:] for line in section.splitlines() if line.startswith('+'))


class DaemonTime(unittest.TestCase):
    def test_control_integration(self):
        control = added_file('r3g_control.c')
        self.assertLess(control.index('if (!seen || rights'), control.index('r3g_acl_request('))
        self.assertLess(control.index('!valid_client(&addr'), control.index('r3g_acl_request('))
        self.assertIn('!(msg.msg_flags & MSG_TRUNC)', control)
        self.assertIn('else if (n <= 128)', control)
        self.assertIn('r3g_control.o r3g_acl.o', PATCH)
        self.assertIn('if (r3g_acl_init() < 0)', PATCH)
        self.assertLess(PATCH.index('r3g_acl_tick(&timeout)'), PATCH.index('if(select(max_fd+1'))
        self.assertLess(PATCH.index('r3g_acl_tick(NULL)'), PATCH.index('r3g_control_read(s_r3g)'))
        self.assertIn('r3g_acl_shutdown();', PATCH)
        self.assertIn('check_upnp_rule_against_permissions(rules, count, p->dport, addr,', PATCH)
        self.assertIn('r3g_nft_delete_mapping(&list[i])', PATCH)
        self.assertIn('!check_upnp_rule_against_permissions(rules, count, ep, addr, ip, d)', PATCH)
        self.assertIn('lease_file_commit_remove(tmpfilename)', PATCH)

    def test_deadlines_and_transitions(self):
        if os.name == 'nt':
            compiler = shutil.which('zig')
            if not compiler:
                self.skipTest('requires Zig on PATH for the Windows C fixture')
            command = [compiler, 'cc', '-lws2_32']
        else:
            compiler = shutil.which('cc')
            if not compiler:
                self.skipTest('requires a host C compiler')
            command = [compiler]
        source = added_file('r3g_acl.c')
        source = source[source.index('#define ACL_LEASE_FILE'):]
        with tempfile.TemporaryDirectory(prefix='r3g-daemon-time-') as temp:
            fixture = Path(temp, 'fixture.c')
            exe = Path(temp, 'fixture.exe' if os.name == 'nt' else 'fixture')
            fixture.write_text(PREAMBLE + source + TESTS, encoding='utf-8')
            subprocess.run(command + ['-std=gnu99', '-Wall', '-Wextra', '-Werror', str(fixture),
                                      '-o', str(exe)], cwd=temp, check=True, timeout=120)
            subprocess.run([str(exe)], cwd=temp, check=True, timeout=10)


PREAMBLE = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
static char *fixture_strsep(char **s, const char *delim) {
    char *start = *s;
    if (start && (*s = strpbrk(start, delim))) *(*s)++ = '\0';
    return start;
}
#define strsep fixture_strsep
#else
#include <arpa/inet.h>
#include <sys/time.h>
#endif
#define ENABLE_LEASEFILE
#define ENABLE_NATPMP
#define ENABLE_IPV6
#define ENABLEUPNPMASK 1
#define SECUREMODEMASK 2
#define IPV6DISABLEDMASK 4
#define ENABLENATPMPMASK 8
#define GETFLAG(m) (flags & (m))
#define R3G_ACL_DATAGRAM_MAX 65535
#define syslog(...) ((void)0)
struct upnpperm {
    enum {UPNPPERM_ALLOW = 1, UPNPPERM_DENY} type;
    unsigned short eport_min, eport_max;
    struct in_addr address, mask;
    unsigned short iport_min, iport_max;
    char *re;
};
static struct upnpperm base = {.type = UPNPPERM_DENY, .eport_max = 65535, .iport_max = 65535};
static struct upnpperm *upnppermlist = &base;
static unsigned int num_upnpperm = 1;
static const char *lease_file = "/var/run/miniupnpd.leases";
static int flags, lease_calls, live_calls, live_error, lease_error, delay, failed_clock;
static struct timespec wall = {1800000000, 0}, monotonic = {123, 0};
static void advance(int seconds) { wall.tv_sec += seconds; monotonic.tv_sec += seconds; }
static int fixture_clock(int id, struct timespec *result) {
    *result = id == CLOCK_REALTIME ? wall : monotonic;
    return failed_clock ? -1 : 0;
}
#define clock_gettime fixture_clock
static int r3g_prune_leases(const struct upnpperm *rules, unsigned int count) {
    assert(rules == upnppermlist && count == num_upnpperm);
    ++lease_calls;
    return lease_error;
}
static int r3g_nft_prune_acl(const struct upnpperm *rules, unsigned int count) {
    assert(rules == upnppermlist && count == num_upnpperm);
    ++live_calls;
    advance(delay);
    delay = 0;
    return live_error;
}
'''


TESTS = r'''
#define END "deny 0-65535 0.0.0.0/0 0-65535\n"
#define EXCLUDE "deny 6000-6000 0.0.0.0/0 0-65535\n"
#define ALLOW "allow 1024-65535 192.168.1.2/32 0-65535\n"
#define FULL EXCLUDE ALLOW END
#define HEADER "ACL 1800000025\n"
#define SEND(s) r3g_acl_request((s), sizeof(s)-1)
int main(void) {
    struct timeval timeout = {30, 0};
    struct upnpperm *held;
    const char *bad[] = {"ACL 0\n" END, "ACL +1800000025\n" FULL, "ACL 01800000025\n" FULL,
        "ACL 1800000000\n" FULL, "ACL 1800000026\n" FULL, "ACL 99999999999999999999\n" FULL,
        HEADER, HEADER ALLOW, HEADER END ALLOW, HEADER ALLOW EXCLUDE END,
        HEADER "allow 1024-65535 192.168.1.2/24 0-65535\n" END,
        HEADER "allow 1024-65535 192.168.1.0/33 0-65535\n" END,
        HEADER "allow 0-65535 192.168.1.0/24 0-65535\n" END,
        HEADER "allow 1024-65535 0.0.0.0/0 0-65535\n" END,
        HEADER "deny 6000-5999 0.0.0.0/0 0-65535\n" END,
        HEADER "deny 6000-65536 0.0.0.0/0 0-65535\n" END,
        HEADER "deny 0-65535 0.0.0.0/0 0-65535 #ACL\n", HEADER END "\n", HEADER END END,
        HEADER "deny\n", HEADER "allow 1024-65535\n" END};
    flags = ENABLEUPNPMASK | SECUREMODEMASK | IPV6DISABLEDMASK | ENABLENATPMPMASK;
    assert(r3g_acl_init() == 0 && live_calls == 0 && SEND(HEADER FULL) < 0);
    flags &= ~ENABLENATPMPMASK;
    base.re = "custom";
    assert(r3g_acl_init() == 0 && live_calls == 0);
    base.re = NULL;
    assert(r3g_acl_init() == 0 && live_calls == 1 && lease_calls == 1);
    for (size_t i = 0; i < sizeof(bad)/sizeof(bad[0]); ++i)
        assert(r3g_acl_request(bad[i], strlen(bad[i])) < 0);
    assert(SEND(HEADER "\0" FULL) < 0 && SEND("ACL 18\0\n" FULL) < 0);
    assert(r3g_acl_request(HEADER FULL, 65536) < 0 && upnppermlist == &base);
    assert(SEND(HEADER FULL) == 0 && num_upnpperm == 3 && live_calls == 2);
    held = upnppermlist;
    assert(held[0].eport_min == 6000 && held[0].type == UPNPPERM_DENY);
    assert(held[1].type == UPNPPERM_ALLOW && ntohl(held[1].mask.s_addr) == UINT32_MAX);
    advance(10);
    assert(SEND("ACL 1800000035\n" FULL) == 0 && live_calls == 2 && upnppermlist == held);
    assert(SEND("ACL 1800000035\n" ALLOW) < 0 && upnppermlist == held);
    advance(15);
    r3g_acl_tick(&timeout);
    assert(timeout.tv_sec == 1 && !timeout.tv_usec && upnppermlist == held);
    timeout = (struct timeval){0, 100};
    r3g_acl_tick(&timeout);
    assert(timeout.tv_usec == 100 && timeout.tv_sec == 0);
    advance(10);
    r3g_acl_tick(NULL);
    assert(upnppermlist == &base && live_calls == 3 && lease_calls == 3);
    assert(SEND("ACL 0\n") == 0 && live_calls == 3);
    assert(SEND("ACL 1800000060\n" FULL) == 0);
    assert(SEND("ACL 1800000036\n" ALLOW END) == 0 && num_upnpperm == 2 && live_calls == 5);
    wall.tv_nsec = monotonic.tv_nsec = 750000000;
    timeout = (struct timeval){5, 0};
    r3g_acl_tick(&timeout);
    assert(!timeout.tv_sec && timeout.tv_usec == 250000);
    advance(1);
    wall.tv_nsec = monotonic.tv_nsec = 0;
    r3g_acl_tick(NULL);
    assert(upnppermlist == &base && live_calls == 6);
    assert(SEND("ACL 1800000037\n" FULL) == 0);
    monotonic.tv_sec++;
    wall.tv_nsec = 950000000;
    r3g_acl_tick(NULL); /* tiny realtime lag cannot move the monotonic cap */
    assert(upnppermlist == &base);
    wall.tv_sec++; wall.tv_nsec = 0;
    assert(SEND("ACL 1800000060\n" FULL) == 0);
    wall.tv_sec -= 2;
    r3g_acl_tick(NULL);
    assert(upnppermlist == &base && SEND("ACL 1800000060\n" FULL) < 0);
    advance(25);
    assert(SEND("ACL 1800000085\n" FULL) == 0);
    wall.tv_sec += 2;
    r3g_acl_tick(NULL);
    assert(upnppermlist == &base && SEND("ACL 1800000085\n" FULL) < 0);
    advance(25);
    assert(SEND("ACL 1800000112\n" FULL) == 0);
    failed_clock = 1;
    r3g_acl_tick(NULL);
    assert(upnppermlist == &base && SEND("ACL 1800000112\n" FULL) < 0);
    failed_clock = 0;
    delay = 3;
    assert(SEND("ACL 1800000089\n" FULL) < 0 && upnppermlist == &base);
    assert(SEND("ACL 1800000112\n" FULL) == 0);
    live_error = -1;
    assert(SEND("ACL 0\n") < 0 && upnppermlist == &base);
    assert(SEND("ACL 1800000112\n" FULL) < 0);
    live_error = 0;
    advance(1);
    r3g_acl_tick(NULL);
    lease_error = -1;
    assert(SEND("ACL 1800000112\n" FULL) < 0 && upnppermlist == &base);
    lease_error = 0;
    advance(1);
    r3g_acl_tick(NULL);
    assert(SEND("ACL 1800000112\n" FULL) == 0);
    r3g_acl_shutdown();
    assert(upnppermlist == &base && num_upnpperm == 1 && live_calls == lease_calls);
    wall.tv_sec = 1;
    assert(SEND("ACL 26\n" FULL) < 0);
    return 0;
}
'''
