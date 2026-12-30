"""Exercise device-scoped lease identity using code from the pinned daemon patch."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


PATCH = (Path(__file__).resolve().parents[1] / 'patches/miniupnpd/900-r3g-control.patch').read_text('utf-8')


def patched_function(file, name):
    section = PATCH.split(f'+++ b/{file}\n', 1)[1].split('\ndiff --git ', 1)[0]
    # Retain context so declarations and unchanged branches within a hunk compile.
    code = '\n'.join(line[1:] for line in section.splitlines() if line.startswith((' ', '+')))
    match = re.search(rf'(?m)^{name}\(', code)
    if not match:
        raise AssertionError(f'missing function {name}')
    start = match.start()
    return code[start:code.index('\n}', start) + 2]


class DaemonWAN(unittest.TestCase):
    def test_scoped_pair_is_used_for_writes(self):
        self.assertIn('NFT_META_IIFNAME', PATCH)
        self.assertIn('NFT_CT_PROTO_DST, IP_CT_DIR_ORIGINAL', PATCH)
        self.assertIn('r3g_find_redirect(ifname, eport, proto, &old_redirect)', PATCH)
        self.assertIn('r3g_nft_write_pair(redirect, filter, old_redirect, old_filter, generation)', PATCH)
        self.assertIn('NFNL_BATCH_GENID, htonl(generation)', PATCH)
        self.assertIn('r3g_mapping_at(ext_if_name, index, &m)', PATCH)
        self.assertIn('r3g_redirect_by_index(i, NULL, tmp->ifname', PATCH)
        self.assertIn('r3g_delete_from_device(tmp->ifname, tmp->eport, tmp->proto)', PATCH)

    def test_device_and_port_identify_a_mapping(self):
        if os.name == 'nt':
            zig = shutil.which('zig')
            if not zig:
                self.skipTest('requires Zig on PATH for the Windows C fixture')
            command = [zig, 'cc', '-lws2_32']
        else:
            cc = shutil.which('cc')
            if not cc:
                self.skipTest('requires a host C compiler')
            command = [cc]
        misc = 'netfilter_nft/nftnlrdr_misc.c'
        rdr = 'netfilter_nft/nftnlrdr.c'
        redirect = 'upnpredirect.c'
        components = [
            ('int', misc, 'r3g_valid_ifname'),
            ('static int', rdr, 'r3g_ipv4_redirect'),
            ('static const char *', rdr, 'r3g_rule_ifname'),
            ('static int', rdr, 'r3g_find_redirect'),
            ('static void', rdr, 'r3g_copy_mapping'),
            ('static int', rdr, 'r3g_same_target'),
            ('static int', rdr, 'r3g_find_filter'),
            ('int', rdr, 'r3g_mapping_at'),
            ('int', rdr, 'r3g_nft_delete_mapping'),
            ('int', rdr, 'r3g_write_mapping'),
            ('static int', redirect, 'lease_number'),
            ('static int', redirect, 'lease_unhex'),
            ('static int', redirect, 'lease_parse'),
            ('static int', redirect, 'lease_matches'),
        ]
        with tempfile.TemporaryDirectory(prefix='r3g-daemon-wan-') as temp:
            exe = Path(temp, 'fixture.exe' if os.name == 'nt' else 'fixture')
            source = Path(temp, 'fixture.c')
            source.write_text(PREAMBLE + '\n' + '\n'.join(
                ret + '\n' + patched_function(file, name) for ret, file, name in components
            ) + CASES, encoding='utf-8')
            subprocess.run(command + ['-std=gnu99', '-Wall', '-Wextra', '-Werror', str(source),
                                       '-o', str(exe)], cwd=temp, check=True, timeout=120)
            subprocess.run([str(exe)], cwd=temp, check=True, timeout=10)


PREAMBLE = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <ws2ipdef.h>
static char *fixture_strsep(char **s, const char *delim) {
    char *start = *s;
    if (start && (*s = strpbrk(start, delim))) *(*s)++ = '\0';
    return start;
}
#define strsep fixture_strsep
typedef uint32_t in_addr_t;
#else
#include <arpa/inet.h>
#endif
#define IFNAMSIZ 16
#define R3G_DESC_MAX 256
#define LEASE_PREFIX "R3G1:"
#define LEASE_WAN_PREFIX "R3G2:"
#define LEASE_DESC_MAX 256
#define USE_NFTABLES 1
static const char *ext_if_name = "pppoe-wan";
typedef struct test_rule {
    struct test_rule *entry;
    int nat_type, nat_family;
    uint32_t ingress_ifidx;
    char ingress_ifname[IFNAMSIZ];
    int proto;
    unsigned short dport, nat_port, sport, mapping_eport;
    in_addr_t saddr, nat_addr, daddr;
    int type, filter_action;
    uint64_t handle;
    uint64_t created;
    unsigned int expires;
    char *desc;
} rule_t;
struct r3g_mapping {
    char ifname[IFNAMSIZ];
    in_addr_t remote, internal;
    unsigned short eport, iport;
    int proto;
    uint64_t created;
    unsigned int expires;
    char desc[R3G_DESC_MAX + 1];
};
static rule_t *head_redirect, *head_filter, *deleted_redirect, *deleted_filter;
enum {RULE_FILTER = 1, NF_ACCEPT = 2, RULE_NAT, NFT_NAT_DNAT, NFPROTO_IPV4};
#define LIST_FOREACH(i,h,f) for ((i) = *(h); (i); (i) = (i)->f)
static char *fixture_indextoname(unsigned idx, char *name) {
    return idx == 2 ? strcpy(name, "pppoe-wan") : NULL;
}
#define if_indextoname fixture_indextoname
/* Capture arguments at the rule builder and transaction boundaries. This
 * fixture makes no netlink calls and does not emulate kernel behaviour. */
struct nftnl_rule {
    char device[IFNAMSIZ];
    int proto;
    unsigned short eport, iport;
    in_addr_t remote, internal;
    uint64_t created;
    unsigned int expires;
};
static struct nftnl_rule dnat, forward_rule;
static rule_t *replaced_redirect, *replaced_filter;
static unsigned writes;
static int write_result, metadata_error;
enum {nft_nat_family = 11, nft_ipv4_family = 12};
static struct nftnl_rule *rule_set_dnat(int family, const char *dev, int proto,
        in_addr_t remote, unsigned short ep, in_addr_t addr, unsigned short ip,
        const char *desc, const char *handle) {
    assert(family == nft_nat_family && !desc && !handle);
    dnat = (struct nftnl_rule){.proto=proto, .remote=remote, .internal=addr, .eport=ep, .iport=ip};
    strcpy(dnat.device, dev);
    return &dnat;
}
static struct nftnl_rule *rule_set_filter(int family, const char *dev, int proto,
        in_addr_t remote, in_addr_t addr, unsigned short ep, unsigned short ip,
        unsigned short rp, const char *desc, const char *handle) {
    assert(family == nft_ipv4_family && !rp && !desc && !handle);
    forward_rule = (struct nftnl_rule){.proto=proto, .remote=remote, .internal=addr, .eport=ep, .iport=ip};
    strcpy(forward_rule.device, dev);
    return &forward_rule;
}
static int r3g_nft_set_userdata(struct nftnl_rule *r, const char *desc, uint64_t created,
                                uint16_t ep, uint32_t expires) {
    assert(desc && !strcmp(desc, "fixture") && ep == r->eport);
    if (metadata_error && r == &forward_rule) return -1;
    r->created = created;
    r->expires = expires;
    return 0;
}
static int r3g_nft_write_pair(struct nftnl_rule *r, struct nftnl_rule *f,
                              rule_t *prev, rule_t *allow, uint32_t gen) {
    assert(r == &dnat && f == &forward_rule && gen == 7);
    assert(!strcmp(r->device, f->device) && r->proto == f->proto);
    assert(r->remote == f->remote && r->internal == f->internal);
    assert(r->eport == f->eport && r->iport == f->iport);
    assert(r->created == f->created && r->expires == f->expires);
    replaced_redirect = prev;
    replaced_filter = allow;
    ++writes;
    return write_result;
}
static void nftnl_rule_free(struct nftnl_rule *r) { assert(r == &dnat || r == &forward_rule); }
static int r3g_nft_generation(uint32_t *gen) { *gen = 7; return 0; }
static int r3g_refresh_redirect(void) { return 0; }
static int r3g_refresh_filter(void) { return 0; }
static int r3g_nft_delete_pair(rule_t *r, rule_t *f, uint32_t gen) {
    assert(gen == 7);
    deleted_redirect = r;
    deleted_filter = f;
    return 0;
}
'''


CASES = r'''
static void check_lease(char *line, const char *device, uint64_t expected_created, const char *expected_desc) {
    char *proto, *ip, *remote, *desc;
    const char *ifname;
    unsigned short eport, iport;
    unsigned int expiry;
    uint64_t created;
    int valid = lease_parse(line, &proto, &eport, &ip, &iport, &expiry, &remote, &created, &desc, &ifname);
    assert(valid == !!device);
    if (valid) {
        assert(!strcmp(ifname, device));
        assert(!strcmp(proto, "TCP") && eport == 1234 && iport == 5678);
        assert(!strcmp(ip, "192.168.1.2") && expiry == 12345);
        assert(created == expected_created && !strcmp(desc, expected_desc));
    }
}

int main(void) {
    rule_t filter2 = {.type = RULE_FILTER, .filter_action = NF_ACCEPT, .handle = 2,
                      .ingress_ifname = "eth0.3", .proto = IPPROTO_TCP, .dport = 5678,
                      .daddr = 27, .mapping_eport = 1234, .created = 98, .expires = 310};
    rule_t filter1 = {.type = RULE_FILTER, .filter_action = NF_ACCEPT, .handle = 1,
                      .ingress_ifidx = 2, .proto = IPPROTO_TCP, .dport = 5678,
                      .daddr = 27, .mapping_eport = 1234, .created = 98, .expires = 299, .entry = &filter2};
    rule_t wan2 = {.type = RULE_NAT, .nat_type = NFT_NAT_DNAT, .nat_family = NFPROTO_IPV4,
                   .handle = 12, .ingress_ifname = "eth0.3", .proto = IPPROTO_TCP,
                   .dport = 1234, .nat_port = 5678, .nat_addr = 27, .mapping_eport = 1234,
                   .created = 98, .expires = 310};
    rule_t wan1 = {.type = RULE_NAT, .nat_type = NFT_NAT_DNAT, .nat_family = NFPROTO_IPV4,
                   .handle = 11, .ingress_ifidx = 2, .proto = IPPROTO_TCP,
                   .dport = 1234, .nat_port = 5678, .nat_addr = 27, .mapping_eport = 1234,
                   .created = 98, .expires = 299, .entry = &wan2};
    rule_t *found;
    struct r3g_mapping copied;
    assert(r3g_valid_ifname("pppoe-wan2") && r3g_valid_ifname("eth0.3"));
    assert(!r3g_valid_ifname("") && !r3g_valid_ifname("eth:1"));
    assert(!r3g_valid_ifname("eth0 wan") && !r3g_valid_ifname("abcdefghijklmnop"));
    head_redirect = &wan1;
    head_filter = &filter1;
    assert(r3g_find_redirect("pppoe-wan", 1234, IPPROTO_TCP, &found) == 0 && found == &wan1);
    assert(r3g_find_redirect("eth0.3", 1234, IPPROTO_TCP, &found) == 0 && found == &wan2);
    r3g_copy_mapping(&copied, found, wan2.ingress_ifname);
    assert(!strcmp(copied.ifname, "eth0.3") && copied.created == 98 && copied.expires == 310);
    assert(r3g_nft_delete_mapping(&copied) == 0 && deleted_filter == &filter2 && deleted_redirect == &wan2);
    strcpy(copied.ifname, "pppoe-wan");
    assert(r3g_nft_delete_mapping(&copied) == 0 && deleted_filter == &filter1 && deleted_redirect == &wan1);
    copied.remote = 92;
    assert(r3g_nft_delete_mapping(&copied) == 1);
    copied.remote = 0;
    strcpy(copied.ifname, "eth0.3");
    filter2.mapping_eport = 4321;
    assert(r3g_nft_delete_mapping(&copied) == -1);
    assert(r3g_find_redirect("eth0.3", 1234, IPPROTO_UDP, &found) == 1 && !found);
    assert(r3g_find_redirect("eth0.4", 1234, IPPROTO_TCP, &found) == 1 && !found);
    filter2.mapping_eport = 1234;
    deleted_redirect = deleted_filter = NULL;
    ++filter2.expires;
    assert(r3g_nft_delete_mapping(&copied) == -1);
    --filter2.expires;
    ++filter2.created;
    assert(r3g_nft_delete_mapping(&copied) == -1);
    --filter2.created;
    {
        rule_t duplicate = filter2;
        duplicate.handle = 44;
        filter2.entry = &duplicate;
        assert(r3g_nft_delete_mapping(&copied) == -1);
        filter2.entry = NULL;
    }
    assert(!deleted_redirect && !deleted_filter);
    {
        struct in_addr ip;
        rule_t udp1 = wan1, udp2 = wan2, allow1 = filter1, allow2 = filter2;
        assert(inet_pton(AF_INET, "192.168.1.2", &ip) == 1);
        udp1.proto = udp2.proto = allow1.proto = allow2.proto = IPPROTO_UDP;
        udp1.nat_addr = udp2.nat_addr = allow1.daddr = allow2.daddr = ip.s_addr;
        udp1.entry = &udp2;
        allow1.entry = &allow2;
        wan2.entry = &udp1;
        filter2.entry = &allow1;
        assert(r3g_mapping_at("eth0.3", 0, &copied) == 0 && copied.proto == IPPROTO_TCP);
        assert(r3g_mapping_at("eth0.3", 1, &copied) == 0 && copied.proto == IPPROTO_UDP);
        assert(r3g_mapping_at("eth0.3", 2, &copied) == 1);
        assert(r3g_nft_delete_mapping(&copied) == 0 && deleted_redirect == &udp2 && deleted_filter == &allow2);
        assert(r3g_find_redirect("pppoe-wan", 1234, IPPROTO_UDP, &found) == 0 && found == &udp1);
        assert(r3g_write_mapping("eth0.3", NULL, 1234, "192.168.1.2", 6789, IPPROTO_UDP,
                                 "fixture", 540, 777, 1) == 0);
        assert(writes == 1 && replaced_redirect == &udp2 && replaced_filter == &allow2);
        assert(!strcmp(dnat.device, "eth0.3") && dnat.created == 98 && dnat.expires == 540);
        assert(dnat.eport == 1234 && dnat.iport == 6789 && dnat.proto == IPPROTO_UDP);
        assert(dnat.internal == ip.s_addr && !dnat.remote);
        assert(r3g_write_mapping("eth0.3", NULL, 1234, "192.168.1.3", 6789, IPPROTO_UDP,
                                 "fixture", 540, 777, 1) == -1);
        assert(r3g_write_mapping("eth0.3", "192.0.2.1", 1234, "192.168.1.2", 6789, IPPROTO_UDP,
                                 "fixture", 540, 777, 1) == -1);
        assert(r3g_write_mapping("eth0.3", NULL, 1234, "192.168.1.2", 6789, IPPROTO_UDP,
                                 "fixture", 540, 777, 0) == -1);
        metadata_error = 1;
        assert(r3g_write_mapping("eth0.3", NULL, 1234, "192.168.1.2", 6789, IPPROTO_UDP,
                                 "fixture", 540, 777, 1) == -1 && writes == 1);
        metadata_error = 0;
        udp1.entry = NULL; /* Only WAN1 still owns this UDP port. */
        allow1.entry = NULL;
        assert(r3g_write_mapping("eth0.3", NULL, 1234, "192.168.1.2", 6789, IPPROTO_UDP,
                                 "fixture", 540, 777, 0) == 0);
        assert(writes == 2 && !replaced_redirect && !replaced_filter && dnat.created == 777);
        assert(!strcmp(dnat.device, "eth0.3") && dnat.proto == IPPROTO_UDP);
        write_result = -1;
        assert(r3g_write_mapping("pppoe-wan", NULL, 1234, "192.168.1.2", 5678, IPPROTO_UDP,
                                 "fixture", 600, 778, 1) == -1);
        assert(writes == 3 && replaced_redirect == &udp1 && replaced_filter == &allow1);
        wan2.entry = filter2.entry = NULL;
    }
    strcpy(wan2.ingress_ifname, "pppoe-wan");
    assert(r3g_find_redirect("pppoe-wan", 1234, IPPROTO_TCP, &found) == -1);
    strcpy(wan2.ingress_ifname, "");
    assert(r3g_find_redirect("pppoe-wan", 1234, IPPROTO_TCP, &found) == -1);
    check_lease((char[]){"R3G2:eth0.3:TCP:1234:192.168.1.2:5678:12345:-:100:583a59\n"}, "eth0.3", 100, "X:Y");
    check_lease((char[]){"R3G2:pppoe-wan:TCP:1234:192.168.1.2:5678:12345:-:101:\n"}, "pppoe-wan", 101, "");
    check_lease((char[]){"R3G1:TCP:1234:192.168.1.2:5678:12345:-:102:5a\n"}, "pppoe-wan", 102, "Z");
    check_lease((char[]){"TCP:1234:192.168.1.2:5678:12345:old:label\n"}, "pppoe-wan", 0, "old:label");
    check_lease((char[]){"R3G2:bad device:TCP:1234:192.168.1.2:5678:12345:-:100:5a\n"}, NULL, 0, NULL);
    check_lease((char[]){"R3G2::TCP:1234:192.168.1.2:5678:12345:-:100:5a\n"}, NULL, 0, NULL);
    assert(lease_matches("eth0.3", 1234, IPPROTO_TCP, "192.168.1.2", 5678, NULL,
                         "eth0.3", 1234, IPPROTO_TCP, "192.168.1.2", 5678, NULL));
    assert(!lease_matches("eth0.3", 1234, IPPROTO_TCP, "192.168.1.2", 5678, NULL,
                          "pppoe-wan", 1234, IPPROTO_TCP, NULL, 0, NULL));
    assert(!lease_matches("eth0.3", 1234, IPPROTO_TCP, "192.168.1.2", 5678, "1.2.3.4",
                          "eth0.3", 1234, IPPROTO_TCP, "192.168.1.2", 5678, NULL));
    return 0;
}
'''
