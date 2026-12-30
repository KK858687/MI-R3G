/* SPDX-License-Identifier: BSD-3-Clause */
/* Linux fixture with real libmnl/libnetfilter-conntrack; never opens a socket. */
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include "r3g_outlet.c"

#define LIVE_NAT (IPS_CONFIRMED | IPS_SRC_NAT | IPS_SRC_NAT_DONE)
#define LAN_IP UINT32_C(0xc0a8010a)
#define LAN_PORT 47900

static struct outlet_scan start(int proto)
{
	struct outlet_scan scan = { .client = { .s_addr = htonl(LAN_IP) },
	                            .port = LAN_PORT, .proto = proto };
	return scan;
}

static struct nf_conntrack *flow(int proto, uint32_t mark)
{
	struct nf_conntrack *ct = nfct_new();

	assert(ct);
	nfct_set_attr_u8(ct, ATTR_ORIG_L3PROTO, AF_INET);
	nfct_set_attr_u8(ct, ATTR_ORIG_L4PROTO, proto);
	nfct_set_attr_u32(ct, ATTR_ORIG_IPV4_SRC, htonl(LAN_IP));
	nfct_set_attr_u32(ct, ATTR_ORIG_IPV4_DST, htonl(UINT32_C(0xc6336408)));
	nfct_set_attr_u16(ct, ATTR_ORIG_PORT_SRC, htons(LAN_PORT));
	nfct_set_attr_u16(ct, ATTR_ORIG_PORT_DST, htons(5200));
	nfct_set_attr_u32(ct, ATTR_STATUS, LIVE_NAT);
	nfct_set_attr_u32(ct, ATTR_MARK, mark);
	nfct_set_attr_u32(ct, ATTR_TIMEOUT, 78);
	if (proto == IPPROTO_TCP)
		nfct_set_attr_u8(ct, ATTR_TCP_STATE, TCP_CONNTRACK_ESTABLISHED);
	return ct;
}

static void assert_single(const struct nf_conntrack *ct, enum r3g_outlet expected)
{
	struct outlet_scan scan = start(IPPROTO_UDP);

	assert(scan_flow(&scan, ct));
	assert(scan_result(&scan, true) == expected);
	assert(scan_result(&scan, false) == R3G_OUTLET_UNAVAILABLE);
}

static void test_policy(void)
{
	struct nf_conntrack *ct = flow(IPPROTO_UDP, R3G_OUTLET_WAN1_SEEN | UINT32_C(0x80000200));
	struct outlet_scan scan = start(IPPROTO_UDP);
	unsigned i;
	const uint32_t unproven[] = { 0, 0x100, 0x200, 0x300, 0x3d00, 0x3e00, 0x3f00,
	                             0x10000000, 0xa0000000, 0x40000000 };

	assert(query_valid(scan.client, scan.port, scan.proto));
	assert(!query_valid(scan.client, 0, scan.proto));
	assert(!query_valid(scan.client, scan.port, IPPROTO_ICMP));
	assert(!query_valid((struct in_addr){ 0 }, scan.port, scan.proto));
	assert(scan_result(&scan, true) == R3G_OUTLET_NO_FLOW);
	/* The real outlet differs from the WAN2 policy mark. */
	assert_single(ct, R3G_OUTLET_WAN1);
	assert(scan_flow(&scan, ct));
	nfct_set_attr_u32(ct, ATTR_ORIG_IPV4_DST, htonl(UINT32_C(0xcb007109)));
	nfct_set_attr_u16(ct, ATTR_ORIG_PORT_DST, htons(5500));
	assert(scan_flow(&scan, ct));
	assert(scan_result(&scan, true) == R3G_OUTLET_WAN1);
	nfct_set_attr_u32(ct, ATTR_MARK, R3G_OUTLET_WAN2_SEEN | 0x100);
	assert_single(ct, R3G_OUTLET_WAN2);
	assert(scan_flow(&scan, ct));
	assert(scan_result(&scan, true) == R3G_OUTLET_AMBIGUOUS);
	nfct_set_attr_u32(ct, ATTR_MARK, R3G_OUTLET_MASK);
	assert_single(ct, R3G_OUTLET_AMBIGUOUS);
	for (i = 0; i < sizeof(unproven) / sizeof(unproven[0]); i++) {
		nfct_set_attr_u32(ct, ATTR_MARK, unproven[i]);
		assert_single(ct, R3G_OUTLET_UNPROVEN);
	}
	scan = start(IPPROTO_UDP);
	assert(scan_flow(&scan, ct));
	nfct_set_attr_u32(ct, ATTR_MARK, R3G_OUTLET_WAN1_SEEN);
	assert(scan_flow(&scan, ct));
	assert(scan_result(&scan, true) == R3G_OUTLET_UNPROVEN);
	nfct_set_attr_u32(ct, ATTR_STATUS, IPS_CONFIRMED);
	assert_single(ct, R3G_OUTLET_UNPROVEN);
	nfct_set_attr_u32(ct, ATTR_STATUS, LIVE_NAT | IPS_DST_NAT);
	assert_single(ct, R3G_OUTLET_NO_FLOW);
	nfct_set_attr_u32(ct, ATTR_STATUS, LIVE_NAT | IPS_DYING);
	assert_single(ct, R3G_OUTLET_NO_FLOW);
	nfct_set_attr_u32(ct, ATTR_STATUS, LIVE_NAT);
	nfct_set_attr_u16(ct, ATTR_ZONE, 1);
	assert_single(ct, R3G_OUTLET_NO_FLOW);
	nfct_attr_unset(ct, ATTR_ZONE);
	nfct_set_attr_u32(ct, ATTR_TIMEOUT, 0);
	assert_single(ct, R3G_OUTLET_WAN1);
	nfct_attr_unset(ct, ATTR_TIMEOUT);
	assert(!scan_flow(&scan, ct));
	nfct_set_attr_u32(ct, ATTR_STATUS, LIVE_NAT | IPS_OFFLOAD);
	assert_single(ct, R3G_OUTLET_WAN1);
	/* The right client/port in the reply tuple cannot select a WAN. */
	nfct_set_attr_u32(ct, ATTR_ORIG_IPV4_SRC, htonl(UINT32_C(0xcb007102)));
	nfct_set_attr_u16(ct, ATTR_ORIG_PORT_SRC, htons(47901));
	nfct_set_attr_u32(ct, ATTR_REPL_IPV4_SRC, htonl(LAN_IP));
	nfct_set_attr_u16(ct, ATTR_REPL_PORT_SRC, htons(LAN_PORT));
	assert_single(ct, R3G_OUTLET_NO_FLOW);
	nfct_set_attr_u32(ct, ATTR_ORIG_IPV4_SRC, htonl(LAN_IP));
	assert_single(ct, R3G_OUTLET_NO_FLOW);
	nfct_destroy(ct);

	ct = flow(IPPROTO_TCP, R3G_OUTLET_WAN2_SEEN);
	assert_single(ct, R3G_OUTLET_NO_FLOW);
	scan = start(IPPROTO_TCP);
	nfct_set_attr_u8(ct, ATTR_TCP_STATE, TCP_CONNTRACK_TIME_WAIT);
	assert(scan_flow(&scan, ct));
	assert(scan_result(&scan, true) == R3G_OUTLET_NO_FLOW);
	nfct_set_attr_u8(ct, ATTR_TCP_STATE, TCP_CONNTRACK_SYN_SENT);
	assert(scan_flow(&scan, ct));
	assert(scan_result(&scan, true) == R3G_OUTLET_WAN2);
	nfct_attr_unset(ct, ATTR_MARK);
	assert(!scan_flow(&scan, ct));
	nfct_destroy(ct);
}

static struct nlmsghdr *record(void *buffer, const struct nf_conntrack *ct)
{
	struct nlmsghdr *h = mnl_nlmsg_put_header(buffer);
	struct nfgenmsg *gen = mnl_nlmsg_put_extra_header(h, sizeof(*gen));

	h->nlmsg_type = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW;
	h->nlmsg_flags = NLM_F_MULTI | NLM_F_DUMP_FILTERED;
	h->nlmsg_pid = 1234;
	h->nlmsg_seq = 1;
	gen->nfgen_family = AF_INET;
	gen->version = NFNETLINK_V0;
	assert(nfct_nlmsg_build(h, ct) == 0);
	return h;
}

static struct nlmsghdr *done(void *buffer, int error)
{
	struct nlmsghdr *h = mnl_nlmsg_put_header(buffer);
	int *data = mnl_nlmsg_put_extra_header(h, sizeof(*data));

	h->nlmsg_type = NLMSG_DONE;
	h->nlmsg_flags = NLM_F_MULTI | NLM_F_DUMP_FILTERED;
	h->nlmsg_pid = 1234;
	h->nlmsg_seq = 1;
	*data = error;
	return h;
}

static void test_dump(void)
{
	struct nf_conntrack *ct = flow(IPPROTO_UDP, R3G_OUTLET_WAN1_SEEN);
	struct outlet_scan scan = start(IPPROTO_UDP);
	union { struct nlmsghdr align; unsigned char data[4096]; } buffer;
	struct nlmsghdr *h = record(buffer.data, ct);
	unsigned len = h->nlmsg_len;
	struct nlmsghdr *end = done(buffer.data + len, 0);
	struct nlattr *attr;
	uint16_t original_attr_len;

	assert(scan_datagram(&scan, end, end->nlmsg_len, 1234, 1) == 1);
	assert(scan_result(&scan, true) == R3G_OUTLET_NO_FLOW);
	assert(scan_datagram(&scan, h, len, 1234, 1) == 0);
	assert(scan_result(&scan, false) == R3G_OUTLET_UNAVAILABLE);
	assert(scan_datagram(&scan, h, len + end->nlmsg_len, 1234, 1) == 1);
	assert(scan_result(&scan, true) == R3G_OUTLET_WAN1);
	assert(scan_datagram(&scan, h, len - 1, 1234, 1) == -1);
	assert(scan_datagram(&scan, h, len + 1, 1234, 1) == -1);
	assert(scan_datagram(&scan, h, len, 1234, 2) == -1);
	assert(scan_datagram(&scan, h, len, 1, 1) == -1);
	assert(scan_datagram(&scan, end, end->nlmsg_len + 1, 1234, 1) == -1);
	end->nlmsg_flags |= NLM_F_DUMP_INTR;
	assert(scan_datagram(&scan, end, end->nlmsg_len, 1234, 1) == -1);
	end->nlmsg_flags = NLM_F_MULTI;
	assert(scan_datagram(&scan, end, end->nlmsg_len, 1234, 1) == -1);
	end = done(buffer.data + len, -EINTR);
	assert(scan_datagram(&scan, end, end->nlmsg_len, 1234, 1) == -1);
	end->nlmsg_type = NLMSG_OVERRUN;
	assert(scan_datagram(&scan, end, end->nlmsg_len, 1234, 1) == -1);
	attr = mnl_nlmsg_get_payload_offset(h, sizeof(struct nfgenmsg));
	original_attr_len = attr->nla_len;
	attr->nla_len = 1;
	assert(scan_datagram(&scan, h, len, 1234, 1) == -1);
	attr->nla_len = original_attr_len;
	scan.records = R3G_DUMP_RECORDS;
	assert(scan_datagram(&scan, h, len, 1234, 1) == -1);
	nfct_destroy(ct);
}

int main(void)
{
	test_policy();
	test_dump();
	puts("UPnP outlet selector fixtures passed");
	return 0;
}
