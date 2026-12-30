/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <json-c/json.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

enum mw_subnets_result {
    MW_SUBNETS_OK,
    MW_SUBNETS_UNVERIFIED,     /* Missing, invalid, or excessive runtime data. */
    MW_SUBNETS_BAD_CANDIDATE,  /* Invalid pending static WAN2 fields. */
    MW_SUBNETS_WAN_LAN,        /* Original WAN IPv4 range intersects LAN. */
    MW_SUBNETS_WAN2_LAN,       /* Observed or proposed WAN2 intersects LAN. */
    MW_SUBNETS_DUP_GATEWAY,    /* Original WAN and WAN2 share a next-hop IP. */
    MW_SUBNETS_WAN_PAIR,       /* Original WAN and WAN2 IPv4 ranges intersect. */
};

struct mw_subnet_candidate {
    const char *ipaddr, *netmask, *gateway;  /* Dotted IPv4; mask /1 through /30. */
};

enum { MW_DUMP_MAX_IFACES = 128, MW_DUMP_MAX_ADDRS = 8, MW_DUMP_MAX_ROUTES = 256,
       MW_DUMP_MAX_DEFAULTS = 8, MW_DUMP_MAX_HOPS = MW_DUMP_MAX_ADDRS + MW_DUMP_MAX_DEFAULTS };

struct mw_subnet_range {
    uint32_t ip, mask;
};

struct mw_subnet_link {
    const char *device;  /* Borrowed from the dump; non-NULL only when up. */
    struct mw_subnet_range ranges[MW_DUMP_MAX_ADDRS];
    uint32_t hops[MW_DUMP_MAX_HOPS];
    size_t nranges, nhops;
};

static json_object *mw_subnet_field(json_object *obj, const char *key, enum json_type kind)
{
    json_object *value;
    return json_object_is_type(obj, json_type_object) && json_object_object_get_ex(obj, key, &value) &&
           json_object_is_type(value, kind) ? value : NULL;
}

static const char *mw_subnet_text(json_object *obj, const char *key)
{
    json_object *field = mw_subnet_field(obj, key, json_type_string);
    if (!field) return NULL;
    const char *text = json_object_get_string(field);
    return text && strlen(text) == (size_t)json_object_get_string_len(field) ? text : NULL;
}

static bool mw_subnet_v4(const char *text, uint32_t *ip)
{
    struct in_addr raw;
    if (!text || inet_pton(AF_INET, text, &raw) != 1) return false;
    *ip = ntohl(raw.s_addr);
    return true;
}

static bool mw_subnet_host(uint32_t ip, uint32_t mask)
{
    uint32_t first = ip >> 24, host = ip & ~mask;
    return first && first != 127 && first < 224 &&
           (~mask <= 1U || (host && host != ~mask));
}

static uint32_t mw_subnet_mask(unsigned bits)
{
    return bits ? UINT32_MAX << (32U - bits) : 0;
}

static bool mw_subnet_routes(json_object *obj, struct mw_subnet_link *link, bool point_to_point)
{
    json_object *routes = mw_subnet_field(obj, "route", json_type_array);
    if (!routes || json_object_array_length(routes) > MW_DUMP_MAX_ROUTES) return false;
    unsigned defaults = 0;
    for (size_t i = 0; i < json_object_array_length(routes); ++i) {
        json_object *route = json_object_array_get_idx(routes, i);
        json_object *mask = mw_subnet_field(route, "mask", json_type_int);
        int64_t bits = mask ? json_object_get_int64(mask) : -1;
        const char *target = mw_subnet_text(route, "target");
        uint32_t addr, next;
        if (!mw_subnet_v4(target, &addr)) {
            struct in6_addr v6;
            if (target && bits >= 0 && bits <= 128 && inet_pton(AF_INET6, target, &v6) == 1) continue;
            return false;
        }
        if (bits < 0 || bits > 32) return false;
        if (bits != 0) continue;
        if (addr || ++defaults > MW_DUMP_MAX_DEFAULTS ||
            !mw_subnet_v4(mw_subnet_text(route, "nexthop"), &next)) return false;
        if (next == 0) {
            if (!point_to_point) return false;  /* A device-only default needs a known peer. */
            continue;
        }
        if (!mw_subnet_host(next, UINT32_MAX)) return false;
        for (size_t j = 0; j < link->nranges; ++j) {
            const struct mw_subnet_range *r = &link->ranges[j];
            if (r->ip == next || (!((r->ip ^ next) & r->mask) && !mw_subnet_host(next, r->mask)))
                return false;
        }
        link->hops[link->nhops++] = next;
    }
    return defaults && link->nhops;
}

static bool mw_subnet_read(json_object *obj, struct mw_subnet_link *link, bool lan)
{
    json_object *up = mw_subnet_field(obj, "up", json_type_boolean);
    if (!up) return false;
    if (!json_object_get_boolean(up)) {
        json_object *field;
        /* netifd omits live L3 state while down. Empty arrays carry no evidence. */
        if (lan || json_object_object_get_ex(obj, "l3_device", &field)) return false;
        if (json_object_object_get_ex(obj, "ipv4-address", &field) &&
            (!json_object_is_type(field, json_type_array) || json_object_array_length(field))) return false;
        if (json_object_object_get_ex(obj, "route", &field) &&
            (!json_object_is_type(field, json_type_array) || json_object_array_length(field))) return false;
        return true;
    }

    link->device = mw_subnet_text(obj, "l3_device");
    json_object *addresses = mw_subnet_field(obj, "ipv4-address", json_type_array);
    if (!link->device || !*link->device || strlen(link->device) >= 16 ||
        strpbrk(link->device, " \t\r\n\v\f/:") || !strcmp(link->device, ".") || !strcmp(link->device, "..") ||
        !addresses || !json_object_array_length(addresses) ||
        json_object_array_length(addresses) > MW_DUMP_MAX_ADDRS) return false;

    for (size_t i = 0; i < json_object_array_length(addresses); ++i) {
        json_object *address = json_object_array_get_idx(addresses, i), *peer;
        json_object *bits_obj = mw_subnet_field(address, "mask", json_type_int);
        int64_t bits = bits_obj ? json_object_get_int64(bits_obj) : -1;
        struct mw_subnet_range *range = &link->ranges[link->nranges++];
        if (bits < 1 || bits > 32) return false;
        range->mask = mw_subnet_mask((unsigned)bits);
        if (!mw_subnet_v4(mw_subnet_text(address, "address"), &range->ip) ||
            !mw_subnet_host(range->ip, range->mask)) return false;
        if (!json_object_object_get_ex(address, "ptpaddress", &peer)) continue;
        uint32_t hop;
        if (lan || bits != 32 || !mw_subnet_v4(mw_subnet_text(address, "ptpaddress"), &hop) ||
            !mw_subnet_host(hop, UINT32_MAX)) return false;
        link->hops[link->nhops++] = hop;
    }
    bool single_peer = link->nhops != 0;
    for (size_t i = 0; i < link->nhops; ++i) {
        if (link->hops[i] != link->hops[0]) single_peer = false;
        for (size_t j = 0; j < link->nranges; ++j)
            if (link->hops[i] == link->ranges[j].ip) return false;
    }
    return lan || mw_subnet_routes(obj, link, single_peer);
}

static bool mw_subnet_pending(const struct mw_subnet_candidate *pending, struct mw_subnet_link *link)
{
    struct mw_subnet_range *r = &link->ranges[0];
    uint32_t *hop = &link->hops[0];
    if (!mw_subnet_v4(pending->ipaddr, &r->ip) || !mw_subnet_v4(pending->netmask, &r->mask) ||
        !mw_subnet_v4(pending->gateway, hop)) return false;
    uint32_t hostmask = ~r->mask;
    if (!r->mask || hostmask < 3U || (hostmask & (hostmask + 1U)) ||
        !mw_subnet_host(r->ip, r->mask) || !mw_subnet_host(*hop, r->mask) ||
        r->ip == *hop || ((r->ip ^ *hop) & r->mask)) return false;
    link->nranges = link->nhops = 1;
    return true;
}

static bool mw_subnet_same_hop(const struct mw_subnet_link *a, const struct mw_subnet_link *b)
{
    for (size_t i = 0; i < a->nhops; ++i)
        for (size_t j = 0; j < b->nhops; ++j)
            if (a->hops[i] == b->hops[j]) return true;
    return false;
}

/* Also compare off-subnet default next hops and PPP peers as host routes. */
static bool mw_subnet_intersects(const struct mw_subnet_link *a, const struct mw_subnet_link *b)
{
    for (size_t i = 0; i < a->nranges + a->nhops; ++i) {
        struct mw_subnet_range x = i < a->nranges ? a->ranges[i] :
            (struct mw_subnet_range){ a->hops[i - a->nranges], UINT32_MAX };
        for (size_t j = 0; j < b->nranges + b->nhops; ++j) {
            struct mw_subnet_range y = j < b->nranges ? b->ranges[j] :
                (struct mw_subnet_range){ b->hops[j - b->nranges], UINT32_MAX };
            if (!((x.ip ^ y.ip) & (x.mask & y.mask))) return true;
        }
    }
    return false;
}

/* Read-only enable preflight. Pass a parsed netifd `network.interface dump`
 * reply. Set allow_missing_wan2 only when creating WAN2 for the first time.
 * Pass pending for a static WAN2 proposal or NULL for DHCP/PPPoE. Check the
 * observed layout and compare the proposal with LAN and the original WAN.
 * The proposal and the live WAN2 are checked separately. Existing conflicts
 * must clear from the live snapshot before this preflight can succeed.
 * Only an explicitly down WAN may lack IPv4 evidence. Up WANs need an
 * IPv4 default with a usable next hop or a device default with one known
 * point-to-point peer. Equal next-hop IPs are rejected across uplinks.
 * Map invalid proposed fields to a validation error. Other rejections are
 * runtime conflicts or unverifiable state (e.g. HTTP 409).
 * No ownership transfer, network calls, writes, or post-lease guarantees.
 * This checks address prefixes and next-hop IPs, excluding other routes.
 */
static enum mw_subnets_result mw_subnets_check(json_object *dump, bool allow_missing_wan2,
                                              const struct mw_subnet_candidate *pending)
{
    static const char *const names[] = {"lan", "wan", "wan2"};
    json_object *items = mw_subnet_field(dump, "interface", json_type_array), *found[3] = {NULL};
    struct mw_subnet_link links[3] = {0}, proposed = {0};
    if (!items || json_object_array_length(items) > MW_DUMP_MAX_IFACES) return MW_SUBNETS_UNVERIFIED;
    for (size_t i = 0; i < json_object_array_length(items); ++i) {
        json_object *item = json_object_array_get_idx(items, i);
        const char *name = mw_subnet_text(item, "interface");
        if (!name || !*name) return MW_SUBNETS_UNVERIFIED;
        for (size_t j = 0; j < 3; ++j) {
            if (strcmp(name, names[j])) continue;
            if (found[j] || !mw_subnet_read(item, &links[j], j == 0)) return MW_SUBNETS_UNVERIFIED;
            found[j] = item;
        }
    }
    if (!found[0] || !found[1] || (!allow_missing_wan2 && !found[2])) return MW_SUBNETS_UNVERIFIED;
    for (size_t i = 0; i < 3; ++i)
        for (size_t j = i + 1; j < 3; ++j)
            if (links[i].device && links[j].device && !strcmp(links[i].device, links[j].device))
                return MW_SUBNETS_UNVERIFIED;
    if (pending && !mw_subnet_pending(pending, &proposed)) return MW_SUBNETS_BAD_CANDIDATE;
    if (mw_subnet_intersects(&links[0], &links[1])) return MW_SUBNETS_WAN_LAN;
    if (mw_subnet_intersects(&links[0], &links[2]) || mw_subnet_intersects(&links[0], &proposed))
        return MW_SUBNETS_WAN2_LAN;
    if (mw_subnet_same_hop(&links[1], &links[2]) || mw_subnet_same_hop(&links[1], &proposed))
        return MW_SUBNETS_DUP_GATEWAY;
    if (mw_subnet_intersects(&links[1], &links[2]) || mw_subnet_intersects(&links[1], &proposed))
        return MW_SUBNETS_WAN_PAIR;
    return MW_SUBNETS_OK;
}
