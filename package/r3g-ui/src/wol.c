/* SPDX-License-Identifier: GPL-2.0-only */
#include "r3g.h"
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <uci.h>
#include <unistd.h>

enum {
    WOL_PORT = 9,
    WOL_PACKET_SIZE = 102,
    WOL_MAX_DEVICES = 256,
    WOL_MAX_CONFIG_BYTES = 256 * 1024,
    WOL_MAX_CONFIG_SECTIONS = 4096,
    WOL_MAX_DEVICE_NAME = 255,
    WOL_MAX_ARP_BYTES = 64 * 1024,
    WOL_MAX_ARP_LINES = 1024,
    WOL_MAX_CONNTRACK_BYTES = 1024 * 1024,
    WOL_MAX_CONNTRACK_LINES = 8192,
    WOL_MAX_EVIDENCE_LINE = 2048
};

struct wol_network {
    char device[IFNAMSIZ];
    struct in_addr address;
    struct in_addr broadcast;
    uint32_t address_number;
    uint32_t mask;
    uint32_t network;
    uint32_t broadcast_number;
};

struct wol_device {
    char id[64];
    char mac[18];
    char ip[INET_ADDRSTRLEN];
    char name[WOL_MAX_DEVICE_NAME + 1];
    char interface[IFNAMSIZ];
    bool online;
    bool online_known;
    char evidence[40];
    char reason[80];
};

struct wol_devices {
    struct wol_device items[WOL_MAX_DEVICES];
    size_t count;
};

struct wol_presence {
    bool arp_available;
    bool conntrack_available;
    bool arp_match[WOL_MAX_DEVICES];
    bool arp_conflict[WOL_MAX_DEVICES];
    bool conntrack_match[WOL_MAX_DEVICES];
};

static bool wol_copy(char *out, size_t capacity, const char *value)
{
    size_t length;
    if (!out || !capacity || !value ||
        (length = strnlen(value, capacity)) >= capacity) return false;
    memcpy(out, value, length + 1);
    return true;
}

static unsigned wol_hex(char c)
{
    if (c >= '0' && c <= '9') return (unsigned)(c - '0');
    if (c >= 'a' && c <= 'f') return (unsigned)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (unsigned)(c - 'A' + 10);
    return 16;
}

static bool wol_mac_bytes(const char *text, unsigned char mac[6])
{
    if (!text || !v_mac(text)) return false;
    for (size_t i = 0; i < 6; i++) {
        unsigned high = wol_hex(text[i * 3]), low = wol_hex(text[i * 3 + 1]);
        if (high > 15 || low > 15) return false;
        mac[i] = (unsigned char)((high << 4) | low);
    }
    return true;
}

static void wol_mac_text(const unsigned char mac[6], char text[18])
{
    static const char digits[] = "0123456789ABCDEF";
    for (size_t i = 0; i < 6; i++) {
        text[i * 3] = digits[mac[i] >> 4];
        text[i * 3 + 1] = digits[mac[i] & 15];
        if (i != 5) text[i * 3 + 2] = ':';
    }
    text[17] = 0;
}

static bool wol_mac_canonical(const char *text, char out[18])
{
    unsigned char mac[6];
    if (!wol_mac_bytes(text, mac)) return false;
    wol_mac_text(mac, out);
    return true;
}

static bool wol_unavailable(struct api_error *e, int status, const char *message)
{
    set_error(e, status, "WOL_UNAVAILABLE", message);
    return false;
}

static bool wol_status_address(json_object *status, struct wol_network *network)
{
    json_object *addresses = jget(status, "ipv4-address");
    size_t count, found = 0;
    if (!addresses || !json_object_is_type(addresses, json_type_array)) return false;
    count = json_object_array_length(addresses);
    if (!count || count > 16) return false;
    for (size_t i = 0; i < count; i++) {
        json_object *entry = json_object_array_get_idx(addresses, i);
        json_object *address = jget(entry, "address");
        json_object *mask = jget(entry, "mask");
        struct in_addr parsed;
        int64_t prefix;
        uint32_t number, hostmask, subnet, broadcast;
        if (!address || !json_object_is_type(address, json_type_string) ||
            !mask || !json_object_is_type(mask, json_type_int) ||
            strlen(json_object_get_string(address)) !=
                (size_t)json_object_get_string_len(address) ||
            inet_pton(AF_INET, json_object_get_string(address), &parsed) != 1)
            continue;
        prefix = json_object_get_int64(mask);
        if (prefix < 1 || prefix > 30) continue;
        number = ntohl(parsed.s_addr);
        if ((number >> 24) == 0 || (number >> 24) == 127 ||
            (number >> 24) >= 224) continue;
        hostmask = (uint32_t)0xffffffffU >> (unsigned)prefix;
        subnet = number & ~hostmask;
        broadcast = subnet | hostmask;
        if (number == subnet || number == broadcast || number == 0xffffffffU ||
            broadcast == 0xffffffffU) continue;
        if (found) return false;
        found = 1;
        network->address = parsed;
        network->broadcast.s_addr = htonl(broadcast);
        network->address_number = number;
        network->mask = ~hostmask;
        network->network = subnet;
        network->broadcast_number = broadcast;
    }
    return found == 1;
}

/*
 * The logical name is deliberately fixed to "lan".  The l3_device comes only
 * from that ubus object and is checked against the live interface table before
 * it is used for SO_BINDTODEVICE.
 */
static bool wol_network_load(struct wol_network *network, struct api_error *e)
{
    json_object *status;
    const char *device;
    size_t length;
    memset(network, 0, sizeof(*network));
    status = ubus_call("network.interface.lan", "status");
    if (!status) return wol_unavailable(e, 503, "固定 LAN 接口状态不可用。");
    device = jstr(status, "l3_device");
    if (!*device) device = jstr(status, "device");
    length = strlen(device);
    if (!jbool(status, "up", false) ||
        (has_key(status, "available") && !jbool(status, "available", false)) ||
        (has_key(status, "pending") && jbool(status, "pending", false)) ||
        !length || length >= sizeof(network->device) || strchr(device, '/') ||
        strpbrk(device, " \t\r\n") || if_nametoindex(device) == 0 ||
        !wol_copy(network->device, sizeof(network->device), device) ||
        !wol_status_address(status, network)) {
        json_object_put(status);
        return wol_unavailable(e, 503, "固定 LAN 接口或定向广播不可核实。");
    }
    json_object_put(status);
    return true;
}

static const char *wol_uci_string(struct uci_context *context,
                                  struct uci_section *section, const char *key)
{
    struct uci_option *option = uci_lookup_option(context, section, key);
    return option && option->type == UCI_TYPE_STRING ? option->v.string : NULL;
}

static bool wol_uci_bool(struct uci_context *context, struct uci_section *section,
                         const char *key, bool fallback, bool *valid)
{
    const char *value = wol_uci_string(context, section, key);
    *valid = true;
    if (!value) {
        if (uci_lookup_option(context, section, key)) *valid = false;
        return fallback;
    }
    if (!strcmp(value, "1") || !strcmp(value, "true") ||
        !strcmp(value, "yes") || !strcmp(value, "on")) return true;
    if (!strcmp(value, "0") || !strcmp(value, "false") ||
        !strcmp(value, "no") || !strcmp(value, "off")) return false;
    *valid = false;
    return fallback;
}

static bool wol_lan_binding(struct uci_context *context, struct uci_section *section,
                            const char *key)
{
    struct uci_option *option = uci_lookup_option(context, section, key);
    struct uci_element *element;
    size_t count = 0;
    if (!option) return true;
    if (option->type == UCI_TYPE_STRING) return !strcmp(option->v.string, "lan");
    if (option->type != UCI_TYPE_LIST) return false;
    uci_foreach_element(&option->v.list, element) {
        if (strcmp(element->name, "lan") || ++count > 1) return false;
    }
    return count == 1;
}

static bool wol_ip_in_lan(const char *text, const struct wol_network *network)
{
    struct in_addr address;
    uint32_t number;
    if (!text || strnlen(text, INET_ADDRSTRLEN) >= INET_ADDRSTRLEN ||
        inet_pton(AF_INET, text, &address) != 1) return false;
    number = ntohl(address.s_addr);
    return (number & network->mask) == network->network &&
           number != network->network && number != network->broadcast_number &&
           number != network->address_number;
}

static bool wol_device_add(struct wol_devices *devices, const char *id,
                           const char *mac_text, const char *ip, const char *name,
                           const char *interface)
{
    struct wol_device candidate;
    char canonical[18];
    if (!wol_mac_canonical(mac_text, canonical)) return true;
    memset(&candidate, 0, sizeof(candidate));
    if (!wol_copy(candidate.id, sizeof(candidate.id), id) ||
        !wol_copy(candidate.interface, sizeof(candidate.interface), interface))
        return true;
    wol_copy(candidate.mac, sizeof(candidate.mac), canonical);
    if (!wol_copy(candidate.ip, sizeof(candidate.ip), ip) ||
        !wol_copy(candidate.name, sizeof(candidate.name), name ? name : ""))
        return true;
    candidate.online = false;
    candidate.online_known = false;
    wol_copy(candidate.evidence, sizeof(candidate.evidence), "unknown");
    wol_copy(candidate.reason, sizeof(candidate.reason), "online_evidence_unavailable");
    for (size_t i = 0; i < devices->count; i++) {
        struct wol_device *item = &devices->items[i];
        if (!strcmp(item->id, candidate.id)) {
            *item = candidate;
            return true;
        }
    }
    if (devices->count >= WOL_MAX_DEVICES) return false;
    devices->items[devices->count++] = candidate;
    return true;
}

static bool wol_devices_add(struct wol_devices *devices, const char *mac,
                            const char *id, const char *ip, const char *name,
                            const char *interface, const struct wol_network *network)
{
    char canonical[18];
    if (!wol_mac_canonical(mac, canonical) ||
        !wol_ip_in_lan(ip, network)) return true;
    if (!wol_device_add(devices, id, mac, ip, name, interface)) return false;
    return true;
}

/* Only the reservation writer's option-6 and forced option-1 tags are
 * metadata. Neither tag supplies a wake address or changes the LAN binding. */
static bool wol_lease_tag(struct uci_context *ctx, struct uci_section *host,
                          const char *id, bool mask)
{
    const char *kind = mask ? "r3g_lease_mask" : "r3g_lease_dns";
    struct uci_section *tag = uci_lookup_section(ctx, host->package, id);
    struct uci_element *el;
    const char *owner, *managed, *force, *value = NULL;
    if (!tag || strcmp(tag->type, "tag")) return false;
    owner = wol_uci_string(ctx, tag, "r3g_host");
    managed = wol_uci_string(ctx, tag, kind);
    force = wol_uci_string(ctx, tag, "force");
    if (!owner || strcmp(owner, host->e.name) || !managed || strcmp(managed, "1") ||
        (mask && (!force || strcmp(force, "1")))) return false;
    uci_foreach_element(&tag->options, el) {
        if (strcmp(el->name, kind) && strcmp(el->name, "r3g_host") &&
            strcmp(el->name, "dhcp_option") && (!mask || strcmp(el->name, "force")))
            return false;
    }
    struct uci_option *options = uci_lookup_option(ctx, tag, "dhcp_option");
    if (!options) return false;
    if (options->type == UCI_TYPE_STRING) value = options->v.string;
    else if (options->type == UCI_TYPE_LIST) {
        uci_foreach_element(&options->v.list, el) {
            if (value) return false;
            value = el->name;
        }
    }
    if (!value || strncmp(value, mask ? "1," : "6,", 2)) return false;
    if (mask) return v_netmask(value + 2);
    /* Include the default 0.0.0.0 and legacy dual-stack DNS lists. */
    const char *p = value + 2;
    for (unsigned i = 0; i < 3; i++) {
        char address[INET6_ADDRSTRLEN];
        size_t n = strcspn(p, ",");
        if (!n || n >= sizeof(address)) return false;
        memcpy(address, p, n);
        address[n] = 0;
        if (!v_dns(address)) return false;
        if (!p[n]) return true;
        p += n + 1;
    }
    return false;
}

static bool wol_host_tags(struct uci_context *ctx, struct uci_section *host, bool managed)
{
    struct uci_option *tags = uci_lookup_option(ctx, host, "tag");
    struct uci_option *dns = uci_lookup_option(ctx, host, "r3g_dns_tag");
    struct uci_option *mask = uci_lookup_option(ctx, host, "r3g_mask_tag");
    struct uci_element *el;
    const char *ids[2];
    char text[128]; /* Two 63-byte UCI identifiers and a separator. */
    size_t count = 0;
    if (!tags) return !dns && !mask;
    if (!managed || (!dns && !mask)) return false;
    if (tags->type == UCI_TYPE_LIST) {
        uci_foreach_element(&tags->v.list, el) {
            if (count == 2) return false;
            ids[count++] = el->name;
        }
    } else if (tags->type == UCI_TYPE_STRING) {
        char *save = NULL;
        if (!wol_copy(text, sizeof(text), tags->v.string)) return false;
        for (char *id = strtok_r(text, " \t\r\n", &save); id;
             id = strtok_r(NULL, " \t\r\n", &save)) {
            if (count == 2) return false;
            ids[count++] = id;
        }
    } else return false;
    /* Consume each marker exactly once, in either order. */
    for (size_t i = 0; i < count; i++) {
        if (!v_identifier(ids[i])) return false;
        if (dns && dns->type == UCI_TYPE_STRING && !strcmp(dns->v.string, ids[i])) {
            if (!wol_lease_tag(ctx, host, ids[i], false)) return false;
            dns = NULL;
        } else if (mask && mask->type == UCI_TYPE_STRING && !strcmp(mask->v.string, ids[i])) {
            if (!wol_lease_tag(ctx, host, ids[i], true)) return false;
            mask = NULL;
        } else return false;
    }
    return !dns && !mask;
}

static bool wol_host_simple(struct uci_context *context, struct uci_section *host)
{
    static const char *const allowed[] = {
        "name", "mac", "ip", "network", "interface", "enable", "disabled",
        "r3g_managed", "r3g_name", "tag", "r3g_dns_tag", "r3g_mask_tag", NULL
    };
    struct uci_element *element;
    struct uci_option *managed;
    uci_foreach_element(&host->options, element) {
        bool found = false;
        for (size_t i = 0; allowed[i]; i++)
            if (!strcmp(element->name, allowed[i])) found = true;
        if (!found) return false;
    }
    managed = uci_lookup_option(context, host, "r3g_managed");
    if (managed && (managed->type != UCI_TYPE_STRING || strcmp(managed->v.string, "1")))
        return false;
    return wol_host_tags(context, host, managed != NULL);
}

static bool wol_host_add(struct wol_devices *devices, struct uci_context *context,
                         struct uci_section *host, const struct wol_network *network)
{
    struct uci_option *mac = uci_lookup_option(context, host, "mac");
    struct uci_option *ip_option = uci_lookup_option(context, host, "ip");
    struct uci_option *name_option = uci_lookup_option(context, host, "name");
    const char *ip, *name, *id = host->e.name;
    if (!v_identifier(id) || !mac || mac->type != UCI_TYPE_STRING ||
        !ip_option || ip_option->type != UCI_TYPE_STRING ||
        (name_option && name_option->type != UCI_TYPE_STRING))
        return true;
    ip = ip_option->v.string;
    name = name_option ? name_option->v.string : "";
    if (!v_mac(mac->v.string) || !wol_ip_in_lan(ip, network) ||
        strnlen(name, WOL_MAX_DEVICE_NAME + 1) > WOL_MAX_DEVICE_NAME ||
        !v_clean_string(name, 0, WOL_MAX_DEVICE_NAME))
        return true;
    return wol_devices_add(devices, mac->v.string, id, ip, name, "lan", network);
}

static bool wol_static_hosts(char *text, struct wol_devices *devices,
                             const struct wol_network *network)
{
    struct uci_context *context = uci_alloc_context();
    struct uci_package *package = NULL;
    struct uci_element *element;
    FILE *stream;
    size_t sections = 0;
    bool ok = false;
    bool imported;
    if (!context) return false;
    context->flags |= UCI_FLAG_STRICT;
    stream = fmemopen(text, strlen(text), "r");
    if (!stream) goto done;
    imported = uci_import(context, stream, "dhcp", &package, true) == UCI_OK;
    if (fclose(stream)) imported = false;
    stream = NULL;
    if (!imported || !package) goto done;
    uci_foreach_element(&package->sections, element) {
        struct uci_section *host = uci_to_section(element);
        const char *ip, *name;
        if (++sections > WOL_MAX_CONFIG_SECTIONS) goto done;
        bool enable_valid, disabled_valid;
        bool enabled = wol_uci_bool(context, host, "enable", true, &enable_valid);
        bool disabled = wol_uci_bool(context, host, "disabled", false, &disabled_valid);
        if (strcmp(host->type, "host") ||
            !wol_host_simple(context, host) ||
            !wol_lan_binding(context, host, "network") ||
            !wol_lan_binding(context, host, "interface") ||
            !enable_valid || !disabled_valid || !enabled || disabled)
            continue;
        ip = wol_uci_string(context, host, "ip");
        name = wol_uci_string(context, host, "name");
        if (!ip || !v_ipv4(ip) || (name && !v_clean_string(name, 0, WOL_MAX_DEVICE_NAME)))
            continue;
        if (!wol_host_add(devices, context, host, network)) goto done;
    }
    ok = true;
done:
    if (stream) fclose(stream);
    if (context) uci_free_context(context);
    return ok;
}

static bool wol_devices_load(struct wol_devices *devices,
                             const struct wol_network *network,
                             struct api_error *e)
{
    char *text = malloc((size_t)WOL_MAX_CONFIG_BYTES + 1);
    if (!text) {
        set_error(e, 503, "WOL_MEMORY", "无法读取 WOL 设备列表。");
        return false;
    }
    if (!read_text("/etc/config/dhcp", text, (size_t)WOL_MAX_CONFIG_BYTES + 1)) {
        free(text);
        set_error(e, 503, "WOL_DEVICE_LIST_UNAVAILABLE", "无法读取 DHCP 静态主机列表。");
        return false;
    }
    memset(devices, 0, sizeof(*devices));
    if (!wol_static_hosts(text, devices, network)) {
        free(text);
        set_error(e, 503, "WOL_DEVICE_LIST_UNAVAILABLE", "DHCP 静态主机列表不可核实。");
        return false;
    }
    free(text);
    return true;
}

static bool wol_text_bounded(const char *text, size_t line_capacity,
                             unsigned max_lines)
{
    const char *cursor = text;
    unsigned lines = 0;
    if (!text || line_capacity < 2 || !max_lines) return false;
    while (*cursor) {
        const char *end = strchr(cursor, '\n');
        size_t length = end ? (size_t)(end - cursor) : strlen(cursor);
        if (length >= line_capacity || ++lines > max_lines) return false;
        if (!end) break;
        cursor = end + 1;
    }
    return true;
}

static bool wol_hex_number(const char *text, unsigned *out)
{
    unsigned value = 0;
    char *end;
    unsigned long parsed;
    if (!text || !*text) return false;
    errno = 0;
    parsed = strtoul(text, &end, 16);
    if (errno || end == text || *end || parsed > UINT_MAX) return false;
    value = (unsigned)parsed;
    *out = value;
    return true;
}

static void wol_arp_scan(struct wol_devices *devices,
                         const struct wol_network *network,
                         struct wol_presence *presence)
{
    char *text = malloc(WOL_MAX_ARP_BYTES);
    if (!text || !read_text("/proc/net/arp", text, WOL_MAX_ARP_BYTES) ||
        !wol_text_bounded(text, WOL_MAX_EVIDENCE_LINE, WOL_MAX_ARP_LINES)) {
        free(text);
        return;
    }
    presence->arp_available = true;
    for (char *save = NULL, *line = strtok_r(text, "\n", &save);
         line; line = strtok_r(NULL, "\n", &save)) {
        char ip[INET_ADDRSTRLEN], hardware_type[32], flags_text[32];
        char mac[32], mask[32], device[64];
        unsigned flags;
        if (sscanf(line, "%15s %31s %31s %31s %31s %63s",
                   ip, hardware_type, flags_text, mac, mask, device) != 6 ||
            !v_ipv4(ip) || !v_mac(mac) || !wol_hex_number(flags_text, &flags) ||
             !(flags & 0x2) || (flags & 0x4) || strcmp(device, network->device))
            continue;
        for (size_t i = 0; i < devices->count; i++) {
            struct wol_device *item = &devices->items[i];
            if (strcmp(item->ip, ip)) continue;
            if (!strcasecmp(item->mac, mac)) {
                presence->arp_match[i] = true;
            } else {
                presence->arp_conflict[i] = true;
            }
        }
    }
    free(text);
}

static bool wol_conntrack_line(const char *line, struct wol_devices *devices,
                               struct wol_presence *presence)
{
    char copy[WOL_MAX_EVIDENCE_LINE];
    char *save = NULL, *token;
    unsigned endpoints = 0;
    unsigned sources = 0, destinations = 0;
    bool matches[WOL_MAX_DEVICES] = {false};
    bool has_endpoint = false;
    size_t length;
    if (!line || (length = strlen(line)) >= sizeof(copy)) return false;
    memcpy(copy, line, length + 1);
    for (token = strtok_r(copy, " \t\r\n", &save); token;
         token = strtok_r(NULL, " \t\r\n", &save)) {
        const char *value = NULL;
        bool source = false, destination = false;
        if (!strncmp(token, "src=", 4)) {
            value = token + 4;
            source = true;
        } else if (!strncmp(token, "dst=", 4)) {
            value = token + 4;
            destination = true;
        }
        if (!value || !v_ipv4(value)) continue;
        if (source) sources++;
        if (destination) destinations++;
        endpoints++;
        for (size_t i = 0; i < devices->count; i++)
            if (!strcmp(devices->items[i].ip, value)) {
                has_endpoint = true;
                matches[i] = true;
            }
    }
    if (sources && destinations && endpoints >= 2 && has_endpoint)
        for (size_t i = 0; i < devices->count; i++)
            if (matches[i]) presence->conntrack_match[i] = true;
    return sources && destinations && endpoints >= 2 && has_endpoint;
}

static void wol_conntrack_scan(struct wol_devices *devices,
                               struct wol_presence *presence)
{
    static const char *const paths[] = {
        "/proc/net/nf_conntrack",
        "/proc/net/ip_conntrack"
    };
    char *text = malloc(WOL_MAX_CONNTRACK_BYTES);
    if (!text) return;
    for (size_t path = 0; path < sizeof(paths) / sizeof(paths[0]); path++) {
        if (!read_text(paths[path], text, WOL_MAX_CONNTRACK_BYTES) ||
            !wol_text_bounded(text, WOL_MAX_EVIDENCE_LINE,
                              WOL_MAX_CONNTRACK_LINES))
            continue;
        presence->conntrack_available = true;
        for (char *save = NULL, *line = strtok_r(text, "\n", &save);
             line; line = strtok_r(NULL, "\n", &save))
            (void)wol_conntrack_line(line, devices, presence);
        break;
    }
    free(text);
}

static void wol_online_scan(struct wol_devices *devices,
                            const struct wol_network *network)
{
    struct wol_presence presence;
    memset(&presence, 0, sizeof(presence));
    wol_arp_scan(devices, network, &presence);
    wol_conntrack_scan(devices, &presence);
    for (size_t i = 0; i < devices->count; i++) {
        struct wol_device *item = &devices->items[i];
        bool arp = presence.arp_match[i] && !presence.arp_conflict[i];
        /* An IP-only flow cannot resolve a conflicting LAN MAC. */
        bool conntrack = presence.conntrack_match[i] && !presence.arp_conflict[i];
        bool source_available;
        item->online = arp || conntrack;
        /*
         * A readable table is not a negative liveness probe: an idle device
         * can have no current conntrack row, and an ARP row can be stale or
         * permanent.  Only a positive, non-conflicting observation is a
         * boolean online result; every other case remains unknown.  DHCP
         * configuration itself is never evidence.
         */
        source_available = presence.arp_available || presence.conntrack_available;
        item->online_known = (presence.arp_available || presence.conntrack_available) &&
                             (arp || conntrack);
        if (arp && conntrack) {
            wol_copy(item->evidence, sizeof(item->evidence), "arp_neighbor+conntrack");
            wol_copy(item->reason, sizeof(item->reason),
                     "current_arp_neighbor_and_conntrack");
        } else if (arp) {
            wol_copy(item->evidence, sizeof(item->evidence), "arp_neighbor");
            wol_copy(item->reason, sizeof(item->reason), "current_arp_neighbor");
        } else if (conntrack) {
            wol_copy(item->evidence, sizeof(item->evidence), "conntrack");
            wol_copy(item->reason, sizeof(item->reason), "current_conntrack_ip");
        } else if (source_available) {
            wol_copy(item->evidence, sizeof(item->evidence),
                     presence.arp_conflict[i] ? "arp_neighbor_mismatch" :
                     presence.arp_available && presence.conntrack_available ?
                     "arp_and_conntrack_no_match" :
                     presence.arp_available ? "arp_neighbor_no_match" :
                     "conntrack_no_match");
            wol_copy(item->reason, sizeof(item->reason),
                     presence.arp_conflict[i] ? "arp_neighbor_mac_mismatch" :
                     "no_positive_arp_or_conntrack_evidence");
        } else {
            wol_copy(item->evidence, sizeof(item->evidence), "unknown");
            wol_copy(item->reason, sizeof(item->reason),
                     "arp_and_conntrack_unavailable");
        }
    }
}

static json_object *wol_devices_json(const struct wol_devices *devices)
{
    json_object *rows = json_object_new_array();
    if (!rows) return NULL;
    for (size_t i = 0; i < devices->count; i++) {
        const struct wol_device *item = &devices->items[i];
        json_object *row = json_object_new_object();
        if (!row) {
            json_object_put(rows);
            return NULL;
        }
        add_string(row, "id", item->id);
        add_string(row, "mac", item->mac);
        add_string(row, "ip", item->ip);
        add_string(row, "name", item->name);
        add_string(row, "interface", item->interface);
        if (item->online_known) add_bool(row, "online", item->online);
        else json_object_object_add(row, "online", json_object_new_null());
        add_string(row, "evidence", item->evidence);
        add_string(row, "reason", item->reason);
        json_object_array_add(rows, row);
    }
    return rows;
}

json_object *wol_get(struct api_error *e)
{
    struct wol_network network;
    struct wol_devices devices;
    char broadcast[INET_ADDRSTRLEN];
    json_object *out, *rows;
    if (!wol_network_load(&network, e) || !wol_devices_load(&devices, &network, e))
        return NULL;
    wol_online_scan(&devices, &network);
    if (!inet_ntop(AF_INET, &network.broadcast, broadcast, sizeof(broadcast))) {
        set_error(e, 503, "WOL_UNAVAILABLE", "定向广播地址不可用。");
        return NULL;
    }
    out = json_object_new_object();
    rows = wol_devices_json(&devices);
    if (!out || !rows) {
        if (out) json_object_put(out);
        if (rows) json_object_put(rows);
        set_error(e, 503, "WOL_MEMORY", "无法创建 WOL 响应。");
        return NULL;
    }
    add_bool(out, "available", true);
    add_string(out, "interface", "lan");
    add_string(out, "device", network.device);
    add_string(out, "broadcast", broadcast);
    add_int(out, "port", WOL_PORT);
    add_string(out, "reason", devices.count ? "dhcp_static_reservations" :
               "no_enabled_lan_reservations");
    json_object_object_add(out, "devices", rows);
    return out;
}

static bool wol_body_mac(json_object *body, char out[18], struct api_error *e)
{
    json_object *value = jget(body, "mac");
    const char *text;
    if (!body || !json_object_is_type(body, json_type_object) ||
        json_object_object_length(body) != 1 || !value ||
        !json_object_is_type(value, json_type_string)) {
        set_error(e, 400, "WOL_TARGET", "POST 只接受一个 mac 字段。");
        return false;
    }
    text = json_object_get_string(value);
    if (json_object_get_string_len(value) != 17 || strlen(text) != 17 ||
        !wol_mac_canonical(text, out)) {
        set_error(e, 400, "WOL_TARGET", "目标 MAC 地址无效。");
        return false;
    }
    return true;
}

json_object *wol_wake(json_object *body, struct api_error *e)
{
    struct wol_network network;
    struct wol_devices devices;
    unsigned char mac[6], packet[WOL_PACKET_SIZE];
    char target[18];
    bool known = false;
    int socket_fd = -1, broadcast = 1;
    struct sockaddr_in destination, local;
    ssize_t sent;
    if (!wol_body_mac(body, target, e) ||
        !wol_network_load(&network, e))
        return NULL;
    if (!wol_mac_bytes(target, mac)) {
        set_error(e, 400, "WOL_TARGET", "目标 MAC 地址无效。");
        return NULL;
    }
    if (!wol_devices_load(&devices, &network, e)) return NULL;
    for (size_t i = 0; i < devices.count; i++) {
        if (!strcasecmp(devices.items[i].mac, target)) {
            known = true;
            break;
        }
    }
    if (!known) {
        set_error(e, 409, "WOL_TARGET_UNKNOWN",
                  "目标 MAC 不在当前已启用的 LAN DHCP 静态分配列表中。");
        return NULL;
    }
    memset(packet, 0xff, 6);
    for (size_t i = 0; i < 16; i++) memcpy(packet + 6 + i * 6, mac, 6);
    socket_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (socket_fd < 0) {
        wol_unavailable(e, 503, "无法创建局域网 UDP socket。");
        return NULL;
    }
#ifdef SO_BINDTODEVICE
    if (setsockopt(socket_fd, SOL_SOCKET, SO_BINDTODEVICE, network.device,
                   strlen(network.device) + 1) < 0)
        goto socket_error;
#else
    goto socket_error;
#endif
    if (setsockopt(socket_fd, SOL_SOCKET, SO_BROADCAST, &broadcast,
                   sizeof(broadcast)) < 0)
        goto socket_error;
    memset(&local, 0, sizeof(local));
    local.sin_family = AF_INET;
    local.sin_addr = network.address;
    if (bind(socket_fd, (struct sockaddr *)&local, sizeof(local)) < 0)
        goto socket_error;
    memset(&destination, 0, sizeof(destination));
    destination.sin_family = AF_INET;
    destination.sin_addr = network.broadcast;
    destination.sin_port = htons(WOL_PORT);
    sent = sendto(socket_fd, packet, sizeof(packet), 0,
                  (struct sockaddr *)&destination, sizeof(destination));
    close(socket_fd);
    if (sent != (ssize_t)sizeof(packet)) {
        set_error(e, 503, "WOL_SEND_FAILED", "WOL magic packet 发送失败。");
        return NULL;
    }
    json_object *out = json_object_new_object();
    if (!out) {
        set_error(e, 503, "WOL_MEMORY", "无法创建 WOL 响应。");
        return NULL;
    }
    add_bool(out, "sent", true);
    add_string(out, "mac", target);
    add_int(out, "port", WOL_PORT);
    return out;
socket_error:
    close(socket_fd);
    wol_unavailable(e, 503, "固定 LAN UDP 广播接口不可用。");
    return NULL;
}
