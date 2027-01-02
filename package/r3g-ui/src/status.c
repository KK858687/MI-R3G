/* SPDX-License-Identifier: GPL-2.0-only */
#include "r3g.h"
#include <uci.h>
#include "dsa_topology.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <limits.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int64_t sys_number(const char *path)
{
    char buf[80], *end;
    long long value;
    if (!read_text(path, buf, sizeof(buf))) return 0;
    errno = 0;
    value = strtoll(buf, &end, 10);
    if (errno || end == buf || value < 0) return 0;
    while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n') end++;
    return *end ? 0 : value;
}

static json_object *addresses(json_object *status, const char *key, int family)
{
    json_object *out = json_object_new_array();
    json_object *source = jget(status, key);
    if (!source || !json_object_is_type(source, json_type_array)) return out;
    size_t count = json_object_array_length(source);
    for (size_t i = 0; i < count && i < 16; i++) {
        const char *a = jstr(json_object_array_get_idx(source, i), "address");
        unsigned char binary[sizeof(struct in6_addr)];
        if (*a && (family == AF_UNSPEC || inet_pton(family, a, binary) == 1))
            json_object_array_add(out, json_object_new_string(a));
    }
    return out;
}

static json_object *interface_summary(json_object *s)
{
    json_object *out = json_object_new_object();
    add_bool(out, "up", jbool(s, "up", false));
    add_string(out, "proto", jstr(s, "proto"));
    add_string(out, "device", *jstr(s, "l3_device") ? jstr(s, "l3_device") : jstr(s, "device"));
    add_int(out, "uptime", json_object_get_int64(jget(s, "uptime")));
    json_object_object_add(out, "ipv4", addresses(s, "ipv4-address", AF_UNSPEC));
    json_object_object_add(out, "ipv6", addresses(s, "ipv6-address", AF_UNSPEC));
    return out;
}

/* Only the managed IPv4 WAN2 uses VLAN 3. A missing or inconsistent netifd
 * response is unknown, not evidence of a down link. Never count PPPoE's
 * underlying Ethernet counters as traffic on its logical interface. */
static json_object *wan2_info(json_object *s, const char *proto)
{
    json_object *out = json_object_new_object(), *uptime = jget(s, "uptime");
    const char *link = jstr(s, "device"), *l3 = jstr(s, "l3_device");
    bool ppp = !strcmp(proto, "pppoe");
    if (!json_object_is_type(jget(s, "up"), json_type_boolean) ||
        strcmp(jstr(s, "proto"), proto) || (*link && strcmp(link, "eth0.3")) ||
        (*l3 && strcmp(l3, ppp ? "pppoe-wan2" : "eth0.3"))) {
        json_object_object_add(out, "up", NULL);
    } else {
        add_bool(out, "up", jbool(s, "up", false));
        add_string(out, "proto", proto);
        add_string(out, "link_device", link);
        add_string(out, "device", *l3 || ppp ? l3 : link);
        if (json_object_is_type(uptime, json_type_int) && json_object_get_int64(uptime) >= 0)
            add_int(out, "uptime", json_object_get_int64(uptime));
        json_object_object_add(out, "ipv4", addresses(s, "ipv4-address", AF_INET));
    }
    return out;
}

static json_object *traffic(void)
{
    json_object *out = json_object_new_array();
    DIR *d = opendir("/sys/class/net");
    struct dirent *entry;
    unsigned count = 0;
    if (!d) return out;
    while ((entry = readdir(d)) && count < 24) {
        const char *name = entry->d_name;
        char path[256];
        if (*name == '.' || !strcmp(name, "lo") || strlen(name) > 31 || strchr(name, '/')) continue;
        json_object *item = json_object_new_object();
        add_string(item, "name", name);
        snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/rx_bytes", name);
        add_int(item, "rx_bytes", sys_number(path));
        snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/tx_bytes", name);
        add_int(item, "tx_bytes", sys_number(path));
        json_object_array_add(out, item);
        count++;
    }
    closedir(d);
    return out;
}

enum {
    MAX_CLIENT_CONFIG_BYTES = 256 * 1024,
    MAX_CLIENT_CONFIG_SECTIONS = 4096,
    MAX_CLIENT_SERVERS = 32,
    MAX_CLIENT_RESERVATIONS = 256
};

enum wan6_state { WAN6_UNKNOWN, WAN6_DISABLED, WAN6_CONFIGURED };

struct wan6_binding {
    enum wan6_state state;
    const char *proto;
    const char *parent_proto;
    char carrier[16];
    char device[16];
    bool alias;
};

/* status is generated once per CGI request. The snapshots own their strings. */
static struct wan6_binding wan6_config[2];

struct client_server {
    const char *interface;
    uint32_t address, mask;
};

struct client_reservation {
    const char *mac, *ip, *name;
    bool present;
};

struct client_config {
    struct uci_context *ctx;
    struct client_server servers[MAX_CLIENT_SERVERS];
    struct client_reservation reservations[MAX_CLIENT_RESERVATIONS];
    char ipv6_server_interfaces[2][32];
    size_t server_count, reservation_count;
    size_t ipv6_server_count;
    bool ipv6_server_config_valid;
};

static char device_ipv6_server_bindings[2][32];
static size_t device_ipv6_server_binding_count;
static bool device_ipv6_server_config_available;

/* Fixed-size per-request copies, independent of DHCP pool and IPv6 settings.
 * A candidate becomes usable only after netifd confirms the same binding. */
struct arp_lan {
    char device[16];
    uint32_t address, mask;
    bool verified;
};
static struct arp_lan arp_lans[2];

static bool client_config_same(const struct stat *before, const struct stat *after)
{
    return S_ISREG(after->st_mode) && before->st_dev == after->st_dev &&
           before->st_ino == after->st_ino && before->st_size == after->st_size &&
           before->st_mtim.tv_sec == after->st_mtim.tv_sec &&
           before->st_mtim.tv_nsec == after->st_mtim.tv_nsec &&
           before->st_ctim.tv_sec == after->st_ctim.tv_sec &&
           before->st_ctim.tv_nsec == after->st_ctim.tv_nsec;
}

static bool client_config_unchanged(const char *path, const struct stat *before)
{
    struct stat after;
    return lstat(path, &after) == 0 && client_config_same(before, &after);
}

static bool client_config_read(const char *path, char **text, struct stat *image)
{
    struct stat after;
    size_t size, used = 0;
    char *buffer = NULL, extra;
    bool ok = false;
    ssize_t n;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    *text = NULL;
    if (fd < 0) return false;
    if (fstat(fd, image) || !S_ISREG(image->st_mode) || image->st_size <= 0 ||
        image->st_size > MAX_CLIENT_CONFIG_BYTES) goto done;
    size = (size_t)image->st_size;
    buffer = malloc(size + 1);
    if (!buffer) goto done;
    while (used < size) {
        n = read(fd, buffer + used, size - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) goto done;
        used += (size_t)n;
    }
    do { n = read(fd, &extra, 1); } while (n < 0 && errno == EINTR);
    if (n || memchr(buffer, '\0', size) || fstat(fd, &after) ||
        !client_config_same(image, &after) || !client_config_unchanged(path, image))
        goto done;
    buffer[size] = 0;
    ok = true;
done:
    if (close(fd)) ok = false;
    if (!ok) { free(buffer); return false; }
    *text = buffer;
    return true;
}

static bool client_config_import(struct uci_context *ctx, char *text,
                                 const char *name, struct uci_package **package)
{
    FILE *stream = fmemopen(text, strlen(text), "r");
    bool ok;
    if (!stream) return false;
    ok = uci_import(ctx, stream, name, package, true) == UCI_OK;
    if (fclose(stream)) ok = false;
    return ok;
}

static const char *client_option(struct uci_context *ctx, struct uci_section *section,
                                 const char *key, const char *fallback)
{
    struct uci_option *value = uci_lookup_option(ctx, section, key);
    return !value ? fallback : value->type == UCI_TYPE_STRING ? value->v.string : NULL;
}

static bool client_option_bool(struct uci_context *ctx, struct uci_section *section,
                               const char *key, bool fallback, bool *out)
{
    const char *value = client_option(ctx, section, key, NULL);
    if (!value) {
        if (uci_lookup_option(ctx, section, key)) return false;
        *out = fallback;
        return true;
    }
    if (!strcmp(value, "1") || !strcmp(value, "true") ||
        !strcmp(value, "yes") || !strcmp(value, "on")) *out = true;
    else if (!strcmp(value, "0") || !strcmp(value, "false") ||
             !strcmp(value, "no") || !strcmp(value, "off")) *out = false;
    else return false;
    return true;
}

static uint32_t client_ipv4_number(const char *ip)
{
    struct in_addr address;
    return inet_pton(AF_INET, ip, &address) == 1 ? ntohl(address.s_addr) : 0;
}

static bool client_config_bounded(struct uci_package *package)
{
    struct uci_element *element;
    size_t count = 0;
    uci_foreach_element(&package->sections, element)
        if (++count > MAX_CLIENT_CONFIG_SECTIONS) return false;
    return true;
}

static bool client_servers(struct client_config *config, struct uci_package *dhcp,
                            struct uci_package *network)
{
    struct uci_context *ctx = config->ctx;
    struct uci_element *element;
    uci_foreach_element(&dhcp->sections, element) {
        struct uci_section *pool = uci_to_section(element), *interface;
        const char *binding, *proto, *ip, *mask, *dhcpv4;
        bool ignored, disabled;
        if (strcmp(pool->type, "dhcp") ||
            !client_option_bool(ctx, pool, "ignore", false, &ignored) || ignored ||
            !client_option_bool(ctx, pool, "disabled", false, &disabled) || disabled)
            continue;
        dhcpv4 = client_option(ctx, pool, "dhcpv4", "");
        binding = client_option(ctx, pool, "interface", "");
        if (!dhcpv4 || (*dhcpv4 && strcmp(dhcpv4, "server")) ||
            !binding || !v_identifier(binding) ||
            !(interface = uci_lookup_section(ctx, network, binding)) ||
            strcmp(interface->type, "interface") ||
            !client_option_bool(ctx, interface, "disabled", false, &disabled) || disabled)
            continue;
        proto = client_option(ctx, interface, "proto", "");
        ip = client_option(ctx, interface, "ipaddr", "");
        mask = client_option(ctx, interface, "netmask", "");
        if (!proto || strcmp(proto, "static") || !v_lan_pair(ip, mask)) continue;
        if (config->server_count >= MAX_CLIENT_SERVERS) return false;
        struct client_server *server = &config->servers[config->server_count++];
        server->interface = binding;
        server->address = client_ipv4_number(ip);
        server->mask = client_ipv4_number(mask);
    }
    return true;
}

static bool client_list_has(struct uci_context *ctx, struct uci_section *section,
                            const char *key, const char *wanted, bool *valid)
{
    struct uci_option *option = uci_lookup_option(ctx, section, key);
    struct uci_element *element;
    *valid = true;
    if (!option) {
        *valid = false;
        return false;
    }
    if (option->type == UCI_TYPE_STRING) {
        const char *p = option->v.string;
        while (*p) {
            const char *start;
            size_t length;
            while (isspace((unsigned char)*p)) p++;
            start = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            length = (size_t)(p - start);
            if (length == strlen(wanted) && !memcmp(start, wanted, length))
                return true;
        }
        return false;
    }
    if (option->type != UCI_TYPE_LIST) {
        *valid = false;
        return false;
    }
    uci_foreach_element(&option->v.list, element)
        if (!strcmp(element->name, wanted)) return true;
    return false;
}

static bool client_vlan_id(struct uci_context *ctx, struct uci_section *section,
                           unsigned *vid)
{
    const char *text = client_option(ctx, section, "vlan", NULL);
    unsigned value = 0;
    if (!text || !*text) return false;
    for (const unsigned char *p = (const unsigned char *)text; *p; p++) {
        if (*p < '0' || *p > '9') return false;
        if (value > (4094u - (*p - '0')) / 10u) return false;
        value = value * 10u + (*p - '0');
    }
    if (!value || value > 4094) return false;
    *vid = value;
    return true;
}

static bool client_switch_vlan(struct uci_context *ctx, struct uci_package *network,
                               const char *port, struct uci_section **found,
                               unsigned *vid)
{
    struct uci_element *element;
    *found = NULL;
    *vid = 0;
    uci_foreach_element(&network->sections, element) {
        struct uci_section *section = uci_to_section(element);
        bool ports_valid, matches;
        if (strcmp(section->type, "switch_vlan")) continue;
        const char *device = client_option(ctx, section, "device", "");
        if (!device) return false;
        if (strcmp(device, "switch0")) continue;
        matches = client_list_has(ctx, section, "ports", port, &ports_valid);
        if (!ports_valid) return false;
        if (!matches) continue;
        if (*found || !client_vlan_id(ctx, section, vid)) return false;
        *found = section;
    }
    return *found != NULL;
}

static bool client_interface_uses_device(struct uci_context *ctx,
                                         struct uci_package *network,
                                         struct uci_section *interface,
                                         const char *device)
{
    const char *configured = client_option(ctx, interface, "device", "");
    struct uci_element *element;
    bool found = false;
    if (!configured || !*configured) return false;
    if (!strcmp(configured, device)) return true;
    uci_foreach_element(&network->sections, element) {
        struct uci_section *section = uci_to_section(element);
        bool ports_valid, has_port;
        if (strcmp(section->type, "device")) continue;
        const char *name = client_option(ctx, section, "name", "");
        const char *type = client_option(ctx, section, "type", "");
        if (!name || !type) return false;
        if (strcmp(name, configured)) continue;
        if (found || strcmp(type, "bridge")) return false;
        has_port = client_list_has(ctx, section, "ports", device, &ports_valid);
        if (!ports_valid) return false;
        found = has_port;
    }
    return found;
}

static bool client_ipv6_interface_active(struct uci_context *ctx,
                                         struct uci_package *network,
                                         const char *name, unsigned vlan,
                                         bool check_ipv6_disabled)
{
    {
        struct r3g_dsa_topology topology;
        bool disabled;
        if (strcmp(name, "lan") || !r3g_dsa_default(ctx, network, &topology) ||
            !v_lan_pair(client_option(ctx, topology.lan, "ipaddr", ""), client_option(ctx, topology.lan, "netmask", ""))) return false;
        return !check_ipv6_disabled ||
            (client_option_bool(ctx, topology.lan, "r3g_ipv6_lan_disabled", false, &disabled) && !disabled);
    }
    struct uci_section *interface = uci_lookup_section(ctx, network, name);
    char device[32];
    bool disabled;
    const char *proto = interface ? client_option(ctx, interface, "proto", NULL) : NULL;
    if (!interface || strcmp(interface->type, "interface") ||
        !client_option_bool(ctx, interface, "disabled", false, &disabled) ||
        disabled || !proto || strcmp(proto, "static") ||
        !v_lan_pair(client_option(ctx, interface, "ipaddr", ""),
                    client_option(ctx, interface, "netmask", "")))
        return false;
    snprintf(device, sizeof(device), "eth0.%u", vlan);
    if (!client_interface_uses_device(ctx, network, interface, device)) return false;
    if (check_ipv6_disabled &&
        (!client_option_bool(ctx, interface, "r3g_ipv6_lan_disabled", false, &disabled) || disabled))
        return false;
    return true;
}

static bool device_runtime_name_valid(const char *name)
{
    size_t length;
    if (!name || !(length = strlen(name)) || length >= 64) return false;
    for (size_t i = 0; i < length; i++)
        if (!isalnum((unsigned char)name[i]) &&
            name[i] != '_' && name[i] != '-' && name[i] != '.' &&
            name[i] != ':')
            return false;
    return true;
}

static void arp_lan_candidate(struct uci_context *ctx, struct uci_package *network,
                              const char *name, unsigned vid, struct arp_lan *lan)
{
    struct uci_section *iface = uci_lookup_section(ctx, network, name);
    struct uci_section *wan = uci_lookup_section(ctx, network, "wan");
    const char *device = iface ? client_option(ctx, iface, "device", NULL) : NULL;
    const char *uplink = wan ? client_option(ctx, wan, "device", NULL) : NULL;
    char vlan_device[16];
    snprintf(vlan_device, sizeof(vlan_device), "eth0.%u", vid);
    if (!device_runtime_name_valid(device) || strlen(device) >= sizeof(lan->device) ||
        !uplink || !*uplink || !strcmp(device, uplink) || !strcmp(vlan_device, uplink) ||
        !strcmp(device, "pppoe-wan") || !strcmp(device, "pppoe-wan2") ||
        ((!strcmp(name, "r3g_lan2") || !strncmp(device, "eth0.", 5)) &&
         strcmp(device, vlan_device))) return;
    /* The caller already verified the static address, mask and VLAN binding. */
    memcpy(lan->device, device, strlen(device) + 1);
    lan->address = client_ipv4_number(client_option(ctx, iface, "ipaddr", ""));
    lan->mask = client_ipv4_number(client_option(ctx, iface, "netmask", ""));
}

static bool client_ipv6_servers(struct client_config *config,
                                struct uci_package *dhcp,
                                struct uci_package *network, bool managed_wan2)
{
    struct uci_context *ctx = config->ctx;
    struct uci_element *element;
    struct uci_section *lan1_vlan, *lan2_vlan;
    struct uci_section *wan2_vlan = uci_lookup_section(ctx, network, "r3g_wan2_vlan");
    const char *lan_port = "3";
    unsigned lan1_vid = 0, lan2_vid = 0;
    bool lan2_topology = false, ports_valid, has_cpu;

    config->ipv6_server_count = 0;
    config->ipv6_server_config_valid = false;
    /* Shared pure parser consumes the same fixed committed snapshot as leases.
     * No arbitrary DSA WAN2 or swconfig membership can become a local server. */
    if (managed_wan2 || !r3g_dsa_default(ctx, network, NULL) ||
        !client_ipv6_interface_active(ctx, network, "lan", 0, false)) return false;
    arp_lan_candidate(ctx, network, "lan", 0, &arp_lans[0]);
    goto dsa_local_servers;
    /* The logical LAN stays on VLAN 1 when either jack is reassigned. A
     * managed WAN2 VLAN must never be considered a second local DHCP server. */
    if (managed_wan2 || wan2_vlan) {
        struct uci_section *actual;
        unsigned vid;
        if (!managed_wan2 || !wan2_vlan) return false;
        const char *owner = client_option(ctx, wan2_vlan, "r3g_wan2", NULL);
        const char *port = client_option(ctx, wan2_vlan, "r3g_port", NULL);
        const char *ports = client_option(ctx, wan2_vlan, "ports", NULL);
        if (!owner || strcmp(owner, "1") || !port || !ports ||
            (strcmp(port, "lan1") && strcmp(port, "lan2"))) return false;
        bool first = !strcmp(port, "lan1");
        if (strcmp(ports, first ? "3 6t" : "2 6t") ||
            !client_switch_vlan(ctx, network, first ? "3" : "2", &actual, &vid) ||
            actual != wan2_vlan || vid != 3) return false;
        lan_port = first ? "2" : "3";
    }
    if (!client_switch_vlan(ctx, network, lan_port, &lan1_vlan, &lan1_vid) ||
        (managed_wan2 && lan1_vid != 1) ||
        !client_list_has(ctx, lan1_vlan, "ports", "6t", &ports_valid) ||
        !ports_valid ||
        !client_ipv6_interface_active(ctx, network, "lan", lan1_vid, false))
        return false;
    if (!managed_wan2 && client_switch_vlan(ctx, network, "2", &lan2_vlan, &lan2_vid) &&
        lan2_vlan != lan1_vlan && lan2_vid != lan1_vid &&
        (has_cpu = client_list_has(ctx, lan2_vlan, "ports", "6t", &ports_valid)) &&
        ports_valid && has_cpu &&
        client_ipv6_interface_active(ctx, network, "r3g_lan2", lan2_vid, false))
        lan2_topology = true;

    /* Check the physical WAN separately, including its VLAN ID. Resolve IPv4
     * even when the logical LAN has IPv6 or its DHCP server disabled. */
    struct uci_section *wan_vlan, *wan = uci_lookup_section(ctx, network, "wan");
    unsigned wan_vid;
    bool disabled_wan;
    bool wan_known = client_switch_vlan(ctx, network, "1", &wan_vlan, &wan_vid);
    if (!wan_known && !wan_vlan && wan && !managed_wan2 &&
        client_option_bool(ctx, wan, "disabled", false, &disabled_wan) && disabled_wan)
        wan_known = true; /* A disabled WAN can have no physical VLAN member. */
    if (wan_known && wan_vid != lan1_vid &&
        (managed_wan2 || !uci_lookup_section(ctx, network, "wan2"))) {
        arp_lan_candidate(ctx, network, "lan", lan1_vid, &arp_lans[0]);
        if (lan2_topology && wan_vid != lan2_vid)
            arp_lan_candidate(ctx, network, "r3g_lan2", lan2_vid, &arp_lans[1]);
    }

dsa_local_servers:
    uci_foreach_element(&dhcp->sections, element) {
        struct uci_section *pool = uci_to_section(element), *interface;
        const char *binding, *mode, *managed;
        bool ignored, disabled;
        if (strcmp(pool->type, "dhcp")) continue;
        binding = client_option(ctx, pool, "interface", "");
        mode = client_option(ctx, pool, "dhcpv6", "");
        if (!binding || !mode || strcmp(mode, "server") ||
            !client_option_bool(ctx, pool, "ignore", false, &ignored) ||
            ignored ||
            !client_option_bool(ctx, pool, "disabled", false, &disabled) ||
            disabled)
            continue;
        if (!strcmp(binding, "lan")) {
            if (strcmp(pool->e.name, "lan") ||
                config->ipv6_server_count >=
                    sizeof(config->ipv6_server_interfaces) /
                    sizeof(config->ipv6_server_interfaces[0]))
                continue;
            interface = uci_lookup_section(ctx, network, "lan");
            if (!interface || !client_ipv6_interface_active(ctx, network, "lan",
                                                             lan1_vid, true))
                continue;
        } else if (!strcmp(binding, "r3g_lan2")) {
            managed = client_option(ctx, pool, "r3g_managed", "");
            if (!managed || strcmp(managed, "1") || !lan2_topology ||
                config->ipv6_server_count >=
                    sizeof(config->ipv6_server_interfaces) /
                    sizeof(config->ipv6_server_interfaces[0]))
                continue;
            interface = uci_lookup_section(ctx, network, "r3g_lan2");
            if (!interface ||
                !client_ipv6_interface_active(ctx, network, "r3g_lan2",
                                              lan2_vid, false))
                continue;
        } else {
            /* WAN and arbitrary UCI interface names are never local identities. */
            continue;
        }
        for (size_t i = 0; i < config->ipv6_server_count; i++)
            if (!strcmp(config->ipv6_server_interfaces[i], binding))
                return false;
        snprintf(config->ipv6_server_interfaces[config->ipv6_server_count],
                 sizeof(config->ipv6_server_interfaces[0]), "%s", binding);
        config->ipv6_server_count++;
    }
    config->ipv6_server_config_valid = true;
    return true;
}

static const char *client_interface(const struct client_config *config, const char *ip)
{
    const char *found = "";
    uint32_t address = client_ipv4_number(ip);
    for (size_t i = 0; i < config->server_count; i++) {
        const struct client_server *server = &config->servers[i];
        if ((address & server->mask) != (server->address & server->mask)) continue;
        /* Overlapping servers on different interfaces are not an attribution. */
        if (*found && strcmp(found, server->interface)) return "";
        found = server->interface;
    }
    return found;
}

static bool client_reservation_add(struct client_config *config, const char *mac,
                                   const char *ip, const char *name)
{
    if (!v_mac(mac)) return true;
    for (size_t i = 0; i < config->reservation_count; i++) {
        const struct client_reservation *host = &config->reservations[i];
        if (!strcasecmp(host->mac, mac) && !strcmp(host->ip, ip)) return true;
    }
    if (config->reservation_count >= MAX_CLIENT_RESERVATIONS) return false;
    struct client_reservation *host = &config->reservations[config->reservation_count++];
    host->mac = mac;
    host->ip = ip;
    host->name = name;
    return true;
}

static bool client_reservations(struct client_config *config, struct uci_package *dhcp)
{
    struct uci_context *ctx = config->ctx;
    struct uci_element *element;
    uci_foreach_element(&dhcp->sections, element) {
        struct uci_section *section = uci_to_section(element);
        struct uci_option *mac;
        const char *ip, *name;
        uint32_t address;
        bool enabled, usable = true;
        if (strcmp(section->type, "host") ||
            !client_option_bool(ctx, section, "enable", true, &enabled) || !enabled)
            continue;
        ip = client_option(ctx, section, "ip", "");
        name = client_option(ctx, section, "name", "");
        mac = uci_lookup_option(ctx, section, "mac");
        if (!v_ipv4(ip) || !v_clean_string(name, 0, 255) || !mac) continue;
        address = client_ipv4_number(ip);
        if (!(address >> 24) || (address >> 24) == 127 || (address >> 24) >= 224)
            continue;
        for (size_t i = 0; i < config->server_count; i++) {
            const struct client_server *server = &config->servers[i];
            uint32_t network = server->address & server->mask;
            if ((address & server->mask) == network &&
                (address == network || address == (network | ~server->mask) ||
                 address == server->address)) usable = false;
        }
        if (!usable) continue;
        if (mac->type == UCI_TYPE_STRING) {
            if (!client_reservation_add(config, mac->v.string, ip, name)) return false;
        } else if (mac->type == UCI_TYPE_LIST) {
            struct uci_element *entry;
            uci_foreach_element(&mac->v.list, entry)
                if (!client_reservation_add(config, entry->name, ip, name)) return false;
        }
    }
    return true;
}

/* Reuse the committed network snapshot already read once per status request.
 * Only retain literals, since the UCI context is freed before querying ubus. */
static const char *wan2_protocol;

static const char *wan_parent_protocol(const char *proto)
{
    if (!proto) return NULL;
    if (!strcmp(proto, "dhcp")) return "dhcp";
    if (!strcmp(proto, "static")) return "static";
    if (!strcmp(proto, "pppoe")) return "pppoe";
    return NULL;
}

static const char *managed_wan2_protocol(struct uci_context *ctx, struct uci_package *network)
{
    /* Tier 1 has no verified DSA WAN2 writer/ownership schema. A marker or a
     * legacy eth0.3 match is not sufficient to expose WAN2 observations. */
    return NULL;
    struct uci_section *iface = uci_lookup_section(ctx, network, "wan2");
    const char *owner, *device, *proto;
    bool disabled;
    if (!iface || strcmp(iface->type, "interface") ||
        !client_option_bool(ctx, iface, "disabled", false, &disabled) || disabled)
        return NULL;
    owner = client_option(ctx, iface, "r3g_wan2", NULL);
    device = client_option(ctx, iface, "device", NULL);
    proto = client_option(ctx, iface, "proto", NULL);
    if (!owner || strcmp(owner, "1") || !device || strcmp(device, "eth0.3") || !proto)
        return NULL;
    return wan_parent_protocol(proto);
}

static void wan6_configure(struct uci_context *ctx, struct uci_package *network,
                           bool second, const char *second_proto,
                           struct wan6_binding *binding)
{
    struct uci_section *v6 = uci_lookup_section(ctx, network, second ? "wan2v6" : "wan6"), *parent;
    const char *uplink, *proto, *device, *carrier, *parent_proto, *ipv6;
    bool disabled, ppp;
    memset(binding, 0, sizeof(*binding));
    if (!v6) {
        binding->state = WAN6_DISABLED;
        return;
    }
    if (strcmp(v6->type, "interface") ||
        !client_option_bool(ctx, v6, "disabled", false, &disabled)) return;
    if (disabled) {
        binding->state = WAN6_DISABLED;
        return;
    }
    uplink = client_option(ctx, v6, "r3g_uplink", second ? "" : "wan");
    proto = client_option(ctx, v6, "proto", NULL);
    device = client_option(ctx, v6, "device", NULL);
    if (!uplink || strcmp(uplink, second ? "wan2" : "wan") ||
        !proto || (strcmp(proto, "dhcpv6") && strcmp(proto, "static")) || !device ||
        uci_lookup_option(ctx, v6, "ifname") || uci_lookup_option(ctx, v6, "type") ||
        uci_lookup_option(ctx, v6, "ports") || uci_lookup_option(ctx, v6, "network")) return;
    parent = uci_lookup_section(ctx, network, uplink);
    if (!parent || strcmp(parent->type, "interface") ||
        !client_option_bool(ctx, parent, "disabled", false, &disabled) || disabled) return;
    parent_proto = second ? second_proto : wan_parent_protocol(client_option(ctx, parent, "proto", NULL));
    ipv6 = client_option(ctx, parent, "ipv6", "auto");
    carrier = client_option(ctx, parent, "device", NULL);
    if (!parent_proto || !ipv6 || !carrier || !device_runtime_name_valid(carrier) ||
        strlen(carrier) >= sizeof(binding->carrier)) return;
    if (second) {
        const char *enabled = client_option(ctx, v6, "disabled", "");
        if (!enabled || strcmp(enabled, "0")) return;
    } else if (!strcmp(ipv6, "0")) {
        binding->state = WAN6_DISABLED;
        return;
    }
    ppp = !strcmp(parent_proto, "pppoe");
    const char *alias = second ? "@wan2" : "@wan";
    if (ppp ? strcmp(device, alias) : strcmp(device, carrier) && (second || strcmp(device, alias))) return;
    binding->state = WAN6_CONFIGURED;
    binding->proto = !strcmp(proto, "static") ? "static" : "dhcpv6";
    binding->parent_proto = parent_proto;
    binding->alias = *device == '@';
    strcpy(binding->carrier, carrier);
    strcpy(binding->device, ppp ? (second ? "pppoe-wan2" : "pppoe-wan") : carrier);
}

/* Netifd emits l3_device and active addresses only while the interface is up.
 * A direct Ethernet child can be up without an IPv4 lease on its parent. */
static bool wan6_runtime_field(json_object *s, const char *key,
                               const char *expected, bool required)
{
    json_object *value;
    if (!s || !json_object_object_get_ex(s, key, &value)) return !required;
    return json_object_is_type(value, json_type_string) &&
           json_object_get_string_len(value) == (int)strlen(expected) &&
           !strcmp(json_object_get_string(value), expected);
}

static void wan6_add_addresses(json_object *out, json_object *s)
{
    json_object *raw = jget(s, "ipv6-address");
    if (!json_object_is_type(raw, json_type_array)) return;
    size_t count = json_object_array_length(raw);
    for (size_t i = 0; i < count && i < 16; i++) {
        json_object *value = jget(json_object_array_get_idx(raw, i), "address");
        struct in6_addr ip;
        char canonical[INET6_ADDRSTRLEN];
        if (!json_object_is_type(value, json_type_string)) continue;
        const char *text = json_object_get_string(value);
        if (strlen(text) != (size_t)json_object_get_string_len(value) ||
            inet_pton(AF_INET6, text, &ip) != 1 || IN6_IS_ADDR_UNSPECIFIED(&ip) ||
            IN6_IS_ADDR_MULTICAST(&ip) || IN6_IS_ADDR_LOOPBACK(&ip) ||
            IN6_IS_ADDR_V4MAPPED(&ip) || !inet_ntop(AF_INET6, &ip, canonical, sizeof(canonical)))
            continue;
        size_t n = json_object_array_length(out), j;
        for (j = 0; j < n; j++)
            if (!strcmp(canonical, json_object_get_string(json_object_array_get_idx(out, j)))) break;
        if (j == n) json_object_array_add(out, json_object_new_string(canonical));
    }
}

static json_object *wan6_observe(const struct wan6_binding *binding,
                                 const struct wan6_binding *other_config,
                                 json_object *parent, json_object *other, json_object *s)
{
    if (binding->state == WAN6_DISABLED) return json_object_new_array();
    /* An overlap makes ownership ambiguous even when one status is missing. */
    if (binding->state != WAN6_CONFIGURED ||
        (other_config->state == WAN6_CONFIGURED &&
         (!strcmp(binding->carrier, other_config->carrier) ||
          !strcmp(binding->device, other_config->device) ||
          !strcmp(binding->carrier, other_config->device) ||
          !strcmp(binding->device, other_config->carrier)))) return NULL;
    bool up = jbool(s, "up", false), parent_up = jbool(parent, "up", false);
    if (!json_object_is_type(jget(s, "up"), json_type_boolean) ||
        !wan6_runtime_field(s, "proto", binding->proto, true) ||
        !wan6_runtime_field(s, "l3_device", binding->device, up) ||
        !wan6_runtime_field(s, "device", binding->device, !up) ||
        (up && !json_object_is_type(jget(s, "ipv6-address"), json_type_array))) return NULL;
    if (parent && (!json_object_is_type(jget(parent, "up"), json_type_boolean) ||
                   !wan6_runtime_field(parent, "proto", binding->parent_proto, true) ||
                   !wan6_runtime_field(parent, "device", binding->carrier, false) ||
                   !wan6_runtime_field(parent, "l3_device", binding->device,
                                       binding->alias && parent_up))) return NULL;
    if (binding->alias && up && !parent_up) return NULL;
    if (other && (!strcmp(jstr(other, "l3_device"), binding->device) ||
                  !strcmp(jstr(other, "l3_device"), binding->carrier) ||
                  !strcmp(jstr(other, "device"), binding->carrier) ||
                  !strcmp(jstr(other, "device"), binding->device))) return NULL;
    json_object *out = json_object_new_array();
    if (out && up) wan6_add_addresses(out, s);
    if (out && parent_up && wan6_runtime_field(parent, "l3_device", binding->device, true))
        wan6_add_addresses(out, parent);
    return out;
}

static void wan6_attribute(const struct wan6_binding binding[2], json_object *wan,
                            json_object *wan2, json_object *wan_status, json_object *wan2_status,
                            json_object *wan6_status, json_object *wan2v6_status)
{
    /* Null reports an unverified observation. An empty array follows a
     * disabled profile or a verified interface with no active addresses. */
    json_object_object_add(wan, "ipv6",
        wan6_observe(&binding[0], &binding[1], wan_status, wan2_status, wan6_status));
    if (wan2) json_object_object_add(wan2, "ipv6",
        wan6_observe(&binding[1], &binding[0], wan2_status, wan_status, wan2v6_status));
}

static struct client_config *client_config_load(void)
{
    char *dhcp_text = NULL, *network_text = NULL;
    struct stat dhcp_image, network_image;
    struct client_config *config = NULL;
    struct uci_package *dhcp = NULL, *network = NULL;
    int lock = global_lock();
    bool ok;
    wan2_protocol = NULL;
    memset(wan6_config, 0, sizeof(wan6_config));
    memset(arp_lans, 0, sizeof(arp_lans));
    if (lock < 0) return NULL;
    /* Snapshot committed, fixed files while writers are excluded. Parsing is
     * outside the lock; libuci never reopens paths or imports pending deltas. */
    ok = client_config_read("/etc/config/dhcp", &dhcp_text, &dhcp_image) &&
         client_config_read("/etc/config/network", &network_text, &network_image) &&
         client_config_unchanged("/etc/config/dhcp", &dhcp_image) &&
         client_config_unchanged("/etc/config/network", &network_image);
    global_unlock(lock);
    if (!ok || !(config = calloc(1, sizeof(*config))) ||
        !(config->ctx = uci_alloc_context())) goto fail;
    config->ctx->flags |= UCI_FLAG_STRICT;
    if (!client_config_import(config->ctx, dhcp_text, "dhcp", &dhcp) ||
        !client_config_import(config->ctx, network_text, "network", &network) ||
        !client_config_bounded(dhcp) || !client_config_bounded(network))
        goto fail;
    wan2_protocol = managed_wan2_protocol(config->ctx, network);
    wan6_configure(config->ctx, network, false, NULL, &wan6_config[0]);
    wan6_configure(config->ctx, network, true, wan2_protocol, &wan6_config[1]);
    if (!client_servers(config, dhcp, network) || !client_reservations(config, dhcp))
        goto fail;
    /* IPv6 lease attribution is optional; retain IPv4 clients if the current
     * LAN/VLAN configuration cannot establish the narrow local allowlist. */
    (void)client_ipv6_servers(config, dhcp, network, wan2_protocol != NULL);
    free(dhcp_text);
    free(network_text);
    return config;
fail:
    free(dhcp_text);
    free(network_text);
    if (config) {
        if (config->ctx) uci_free_context(config->ctx);
        free(config);
    }
    return NULL;
}

static bool client_pair_present(json_object *rows, const char *mac, const char *ip)
{
    for (size_t i = 0; i < json_object_array_length(rows); i++) {
        json_object *row = json_object_array_get_idx(rows, i);
        if (!strcasecmp(jstr(row, "mac"), mac) && !strcmp(jstr(row, "ip"), ip))
            return true;
    }
    return false;
}

static void clients_enrich(json_object *rows)
{
    struct client_config *config = client_config_load();
    device_ipv6_server_binding_count = 0;
    device_ipv6_server_config_available = config &&
        config->ipv6_server_config_valid;
    if (!config) return;
    if (device_ipv6_server_config_available) {
        device_ipv6_server_binding_count = config->ipv6_server_count;
        for (size_t i = 0; i < config->ipv6_server_count; i++)
            snprintf(device_ipv6_server_bindings[i],
                     sizeof(device_ipv6_server_bindings[i]), "%s",
                     config->ipv6_server_interfaces[i]);
    }
    for (size_t i = 0; i < json_object_array_length(rows); i++) {
        json_object *row = json_object_array_get_idx(rows, i);
        const char *mac = jstr(row, "mac"), *ip = jstr(row, "ip");
        add_string(row, "interface", client_interface(config, ip));
        for (size_t j = 0; j < config->reservation_count; j++) {
            struct client_reservation *host = &config->reservations[j];
            if (strcasecmp(mac, host->mac) || strcmp(ip, host->ip)) continue;
            host->present = true;
            add_string(row, "status", "static");
        }
        /* A reservation is a lease kind, not evidence of permanence or reachability.
         * In particular, preserve the runtime file's absolute expiry unchanged. */
    }
    for (size_t i = 0; i < config->reservation_count &&
         json_object_array_length(rows) < 256; i++) {
        const struct client_reservation *host = &config->reservations[i];
        json_object *row;
        if (host->present) continue;
        row = json_object_new_object();
        if (!row) break;
        add_string(row, "mac", host->mac);
        add_string(row, "ip", host->ip);
        add_string(row, "name", host->name);
        add_string(row, "interface", client_interface(config, host->ip));
        add_string(row, "status", "static");
        /* No runtime lease means its expiry is unknown, not infinite. */
        json_object_object_add(row, "expires", NULL);
        json_object_array_add(rows, row);
    }
    uci_free_context(config->ctx);
    free(config);
}

static json_object *clients(void)
{
    enum { MAX_LEASE_BYTES = 256 * 1024, MAX_LEASE_LINES = 4096 };
    char line[512];
    struct stat st;
    json_object *out = json_object_new_array();
    int fd = open("/tmp/dhcp.leases", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    FILE *f;
    size_t bytes = 0;
    unsigned count = 0, scanned = 0;
    if (fd < 0) goto enrich;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        st.st_size > MAX_LEASE_BYTES) { close(fd); goto enrich; }
    f = fdopen(fd, "r");
    if (!f) { close(fd); goto enrich; }
    while (count < 256 && scanned++ < MAX_LEASE_LINES &&
           bytes < MAX_LEASE_BYTES && fgets(line, sizeof(line), f)) {
        char expiry[32], mac[32], ip[64], name[256], *end;
        size_t length = strlen(line);
        long long expires;
        bytes += length;
        if (bytes > MAX_LEASE_BYTES) break;
        /* Never interpret a tail fragment of an overlong lease as a new row. */
        if (!strchr(line, '\n') && !feof(f)) {
            int ch;
            while (bytes < MAX_LEASE_BYTES && (ch = fgetc(f)) != EOF) {
                bytes++;
                if (ch == '\n') break;
            }
            continue;
        }
        if (sscanf(line, "%31s %31s %63s %255s", expiry, mac, ip, name) != 4 ||
            !v_mac(mac) || !v_ipv4(ip)) continue;
        errno = 0;
        expires = strtoll(expiry, &end, 10);
        if (errno || end == expiry || *end || expires < 0) continue;
        if (client_pair_present(out, mac, ip)) continue;
        json_object *item = json_object_new_object();
        if (!item) break;
        add_string(item, "mac", mac);
        add_string(item, "ip", ip);
        add_string(item, "name", strcmp(name, "*") ? name : "");
        add_int(item, "expires", expires);
        add_string(item, "interface", "");
        add_string(item, "status", "dynamic");
        json_object_array_add(out, item);
        count++;
    }
    fclose(f);
enrich:
    clients_enrich(out);
    return out;
}

/*
 * A DHCP lease is an identity hint, not an online-state source.  Keep the
 * per-device table separate from clients[] so callers cannot accidentally
 * treat every lease as an online device.
 *
 * nf_conntrack byte counters are counters for entries that currently exist
 * in the conntrack table.  They are not interface counters, daily counters,
 * or a persistent history.  In particular, do not turn them into a rate
 * without two samples taken at a known interval.
 */
enum {
    MAX_DEVICE_TRAFFIC_ROWS = 256,
    MAX_DEVICE_CONNTRACK_BYTES = 1024 * 1024,
    MAX_DEVICE_CONNTRACK_LINES = 8192,
    MAX_DEVICE_ARP_BYTES = 64 * 1024,
    MAX_DEVICE_ARP_LINES = 1024,
    MAX_DEVICE_TRAFFIC_LINE = 2048,
    DEVICE_CLIENT_MAP_SLOTS = 512,
    MAX_DEVICE_IPV6_INTERFACES = 32,
    MAX_DEVICE_IPV6_LEASES = 512,
    MAX_DEVICE_IPV6_ADDR_ENTRIES = 1024
};

struct device_ct_tuple {
    char src[INET6_ADDRSTRLEN];
    char dst[INET6_ADDRSTRLEN];
    uint64_t bytes;
    bool bytes_seen, bytes_invalid;
};

struct device_client_ip_slot {
    char ip[INET_ADDRSTRLEN];
    int row;
    bool occupied;
};

struct device_client_ip_map {
    struct device_client_ip_slot slots[DEVICE_CLIENT_MAP_SLOTS];
};

struct device_traffic_observation {
    unsigned tcp_connections, udp_connections;
    uint64_t upload_bytes, download_bytes;
    char ip[INET6_ADDRSTRLEN];
    char neighbor_mac[18];
    bool conntrack_seen, neighbor_seen, neighbor_mac_ambiguous;
    bool bytes_valid;
};

enum device_conntrack_status {
    DEVICE_CONNTRACK_UNAVAILABLE,
    DEVICE_CONNTRACK_EMPTY,
    DEVICE_CONNTRACK_AVAILABLE,
    DEVICE_CONNTRACK_TRUNCATED,
    DEVICE_CONNTRACK_PARSE_FAILURE
};

enum device_ipv6_identity_status {
    DEVICE_IPV6_IDENTITY_UNAVAILABLE,
    DEVICE_IPV6_IDENTITY_CONFIG_UNAVAILABLE,
    DEVICE_IPV6_IDENTITY_NO_SAFE_INTERFACE,
    DEVICE_IPV6_IDENTITY_EMPTY,
    DEVICE_IPV6_IDENTITY_AVAILABLE,
    DEVICE_IPV6_IDENTITY_TRUNCATED,
    DEVICE_IPV6_IDENTITY_PARSE_FAILURE
};

enum device_ct_parse_status {
    DEVICE_CT_IGNORED,
    DEVICE_CT_VALID,
    DEVICE_CT_MALFORMED
};

static void device_add_null(json_object *object, const char *key)
{
    json_object_object_add(object, key, NULL);
}

static void device_add_u64(json_object *object, const char *key, uint64_t value,
                           bool valid)
{
    if (valid && value <= (uint64_t)INT64_MAX)
        add_int(object, key, (int64_t)value);
    else
        device_add_null(object, key);
}

static bool device_u64(const char *text, uint64_t *out)
{
    uint64_t value = 0;
    if (!text || !*text) return false;
    for (const unsigned char *p = (const unsigned char *)text; *p; p++) {
        unsigned digit;
        if (*p < '0' || *p > '9') return false;
        digit = *p - '0';
        if (value > (UINT64_MAX - digit) / 10) return false;
        value = value * 10 + digit;
    }
    *out = value;
    return true;
}

static bool device_counter_add(uint64_t *total, uint64_t value)
{
    if (UINT64_MAX - *total < value) return false;
    *total += value;
    return true;
}

static bool device_ip(const char *text)
{
    struct in_addr v4;
    struct in6_addr v6;
    return text && (inet_pton(AF_INET, text, &v4) == 1 ||
                    inet_pton(AF_INET6, text, &v6) == 1);
}

static bool device_hex(const char *text, unsigned *out)
{
    unsigned value = 0, digit;
    const unsigned char *p = (const unsigned char *)text;
    if (!p || !*p) return false;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
    if (!*p) return false;
    for (; *p; p++) {
        if (*p >= '0' && *p <= '9') digit = *p - '0';
        else if (*p >= 'a' && *p <= 'f') digit = *p - 'a' + 10;
        else if (*p >= 'A' && *p <= 'F') digit = *p - 'A' + 10;
        else return false;
        if (value > (UINT_MAX - digit) / 16) return false;
        value = value * 16 + digit;
    }
    *out = value;
    return true;
}

static bool device_text_bounded(const char *text, size_t line_capacity,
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

static unsigned device_client_ip_hash(const char *ip)
{
    unsigned hash = 2166136261u;
    for (const unsigned char *p = (const unsigned char *)ip; *p; p++) {
        hash ^= *p;
        hash *= 16777619u;
    }
    return hash & (DEVICE_CLIENT_MAP_SLOTS - 1);
}

static bool device_client_ip_map_build(json_object *clients, size_t count,
                                       struct device_client_ip_map *map)
{
    if (!map || !clients || !json_object_is_type(clients, json_type_array) ||
        count > MAX_DEVICE_TRAFFIC_ROWS ||
        json_object_array_length(clients) < count)
        return false;
    memset(map, 0, sizeof(*map));
    for (size_t i = 0; i < count; i++) {
        const char *ip = jstr(json_object_array_get_idx(clients, i), "ip");
        unsigned slot;
        if (!v_ipv4(ip)) continue;
        slot = device_client_ip_hash(ip);
        for (unsigned probe = 0; probe < DEVICE_CLIENT_MAP_SLOTS; probe++) {
            struct device_client_ip_slot *entry =
                &map->slots[(slot + probe) & (DEVICE_CLIENT_MAP_SLOTS - 1)];
            if (!entry->occupied) {
                entry->occupied = true;
                entry->row = (int)i;
                snprintf(entry->ip, sizeof(entry->ip), "%s", ip);
                break;
            }
            if (!strcmp(entry->ip, ip)) {
                /* Duplicate IP identity is ambiguous; never attribute it. */
                entry->row = -1;
                break;
            }
        }
    }
    return true;
}

static int device_client_ip_lookup(const struct device_client_ip_map *map,
                                   const char *ip)
{
    unsigned slot;
    if (!map || !v_ipv4(ip)) return -1;
    slot = device_client_ip_hash(ip);
    for (unsigned probe = 0; probe < DEVICE_CLIENT_MAP_SLOTS; probe++) {
        const struct device_client_ip_slot *entry =
            &map->slots[(slot + probe) & (DEVICE_CLIENT_MAP_SLOTS - 1)];
        if (!entry->occupied) return -1;
        if (!strcmp(entry->ip, ip)) return entry->row;
    }
    return -1;
}

static bool device_ct_tuple_complete(const struct device_ct_tuple *tuple)
{
    struct in_addr src4, dst4;
    struct in6_addr src6, dst6;
    bool source4 = inet_pton(AF_INET, tuple->src, &src4) == 1;
    bool destination4 = inet_pton(AF_INET, tuple->dst, &dst4) == 1;
    bool source6 = inet_pton(AF_INET6, tuple->src, &src6) == 1;
    bool destination6 = inet_pton(AF_INET6, tuple->dst, &dst6) == 1;
    return (source4 && destination4) || (source6 && destination6);
}

/*
 * nf_conntrack proc output prints the original tuple, then its acct fields,
 * then the reply tuple and its acct fields.  Therefore bytes= is attached to
 * the most recently completed src/dst pair; missing counters stay invalid.
 */
static bool device_ct_matches(const struct device_ct_tuple tuples[2],
                              const char *ip)
{
    for (unsigned i = 0; i < 2; i++)
        if (!strcmp(tuples[i].src, ip) || !strcmp(tuples[i].dst, ip))
            return true;
    return false;
}

static enum device_ct_parse_status
device_ct_parse(const char *input, char protocol[8],
                struct device_ct_tuple tuples[2])
{
    char line[MAX_DEVICE_TRAFFIC_LINE];
    char *save = NULL, *token;
    unsigned sources = 0;
    bool protocol_seen = false, malformed = false;
    size_t length;

    if (!input || !protocol || !tuples) return DEVICE_CT_MALFORMED;
    length = strlen(input);
    if (length >= sizeof(line)) return DEVICE_CT_MALFORMED;
    memcpy(line, input, length + 1);
    memset(tuples, 0, sizeof(struct device_ct_tuple) * 2);
    protocol[0] = 0;

    for (token = strtok_r(line, " \t\r\n", &save); token;
         token = strtok_r(NULL, " \t\r\n", &save)) {
        bool tcp = !strcmp(token, "tcp") || !strcmp(token, "tcp6");
        bool udp = !strcmp(token, "udp") || !strcmp(token, "udp6");
        unsigned tuple = sources ? sources - 1 : 0;
        const char *value;

        if (tcp || udp) {
            const char *name = tcp ? "tcp" : "udp";
            if (protocol_seen && strcmp(protocol, name)) malformed = true;
            snprintf(protocol, 8, "%s", name);
            protocol_seen = true;
            continue;
        }
        if (!strncmp(token, "src=", 4)) {
            if (sources >= 2 || !device_ip(token + 4)) {
                malformed = true;
                continue;
            }
            tuple = sources++;
            snprintf(tuples[tuple].src, sizeof(tuples[tuple].src), "%s",
                     token + 4);
            continue;
        }
        if (!strncmp(token, "dst=", 4)) {
            if (!sources || !device_ip(token + 4) || tuples[tuple].dst[0]) {
                malformed = true;
                continue;
            }
            snprintf(tuples[tuple].dst, sizeof(tuples[tuple].dst), "%s",
                     token + 4);
            continue;
        }
        if (!strncmp(token, "bytes=", 6)) {
            tuple = sources ? sources - 1 : 0;
            value = token + 6;
            if (!sources || !device_ct_tuple_complete(&tuples[tuple])) {
                malformed = true;
            } else if (tuples[tuple].bytes_seen) {
                tuples[tuple].bytes_invalid = true;
            } else {
                tuples[tuple].bytes_seen = true;
                if (!device_u64(value, &tuples[tuple].bytes))
                    tuples[tuple].bytes_invalid = true;
            }
        }
    }
    if (!protocol_seen) return DEVICE_CT_IGNORED;
    if (sources != 2 || !device_ct_tuple_complete(&tuples[0]) ||
        !device_ct_tuple_complete(&tuples[1]))
        malformed = true;
    for (unsigned i = 0; i < 2; i++)
        tuples[i].bytes_invalid = tuples[i].bytes_invalid ||
            !tuples[i].bytes_seen;
    return malformed ? DEVICE_CT_MALFORMED : DEVICE_CT_VALID;
}

static bool device_ipv6_normalize(const char *text, char out[INET6_ADDRSTRLEN])
{
    struct in6_addr address;
    return text && inet_pton(AF_INET6, text, &address) == 1 &&
           inet_ntop(AF_INET6, &address, out, INET6_ADDRSTRLEN) != NULL;
}

static void device_ipv6_address_add(char addresses[4][INET6_ADDRSTRLEN],
                                    size_t *count, const char *address)
{
    for (size_t i = 0; i < *count; i++)
        if (!strcmp(addresses[i], address)) return;
    if (*count < 4) {
        snprintf(addresses[*count], INET6_ADDRSTRLEN, "%s", address);
        (*count)++;
    }
}

static bool device_ct_ipv6_tuples(const struct device_ct_tuple tuples[2],
                                  struct device_ct_tuple normalized[2],
                                  char addresses[4][INET6_ADDRSTRLEN],
                                  size_t *address_count)
{
    *address_count = 0;
    for (unsigned i = 0; i < 2; i++) {
        char address[INET6_ADDRSTRLEN];
        normalized[i] = tuples[i];
        if (tuples[i].src[0]) {
            if (!device_ipv6_normalize(tuples[i].src, address)) return false;
            snprintf(normalized[i].src, sizeof(normalized[i].src), "%s", address);
            device_ipv6_address_add(addresses, address_count, address);
        }
        if (tuples[i].dst[0]) {
            if (!device_ipv6_normalize(tuples[i].dst, address)) return false;
            snprintf(normalized[i].dst, sizeof(normalized[i].dst), "%s", address);
            device_ipv6_address_add(addresses, address_count, address);
        }
    }
    return normalized[0].src[0] && normalized[0].dst[0];
}

static int device_ipv6_observation_index(
    struct device_traffic_observation *observations, size_t count,
    size_t capacity, const char *ip)
{
    if (!observations || count > capacity || capacity > MAX_DEVICE_TRAFFIC_ROWS)
        return -1;
    for (size_t index = 0; index < count; index++)
        if (!strcmp(observations[index].ip, ip)) return (int)index;
    return -1;
}

/*
 * Conntrack keeps an original and a reply tuple.  Only use the common
 * reverse-tuple layouts here.  This makes the direction basis explicit:
 * client-as-source is upload and client-as-destination is download.  If a
 * record cannot establish that relation, its connection is still counted
 * but its byte totals are marked unavailable.
 */
static bool device_ct_bytes(const struct device_ct_tuple tuples[2],
                            const char *ip, uint64_t *upload,
                            uint64_t *download)
{
    if (!tuples[0].src[0] || !tuples[0].dst[0] ||
        !tuples[1].src[0] || !tuples[1].dst[0] ||
        tuples[0].bytes_invalid || tuples[1].bytes_invalid)
        return false;
    if (!strcmp(tuples[0].src, ip) && strcmp(tuples[0].dst, ip) &&
        !strcmp(tuples[1].dst, ip) && strcmp(tuples[1].src, ip)) {
        *upload = tuples[0].bytes;
        *download = tuples[1].bytes;
        return true;
    }
    if (!strcmp(tuples[0].dst, ip) && strcmp(tuples[0].src, ip) &&
        !strcmp(tuples[1].src, ip) && strcmp(tuples[1].dst, ip)) {
        *upload = tuples[1].bytes;
        *download = tuples[0].bytes;
        return true;
    }
    return false;
}

static enum device_conntrack_status
device_conntrack_text_read(const char *const paths[], size_t path_count,
                           char **text, char *source, size_t source_size)
{
    bool saw_truncated = false;
    char truncated_source[32] = "";
    char *buffer;

    if (text) *text = NULL;
    if (source && source_size) source[0] = 0;
    if (!text) return DEVICE_CONNTRACK_UNAVAILABLE;
    buffer = malloc(MAX_DEVICE_CONNTRACK_BYTES);
    if (!buffer) return DEVICE_CONNTRACK_UNAVAILABLE;
    for (size_t p = 0; p < path_count; p++) {
        size_t used = 0;
        bool failed = false, too_large = false;
        int fd = open(paths[p], O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        ssize_t n;
        if (fd < 0) continue;
        while (used < MAX_DEVICE_CONNTRACK_BYTES - 1) {
            n = read(fd, buffer + used, MAX_DEVICE_CONNTRACK_BYTES - 1 - used);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) { failed = true; break; }
            if (!n) break;
            used += (size_t)n;
        }
        if (!failed && used == MAX_DEVICE_CONNTRACK_BYTES - 1) {
            char extra;
            do { n = read(fd, &extra, 1); } while (n < 0 && errno == EINTR);
            if (n > 0) too_large = true;
            else if (n < 0) failed = true;
        }
        if (close(fd) < 0) failed = true;
        if (failed) continue;
        if (source && source_size)
            snprintf(source, source_size, "%s",
                     p == 0 ? "nf_conntrack" : "ip_conntrack");
        if (too_large) {
            saw_truncated = true;
            snprintf(truncated_source, sizeof(truncated_source), "%s",
                     p == 0 ? "nf_conntrack" : "ip_conntrack");
            continue;
        }
        buffer[used] = 0;
        if (memchr(buffer, '\0', used)) {
            free(buffer);
            return DEVICE_CONNTRACK_PARSE_FAILURE;
        }
        if (!device_text_bounded(buffer, MAX_DEVICE_TRAFFIC_LINE,
                                 MAX_DEVICE_CONNTRACK_LINES)) {
            free(buffer);
            return DEVICE_CONNTRACK_TRUNCATED;
        }
        bool empty = true;
        for (size_t i = 0; i < used; i++)
            if (!isspace((unsigned char)buffer[i])) { empty = false; break; }
        *text = buffer;
        return empty ? DEVICE_CONNTRACK_EMPTY : DEVICE_CONNTRACK_AVAILABLE;
    }
    free(buffer);
    if (saw_truncated) {
        if (source && source_size)
            snprintf(source, source_size, "%s", truncated_source);
        return DEVICE_CONNTRACK_TRUNCATED;
    }
    return DEVICE_CONNTRACK_UNAVAILABLE;
}

static enum device_conntrack_status
device_conntrack_read(json_object *clients, const struct device_client_ip_map *ip_map,
                      struct device_traffic_observation *observations, size_t count,
                      char identities[MAX_DEVICE_TRAFFIC_ROWS][INET6_ADDRSTRLEN],
                      size_t identity_count,
                      struct device_traffic_observation *ipv6_observations,
                      size_t ipv6_capacity, char *source, size_t source_size,
                      unsigned *parse_errors)
{
    static const char *const paths[] = {
        "/proc/net/nf_conntrack",
        "/proc/net/ip_conntrack"
    };
    char *text = NULL;
    enum device_conntrack_status status;
    unsigned errors = 0;

    if (source && source_size) source[0] = 0;
    if (parse_errors) *parse_errors = 0;
    if ((count && (!clients || !ip_map || !observations)) ||
        (clients && !json_object_is_type(clients, json_type_array)) ||
        count > MAX_DEVICE_TRAFFIC_ROWS ||
        identity_count > MAX_DEVICE_TRAFFIC_ROWS ||
        (identity_count && (!identities || !ipv6_observations)) ||
        ipv6_capacity < identity_count ||
        ipv6_capacity > MAX_DEVICE_TRAFFIC_ROWS)
        return DEVICE_CONNTRACK_UNAVAILABLE;
    status = device_conntrack_text_read(paths,
                                        sizeof(paths) / sizeof(paths[0]),
                                        &text, source, source_size);
    if (status != DEVICE_CONNTRACK_AVAILABLE) {
        free(text);
        return status;
    }
    for (size_t i = 0; i < count; i++) observations[i].bytes_valid = true;
    for (size_t i = 0; i < identity_count; i++)
        ipv6_observations[i].bytes_valid = true;

    for (char *save = NULL, *line = strtok_r(text, "\n", &save);
         line; line = strtok_r(NULL, "\n", &save)) {
        char protocol[8];
        struct device_ct_tuple tuples[2];
        enum device_ct_parse_status parsed = device_ct_parse(line, protocol, tuples);
        if (parsed == DEVICE_CT_IGNORED) continue;
        if (parsed == DEVICE_CT_MALFORMED) {
            if (errors < UINT_MAX) errors++;
            continue;
        }

        int matched[4];
        size_t matched_count = 0;
        for (unsigned tuple = 0; tuple < 2; tuple++) {
            const char *endpoints[] = { tuples[tuple].src, tuples[tuple].dst };
            for (size_t endpoint = 0; endpoint < 2; endpoint++) {
                int row = device_client_ip_lookup(ip_map, endpoints[endpoint]);
                bool duplicate = false;
                if (row < 0) continue;
                for (size_t m = 0; m < matched_count; m++)
                    if (matched[m] == row) duplicate = true;
                if (!duplicate) matched[matched_count++] = row;
            }
        }
        for (size_t m = 0; m < matched_count; m++) {
            size_t i = (size_t)matched[m];
            const char *ip = jstr(json_object_array_get_idx(clients, i), "ip");
            uint64_t upload, download;
            if (!device_ct_matches(tuples, ip)) continue;
            observations[i].conntrack_seen = true;
            if (!strcmp(protocol, "tcp")) {
                if (observations[i].tcp_connections < UINT_MAX)
                    observations[i].tcp_connections++;
            } else if (observations[i].udp_connections < UINT_MAX) {
                observations[i].udp_connections++;
            }
            if (!device_ct_bytes(tuples, ip, &upload, &download) ||
                !device_counter_add(&observations[i].upload_bytes, upload) ||
                !device_counter_add(&observations[i].download_bytes, download))
                observations[i].bytes_valid = false;
        }
        if (identity_count) {
            struct device_ct_tuple ipv6_tuples[2];
            char addresses[4][INET6_ADDRSTRLEN] = {{0}};
            size_t address_count = 0;
            if (!device_ct_ipv6_tuples(tuples, ipv6_tuples, addresses,
                                       &address_count))
                continue;
            for (size_t a = 0; a < address_count; a++) {
                int index = device_ipv6_observation_index(
                    ipv6_observations, identity_count, ipv6_capacity,
                    addresses[a]);
                uint64_t upload, download;
                if (index < 0) continue;
                struct device_traffic_observation *observation =
                    &ipv6_observations[index];
                observation->conntrack_seen = true;
                if (!strcmp(protocol, "tcp")) {
                    if (observation->tcp_connections < UINT_MAX)
                        observation->tcp_connections++;
                } else if (observation->udp_connections < UINT_MAX) {
                    observation->udp_connections++;
                }
                if (!device_ct_bytes(ipv6_tuples, observation->ip,
                                     &upload, &download) ||
                    !device_counter_add(&observation->upload_bytes, upload) ||
                    !device_counter_add(&observation->download_bytes, download))
                    observation->bytes_valid = false;
            }
        }
    }
    free(text);
    if (parse_errors) *parse_errors = errors;
    if (errors) {
        for (size_t i = 0; i < count; i++) {
            memset(&observations[i], 0, sizeof(observations[i]));
            observations[i].bytes_valid = false;
        }
        for (size_t i = 0; i < identity_count; i++) {
            char ip[INET6_ADDRSTRLEN];
            snprintf(ip, sizeof(ip), "%s", ipv6_observations[i].ip);
            memset(&ipv6_observations[i], 0, sizeof(ipv6_observations[i]));
            snprintf(ipv6_observations[i].ip, sizeof(ipv6_observations[i].ip),
                     "%s", ip);
            ipv6_observations[i].bytes_valid = false;
        }
        return DEVICE_CONNTRACK_PARSE_FAILURE;
    }
    return DEVICE_CONNTRACK_AVAILABLE;
}

static enum device_ipv6_identity_status
device_ipv6_identities_load(
    char identities[MAX_DEVICE_TRAFFIC_ROWS][INET6_ADDRSTRLEN],
    size_t *identity_count)
{
    json_object *response, *devices;
    enum device_ipv6_identity_status status =
        DEVICE_IPV6_IDENTITY_PARSE_FAILURE;
    size_t interface_count, lease_count = 0, address_count_total = 0;
    char allowed_devices[2][64] = {{0}};
    size_t allowed_count = 0;

    *identity_count = 0;
    if (!device_ipv6_server_config_available ||
        !device_ipv6_server_binding_count)
        return device_ipv6_server_config_available ?
            DEVICE_IPV6_IDENTITY_NO_SAFE_INTERFACE :
            DEVICE_IPV6_IDENTITY_CONFIG_UNAVAILABLE;
    /*
     * Pinned odhcpd's dhcp.ipv6leases handler keys "device" by
     * iface->ifname, and config_parse_interface obtains that value from
     * netifd's l3_device.  Resolve the two independently instead of
     * assuming a UCI interface name is the lease-table key.
     */
    for (size_t i = 0; i < device_ipv6_server_binding_count; i++) {
        char object[80];
        json_object *network_status;
        const char *device;
        snprintf(object, sizeof(object), "network.interface.%s",
                 device_ipv6_server_bindings[i]);
        network_status = ubus_call(object, "status");
        device = jstr(network_status, "l3_device");
        if (!*device || !device_runtime_name_valid(device) ||
            !jbool(network_status, "up", false) || allowed_count >= 2) {
            if (network_status) json_object_put(network_status);
            return DEVICE_IPV6_IDENTITY_CONFIG_UNAVAILABLE;
        }
        bool duplicate = false;
        for (size_t k = 0; k < allowed_count; k++)
            if (!strcmp(allowed_devices[k], device)) duplicate = true;
        if (duplicate) {
            if (network_status) json_object_put(network_status);
            return DEVICE_IPV6_IDENTITY_CONFIG_UNAVAILABLE;
        }
        snprintf(allowed_devices[allowed_count++],
                 sizeof(allowed_devices[0]), "%s", device);
        if (network_status) json_object_put(network_status);
    }
    response = ubus_call("dhcp", "ipv6leases");
    if (!response) return DEVICE_IPV6_IDENTITY_UNAVAILABLE;
    devices = jget(response, "device");
    if (!devices || !json_object_is_type(devices, json_type_object)) goto done;
    interface_count = json_object_object_length(devices);
    if (interface_count > MAX_DEVICE_IPV6_INTERFACES) {
        status = DEVICE_IPV6_IDENTITY_TRUNCATED;
        goto done;
    }
    json_object_object_foreach(devices, interface_name, interface) {
        json_object *leases;
        bool allowed = false;
        for (size_t i = 0; i < allowed_count; i++)
            if (!strcmp(interface_name, allowed_devices[i])) allowed = true;
        if (!allowed) continue;
        if (!interface || !json_object_is_type(interface, json_type_object))
            goto done;
        leases = jget(interface, "leases");
        if (!leases || !json_object_is_type(leases, json_type_array)) goto done;
        if (json_object_array_length(leases) >
            MAX_DEVICE_IPV6_LEASES - lease_count) {
            status = DEVICE_IPV6_IDENTITY_TRUNCATED;
            goto done;
        }
        lease_count += json_object_array_length(leases);
        for (size_t i = 0; i < json_object_array_length(leases); i++) {
            json_object *lease = json_object_array_get_idx(leases, i);
            json_object *addresses = NULL;
            if (!lease || !json_object_is_type(lease, json_type_object)) goto done;
            if (!json_object_object_get_ex(lease, "ipv6-addr", &addresses))
                continue;
            if (!addresses || !json_object_is_type(addresses, json_type_array))
                goto done;
            if (json_object_array_length(addresses) >
                MAX_DEVICE_IPV6_ADDR_ENTRIES - address_count_total) {
                status = DEVICE_IPV6_IDENTITY_TRUNCATED;
                goto done;
            }
            address_count_total += json_object_array_length(addresses);
            for (size_t a = 0; a < json_object_array_length(addresses); a++) {
                json_object *address_row = json_object_array_get_idx(addresses, a);
                json_object *address_value = NULL, *prefix_length = NULL;
                char normalized[INET6_ADDRSTRLEN];
                if (!address_row ||
                    !json_object_is_type(address_row, json_type_object) ||
                    !json_object_object_get_ex(address_row, "address",
                                               &address_value) ||
                    !address_value ||
                    !json_object_is_type(address_value, json_type_string) ||
                    !device_ipv6_normalize(json_object_get_string(address_value),
                                           normalized))
                    goto done;
                if (json_object_object_get_ex(address_row, "prefix-length",
                                              &prefix_length)) {
                    if (!prefix_length ||
                        !json_object_is_type(prefix_length, json_type_int))
                        goto done;
                    if (json_object_get_int64(prefix_length) != 128) continue;
                }
                bool present = false;
                for (size_t k = 0; k < *identity_count; k++)
                    if (!strcmp(identities[k], normalized)) present = true;
                if (present) continue;
                if (*identity_count >= MAX_DEVICE_TRAFFIC_ROWS) {
                    status = DEVICE_IPV6_IDENTITY_TRUNCATED;
                    goto done;
                }
                snprintf(identities[*identity_count], INET6_ADDRSTRLEN, "%s",
                         normalized);
                (*identity_count)++;
            }
        }
    }
    status = *identity_count ? DEVICE_IPV6_IDENTITY_AVAILABLE :
        DEVICE_IPV6_IDENTITY_EMPTY;
done:
    json_object_put(response);
    if (status == DEVICE_IPV6_IDENTITY_PARSE_FAILURE ||
        status == DEVICE_IPV6_IDENTITY_TRUNCATED)
        *identity_count = 0;
    return status;
}

static const char *device_conntrack_status_name(enum device_conntrack_status status)
{
    switch (status) {
    case DEVICE_CONNTRACK_EMPTY: return "empty";
    case DEVICE_CONNTRACK_AVAILABLE: return "available";
    case DEVICE_CONNTRACK_TRUNCATED: return "truncated";
    case DEVICE_CONNTRACK_PARSE_FAILURE: return "parse_failure";
    case DEVICE_CONNTRACK_UNAVAILABLE:
    default: return "unavailable";
    }
}

static const char *device_conntrack_status_reason(enum device_conntrack_status status)
{
    switch (status) {
    case DEVICE_CONNTRACK_EMPTY: return "source_read_success_empty";
    case DEVICE_CONNTRACK_AVAILABLE: return "source_read_success";
    case DEVICE_CONNTRACK_TRUNCATED: return "source_exceeds_byte_or_line_bound";
    case DEVICE_CONNTRACK_PARSE_FAILURE: return "malformed_tcp_udp_conntrack_record";
    case DEVICE_CONNTRACK_UNAVAILABLE:
    default: return "all_conntrack_paths_unavailable";
    }
}

static const char *device_ipv6_identity_status_name(
    enum device_ipv6_identity_status status)
{
    switch (status) {
    case DEVICE_IPV6_IDENTITY_CONFIG_UNAVAILABLE: return "config_unavailable";
    case DEVICE_IPV6_IDENTITY_NO_SAFE_INTERFACE: return "no_safe_interface";
    case DEVICE_IPV6_IDENTITY_EMPTY: return "empty";
    case DEVICE_IPV6_IDENTITY_AVAILABLE: return "available";
    case DEVICE_IPV6_IDENTITY_TRUNCATED: return "truncated";
    case DEVICE_IPV6_IDENTITY_PARSE_FAILURE: return "parse_failure";
    case DEVICE_IPV6_IDENTITY_UNAVAILABLE:
    default: return "unavailable";
    }
}

static const char *device_ipv6_identity_status_reason(
    enum device_ipv6_identity_status status)
{
    switch (status) {
    case DEVICE_IPV6_IDENTITY_CONFIG_UNAVAILABLE:
        return "LAN_DHCPv6_server_config_or_runtime_interface_unavailable";
    case DEVICE_IPV6_IDENTITY_NO_SAFE_INTERFACE:
        return "no_enabled_supported_LAN_DHCPv6_server";
    case DEVICE_IPV6_IDENTITY_EMPTY: return "no_ipv6_addr_lease_entries";
    case DEVICE_IPV6_IDENTITY_AVAILABLE:
        return "exact_odhcpd_ipv6_addr_lease_entries";
    case DEVICE_IPV6_IDENTITY_TRUNCATED: return "ipv6_lease_address_limit_exceeded";
    case DEVICE_IPV6_IDENTITY_PARSE_FAILURE:
        return "odhcpd_ipv6leases_response_shape_invalid";
    case DEVICE_IPV6_IDENTITY_UNAVAILABLE:
    default: return "odhcpd_ipv6leases_unavailable_or_invalid_json";
    }
}

static bool arp_runtime_matches(const struct arp_lan *lan, json_object *status)
{
    json_object *list = jget(status, "ipv4-address");
    if (!*lan->device || !jbool(status, "up", false) ||
        (has_key(status, "available") && !jbool(status, "available", false)) ||
        (has_key(status, "pending") && jbool(status, "pending", true)) ||
        strcmp(jstr(status, "proto"), "static") ||
        strcmp(jstr(status, "l3_device"), lan->device) ||
        (has_key(status, "device") && strcmp(jstr(status, "device"), lan->device)) ||
        !json_object_is_type(list, json_type_array) || json_object_array_length(list) > 16)
        return false;
    for (size_t i = 0; i < json_object_array_length(list); i++) {
        json_object *row = json_object_array_get_idx(list, i), *prefix = jget(row, "mask");
        int bits = json_object_get_int(prefix);
        if (json_object_is_type(prefix, json_type_int) && bits > 0 && bits <= 30 &&
            lan->mask == (UINT32_MAX << (32 - bits)) &&
            lan->address == client_ipv4_number(jstr(row, "address"))) return true;
    }
    return false;
}

/* Reuse the overview's primary LAN read; query a second logical LAN only
 * when the switch actually has a separate routed LAN VLAN. */
static void arp_verify_lans(json_object *primary)
{
    arp_lans[0].verified = arp_runtime_matches(&arp_lans[0], primary);
    if (*arp_lans[1].device) {
        json_object *second = ubus_call("network.interface.r3g_lan2", "status");
        arp_lans[1].verified = arp_runtime_matches(&arp_lans[1], second);
        if (second) json_object_put(second);
    }
}

static bool arp_lan_host(const char *ip, const char *device)
{
    uint32_t address = client_ipv4_number(ip);
    const struct arp_lan *match = NULL;
    for (size_t i = 0; i < 2; i++) {
        const struct arp_lan *lan = &arp_lans[i];
        if (!*lan->device || ((address ^ lan->address) & lan->mask)) continue;
        uint32_t host = address & ~lan->mask;
        if (match || address == lan->address || !host || host == ~lan->mask) return false;
        match = lan;
    }
    return match && match->verified && !strcmp(device, match->device);
}

static bool device_arp_read(const struct device_client_ip_map *ip_map,
                            struct device_traffic_observation *observations,
                            size_t count)
{
    char *text;
    if (!ip_map || !observations || count > MAX_DEVICE_TRAFFIC_ROWS) return false;
    text = malloc(MAX_DEVICE_ARP_BYTES);
    if (!text) return false;
    if (!read_text("/proc/net/arp", text, MAX_DEVICE_ARP_BYTES) ||
        !device_text_bounded(text, MAX_DEVICE_TRAFFIC_LINE, MAX_DEVICE_ARP_LINES)) {
        free(text);
        return false;
    }
    for (char *save = NULL, *line = strtok_r(text, "\n", &save);
         line; line = strtok_r(NULL, "\n", &save)) {
        char ip[INET_ADDRSTRLEN], hardware[16], flags_text[16];
        char mac[32], mask[16], device[32];
        unsigned flags;
        if (sscanf(line, "%15s %15s %15s %31s %15s %31s",
                   ip, hardware, flags_text, mac, mask, device) != 6 ||
            !v_ipv4(ip) || !v_mac(mac) || !device_hex(flags_text, &flags) ||
            !(flags & 0x2) || (flags & 0x4) || !arp_lan_host(ip, device))
            continue;
        int index = device_client_ip_lookup(ip_map, ip);
        if (index < 0 || (size_t)index >= count) continue;
        observations[index].neighbor_seen = true;
        if (!observations[index].neighbor_mac[0]) {
            /* v_mac() accepts exactly 17 characters followed by NUL. */
            memcpy(observations[index].neighbor_mac, mac,
                   sizeof(observations[index].neighbor_mac));
        } else if (strcasecmp(observations[index].neighbor_mac, mac)) {
            observations[index].neighbor_mac_ambiguous = true;
        }
    }
    free(text);
    return true;
}

/*
 * status_get sets this to the already bounded clients[] snapshot before
 * calling device_traffic().  It is identity context only; device_traffic()
 * still requires a conntrack or complete-neighbor observation for every row.
 * The CGI handles one request at a time and clears it immediately afterwards.
 */
static json_object *device_traffic_identity_context;
static json_object *device_traffic_ipv6_context;
static json_object *device_traffic_status_context;
static json_object *device_traffic_ipv6_status_context;

static json_object *device_traffic_ipv6_take(void)
{
    json_object *out = device_traffic_ipv6_context;
    device_traffic_ipv6_context = NULL;
    return out ? out : json_object_new_array();
}

static json_object *device_traffic_status_take(json_object **context)
{
    json_object *out = *context;
    *context = NULL;
    return out ? out : json_object_new_object();
}

static json_object *device_traffic(void)
{
    json_object *out = json_object_new_array();
    json_object *clients = device_traffic_identity_context;
    struct device_client_ip_map ip_map;
    struct device_traffic_observation *observations = NULL;
    struct device_traffic_observation *ipv6_observations = NULL;
    char ipv6_identities[MAX_DEVICE_TRAFFIC_ROWS][INET6_ADDRSTRLEN] = {{0}};
    size_t ipv6_count = 0;
    enum device_ipv6_identity_status ipv6_identity_status;
    enum device_conntrack_status conntrack_status;
    bool ip_map_valid = false;
    size_t count = clients && json_object_is_type(clients, json_type_array) ?
        json_object_array_length(clients) : 0;
    size_t considered = count > MAX_DEVICE_TRAFFIC_ROWS ?
        MAX_DEVICE_TRAFFIC_ROWS : count;
    char conntrack_source[32] = "";
    unsigned parse_errors = 0;

    if (device_traffic_ipv6_context) {
        json_object_put(device_traffic_ipv6_context);
        device_traffic_ipv6_context = NULL;
    }
    device_traffic_ipv6_context = json_object_new_array();
    if (device_traffic_status_context) {
        json_object_put(device_traffic_status_context);
        device_traffic_status_context = NULL;
    }
    device_traffic_status_context = json_object_new_object();
    if (device_traffic_ipv6_status_context) {
        json_object_put(device_traffic_ipv6_status_context);
        device_traffic_ipv6_status_context = NULL;
    }
    device_traffic_ipv6_status_context = json_object_new_object();
    if (!out) {
        return NULL;
    }
    observations = calloc(considered ? considered : 1, sizeof(*observations));
    ipv6_observations = calloc(MAX_DEVICE_TRAFFIC_ROWS, sizeof(*ipv6_observations));
    if (!observations || !ipv6_observations) {
        free(observations);
        free(ipv6_observations);
        if (device_traffic_status_context) {
            device_add_null(device_traffic_status_context, "source");
            add_string(device_traffic_status_context, "status", "unavailable");
            add_string(device_traffic_status_context, "reason", "memory_unavailable");
            add_int(device_traffic_status_context, "parse_errors", 0);
            add_string(device_traffic_status_context, "client_identity_status",
                       "unavailable");
        }
        if (device_traffic_ipv6_status_context) {
            add_string(device_traffic_ipv6_status_context, "identity_source",
                       "odhcpd_ipv6leases");
            add_string(device_traffic_ipv6_status_context, "identity_status",
                       "unavailable");
            add_string(device_traffic_ipv6_status_context, "identity_reason",
                       "memory_unavailable");
            device_add_null(device_traffic_ipv6_status_context, "conntrack_source");
            add_string(device_traffic_ipv6_status_context, "conntrack_status",
                       "unavailable");
            add_string(device_traffic_ipv6_status_context, "conntrack_reason",
                       "memory_unavailable");
            add_int(device_traffic_ipv6_status_context, "lease_address_count", 0);
        }
        return out;
    }
    ipv6_identity_status =
        device_ipv6_identities_load(ipv6_identities, &ipv6_count);
    for (size_t i = 0; i < ipv6_count; i++)
        memcpy(ipv6_observations[i].ip, ipv6_identities[i],
               sizeof(ipv6_identities[i]));
    ip_map_valid = count <= MAX_DEVICE_TRAFFIC_ROWS &&
        device_client_ip_map_build(clients, count, &ip_map);
    conntrack_status = device_conntrack_read(
        clients, ip_map_valid ? &ip_map : NULL, observations, considered,
        ipv6_identities, ipv6_count, ipv6_observations, ipv6_count,
        conntrack_source, sizeof(conntrack_source), &parse_errors);
    device_arp_read(ip_map_valid ? &ip_map : NULL, observations, considered);
    if (conntrack_status == DEVICE_CONNTRACK_PARSE_FAILURE) {
        for (size_t i = 0; i < considered; i++) {
            observations[i].conntrack_seen = false;
            observations[i].tcp_connections = 0;
            observations[i].udp_connections = 0;
            observations[i].upload_bytes = 0;
            observations[i].download_bytes = 0;
            observations[i].bytes_valid = false;
        }
        for (size_t i = 0; i < ipv6_count; i++) {
            ipv6_observations[i].conntrack_seen = false;
            ipv6_observations[i].tcp_connections = 0;
            ipv6_observations[i].udp_connections = 0;
            ipv6_observations[i].upload_bytes = 0;
            ipv6_observations[i].download_bytes = 0;
            ipv6_observations[i].bytes_valid = false;
        }
    }
    bool conntrack_count_valid =
        conntrack_status == DEVICE_CONNTRACK_AVAILABLE ||
        conntrack_status == DEVICE_CONNTRACK_EMPTY;

    for (size_t i = 0; i < considered; i++) {
        json_object *client = json_object_array_get_idx(clients, i);
        json_object *row;
        const char *ip;
        const char *evidence;
        bool bytes_valid = conntrack_status == DEVICE_CONNTRACK_AVAILABLE &&
            observations[i].conntrack_seen && observations[i].bytes_valid &&
            observations[i].upload_bytes <= (uint64_t)INT64_MAX &&
            observations[i].download_bytes <= (uint64_t)INT64_MAX;
        if (!client) continue;
        if (!observations[i].conntrack_seen && !observations[i].neighbor_seen)
            continue;
        row = json_object_new_object();
        if (!row) break;
        ip = jstr(client, "ip");
        device_add_null(row, "name");
        add_string(row, "name_source", "lease_name_not_identity_verified");
        add_string(row, "ip", ip);
        if (observations[i].neighbor_seen &&
            observations[i].neighbor_mac[0] &&
            !observations[i].neighbor_mac_ambiguous) {
            add_string(row, "mac", observations[i].neighbor_mac);
            add_string(row, "mac_source", "arp_neighbor");
        } else {
            device_add_null(row, "mac");
            add_string(row, "mac_source",
                       observations[i].neighbor_mac_ambiguous ?
                       "ambiguous_arp_neighbor" : "unavailable");
        }
        add_string(row, "identity_status",
                   observations[i].neighbor_seen &&
                   !observations[i].neighbor_mac_ambiguous ?
                   "neighbor_mac_confirmed_name_unverified" :
                   "lease_identity_unverified");
        add_bool(row, "online", true);
        if (observations[i].conntrack_seen && observations[i].neighbor_seen) {
            evidence = "nf_conntrack+arp_complete_neighbor";
        } else if (observations[i].conntrack_seen) {
            evidence = "nf_conntrack";
        } else {
            evidence = "arp_complete_neighbor";
        }
        add_string(row, "evidence", evidence);
        add_string(row, "online_source", evidence);
        if (conntrack_count_valid) {
            add_string(row, "traffic_source", conntrack_source);
            device_add_u64(row, "upload_bytes", observations[i].upload_bytes,
                           bytes_valid);
            device_add_u64(row, "download_bytes", observations[i].download_bytes,
                           bytes_valid);
            if (conntrack_status == DEVICE_CONNTRACK_EMPTY) {
                add_int(row, "tcp_connections", 0);
                add_int(row, "udp_connections", 0);
            } else {
                add_int(row, "tcp_connections", observations[i].tcp_connections);
                add_int(row, "udp_connections", observations[i].udp_connections);
            }
            add_string(row, "bytes_scope",
                       "current conntrack entry counters; not daily totals");
            add_string(row, "bytes_reason",
                       !observations[i].conntrack_seen ? "no_matching_conntrack_entry" :
                       !observations[i].bytes_valid ? "one_or_more_matching_entries_lack_reliable_direction_or_bytes" :
                       !bytes_valid ? "counter_exceeds_json_int64_range" :
                       "current_flow_counters");
            add_string(row, "direction_basis",
                       !observations[i].conntrack_seen ? "not_applicable_no_matching_conntrack_entry" :
                       bytes_valid ? "client endpoint in conntrack original/reply tuple" :
                       "unavailable for one_or_more_matching_entries");
        } else {
            device_add_null(row, "traffic_source");
            device_add_null(row, "upload_bytes");
            device_add_null(row, "download_bytes");
            device_add_null(row, "tcp_connections");
            device_add_null(row, "udp_connections");
            add_string(row, "bytes_scope", "unavailable");
            add_string(row, "bytes_reason",
                       device_conntrack_status_reason(conntrack_status));
            add_string(row, "direction_basis", "unavailable");
        }
        /* bps is intentionally null: the CGI does not persist a prior sample.
         * Keep the explicit *_speed_bps names for the API contract and the
         * shorter aliases for consumers that use the existing rate renderer. */
        device_add_null(row, "upload_speed_bps");
        device_add_null(row, "download_speed_bps");
        device_add_null(row, "upload_bps");
        device_add_null(row, "download_bps");
        add_string(row, "speed_reason",
                   "requires two reliable samples; this GET does not persist counters");
        device_add_null(row, "daily_bytes");
        add_string(row, "daily_bytes_reason",
                   "no reliable daily counter source");
        device_add_null(row, "online_seconds");
        add_string(row, "online_seconds_reason",
                   "no reliable online start time source");
        json_object_array_add(out, row);
    }
    for (size_t i = 0; device_traffic_ipv6_context &&
         ipv6_identity_status == DEVICE_IPV6_IDENTITY_AVAILABLE &&
         conntrack_status == DEVICE_CONNTRACK_AVAILABLE &&
         i < ipv6_count; i++) {
        struct device_traffic_observation *observation = &ipv6_observations[i];
        json_object *row;
        bool bytes_valid = observation->conntrack_seen &&
            observation->bytes_valid &&
            observation->upload_bytes <= (uint64_t)INT64_MAX &&
            observation->download_bytes <= (uint64_t)INT64_MAX;
        if (!observation->conntrack_seen) continue;
        row = json_object_new_object();
        if (!row) break;
        device_add_null(row, "name");
        add_string(row, "name_source", "not_provided_by_ipv6_lease_contract");
        add_string(row, "ip", observation->ip);
        device_add_null(row, "mac");
        add_string(row, "mac_source", "not_provided_by_ipv6_lease_contract");
        add_string(row, "identity_source", "odhcpd_ipv6leases.ipv6-addr");
        add_bool(row, "online", true);
        add_string(row, "evidence", "odhcpd_ipv6leases+nf_conntrack");
        add_string(row, "online_source", "odhcpd_ipv6leases+nf_conntrack");
        add_string(row, "online_scope",
                   "current IPv6 conntrack entry intersected with exact odhcpd ipv6-addr lease evidence");
        add_string(row, "traffic_source", conntrack_source);
        device_add_u64(row, "upload_bytes", observation->upload_bytes, bytes_valid);
        device_add_u64(row, "download_bytes", observation->download_bytes, bytes_valid);
        add_int(row, "tcp_connections", observation->tcp_connections);
        add_int(row, "udp_connections", observation->udp_connections);
        add_string(row, "bytes_scope",
                   "current conntrack entry counters; not daily totals");
        add_string(row, "bytes_reason",
                   !observation->conntrack_seen ? "no_matching_conntrack_entry" :
                   !observation->bytes_valid ?
                   "one_or_more_matching_entries_lack_reliable_direction_or_bytes" :
                   !bytes_valid ? "counter_exceeds_json_int64_range" :
                   "current_flow_counters");
        add_string(row, "direction_basis",
                   bytes_valid ?
                   "address endpoint in conntrack original/reply tuple" :
                   "unavailable for one or more matching entries");
        device_add_null(row, "upload_speed_bps");
        device_add_null(row, "download_speed_bps");
        device_add_null(row, "upload_bps");
        device_add_null(row, "download_bps");
        add_string(row, "speed_reason",
                   "requires two reliable samples; this GET does not persist counters");
        device_add_null(row, "daily_bytes");
        add_string(row, "daily_bytes_reason", "no reliable daily counter source");
        device_add_null(row, "online_seconds");
        add_string(row, "online_seconds_reason",
                   "no reliable online start time source");
        json_object_array_add(device_traffic_ipv6_context, row);
    }
    if (device_traffic_status_context) {
        if (*conntrack_source)
            add_string(device_traffic_status_context, "source", conntrack_source);
        else
            device_add_null(device_traffic_status_context, "source");
        add_string(device_traffic_status_context, "status",
                   device_conntrack_status_name(conntrack_status));
        add_string(device_traffic_status_context, "reason",
                   device_conntrack_status_reason(conntrack_status));
        add_int(device_traffic_status_context, "parse_errors", parse_errors);
        add_string(device_traffic_status_context, "client_identity_status",
                   ip_map_valid ? "unique_ip_map" : "unavailable_ambiguous_or_over_limit");
    }
    if (device_traffic_ipv6_status_context) {
        add_string(device_traffic_ipv6_status_context, "identity_source",
                   "odhcpd_ipv6leases");
        add_string(device_traffic_ipv6_status_context, "identity_status",
                   device_ipv6_identity_status_name(ipv6_identity_status));
        add_string(device_traffic_ipv6_status_context, "identity_reason",
                   device_ipv6_identity_status_reason(ipv6_identity_status));
        if (*conntrack_source)
            add_string(device_traffic_ipv6_status_context, "conntrack_source",
                       conntrack_source);
        else
            device_add_null(device_traffic_ipv6_status_context,
                            "conntrack_source");
        add_string(device_traffic_ipv6_status_context, "conntrack_status",
                   device_conntrack_status_name(conntrack_status));
        add_string(device_traffic_ipv6_status_context, "conntrack_reason",
                   device_conntrack_status_reason(conntrack_status));
        add_int(device_traffic_ipv6_status_context, "lease_address_count",
                ipv6_identity_status == DEVICE_IPV6_IDENTITY_AVAILABLE ?
                (int64_t)ipv6_count : 0);
    }
    free(observations);
    free(ipv6_observations);
    return out;
}

json_object *status_get(struct api_error *e)
{
    json_object *sys = ubus_call("system", "info");
    json_object *board = ubus_call("system", "board");
    if (!sys || !board) {
        if (sys) json_object_put(sys);
        if (board) json_object_put(board);
        set_error(e, 503, "STATUS_UNAVAILABLE", "设备状态服务暂不可用，请检查 ubus/netifd。");
        return NULL;
    }
    json_object *out = json_object_new_object();
    add_string(out, "hostname", jstr(board, "hostname"));
    add_string(out, "model", jstr(board, "model"));
    add_string(out, "board", jstr(board, "board_name"));
    add_string(out, "firmware", jstr(jget(board, "release"), "description"));
    add_string(out, "kernel", jstr(board, "kernel"));
    add_int(out, "uptime", json_object_get_int64(jget(sys, "uptime")));
    add_int(out, "localtime", json_object_get_int64(jget(sys, "localtime")));
    json_object *loads = json_object_new_array(), *raw = jget(sys, "load");
    for (size_t i = 0; i < 3; i++) {
        double value = raw && json_object_is_type(raw, json_type_array) ?
            json_object_get_double(json_object_array_get_idx(raw, i)) / 65536.0 : 0;
        json_object_array_add(loads, json_object_new_double(value));
    }
    json_object_object_add(out, "load", loads);
    json_object *mem = json_object_new_object();
    add_int(mem, "total", json_object_get_int64(jget(jget(sys, "memory"), "total")));
    add_int(mem, "free", json_object_get_int64(jget(jget(sys, "memory"), "free")));
    char meminfo[8192];
    int64_t available = 0;
    if (read_text("/proc/meminfo", meminfo, sizeof(meminfo))) {
        const char *p = strstr(meminfo, "MemAvailable:");
        if (p) {
            char *end;
            long long kb;
            errno = 0;
            kb = strtoll(p + strlen("MemAvailable:"), &end, 10);
            if (!errno && kb >= 0 && kb <= INT64_MAX / 1024 &&
                !strncmp(end, " kB", 3)) available = kb * 1024;
        }
    }
    add_int(mem, "available", available);
    json_object_object_add(out, "memory", mem);
    json_object *client_rows = clients();
    json_object *wan_status = ubus_call("network.interface.wan", "status");
    json_object *wan2_status = wan2_protocol ? ubus_call("network.interface.wan2", "status") : NULL;
    json_object *wan6_status = wan6_config[0].state == WAN6_CONFIGURED ?
        ubus_call("network.interface.wan6", "status") : NULL;
    json_object *wan2v6_status = wan6_config[1].state == WAN6_CONFIGURED ?
        ubus_call("network.interface.wan2v6", "status") : NULL;
    json_object *wan = interface_summary(wan_status);
    json_object *wan2 = wan2_protocol ? wan2_info(wan2_status, wan2_protocol) : NULL;
    wan6_attribute(wan6_config, wan, wan2, wan_status, wan2_status, wan6_status, wan2v6_status);
    json_object_object_add(out, "wan", wan);
    if (wan2) json_object_object_add(out, "wan2", wan2);
    if (wan_status) json_object_put(wan_status);
    if (wan2_status) json_object_put(wan2_status);
    if (wan6_status) json_object_put(wan6_status);
    if (wan2v6_status) json_object_put(wan2v6_status);
    json_object *lan = ubus_call("network.interface.lan", "status");
    arp_verify_lans(lan);
    json_object_object_add(out, "lan", interface_summary(lan));
    if (lan) json_object_put(lan);
    if (!client_rows) client_rows = json_object_new_array();
    json_object_object_add(out, "clients", client_rows);
    device_traffic_identity_context = client_rows;
    json_object_object_add(out, "device_traffic", device_traffic());
    json_object_object_add(out, "device_traffic_ipv6", device_traffic_ipv6_take());
    json_object_object_add(out, "device_traffic_status",
                           device_traffic_status_take(
                               &device_traffic_status_context));
    json_object_object_add(out, "device_traffic_ipv6_status",
                           device_traffic_status_take(
                               &device_traffic_ipv6_status_context));
    device_traffic_identity_context = NULL;
    json_object_object_add(out, "interfaces", traffic());
    json_object *ct = json_object_new_object();
    add_int(ct, "count", sys_number("/proc/sys/net/netfilter/nf_conntrack_count"));
    add_int(ct, "max", sys_number("/proc/sys/net/netfilter/nf_conntrack_max"));
    json_object_object_add(out, "conntrack", ct);
    json_object_put(sys);
    json_object_put(board);
    return out;
}

json_object *logs_get(struct api_error *e)
{
    char *buffer = calloc(1, 32768);
    if (!buffer) { set_error(e, 503, "MEMORY", "内存不足。"); return NULL; }
    const char *args[] = { "/sbin/logread", "-l", "150", NULL };
    int result = run_command(args, buffer, 32768, 3);
    if (result && result != -2) {
        free(buffer);
        set_error(e, 503, "LOG_UNAVAILABLE", "无法读取系统日志。");
        return NULL;
    }
    if (result == -2) {
        char *last = strrchr(buffer, '\n');
        if (last) last[1] = 0;
        else buffer[0] = 0;
    }
    json_object *out = json_object_new_object(), *lines = json_object_new_array();
    char *save = NULL;
    unsigned count = 0;
    for (char *line = strtok_r(buffer, "\n", &save); line && count < 150; line = strtok_r(NULL, "\n", &save)) {
        if (strlen(line) > 2048) line[2048] = 0;
        json_object_array_add(lines, json_object_new_string(line));
        count++;
    }
    json_object_object_add(out, "lines", lines);
    add_bool(out, "truncated", result == -2);
    free(buffer);
    return out;
}

json_object *clone_mac_get(const char *remote, struct api_error *e)
{
    char arp[8192], line[256], found[18] = "";
    const char *cursor;
    struct client_config *config = v_ipv4(remote) ? client_config_load() : NULL;
    if (!config) {
        set_error(e, 409, "mac_clone_unavailable", "无法核实当前管理客户端的 IPv4 局域网接口。");
        return NULL;
    }
    uci_free_context(config->ctx);
    free(config);
    json_object *lan = ubus_call("network.interface.lan", "status");
    arp_verify_lans(lan);
    if (lan) json_object_put(lan);
    if (!read_text("/proc/net/arp", arp, sizeof(arp))) {
        set_error(e, 409, "mac_clone_unavailable",
                  "当前管理连接没有可读取的 IPv4 邻居记录。");
        return NULL;
    }
    cursor = strchr(arp, '\n');
    if (!cursor) {
        set_error(e, 503, "mac_clone_unavailable", "无法读取局域网邻居表。");
        return NULL;
    }
    cursor++;
    while (*cursor) {
        size_t n = 0;
        char address[INET_ADDRSTRLEN], hardware_type[16], flags_text[16];
        char mac[18], mask[16], device[32], *end;
        unsigned long flags;
        while (cursor[n] && cursor[n] != '\n' && n < sizeof(line) - 1) n++;
        if (n == sizeof(line) - 1 && cursor[n] && cursor[n] != '\n') {
            set_error(e, 503, "mac_clone_unavailable", "邻居表包含超长记录。");
            return NULL;
        }
        memcpy(line, cursor, n);
        line[n] = 0;
        cursor += n + (cursor[n] == '\n');
        if (sscanf(line, "%15s %15s %15s %17s %15s %31s",
                   address, hardware_type, flags_text, mac, mask, device) != 6 ||
            strcmp(address, remote) || !arp_lan_host(address, device)) continue;
        errno = 0;
        flags = strtoul(flags_text, &end, 16);
        if (errno || end == flags_text || *end || (flags & 0x2) == 0 || !v_mac(mac))
            continue;
        if (*found && strcasecmp(found, mac)) {
            set_error(e, 409, "mac_clone_ambiguous",
                      "当前 IPv4 地址对应多个邻居 MAC，请手动填写。");
            return NULL;
        }
        snprintf(found, sizeof(found), "%s", mac);
    }
    if (!*found) {
        set_error(e, 409, "mac_clone_unavailable",
                  "当前管理客户端尚无完整的 IPv4 邻居 MAC 记录。");
        return NULL;
    }
    for (size_t i = 0; found[i]; i++)
        found[i] = (char)toupper((unsigned char)found[i]);
    json_object *out = json_object_new_object();
    if (!out) {
        set_error(e, 500, "out_of_memory", "无法创建 MAC 克隆响应。");
        return NULL;
    }
    add_string(out, "mac", found);
    return out;
}

static bool hex_byte(const char *s, unsigned char *out)
{
    unsigned value = 0;
    for (unsigned i = 0; i < 2; i++) {
        unsigned char c = (unsigned char)s[i];
        unsigned digit;
        if (c >= '0' && c <= '9') digit = c - '0';
        else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
        else return false;
        value = value * 16 + digit;
    }
    *out = (unsigned char)value;
    return true;
}

json_object *route_table_get(struct api_error *e)
{
    enum { MAX_ROUTE_TEXT = 65536, MAX_ROUTE_ROWS = 256 };
    char *v4 = calloc(1, MAX_ROUTE_TEXT), *v6 = calloc(1, MAX_ROUTE_TEXT);
    json_object *root = NULL, *ipv4 = NULL, *ipv6 = NULL;
    unsigned count4 = 0, count6 = 0;
    if (!v4 || !v6) goto memory;
    if (!read_text("/proc/net/route", v4, MAX_ROUTE_TEXT) ||
        !read_text("/proc/net/ipv6_route", v6, MAX_ROUTE_TEXT)) {
        set_error(e, 503, "route_table_unavailable", "无法读取内核 IPv4/IPv6 路由表。");
        goto done;
    }
    root = json_object_new_object();
    ipv4 = json_object_new_array();
    ipv6 = json_object_new_array();
    if (!root || !ipv4 || !ipv6) goto memory;
    for (char *save = NULL, *line = strtok_r(v4, "\n", &save);
         line; line = strtok_r(NULL, "\n", &save)) {
        char iface[32], dst[9], gateway[9], flags[9], mask[9];
        unsigned ref, use, metric, mtu, window, irtt;
        unsigned long destination, next_hop, netmask;
        unsigned char bytes[4];
        char target_text[INET_ADDRSTRLEN], mask_text[INET_ADDRSTRLEN], gateway_text[INET_ADDRSTRLEN];
        json_object *item;
        if (sscanf(line, "%31s %8s %8s %8s %u %u %u %8s %u %u %u",
                   iface, dst, gateway, flags, &ref, &use, &metric, mask, &mtu, &window, &irtt) != 11 ||
            sscanf(dst, "%lx", &destination) != 1 ||
            sscanf(gateway, "%lx", &next_hop) != 1 ||
            sscanf(mask, "%lx", &netmask) != 1 || count4 >= MAX_ROUTE_ROWS) continue;
        (void)ref; (void)use; (void)mtu; (void)window; (void)irtt;
        if (strlen(dst) != 8 || strlen(gateway) != 8 || strlen(mask) != 8) continue;
        bytes[0] = destination & 0xff; bytes[1] = (destination >> 8) & 0xff;
        bytes[2] = (destination >> 16) & 0xff; bytes[3] = (destination >> 24) & 0xff;
        if (!inet_ntop(AF_INET, bytes, target_text, sizeof(target_text))) continue;
        bytes[0] = netmask & 0xff; bytes[1] = (netmask >> 8) & 0xff;
        bytes[2] = (netmask >> 16) & 0xff; bytes[3] = (netmask >> 24) & 0xff;
        if (!inet_ntop(AF_INET, bytes, mask_text, sizeof(mask_text))) continue;
        bytes[0] = next_hop & 0xff; bytes[1] = (next_hop >> 8) & 0xff;
        bytes[2] = (next_hop >> 16) & 0xff; bytes[3] = (next_hop >> 24) & 0xff;
        if (!inet_ntop(AF_INET, bytes, gateway_text, sizeof(gateway_text))) continue;
        item = json_object_new_object();
        add_string(item, "protocol", "kernel");
        add_string(item, "target", target_text);
        add_string(item, "mask", mask_text);
        add_string(item, "distance", "—");
        add_int(item, "metric", metric);
        add_string(item, "gateway", gateway_text);
        add_string(item, "interface", iface);
        json_object_array_add(ipv4, item);
        count4++;
    }
    for (char *save = NULL, *line = strtok_r(v6, "\n", &save);
         line; line = strtok_r(NULL, "\n", &save)) {
        char dst[33], prefix[3], source[33], source_prefix[3], next_hop[33], metric[9], ref[9], use[9], flags[9], iface[32];
        unsigned char bytes[16];
        char target_text[INET6_ADDRSTRLEN], gateway_text[INET6_ADDRSTRLEN];
        unsigned long metric_value;
        unsigned prefix_value;
        char prefix_text[4];
        json_object *item;
        if (sscanf(line, "%32s %2s %32s %2s %32s %8s %8s %8s %8s %31s",
                   dst, prefix, source, source_prefix, next_hop, metric, ref, use, flags, iface) != 10 ||
            strlen(dst) != 32 || strlen(next_hop) != 32 || count6 >= MAX_ROUTE_ROWS) continue;
        (void)source; (void)source_prefix; (void)ref; (void)use; (void)flags;
        if (sscanf(metric, "%lx", &metric_value) != 1 ||
            sscanf(prefix, "%x", &prefix_value) != 1 || prefix_value > 128) continue;
        bool valid = true;
        for (size_t i = 0; i < 16; i++) if (!hex_byte(dst + i * 2, &bytes[i])) valid = false;
        if (!valid || !inet_ntop(AF_INET6, bytes, target_text, sizeof(target_text))) continue;
        valid = true;
        for (size_t i = 0; i < 16; i++) if (!hex_byte(next_hop + i * 2, &bytes[i])) valid = false;
        if (!valid || !inet_ntop(AF_INET6, bytes, gateway_text, sizeof(gateway_text))) continue;
        item = json_object_new_object();
        add_string(item, "protocol", "kernel");
        add_string(item, "target", target_text);
        snprintf(prefix_text, sizeof(prefix_text), "%u", prefix_value);
        add_string(item, "mask", prefix_text);
        add_string(item, "distance", "—");
        add_int(item, "metric", metric_value);
        add_string(item, "gateway", gateway_text);
        add_string(item, "interface", iface);
        json_object_array_add(ipv6, item);
        count6++;
    }
    json_object_object_add(root, "ipv4", ipv4);
    json_object_object_add(root, "ipv6", ipv6);
    ipv4 = ipv6 = NULL;
    goto done;
memory:
    if (e && !e->status) set_error(e, 503, "memory", "内存不足，无法读取路由表。");
done:
    if (ipv4) json_object_put(ipv4);
    if (ipv6) json_object_put(ipv6);
    free(v4); free(v6);
    if (e && e->status && root) { json_object_put(root); root = NULL; }
    return root;
}
