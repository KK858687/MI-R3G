/* SPDX-License-Identifier: GPL-2.0-only */
/* Included by config.c. All profile reads and changes hold global_lock. */
#define VPN_INIT "/etc/init.d/r3g-vpn"
#define VPN_CANDIDATE R3G_RUNTIME "/vpn.candidate.json"
#define VPN_USER_CHARS "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"

enum vpn_role { VPN_SERVER, VPN_CLIENT };
static const char *const vpn_roles[] = {"server", "client"};

/* Skip the first key for files: the role is fixed by the filename. */
static const char *const vpn_frp_server[] = {"role", "enabled", "secret", "allow_wan", "inlet", "port", "remote_port", NULL};
static const char *const vpn_frp_client[] = {"role", "enabled", "secret", "host", "port", "local_ip", "local_port", "remote_port", NULL};
static const char *const vpn_ppp_server[] = {"role", "enabled", "secret", "allow_wan", "inlet", "username", "local_ip", "peer_ip", NULL};
static const char *const vpn_ppp_client[] = {"role", "enabled", "secret", "host", "username", NULL};
static const char *const vpn_ike_server[] = {"role", "enabled", "secret", "allow_wan", "local_id", "remote_id", "local_subnet", "remote_subnet", NULL};
static const char *const vpn_ike_client[] = {"role", "enabled", "secret", "host", "local_id", "remote_id", "local_subnet", "remote_subnet", NULL};
static const char *const vpn_ipsec_server[] = {"role", "enabled", "secret", "allow_wan", "local_id", "remote_id", "local_subnet", "peer_ip", NULL};
static const char *const vpn_ipsec_client[] = {"role", "enabled", "secret", "host", "local_id", "remote_id", "remote_subnet", NULL};
static const char *const vpn_wg_server[] = {"role", "enabled", "secret", "allow_wan", "inlet", "port", "local_ip", "peer_ip", "peer_key", NULL};
static const char *const vpn_wg_client[] = {"role", "enabled", "secret", "host", "port", "local_ip", "peer_ip", "peer_key", "outlet", NULL};

struct vpn_protocol {
    const char *action, *name, *helper, *file[2], *instance[2];
    const char *const *keys[2];
};

#define VPN_PROTOCOL(name, fields) {"vpn." name, name, "/usr/libexec/r3g-vpn/" name, \
    {"/etc/r3g-ui/vpn-" name "-server.json", "/etc/r3g-ui/vpn-" name "-client.json"}, \
    {name "-server", name "-client"}, {fields##_server, fields##_client}}
static const struct vpn_protocol vpn_protocols[] = {
    VPN_PROTOCOL("frp", vpn_frp), VPN_PROTOCOL("pptp", vpn_ppp),
    VPN_PROTOCOL("l2tp", vpn_ppp), VPN_PROTOCOL("ikev2", vpn_ike),
    VPN_PROTOCOL("ipsec", vpn_ipsec), VPN_PROTOCOL("wireguard", vpn_wg)
};
#undef VPN_PROTOCOL

static const struct vpn_protocol *vpn_protocol_for(const char *action, struct api_error *e)
{
    /* Temporary build trial: preserve WG material, but reject reads and writes
     * before profile access, service queries, staging or configuration changes. */
    if (action && !strcmp(action, "vpn.wireguard")) {
        fail(e, 501, "UNSUPPORTED", "WireGuard is temporarily unavailable in this build.");
        return NULL;
    }
    for (size_t i = 0; i < sizeof(vpn_protocols) / sizeof(vpn_protocols[0]); i++)
        if (action && !strcmp(action, vpn_protocols[i].action)) return &vpn_protocols[i];
    fail(e, 404, "unknown_config", "Unknown VPN protocol.");
    return NULL;
}

static bool vpn_selectable_inlet(const struct vpn_protocol *p)
{
    const char *const *keys = p->keys[VPN_SERVER];
    for (size_t i = 0; keys[i]; i++) if (!strcmp(keys[i], "inlet")) return true;
    return false;
}

/* Read committed UCI only. A missing or malformed WAN2 does not prevent
 * viewing a saved profile, stopping it or changing its inlet back to WAN. */
static bool vpn_wan2_available(void)
{
    struct uci_context *ctx = uci_alloc_context();
    struct api_error error = {0};
    bool disabled;
    if (!ctx) return false;
    struct uci_package *network = load_package(ctx, "network", &error);
    struct uci_section *wan2 = named_section(ctx, network, "wan2", "interface");
    bool available = wan2 && !strcmp(option(ctx, wan2, "r3g_wan2", ""), "1") &&
                     nat_bool_option(ctx, wan2, "disabled", false, &disabled) && !disabled;
    uci_free_context(ctx);
    return available;
}

static bool vpn_fqdn(const char *name)
{
    const char *last = strrchr(name, '.');
    return last && dns_rule_domain(name) && strspn(last + 1, "0123456789") < strlen(last + 1);
}

static bool vpn_private(uint32_t ip)
{
    /* RFC 1918: 10/8, 172.16/12 and 192.168/16, in host byte order. */
    return (ip >> 24) == 10 || (ip >> 20) == 0xac1 || (ip >> 16) == 0xc0a8;
}

/* 32 bytes in standard Base64: two unused bits before the single '=' must
 * be zero. The all-zero key clears a WireGuard key instead of setting one. */
static bool vpn_wg_key(const char *key)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    return strlen(key) == 44 && key[43] == '=' && strspn(key, alphabet) == 43 &&
           strchr("AEIMQUYcgkosw048", key[42]) && strspn(key, "A") != 43;
}

static bool vpn_subnet(const char *text, struct nat_policy_interval *range)
{
    char canonical[19];
    if (!strchr(text, '/') || !nat_policy_parse_cidr(text, canonical, range) ||
        !vpn_private(range->first) || !vpn_private(range->last)) return false;
    /* The shared parser drops /32 and masks host bits. Require a network address. */
    if (range->first == range->last)
        return !strncmp(text, canonical, strlen(canonical)) && !strcmp(text + strlen(canonical), "/32");
    return !strcmp(text, canonical);
}

/* Check the destination against netifd when enabling. A LAN change must not
 * prevent reading or stopping a previously configured tunnel. */
static bool vpn_lan_host(const char *ip)
{
    static const char *const names[] = {"network.interface.lan", "network.interface.r3g_lan2"};
    uint32_t dest = ipv4_number(ip);
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        json_object *status = ubus_call(names[i], "status"), *addresses = jget(status, "ipv4-address");
        bool match = false;
        if (jbool(status, "up", false) && json_object_is_type(addresses, json_type_array)) {
            for (size_t j = 0; j < json_object_array_length(addresses); j++) {
                json_object *entry = json_object_array_get_idx(addresses, j), *mask = jget(entry, "mask");
                const char *router = jstr(entry, "address");
                int64_t prefix = json_object_get_int64(mask);
                if (!json_object_is_type(mask, json_type_int) || prefix < 1 || prefix > 30 || !v_ipv4(router)) continue;
                uint32_t hosts = UINT32_MAX >> prefix, local = ipv4_number(router);
                if (dest == local) {
                    json_object_put(status);
                    return false;
                }
                if (((dest ^ local) & ~hosts) == 0 && (dest & hosts) && (dest & hosts) != hosts)
                    match = true;
            }
        }
        json_object_put(status);
        if (match) return true;
    }
    return false;
}

static bool vpn_validate(const struct vpn_protocol *p, enum vpn_role role, json_object *profile,
                         struct api_error *e)
{
    const char *const *keys = p->keys[role];
    const char *secret;
    bool wireguard = !strcmp(p->name, "wireguard");
    if (!object_keys(profile, keys + 1, e)) return false;
    if (!json_object_is_type(jget(profile, "enabled"), json_type_boolean))
        return invalid(e, "A boolean enabled field is required.");
    if (!string_value(jget(profile, "secret"), &secret, e)) return false;
    if (!wireguard && (strlen(secret) < 16 || strlen(secret) > 96 || secret[strspn(secret, VPN_USER_CHARS ".~")]))
        return invalid(e, "The VPN secret must contain 16 to 96 letters, digits or ._~- characters.");
    for (size_t i = 3; keys[i]; i++) {
        const char *key = keys[i], *value;
        if (!strcmp(key, "allow_wan")) {
            bool allow;
            if (!bool_field(profile, key, false, &allow, e)) return false;
        } else if (!strcmp(key, "inlet")) {
            if (!has_key(profile, key)) continue;
            if (!string_value(jget(profile, key), &value, e)) return false;
            if (strcmp(value, "wan") && strcmp(value, "wan2"))
                return invalid(e, "Choose WAN or WAN2 for inbound VPN access.");
        } else if (!strcmp(key, "outlet")) {
            if (!has_key(profile, key)) continue;
            if (!string_value(jget(profile, key), &value, e)) return false;
            if (strcmp(value, "auto") && strcmp(value, "wan") && strcmp(value, "wan2"))
                return invalid(e, "Choose automatic routing, WAN1 or WAN2 for WireGuard.");
        } else if (!strcmp(key, "port") || !strcmp(key, "remote_port") || !strcmp(key, "local_port")) {
            int64_t port;
            if (!int_field(profile, key, 0, &port, e)) return false;
            if (port < (!strcmp(key, "local_port") ? 1 : 1024) || port > 65535)
                return invalid(e, "Invalid port number.");
        } else if (!string_value(jget(profile, key), &value, e)) return false;
    }
    if (role == VPN_CLIENT && !ipv4_unicast(jstr(profile, "host")) && !vpn_fqdn(jstr(profile, "host")))
        return invalid(e, "Use a fully qualified hostname or IPv4 address for the server.");
    if (!strcmp(p->name, "frp")) {
        if (json_object_get_int64(jget(profile, "port")) == json_object_get_int64(jget(profile, "remote_port")))
            return invalid(e, "FRP control and remote ports must differ.");
        if (role == VPN_CLIENT && !vpn_private(ipv4_number(jstr(profile, "local_ip"))))
            return invalid(e, "Enter a private IPv4 LAN destination.");
    } else if (!strcmp(p->name, "ikev2") || !strcmp(p->name, "ipsec")) {
        struct nat_policy_interval local, remote;
        if (!vpn_fqdn(jstr(profile, "local_id")) || !vpn_fqdn(jstr(profile, "remote_id")))
            return invalid(e, "Use fully qualified domain names for both IKEv2 identities.");
        if (!strcmp(p->name, "ipsec")) {
            if (role == VPN_SERVER) {
                uint32_t peer = ipv4_number(jstr(profile, "peer_ip"));
                if (!vpn_subnet(jstr(profile, "local_subnet"), &local) || !vpn_private(peer) ||
                    (peer >= local.first && peer <= local.last))
                    return invalid(e, "Use a private local network and a private virtual IP outside it.");
            } else if (!vpn_subnet(jstr(profile, "remote_subnet"), &remote)) {
                return invalid(e, "Use a private remote IPv4 network in CIDR notation.");
            }
        } else if (!vpn_subnet(jstr(profile, "local_subnet"), &local) || !vpn_subnet(jstr(profile, "remote_subnet"), &remote) ||
                   (local.first <= remote.last && remote.first <= local.last))
            return invalid(e, "Use non-overlapping private IPv4 networks in CIDR notation.");
    } else {
        if (wireguard) {
            const char *peer_key = jstr(profile, "peer_key");
            if (!vpn_wg_key(secret) || !vpn_wg_key(peer_key) || secure_equal(secret, peer_key))
                return invalid(e, "Enter a WireGuard private key and a distinct peer public key in canonical Base64.");
        } else {
            const char *user = jstr(profile, "username");
            if (!*user || strlen(user) > 32 || user[strspn(user, VPN_USER_CHARS)])
                return invalid(e, "Use 1 to 32 letters, digits, underscores or hyphens for the VPN username.");
        }
        if (wireguard || role == VPN_SERVER) {
            uint32_t local = ipv4_number(jstr(profile, "local_ip")), peer = ipv4_number(jstr(profile, "peer_ip"));
            if (!vpn_private(local) || !vpn_private(peer) || local == peer)
                return invalid(e, "Use distinct private IPv4 addresses for the VPN endpoints.");
        }
    }
    return true;
}

/* A missing profile is normal. Reject unsafe or malformed stored files before
 * reusing any value, including a secret omitted from the submitted form. */
static bool vpn_read(const struct vpn_protocol *p, enum vpn_role role, char *raw,
                     json_object **profile, struct api_error *e)
{
    struct stat st;
    struct api_error validation = {0};
    const char *path = p->file[role];
    *profile = NULL;
    if (lstat(path, &st) != 0) {
        if (errno == ENOENT) return true;
    } else if (S_ISREG(st.st_mode) && st.st_uid == geteuid() && st.st_nlink == 1 &&
               (st.st_mode & 07777) == 0600 && safe_fixed_directory("/etc/r3g-ui") &&
               read_text(path, raw, R3G_MAX_BODY + 1)) {
        *profile = parse_json_request(raw, strlen(raw));
        if (*profile && vpn_validate(p, role, *profile, &validation)) return true;
        json_object_put(*profile);
        *profile = NULL;
    }
    return fail(e, 500, "vpn_invalid_file", "The stored VPN profile is unsafe, unreadable or invalid.");
}

/* Called under global_lock before removing WAN2. Stopped profiles and those
 * with WAN access turned off still own their inlet. Fail closed on read errors. */
static bool vpn_uses_wan2(void)
{
    char raw[R3G_MAX_BODY + 1];
    struct api_error error = {0};
    for (size_t i = 0; i < sizeof(vpn_protocols) / sizeof(vpn_protocols[0]); i++) {
        const struct vpn_protocol *p = &vpn_protocols[i];
        json_object *profile;
        if (!vpn_selectable_inlet(p)) continue;
        if (!vpn_read(p, VPN_SERVER, raw, &profile, &error)) return true;
        bool used = !strcmp(jstr(profile, "inlet"), "wan2");
        json_object_put(profile);
        if (used) return true;
        if (!strcmp(p->name, "wireguard")) {
            if (!vpn_read(p, VPN_CLIENT, raw, &profile, &error)) return true;
            used = !strcmp(jstr(profile, "outlet"), "wan2");
            json_object_put(profile);
            if (used) return true;
        }
    }
    return false;
}

/* Helpers bind router-wide sockets. The inlet and allow_wan instead control
 * which new inbound connections fw4 permits, so only DNAT checks use them. */
struct vpn_listener {
    const char *protocol, *inlet;
    int port[2];
    bool exposed;
};

static bool vpn_ike(const struct vpn_protocol *p)
{
    return !strcmp(p->name, "ikev2") || !strcmp(p->name, "ipsec");
}

static const char *vpn_transport(const struct vpn_protocol *p)
{
    return !strcmp(p->name, "frp") || !strcmp(p->name, "pptp") ? "tcp" : "udp";
}

static bool vpn_listener_for(const struct vpn_protocol *p, enum vpn_role role,
                             json_object *profile, struct vpn_listener *listener)
{
    if (!jbool(profile, "enabled", false) || (role == VPN_CLIENT && !vpn_ike(p))) return false;
    *listener = (struct vpn_listener){
        .protocol = vpn_transport(p), .inlet = !strcmp(jstr(profile, "inlet"), "wan2") ? "wan2" : "wan",
        .exposed = role == VPN_SERVER && jbool(profile, "allow_wan", false)
    };
    if (!strcmp(p->name, "frp")) {
        listener->port[0] = json_object_get_int(jget(profile, "port"));
        listener->port[1] = json_object_get_int(jget(profile, "remote_port"));
    } else if (!strcmp(p->name, "pptp")) {
        listener->port[0] = 1723;
    } else if (!strcmp(p->name, "l2tp")) {
        listener->port[0] = 1701;
    } else if (!strcmp(p->name, "wireguard")) {
        listener->port[0] = json_object_get_int(jget(profile, "port"));
    } else if (vpn_ike(p)) {
        /* Both server and client helpers require both charon sockets. */
        listener->port[0] = 500;
        listener->port[1] = 4500;
    } else return false;
    return true;
}

static bool vpn_listener_overlaps(const struct vpn_listener *listener, const char *protocol,
                                  uint64_t low, uint64_t high)
{
    if (!nat_protocol_overlaps(listener->protocol, protocol)) return false;
    for (size_t i = 0; i < 2; i++) {
        unsigned port = (unsigned)listener->port[i];
        if (port && low <= port && port <= high) return true;
    }
    return false;
}

static bool vpn_nat_conflict(struct api_error *e)
{
    return fail(e, 409, "vpn_nat_port_conflict", "A port mapping and a VPN server use the same inbound WAN port and protocol.");
}

static bool vpn_dmz_conflict(struct api_error *e)
{
    return fail(e, 409, "vpn_dmz_conflict", "DMZ and inbound VPN access conflict on the same WAN. Disable one or choose a different WAN for the VPN.");
}

static bool vpn_dnat_conflict(struct api_error *e)
{
    return fail(e, 409, "vpn_dnat_conflict", "Custom destination NAT can redirect VPN traffic before it reaches this router. Disable it or use a different inlet.");
}

/* Rule addresses may cover a future WAN address, and time groups may open
 * later. With no L4 selector on custom DNAT, reserve the whole chosen inlet. */
static bool vpn_dnat_on(json_object *rule, const char *inlet)
{
    return jbool(rule, "enabled", false) && !strcmp(jstr(rule, "action"), "dnat") &&
           !strcmp(jstr(rule, "ingress"), inlet);
}

static bool vpn_dnat_unchanged(json_object *rule, json_object *next, json_object *previous)
{
    if (!previous) return false;
    json_object *rules = jget(previous, "rules");
    int i = nat_policy_name_index(rules, jstr(rule, "name"));
    if (i < 0 || !json_object_equal(rule, json_object_array_get_idx(rules, (size_t)i))) return false;
    static const char *const fields[] = {"source_group", "destination_group"};
    for (size_t j = 0; j < sizeof(fields) / sizeof(fields[0]); j++) {
        const char *name = jstr(rule, fields[j]);
        if (!*name) continue;
        json_object *old_groups = jget(previous, "groups"), *new_groups = jget(next, "groups");
        int a = nat_policy_name_index(old_groups, name), b = nat_policy_name_index(new_groups, name);
        if (a < 0 || b < 0 || !json_object_equal(json_object_array_get_idx(old_groups, (size_t)a),
                                               json_object_array_get_idx(new_groups, (size_t)b))) return false;
    }
    return true;
}

static bool vpn_check_inlet(bool primary, bool secondary, bool dmz, struct api_error *e)
{
    char raw[R3G_MAX_BODY + 1];
    if (!primary && !secondary) return true;
    for (size_t i = 0; i < sizeof(vpn_protocols) / sizeof(vpn_protocols[0]); i++) {
        const struct vpn_protocol *p = &vpn_protocols[i];
        struct vpn_listener listener;
        json_object *profile;
        if (!primary && !vpn_selectable_inlet(p)) continue;
        if (!vpn_read(p, VPN_SERVER, raw, &profile, e)) return false;
        bool active = vpn_listener_for(p, VPN_SERVER, profile, &listener);
        json_object_put(profile);
        if (active && listener.exposed && (!strcmp(listener.inlet, "wan2") ? secondary : primary))
            return dmz ? vpn_dmz_conflict(e) : vpn_dnat_conflict(e);
    }
    return true;
}

static bool vpn_check_dmz(bool secondary, struct api_error *e)
{
    return vpn_check_inlet(!secondary, secondary, true, e);
}

static bool vpn_check_dnat_policies(json_object *next, json_object *previous, struct api_error *e)
{
    json_object *rules = jget(next, "rules");
    bool primary = false, secondary = false;
    for (size_t i = 0; i < json_object_array_length(rules); i++) {
        json_object *rule = json_object_array_get_idx(rules, i);
        if (vpn_dnat_on(rule, "wan") && !vpn_dnat_unchanged(rule, next, previous)) primary = true;
        else if (vpn_dnat_on(rule, "wan2") && !vpn_dnat_unchanged(rule, next, previous)) secondary = true;
    }
    return vpn_check_inlet(primary, secondary, false, e);
}

static bool vpn_check_saved_dnat(const struct vpn_listener *listener, struct api_error *e)
{
    json_object *config = read_nat_policies(e);
    if (!config) return false;
    json_object *rules = jget(config, "rules");
    bool ok = true;
    for (size_t i = 0; i < json_object_array_length(rules); i++) {
        if (vpn_dnat_on(json_object_array_get_idx(rules, i), listener->inlet)) {
            ok = vpn_dnat_conflict(e);
            break;
        }
    }
    json_object_put(config);
    return ok;
}

static bool vpn_upnp_compatible(const struct vpn_listener *listener, json_object *settings,
                                struct uci_context *saved_ctx, struct api_error *e)
{
    if (!jbool(settings, "enabled", false)) return true;
    if (vpn_listener_overlaps(listener, "tcp", UPNP_HTTP_PORT, UPNP_HTTP_PORT))
        return fail(e, 409, "vpn_upnp_listener_conflict", "UPnP listens on local TCP port 5000. Change the FRP control or proxy port, or disable UPnP.");
    if (!listener->exposed || strcmp(listener->inlet, "wan")) return true;
    for (size_t i = 0; i < 2; i++) {
        unsigned port = (unsigned)listener->port[i];
        if (port && (!upnp_port_excluded(settings, port) ||
                     (saved_ctx && !upnp_native_ports_excluded(saved_ctx, port, port)))) {
            char message[128];
            snprintf(message, sizeof(message), "Save UPnP settings with external port %u excluded before opening this VPN on WAN.", port);
            return fail(e, 409, "vpn_upnp_mapping_conflict", message);
        }
    }
    return true;
}

static bool vpn_check_upnp_settings(json_object *settings, struct api_error *e)
{
    char raw[R3G_MAX_BODY + 1];
    for (size_t i = 0; i < sizeof(vpn_protocols) / sizeof(vpn_protocols[0]); i++) {
        const struct vpn_protocol *p = &vpn_protocols[i];
        struct vpn_listener listener;
        json_object *profile;
        if (!vpn_read(p, VPN_SERVER, raw, &profile, e)) return false;
        bool active = vpn_listener_for(p, VPN_SERVER, profile, &listener);
        json_object_put(profile);
        if (active && !vpn_upnp_compatible(&listener, settings, NULL, e)) return false;
    }
    return true;
}

static bool vpn_check_saved_upnp(const struct vpn_listener *listener, struct api_error *e)
{
    if ((!vpn_listener_overlaps(listener, "tcp", UPNP_HTTP_PORT, UPNP_HTTP_PORT) &&
         (!listener->exposed || strcmp(listener->inlet, "wan"))) || !upnp_installed()) return true;
    struct uci_context *ctx = uci_alloc_context();
    if (!ctx) return fail(e, 500, "out_of_memory", "Cannot allocate configuration context.");
    json_object *settings = upnp_read_settings(ctx, e);
    bool ok = settings && vpn_upnp_compatible(listener, settings, ctx, e);
    json_object_put(settings);
    uci_free_context(ctx);
    return ok;
}

/* Check the submitted inventory, never the redirects being removed. Read each
 * saved server once under global_lock, before any UCI mutation. */
static bool vpn_check_nat_rules(const struct nat_rule_spec *specs, size_t count, struct api_error *e)
{
    char raw[R3G_MAX_BODY + 1];
    for (size_t i = 0; i < sizeof(vpn_protocols) / sizeof(vpn_protocols[0]); i++) {
        const struct vpn_protocol *p = &vpn_protocols[i];
        struct vpn_listener listener;
        json_object *profile;
        size_t first;
        for (first = 0; first < count; first++) {
            if (specs[first].changed && nat_protocol_overlaps(specs[first].protocol, vpn_transport(p)) &&
                (!vpn_ike(p) || !strcmp(specs[first].inlet, "wan"))) break;
        }
        if (first == count) continue;
        if (!vpn_read(p, VPN_SERVER, raw, &profile, e)) return false;
        bool active = vpn_listener_for(p, VPN_SERVER, profile, &listener);
        json_object_put(profile);
        if (!active || !listener.exposed) continue;
        for (size_t j = first; j < count; j++) {
            const struct nat_rule_spec *s = &specs[j];
            if (s->changed && !strcmp(s->inlet, listener.inlet) &&
                vpn_listener_overlaps(&listener, s->protocol, s->low, s->high))
                return vpn_nat_conflict(e);
        }
    }
    return true;
}

/* Inspect the committed redirects without depending on live WAN status or
 * the NAT page's prerequisites. DMZ is a per-inlet catch-all. */
static bool vpn_check_redirects(const struct vpn_listener *listener, struct api_error *e)
{
    struct uci_context *ctx = uci_alloc_context();
    struct uci_element *el;
    if (!ctx) return fail(e, 500, "out_of_memory", "Cannot allocate configuration context.");
    struct uci_package *firewall = load_package(ctx, "firewall", e);
    bool ok = firewall != NULL;
    if (firewall) uci_foreach_element(&firewall->sections, el) {
        struct uci_section *section = uci_to_section(el);
        const char *inlet;
        char protocol[8];
        uint64_t low, high;
        bool enabled;
        bool dmz = nat_managed_dmz(ctx, section);
        if (!dmz && !nat_managed_rule(ctx, section)) continue;
        if (!nat_bool_option(ctx, section, "enabled", true, &enabled)) goto invalid_mapping;
        if (!enabled) continue;
        if (!nat_optional_string(ctx, section, "r3g_inlet", "wan", &inlet) ||
            !nat_inlet_valid(inlet, true)) goto invalid_mapping;
        if (strcmp(inlet, listener->inlet)) continue;
        if (dmz) { ok = vpn_dmz_conflict(e); break; }
        if (!nat_protocol_option(ctx, section, protocol)) goto invalid_mapping;
        if (!nat_protocol_overlaps(listener->protocol, protocol)) continue;
        if (!nat_port_range(option(ctx, section, "src_dport", ""), &low, &high)) goto invalid_mapping;
        if (vpn_listener_overlaps(listener, protocol, low, high)) {
            ok = vpn_nat_conflict(e);
            break;
        }
    }
    uci_free_context(ctx);
    return ok;
invalid_mapping:
    uci_free_context(ctx);
    return fail(e, 409, "unsupported_nat", "Cannot verify a managed port mapping.");
}

static bool vpn_check_listeners(const struct vpn_protocol *p, enum vpn_role role,
                                json_object *profile, struct api_error *e)
{
    struct vpn_listener listener;
    char raw[R3G_MAX_BODY + 1];
    if (!vpn_listener_for(p, role, profile, &listener)) return true;
    for (size_t i = 0; i < sizeof(vpn_protocols) / sizeof(vpn_protocols[0]); i++) {
        const struct vpn_protocol *other = &vpn_protocols[i];
        /* vpn_can_enable already checked the opposite role and shared charon. */
        if (other == p || (vpn_ike(p) && vpn_ike(other)) || strcmp(vpn_transport(other), listener.protocol)) continue;
        enum vpn_role last = vpn_ike(other) ? VPN_CLIENT : VPN_SERVER;
        for (enum vpn_role r = VPN_SERVER; r <= last; r++) {
            struct vpn_listener bound;
            json_object *other_profile;
            if (!vpn_read(other, r, raw, &other_profile, e)) return false;
            bool active = vpn_listener_for(other, r, other_profile, &bound);
            json_object_put(other_profile);
            if (!active) continue;
            for (size_t j = 0; j < 2; j++) {
                int port = listener.port[j];
                if (port && vpn_listener_overlaps(&bound, listener.protocol, port, port))
                    return fail(e, 409, "vpn_port_conflict", "Another enabled VPN profile uses this local port and protocol.");
            }
        }
    }
    return vpn_check_saved_upnp(&listener, e) &&
           (!listener.exposed || (vpn_check_redirects(&listener, e) && vpn_check_saved_dnat(&listener, e)));
}

static json_object *vpn_instances(void)
{
    static const char *const argv[] = {"/bin/ubus", "-t", "3", "call", "service", "list", "{\"name\":\"r3g-vpn\"}", NULL};
    char output[R3G_MAX_BODY + 1];
    return run_command(argv, output, sizeof(output), 4) == 0 ? parse_json_request(output, strlen(output)) : NULL;
}

static bool vpn_helper_available(const struct vpn_protocol *p)
{
    return ntp_fixed_executable(p->helper) && (strcmp(p->name, "wireguard") ||
           (ntp_fixed_executable("/usr/bin/wg") && ntp_fixed_executable("/usr/bin/jsonfilter")));
}

static json_object *get_vpn(const char *action, struct api_error *e)
{
    const struct vpn_protocol *p = vpn_protocol_for(action, e);
    char raw[R3G_MAX_BODY + 1];
    json_object *out, *services, *instances;
    const char *reason = "";
    if (!p) return NULL;
    out = json_object_new_object();
    if (!out) {
        fail(e, 500, "out_of_memory", "Cannot allocate VPN settings.");
        return NULL;
    }
    services = vpn_instances();
    instances = jget(jget(services, "r3g-vpn"), "instances");
    if (!ntp_fixed_executable(VPN_INIT) || !vpn_helper_available(p))
        reason = "The VPN service or protocol helper is unavailable.";
    else if (!services) reason = "Could not query VPN service status.";
    for (enum vpn_role role = VPN_SERVER; role <= VPN_CLIENT; role++) {
        json_object *profile;
        if (!vpn_read(p, role, raw, &profile, e)) goto error;
        if (!profile) {
            profile = json_object_new_object();
            if (!profile) goto memory;
            add_bool(profile, "enabled", false);
            if (role == VPN_SERVER) add_bool(profile, "allow_wan", true);
            for (size_t i = 3; p->keys[role][i]; i++) {
                const char *key = p->keys[role][i];
                if (!strcmp(key, "port")) add_int(profile, key, !strcmp(p->name, "wireguard") ? 51820 : 7000);
                else if (!strcmp(key, "remote_port")) add_int(profile, key, 6000);
                else if (!strcmp(key, "local_port")) add_int(profile, key, 80);
                else if (!strcmp(key, "outlet")) continue;
                else if (strcmp(key, "allow_wan") && strcmp(key, "inlet")) add_string(profile, key, "");
            }
        }
        if (role == VPN_SERVER && !has_key(profile, "allow_wan")) add_bool(profile, "allow_wan", false);
        bool has_secret = has_key(profile, "secret");
        json_object_object_del(profile, "secret");
        add_bool(profile, "has_secret", has_secret);
        add_bool(profile, "running", jbool(jget(instances, p->instance[role]), "running", false));
        if (json_object_object_add(out, vpn_roles[role], profile)) {
            json_object_put(profile);
            goto memory;
        }
    }
    add_bool(out, "available", !*reason);
    add_bool(out, "wan2_available", vpn_selectable_inlet(p) && vpn_wan2_available());
    add_string(out, "reason", reason);
    json_object_put(services);
    return out;
memory:
    fail(e, 500, "out_of_memory", "Cannot allocate VPN settings.");
error:
    json_object_put(services);
    json_object_put(out);
    return NULL;
}

/* Only the private candidate path is in argv. Feed the key directly to wg
 * over a pipe, and refuse a peer configured with this interface's public key. */
static bool vpn_wg_check(const char *peer_key)
{
    static const char *const argv[] = {"/bin/sh", "-c",
        "/usr/bin/jsonfilter -i " VPN_CANDIDATE " -e '@.secret' | /usr/bin/wg pubkey", NULL};
    char public_key[46];
    if (run_command(argv, public_key, sizeof(public_key), RELOAD_TIMEOUT) ||
        strlen(public_key) != 45 || public_key[44] != '\n') return false;
    public_key[44] = 0;
    return vpn_wg_key(public_key) && strcmp(public_key, peer_key);
}

static bool vpn_check(const struct vpn_protocol *p, enum vpn_role role, const char *data,
                      json_object *profile, struct api_error *e)
{
    const char *const check[] = {p->helper, vpn_roles[role], "check", VPN_CANDIDATE, NULL};
    if (!vpn_helper_available(p))
        return fail(e, 409, "vpn_unavailable", "The VPN protocol helper is unavailable.");
    if (!runtime_directory()) return fail(e, 500, "vpn_stage_failed", "Cannot prepare the private VPN directory.");
    bool staged = write_atomic(VPN_CANDIDATE, data, strlen(data), 0600);
    bool keys_ok = staged && (strcmp(p->name, "wireguard") || vpn_wg_check(jstr(profile, "peer_key")));
    int checked = keys_ok ? run_command(check, NULL, 0, 8) : -1;
    if (!unlink_known(VPN_CANDIDATE) || !staged)
        return fail(e, 500, "vpn_stage_failed", "Cannot safely stage the VPN profile.");
    if (checked) return fail(e, 409, "vpn_check_failed", "The VPN helper rejected the profile or a dependency is missing.");
    return true;
}

static bool vpn_commit(const struct vpn_protocol *p, enum vpn_role role, const char *data,
                       const char *previous, struct api_error *e)
{
    const char *const reload[] = {VPN_INIT, "reload", p->name, NULL};
    const char *path = p->file[role];
    if (data && !private_directory("/etc/r3g-ui", "/etc"))
        return fail(e, 500, "vpn_write_failed", "Cannot prepare the private VPN configuration directory.");
    bool written = !data || write_atomic(path, data, strlen(data), 0600);
    if (written && run_command(reload, NULL, 0, 12) == 0) return true;
    if (!data) return fail(e, 500, "vpn_reload_failed", "Could not stop the VPN instance.");
    /* Atomic writes may report failure after rename. Restore exact bytes even
     * then, but only reload the old state if the service was actually called. */
    bool restored = previous ? write_atomic(path, previous, strlen(previous), 0600) :
                               unlink_known(path) && sync_directory("/etc/r3g-ui");
    if (!restored) return fail(e, 500, "vpn_rollback_failed", "Could not restore the previous VPN file. Verify the saved and running state.");
    if (!written) return fail(e, 500, "vpn_commit_rolled_back", "The VPN write failed. The previous file was restored.");
    if (run_command(reload, NULL, 0, 12) != 0)
        return fail(e, 500, "vpn_restore_reload_failed", "The previous VPN file was restored but the running state is uncertain.");
    return fail(e, 500, "vpn_reload_rolled_back", "VPN reload failed. The previous configuration was restored and reloaded.");
}

/* Both IKEv2 modes use the same charon daemon. Check all competing profiles
 * under the configuration lock, before staging or writing an enabled file. */
static bool vpn_can_enable(const struct vpn_protocol *p, enum vpn_role role, char *scratch, struct api_error *e)
{
    json_object *other;
    if (!vpn_read(p, role == VPN_SERVER ? VPN_CLIENT : VPN_SERVER, scratch, &other, e)) return false;
    bool enabled = jbool(other, "enabled", false);
    json_object_put(other);
    if (enabled) return fail(e, 409, "vpn_role_conflict", "Disable the other role for this protocol first.");
    if (strcmp(p->name, "ikev2") && strcmp(p->name, "ipsec")) return true;
    const struct vpn_protocol *shared = vpn_protocol_for(!strcmp(p->name, "ikev2") ? "vpn.ipsec" : "vpn.ikev2", e);
    if (!shared) return false;
    for (enum vpn_role i = VPN_SERVER; i <= VPN_CLIENT; i++) {
        if (!vpn_read(shared, i, scratch, &other, e)) return false;
        enabled = jbool(other, "enabled", false);
        json_object_put(other);
        if (enabled) return fail(e, 409, "vpn_protocol_conflict", "Disable the other IPsec mode before enabling this profile.");
    }
    return true;
}

static json_object *set_vpn(const char *action, json_object *body, struct api_error *e)
{
    const struct vpn_protocol *p = vpn_protocol_for(action, e);
    enum vpn_role role;
    char previous[R3G_MAX_BODY + 1], scratch[R3G_MAX_BODY + 1];
    const char *name, *data = NULL;
    json_object *old = NULL, *profile = NULL, *out = NULL;
    bool enabled, state_only;
    if (!p || !string_value(jget(body, "role"), &name, e)) return NULL;
    if (!strcmp(name, "server")) role = VPN_SERVER;
    else if (!strcmp(name, "client")) role = VPN_CLIENT;
    else {
        invalid(e, "Choose a VPN server or client profile.");
        return NULL;
    }
    if (!object_keys(body, p->keys[role], e)) return NULL;
    if (!json_object_is_type(jget(body, "enabled"), json_type_boolean)) {
        invalid(e, "A boolean enabled field is required.");
        return NULL;
    }
    enabled = jbool(body, "enabled", false);
    state_only = json_object_object_length(body) == 2;
    if (!vpn_read(p, role, previous, &old, e)) goto done;
    /* Start/stop uses only the committed profile, never a form draft or a
     * newly supplied secret. An absent profile can be stopped, not started. */
    if (state_only) {
        if (enabled && !old) {
            fail(e, 409, "vpn_profile_required", "Save the VPN profile before starting it.");
            goto done;
        }
        profile = json_object_get(old);
        if (profile) json_object_set_boolean(jget(profile, "enabled"), enabled);
    } else {
        if (!has_key(body, "inlet") && !strcmp(jstr(old, "inlet"), "wan2")) {
            fail(e, 409, "vpn_inlet_required", "Confirm the inbound interface before changing this WAN2 profile.");
            goto done;
        }
        if (json_object_deep_copy(body, &profile, NULL) != 0) goto memory;
        json_object_object_del(profile, "role");
        if (old && !has_key(profile, "secret")) {
            json_object *secret = json_object_get(jget(old, "secret"));
            if (json_object_object_add(profile, "secret", secret)) {
                json_object_put(secret);
                goto memory;
            }
        }
        if (role == VPN_SERVER && !has_key(profile, "allow_wan")) add_bool(profile, "allow_wan", true);
        if (!has_key(profile, "outlet") && has_key(old, "outlet"))
            add_string(profile, "outlet", jstr(old, "outlet"));
    }
    if (profile) {
        if (!vpn_validate(p, role, profile, e)) goto done;
        /* WAN access is fixed on for server saves and explicit starts. Reads
         * and stop-only requests keep legacy files unchanged until then. */
        if (role == VPN_SERVER && (!state_only || enabled)) add_bool(profile, "allow_wan", true);
        if (enabled && (!strcmp(jstr(profile, "inlet"), "wan2") ||
                        !strcmp(jstr(profile, "outlet"), "wan2")) && !vpn_wan2_available()) {
            fail(e, 409, "vpn_wan2_unavailable", "Enable the managed WAN2 interface before running this VPN on it.");
            goto done;
        }
        data = json_object_to_json_string_ext(profile, JSON_C_TO_STRING_PLAIN | JSON_C_TO_STRING_NOSLASHESCAPE);
        if (!data) goto memory;
    }
    if (!ntp_fixed_executable(VPN_INIT)) {
        fail(e, 409, "vpn_unavailable", "The VPN init service is unavailable.");
        goto done;
    }
    if (enabled && !vpn_can_enable(p, role, scratch, e)) goto done;
    if (enabled && role == VPN_CLIENT && !strcmp(p->name, "frp") && !vpn_lan_host(jstr(profile, "local_ip"))) {
        invalid(e, "The FRP destination must be a host on an active LAN.");
        goto done;
    }
    if (enabled && (!vpn_check_listeners(p, role, profile, e) || !vpn_check(p, role, data, profile, e))) goto done;
    out = json_object_new_object();
    if (!out) goto memory;
    add_bool(out, "applied", true);
    if (!vpn_commit(p, role, data, old ? previous : NULL, e)) {
        json_object_put(out);
        out = NULL;
    }
    goto done;
memory:
    fail(e, 500, "out_of_memory", "Cannot allocate VPN settings.");
done:
    json_object_put(profile);
    json_object_put(old);
    return out;
}
