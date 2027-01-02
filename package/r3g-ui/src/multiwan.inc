/* SPDX-License-Identifier: GPL-2.0-only */
#include "multiwan_subnets.inc"

/* R3G v1, dl12345/mwan3 v3.6.12-1. The caller holds global_lock and owns
 * commit, rollback and service ordering. Never commit from this file. */
struct mw_profile {
    bool enabled, legacy_probes, legacy_policy;
    bool failover_wan, failover_wan2, legacy_failover;
    bool peerdns, peerdns_provided;
    bool password_clear; /* Request-only: never persisted or returned by GET. */
    const char *port, *proto, *mode, *primary;
    const char *username, *password, *ip, *mask, *gateway;
    const char *mtu, *macaddr;
    json_object *dns; /* Optional POST array, borrowed from the request. */
    int64_t weight1, weight2;
    char original_metric[11]; /* decimal uint32 or "absent" */
};

static const char mw_smartdns_rule[] = "r3g_smartdns";

static const struct mw_profile mw_defaults = {
    .port = "", .proto = "dhcp", .mode = "failover", .primary = "wan",
    .username = "", .password = "", .ip = "", .mask = "", .gateway = "",
    .mtu = "", .macaddr = "",
    .weight1 = 1, .weight2 = 1, .original_metric = "absent",
    .failover_wan = true, .failover_wan2 = true, .peerdns = true
};

static bool mw_conflict(struct api_error *e)
{
    return fail(e, 409, "multiwan_conflict", "The current WAN2 or mwan3 configuration is not managed by this interface.");
}

static bool mw_installed(void)
{
    static const char *const tools[] = {
        "/etc/init.d/mwan3", "/usr/sbin/mwan3track", "/usr/sbin/mwan3rtmon",
        "/lib/mwan3/mwan3-manage-rules.uc", "/lib/mwan3/mwan3-create-iface-route.uc", NULL
    };
    for (size_t i = 0; tools[i]; i++) if (!ntp_fixed_executable(tools[i])) return false;
    return ntp_fixed_executable("/bin/ping") && regular_config("/lib/mwan3/mwan3-skeleton.nft") &&
           regular_config("/lib/mwan3/libwrap_mwan3_sockopt.so.1.0");
}

/* One schema for generating AND checking ownership. A marker alone is not
 * authority to remove an administrator's rules. Section order matters for
 * routing table IDs and first-match rules; option order does not. */
struct mw_section {
    const char *type, *name, *fields[24]; /* alternating option/value pairs */
    const char *list, *items[2];
};

static bool mw_matches(struct uci_context *ctx, struct uci_section *s, const struct mw_section *spec)
{
    struct uci_element *el;
    size_t count = 0, i = 0;
    if (s->anonymous || strcmp(s->type, spec->type) || strcmp(s->e.name, spec->name)) return false;
    uci_foreach_element(&s->options, el) count++;
    for (; spec->fields[i]; i += 2)
        if (strcmp(option(ctx, s, spec->fields[i], ""), spec->fields[i + 1])) return false;
    if (count != i / 2 + !!spec->list) return false;
    if (spec->list) {
        struct uci_option *list = uci_lookup_option(ctx, s, spec->list);
        if (!list || list->type != UCI_TYPE_LIST) return false;
        i = 0;
        uci_foreach_element(&list->v.list, el) {
            if (i >= 2 || !spec->items[i] || strcmp(el->name, spec->items[i])) return false;
            i++;
        }
        if (i != (spec->items[1] ? 2U : 1U)) return false;
    }
    return true;
}

static bool mw_create(struct uci_context *ctx, struct uci_package *pkg, const struct mw_section *spec,
                      struct api_error *e)
{
    struct uci_ptr ptr = { .p = pkg, .package = pkg->e.name, .section = spec->name, .value = spec->type };
    if (uci_set(ctx, &ptr) != UCI_OK || !ptr.s)
        return fail(e, 500, "uci_set_failed", "Could not create the mwan3 policy.");
    for (size_t i = 0; spec->fields[i]; i += 2)
        if (!set_option(ctx, ptr.s, spec->fields[i], spec->fields[i + 1], e)) return false;
    for (size_t i = 0; i < 2 && spec->items[i]; i++)
        if (!add_list(ctx, ptr.s, spec->list, spec->items[i], e)) return false;
    return true;
}

static bool mw_policy(struct uci_context *ctx, struct uci_package *pkg, const struct mw_profile *m,
                      bool write, struct api_error *e)
{
    const bool first = !strcmp(m->primary, "wan"), balance = !strcmp(m->mode, "balance");
    const bool both = balance || (first ? m->failover_wan : m->failover_wan2);
    char weight1[4], weight2[4];
    struct uci_element *el, *next;
    snprintf(weight1, sizeof(weight1), "%u", (unsigned)m->weight1);
    snprintf(weight2, sizeof(weight2), "%u", (unsigned)m->weight2);
    const struct mw_section disabled = { .type = "globals", .name = "globals",
        .fields = {"enabled", "0", "mmx_mask", "0x3F00"} };
    /* New profiles use two mainland operators. Existing managed profiles
     * retain their exact pair across edits; arbitrary lists remain foreign. */
#define MW_TRACK(iface) { .type = "interface", .name = iface, .fields = { \
    "enabled", "1", "family", "ipv4", "track_method", "ping", "initial_state", "offline", \
    "reliability", "1", "count", "1", "timeout", "2", "interval", "10", "down", "3", "up", "2" }, \
    .list = "track_ip", .items = {m->legacy_probes ? "1.1.1.1" : "223.5.5.5", \
                                  m->legacy_probes ? "208.67.222.222" : "119.29.29.29"} }
#define MW_RULE(id, policy, ...) { .type = "rule", .name = id, .fields = { \
    "enabled", "1", "family", "ipv4", "use_policy", policy, __VA_ARGS__ } }
    const struct mw_section active[] = {
        { .type = "globals", .name = "globals", .fields = {"enabled", "1", "mmx_mask", "0x3F00",
            "r3g_managed", "1", "r3g_mode", m->mode, "r3g_primary", m->primary, "r3g_saved_metric", m->original_metric,
            m->legacy_failover ? NULL : "r3g_failover_wan", m->failover_wan ? "1" : "0",
            "r3g_failover_wan2", m->failover_wan2 ? "1" : "0"} },
        MW_TRACK("wan"), MW_TRACK("wan2"),
        { .type = "member", .name = "r3g_m1", .fields = {"interface", "wan", "metric", first || balance ? "1" : "2", "weight", weight1} },
        { .type = "member", .name = "r3g_m2", .fields = {"interface", "wan2", "metric", !first || balance ? "1" : "2", "weight", weight2} },
        { .type = "policy", .name = "r3g_both", .fields = {"last_resort", "unreachable"},
          .list = "use_member", .items = {both || first ? "r3g_m1" : "r3g_m2", both ? "r3g_m2" : NULL} },
        { .type = "policy", .name = "r3g_primary", .fields = {"last_resort", "unreachable"},
          .list = "use_member", .items = {"r3g_m1"} },
        /* The pinned prerouting/output hooks restore conntrack marks before
         * user rules, including WAN2 DNAT and inbound VPN replies. Classify
         * LAN first so forwarded IKE traffic follows the chosen LAN policy.
         * Unmatched local flows (notably source-bound DDNS and WireGuard)
         * must reach mwan3's per-address rules without an overriding mark. */
        MW_RULE("r3g_lan", "r3g_both", "src_iface", "lan"),
        MW_RULE(mw_smartdns_rule, "r3g_both", "proto", "all",
                "fwmark", "0x10000000", "fwmask", "0x10000000"),
        MW_RULE("r3g_dns_tcp", "r3g_both", "proto", "tcp", "dest_port", "53,853"),
        MW_RULE("r3g_dns_udp", "r3g_both", "proto", "udp", "dest_port", "53,853"),
        MW_RULE("r3g_ike", "r3g_primary", "proto", "udp", "dest_port", "500,4500"),
        MW_RULE("r3g_esp", "r3g_primary", "proto", "esp")
    };
#undef MW_RULE
#undef MW_TRACK
    const struct mw_section *spec = m->enabled ? active : &disabled;
    size_t count = m->enabled ? sizeof(active) / sizeof(active[0]) : 1;
    if (!write) {
        size_t i = 0;
        uci_foreach_element(&pkg->sections, el) {
            if (m->legacy_policy && i < count && !strcmp(spec[i].name, mw_smartdns_rule)) i++;
            if (i >= count || !mw_matches(ctx, uci_to_section(el), &spec[i++])) return mw_conflict(e);
        }
        return i == count || mw_conflict(e);
    }
    uci_foreach_element_safe(&pkg->sections, next, el)
        if (!delete_section(ctx, uci_to_section(el), e)) return false;
    for (size_t i = 0; i < count; i++)
        if (!mw_create(ctx, pkg, &spec[i], e)) return false;
    return true;
}

static bool mw_choices(const struct mw_profile *m)
{
    return (!strcmp(m->port, "lan1") || !strcmp(m->port, "lan2")) &&
           (!strcmp(m->primary, "wan") || !strcmp(m->primary, "wan2")) &&
           (!strcmp(m->mode, "failover") || !strcmp(m->mode, "balance")) &&
           (!strcmp(m->proto, "dhcp") || !strcmp(m->proto, "pppoe") || !strcmp(m->proto, "static")) &&
           m->weight1 >= 1 && m->weight1 <= 100 && m->weight2 >= 1 && m->weight2 <= 100;
}

static bool mw_static_valid(const struct mw_profile *m)
{
    return v_lan_pair(m->ip, m->mask) && ipv4_unicast(m->gateway) && host_ip_valid(m->gateway, m->ip, m->mask);
}

static bool mw_read(struct uci_context *ctx, struct uci_package *network, struct uci_package *pkg,
                    struct mw_profile *m, struct api_error *e)
{
    struct uci_section *wan = named_section(ctx, network, "wan", "interface");
    struct uci_section *second = uci_lookup_section(ctx, network, "wan2");
    struct uci_section *dev = uci_lookup_section(ctx, network, w2_device_section);
    struct uci_section *globals = named_section(ctx, pkg, "globals", "globals");
    const char *metric, *port = wan2_port(ctx, network);
    uint64_t number;
    *m = mw_defaults;
    if (!wan || !globals || !port || (!!second != !!*port)) return mw_conflict(e);
    if (!second) {
        if (dev) return mw_conflict(e);
        metric = option(ctx, wan, "metric", NULL);
        if (uci_lookup_option(ctx, wan, "metric") && !metric) return mw_conflict(e);
    } else {
        m->enabled = true;
        m->port = port;
        m->proto = option(ctx, second, "proto", "");
        /* wan2_port() checked the ownership and protocol-specific options. */
        m->mtu = option(ctx, !strcmp(m->proto, "pppoe") ? second : dev, "mtu", "");
        m->macaddr = option(ctx, dev, "macaddr", "");
        /* A missing rule is only accepted with the old DNS setting and an
         * exact match of every other policy section. */
        m->legacy_policy = !uci_lookup_section(ctx, pkg, mw_smartdns_rule);
        const char *peerdns = option(ctx, second, "peerdns", "");
        m->peerdns = !strcmp(peerdns, "1");
        m->mode = option(ctx, globals, "r3g_mode", "");
        m->primary = option(ctx, globals, "r3g_primary", "");
        m->legacy_failover = !uci_lookup_option(ctx, globals, "r3g_failover_wan") &&
                             !uci_lookup_option(ctx, globals, "r3g_failover_wan2");
        if (!m->legacy_failover) {
            const char *a = option(ctx, globals, "r3g_failover_wan", "");
            const char *b = option(ctx, globals, "r3g_failover_wan2", "");
            if (m->legacy_policy || (strcmp(a, "0") && strcmp(a, "1")) ||
                (strcmp(b, "0") && strcmp(b, "1"))) return mw_conflict(e);
            m->failover_wan = !strcmp(a, "1");
            m->failover_wan2 = !strcmp(b, "1");
        }
        const bool first_metric = m->legacy_failover || !strcmp(m->primary, "wan");
        m->weight1 = option_integer(ctx, named_section(ctx, pkg, "r3g_m1", "member"), "weight", 0);
        m->weight2 = option_integer(ctx, named_section(ctx, pkg, "r3g_m2", "member"), "weight", 0);
        metric = option(ctx, globals, "r3g_saved_metric", "");
        if (!strcmp(metric, "absent")) metric = NULL;
        if (!mw_choices(m) || strcmp(option(ctx, second, "r3g_wan2", ""), "1") ||
            (strcmp(peerdns, "0") && strcmp(peerdns, "1")) ||
            (m->peerdns && (m->legacy_policy || !strcmp(m->proto, "static"))) ||
            strcmp(option(ctx, second, "ipv6", ""),
                   w2_ipv6_parent_mode(ctx, named_section(ctx, network, "wan2v6", "interface"), m->proto)) ||
            strcmp(option(ctx, wan, "metric", ""), first_metric ? "10" : "20") ||
            strcmp(option(ctx, second, "metric", ""), first_metric ? "20" : "10")) return mw_conflict(e);
        if (!strcmp(m->proto, "pppoe")) {
            m->username = option(ctx, second, "username", "");
            m->password = option(ctx, second, "password", "");
            /* Explicit clear deletes the option. Retain ownership of that
             * incomplete profile, but do not adopt a present empty/invalid one. */
            if (!v_clean_string(m->username, 1, 128) || !m->username[strspn(m->username, " ")] ||
                (uci_lookup_option(ctx, second, "password") && !v_clean_string(m->password, 1, 128))) return mw_conflict(e);
        }
        if (!strcmp(m->proto, "static")) {
            m->ip = option(ctx, second, "ipaddr", "");
            m->mask = option(ctx, second, "netmask", "");
            m->gateway = option(ctx, second, "gateway", "");
            if (!mw_static_valid(m)) return mw_conflict(e);
        }
    }
    if (metric) {
        if (strlen(metric) >= sizeof(m->original_metric) || !decimal(metric, UINT32_MAX, &number)) return mw_conflict(e);
        strcpy(m->original_metric, metric);
    }
    if (m->enabled) {
        struct uci_section *tracker = named_section(ctx, pkg, "wan", "interface");
        char probes[32];
        m->legacy_probes = tracker && w2_words(ctx, tracker, "track_ip", probes, sizeof(probes)) &&
                           !strcmp(probes, "1.1.1.1 208.67.222.222");
    }
    return mw_policy(ctx, pkg, m, false, e);
}

static bool mw_tracker_number(const char *dir, const char *name, uint64_t max, uint64_t *out)
{
    char path[96], value[32];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    if (!read_text(path, value, sizeof(value)) || !*value || value[strlen(value) - 1] != '\n') return false;
    value[strlen(value) - 1] = 0;
    return decimal(value, max, out);
}

/* v3.6.12 writes TIME at the end of each round, in whole /proc/uptime
 * seconds. ONLINE/OFFLINE mark transitions, not the last probe. Two rounds
 * of 10s sleep + up to two 2s probes fit inside a 30s freshness window. */
static const char *mw_health(json_object *instances, const char *iface)
{
    char dir[64], file[96], value[32], state[32];
    snprintf(file, sizeof(file), "track_%s", iface);
    json_object *instance = jget(instances, file);
    json_object *pid = jget(instance, "pid");
    struct timespec now;
    uint64_t stamp, tracker, since;
    if (!jbool(instance, "running", false) || !json_object_is_type(pid, json_type_int) ||
        clock_gettime(CLOCK_BOOTTIME, &now) || now.tv_sec <= 0) return "unknown";
    snprintf(dir, sizeof(dir), "/var/run/mwan3track/%s", iface);
    if (!mw_tracker_number(dir, "PID", INT_MAX, &tracker) || tracker < 2 ||
        (int64_t)tracker != json_object_get_int64(pid)) return "unknown";
    snprintf(file, sizeof(file), "%s/STARTED", dir);
    if (!read_text(file, value, sizeof(value)) || strcmp(value, "1\n")) return "unknown";
    if (!mw_tracker_number(dir, "TIME", (uint64_t)now.tv_sec, &stamp) || !stamp ||
        (uint64_t)now.tv_sec - stamp > 30) return "unknown";
    snprintf(file, sizeof(file), "%s/STATUS", dir);
    if (!read_text(file, state, sizeof(state))) return "unknown";
    snprintf(file, sizeof(file), "/var/run/mwan3/iface_state/%s", iface);
    if (!read_text(file, value, sizeof(value)) || strcmp(value, state)) return "unknown";
    bool online = !strcmp(state, "online\n");
    if (!online && strcmp(state, "offline\n")) return "unknown";
    /* A respawn can leave the previous process's TIME behind until the
     * new tracker finishes its first round. A missing route also overrides
     * an old positive probe while the tracker counts down failures. */
    if (!mw_tracker_number(dir, online ? "ONLINE" : "OFFLINE", stamp, &since) || !since) return "unknown";
    if (online) {
        /* rtmon writes only on change, so its file alone can be stale. */
        if (!jbool(jget(instances, "rtmon_ipv4"), "running", false)) return "unknown";
        snprintf(file, sizeof(file), "%s/ROUTE_STATUS", dir);
        if (!read_text(file, value, sizeof(value)) || strcmp(value, "up\n")) return "unknown";
    }
    return online ? "online" : "offline";
}

static json_object *get_multiwan(struct uci_context *ctx, struct api_error *e)
{
    static const char *const argv[] = {"/bin/ubus", "-t", "3", "call", "service", "list", "{\"name\":\"mwan3\"}", NULL};
    struct uci_package *network = load_optional_package(ctx, "network"), *pkg = load_optional_package(ctx, "mwan3");
    struct api_error check = {0};
    struct mw_profile m = mw_defaults;
    json_object *out = json_object_new_object(), *status = json_object_new_object(), *dns = json_object_new_array();
    json_object *services = NULL, *instances;
    const char *reason = "";
    if (!out || !status || !dns) goto oom;
    if (network) reason = R3G_DSA_WAN2_REASON;
    else if (!network || !pkg) reason = "The network or mwan3 configuration is unavailable.";
    else if (!mw_read(ctx, network, pkg, &m, &check)) {
        m = mw_defaults;
        reason = check.message;
    } else if (!mw_installed()) reason = "The mwan3-nft service or its tracking tools are missing.";
    if (m.enabled) {
        /* mw_read() checked WAN2 ownership and the list schema. */
        struct uci_section *second = uci_lookup_section(ctx, network, "wan2");
        struct uci_option *stored = uci_lookup_option(ctx, second, "r3g_dns");
        struct uci_element *el;
        if (stored) uci_foreach_element(&stored->v.list, el) {
            json_object *entry = json_object_new_string(el->name);
            if (!entry || json_object_array_add(dns, entry)) {
                json_object_put(entry);
                goto oom;
            }
        }
    }
    if (json_object_object_add(out, "dns", dns)) goto oom;
    if (m.enabled && !*reason && regular_config("/var/run/mwan3/active")) {
        char data[R3G_MAX_BODY + 1];
        if (!run_command(argv, data, sizeof(data), 4)) services = parse_json_request(data, strlen(data));
    }
    instances = jget(jget(services, "mwan3"), "instances");
    add_string(status, "wan", mw_health(instances, "wan"));
    add_string(status, "wan2", mw_health(instances, "wan2"));
    json_object_put(services);
    json_object_object_add(out, "status", status);
    add_bool(out, "available", !*reason);
    add_string(out, "reason", reason);
    add_bool(out, "enabled", m.enabled);
    add_bool(out, "peerdns", m.peerdns);
    add_string(out, "port", m.port);
    add_string(out, "proto", m.proto);
    add_string(out, "username", m.username);
    add_bool(out, "password_set", !!*m.password);
    add_bool(out, "password_clear_supported", true);
    add_string(out, "ipaddr", m.ip);
    add_string(out, "netmask", m.mask);
    add_string(out, "gateway", m.gateway);
    add_string(out, "mtu", m.mtu);
    add_string(out, "macaddr", m.macaddr);
    json_object_object_add(out, "mac_observation",
        wan_mac_observation(ctx, network, true, network && pkg && !check.status));
    add_string(out, "mode", m.mode);
    add_string(out, "primary", m.primary);
    add_bool(out, "failover_wan", m.failover_wan);
    add_bool(out, "failover_wan2", m.failover_wan2);
    add_int(out, "weight1", m.weight1);
    add_int(out, "weight2", m.weight2);
    return out;
oom:
    json_object_put(out); json_object_put(status); json_object_put(dns);
    fail(e, 500, "out_of_memory", "Cannot allocate Multi-WAN configuration.");
    return NULL;
}

static bool mw_dns_request(json_object *body, struct mw_profile *m, struct api_error *e)
{
    if (!json_object_object_get_ex(body, "dns", &m->dns)) return true;
    if (!json_object_is_type(m->dns, json_type_array) || json_object_array_length(m->dns) > 4)
        return invalid(e, "WAN2 accepts an array of up to four IPv4 DNS addresses.");
    for (size_t i = 0; i < json_object_array_length(m->dns); ++i) {
        const char *value;
        if (!string_value(json_object_array_get_idx(m->dns, i), &value, e)) return false;
        if (!w2_dns4_valid(value))
            return invalid(e, "WAN2 DNS addresses must be global or private (RFC 1918) unicast IPv4 addresses.");
        for (size_t j = 0; j < i; ++j)
            if (!strcmp(value, json_object_get_string(json_object_array_get_idx(m->dns, j))))
                return invalid(e, "WAN2 DNS addresses must be unique.");
    }
    return true;
}

static bool mw_request(json_object *body, struct mw_profile *m, struct api_error *e)
{
#define MW_COMMON "enabled", "port", "proto", "mode", "primary", "weight1", "weight2", "mtu", "macaddr", "dns", "peerdns", "failover_wan", "failover_wan2"
    static const char *const dhcp[] = {MW_COMMON, NULL};
    static const char *const ppp[] = {MW_COMMON, "username", "password", "password_clear", NULL};
    static const char *const fixed[] = {MW_COMMON, "ipaddr", "netmask", "gateway", NULL};
#undef MW_COMMON
    static const char *const off[] = {"enabled", NULL};
    if (!json_object_is_type(jget(body, "enabled"), json_type_boolean)) return invalid(e, "A boolean enabled value is required.");
    m->enabled = jbool(body, "enabled", false);
    if (!m->enabled) return object_keys(body, off, e);
    if (!string_value(jget(body, "port"), &m->port, e) || !string_value(jget(body, "proto"), &m->proto, e) ||
        !string_value(jget(body, "mode"), &m->mode, e) || !string_value(jget(body, "primary"), &m->primary, e) ||
        !int_field(body, "weight1", 0, &m->weight1, e) || !int_field(body, "weight2", 0, &m->weight2, e) ||
        !string_field(body, "mtu", NULL, &m->mtu, e) || !string_field(body, "macaddr", NULL, &m->macaddr, e))
        return false;
    if (!mw_choices(m)) return invalid(e, "Choose a WAN2 port, protocol, mode, primary WAN and weights from 1 to 100.");
    json_object *flag;
    m->peerdns_provided = json_object_object_get_ex(body, "peerdns", &flag);
    if (m->peerdns_provided) {
        if (!json_object_is_type(flag, json_type_boolean)) return invalid(e, "WAN2 automatic DNS must be a boolean.");
        m->peerdns = json_object_get_boolean(flag);
        if (m->peerdns && !strcmp(m->proto, "static"))
            return invalid(e, "Static WAN2 cannot negotiate peer DNS; disable automatic DNS and supply an IPv4 DNS address.");
    }
    if (json_object_object_get_ex(body, "failover_wan", &flag)) {
        if (!json_object_is_type(flag, json_type_boolean)) return invalid(e, "WAN failover must be a boolean.");
        m->failover_wan = json_object_get_boolean(flag);
    }
    if (json_object_object_get_ex(body, "failover_wan2", &flag)) {
        if (!json_object_is_type(flag, json_type_boolean)) return invalid(e, "WAN2 failover must be a boolean.");
        m->failover_wan2 = json_object_get_boolean(flag);
    }
    if (m->mtu && *m->mtu && !w2_mtu_valid(m->mtu, !strcmp(m->proto, "pppoe")))
        return invalid(e, "WAN2 MTU must be 1280-1492 for PPPoE or 1280-1500 for DHCP/static.");
    if (m->macaddr && *m->macaddr && !v_mac(m->macaddr))
        return invalid(e, "WAN2 MAC must be empty or a nonzero unicast MAC address.");
    if (!mw_dns_request(body, m, e)) return false;
    if (!strcmp(m->proto, "static")) {
        if (!object_keys(body, fixed, e) || !string_value(jget(body, "ipaddr"), &m->ip, e) ||
            !string_value(jget(body, "netmask"), &m->mask, e) || !string_value(jget(body, "gateway"), &m->gateway, e)) return false;
        return mw_static_valid(m) || invalid(e, "WAN2 requires a usable IPv4 address and a different gateway in the same subnet.");
    }
    if (!strcmp(m->proto, "pppoe")) {
        if (!object_keys(body, ppp, e) || !string_value(jget(body, "username"), &m->username, e) ||
            !string_field(body, "password", NULL, &m->password, e) ||
            !bool_field(body, "password_clear", false, &m->password_clear, e)) return false;
        if (m->password_clear && m->password)
            return invalid(e, "Do not set and clear the PPPoE password in the same request.");
        if (!v_clean_string(m->username, 1, 128) || !m->username[strspn(m->username, " ")] ||
            (m->password && !v_clean_string(m->password, 1, 128)))
            return invalid(e, "Use 1 to 128 bytes without control characters for PPPoE credentials. Omit an unchanged password.");
        return true;
    }
    return object_keys(body, dhcp, e);
}

static bool mw_nonzero_prefix(const char *mask)
{
    uint64_t bits;
    return (decimal(mask, 32, &bits) && bits > 0) || (route_mask_valid(mask) && ipv4_number(mask) != 0);
}

/* Accept only unambiguous non-default IPv4 routes. netifd accepts a
 * prefix on target as well as a separate netmask. Check both if supplied. */
static bool mw_specific_route(struct uci_context *ctx, struct uci_section *route)
{
    const char *target = option(ctx, route, "target", "");
    const char *slash = strchr(target, '/');
    const char *mask = option(ctx, route, "netmask", "");
    size_t n = slash ? (size_t)(slash - target) : strlen(target);
    char address[INET_ADDRSTRLEN];
    if (!n || n >= sizeof(address)) return false;
    memcpy(address, target, n);
    address[n] = 0;
    if (!v_ipv4(address) || (slash && !mw_nonzero_prefix(slash + 1))) return false;
    if (uci_lookup_option(ctx, route, "netmask")) return mw_nonzero_prefix(mask);
    return slash || ipv4_number(address) != 0;
}

/* Cover both explicit devices and legacy interface device settings. The
 * stock MACs and inferred hardware addresses are outside this config check. */
static bool mw_mac_conflicts(struct uci_context *ctx, struct uci_package *network, const char *mac)
{
    struct uci_element *el;
    if (!*mac) return false;
    uci_foreach_element(&network->sections, el) {
        struct uci_section *s = uci_to_section(el);
        const char *name = option(ctx, s, "name", "");
        if ((!strcmp(s->type, "device") &&
             (!strcmp(name, "eth0") || !strcmp(name, "eth0.1") ||
              !strcmp(name, "eth0.2") || !strcmp(name, "br-lan"))) ||
            (!strcmp(s->type, "interface") &&
             (!strcmp(s->e.name, "wan") || !strcmp(s->e.name, "lan") ||
              !strcmp(s->e.name, "wan6")))) {
            if (!strcasecmp(mac, option(ctx, s, "macaddr", ""))) return true;
        }
    }
    return false;
}

static bool mw_network_safe(struct uci_context *ctx, struct uci_package *network, const struct mw_profile *m,
                            struct api_error *e)
{
    struct uci_section *wan = named_section(ctx, network, "wan", "interface");
    struct uci_element *el;
    const char *proto = option(ctx, wan, "proto", ""), *ip, *mask;
    if (!wan || (strcmp(proto, "dhcp") && strcmp(proto, "pppoe") && strcmp(proto, "static")) ||
        !w2_optional(ctx, wan, "disabled", "0") || !w2_optional(ctx, wan, "auto", "1") ||
        !w2_optional(ctx, wan, "defaultroute", "1"))
        return fail(e, 409, "unsupported_wan", "Multi-WAN needs an enabled primary WAN with a default route in the main table.");
    /* The pinned engine allocates its own tables and installs iif, mark,
     * backstop and source rules. Do not merge foreign policy routing with
     * those rules. IPv6 route6/rule6/ip6table entries stay independent. */
    uci_foreach_element(&network->sections, el) {
        struct uci_section *s = uci_to_section(el);
        bool route = !strcmp(s->type, "route");
        if (option_bool(ctx, s, "disabled", false)) continue;
        if (route && !mw_specific_route(ctx, s))
            return fail(e, 409, "multiwan_default_route", "Disable the static IPv4 default route or specify a valid non-default destination.");
        const char *table = option(ctx, s, "table", "");
        if (!strcmp(s->type, "rule") || !strcmp(s->type, "policy") || !strcmp(s->type, "table") ||
            uci_lookup_option(ctx, s, "ip4table") || uci_lookup_option(ctx, s, "ip4rule") ||
            ((route || !strcmp(s->type, "interface")) && uci_lookup_option(ctx, s, "table") &&
             strcmp(table, "main") && strcmp(table, "254")) ||
            (!strcmp(s->type, "device") && !strcmp(option(ctx, s, "type", ""), "vrf")))
            return fail(e, 409, "multiwan_policy_conflict", "Multi-WAN requires the main IPv4 routing table without other IPv4 policy rules.");
    }
    if (!lan_address(ctx, network, &ip, &mask, e)) return false;
    if (!strcmp(m->proto, "static") && ipv4_subnets_overlap(m->ip, m->mask, ip, mask))
        return invalid(e, "The WAN2 subnet overlaps the LAN.");
    if (!strcmp(proto, "static")) {
        const char *address = option(ctx, wan, "ipaddr", ""), *netmask = option(ctx, wan, "netmask", "");
        const char *gateway = option(ctx, wan, "gateway", "");
        if (!v_lan_pair(address, netmask) || !ipv4_unicast(gateway) || !host_ip_valid(gateway, address, netmask) ||
            ipv4_subnets_overlap(address, netmask, ip, mask))
            return fail(e, 409, "unsupported_wan", "Check the static primary WAN address, subnet and gateway.");
        if (!strcmp(m->proto, "static") && ipv4_subnets_overlap(address, netmask, m->ip, m->mask))
            return invalid(e, "Static WAN and WAN2 subnets must not overlap.");
        if (!strcmp(m->proto, "static") && !strcmp(gateway, m->gateway))
            return fail(e, 409, "wan2_gateway", "WAN and WAN2 must not use the same IPv4 gateway.");
    }
    struct mw_subnet_candidate candidate = {m->ip, m->mask, m->gateway};
    json_object *dump = ubus_call("network.interface", "dump");
    enum mw_subnets_result result = mw_subnets_check(dump, !uci_lookup_section(ctx, network, "wan2"),
        !strcmp(m->proto, "static") ? &candidate : NULL);
    json_object_put(dump);
    switch (result) {
    case MW_SUBNETS_OK: return true;
    case MW_SUBNETS_BAD_CANDIDATE: return invalid(e, "Check the proposed static WAN2 address, mask and gateway.");
    case MW_SUBNETS_DUP_GATEWAY: return fail(e, 409, "wan2_gateway", "WAN and WAN2 must not use the same IPv4 gateway.");
    case MW_SUBNETS_WAN_LAN:
    case MW_SUBNETS_WAN2_LAN:
    case MW_SUBNETS_WAN_PAIR: return fail(e, 409, "wan2_overlap", "WAN, WAN2 and LAN must use disjoint IPv4 subnets.");
    default: return fail(e, 409, "wan2_unverified", "Cannot verify current interface addresses and routes.");
    }
}

static bool mw_link_set(struct uci_context *ctx, struct uci_package *network, struct uci_section *second,
                        const struct mw_profile *m, struct api_error *e)
{
    struct uci_section *dev = uci_lookup_section(ctx, network, w2_device_section);
    bool pppoe = !strcmp(m->proto, "pppoe");
    /* Omitted fields may point into old UCI options. Preserve their values
     * across deletes, including moves between the PPP interface and VLAN. */
    char mtu[5], mac[18];
    strcpy(mtu, m->mtu);
    strcpy(mac, m->macaddr);
    if (pppoe && *mtu) {
        if (!set_option(ctx, second, "mtu", mtu, e)) return false;
    } else if (!delete_option(ctx, second, "mtu", e)) return false;

    if (!dev && (!w2_create(ctx, network, "device", w2_device_section, &dev, e) ||
                 !set_option(ctx, dev, "name", "eth0.3", e))) return false;
    return ((!pppoe && *mtu) ? set_option(ctx, dev, "mtu", mtu, e) : delete_option(ctx, dev, "mtu", e)) &&
           (*mac ? set_option(ctx, dev, "macaddr", mac, e) : delete_option(ctx, dev, "macaddr", e));
}

static bool mw_network_set(struct uci_context *ctx, struct uci_package *network, const struct mw_profile *m,
                           struct api_error *e)
{
    struct uci_section *wan = named_section(ctx, network, "wan", "interface");
    struct uci_section *second = named_section(ctx, network, "wan2", "interface");
    struct uci_section *v6 = named_section(ctx, network, "wan2v6", "interface");
    if (!wan) return mw_conflict(e);
    if (!m->enabled) {
        if (second) return mw_conflict(e);
        return !strcmp(m->original_metric, "absent") ? delete_option(ctx, wan, "metric", e) :
               set_option(ctx, wan, "metric", m->original_metric, e);
    }
    if (!second || strcmp(option(ctx, second, "r3g_wan2", ""), "1")) return mw_conflict(e);
    /* Keep both main-table defaults so mwan3 can mirror each into its
     * member table. Give unmarked IPv4 lookups the selected default. */
    const bool first = !strcmp(m->primary, "wan");
    if (!set_option(ctx, wan, "metric", first ? "10" : "20", e) ||
        !set_option(ctx, second, "metric", first ? "20" : "10", e) ||
        !set_option(ctx, second, "proto", m->proto, e) ||
        !set_option(ctx, second, "ipv6", w2_ipv6_parent_mode(ctx, v6, m->proto), e) ||
        !set_option(ctx, second, "peerdns", m->peerdns ? "1" : "0", e)) return false;
    /* netifd consumes dns/peerdns. r3g_dns remains the ordered ownership
     * record, not a dedicated resolver or a guarantee of per-line routing.
     * Policy-only saves must not activate old metadata-only DNS entries. */
    if (m->dns) {
        if (!replace_list(ctx, second, "r3g_dns", m->dns, e) ||
            !replace_list(ctx, second, "dns", m->dns, e)) return false;
    } else if (m->peerdns_provided) {
        struct uci_option *stored = uci_lookup_option(ctx, second, "r3g_dns");
        struct uci_element *el;
        if (!delete_option(ctx, second, "dns", e)) return false;
        if (stored) uci_foreach_element(&stored->v.list, el)
            if (!add_list(ctx, second, "dns", el->name, e)) return false;
    }
    if (w2_ipv6_selected(ctx, v6) &&
        !set_option(ctx, v6, "device", !strcmp(m->proto, "pppoe") ? "@wan2" : "eth0.3", e)) return false;
    if (!mw_link_set(ctx, network, second, m, e)) return false;
    struct uci_section *dev = uci_lookup_section(ctx, network, w2_device_section);
    if (dev && !set_option(ctx, dev, "ipv6", w2_ipv6_carrier_mode(ctx, v6, m->proto), e)) return false;
    if (!strcmp(m->proto, "static")) {
        if (!set_option(ctx, second, "ipaddr", m->ip, e) || !set_option(ctx, second, "netmask", m->mask, e) ||
            !set_option(ctx, second, "gateway", m->gateway, e)) return false;
    } else if (!delete_option(ctx, second, "ipaddr", e) || !delete_option(ctx, second, "netmask", e) ||
               !delete_option(ctx, second, "gateway", e)) return false;
    if (!strcmp(m->proto, "pppoe"))
        return set_option(ctx, second, "username", m->username, e) &&
               (m->password_clear ? delete_option(ctx, second, "password", e) :
                !m->password || set_option(ctx, second, "password", m->password, e));
    return delete_option(ctx, second, "username", e) && delete_option(ctx, second, "password", e);
}

static bool prepare_multiwan(struct uci_context *ctx, json_object *body, struct changes *ch, struct api_error *e)
{
    return fail(e, 409, "dsa_wan2_unverified", R3G_DSA_WAN2_REASON);
    struct mw_profile current, next = mw_defaults;
    struct uci_package *network, *firewall, *dhcp, *pkg;
    if (!mw_request(body, &next, e)) return false;
    if (ch->count || sizeof(ch->packages) / sizeof(ch->packages[0]) < 4)
        return fail(e, 500, "multiwan_transaction", "Multi-WAN requires a separate four-package transaction.");
    if (!(network = load_package(ctx, "network", e)) || !(firewall = load_package(ctx, "firewall", e)) ||
        !(dhcp = load_package(ctx, "dhcp", e)) || !(pkg = load_package(ctx, "mwan3", e))) return false;
    if (!mw_read(ctx, network, pkg, &current, e)) return false;
    if (next.enabled) {
        if (!next.peerdns_provided)
            next.peerdns = current.enabled ? current.peerdns : strcmp(next.proto, "static") != 0;
        if (next.peerdns && !strcmp(next.proto, "static"))
            return invalid(e, "Static WAN2 cannot negotiate peer DNS; disable automatic DNS and supply an IPv4 DNS address.");
        struct uci_section *second = uci_lookup_section(ctx, network, "wan2");
        bool has_dns = next.dns ? json_object_array_length(next.dns) != 0 :
                       second && uci_lookup_option(ctx, second, "r3g_dns") != NULL;
        /* Grandfather an unchanged old empty manual-DNS profile only when
         * neither DNS field nor its protocol is being edited. */
        bool preserve_empty = current.enabled && !current.peerdns && !next.peerdns_provided &&
                              !next.dns && !strcmp(next.proto, current.proto);
        if (!next.peerdns && !has_dns && !preserve_empty)
            return invalid(e, "WAN2 requires at least one manual IPv4 DNS address when automatic DNS is disabled.");
        if (!jget(body, "failover_wan")) next.failover_wan = current.failover_wan;
        if (!jget(body, "failover_wan2")) next.failover_wan2 = current.failover_wan2;
        if (!next.mtu) next.mtu = current.mtu;
        if (!next.macaddr) next.macaddr = current.macaddr;
        /* A legacy profile needs a committed carrier baseline before
         * applying overrides: netifd may retain settings of a removed device. */
        if (current.enabled && !uci_lookup_section(ctx, network, w2_device_section) &&
            (*next.mtu || *next.macaddr))
            return fail(e, 409, "wan2_device_migration", "Save WAN2 once with default MTU and MAC before applying custom values.");
        if (*next.mtu && !w2_mtu_valid(next.mtu, !strcmp(next.proto, "pppoe")))
            return invalid(e, "Clear or adjust the WAN2 MTU before switching to PPPoE (maximum 1492).");
        if (mw_mac_conflicts(ctx, network, next.macaddr))
            return fail(e, 409, "wan2_mac_conflict", "WAN2 must use a different MAC address from primary WAN and LAN.");
        if (current.enabled && strcmp(next.port, current.port))
            return fail(e, 409, "wan2_port_conflict", "Disable Multi-WAN before changing the WAN2 port.");
        /* An explicitly cleared managed PPPoE profile stays editable, including
         * policy-only saves. A new/protocol-switched profile must supply a
         * password or explicitly request clearing; omission is never clearing. */
        if (!strcmp(next.proto, "pppoe") && !next.password && !next.password_clear &&
            (!current.enabled || strcmp(current.proto, "pppoe")))
            return invalid(e, "Supply a password for a new WAN2 PPPoE profile.");
        if (!mw_installed()) return fail(e, 409, "multiwan_unavailable", "The mwan3-nft service or tracking tools are missing.");
        if (!mw_network_safe(ctx, network, &next, e)) return false;
    }
    /* wan2_switch inspects already-loaded wireless bindings. A missing
     * file must not strand a managed WAN2. path_exists treats permission
     * errors, symlinks and every error except ENOENT as present. */
    if (!load_optional_package(ctx, "wireless") &&
        (next.enabled || !current.enabled || path_exists("/etc/config/wireless")))
        return fail(e, 409, "multiwan_wireless", "Cannot verify the wireless network bindings.");
    next.legacy_probes = current.legacy_probes; /* policy writes always use the current schema */
    strcpy(next.original_metric, current.original_metric);
    if (!wan2_switch(ctx, network, firewall, dhcp, next.port, e) || !mw_network_set(ctx, network, &next, e) ||
        !mw_policy(ctx, pkg, &next, true, e)) return false;
    ch->packages[ch->count++] = network;
    ch->packages[ch->count++] = firewall;
    ch->packages[ch->count++] = dhcp;
    ch->packages[ch->count++] = pkg;
    return true;
}
