/* SPDX-License-Identifier: GPL-2.0-only */
/* Multi-WAN is the only direct save that changes four packages and moves a
 * physical access port across the trust boundary. Keep a durable undo record
 * until switch readback, fw4 and mwan3 have all succeeded. */
static bool mw_ports_match(const char *vid, unsigned expected)
{
    const char *const argv[] = {"/sbin/swconfig", "dev", "switch0", "vlan", vid, "get", "ports", NULL};
    char output[96], *save = NULL;
    unsigned found = 0;
    if (run_command(argv, output, sizeof(output), 2)) return false;
    for (char *word = strtok_r(output, " \t\r\n", &save); word; word = strtok_r(NULL, " \t\r\n", &save)) {
        unsigned bit;
        if (!strcmp(word, "6t")) bit = 1U << 6;
        else if (word[0] >= '1' && word[0] <= '3' && !word[1]) bit = 1U << (word[0] - '0');
        else return false;
        if (found & bit) return false;
        found |= bit;
    }
    return found == expected;
}

static bool mw_pvid_match(const char *port, char vid)
{
    const char *const argv[] = {"/sbin/swconfig", "dev", "switch0", "port", port, "get", "pvid", NULL};
    char output[16];
    return !run_command(argv, output, sizeof(output), 2) && output[0] == vid &&
           !output[1 + strspn(output + 1, " \t\r\n")];
}

static bool mw_readback(void)
{
    /* Do not call swconfig, infer a master, or manufacture target success. */
    return false;
    struct uci_context *ctx = uci_alloc_context();
    if (!ctx) return false;
    struct uci_package *network = load_optional_package(ctx, "network");
    const char *port = wan2_port(ctx, network);
    unsigned second = !*port ? 0 : 1U << (!strcmp(port, "lan1") ? 3 : 2);
    bool valid = network && (!!second == !!uci_lookup_section(ctx, network, "wan2"));
    uci_free_context(ctx);
    return valid && mw_ports_match("1", ((1U << 6) | (1U << 3) | (1U << 2)) & ~second) &&
           mw_ports_match("2", (1U << 6) | (1U << 1)) &&
           mw_ports_match("3", second ? (1U << 6) | second : 0) &&
           mw_pvid_match("1", '2') && mw_pvid_match("2", second == (1U << 2) ? '3' : '1') &&
           mw_pvid_match("3", second == (1U << 3) ? '3' : '1');
}

static bool mw_port_is_disconnected(struct uci_context *ctx, struct api_error *e)
{
    return fail(e, 409, "dsa_wan2_unverified", R3G_DSA_WAN2_REASON);
    struct uci_package *network = load_package(ctx, "network", e);
    if (!network) return false;
    const char *port = wan2_port(ctx, network);
    if (!*port) return !uci_lookup_section(ctx, network, "wan2") || mw_conflict(e);
    const bool lan1 = !strcmp(port, "lan1");
    const char *const argv[] = {"/sbin/swconfig", "dev", "switch0", "port",
                                lan1 ? "3" : "2", "get", "link", NULL};
    char output[96];
    if (!run_command(argv, output, sizeof(output), 2) &&
        !strcmp(output, lan1 ? "port:3 link:down\n" : "port:2 link:down\n")) return true;
    return fail(e, 409, "wan2_cable", "Disconnect the WAN2 cable and verify the port link is down before disabling Multi-WAN.");
}

static bool mw_service_readback(void)
{
    static const char *const argv[] = {"/bin/ubus", "-t", "3", "call", "service", "list", "{\"name\":\"mwan3\"}", NULL};
    static const char *const required[] = {"track_wan", "track_wan2", "rtmon_ipv4", NULL};
    const bool active = regular_config("/var/run/mwan3/active");
    char data[R3G_MAX_BODY + 1];
    struct uci_context *ctx = uci_alloc_context();
    if (!ctx) return false;
    struct uci_package *network = load_optional_package(ctx, "network");
    const bool wanted = network && *wan2_port(ctx, network);
    const bool matches = network && wanted == active && !path_exists("/var/run/mwan3/stopping") &&
                         (wanted || !path_exists("/var/run/mwan3/active"));
    uci_free_context(ctx);
    if (!matches || run_command(argv, data, sizeof(data), 4)) return false;
    json_object *services = parse_json_request(data, strlen(data));
    bool ok = services && json_object_is_type(services, json_type_object);
    json_object *service = jget(services, "mwan3"), *instances = jget(service, "instances");
    if (ok && wanted) {
        for (size_t i = 0; required[i]; i++) {
            json_object *instance = jget(instances, required[i]), *pid = jget(instance, "pid");
            if (!jbool(instance, "running", false) || !json_object_is_type(pid, json_type_int) ||
                json_object_get_int64(pid) < 2) { ok = false; break; }
        }
    } else if (ok && service) {
        ok = json_object_is_type(service, json_type_object) &&
             (!instances || (json_object_is_type(instances, json_type_object) && !json_object_object_length(instances)));
    }
    json_object_put(services);
    return ok;
}

static bool reload_multiwan(void)
{
    /* Boot/legacy recovery is not authority to restart a swconfig engine. */
    return false;
    const char *const net[] = {"/etc/init.d/network", "reload", NULL};
    const char *const dhcp[] = {"/etc/init.d/dnsmasq", "reload", NULL};
    const char *const fw[] = {"/sbin/fw4", "reload", NULL};
    const char *const engine[] = {"/etc/init.d/mwan3", "restart", NULL};
    bool intercept_reload;
    /* No uhttpd restart: the management address and bridge never move.
     * The pinned network init does not propagate every swconfig error.
     * Unified fixed53 DNS has no private outlet suspension prerequisite. */
    return !run_command(net, NULL, 0, 7) && mw_readback() &&
           prepare_dns_interception_bounded(&intercept_reload, 5) &&
           !run_command(fw, NULL, 0, 8) && !run_command(dhcp, NULL, 0, 5) &&
           !run_command(engine, NULL, 0, 14) && mw_service_readback();
}

static bool mw_can_detach(struct uci_context *ctx, struct api_error *e)
{
    struct uci_element *el;
    struct uci_package *ddns = load_package(ctx, "ddns", e);
    if (!ddns) return false;
    uci_foreach_element(&ddns->sections, el) {
        struct uci_section *s = uci_to_section(el);
        if (list_has(ctx, s, "interface", "wan2") || list_has(ctx, s, "ip_network", "wan2") ||
            list_has(ctx, s, "bind_network", "wan2"))
            return fail(e, 409, "wan2_ddns", "Remove WAN2 references from DDNS first.");
    }
    if (vpn_uses_wan2()) return fail(e, 409, "wan2_vpn", "Check VPN profiles and remove WAN2 references first.");
    json_object *policies = read_nat_policies(e);
    if (!policies) return false;
    json_object *rules = jget(policies, "rules");
    bool used = false;
    for (size_t i = 0; i < json_object_array_length(rules); ++i) {
        json_object *rule = json_object_array_get_idx(rules, i);
        if (!strcmp(jstr(rule, "ingress"), "wan2") || !strcmp(jstr(rule, "egress"), "wan2")) used = true;
    }
    json_object_put(policies);
    if (used) return fail(e, 409, "wan2_nat", "Remove WAN2 references from NAT policies first.");
    struct uci_package *upnp = load_package(ctx, "upnpd", e);
    if (!upnp) return false;
    uci_foreach_element(&upnp->sections, el)
        if (list_has(ctx, uci_to_section(el), "external_iface", "wan2"))
            return fail(e, 409, "wan2_upnp", "Change the UPnP external interface first.");
    return true;
}

static bool mw_backup(struct snapshot *snap)
{
    if (!runtime_directory() || !rollback_directory() || apply_is_pending()) return false;
    for (size_t i = 0; i < sizeof(snapshot_files) / sizeof(snapshot_files[0]); i++) {
        if (!snapshot_included(snap->kind, i)) continue;
        if (!regular_config(snapshot_files[i].live) ||
            !copy_private(snapshot_files[i].live, snapshot_files[i].saved)) return false;
        snap->present[i] = true;
    }
    return sync_directory(R3G_ROLLBACK) && save_marker(snap);
}

static json_object *set_multiwan(struct uci_context *ctx, json_object *body, struct api_error *e)
{
    fail(e, 409, "dsa_wan2_unverified", R3G_DSA_WAN2_REASON);
    return NULL;
    struct changes ch = {0};
    struct snapshot snap = {.kind = "multiwan", .created = monotime()};
    const char *const enabled[] = {"/etc/init.d/firewall", "enabled", NULL};
    bool on = jbool(body, "enabled", false);
    if (json_object_is_type(jget(body, "enabled"), json_type_boolean) && !on &&
        !mw_port_is_disconnected(ctx, e)) return NULL;
    if (!prepare_multiwan(ctx, body, &ch, e)) return NULL;
    if (!on && !mw_can_detach(ctx, e)) return NULL;
    if (!dns_prepare_multiwan(ctx, &ch, e)) return NULL;
    if (ch.count != 4 || run_command(enabled, NULL, 0, 3)) {
        fail(e, 409, "multiwan_firewall", "Multi-WAN requires an enabled firewall.");
        return NULL;
    }
    if (!mw_backup(&snap)) {
        fail(e, 500, "multiwan_backup", "Cannot save the rollback record. No UCI changes submitted.");
        return NULL;
    }
    bool committed = commit_changes(ctx, &ch, e);
    if (!committed) {
        /* A commit error may follow any of the four durable package writes.
         * Preserve the existing undo record and original error for recovery;
         * a retired DNS stop flag is not proof that nothing was committed.
         * Do not reload or automatically resubmit writes from unknown state. */
        return NULL;
    }
    if (committed && reload_multiwan()) {
        snap.confirmed = true;
        if (save_marker(&snap) && finish_snapshot_dns(snap.kind)) {
            json_object *out = json_object_new_object();
            add_bool(out, "applied", true);
            return out;
        }
        fail(e, 500, "commit_failed_may_be_applied", "Check WAN2 state and recovery before connecting a cable.");
        return NULL;
    }
    if (restore_snapshot() && reload_multiwan() && finish_snapshot_dns(snap.kind))
        fail(e, 500, "multiwan_restored", "Multi-WAN apply failed; previous configuration restored.");
    else
        fail(e, 500, "multiwan_recovery", "Recovery incomplete. Keep WAN2 disconnected and check the router.");
    return NULL;
}
