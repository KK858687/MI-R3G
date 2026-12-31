/* SPDX-License-Identifier: GPL-2.0-only */
/* Current page contract. Saved policy/configuration is not runtime evidence. */
static json_object *dns_page_groups(struct uci_context *, struct uci_package *, struct api_error *);
static bool dns_page_addresses_match(json_object *);

static bool dns_fixed_architecture(void)
{
    struct api_error ignored = {0};
    struct uci_context *ctx = uci_alloc_context();
    struct uci_package *sd, *dhcp;
    struct uci_section *sm, *dm;
    bool fixed = false;
    if (!ctx) return false;
    sd = load_optional_package(ctx, "smartdns"); dhcp = load_optional_package(ctx, "dhcp");
    sm = sd ? smartdns_main_section(ctx, sd, &ignored) : NULL;
    dm = dhcp ? dnsmasq_main_section(dhcp, &ignored) : NULL;
    fixed = sm && dm && !strcmp(option(ctx, sm, "enabled", ""), "1") &&
            !strcmp(option(ctx, sm, "port", ""), "53") &&
            !strcmp(option(ctx, sm, "auto_set_dnsmasq", ""), "0") &&
            !strcmp(option(ctx, dm, "port", ""), "0");
    uci_free_context(ctx); return fixed;
}

static bool dns_page_dhcp_ready(struct uci_context *ctx, struct uci_section *main)
{
    /* Same single DHCP completion marker as 96/S18 and main's adopted init.
     * Outlet retirement above deliberately does NOT depend on marker readiness. */
    return main && !strcmp(option(ctx, main, "port", ""), "0") &&
           !strcmp(option(ctx, main, "localuse", ""), "0") &&
           !strcmp(option(ctx, main, "noresolv", ""), "1") &&
           !strcmp(option(ctx, main, "r3g_fixed53_bootstrap", ""), "1");
}

static bool dns_fixed_snapshot_compatible(const struct snapshot *snap)
{
    struct uci_context *ctx;
    struct api_error ignored = {0};
    bool ok = true;
    if (!dns_fixed_architecture()) return true;
    ctx = uci_alloc_context(); if (!ctx) return false;
    for (size_t i = 3; ok && i <= 5; i += 2) {
        struct uci_package *p = NULL;
        struct uci_section *s;
        if (!snapshot_included(snap->kind, i)) continue;
        if (!snap->present[i]) {
            /* Old page v5 did not include DHCP. Other absent service files
             * would be unlinked by restore_snapshot(), violating fixed53. */
            ok = i == 3 && !strcmp(snap->kind, DNS_PAGE_KIND);
            continue;
        }
        if (uci_load(ctx, snapshot_files[i].saved, &p) != UCI_OK || !p) { ok = false; break; }
        s = i == 3 ? dnsmasq_main_section(p, &ignored) : smartdns_main_section(ctx, p, &ignored);
        ok = i == 3 ? dns_page_dhcp_ready(ctx, s) : s && !strcmp(option(ctx, s, "port", ""), "53");
        if (ok && i == 5) ok = !strcmp(option(ctx, s, "enabled", ""), "1") &&
                              !strcmp(option(ctx, s, "auto_set_dnsmasq", ""), "0");
    }
    uci_free_context(ctx); return ok;
}

static bool dns_page_bool(struct uci_context *ctx, struct uci_section *main,
                           const char *key, json_object *out, const char *field,
                           struct api_error *e)
{
    bool value;
    if (!uci_lookup_option(ctx, main, key)) {
        json_object_object_add(out, field, NULL);
        return true;
    }
    if (!dns_option_bool(ctx, main, key, false, &value, e)) return false;
    add_bool(out, field, value);
    return true;
}

static bool dns_page_integer(struct uci_context *ctx, struct uci_section *main,
                              const char *key, json_object *out, const char *field,
                              uint64_t max, struct api_error *e)
{
    struct uci_option *value = uci_lookup_option(ctx, main, key);
    uint64_t number;
    if (!value) { json_object_object_add(out, field, NULL); return true; }
    if (value->type != UCI_TYPE_STRING || !decimal(value->v.string, max, &number))
        return fail(e, 409, "unsupported_dns", "A saved DNS integer is malformed or outside the page limit.");
    add_int(out, field, (int64_t)number);
    return true;
}

static bool dns_page_text(struct uci_context *ctx, struct uci_section *section,
                           const char *key, json_object *out, const char *field,
                           size_t limit, struct api_error *e)
{
    struct uci_option *value = uci_lookup_option(ctx, section, key);
    if (value && (value->type != UCI_TYPE_STRING || !v_clean_string(value->v.string, 0, limit)))
        return fail(e, 409, "unsupported_dns", "A saved DNS text option is malformed or exceeds its limit.");
    add_string(out, field, value ? value->v.string : "");
    return true;
}

static void dns_page_rule_values(const char *text, json_object *out)
{
    /* Only exact legacy-generated preference directives override these saved
     * UCI values. Other lines are preserved, never interpreted as health. */
    for (const char *line = text; *line;) {
        const char *end = strchr(line, '\n');
        size_t n = end ? (size_t)(end - line) : strlen(line);
        if (n == 17 && !memcmp(line, "serve-expired yes", 17)) add_bool(out, "serve_expired", true);
        if (n == 16 && !memcmp(line, "serve-expired no", 16)) add_bool(out, "serve_expired", false);
        if (n == 26 && !memcmp(line, "dualstack-ip-selection yes", 26)) add_bool(out, "dualstack_effective", true);
        if (n == 25 && !memcmp(line, "dualstack-ip-selection no", 25)) add_bool(out, "dualstack_effective", false);
        if (!end) break;
        line = end + 1;
    }
}

static json_object *dns_page_get(struct uci_context *ctx, struct api_error *e)
{
    static const char *const writes[] = { "cache_size", "serve_expired", "block_aaaa", "dualstack",
        "upstreams", "force_proxy", "overrides", "rules", "intercept", NULL };
    struct uci_package *smartdns = load_optional_package(ctx, "smartdns");
    struct uci_package *dhcp = load_optional_package(ctx, "dhcp");
    struct uci_section *main, *dnsmasq;
    struct uci_element *el;
    json_object *out = dns_lists_get(ctx, e), *servers, *rules, *overrides, *fields;
    size_t total = 0, active = 0;
    const char *transport = NULL;
    char text[MAX_DNS_RULE_TEXT + 1];
    bool enabled = false;
    size_t proxies = 0;
    if (!out) return NULL;
    main = smartdns ? smartdns_main_section(ctx, smartdns, e) : NULL;
    if (!main || !dhcp) goto bad;
    dnsmasq = dnsmasq_main_section(dhcp, e);
    if (!dnsmasq) goto bad;
    add_string(out, "contract", "fixed53-page-v2");
    add_bool(out, "fixed_service", true); /* Build policy, not an installation claim. */
    add_bool(out, "runtime_verified", false);
    if (!dns_option_bool(ctx, main, "enabled", false, &enabled, e)) goto bad;
    add_bool(out, "service_enabled", enabled);
    if (!dns_page_integer(ctx, main, "port", out, "listen_port", 65535, e) ||
        !dns_page_integer(ctx, main, "cache_size", out, "cache_size", 65535, e) ||
        !dns_page_bool(ctx, main, "serve_expired", out, "serve_expired", e) ||
        !dns_page_bool(ctx, main, "force_aaaa_soa", out, "block_aaaa", e) ||
        !dns_page_bool(ctx, main, "dualstack_ip_selection", out, "dualstack_effective", e) ||
        !dns_page_bool(ctx, main, uci_lookup_option(ctx, main, "r3g_dualstack")
                       ? "r3g_dualstack" : "dualstack_ip_selection", out, "dualstack", e)) goto bad;
    add_bool(out, "service_configured", !strcmp(option(ctx, main, "enabled", ""), "1") &&
             !strcmp(option(ctx, main, "port", ""), "53") &&
             !strcmp(option(ctx, main, "auto_set_dnsmasq", ""), "0") &&
             dns_page_dhcp_ready(ctx, dnsmasq));
    if (path_exists(R3G_SMARTDNS_RULES)) {
        if (!safe_fixed_directory("/etc/smartdns/conf.d") ||
            !read_text(R3G_SMARTDNS_RULES, text, sizeof(text))) goto bad;
        if (list_has(ctx, main, "conf_files", R3G_SMARTDNS_RULES) ||
            !strcmp(option(ctx, main, "conf_files", ""), R3G_SMARTDNS_RULES))
            dns_page_rule_values(text, out);
    }
    servers = json_object_new_array(); json_object_object_add(out, "upstreams", servers);
    uci_foreach_element(&smartdns->sections, el) {
        struct uci_section *server = uci_to_section(el);
        json_object *row;
        bool on, proxy, excluded, nocert;
        const char *type;
        if (strcmp(server->type, "server")) continue;
        if (++total > 64) { fail(e, 409, "too_many_dns_upstreams", "At most 64 saved upstream rows can be displayed."); goto bad; }
        row = json_object_new_object(); json_object_array_add(servers, row);
        add_string(row, "id", server->e.name);
        if (!dns_option_bool(ctx, server, "enabled", true, &on, e) ||
            !dns_option_bool(ctx, server, "use_proxy", false, &proxy, e) ||
            !dns_option_bool(ctx, server, "exclude_default_group", false, &excluded, e) ||
            !dns_option_bool(ctx, server, "no_check_certificate", false, &nocert, e) ||
            !dns_page_text(ctx, server, "ip", row, "address", 512, e) ||
            !dns_page_text(ctx, server, "type", row, "type", 32, e) ||
            !dns_page_text(ctx, server, "port", row, "port", 16, e) ||
            !dns_page_text(ctx, server, "server_group", row, "group", 1023, e) ||
            !dns_page_text(ctx, server, "r3g_outlet", row, "saved_outlet", 16, e)) goto bad;
        add_bool(row, "enabled", on); add_bool(row, "use_proxy", proxy);
        add_bool(row, "excluded", excluded);
        if (!*jstr(row, "type")) add_string(row, "type", "udp");
        add_bool(row, "editable", !strcmp(jstr(row, "type"), "udp") ||
                 (!strcmp(jstr(row, "type"), "https") && !nocert));
        if (!on) continue;
        if (proxy) proxies++;
        type = jstr(row, "type"); if (!*type) type = "unspecified";
        if (!active++) transport = type;
        else if (strcmp(transport, type)) transport = "mixed";
    }
    add_string(out, "upstream_source", active ? "configured" : "system-resolver");
    add_string(out, "transport", transport ? transport : "system-resolver");
    if (proxies && proxies != active) json_object_object_add(out, "force_proxy", NULL);
    else add_bool(out, "force_proxy", active && proxies == active);
    add_bool(out, "proxy_configured", *option(ctx, main, "proxy_server", "") != 0);
    fields = dns_page_groups(ctx, smartdns, e);
    if (!fields) goto bad;
    json_object_object_add(out, "groups", fields);
    add_string(out, "system_resolver_file", "/tmp/resolv.conf.d/resolv.conf.auto"); /* Frozen Piku init input, not libc resolver. */
    if (!dns_page_bool(ctx, dnsmasq, "r3g_dns_intercept", out, "intercept", e)) goto bad;
    add_bool(out, "filter_linked", dns_lists_filter_linked(ctx, main));
    rules = json_object_new_array(); json_object_object_add(out, "rules", rules);
    if (!dns_rules_get(rules, false, e) || !dns_rule_names_get(ctx, main, rules, e)) goto bad;
    overrides = json_object_new_array(); json_object_object_add(out, "overrides", overrides);
    if (!dns_overrides_get(ctx, dhcp, overrides, e)) goto bad;
    add_string(out, "overrides_status", list_has(ctx, main, "conf_files", R3G_SMARTDNS_RULES) &&
               dns_lists_filter_linked(ctx, main) && dns_page_addresses_match(overrides)
               ? "managed-smartdns-include" : "stored-dhcp-records-not-migrated");
    add_string(out, "rules_status", "saved-managed-file-not-runtime-verified");
    fields = json_object_new_array(); json_object_object_add(out, "writable_fields", fields);
    for (size_t i = 0; writes[i]; i++) json_object_array_add(fields, json_object_new_string(writes[i]));
    for (size_t i = 0; i < sizeof(dns_subscriptions) / sizeof(dns_subscriptions[0]); i++) {
        json_object_array_add(fields, json_object_new_string(dns_subscriptions[i].field));
        json_object_array_add(fields, json_object_new_string(dns_subscriptions[i].legacy));
    }
    for (size_t i = 0; i < sizeof(dns_filter_fields) / sizeof(dns_filter_fields[0]); i++)
        json_object_array_add(fields, json_object_new_string(dns_filter_fields[i].field));
    return out;
bad:
    if (!e || !e->status) fail(e, 409, "dns_page_unavailable", "Stored DNS page data cannot be read completely and safely.");
    json_object_put(out); return NULL;
}

static bool dns_page_prepare_settings(struct uci_context *ctx, struct uci_section *main,
                                       json_object *body, struct changes *ch, struct api_error *e)
{
    json_object *value;
    bool block = false, dual = false, expired = false;
    bool has_block = json_object_object_get_ex(body, "block_aaaa", &value);
    bool has_dual = json_object_object_get_ex(body, "dualstack", &value);
    bool has_expired = json_object_object_get_ex(body, "serve_expired", &value);
    bool has_cache = json_object_object_get_ex(body, "cache_size", &value);
    char old[MAX_DNS_RULE_TEXT + 1] = "", number[24];
    size_t used = 0;
    int64_t cache;
    if (!has_block && !has_dual && !has_expired && !has_cache) return true;
    ch->dns_page_settings = true;
    if ((has_block && !bool_field(body, "block_aaaa", false, &block, e)) ||
        (has_dual && !bool_field(body, "dualstack", false, &dual, e)) ||
        (has_expired && !bool_field(body, "serve_expired", false, &expired, e))) return false;
    if (has_cache) {
        if (!int_field(body, "cache_size", 0, &cache, e)) return false;
        if (cache < 0 || cache > 65535) return invalid(e, "DNS cache size must be 0 to 65535.");
    }
    if ((has_block || has_dual) && !has_block &&
        !dns_option_bool(ctx, main, "force_aaaa_soa", false, &block, e)) return false;
    if ((has_block || has_dual) && !has_dual && !dns_option_bool(ctx, main,
            uci_lookup_option(ctx, main, "r3g_dualstack") ? "r3g_dualstack" : "dualstack_ip_selection", false, &dual, e)) return false;
    if (has_block || has_dual || has_expired) {
        /* Exact explicit directives keep the old generated file from overriding
         * new UCI preferences. Do not regenerate domain forwarding/overrides. */
        if ((!list_has(ctx, main, "conf_files", R3G_SMARTDNS_RULES) &&
             strcmp(option(ctx, main, "conf_files", ""), R3G_SMARTDNS_RULES)) ||
            !safe_fixed_directory("/etc/smartdns/conf.d") ||
            (!ch->dns_rules_set && (!regular_config(R3G_SMARTDNS_RULES) || !read_text(R3G_SMARTDNS_RULES, old, sizeof(old)))))
            return fail(e, 409, "dns_page_settings_unwired", "The existing preference/rule include must be wired before these DNS settings can be saved.");
        if (ch->dns_rules_set) snprintf(old, sizeof(old), "%s", ch->dns_rules);
        for (const char *line = old; *line;) {
            const char *end = strchr(line, '\n');
            size_t length = end ? (size_t)(end - line) : strlen(line);
            bool skip = (has_expired && ((length == 17 && !memcmp(line, "serve-expired yes", 17)) ||
                         (length == 16 && !memcmp(line, "serve-expired no", 16)))) ||
                        ((has_block || has_dual) && ((length == 26 && !memcmp(line, "dualstack-ip-selection yes", 26)) ||
                         (length == 25 && !memcmp(line, "dualstack-ip-selection no", 25))));
            size_t take = length + (end ? 1 : 0);
            if (!skip) {
                if (used + take + 80 >= sizeof(ch->dns_rules)) return invalid(e, "DNS preference file exceeds its existing limit.");
                memcpy(ch->dns_rules + used, line, take); used += take;
            }
            if (!end) break;
            line = end + 1;
        }
        if (used && ch->dns_rules[used - 1] != '\n') ch->dns_rules[used++] = '\n';
        if (has_expired) used += (size_t)snprintf(ch->dns_rules + used, sizeof(ch->dns_rules) - used,
                                                "serve-expired %s\n", expired ? "yes" : "no");
        if (has_block || has_dual) used += (size_t)snprintf(ch->dns_rules + used, sizeof(ch->dns_rules) - used,
                                                         "dualstack-ip-selection %s\n", dual && !block ? "yes" : "no");
        ch->dns_rules[used] = 0; ch->dns_rules_set = true;
    }
    if (has_cache) {
        snprintf(number, sizeof(number), "%lld", (long long)cache);
        if (!set_option(ctx, main, "cache_size", number, e)) return false;
    }
    if (has_expired && !set_option(ctx, main, "serve_expired", expired ? "1" : "0", e)) return false;
    if (has_block && !set_option(ctx, main, "force_aaaa_soa", block ? "1" : "0", e)) return false;
    if (has_dual && !set_option(ctx, main, "r3g_dualstack", dual ? "1" : "0", e)) return false;
    if ((has_dual || has_block) && !set_option(ctx, main, "dualstack_ip_selection", dual && !block ? "1" : "0", e)) return false;
    return true;
}

static json_object *dns_page_groups(struct uci_context *ctx, struct uci_package *sd, struct api_error *e)
{
    json_object *groups = json_object_new_array();
    struct uci_element *el;
    json_object_array_add(groups, json_object_new_string("default"));
    uci_foreach_element(&sd->sections, el) {
        struct uci_section *server = uci_to_section(el);
        const char *group;
        bool active;
        bool found = false;
        if (strcmp(server->type, "server")) continue;
        if (!dns_option_bool(ctx, server, "enabled", true, &active, e)) goto bad;
        if (!active) continue;
        if (uci_lookup_option(ctx, server, "server_group") &&
            !dns_option_string(ctx, server, "server_group", &group, e)) goto bad;
        group = option(ctx, server, "server_group", "");
        if (!*group) continue;
        /* The reviewed init emits one native -group argument, not a list of
         * independently selectable groups. Preserve unfamiliar syntax. */
        if (strlen(group) > 63 || !v_identifier(group)) goto invalid_group;
        for (size_t i = 0; i < json_object_array_length(groups); i++)
            if (!strcmp(group, json_object_get_string(json_object_array_get_idx(groups, i)))) found = true;
        if (!found) json_object_array_add(groups, json_object_new_string(group));
        if (json_object_array_length(groups) > 64) goto invalid_group;
    }
    return groups;
invalid_group:
    fail(e, 409, "dns_group_unmanaged", "Saved server groups are not bounded identifiers; they were preserved, not rewritten.");
bad:
    json_object_put(groups); return NULL;
}

static bool dns_page_addresses_match(json_object *overrides)
{
    char text[MAX_DNS_RULE_TEXT + 1], expected[MAX_DNS_RULE_TEXT];
    const char *begin, *end;
    size_t used = 0;
    if (!read_text(R3G_SMARTDNS_RULES, text, sizeof(text))) return false;
    begin = strstr(text, "# r3g-ui-overrides-begin\n");
    if (!begin) return json_object_array_length(overrides) == 0;
    begin += sizeof("# r3g-ui-overrides-begin\n") - 1;
    end = strstr(begin, "# r3g-ui-overrides-end");
    if (!end || strstr(end + 1, "# r3g-ui-overrides-begin")) return false;
    for (size_t i = 0; i < json_object_array_length(overrides); i++) {
        json_object *row = json_object_array_get_idx(overrides, i);
        int n = snprintf(expected + used, sizeof(expected) - used, "address /%s/%s\n", jstr(row, "domain"), jstr(row, "ip"));
        if (n < 0 || (size_t)n >= sizeof(expected) - used) return false;
        used += (size_t)n;
    }
    return (size_t)(end - begin) == used && !memcmp(begin, expected, used);
}

static bool dns_page_include(struct uci_context *ctx, struct uci_section *main, struct changes *ch, struct api_error *e)
{
    struct uci_option *files = uci_lookup_option(ctx, main, "conf_files");
    bool linked = list_has(ctx, main, "conf_files", R3G_SMARTDNS_RULES);
    char single[512] = "";
    size_t used;
    size_t filter_links = 0, rule_links = 0;
    struct uci_element *el;
    if (!path_exists("/etc/smartdns/conf.d") &&
        (!ensure_private_dir("/etc/smartdns/conf.d") || !sync_directory("/etc/smartdns")))
        return fail(e, 500, "dns_include_directory_failed", "Cannot create the one fixed managed include directory.");
    if (!safe_fixed_directory("/etc/smartdns/conf.d"))
        return fail(e, 409, "dns_page_settings_unwired", "The existing SmartDNS conf.d directory is unsafe or missing.");
    if (!ch->dns_rules_set) {
        ch->dns_rules[0] = 0;
        if (path_exists(R3G_SMARTDNS_RULES) && (!regular_config(R3G_SMARTDNS_RULES) ||
            !read_text(R3G_SMARTDNS_RULES, ch->dns_rules, sizeof(ch->dns_rules))))
            return fail(e, 409, "unsupported_dns_rules", "The existing managed file cannot be preserved safely.");
    }
    {
        if (files && files->type == UCI_TYPE_STRING) {
            if (strlen(files->v.string) >= sizeof(single) || strpbrk(files->v.string, " \t\r\n"))
                return fail(e, 409, "dns_include_unmanaged", "Preserve an ambiguous string conf_files value for explicit integration.");
            snprintf(single, sizeof(single), "%s", files->v.string);
            if (!delete_option(ctx, main, "conf_files", e) || (*single && !add_list(ctx, main, "conf_files", single, e))) return false;
        } else if (files && files->type != UCI_TYPE_LIST) return invalid(e, "Malformed SmartDNS includes.");
        if (!linked && !add_list(ctx, main, "conf_files", R3G_SMARTDNS_RULES, e)) return false;
    }
    files = uci_lookup_option(ctx, main, "conf_files");
    if (files && files->type == UCI_TYPE_LIST) {
        uci_foreach_element(&files->v.list, el) {
            if (!strcmp(el->name, DNS_FILTER_CONF)) filter_links++;
            if (!strcmp(el->name, R3G_SMARTDNS_RULES)) rule_links++;
        }
    } else if (files && files->type == UCI_TYPE_STRING) {
        filter_links = !strcmp(files->v.string, DNS_FILTER_CONF);
        rule_links = !strcmp(files->v.string, R3G_SMARTDNS_RULES);
    }
    for (const char *line = ch->dns_rules; *line;) {
        const char *end = strchr(line, '\n'); size_t n = end ? (size_t)(end - line) : strlen(line);
        if (n == sizeof(DNS_FILTER_INCLUDE) - 1 && !memcmp(line, DNS_FILTER_INCLUDE, n)) filter_links++;
        if (!end) break;
        line = end + 1;
    }
    if (rule_links != 1 || filter_links > 1)
        return fail(e, 409, "dns_include_unmanaged", "Duplicate managed/filter include links are preserved and refused.");
    if (!filter_links) {
        used = strlen(ch->dns_rules);
        if (used + sizeof(DNS_FILTER_INCLUDE) + 2 >= sizeof(ch->dns_rules)) return invalid(e, "Managed DNS file is full.");
        if (used && ch->dns_rules[used - 1] != '\n') ch->dns_rules[used++] = '\n';
        snprintf(ch->dns_rules + used, sizeof(ch->dns_rules) - used, "%s\n", DNS_FILTER_INCLUDE);
    }
    ch->dns_rules_set = true; ch->dns_page_settings = true;
    return true;
}

static bool dns_page_saved_address(const char *raw, const char *address)
{
    while (*raw) {
        const char *start;
        char host[INET6_ADDRSTRLEN];
        size_t n;
        while (isspace((unsigned char)*raw)) raw++;
        start = raw;
        while (*raw && !isspace((unsigned char)*raw)) raw++;
        n = (size_t)(raw - start);
        for (size_t i = 0; i < n; i++) if (start[i] == '/') { n = i; break; }
        if (!n || n >= sizeof(host)) continue;
        memcpy(host, start, n); host[n] = 0;
        if (dns_upstream_equal(address, host, false)) return true;
    }
    return false;
}

static bool dns_page_no_loop(struct uci_context *ctx, const char *address, struct api_error *e)
{
    struct uci_package *network = load_optional_package(ctx, "network");
    struct uci_element *el;
    if (!dns_unicast(address)) return invalid(e, "UDP upstreams must be non-loopback unicast addresses.");
    if (!network) return fail(e, 409, "dns_network_unavailable", "Cannot exclude this router's saved addresses.");
    uci_foreach_element(&network->sections, el) {
        struct uci_section *iface = uci_to_section(el);
        struct uci_option *addresses;
        struct uci_element *item;
        bool self = false;
        if (strcmp(iface->type, "interface")) continue;
        addresses = uci_lookup_option(ctx, iface, strchr(address, ':') ? "ip6addr" : "ipaddr");
        if (!addresses) continue;
        if (addresses->type == UCI_TYPE_STRING) self = dns_page_saved_address(addresses->v.string, address);
        else if (addresses->type == UCI_TYPE_LIST) {
            uci_foreach_element(&addresses->v.list, item)
                if (dns_page_saved_address(item->name, address)) self = true;
        } else return fail(e, 409, "dns_network_unavailable", "Saved interface addresses cannot be interpreted safely.");
        if (self)
            return fail(e, 409, "dns_upstream_loop", "A DNS upstream cannot point back to this router's saved address.");
    }
    return true;
}

static bool dns_page_servers(struct uci_context *ctx, struct uci_package *sd, struct uci_section *main,
                              json_object *body, struct api_error *e)
{
    static const char *const keys[] = { "id", "address", "type", "group", "remove", NULL };
    json_object *array, *v;
    struct uci_element *el;
    bool supplied = json_object_object_get_ex(body, "upstreams", &array), proxy;
    size_t total = 0;
    /* This path commits a complete UCI export with overwrite=true. Make the
     * existing generated names explicit before any removal, so deleting an
     * earlier row cannot renumber/reuse another row's ID on readback. Keep
     * every option and the current name; no server is reconstructed. */
    uci_foreach_element(&sd->sections, el) {
        struct uci_section *server = uci_to_section(el);
        if (strcmp(server->type, "server")) continue;
        if (strlen(server->e.name) > 63 || !v_identifier(server->e.name))
            return fail(e, 409, "dns_upstream_changed", "A saved server name is outside the stable page ID format.");
        server->anonymous = false;
    }
    if (supplied) {
        if (!array || !json_object_is_type(array, json_type_array) || json_object_array_length(array) > 4)
            return invalid(e, "Submit at most four explicit upstream row changes; omitted rows are preserved.");
        for (size_t i = 0; i < json_object_array_length(array); i++) {
            json_object *row = json_object_array_get_idx(array, i);
            const char *id, *address, *type, *group;
            char address_copy[513], type_copy[33];
            struct uci_section *server = NULL;
            bool remove = false;
            if (!object_keys(row, keys, e) || !string_field(row, "id", "", &id, e) ||
                !bool_field(row, "remove", false, &remove, e)) return false;
            for (size_t j = 0; *id && j < i; j++)
                if (!strcmp(id, jstr(json_object_array_get_idx(array, j), "id"))) return invalid(e, "Duplicate upstream row ID.");
            if (*id && (!v_identifier(id) || !(server = uci_lookup_section(ctx, sd, id)) || strcmp(server->type, "server")))
                return fail(e, 409, "dns_upstream_changed", "An upstream row no longer exists; reread before saving.");
            if (server) {
                const char *stored = option(ctx, server, "type", "udp");
                bool nocert;
                if (!*stored) stored = "udp";
                if (!dns_option_bool(ctx, server, "no_check_certificate", false, &nocert, e)) return false;
                if ((strcmp(stored, "udp") && strcmp(stored, "https")) || (!strcmp(stored, "https") && nocert))
                    return fail(e, 409, "dns_upstream_transport_preserved", "An unsupported or no-check-certificate saved row is preserved, not edited or removed by this page.");
            }
            if (remove) {
                if (!server || json_object_object_length(row) != 2) return invalid(e, "Removal requires only an existing id and remove=true.");
                if (!delete_section(ctx, server, e)) return false;
                continue;
            }
            if (!string_field(row, "address", server ? option(ctx, server, "ip", "") : "", &address, e) ||
                !string_field(row, "type", server ? option(ctx, server, "type", "udp") : "udp", &type, e)) return false;
            if (strlen(address) >= sizeof(address_copy) || strlen(type) >= sizeof(type_copy)) return invalid(e, "Upstream value exceeds its limit.");
            snprintf(address_copy, sizeof(address_copy), "%s", address);
            snprintf(type_copy, sizeof(type_copy), "%s", type);
            address = address_copy; type = type_copy;
            if (strcmp(type, "udp") && strcmp(type, "https"))
                return fail(e, 409, "dns_upstream_transport_preserved", "Only existing-page UDP/DoH edits are accepted; other stored transports are preserved.");
            if ((!strcmp(type, "udp") && !dns_page_no_loop(ctx, address, e)) ||
                (!strcmp(type, "https") && !dns_https_endpoint(address)))
                return e && e->status ? false : invalid(e, "DoH requires a valid HTTPS endpoint.");
            if (server && strcmp(type, option(ctx, server, "type", "udp")) && *option(ctx, server, "port", ""))
                return fail(e, 409, "dns_upstream_port_preserved", "An explicit saved port cannot be silently reinterpreted by a protocol change.");
            if (server && !strcmp(type, "https") && option_bool(ctx, server, "no_check_certificate", false))
                return fail(e, 409, "dns_tls_verification_required", "An inherited no-check-certificate server is not edited through this page.");
            if (!server && uci_add_section(ctx, sd, "server", &server) != UCI_OK) return fail(e, 500, "uci_set_failed", "Cannot create upstream.");
            server->anonymous = false;
            if (!*id && (!set_option(ctx, server, "enabled", "1", e) || !set_option(ctx, server, "set_mark", DNS_UPSTREAM_MARK, e))) return false;
            if (!set_option(ctx, server, "ip", address, e) || !set_option(ctx, server, "type", type, e)) return false;
            if (json_object_object_get_ex(row, "group", &v)) {
                if (!string_value(v, &group, e) || (*group && !v_identifier(group))) return invalid(e, "Group must be an identifier or empty.");
                if (!set_option(ctx, server, "server_group", group, e)) return false;
            }
        }
    }
    if (json_object_object_get_ex(body, "force_proxy", &v)) {
        size_t active = 0;
        if (!bool_field(body, "force_proxy", false, &proxy, e)) return false;
        if (proxy && !*option(ctx, main, "proxy_server", "")) return fail(e, 409, "dns_proxy_unavailable", "Configure a real native proxy before enabling upstream proxy use.");
        uci_foreach_element(&sd->sections, el) {
            struct uci_section *server = uci_to_section(el);
            bool enabled;
            if (strcmp(server->type, "server")) continue;
            if (!dns_option_bool(ctx, server, "enabled", true, &enabled, e)) return false;
            if (!enabled) continue;
            active++;
            if (!set_option(ctx, server, "use_proxy", proxy ? "1" : "0", e)) return false;
        }
        if (proxy && !active) return fail(e, 409, "dns_proxy_unavailable", "Automatic WAN DNS is not implicitly proxied; configure an explicit upstream first.");
    }
    /* Retire only exact project-owned old WAN marks; preserve foreign policy. */
    uci_foreach_element(&sd->sections, el) {
        struct uci_section *server = uci_to_section(el);
        const char *mark;
        if (!strcmp(server->type, "server") && ++total > 64)
            return invalid(e, "At most 64 saved upstream rows can be retained by this page.");
        if (strcmp(server->type, "server") || strcmp(option(ctx, server, "r3g_managed", ""), "1")) continue;
        mark = option(ctx, server, "set_mark", "");
        if (!strcmp(mark, DNS_WAN_MARK) || !strcmp(mark, DNS_WAN2_MARK)) {
            if (!set_option(ctx, server, "set_mark", DNS_UPSTREAM_MARK, e) ||
                !set_option(ctx, server, "r3g_outlet", "auto", e)) return false;
        }
    }
    return true;
}

static bool dns_page_full_prepare(struct uci_context *ctx, struct uci_package *sd,
                                   struct uci_section *main, json_object *body,
                                   struct changes *ch, struct api_error *e)
{
    static const char *const rulekeys[] = { "name", "domain", "mode", "target", NULL };
    struct uci_package *dhcp = load_optional_package(ctx, "dhcp");
    struct uci_section *dm = dhcp ? dnsmasq_main_section(dhcp, e) : NULL;
    struct dns_override_value values[MAX_DNS_OVERRIDES];
    size_t count = 0, used = 0;
    json_object *rules, *overrides, *owned_overrides = NULL, *current = NULL, *groups = NULL;
    bool rules_supplied = json_object_object_get_ex(body, "rules", &rules);
    bool overrides_supplied = json_object_object_get_ex(body, "overrides", &overrides);
    bool in_addresses = false, intercept;
    char old[MAX_DNS_RULE_TEXT];
    if (!dns_page_dhcp_ready(ctx, dm)) return fail(e, 409, "dns_fixed_service_invariant", "The completed DHCP-only bootstrap (port/localuse/noresolv/marker=0:0:1:1) is required; this save does not migrate DHCP.");
    if (!dns_page_servers(ctx, sd, main, body, e)) return false;
    current = json_object_new_array();
    if (!dns_rules_get(current, false, e) || !dns_rule_names_get(ctx, main, current, e)) goto bad;
    groups = dns_page_groups(ctx, sd, e); if (!groups) goto bad;
    if (!rules_supplied) rules = current;
    {
        if (!rules || !json_object_is_type(rules, json_type_array) || json_object_array_length(rules) > MAX_DNS_RULES) { invalid(e, "At most 32 forwarding rules."); goto bad; }
        for (size_t i = 0; i < json_object_array_length(rules); i++) {
            json_object *row = json_object_array_get_idx(rules, i);
            const char *domain, *mode, *target;
            bool found = false, any = false, any_proxy = false, any_direct = false;
            struct uci_element *el;
            if (!object_keys(row, rulekeys, e) || !string_field(row, "domain", "", &domain, e) ||
                !string_field(row, "mode", "forward", &mode, e) || !string_field(row, "target", "default", &target, e)) goto bad;
            if (!dns_rule_domain(domain) || !v_identifier(target) || (strcmp(mode, "forward") && strcmp(mode, "proxy"))) { invalid(e, "Invalid domain/group/forwarding mode."); goto bad; }
            for (size_t j = 0; j < i; j++) if (!strcasecmp(domain, jstr(json_object_array_get_idx(rules, j), "domain"))) { invalid(e, "Duplicate forwarding domain."); goto bad; }
            for (size_t j = 0; j < json_object_array_length(groups); j++) if (!strcmp(target, json_object_get_string(json_object_array_get_idx(groups, j)))) found = true;
            if (!found) { fail(e, 409, "dns_group_missing", "A forwarding target must name a real active upstream group."); goto bad; }
            if (!strcmp(mode, "proxy") && !strcmp(target, "default")) {
                fail(e, 409, "dns_group_proxy_conflict", "The default group may include direct automatic WAN DNS. Proxy rules require a real named all-proxy group."); goto bad;
            }
            if (!strcmp(mode, "proxy") && !*option(ctx, main, "proxy_server", "")) {
                fail(e, 409, "dns_proxy_unavailable", "A proxy forwarding group also requires the native proxy definition."); goto bad;
            }
            uci_foreach_element(&sd->sections, el) {
                struct uci_section *server = uci_to_section(el);
                if (strcmp(server->type, "server") || !option_bool(ctx, server, "enabled", true)) continue;
                if (strcmp(target, "default") ? !list_has(ctx, server, "server_group", target) : option_bool(ctx, server, "exclude_default_group", false)) continue;
                any = true;
                if (option_bool(ctx, server, "use_proxy", false)) any_proxy = true; else any_direct = true;
            }
            if ((!strcmp(mode, "proxy") && (!any || any_direct)) || (!strcmp(mode, "forward") && any_proxy)) {
                fail(e, 409, "dns_group_proxy_conflict", "Rule query mode must match the real target group's proxy configuration."); goto bad;
            }
        }
        if (rules_supplied && !dns_rule_names_prepare(ctx, main, rules, current, e)) goto bad;
    }
    if (!overrides_supplied) {
        overrides = json_object_new_array();
        owned_overrides = overrides;
        if (!dns_overrides_get(ctx, dhcp, overrides, e)) goto bad;
    }
    if (!dns_overrides_prepare(ctx, dhcp, overrides, values, &count, e)) goto bad;
    snprintf(old, sizeof(old), "%s", ch->dns_rules);
    for (const char *line = old; *line;) {
        const char *end = strchr(line, '\n'); size_t n = end ? (size_t)(end - line) : strlen(line);
        bool begin = n == sizeof("# r3g-ui-overrides-begin") - 1 && !memcmp(line, "# r3g-ui-overrides-begin", n);
        bool finish = n == sizeof("# r3g-ui-overrides-end") - 1 && !memcmp(line, "# r3g-ui-overrides-end", n);
        if (begin) { if (in_addresses) { invalid(e, "Ambiguous generated address block."); goto bad; } in_addresses = true; }
        else if (finish) { if (!in_addresses) { invalid(e, "Unmatched generated address block."); goto bad; } in_addresses = false; }
        else if (!in_addresses && !(rules_supplied && n >= 14 && !memcmp(line, "domain-rules /", 14))) {
            size_t take = n + (end ? 1 : 0);
            if (used + take + 2 >= sizeof(ch->dns_rules)) { invalid(e, "Managed DNS file exceeds existing limit."); goto bad; }
            memcpy(ch->dns_rules + used, line, take); used += take;
        }
        if (!end) break;
        line = end + 1;
    }
    if (in_addresses) { invalid(e, "Unterminated generated address block."); goto bad; }
    if (used && ch->dns_rules[used - 1] != '\n') ch->dns_rules[used++] = '\n';
    ch->dns_rules[used] = 0;
    for (size_t i = 0; rules_supplied && i < json_object_array_length(rules); i++) {
        json_object *row = json_object_array_get_idx(rules, i);
        int n = snprintf(ch->dns_rules + used, sizeof(ch->dns_rules) - used, "domain-rules /%s/ -nameserver %s%s\n", jstr(row, "domain"), has_key(row, "target") ? jstr(row, "target") : "default", !strcmp(jstr(row, "mode"), "proxy") ? " # r3g-ui-proxy" : "");
        if (n < 0 || (size_t)n >= sizeof(ch->dns_rules) - used) { invalid(e, "Forwarding rules exceed file limit."); goto bad; } used += (size_t)n;
    }
    {
        int n = snprintf(ch->dns_rules + used, sizeof(ch->dns_rules) - used, "# r3g-ui-overrides-begin\n");
        if (n < 0 || (size_t)n >= sizeof(ch->dns_rules) - used) { invalid(e, "Address block exceeds file limit."); goto bad; } used += (size_t)n;
        for (size_t i = 0; i < count; i++) {
            n = snprintf(ch->dns_rules + used, sizeof(ch->dns_rules) - used, "address /%s/%s\n", values[i].domain, values[i].ip);
            if (n < 0 || (size_t)n >= sizeof(ch->dns_rules) - used) { invalid(e, "Address records exceed file limit."); goto bad; } used += (size_t)n;
        }
        n = snprintf(ch->dns_rules + used, sizeof(ch->dns_rules) - used, "# r3g-ui-overrides-end\n");
        if (n < 0 || (size_t)n >= sizeof(ch->dns_rules) - used) { invalid(e, "Address block exceeds file limit."); goto bad; }
    }
    if (overrides_supplied && !dns_overrides_replace(ctx, dhcp, values, count, e)) goto bad;
    if (json_object_object_get_ex(body, "intercept", &rules)) {
        if (!bool_field(body, "intercept", false, &intercept, e) || !set_option(ctx, dm, "r3g_dns_intercept", intercept ? "1" : "0", e)) goto bad;
    }
    if (overrides_supplied || has_key(body, "intercept")) ch->packages[ch->count++] = dhcp;
    json_object_put(owned_overrides); json_object_put(groups); json_object_put(current); return true;
bad:
    json_object_put(owned_overrides); json_object_put(groups); json_object_put(current); return false;
}
