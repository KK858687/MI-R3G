/* SPDX-License-Identifier: GPL-2.0-only */
/* Included by config.c after the group readers. All callers hold global_lock. */
#define CL_FILE "/etc/r3g-ui/connection-limits.json"
#define CL_TEMPLATE "/usr/share/firewall4/templates/r3g-connection-limit.uc"
#define CL_SCHEDULE_TEMPLATE "/usr/share/firewall4/templates/r3g-schedule.uc"
#define CL_CANDIDATE R3G_RUNTIME "/connection-limits.candidate"
#define CL_MAC_CANDIDATE R3G_RUNTIME "/mac-groups.candidate"
#define CL_IPV6_CANDIDATE R3G_RUNTIME "/ipv6-groups.candidate"
#define CL_MAX_RULES_PER_FAMILY 20
#define CL_MAX_RULES (3 * CL_MAX_RULES_PER_FAMILY)

/* nft 1.1.6 parses numeric meta time operands with strtoul() on this 32-bit
 * target. Reject normalized dates, DST gaps and ambiguous fall-back minutes. */
static bool cl_local_epoch(const char *text, time_t *epoch)
{
    int year, month, day, minute;
    bool found = false;
    if (!text || strlen(text) != 16 || text[4] != '-' || text[7] != '-' || text[10] != 'T')
        return false;
    for (size_t i = 0; i < 10; i++)
        if (i != 4 && i != 7 && !isdigit((unsigned char)text[i])) return false;
    minute = time_group_minutes(text + 11, false);
    if (minute < 0 || sscanf(text, "%4d-%2d-%2d", &year, &month, &day) != 3) return false;
    for (int dst = 0; dst <= 1; dst++) {
        struct tm local = { .tm_year = year - 1900, .tm_mon = month - 1, .tm_mday = day,
                            .tm_hour = minute / 60, .tm_min = minute % 60, .tm_isdst = dst };
        char roundtrip[24];
        time_t t = mktime(&local);
        if ((uint64_t)t > UINT32_MAX || !localtime_r(&t, &local) || local.tm_sec ||
            !strftime(roundtrip, sizeof(roundtrip), "%Y-%m-%dT%H:%M", &local) || strcmp(roundtrip, text)) continue;
        if (found && *epoch != t) return false;
        *epoch = t;
        found = true;
    }
    return found;
}

static bool cl_schedule(json_object *value, struct api_error *e)
{
    static const char *const group[] = {"mode", "name", NULL};
    static const char *const weekly[] = {"mode", "days", "start", "end", NULL};
    static const char *const period[] = {"mode", "start", "end", NULL};
    const char *mode = jstr(value, "mode"), *name, *start, *end;
    if (!strcmp(mode, "group")) {
        if (!object_keys(value, group, e) || !string_value(jget(value, "name"), &name, e)) return false;
        return !*name || nat_policy_name(name) || invalid(e, "Invalid time group name.");
    }
    if (strcmp(mode, "weekly") && strcmp(mode, "period")) return invalid(e, "Unknown connection limit schedule.");
    if (!string_value(jget(value, "start"), &start, e) || !string_value(jget(value, "end"), &end, e)) return false;
    if (!strcmp(mode, "weekly")) {
        int a = time_group_minutes(start, false), b = time_group_minutes(end, true);
        if (!object_keys(value, weekly, e)) return false;
        return (a >= 0 && b >= 0 && a != b && time_group_days(jget(value, "days"))) ||
               invalid(e, "Select unique weekdays and distinct HH:MM times; only the end may be 24:00.");
    }
    time_t a = 0, b = 0;
    if (!object_keys(value, period, e)) return false;
    return (cl_local_epoch(start, &a) && cl_local_epoch(end, &b) && a < b) ||
           invalid(e, "Supply increasing, unambiguous router-local YYYY-MM-DDTHH:MM dates within the nft time range.");
}

static bool cl_addresses(json_object *list, const char *kind, struct api_error *e)
{
    if (!strcmp(kind, "ipv6")) {
        if (!nat_policy_array(list, 1)) return invalid(e, "Supply at most one direct IPv6 source per rule.");
        return !json_object_array_length(list) || ipv6_selector_address(json_object_array_get_idx(list, 0), true, e);
    }
    if (!nat_policy_array(list, 16)) return invalid(e, "Supply at most 16 source addresses per rule.");
    for (size_t i = 0; i < json_object_array_length(list); i++) {
        json_object *item = json_object_array_get_idx(list, i);
        const char *text;
        char normalized[19];
        if (!string_value(item, &text, e)) return false;
        if (!strcmp(kind, "mac")) {
            if (!v_mac(text)) return invalid(e, "Supply nonzero unicast source MAC addresses.");
            for (size_t k = 0; k < 18; k++) normalized[k] = (char)toupper((unsigned char)text[k]);
        } else if (strchr(text, '-')) {
            uint32_t first, last;
            if (!nat_policy_group_range(text, &first, &last)) return invalid(e, "Invalid IPv4 source range.");
            if (first != last) continue;
            size_t length = (size_t)(strchr(text, '-') - text);
            memcpy(normalized, text, length);
            normalized[length] = 0;
        } else if (!nat_policy_cidr(text, normalized)) {
            return invalid(e, "Supply IPv4 addresses, CIDRs or ordered ranges.");
        }
        if (strcmp(text, normalized) && !json_object_set_string(item, normalized))
            return fail(e, 500, "out_of_memory", "Cannot normalize source addresses.");
    }
    return true;
}

/* Translate only persisted rules, in memory. The old shared "any" count
 * becomes the same numeric ceiling independently for TCP and UDP. */
static bool cl_upgrade_rule(json_object *rule, struct api_error *e)
{
    const char *protocol;
    int64_t limit;
    if (!string_value(jget(rule, "protocol"), &protocol, e) || !int_field(rule, "limit", 0, &limit, e))
        return false;
    if (has_key(rule, "tcp_limit") || has_key(rule, "udp_limit") || limit < 1 || limit > 4096 ||
        (strcmp(protocol, "any") && strcmp(protocol, "tcp") && strcmp(protocol, "udp")))
        return invalid(e, "Invalid legacy connection limit.");
    add_int(rule, "tcp_limit", !strcmp(protocol, "udp") ? 0 : limit);
    add_int(rule, "udp_limit", !strcmp(protocol, "tcp") ? 0 : limit);
    json_object_object_del(rule, "protocol");
    json_object_object_del(rule, "limit");
    return true;
}

static bool cl_validate(json_object *body, bool saved, struct api_error *e)
{
    static const char *const keys[] = {"rules", NULL};
    static const char *const fields[] = {"name", "enabled", "source_type", "addresses", "group",
                                          "tcp_limit", "udp_limit", "schedule", "outlet", NULL};
    json_object *rules = jget(body, "rules");
    size_t counts[3] = {0};
    if (!object_keys(body, keys, e)) return false;
    if (!nat_policy_array(rules, CL_MAX_RULES))
        return invalid(e, "Supply at most 20 connection limit rules per source family (60 total), including disabled rules.");
    for (size_t i = 0; i < json_object_array_length(rules); i++) {
        json_object *rule = json_object_array_get_idx(rules, i), *addresses = jget(rule, "addresses");
        const char *name, *source, *group, *outlet;
        bool enabled;
        int64_t tcp_limit, udp_limit;
        if (saved && (has_key(rule, "protocol") || has_key(rule, "limit")) && !cl_upgrade_rule(rule, e)) return false;
        if (!object_keys(rule, fields, e) || !string_field(rule, "name", "", &name, e) ||
            !bool_field(rule, "enabled", false, &enabled, e) ||
            !string_field(rule, "source_type", "ipv4", &source, e) ||
            !string_field(rule, "group", "", &group, e) ||
            !string_field(rule, "outlet", "all", &outlet, e) ||
            !int_field(rule, "tcp_limit", -1, &tcp_limit, e) || !int_field(rule, "udp_limit", -1, &udp_limit, e)) return false;
        if (!nat_policy_name(name) || nat_policy_name_index(rules, name) != (int)i)
            return invalid(e, "Connection limit names must be unique and use 1 to 48 bytes.");
        if (!has_key(rule, "enabled") || (strcmp(source, "ipv4") && strcmp(source, "ipv6") && strcmp(source, "mac")) ||
            (*group && !nat_policy_name(group)))
            return invalid(e, "Invalid source type, group or enable flag.");
        size_t family = !strcmp(source, "ipv4") ? 0 : !strcmp(source, "ipv6") ? 1 : 2;
        if (++counts[family] > CL_MAX_RULES_PER_FAMILY)
            return invalid(e, "Supply at most 20 connection limit rules per source family (60 total), including disabled rules.");
        /* Keep the selection while WAN2 is detached. The renderer requires
         * a verified live egress before activating a rule for it. */
        if (strcmp(outlet, "all") && strcmp(outlet, "wan") && strcmp(outlet, "wan2"))
            return invalid(e, "Connection limit outlet must be all, wan or wan2.");
        if (tcp_limit < 0 || tcp_limit > 4096 || udp_limit < 0 || udp_limit > 4096)
            return invalid(e, "Supply TCP and UDP limits from 0 to 4096; 0 means unlimited for that protocol.");
        if (!cl_addresses(addresses, source, e) || !cl_schedule(jget(rule, "schedule"), e)) return false;
        if (!*group && !json_object_array_length(addresses)) return invalid(e, "Select at least one source address or group.");
        if (!has_key(rule, "source_type")) add_string(rule, "source_type", source);
        if (!has_key(rule, "group")) add_string(rule, "group", group);
        if (!has_key(rule, "outlet")) add_string(rule, "outlet", outlet);
    }
    return true;
}

static json_object *cl_read(struct api_error *e)
{
    struct stat st;
    json_object *out = NULL;
    if (!lstat(CL_FILE, &st)) {
        char text[R3G_MAX_CONNECTION_LIMIT_BODY + 1];
        struct api_error validation = {0};
        if (S_ISREG(st.st_mode) && st.st_uid == geteuid() && st.st_nlink == 1 &&
            (st.st_mode & 07777) == 0600 && safe_fixed_directory("/etc/r3g-ui") &&
            read_text(CL_FILE, text, sizeof(text)))
            out = parse_json_request_limit(text, strlen(text), R3G_MAX_CONNECTION_LIMIT_BODY);
        if (out && cl_validate(out, true, &validation)) return out;
        json_object_put(out);
    } else if (errno == ENOENT) {
        json_object *rules = json_object_new_array();
        out = json_object_new_object();
        if (out && rules && !json_object_object_add(out, "rules", rules)) return out;
        json_object_put(rules);
        json_object_put(out);
        fail(e, 500, "out_of_memory", "Cannot allocate connection limits.");
        return NULL;
    }
    fail(e, 500, "connection_limits_invalid_file", "Stored connection limits are unreadable or invalid.");
    return NULL;
}

/* A rule's unique name is its identity. Allow a legacy direct-address list or
 * direct-address-plus-group selection only while its normalized addresses (in
 * order) and same-family group are unchanged.
 * Keep old weekly/period schedules only when unchanged; new schedules use a
 * named time group or its empty-name all-day option. Read the baseline only
 * when a submission needs either compatibility path. */
static bool cl_keep_legacy_selectors(json_object *body, struct api_error *e)
{
    json_object *rules = jget(body, "rules"), *stored = NULL, *previous = NULL;
    for (size_t i = 0; i < json_object_array_length(rules); i++) {
        json_object *rule = json_object_array_get_idx(rules, i), *addresses = jget(rule, "addresses");
        size_t address_count = json_object_array_length(addresses);
        bool legacy_addresses = address_count > 1 || (address_count && *jstr(rule, "group"));
        bool legacy_schedule = strcmp(jstr(jget(rule, "schedule"), "mode"), "group") != 0;
        if (!legacy_addresses && !legacy_schedule) continue;
        if (!stored) {
            stored = cl_read(e);
            if (!stored) return false;
            previous = jget(stored, "rules");
        }
        int index = nat_policy_name_index(previous, jstr(rule, "name"));
        json_object *old = index < 0 ? NULL : json_object_array_get_idx(previous, (size_t)index);
        if (legacy_addresses && (!old || strcmp(jstr(old, "source_type"), jstr(rule, "source_type")) ||
            strcmp(jstr(old, "group"), jstr(rule, "group")) ||
            !json_object_equal(jget(old, "addresses"), addresses))) {
            json_object_put(stored);
            return invalid(e, "New or changed source selectors accept one direct address or a source group, not both.");
        }
        if (legacy_schedule && (!old || !json_object_equal(jget(old, "schedule"), jget(rule, "schedule")))) {
            json_object_put(stored);
            return invalid(e, "New or changed schedules must select a time group or all day.");
        }
    }
    json_object_put(stored);
    return true;
}

/* Check the real expression, set implementation and all three key types even when
 * all rules are disabled or no uplink is currently up. -c never commits. */
static const char *cl_unavailable(void)
{
    static const char *const probe[] = {"/usr/sbin/nft", "-c",
        "table inet r3g_cl_probe {\n"
        " set r3g_cl_ip { type ipv4_addr; flags dynamic; size 2; }\n"
        " set r3g_cl_ip6 { type ipv6_addr; flags dynamic; size 2; }\n"
        " set r3g_cl_mac { type ether_addr; flags dynamic; size 2; }\n"
        " chain r3g_cl_forward { type filter hook forward priority filter - 1; policy accept;\n"
        "  ct state new add @r3g_cl_ip { ip saddr ct count 1 } return\n"
        "  ct state new add @r3g_cl_ip6 { ip6 saddr ct count 1 } return\n"
        "  meta iiftype ether add @r3g_cl_mac { ether saddr ct count 1 } return\n"
        " }\n}\n", NULL};
    static const char *const enabled[] = {"/etc/init.d/firewall", "enabled", NULL};
    char text[32768];
    if (access(CL_TEMPLATE, R_OK) || access(CL_SCHEDULE_TEMPLATE, R_OK) || access("/sbin/fw4", X_OK) ||
        !read_text(FW4_RULESET_TEMPLATE, text, sizeof(text)) || !strstr(text, "r3g-connection-limit.uc"))
        return "The firewall4 connection limit hook is unavailable.";
    if (run_command(enabled, NULL, 0, 3)) return "The firewall service must be enabled.";
    if (run_command(probe, NULL, 0, RELOAD_TIMEOUT))
        return "The nftables IPv4/IPv6/MAC ct count check failed. Check nft_connlimit and nf_conncount support.";
    return NULL;
}

static json_object *cl_group_document(const char *kind, struct api_error *e)
{
    if (!strcmp(kind, "time")) return read_time_groups(e);
    if (!strcmp(kind, "mac")) return read_mac_groups(e);
    if (!strcmp(kind, "ipv6")) return read_ipv6_groups(e);
    return read_nat_policies(e);
}

/* Preserve disabled and unlimited references. Only effective limits require
 * a firewall availability check and reload on an explicit group save. */
static bool cl_refs(json_object *body, const char *kind, json_object *replacement, bool *reload,
                    struct api_error *e)
{
    bool time_ref = !strcmp(kind, "time"), changed = false, ok = false;
    json_object *rules = jget(body, "rules"), *stored = NULL;
    for (size_t i = 0; i < json_object_array_length(rules); i++) {
        json_object *rule = json_object_array_get_idx(rules, i), *schedule = jget(rule, "schedule");
        if (time_ref ? strcmp(jstr(schedule, "mode"), "group") : strcmp(jstr(rule, "source_type"), kind)) continue;
        const char *name = time_ref ? jstr(schedule, "name") : jstr(rule, "group");
        if (!*name) continue;
        if (!replacement && !stored && !(stored = cl_group_document(kind, e))) goto done;
        json_object *groups = replacement ? replacement : jget(stored, "groups");
        int index = nat_policy_name_index(groups, name);
        json_object *entry = index < 0 ? NULL : json_object_array_get_idx(groups, (size_t)index);
        if (!entry || (!time_ref && !json_object_array_length(jget(entry, "addresses")))) {
            if (!replacement) invalid(e, "A connection limit references a missing or empty group.");
            else fail(e, 409, time_ref ? "time_group_in_use" : !strcmp(kind, "mac") ? "mac_group_in_use" :
                      !strcmp(kind, "ipv6") ? "ipv6_group_in_use" : "ip_group_in_use",
                      "A saved connection limit still uses this group. Keep its name and at least one address where applicable.");
            goto done;
        }
        if (replacement && !changed && jbool(rule, "enabled", false) &&
            (json_object_get_int(jget(rule, "tcp_limit")) || json_object_get_int(jget(rule, "udp_limit")))) {
            /* A prior group save can commit before a failed reload. An equal
             * file cannot prove that the intended selectors are active. */
            changed = true;
        }
    }
    if (changed) {
        const char *reason = cl_unavailable();
        if (reason) {
            fail(e, 409, "connection_limits_unavailable", reason);
            goto done;
        }
        if (reload) *reload = true;
    }
    ok = true;
done:
    json_object_put(stored);
    return ok;
}

static bool cl_keep_refs(const char *kind, json_object *groups, bool *reload, struct api_error *e)
{
    if (!path_exists(CL_FILE)) return true;
    json_object *saved = cl_read(e);
    if (!saved) return false;
    bool ok = cl_refs(saved, kind, groups, reload, e);
    json_object_put(saved);
    return ok;
}

static bool cl_check_refs(json_object *body, struct api_error *e)
{
    return cl_refs(body, "ipv4", NULL, NULL, e) && cl_refs(body, "ipv6", NULL, NULL, e) && cl_refs(body, "mac", NULL, NULL, e) &&
           cl_refs(body, "time", NULL, NULL, e);
}

static json_object *get_connection_limits(struct api_error *e)
{
    json_object *out = cl_read(e);
    if (!out) return NULL;
    struct api_error refs = {0};
    const char *reason = cl_unavailable();
    if (!reason && !cl_check_refs(out, &refs)) reason = refs.message;
    add_bool(out, "available", reason == NULL);
    add_string(out, "reason", reason ? reason : "");
    return out;
}

static json_object *cl_apply_document(json_object *body, enum cl_document document, struct api_error *e)
{
    static const struct {
        const char *path, *candidate, *command;
    } files[] = {
        [CL_RULES] = { CL_FILE, CL_CANDIDATE, "R3G_CONNECTION_LIMIT_CANDIDATE=1 exec /sbin/fw4 check" },
        [CL_MAC_GROUPS] = { MAC_GROUP_FILE, CL_MAC_CANDIDATE, "R3G_MAC_GROUP_CANDIDATE=1 exec /sbin/fw4 check" },
        [CL_IPV6_GROUPS] = { IPV6_GROUP_FILE, CL_IPV6_CANDIDATE, "R3G_IPV6_GROUP_CANDIDATE=1 exec /sbin/fw4 check" },
    };
    const char *const check[] = {"/bin/sh", "-c", files[document].command, NULL};
    const char *const reload[] = {"/sbin/fw4", "reload", NULL};
    const char *path = files[document].path;
    const char *candidate = files[document].candidate;
    const char *data = json_object_to_json_string_ext(body, JSON_C_TO_STRING_PLAIN | JSON_C_TO_STRING_NOSLASHESCAPE);
    size_t limit = document == CL_RULES ? R3G_MAX_CONNECTION_LIMIT_BODY : R3G_MAX_BODY;
    if (!data || strlen(data) > limit) {
        invalid(e, "Normalized configuration exceeds the storage limit.");
        return NULL;
    }
    if (!private_directory("/etc/r3g-ui", "/etc") || !runtime_directory() ||
        !write_atomic(candidate, data, strlen(data), 0600)) {
        fail(e, 500, "connection_limits_stage_failed", "Cannot stage the candidate for firewall validation.");
        return NULL;
    }
    int checked = run_command(check, NULL, 0, RELOAD_TIMEOUT);
    if (unlink(candidate) || checked) {
        fail(e, 500, "connection_limits_check_failed", "Firewall validation or candidate cleanup failed; saved settings were not changed.");
        return NULL;
    }
    if (!write_atomic(path, data, strlen(data), 0600)) {
        fail(e, 500, "commit_failed_may_be_applied", "Cannot confirm that the configuration was committed.");
        return NULL;
    }
    if (run_command(reload, NULL, 0, RELOAD_TIMEOUT)) {
        fail(e, 500, "reload_failed_committed", "Configuration was saved, but firewall reload failed. The active rules may differ.");
        return NULL;
    }
    json_object *out = json_object_new_object();
    add_bool(out, "applied", true);
    return out;
}

static json_object *set_connection_limits(json_object *body, struct api_error *e)
{
    const char *reason = cl_unavailable();
    if (reason) {
        fail(e, 409, "connection_limits_unavailable", reason);
        return NULL;
    }
    if (!cl_validate(body, false, e) || !cl_keep_legacy_selectors(body, e) || !cl_check_refs(body, e)) return NULL;
    return cl_apply_document(body, CL_RULES, e);
}
