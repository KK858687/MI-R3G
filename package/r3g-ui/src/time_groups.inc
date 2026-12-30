/* SPDX-License-Identifier: GPL-2.0-only */

#define TIME_GROUP_FILE "/etc/r3g-ui/time-groups.json"
#define TIME_GROUP_CANDIDATE R3G_RUNTIME "/time-groups.candidate"
#define MAX_TIME_GROUPS 8

static int time_group_minutes(const char *value, bool end)
{
    int hour, minute;
    if (!value || strlen(value) != 5 || value[2] != ':' ||
        value[0] < '0' || value[0] > '9' || value[1] < '0' || value[1] > '9' ||
        value[3] < '0' || value[3] > '9' || value[4] < '0' || value[4] > '9') return -1;
    hour = (value[0] - '0') * 10 + value[1] - '0';
    minute = (value[3] - '0') * 10 + value[4] - '0';
    if (minute >= 60 || hour > 24 || (hour == 24 && (!end || minute != 0))) return -1;
    return hour * 60 + minute;
}

static unsigned time_group_days(json_object *days)
{
    unsigned mask = 0;
    struct api_error validation = {0};
    if (!nat_policy_array(days, 7)) return 0;
    for (size_t i = 0; i < json_object_array_length(days); i++) {
        const char *day;
        unsigned bit;
        if (!string_value(json_object_array_get_idx(days, i), &day, &validation) ||
            day[0] < '0' || day[0] > '6' || day[1]) return 0;
        bit = 1U << (day[0] - '0');
        if (mask & bit) return 0;
        mask |= bit;
    }
    return mask;
}

static bool time_groups_validate(json_object *document, struct api_error *e)
{
    static const char *const keys[] = {"name", "days", "start", "end", NULL};
    json_object *groups = jget(document, "groups");
    if (!object_keys(document, group_document_keys, e)) return false;
    if (!nat_policy_array(groups, MAX_TIME_GROUPS))
        return invalid(e, "Supply an array of at most 8 time groups.");
    for (size_t i = 0; i < json_object_array_length(groups); i++) {
        json_object *group = json_object_array_get_idx(groups, i);
        const char *name, *start, *end;
        int begin, finish;
        if (!object_keys(group, keys, e) || !string_field(group, "name", NULL, &name, e) ||
            !string_field(group, "start", NULL, &start, e) ||
            !string_field(group, "end", NULL, &end, e)) return false;
        if (!nat_policy_name(name) || nat_policy_name_index(groups, name) != (int)i)
            return invalid(e, "Time group names must be unique and use 1 to 48 bytes.");
        if (!time_group_days(jget(group, "days")))
            return invalid(e, "Select one or more unique weekdays from 0 (Sunday) through 6 (Saturday).");
        begin = time_group_minutes(start, false);
        finish = time_group_minutes(end, true);
        if (begin < 0 || finish < 0 || begin == finish)
            return invalid(e, "Use distinct HH:MM times; only the end may be 24:00.");
    }
    return true;
}

/* The caller holds global_lock for reads and writes. */
static json_object *read_time_groups(struct api_error *e)
{
    json_object *document = NULL;
    if (!path_exists(TIME_GROUP_FILE)) {
        json_object *groups = json_object_new_array();
        document = json_object_new_object();
        if (document && groups && !json_object_object_add(document, "groups", groups)) return document;
        json_object_put(groups);
        json_object_put(document);
        fail(e, 500, "out_of_memory", "Cannot allocate time groups.");
        return NULL;
    }
    char text[4097];
    struct api_error validation = {0};
    if (read_text(TIME_GROUP_FILE, text, sizeof(text))) document = parse_json_request(text, strlen(text));
    if (document && time_groups_validate(document, &validation)) return document;
    json_object_put(document);
    fail(e, 500, "time_groups_invalid_file", "The stored time group file is unreadable or invalid.");
    return NULL;
}

static bool time_group_ref_valid(json_object *entry, struct api_error *e)
{
    const char *name;
    json_object *document;
    bool found;
    if (!entry || !json_object_is_type(entry, json_type_object)) return invalid(e, "Expected a rule object.");
    if (!string_field(entry, "time_group", "", &name, e)) return false;
    if (!*name) return true;
    if (!nat_policy_name(name)) return invalid(e, "Invalid time group name.");
    document = read_time_groups(e);
    if (!document) return false;
    found = nat_policy_name_index(jget(document, "groups"), name) >= 0;
    json_object_put(document);
    return found || invalid(e, "The rule references an unknown time group.");
}

/* The document has been validated by read_time_groups(). Overnight intervals
 * use the selected weekday before midnight and its following day afterward. */
static bool time_group_active(json_object *document, const char *name, const struct tm *local)
{
    json_object *groups = jget(document, "groups"), *group;
    int index, start, end, minute;
    unsigned days, today, yesterday;
    if (!name || !*name) return true;
    if (!nat_policy_array(groups, MAX_TIME_GROUPS) || !local || local->tm_wday < 0 || local->tm_wday > 6 ||
        local->tm_hour < 0 || local->tm_hour > 23 || local->tm_min < 0 || local->tm_min > 59) return false;
    index = nat_policy_name_index(groups, name);
    if (index < 0) return false;
    group = json_object_array_get_idx(groups, (size_t)index);
    start = time_group_minutes(jstr(group, "start"), false);
    end = time_group_minutes(jstr(group, "end"), true);
    if (start < 0 || end < 0 || start == end) return false;
    days = time_group_days(jget(group, "days"));
    today = 1U << local->tm_wday;
    yesterday = 1U << ((local->tm_wday + 6) % 7);
    minute = local->tm_hour * 60 + local->tm_min;
    if (start < end) return (days & today) && minute >= start && minute < end;
    return ((days & today) && minute >= start) || ((days & yesterday) && minute < end);
}

static bool time_group_keep_reference(json_object *groups, const char *name, const char *message,
                                      bool *referenced, struct api_error *e)
{
    if (!*name) return true;
    if (nat_policy_name_index(groups, name) < 0) return fail(e, 409, "time_group_in_use", message);
    if (referenced) *referenced = true;
    return true;
}

static bool time_group_keep_json_refs(json_object *groups, json_object *rules, const char *message,
                                      bool *referenced, struct api_error *e)
{
    if (!rules || !json_object_is_type(rules, json_type_array))
        return fail(e, 500, "time_group_invalid_reference", "Cannot read saved policy references.");
    for (size_t i = 0; i < json_object_array_length(rules); i++) {
        json_object *rule = json_object_array_get_idx(rules, i);
        const char *name;
        if (!string_field(rule, "time_group", "", &name, e) ||
            !time_group_keep_reference(groups, name, message, referenced, e)) return false;
    }
    return true;
}

static bool time_group_keep_dhcp_refs(struct uci_context *ctx, json_object *groups,
                                      bool *referenced, struct api_error *e)
{
    struct uci_element *el;
    struct uci_package *firewall;
    if (!path_exists(config_path("firewall"))) return true;
    firewall = load_package(ctx, "firewall", e);
    if (!firewall) return false;
    uci_foreach_element(&firewall->sections, el) {
        struct uci_section *rule = uci_to_section(el);
        struct uci_option *ref;
        const char *kind = option(ctx, rule, "r3g_kind", "");
        if (strcmp(rule->type, "rule") || strcmp(option(ctx, rule, "r3g_managed", ""), "1") ||
            (strcmp(kind, "dhcp4-blacklist") && strcmp(kind, "dhcp6-blacklist"))) continue;
        ref = uci_lookup_option(ctx, rule, "r3g_time_group");
        if (!ref) continue;
        if (ref->type != UCI_TYPE_STRING || (*ref->v.string && !nat_policy_name(ref->v.string)))
            return fail(e, 409, "time_group_invalid_reference", "A saved DHCP blacklist time group is invalid.");
        if (!time_group_keep_reference(groups, ref->v.string,
                "A time group is still referenced by a saved DHCP blacklist rule.", referenced, e)) return false;
    }
    return true;
}

static bool time_groups_keep_refs(struct uci_context *ctx, json_object *groups,
                                  bool *reload, struct api_error *e)
{
    json_object *nat = read_nat_policies(e), *upnp;
    bool valid;
    if (!nat) return false;
    valid = time_group_keep_json_refs(groups, jget(nat, "rules"),
            "A time group is still referenced by a saved NAT policy.", reload, e);
    json_object_put(nat);
    if (!valid) return false;
    if (!cl_keep_refs("time", groups, reload, e)) return false;
    /* Managed settings may survive removal of the executable package. */
    if (path_exists(UPNP_CONFIG)) {
        struct uci_package *package = load_package(ctx, "upnpd", e);
        if (!package) return false;
        if (uci_lookup_section(ctx, package, "r3g_management")) {
            upnp = upnp_read_settings(ctx, e);
            if (!upnp) return false;
            valid = time_group_keep_json_refs(groups, jget(upnp, "policies"),
                    "A time group is still referenced by a saved UPnP policy.", NULL, e);
            json_object_put(upnp);
            if (!valid) return false;
        }
    }
    return mac_access_keep_time_refs(groups, reload, e) && time_group_keep_dhcp_refs(ctx, groups, reload, e);
}

/* Check the exact document that save_json() will commit, under global_lock. */
static bool time_groups_precheck(json_object *body, struct api_error *e)
{
    const char *const check[] = {"/bin/sh", "-c", "R3G_TIME_GROUP_CANDIDATE=1 exec /sbin/fw4 check", NULL};
    const char *text = json_object_to_json_string_ext(body, JSON_C_TO_STRING_PLAIN);
    int checked, removed;

    if (!text || !runtime_directory())
        return fail(e, 500, "time_groups_stage_failed", "Cannot prepare a candidate file for firewall validation.");
    if (!write_atomic(TIME_GROUP_CANDIDATE, text, strlen(text), 0600)) {
        /* A directory sync failure can happen after the candidate was renamed. */
        if (!unlink_known(TIME_GROUP_CANDIDATE))
            return fail(e, 500, "time_groups_cleanup_failed", "Cannot remove the time group candidate file.");
        return fail(e, 500, "time_groups_stage_failed", "Cannot stage time groups for firewall validation.");
    }
    checked = run_command(check, NULL, 0, RELOAD_TIMEOUT);
    removed = unlink(TIME_GROUP_CANDIDATE);
    if (removed != 0)
        return fail(e, 500, "time_groups_cleanup_failed", "Cannot remove the time group candidate file.");
    if (checked != 0)
        return fail(e, 500, "time_groups_check_failed", "Firewall validation failed; saved time groups were not changed.");
    return true;
}

static json_object *set_time_groups(struct uci_context *ctx, json_object *body, struct api_error *e)
{
    const char *const fw4_reload[] = {"/sbin/fw4", "reload", NULL};
    json_object *out;
    bool reload = false;
    if (!time_groups_validate(body, e) || !time_groups_keep_refs(ctx, jget(body, "groups"), &reload, e))
        return NULL;
    if (reload && !time_groups_precheck(body, e)) return NULL;
    if (!private_directory("/etc/r3g-ui", "/etc")) {
        fail(e, 500, "time_groups_stage_failed", "Cannot prepare the persistent time group directory.");
        return NULL;
    }
    if (!save_json(TIME_GROUP_FILE, "/etc/r3g-ui", body)) {
        fail(e, 500, "commit_failed_may_be_applied", "Cannot confirm that time groups were committed.");
        return NULL;
    }
    if (reload && run_command(fw4_reload, NULL, 0, RELOAD_TIMEOUT) != 0) {
        fail(e, 500, "reload_failed_committed", "Time groups were saved, but firewall reload failed.");
        return NULL;
    }
    out = json_object_new_object();
    add_bool(out, "applied", true);
    return out;
}
