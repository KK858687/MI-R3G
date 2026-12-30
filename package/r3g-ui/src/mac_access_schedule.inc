/* SPDX-License-Identifier: GPL-2.0-only */

#define MAC_ACCESS_FILE "/etc/r3g-ui/mac-access.json"
#define MAC_ACCESS_CANDIDATE R3G_RUNTIME "/mac-access.candidate"
#define MAC_ACCESS_TEMPLATE "/usr/share/firewall4/templates/r3g-mac-access.uc"
#define MAC_ACCESS_SCHEDULE_TEMPLATE "/usr/share/firewall4/templates/r3g-schedule.uc"
#define MAX_MAC_ACCESS_RULES 32
#define MAX_MAC_ACCESS_TERMINAL 64

static bool mac_access_validate(json_object *document, bool normalize, struct api_error *e)
{
    static const char *const root_keys[] = {"rules", NULL};
    static const char *const rule_keys[] = {"name", "terminal", "mac", "group", "enabled", "schedule", "outlet", NULL};
    json_object *rules = jget(document, "rules");
    if (!object_keys(document, root_keys, e)) return false;
    if (!nat_policy_array(rules, MAX_MAC_ACCESS_RULES))
        return invalid(e, "Supply an array of at most 32 MAC access rules.");
    for (size_t i = 0; i < json_object_array_length(rules); i++) {
        json_object *rule = json_object_array_get_idx(rules, i);
        const char *name, *terminal, *mac, *group, *outlet;
        char canonical[18];
        if (!object_keys(rule, rule_keys, e) || !string_value(jget(rule, "name"), &name, e) ||
            !string_field(rule, "terminal", "", &terminal, e) ||
            !string_field(rule, "group", "", &group, e) ||
            !string_field(rule, "outlet", "all", &outlet, e) ||
            !string_value(jget(rule, "mac"), &mac, e)) return false;
        if (strcmp(outlet, "all") && strcmp(outlet, "wan") && strcmp(outlet, "wan2"))
            return invalid(e, "A MAC access outlet must be all, wan, or wan2.");
        if (!nat_policy_name(name) || nat_policy_name_index(rules, name) != (int)i)
            return invalid(e, "MAC access rule names must be unique and use 1 to 48 bytes.");
        if (!v_clean_string(terminal, 0, MAX_MAC_ACCESS_TERMINAL))
            return invalid(e, "A terminal name may use at most 64 bytes without control characters.");
        if ((*mac && *group) || (!*mac && !*group) || (*mac && !v_mac(mac)) ||
            (*group && !nat_policy_name(group)))
            return invalid(e, "Select exactly one nonzero unicast MAC address or one MAC group, not both.");
        if (!json_object_is_type(jget(rule, "enabled"), json_type_boolean))
            return invalid(e, "Each MAC access rule requires a boolean enabled field.");
        if (!cl_schedule(jget(rule, "schedule"), e)) return false;
        for (size_t j = 0; j <= strlen(mac); j++)
            canonical[j] = (char)toupper((unsigned char)mac[j]);
        if (normalize) {
            if (strcmp(mac, canonical) && !json_object_set_string(jget(rule, "mac"), canonical))
                return fail(e, 500, "out_of_memory", "Cannot normalize the MAC address.");
            if (!jget(rule, "terminal")) {
                json_object *empty = json_object_new_string("");
                if (!empty || json_object_object_add(rule, "terminal", empty)) {
                    json_object_put(empty);
                    return fail(e, 500, "out_of_memory", "Cannot store the terminal name.");
                }
            }
        } else if (strcmp(mac, canonical) || !jget(rule, "terminal")) {
            return invalid(e, "The stored MAC access rule is not canonical.");
        }
    }
    return true;
}

/* The caller holds global_lock. Keep the previous bytes for an exact rollback. */
static json_object *read_mac_access(char *source, bool *present, struct api_error *e)
{
    json_object *out = NULL;
    struct stat st;
    *present = false;
    if (lstat(MAC_ACCESS_FILE, &st) == 0) {
        struct api_error validation = {0};
        *present = true;
        if (S_ISREG(st.st_mode) && st.st_uid == geteuid() && st.st_nlink == 1 &&
            (st.st_mode & 07777) == 0600 && safe_fixed_directory("/etc/r3g-ui") &&
            read_text(MAC_ACCESS_FILE, source, R3G_MAX_BODY + 1))
            out = parse_json_request(source, strlen(source));
        if (out && mac_access_validate(out, false, &validation)) return out;
        json_object_put(out);
    } else if (errno == ENOENT) {
        json_object *rules = json_object_new_array();
        out = json_object_new_object();
        if (out && rules && !json_object_object_add(out, "rules", rules)) return out;
        json_object_put(rules);
        json_object_put(out);
        fail(e, 500, "out_of_memory", "Cannot allocate MAC access rules.");
        return NULL;
    }
    fail(e, 500, "mac_access_invalid_file", "The stored MAC access file is unreadable or invalid.");
    return NULL;
}

static const char *mac_access_unavailable(void)
{
    const char *const enabled[] = {"/etc/init.d/firewall", "enabled", NULL};
    char source[32768];
    if (access(MAC_ACCESS_TEMPLATE, R_OK) != 0 || access(MAC_ACCESS_SCHEDULE_TEMPLATE, R_OK) != 0 ||
        access("/sbin/fw4", X_OK) != 0 ||
        !read_text(FW4_RULESET_TEMPLATE, source, sizeof(source)) || !strstr(source, "r3g-mac-access.uc"))
        return "This firmware does not have the scheduled MAC access firewall hooks.";
    if (run_command(enabled, NULL, 0, 3) != 0) return "The firewall service must be enabled.";
    return NULL;
}

/* New rules must reference an existing group. Keep even disabled references
 * on group edits. Reapply enabled references even after a prior failed reload. */
static bool mac_access_refs(json_object *document, json_object *replacement, bool *reload,
                            struct api_error *e)
{
    json_object *rules = jget(document, "rules"), *stored = NULL;
    bool changed = false, valid = false;
    for (size_t i = 0; i < json_object_array_length(rules); i++) {
        json_object *rule = json_object_array_get_idx(rules, i), *schedule = jget(rule, "schedule");
        if (strcmp(jstr(schedule, "mode"), "group")) continue;
        const char *name = jstr(schedule, "name");
        if (!*name) continue;
        if (replacement && !time_group_keep_reference(replacement, name,
                "A time group is still referenced by a saved MAC access rule.", NULL, e)) goto done;
        if (replacement) {
            if (jbool(rule, "enabled", false)) changed = true;
            continue;
        }
        if (!stored && !(stored = read_time_groups(e))) goto done;
        json_object *groups = jget(stored, "groups");
        int old = nat_policy_name_index(groups, name);
        if (old < 0) {
            invalid(e, "A MAC access rule references an unknown time group.");
            goto done;
        }
    }
    if (changed) {
        const char *reason = mac_access_unavailable();
        if (reason) {
            fail(e, 409, "mac_access_unavailable", reason);
            goto done;
        }
        if (reload) *reload = true;
    }
    valid = true;
done:
    json_object_put(stored);
    return valid;
}

/* A MAC group must remain nonempty even when all referring rules are disabled.
 * Check references without requiring the old group document when replacing it,
 * so a group save can repair a missing or invalid group file. */
static bool mac_access_mac_refs(json_object *document, json_object *replacement, bool *reload,
                                struct api_error *e)
{
    json_object *rules = jget(document, "rules"), *stored = NULL;
    bool changed = false, valid = false;
    for (size_t i = 0; i < json_object_array_length(rules); i++) {
        json_object *rule = json_object_array_get_idx(rules, i);
        const char *name = jstr(rule, "group");
        if (!*name) continue;
        if (!replacement && !stored && !(stored = read_mac_groups(e))) goto done;
        json_object *groups = replacement ? replacement : jget(stored, "groups");
        int index = nat_policy_name_index(groups, name);
        json_object *group = index < 0 ? NULL : json_object_array_get_idx(groups, (size_t)index);
        if (!group || !json_object_array_length(jget(group, "addresses"))) {
            if (replacement)
                fail(e, 409, "mac_group_in_use", "A saved MAC access rule still uses this group. Keep its name and at least one MAC address.");
            else
                invalid(e, "A MAC access rule references a missing or empty MAC group.");
            goto done;
        }
        if (replacement && jbool(rule, "enabled", false)) changed = true;
    }
    if (changed) {
        const char *reason = mac_access_unavailable();
        if (reason) {
            fail(e, 409, "mac_access_unavailable", reason);
            goto done;
        }
        if (reload) *reload = true;
    }
    valid = true;
done:
    json_object_put(stored);
    return valid;
}

static json_object *get_mac_access(struct api_error *e)
{
    char source[R3G_MAX_BODY + 1];
    bool present;
    json_object *out = read_mac_access(source, &present, e);
    if (out) {
        struct api_error refs = {0};
        const char *reason = mac_access_unavailable();
        if (!reason && !mac_access_refs(out, NULL, NULL, &refs)) reason = refs.message;
        if (!reason && !mac_access_mac_refs(out, NULL, NULL, &refs)) reason = refs.message;
        add_bool(out, "available", !reason);
        add_string(out, "reason", reason ? reason : "");
    }
    return out;
}

static bool mac_access_keep_time_refs(json_object *groups, bool *reload, struct api_error *e)
{
    char source[R3G_MAX_BODY + 1];
    bool present, valid;
    json_object *document = read_mac_access(source, &present, e);
    if (!document) return false;
    valid = mac_access_refs(document, groups, reload, e);
    json_object_put(document);
    return valid;
}

static bool mac_access_keep_mac_refs(json_object *groups, bool *reload, struct api_error *e)
{
    char source[R3G_MAX_BODY + 1];
    bool present, valid;
    json_object *document = read_mac_access(source, &present, e);
    if (!document) return false;
    valid = mac_access_mac_refs(document, groups, reload, e);
    json_object_put(document);
    return valid;
}

static bool mac_access_keep_legacy_schedules(json_object *document, json_object *previous,
                                           struct api_error *e)
{
    json_object *rules = jget(document, "rules"), *old_rules = jget(previous, "rules");
    for (size_t i = 0; i < json_object_array_length(rules); i++) {
        json_object *rule = json_object_array_get_idx(rules, i), *schedule = jget(rule, "schedule");
        if (!strcmp(jstr(schedule, "mode"), "group")) continue;
        int index = nat_policy_name_index(old_rules, jstr(rule, "name"));
        json_object *old = index < 0 ? NULL : json_object_array_get_idx(old_rules, (size_t)index);
        if (!old || !json_object_equal(jget(old, "schedule"), schedule))
            return invalid(e, "New or changed schedules must select a time group or all day.");
    }
    return true;
}

static bool mac_access_restore(const char *previous, bool had_previous)
{
    if (had_previous) return write_atomic(MAC_ACCESS_FILE, previous, strlen(previous), 0600);
    return (unlink(MAC_ACCESS_FILE) == 0 || errno == ENOENT) && sync_directory("/etc/r3g-ui");
}

static json_object *set_mac_access(json_object *body, struct api_error *e)
{
    static const char *const check[] = {"/bin/sh", "-c", "R3G_MAC_ACCESS_CANDIDATE=1 exec /sbin/fw4 check", NULL};
    static const char *const reload[] = {"/sbin/fw4", "reload", NULL};
    char previous[R3G_MAX_BODY + 1];
    bool had_previous;
    const char *reason = mac_access_unavailable(), *data;
    json_object *old, *out;
    size_t length;
    int checked, removed;

    if (reason) {
        fail(e, 409, "mac_access_unavailable", reason);
        return NULL;
    }
    if (!mac_access_validate(body, true, e) || !mac_access_refs(body, NULL, NULL, e) ||
        !mac_access_mac_refs(body, NULL, NULL, e)) return NULL;
    old = read_mac_access(previous, &had_previous, e);
    if (!old) return NULL;
    bool keep_legacy = mac_access_keep_legacy_schedules(body, old, e);
    json_object_put(old);
    if (!keep_legacy) return NULL;
    data = json_object_to_json_string_ext(body, JSON_C_TO_STRING_PLAIN | JSON_C_TO_STRING_NOSLASHESCAPE);
    if (!data || (length = strlen(data)) > R3G_MAX_BODY) {
        invalid(e, "The normalized MAC access document exceeds the size limit.");
        return NULL;
    }
    if (!private_directory("/etc/r3g-ui", "/etc") || !runtime_directory() ||
        !write_atomic(MAC_ACCESS_CANDIDATE, data, length, 0600)) {
        fail(e, 500, "mac_access_stage_failed", "Cannot stage MAC access rules for firewall validation.");
        return NULL;
    }
    checked = run_command(check, NULL, 0, RELOAD_TIMEOUT);
    removed = unlink(MAC_ACCESS_CANDIDATE);
    if (checked != 0 || removed != 0) {
        fail(e, 500, "mac_access_check_failed", "Firewall validation failed; saved MAC access rules were not changed.");
        return NULL;
    }
    if (!write_atomic(MAC_ACCESS_FILE, data, length, 0600)) {
        /* write_atomic() may report a directory sync failure after rename. */
        if (!mac_access_restore(previous, had_previous))
            fail(e, 500, "commit_failed_may_be_applied", "Cannot confirm that the previous MAC access rules were restored.");
        else
            fail(e, 500, "mac_access_commit_rolled_back", "MAC access rules could not be committed; the saved file was restored.");
        return NULL;
    }
    if (run_command(reload, NULL, 0, RELOAD_TIMEOUT) != 0) {
        if (!mac_access_restore(previous, had_previous))
            fail(e, 500, "mac_access_rollback_failed", "Firewall reload failed and the previous MAC access file could not be restored.");
        else if (run_command(reload, NULL, 0, RELOAD_TIMEOUT) != 0)
            fail(e, 500, "mac_access_restore_reload_failed", "The previous MAC access file was restored, but firewall reload failed.");
        else
            fail(e, 500, "mac_access_reload_rolled_back", "Firewall reload failed; the previous MAC access rules were restored.");
        return NULL;
    }
    out = json_object_new_object();
    add_bool(out, "applied", true);
    return out;
}
