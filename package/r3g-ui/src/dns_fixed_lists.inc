/* SPDX-License-Identifier: GPL-2.0-only */
/* Included by config.c after commit/reload/snapshot helpers. No new endpoint,
 * downloader, service framework, routing policy or SmartDNS capability probe. */

static bool dns_lists_snapshot_copy(size_t index, const char *source, const char *dest)
{
    struct stat before, after;
    char *data = NULL;
    size_t length = 0, used = 0;
    bool ok = false;
    int fd;
    if (index != DNS_FILTER_SNAPSHOT_INDEX) return copy_private(source, dest);
    /* Reuse the existing atomic writer for this one fixed generated/cache file.
     * Its helper permits 4 MiB; do not silently reduce it to copy_private's
     * 256 KiB UCI limit or lose disabled-source cache entries on restoration. */
    fd = open(source, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    if (fstat(fd, &before) || !S_ISREG(before.st_mode) || before.st_size < 0 ||
        (uint64_t)before.st_size > MAX_DNS_FILTER_SNAPSHOT) goto done;
    length = (size_t)before.st_size;
    data = malloc(length + 1);
    if (!data) goto done;
    while (used < length) {
        ssize_t got = read(fd, data + used, length - used);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) goto done;
        used += (size_t)got;
    }
    for (;;) {
        char extra;
        ssize_t got = read(fd, &extra, 1);
        if (got < 0 && errno == EINTR) continue;
        if (got != 0) goto done;
        break;
    }
    if (fstat(fd, &after) || before.st_dev != after.st_dev ||
        before.st_ino != after.st_ino || before.st_size != after.st_size ||
        before.st_mtime != after.st_mtime || before.st_ctime != after.st_ctime) goto done;
    ok = write_atomic(dest, data, length, 0600) && sync_committed_config(dest, data, length);
done:
    if (close(fd) != 0) ok = false;
    if (data) { memset(data, 0, length); free(data); }
    return ok;
}

static bool dns_lists_init_unhooked(void)
{
    char text[65536];
    /* A negative guard against the literal retired helper, NOT proof that an
     * arbitrary script is safe, selected, native-capable or free of side effects.
     * Main still owns the exact Piku fixed-53 init/reload binding and review. */
    return regular_config("/etc/init.d/smartdns") &&
           access("/etc/init.d/smartdns", X_OK) == 0 &&
           read_text("/etc/init.d/smartdns", text, sizeof(text)) &&
           !strstr(text, DNS_OUTLET_SCRIPT);
}

static json_object *dns_lists_get(struct uci_context *ctx, struct api_error *e)
{
    struct uci_package *smartdns = load_optional_package(ctx, "smartdns");
    struct uci_section *main;
    json_object *out;
    if (!smartdns) {
        fail(e, 409, "dns_lists_unavailable", "Stored SmartDNS lists cannot be loaded.");
        return NULL;
    }
    main = smartdns_main_section(ctx, smartdns, e);
    if (!main) return NULL;
    out = json_object_new_object();
    if (!out) {
        fail(e, 500, "out_of_memory", "Cannot allocate DNS lists readback.");
        return NULL;
    }
    if (!dns_filter_get(ctx, main, out, e)) { json_object_put(out); return NULL; }
    /* Only the six existing list fields. No invented service/mode/upstream
     * values and no success/capability flag inferred from a saved UCI file. */
    return out;
}

static bool dns_lists_body(json_object *body, struct api_error *e)
{
    static const char *const keys[] = {
        "blacklist_subscriptions", "whitelist_subscriptions",
        "blacklist_urls", "whitelist_urls",
        "blacklist_domains", "whitelist_domains",
        "cache_size", "serve_expired", "block_aaaa", "dualstack", NULL
    };
    static const char *const pagekeys[] = {
        "upstreams", "force_proxy", "rules", "overrides", "intercept", NULL
    };
    if (!body || !json_object_is_type(body, json_type_object))
        return invalid(e, "Expected a DNS lists object.");
    json_object_object_foreach(body, key, value) {
        size_t i;
        (void)value;
        for (i = 0; keys[i] && strcmp(keys[i], key); i++) {}
        if (!keys[i]) {
            for (i = 0; pagekeys[i] && strcmp(pagekeys[i], key); i++) {}
            if (pagekeys[i]) continue;
            return fail(e, 409, "dns_fixed_service_read_only",
                        "Service enablement, listener port, provider mode and per-WAN outlets are system-managed and cannot be posted.");
        }
    }
    return json_object_object_length(body) != 0 || invalid(e, "Supply at least one DNS list field.");
}

static bool dns_lists_filter_linked(struct uci_context *ctx, struct uci_section *main)
{
    struct uci_option *files = uci_lookup_option(ctx, main, "conf_files");
    struct uci_element *el;
    bool rules_file = false;
    size_t links = 0;
    char text[MAX_DNS_RULE_TEXT + 1];
    if (!files) return false;
    if (files->type == UCI_TYPE_STRING) {
        links = !strcmp(files->v.string, DNS_FILTER_CONF);
        rules_file = !strcmp(files->v.string, R3G_SMARTDNS_RULES);
    } else if (files->type == UCI_TYPE_LIST) {
        uci_foreach_element(&files->v.list, el) {
            if (!strcmp(el->name, DNS_FILTER_CONF)) links++;
            if (!strcmp(el->name, R3G_SMARTDNS_RULES)) {
                if (rules_file) return false;
                rules_file = true;
            }
        }
    } else return false;
    if (rules_file) {
        if (!safe_fixed_directory("/etc/smartdns/conf.d") ||
            !regular_config(R3G_SMARTDNS_RULES) ||
            !read_text(R3G_SMARTDNS_RULES, text, sizeof(text))) return false;
        for (const char *line = text; *line;) {
            const char *end = strchr(line, '\n');
            size_t length = end ? (size_t)(end - line) : strlen(line);
            if (length == sizeof(DNS_FILTER_INCLUDE) - 1 &&
                !memcmp(line, DNS_FILTER_INCLUDE, length)) links++;
            if (!end) break;
            line = end + 1;
        }
    }
    return links == 1;
}

#include "dns_page.inc"

static bool prepare_dns_lists(struct uci_context *ctx, json_object *body,
                              struct changes *ch, struct api_error *e)
{
    struct uci_package *smartdns;
    struct uci_section *main;
    struct uci_option *enabled, *port, *automatic;
    json_object *current;
    bool configured, ok;
    if (!dns_lists_body(body, e)) return false;
    smartdns = load_optional_package(ctx, "smartdns");
    if (!smartdns || !(main = smartdns_main_section(ctx, smartdns, e))) {
        if (!e || !e->status)
            fail(e, 409, "dns_lists_unavailable", "An existing unique SmartDNS configuration is required.");
        return false;
    }
    enabled = uci_lookup_option(ctx, main, "enabled");
    port = uci_lookup_option(ctx, main, "port");
    automatic = uci_lookup_option(ctx, main, "auto_set_dnsmasq");
    if (!enabled || enabled->type != UCI_TYPE_STRING || strcmp(enabled->v.string, "1") ||
        !port || port->type != UCI_TYPE_STRING || strcmp(port->v.string, "53") ||
        !automatic || automatic->type != UCI_TYPE_STRING || strcmp(automatic->v.string, "0"))
        return fail(e, 409, "dns_fixed_service_invariant",
                    "Fixed SmartDNS 53 settings are not installed. List saves do not migrate DNS or DHCP.");
    if (!safe_fixed_directory("/etc/smartdns"))
        return fail(e, 409, "dns_lists_unwired",
                    "The fixed SmartDNS configuration directory is unsafe or unavailable.");
    if (!dns_page_include(ctx, main, ch, e)) return false;
    if (!regular_config(DNS_FILTER_SCRIPT) || access(DNS_FILTER_SCRIPT, X_OK) != 0 ||
        !dns_lists_init_unhooked())
        return fail(e, 409, "dns_lists_unavailable", "The filter helper or the reviewed native SmartDNS init is unavailable, oversized or still names the retired outlet helper.");
    current = dns_lists_get(ctx, e);
    if (!current) return false;
    /* The existing validator changes only supplied list fields. In particular,
     * an omitted subscription category keeps its names, disabled URLs and order;
     * omitted manual domains are validated but never deleted/re-added. */
    ok = dns_filter_prepare(ctx, main, body, current, &configured, e);
    json_object_put(current);
    if (!ok) return false;
    if (!dns_page_full_prepare(ctx, smartdns, main, body, ch, e)) return false;
    if (!dns_page_prepare_settings(ctx, main, body, ch, e)) return false;
    (void)configured; /* Keep the filter include on last-list deletion too. */
    ch->packages[ch->count++] = smartdns;
    ch->dns_filter_apply = true;
    ch->dns_lists_only = true;
    return true;
}

static bool dns_lists_backup(struct snapshot *snap)
{
    if (!runtime_directory() || !rollback_directory() || apply_is_pending()) return false;
    for (size_t i = 0; i < sizeof(snapshot_files) / sizeof(snapshot_files[0]); i++) {
        if (!snapshot_included(snap->kind, i)) continue;
        if (!path_exists(snapshot_files[i].live)) {
            if (snapshot_required(snap->kind, i)) return false;
            continue;
        }
        if (!snapshot_regular_config(i, snapshot_files[i].live) ||
            !dns_lists_snapshot_copy(i, snapshot_files[i].live, snapshot_files[i].saved)) return false;
        snap->present[i] = true;
    }
    return sync_directory(R3G_ROLLBACK) && save_marker(snap);
}

/* config_set already owns the ordinary configuration lock and pending check.
 * Reuse its existing durable marker/restore machinery, not the retired DNS
 * outlet barrier or the old full-DNS prepare/reload transaction. */
static json_object *set_dns_lists(struct uci_context *ctx, json_object *body,
                                   struct api_error *e)
{
    struct changes ch = {0};
    struct snapshot snap = { .kind = DNS_LISTS_KIND, .created = monotime() };
    json_object *out;
    if (!prepare_dns_lists(ctx, body, &ch, e)) return NULL;
    if (ch.dns_page_settings) snprintf(snap.kind, sizeof(snap.kind), "%s", DNS_PAGE_KIND);
    if (!dns_lists_backup(&snap)) {
        fail(e, 500, "dns_lists_backup_failed", "Cannot save the existing DNS lists snapshot. No UCI commit or service reload was attempted.");
        return NULL;
    }
    if (!commit_changes(ctx, &ch, e)) return NULL;
    if (!sync_directory("/etc/smartdns") || !reload_pending(snap.kind)) {
        fail(e, 500, "dns_lists_reload_failed_committed",
             "DNS list settings were committed, but filter sync or SmartDNS reload failed. The prior UCI/filter snapshot is retained for existing recovery; effective DNS state is not verified.");
        return NULL;
    }
    snap.confirmed = true;
    if (!save_marker(&snap) || !finish_snapshot_dns(snap.kind)) {
        fail(e, 500, "dns_lists_finish_failed", "DNS lists were submitted, but durable completion failed; retained recovery state must be resolved before another save.");
        return NULL;
    }
    out = json_object_new_object();
    add_bool(out, "applied", true); /* Submission only, not a DNS health result. */
    return out;
}
