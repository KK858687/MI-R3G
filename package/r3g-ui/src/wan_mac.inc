/* SPDX-License-Identifier: GPL-2.0-only */
/* GET-only observation; never an override or authority to write configuration.
 * Included after wan2_switch.inc so the selected port uses its real ownership
 * checks, not a port-name/MAC inference. config_get() holds global_lock(). */
struct wan_mac_binding {
    bool configured, enabled;
    char port[5], proto[7], carrier[16], override[18];
};

static bool wan_mac_ifname(const char *name)
{
    size_t n = strlen(name);
    return n && n < 16 && strcmp(name, ".") && strcmp(name, "..") &&
           strspn(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") == n;
}

static bool wan_mac_binding_read(struct uci_context *ctx, struct uci_package *p,
                                  bool second, struct wan_mac_binding *b)
{
    struct uci_section *iface;
    const char *proto, *mac;
    memset(b, 0, sizeof(*b));
    if (!p || !r3g_dsa_default(ctx, p, NULL)) return false;
    iface = named_section(ctx, p, second ? "wan2" : "wan", "interface");
    if (!iface) return second && !uci_lookup_section(ctx, p, "wan2") &&
        !uci_lookup_section(ctx, p, "r3g_wan2_vlan") && !uci_lookup_section(ctx, p, w2_device_section);
    if (second) {
        const char *port = wan2_port(ctx, p); /* full managed switch layout */
        if (strcmp(port, "lan1") && strcmp(port, "lan2")) return false;
        strcpy(b->port, port);
    }
    proto = option(ctx, iface, "proto", "");
    if ((strcmp(proto, "dhcp") && strcmp(proto, "static") && strcmp(proto, "pppoe")) ||
        !device_name(ctx, p, iface, b->carrier, sizeof(b->carrier), 0) ||
        !wan_mac_ifname(b->carrier) || (second && strcmp(b->carrier, "eth0.3"))) return false;
    mac = device_mac(ctx, p, b->carrier);
    if (*mac && !v_mac(mac)) return false;
    strcpy(b->proto, proto);
    strcpy(b->override, mac);
    b->configured = true;
    b->enabled = !option_bool(ctx, iface, "disabled", false) && option_bool(ctx, iface, "auto", true);
    return true;
}

static bool wan_mac_same_stat(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

/* A bounded, independently parsed persisted snapshot. Do not reuse the
 * caller's cached UCI package as the after-read identity check. */
static bool wan_mac_snapshot(bool second, char *bytes, struct stat *stamp, struct wan_mac_binding *b)
{
    struct stat after;
    struct uci_context *fresh = NULL;
    struct uci_package *p = NULL;
    FILE *stream = NULL;
    bool ok = false;
    if (!regular_config("/etc/config/network") || lstat("/etc/config/network", stamp) || !S_ISREG(stamp->st_mode) ||
        stamp->st_size < 1 || stamp->st_size > (off_t)MAX_CONFIG_SIZE ||
        !read_text("/etc/config/network", bytes, MAX_CONFIG_SIZE + 1) ||
        strlen(bytes) != (size_t)stamp->st_size || lstat("/etc/config/network", &after) ||
        !wan_mac_same_stat(stamp, &after)) return false;
    fresh = uci_alloc_context();
    stream = fmemopen(bytes, strlen(bytes), "r");
    if (fresh && stream && uci_import(fresh, stream, "network", &p, true) == UCI_OK)
        ok = wan_mac_binding_read(fresh, p, second, b);
    if (stream) fclose(stream);
    if (fresh) uci_free_context(fresh);
    return ok;
}

/* Only fixed sysfs attributes of an already identity-bound, held directory.
 * Its /sys/class/net symlink is intentional; attribute symlinks are not. */
static bool wan_mac_line_at(int dir, const char *field, char *out, size_t cap)
{
    struct stat st;
    ssize_t n, extra;
    char tail;
    int fd = openat(dir, field, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    do { n = read(fd, out, cap - 1); } while (n < 0 && errno == EINTR);
    do { extra = read(fd, &tail, 1); } while (extra < 0 && errno == EINTR);
    bool ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && n > 0 && extra == 0 &&
              out[n - 1] == '\n' && !memchr(out, 0, (size_t)n);
    if (close(fd)) ok = false;
    if (ok) out[n - 1] = 0;
    return ok;
}

static bool wan_mac_device_read(int dir, char *mac, uint64_t *index)
{
    char type[8], number[24];
    if (!wan_mac_line_at(dir, "type", type, sizeof(type)) || strcmp(type, "1") ||
        !wan_mac_line_at(dir, "ifindex", number, sizeof(number)) ||
        !decimal(number, INT_MAX, index) || !*index ||
        !wan_mac_line_at(dir, "address", mac, 20) || !v_mac(mac)) return false;
    for (char *p = mac; *p; p++) *p = (char)toupper((unsigned char)*p);
    return true;
}

static bool wan_mac_status_matches(json_object *status, const struct wan_mac_binding *b, bool second)
{
    const char *l3 = jstr(status, "l3_device");
    bool ppp = !strcmp(b->proto, "pppoe");
    /* A down/starting interface may retain stale names from the prior profile.
     * Require the actual active L3 owner, even when the carrier still exists. */
    return json_object_is_type(jget(status, "up"), json_type_boolean) && jbool(status, "up", false) &&
           json_object_is_type(jget(status, "pending"), json_type_boolean) && !jbool(status, "pending", true) &&
           !strcmp(jstr(status, "proto"), b->proto) && !strcmp(jstr(status, "device"), b->carrier) &&
           !strcmp(l3, ppp ? (second ? "pppoe-wan2" : "pppoe-wan") : b->carrier);
}

static json_object *wan_mac_status_read(bool second)
{
    /* Fixed read-only RPCs, with a smaller observation-only budget than the
     * general telemetry helper: at most two 2s subprocess waits per GET. */
    const char *const argv[] = { "/bin/ubus", "-t", "1", "call",
        second ? "network.interface.wan2" : "network.interface.wan", "status", "{}", NULL };
    char data[R3G_MAX_BODY + 1];
    return run_command(argv, data, sizeof(data), 2) == 0 ? parse_json_request(data, strlen(data)) : NULL;
}

static json_object *wan_mac_observation(struct uci_context *ctx, struct uci_package *network,
                                         bool second, bool permitted)
{
    struct wan_mac_binding expected = {0}, before = {0}, after = {0};
    struct stat config_before, config_after, held, current;
    json_object *out = json_object_new_object(), *first = NULL, *last = NULL;
    char *bytes = NULL, *again = NULL, path[64], mac[20] = "", check[20] = "", id[224] = "";
    const char *state = "unknown";
    uint64_t index = 0, next_index = 0;
    int dir = -1, next_dir = -1;
    bool observed = false;
    if (!out) return NULL;
    if (!permitted || !wan_mac_binding_read(ctx, network, second, &expected)) goto done;
    bytes = malloc(MAX_CONFIG_SIZE + 1);
    again = malloc(MAX_CONFIG_SIZE + 1);
    if (!bytes || !again || !wan_mac_snapshot(second, bytes, &config_before, &before) ||
        memcmp(&expected, &before, sizeof(before))) goto done;
    if (before.configured && before.enabled && !apply_is_pending()) {
        first = wan_mac_status_read(second);
        if (!wan_mac_status_matches(first, &before, second)) goto recheck;
        snprintf(path, sizeof(path), "/sys/class/net/%s", before.carrier);
        dir = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dir < 0 || fstat(dir, &held) || !wan_mac_device_read(dir, mac, &index)) goto recheck;
        last = wan_mac_status_read(second);
        if (!wan_mac_status_matches(last, &before, second)) goto recheck;
        next_dir = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (next_dir < 0 || fstat(next_dir, &current) || current.st_dev != held.st_dev ||
            current.st_ino != held.st_ino || !wan_mac_device_read(next_dir, check, &next_index) ||
            index != next_index || strcmp(mac, check) || apply_is_pending()) goto recheck;
        /* Reject observed uptime rollback; this is not an incarnation pin. */
        json_object *a = jget(first, "uptime"), *z = jget(last, "uptime");
        if (!json_object_is_type(a, json_type_int) || !json_object_is_type(z, json_type_int) ||
            json_object_get_int64(a) < 0 || json_object_get_int64(z) < json_object_get_int64(a)) goto recheck;
        observed = true;
    }
recheck:
    if (!wan_mac_snapshot(second, again, &config_after, &after) ||
        !wan_mac_same_stat(&config_before, &config_after) || strcmp(bytes, again) ||
        memcmp(&before, &after, sizeof(before))) goto done;
    snprintf(id, sizeof(id), "v1:%llu:%llu:%llu:%lld:%ld:%lld:%ld",
        (unsigned long long)config_after.st_dev, (unsigned long long)config_after.st_ino,
        (unsigned long long)config_after.st_size, (long long)config_after.st_mtim.tv_sec,
        config_after.st_mtim.tv_nsec, (long long)config_after.st_ctim.tv_sec, config_after.st_ctim.tv_nsec);
    state = !before.configured ? "unconfigured" : observed ? "known" : "unknown";
done:
    if (dir >= 0) close(dir);
    if (next_dir >= 0) close(next_dir);
    add_string(out, "state", state);
    add_string(out, "interface", second ? "wan2" : "wan");
    add_string(out, "port", *id ? before.port : "");
    add_string(out, "proto", *id ? before.proto : "");
    add_string(out, "carrier", *id ? before.carrier : "");
    add_string(out, "device", !strcmp(state, "known") ? jstr(last, "device") : "");
    add_string(out, "l3_device", !strcmp(state, "known") ? jstr(last, "l3_device") : "");
    add_string(out, "address", !strcmp(state, "known") ? mac : "");
    add_int(out, "ifindex", !strcmp(state, "known") ? (int64_t)index : 0);
    add_string(out, "config_id", id);
    json_object_put(first); json_object_put(last);
    free(bytes); free(again);
    return out;
}
