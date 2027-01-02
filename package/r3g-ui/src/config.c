/* SPDX-License-Identifier: GPL-2.0-only */
#include "r3g.h"
#include "maintenance.h"
#include <uci.h>
#include "dsa_topology.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#define APPLY_FILE R3G_RUNTIME "/apply.json"
#define SNAP_MARKER R3G_ROLLBACK "/marker.json"
#define ORDINARY_BACKUP R3G_RUNTIME "/ordinary.backup"
#define MAX_CONFIG_SIZE 262144U
#define MAX_LEASES 64
#define MAX_DHCP_SERVERS 8
#define MAX_ROUTES 32
#define MAX_NAT_RULES 32
#define MAX_NAT_POLICIES 16
#define MAX_NAT_POLICY_GROUPS 8
#define MAX_NAT_POLICY_ADDRESSES 16
#define MAX_NAT_POLICY_NAME 48
#define NAT_POLICY_FILE "/etc/r3g-ui/nat-policies.json"
#define NAT_POLICY_CANDIDATE R3G_RUNTIME "/nat-policies.candidate"
#define NAT_POLICY_TEMPLATE "/usr/share/firewall4/templates/r3g-nat.uc"
#define FW4_RULESET_TEMPLATE "/usr/share/firewall4/templates/ruleset.uc"
#define MAC_GROUP_FILE "/etc/r3g-ui/mac-groups.json"
#define MAX_MAC_GROUPS 8
#define MAX_MAC_GROUP_ADDRESSES 16
#define MAX_MAC_GROUP_NAME 48
#define IPV6_GROUP_FILE "/etc/r3g-ui/ipv6-groups.json"
#define MAX_IPV6_GROUPS 8
#define MAX_IPV6_GROUP_ADDRESSES 16
#define MAX_IPV6_GROUP_NAME 48
#define MAX_DDNS_SERVICES 8
#define MAX_DNS_RULES 32
/* Include fully JSON-escaped domain keys and 64-byte labels, not just the
 * compact encoding emitted by json-c. The request parser rejects duplicates. */
#define MAX_DNS_RULE_NAMES (2U + MAX_DNS_RULES * (6U * (253U + 64U) + 8U))
#define MAX_DNS_OVERRIDES 32
#define MAX_DNS_UPSTREAMS 4
#define MAX_NETWORK_DNS 4
#define MAX_DNS_SUBSCRIPTIONS 15
#define MAX_DNS_SUBSCRIPTION_URL 512
#define MAX_DNS_SUBSCRIPTION_NAME 64
#define DNS_SMART_PORT 6053
/* SmartDNS 47.1 parses -set-mark with atoll(). This decimal bit (0x10000000)
 * identifies upstream sockets; mwan3 owns 0x3f00 and selects the actual link. */
#define DNS_UPSTREAM_MARK "268435456"
/* Retired project-owned WAN socket identities, read only for migration to the
 * shared DNS class. No fixed-outlet routing or capability ABI is installed. */
#define DNS_WAN_MARK "285228800"
#define DNS_WAN2_MARK "302006016"
#define DNS_DEFAULT_CACHE 1500
#define DNS_FILTER_CONF "/etc/smartdns/r3g-filter.conf"
#define DNS_FILTER_INCLUDE "conf-file " DNS_FILTER_CONF
#define DNS_FILTER_SCRIPT "/usr/sbin/r3g-dns-filter"
#define DNS_LISTS_KIND "dns-lists" /* Existing journal kind, not an HTTP action. */
#define DNS_PAGE_KIND "dns-page"
#define DNS_FILTER_SNAPSHOT_INDEX 8U
#define MAX_DNS_FILTER_SNAPSHOT 4194304U /* Existing filter helper's file limit. */
#define DNS_INTERCEPT_SCRIPT "/usr/sbin/r3g-dns-intercept"
#define DNS_OUTLET_SCRIPT "/usr/sbin/r3g-dns-outlet" /* Negative init scan only. */
#define DNS_INTERCEPT_RULES "/var/run/r3g-dns-intercept/rules.nft"
#define DNS_RELOAD_DUE R3G_RUNTIME "/dns-firewall.pending"
#define MAX_NTP_SERVERS 4
#define MAX_NTP_INTERFACES 4
#define MAX_ARP_ENTRIES 64
#define MAX_ARP_INTERFACES 2
#define MAX_FIREWALL_MAC_ACCESS 32
#define MAX_DNS_RULE_TEXT 12288U
#define MAX_RADIOS 8
#define MAX_WIFI_IFACES 64
#define MAX_WIFI_APS_PER_RADIO 4
#define MAX_WIFI_MACS 64
#define RELOAD_TIMEOUT 4
#define DNS_OUTLET_TIMEOUT 12 /* Fixed SmartDNS reload only; no outlet process. */
#define WORKER_GRACE 60 /* Multi-WAN restoration has up to 55 s of bounded commands. */
#define DDNS_CONFIG_PATH "/etc/config/ddns"
#define WATCHDOG_POLL_MS 1000

struct watchdog_heartbeat {
    pid_t pid;
    char instance[65];
    long long sequence;
    long long updated_ms;
};

/* Only the independent --watchdog process calls the writer. POSIX record locks
 * are process-owned (not inherited by reload children) and are released on exit.
 * It must never open/close its own lease via the read-only health helpers: doing
 * so would release this process's record lock on the same inode. */
static struct {
    int fd;
    pid_t pid;
    char instance[65];
    long long sequence;
} watchdog_runtime = { .fd = -1 };

static long long monotime_ms(void)
{
    struct timespec ts;
    long long milliseconds, remainder;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0 ||
        ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L ||
        (uint64_t)ts.tv_sec > (uint64_t)LLONG_MAX / 1000U) return 0;
    milliseconds = (long long)ts.tv_sec * 1000LL;
    remainder = ts.tv_nsec / 1000000LL;
    if (milliseconds > LLONG_MAX - remainder) return 0;
    return milliseconds + remainder;
}

/* Never construct either an executable, a UCI path, or a backup path from JSON. */
static const struct {
    const char *name;
    const char *live;
    const char *saved;
} snapshot_files[] = {
    { "network", "/etc/config/network", R3G_ROLLBACK "/network" },
    { "wireless", "/etc/config/wireless", R3G_ROLLBACK "/wireless" },
    { "uhttpd", "/etc/config/uhttpd", R3G_ROLLBACK "/uhttpd" },
    { "dhcp", "/etc/config/dhcp", R3G_ROLLBACK "/dhcp" },
    { "firewall", "/etc/config/firewall", R3G_ROLLBACK "/firewall" },
    { "smartdns", R3G_SMARTDNS_CONFIG, R3G_ROLLBACK "/smartdns" },
    { "smartdns-rules", R3G_SMARTDNS_RULES, R3G_ROLLBACK "/smartdns-rules" },
    { "mwan3", "/etc/config/mwan3", R3G_ROLLBACK "/mwan3" },
    { "smartdns-filter", DNS_FILTER_CONF, R3G_ROLLBACK "/smartdns-filter" }
};

struct snapshot {
    bool present[sizeof(snapshot_files) / sizeof(snapshot_files[0])];
    bool confirmed;
    char kind[16];
    long long created;
};

struct pending {
    char token[65];
    char owner[65];
    char kind[16];
    char phase[24];
    char lan_ip[INET_ADDRSTRLEN];
    char error[64];
    long long created;
    long long deadline;
    long long activate_at;
    long long worker_started;
    pid_t worker;
    pid_t request_pid;
    bool activated;
    bool recovery;
};

struct changes {
    struct uci_package *packages[4];
    size_t count;
    char lan_ip[INET_ADDRSTRLEN];
    bool dns_rules_set;
    bool dns_filter_apply;
    bool dns_lists_only;
    bool dns_page_settings;
    /* Frozen DNS includes reject these flags; no legacy lifecycle sets them. */
    bool dns_outlet_guard;
    bool dns_outlet_suspended;
    char dns_rules[MAX_DNS_RULE_TEXT];
};

struct arp_entry_value {
    const char *id;
    const char *name;
    const char *ip;
    const char *mac;
    const char *interface;
    const char *mode;
    bool enabled;
    struct uci_section *section;
};

static bool dns_lists_snapshot_copy(size_t index, const char *source, const char *dest);
static bool dns_lists_init_unhooked(void);
static bool dns_fixed_architecture(void);
static bool dns_fixed_snapshot_compatible(const struct snapshot *snap);

struct arp_interface_value {
    char id[32];
    char ip[INET_ADDRSTRLEN];
    char mask[INET_ADDRSTRLEN];
    int64_t vid;
};

struct firewall_mac_access_value {
    const char *id;
    const char *mac;
    const char *path;
    bool enabled;
    struct uci_section *section;
};

static struct uci_section *device_section(struct uci_context *ctx, struct uci_package *p,
                                          const char *name, const char *type, bool *ambiguous);
static json_object *get_upnp_capability(void);
static bool upnp_groups_valid(json_object *groups, json_object *previous, struct api_error *e);
static json_object *read_time_groups(struct api_error *e);
static bool time_group_ref_valid(json_object *entry, struct api_error *e);
static bool time_group_active(json_object *document, const char *name, const struct tm *local);

static bool fail(struct api_error *e, int status, const char *code, const char *message)
{
    set_error(e, status, code, message);
    return false;
}

static bool invalid(struct api_error *e, const char *message)
{
    return fail(e, 400, "invalid_config", message);
}

static bool object_keys(json_object *o, const char *const keys[], struct api_error *e)
{
    if (!o || !json_object_is_type(o, json_type_object))
        return invalid(e, "Expected a JSON object.");
    json_object_object_foreach(o, key, value) {
        size_t i;
        (void)value;
        for (i = 0; keys[i] && strcmp(keys[i], key); i++) {}
        if (!keys[i]) return invalid(e, "Unknown configuration field.");
    }
    return true;
}

static bool string_value(json_object *v, const char **out, struct api_error *e)
{
    if (!v || !json_object_is_type(v, json_type_string))
        return invalid(e, "Expected a string.");
    *out = json_object_get_string(v);
    if (strlen(*out) != (size_t)json_object_get_string_len(v))
        return invalid(e, "Strings must not contain NUL bytes.");
    return true;
}

static bool string_field(json_object *o, const char *key, const char *fallback,
                         const char **out, struct api_error *e)
{
    json_object *v;
    if (!json_object_object_get_ex(o, key, &v)) {
        *out = fallback;
        return true;
    }
    return string_value(v, out, e);
}

static bool bool_field(json_object *o, const char *key, bool fallback,
                       bool *out, struct api_error *e)
{
    json_object *v;
    if (!json_object_object_get_ex(o, key, &v)) {
        *out = fallback;
        return true;
    }
    if (!v || !json_object_is_type(v, json_type_boolean))
        return invalid(e, "Expected a boolean.");
    *out = json_object_get_boolean(v);
    return true;
}

static bool int_field(json_object *o, const char *key, int64_t fallback,
                      int64_t *out, struct api_error *e)
{
    json_object *v;
    if (!json_object_object_get_ex(o, key, &v)) {
        *out = fallback;
        return true;
    }
    if (!v || !json_object_is_type(v, json_type_int))
        return invalid(e, "Expected an integer.");
    *out = json_object_get_int64(v);
    return true;
}

static bool hex_id(const char *s)
{
    if (!s || strlen(s) != 64) return false;
    for (size_t i = 0; i < 64; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f')))
            return false;
    return true;
}

static bool sync_directory(const char *path)
{
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    bool ok;
    if (fd < 0) return false;
    ok = fsync(fd) == 0;
    if (close(fd) != 0) ok = false;
    return ok;
}

static bool safe_fixed_directory(const char *path)
{
    char current[PATH_MAX];
    struct stat st;
    size_t length;
    if (!path || path[0] != '/' || strlen(path) >= sizeof(current)) return false;
    snprintf(current, sizeof(current), "%s", path);
    length = strlen(current);
    if (!length || current[length - 1] == '/') return false;
    for (size_t i = 1; i <= length; i++) {
        if (current[i] != '/' && current[i] != 0) continue;
        {
            char saved = current[i];
            current[i] = 0;
            if (lstat(current, &st) != 0 || !S_ISDIR(st.st_mode) ||
                st.st_uid != geteuid() || (st.st_mode & 0022)) return false;
            current[i] = saved;
        }
    }
    return true;
}

static bool private_directory(const char *path, const char *parent)
{
    struct stat st;
    return ensure_private_dir(path) && lstat(path, &st) == 0 &&
           S_ISDIR(st.st_mode) && st.st_uid == geteuid() &&
           chmod(path, 0700) == 0 && sync_directory(path) &&
           sync_directory(parent);
}

static bool runtime_directory(void)
{
    return private_directory(R3G_RUNTIME, "/tmp");
}

static bool rollback_directory(void)
{
    return private_directory("/etc/r3g-ui", "/etc") &&
           private_directory(R3G_ROLLBACK, "/etc/r3g-ui");
}

static bool path_exists(const char *path)
{
    struct stat st;
    /* An I/O/permission error must fail closed, not enable configuration writes. */
    return lstat(path, &st) == 0 || errno != ENOENT;
}

static bool snapshot_included(const char *kind, size_t index)
{
    if (index >= sizeof(snapshot_files) / sizeof(snapshot_files[0])) return false;
    if (!strcmp(kind, DNS_LISTS_KIND))
        return index == 5 || index == DNS_FILTER_SNAPSHOT_INDEX;
    if (!strcmp(kind, DNS_PAGE_KIND))
        return index == 3 || index == 5 || index == 6 || index == DNS_FILTER_SNAPSHOT_INDEX;
    if (!strcmp(kind, "multiwan"))
        return index == 0 || index == 3 || index == 4 || index == 7;
    if (!strcmp(kind, "network") || !strcmp(kind, "wifi"))
        return index <= 2;
    if (!strcmp(kind, "vlan") || !strcmp(kind, "routes"))
        return index == 0 || (!strcmp(kind, "vlan") && (index == 2 || index == 4));
    if (!strcmp(kind, "ipv6"))
        return index == 0 || index == 3;
    if (!strcmp(kind, "dhcp"))
        return index == 0 || index == 2 || index == 3 || index == 4;
    if (!strcmp(kind, "dns"))
        return index == 3 || index == 5 || index == 6;
    if (!strcmp(kind, "nat"))
        return index == 4;
    return false;
}

static bool snapshot_required(const char *kind, size_t index)
{
    if (!strcmp(kind, DNS_LISTS_KIND) || !strcmp(kind, DNS_PAGE_KIND)) return index == 5;
    if (!strcmp(kind, "network") || !strcmp(kind, "wifi"))
        return index == 0 || index == 2;
    if (!strcmp(kind, "vlan"))
        return index == 0 || index == 2 || index == 4;
    if (!strcmp(kind, "dns"))
        return index == 3;
    return snapshot_included(kind, index);
}

static bool regular_config(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0 && S_ISREG(st.st_mode) &&
           st.st_size >= 0 && (uint64_t)st.st_size <= MAX_CONFIG_SIZE;
}

static bool snapshot_regular_config(size_t index, const char *path)
{
    struct stat st;
    if (index != DNS_FILTER_SNAPSHOT_INDEX) return regular_config(path);
    return lstat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0 &&
           (uint64_t)st.st_size <= MAX_DNS_FILTER_SNAPSHOT;
}

static bool unlink_known(const char *path)
{
    return unlink(path) == 0 || errno == ENOENT;
}

static bool save_json(const char *path, const char *directory, json_object *o)
{
    const char *text = json_object_to_json_string_ext(o, JSON_C_TO_STRING_PLAIN);
    return text && write_atomic(path, text, strlen(text), 0600) &&
           sync_directory(directory);
}

static json_object *load_json(const char *path)
{
    char text[4096];
    json_object *o;
    struct json_tokener *tok;
    enum json_tokener_error err;
    size_t end;
    if (!regular_config(path) || !read_text(path, text, sizeof(text))) return NULL;
    tok = json_tokener_new_ex(12);
    if (!tok) return NULL;
    o = json_tokener_parse_ex(tok, text, (int)strlen(text));
    err = json_tokener_get_error(tok);
    end = json_tokener_get_parse_end(tok);
    while (text[end] && isspace((unsigned char)text[end])) end++;
    if (err != json_tokener_success || text[end] || !o || !json_object_is_type(o, json_type_object)) {
        if (o) json_object_put(o);
        o = NULL;
    }
    json_tokener_free(tok);
    return o;
}

static bool watchdog_lease_acquire(void)
{
    struct stat st, named;
    struct flock lease;
    if (watchdog_runtime.fd >= 0) {
        /* Fail closed if a privileged external tool replaced the lease path. */
        return watchdog_runtime.pid == getpid() &&
               fstat(watchdog_runtime.fd, &st) == 0 &&
               lstat(R3G_WATCHDOG_LOCK, &named) == 0 &&
               S_ISREG(named.st_mode) && named.st_dev == st.st_dev && named.st_ino == st.st_ino;
    }
    if (!runtime_directory()) return false;
    memset(&lease, 0, sizeof(lease));
    lease.l_type = F_WRLCK;
    lease.l_whence = SEEK_SET;
    watchdog_runtime.fd = open(R3G_WATCHDOG_LOCK,
                               O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    if (watchdog_runtime.fd < 0) return false;
    if (fstat(watchdog_runtime.fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || st.st_nlink != 1 || (st.st_mode & 07777) != 0600 ||
        fcntl(watchdog_runtime.fd, F_SETLK, &lease) != 0) {
        close(watchdog_runtime.fd);
        watchdog_runtime.fd = -1;
        return false;
    }
    watchdog_runtime.pid = getpid();
    watchdog_runtime.sequence = 0;
    if (!random_hex(watchdog_runtime.instance, 32)) {
        close(watchdog_runtime.fd);
        watchdog_runtime.fd = -1;
        return false;
    }
    return true;
}

static bool watchdog_heartbeat_write(void)
{
    json_object *o;
    long long now;
    bool ok;
    if (!watchdog_lease_acquire() || watchdog_runtime.sequence == LLONG_MAX ||
        (now = monotime_ms()) <= 0) return false;
    o = json_object_new_object();
    if (!o) return false;
    watchdog_runtime.sequence++;
    add_int(o, "version", 1);
    add_int(o, "pid", watchdog_runtime.pid);
    add_string(o, "instance", watchdog_runtime.instance);
    add_int(o, "sequence", watchdog_runtime.sequence);
    add_int(o, "updated_ms", now);
    ok = save_json(R3G_WATCHDOG_HEARTBEAT, R3G_RUNTIME, o);
    json_object_put(o);
    if (!ok) watchdog_runtime.sequence--;
    return ok;
}

static const char *config_path(const char *name)
{
    static const char *const names[] = {
        "network", "wireless", "uhttpd", "dhcp", "firewall", "system", "smartdns", "ddns", "upnpd", "mwan3", NULL
    };
    static const char *const paths[] = {
        "/etc/config/network", "/etc/config/wireless", "/etc/config/uhttpd",
        "/etc/config/dhcp", "/etc/config/firewall", "/etc/config/system",
        R3G_SMARTDNS_CONFIG, DDNS_CONFIG_PATH, "/etc/config/upnpd", "/etc/config/mwan3"
    };
    for (size_t i = 0; names[i]; i++) if (!strcmp(name, names[i])) return paths[i];
    return NULL;
}

/* Absolute, fixed paths deliberately bypass other programs' uncommitted UCI
 * deltas and runtime override directories. Only the actual persisted file is
 * backed up and committed. No extended section lookup syntax is accepted. */
static struct uci_package *load_package(struct uci_context *ctx, const char *name,
                                        struct api_error *e)
{
    const char *path = config_path(name);
    struct uci_package *p = uci_lookup_package(ctx, name);
    if (p) return p;
    if (path && regular_config(path) && uci_load(ctx, path, &p) == UCI_OK) return p;
    fail(e, 500, "uci_load_failed", "Required UCI configuration cannot be loaded.");
    return NULL;
}

static struct uci_section *named_section(struct uci_context *ctx, struct uci_package *p,
                                         const char *name, const char *type)
{
    struct uci_section *s;
    if (!p || !v_identifier(name)) return NULL;
    s = uci_lookup_section(ctx, p, name);
    return s && !strcmp(s->type, type) ? s : NULL;
}

static struct uci_section *first_section(struct uci_package *p, const char *type)
{
    struct uci_element *el;
    uci_foreach_element(&p->sections, el) {
        struct uci_section *s = uci_to_section(el);
        if (!strcmp(s->type, type)) return s;
    }
    return NULL;
}

static const char *option(struct uci_context *ctx, struct uci_section *s,
                           const char *key, const char *fallback)
{
    const char *v = s ? uci_lookup_option_string(ctx, s, key) : NULL;
    return v ? v : fallback;
}

static bool set_option(struct uci_context *ctx, struct uci_section *s,
                       const char *key, const char *value, struct api_error *e);
static bool delete_option(struct uci_context *ctx, struct uci_section *s,
                          const char *key, struct api_error *e);
static bool dhcp_host_mask_get(struct uci_context *ctx, struct uci_package *dhcp,
                               struct uci_section *host, char *out, size_t capacity,
                               struct api_error *e);
static bool dhcp_stable_section(struct uci_context *ctx, struct uci_section *s,
                                const char *prefix, struct api_error *e);
static bool dhcp_host_mask_set(struct uci_context *ctx, struct uci_package *dhcp,
                               struct uci_section *host, const char *mask,
                               struct api_error *e);
static bool dhcp_host_mask_clear(struct uci_context *ctx, struct uci_package *dhcp,
                                 struct uci_section *host, struct api_error *e);
static bool dhcp_host_mask_validate(const char *host_ip, const char *mask,
                                    const char *server_ip, const char *server_mask,
                                    const char *server_gateway, struct api_error *e);

static bool device_name(struct uci_context *ctx, struct uci_package *p,
                        struct uci_section *iface, char *out, size_t cap, unsigned depth)
{
    const char *name;
    if (!iface || depth > 2) return false;
    name = option(ctx, iface, "device", option(ctx, iface, "ifname", ""));
    if (!*name || strlen(name) >= cap || strpbrk(name, " \t\r\n")) return false;
    if (name[0] == '@') {
        struct uci_section *parent;
        if (!v_identifier(name + 1)) return false;
        parent = named_section(ctx, p, name + 1, "interface");
        if (!parent || parent == iface) return false;
        return device_name(ctx, p, parent, out, cap, depth + 1);
    }
    snprintf(out, cap, "%s", name);
    return true;
}

static const char *device_mac(struct uci_context *ctx, struct uci_package *p,
                              const char *name)
{
    struct uci_element *el;
    struct uci_section *found = NULL;
    uci_foreach_element(&p->sections, el) {
        struct uci_section *s = uci_to_section(el);
        if (!strcmp(s->type, "device") && !strcmp(option(ctx, s, "name", ""), name)) {
            if (found) return "";
            found = s;
        }
    }
    return option(ctx, found, "macaddr", "");
}

static bool set_device_mac(struct uci_context *ctx, struct uci_package *p,
                           struct uci_section *iface, const char *mac,
                           struct api_error *e)
{
    struct uci_element *el;
    struct uci_section *found = NULL;
    char name[64];
    if (!device_name(ctx, p, iface, name, sizeof(name), 0))
        return fail(e, 409, "unsupported_device", "The interface has no single supported network device.");
    uci_foreach_element(&p->sections, el) {
        struct uci_section *s = uci_to_section(el);
        if (!strcmp(s->type, "device") && !strcmp(option(ctx, s, "name", ""), name)) {
            if (found && found != s)
                return fail(e, 409, "unsupported_device", "Multiple device sections match this interface.");
            found = s;
        }
    }
    if (!found) {
        if (!*mac) return true;
        if (uci_add_section(ctx, p, "device", &found) != UCI_OK)
            return fail(e, 500, "uci_set_failed", "Cannot create a network device section.");
        if (!set_option(ctx, found, "name", name, e)) return false;
    }
    return *mac ? set_option(ctx, found, "macaddr", mac, e) :
                  delete_option(ctx, found, "macaddr", e);
}

static bool option_bool(struct uci_context *ctx, struct uci_section *s,
                         const char *key, bool fallback)
{
    const char *v = option(ctx, s, key, NULL);
    if (!v) return fallback;
    return !strcmp(v, "1") || !strcmp(v, "true") || !strcmp(v, "yes") || !strcmp(v, "on");
}

static bool decimal(const char *s, uint64_t max, uint64_t *out)
{
    uint64_t n = 0;
    if (!s || !*s) return false;
    for (; *s; s++) {
        unsigned digit;
        if (*s < '0' || *s > '9') return false;
        digit = (unsigned)(*s - '0');
        if (n > max / 10 || (n == max / 10 && digit > max % 10)) return false;
        n = n * 10 + digit;
    }
    *out = n;
    return true;
}

static int64_t option_integer(struct uci_context *ctx, struct uci_section *s,
                               const char *key, int64_t fallback)
{
    uint64_t n;
    const char *v = option(ctx, s, key, NULL);
    if (!v) return fallback;
    return decimal(v, INT_MAX, &n) ? (int64_t)n : -1;
}

static struct uci_ptr option_ptr(struct uci_context *ctx, struct uci_section *s,
                                 const char *key, const char *value)
{
    struct uci_ptr ptr;
    memset(&ptr, 0, sizeof(ptr));
    ptr.p = s->package;
    ptr.s = s;
    ptr.package = s->package->e.name;
    ptr.section = s->e.name;
    ptr.option = key;
    ptr.value = value;
    if (key) ptr.o = uci_lookup_option(ctx, s, key);
    return ptr;
}

static bool set_option(struct uci_context *ctx, struct uci_section *s,
                        const char *key, const char *value, struct api_error *e)
{
    struct uci_ptr ptr = option_ptr(ctx, s, key, value);
    if (ptr.o && ptr.o->type == UCI_TYPE_STRING && !strcmp(ptr.o->v.string, value))
        return true;
    if (uci_set(ctx, &ptr) == UCI_OK) return true;
    return fail(e, 500, "uci_set_failed", "Cannot update UCI configuration.");
}

static bool delete_option(struct uci_context *ctx, struct uci_section *s,
                           const char *key, struct api_error *e)
{
    struct uci_ptr ptr = option_ptr(ctx, s, key, NULL);
    if (!ptr.o || uci_delete(ctx, &ptr) == UCI_OK) return true;
    return fail(e, 500, "uci_set_failed", "Cannot update UCI configuration.");
}

static bool add_list(struct uci_context *ctx, struct uci_section *s,
                      const char *key, const char *value, struct api_error *e)
{
    struct uci_ptr ptr = option_ptr(ctx, s, key, value);
    if (uci_add_list(ctx, &ptr) == UCI_OK) return true;
    return fail(e, 500, "uci_set_failed", "Cannot update UCI configuration.");
}

static bool delete_section(struct uci_context *ctx, struct uci_section *s,
                             struct api_error *e)
{
    struct uci_ptr ptr = option_ptr(ctx, s, NULL, NULL);
    if (uci_delete(ctx, &ptr) == UCI_OK) return true;
    return fail(e, 500, "uci_set_failed", "Cannot update DHCP reservations.");
}

static uint32_t ipv4_number(const char *s)
{
    struct in_addr a;
    if (inet_pton(AF_INET, s, &a) != 1) return 0;
    return ntohl(a.s_addr);
}

static int ipv4_mask_prefix(const char *mask)
{
    uint32_t value;
    int prefix = 0;
    if (!v_netmask(mask)) return -1;
    value = ipv4_number(mask);
    while (prefix < 32 && (value & (1U << (31 - prefix)))) prefix++;
    return prefix;
}

static bool lan_address(struct uci_context *ctx, struct uci_package *p,
                          const char **ip, const char **mask, struct api_error *e)
{
    struct uci_section *lan = named_section(ctx, p, "lan", "interface");
    *ip = option(ctx, lan, "ipaddr", "");
    *mask = option(ctx, lan, "netmask", "");
    if (lan && !strcmp(option(ctx, lan, "proto", ""), "static") &&
        !option_bool(ctx, lan, "disabled", false) && v_lan_pair(*ip, *mask)) return true;
    return fail(e, 409, "unsupported_lan", "An enabled static IPv4 LAN interface is required.");
}

static bool pool_valid(const char *ip, const char *mask, int64_t start, int64_t limit)
{
    uint32_t hosts = ~ipv4_number(mask);
    uint32_t router = ipv4_number(ip) & hosts;
    uint64_t last;
    if (start < 1 || start > INT_MAX || limit < 1 || limit > 65535) return false;
    last = (uint64_t)start + (uint64_t)limit - 1;
    return last < hosts && !(router >= (uint64_t)start && router <= last);
}

static bool host_ip_valid(const char *ip, const char *lan_ip, const char *mask)
{
    uint32_t a, l, m, host;
    if (!v_ipv4(ip)) return false;
    a = ipv4_number(ip);
    l = ipv4_number(lan_ip);
    m = ipv4_number(mask);
    host = a & ~m;
    return (a & m) == (l & m) && host != 0 && host != ~m && a != l;
}

static bool ipv4_subnets_overlap(const char *first_ip, const char *first_mask,
                                 const char *second_ip, const char *second_mask)
{
    uint32_t first = ipv4_number(first_ip), first_netmask = ipv4_number(first_mask);
    uint32_t second = ipv4_number(second_ip), second_netmask = ipv4_number(second_mask);
    return ((first & second_netmask) == (second & second_netmask)) ||
           ((first & first_netmask) == (second & first_netmask));
}

/* True only for a single, exclusively LAN network binding. Guest/STA/mesh
 * sections and arbitrary sections with a coincidental identifier stay hidden. */
static bool lan_binding(struct uci_context *ctx, struct uci_section *s,
                          const char *key, bool allow_missing)
{
    struct uci_option *o = uci_lookup_option(ctx, s, key);
    struct uci_element *el;
    size_t count = 0;
    if (!o) return allow_missing;
    if (o->type == UCI_TYPE_STRING) {
        const char *p = o->v.string, *end;
        while (isspace((unsigned char)*p)) p++;
        end = p + strlen(p);
        while (end > p && isspace((unsigned char)end[-1])) end--;
        return end - p == 3 && !strncmp(p, "lan", 3);
    }
    uci_foreach_element(&o->v.list, el) {
        if (strcmp(el->name, "lan") || ++count > 1) return false;
    }
    return count == 1;
}

static bool lan_ap(struct uci_context *ctx, struct uci_section *s, const char *radio)
{
    return !strcmp(s->type, "wifi-iface") && v_identifier(s->e.name) &&
           !strcmp(option(ctx, s, "device", ""), radio) &&
           !strcmp(option(ctx, s, "mode", ""), "ap") &&
           lan_binding(ctx, s, "network", false);
}

static const char *radio_band(struct uci_context *ctx, struct uci_section *s)
{
    const char *band = option(ctx, s, "band", "");
    const char *hwmode = option(ctx, s, "hwmode", "");
    if (!strcmp(band, "2g") || !strcmp(band, "5g") || !strcmp(band, "6g")) return band;
    if (!strcmp(hwmode, "11a") || !strcmp(hwmode, "11na") || !strcmp(hwmode, "11ac"))
        return "5g";
    if (!strcmp(hwmode, "11g") || !strcmp(hwmode, "11ng") || !strcmp(hwmode, "11b"))
        return "2g";
    return "unknown";
}

static bool wifi_string_option(struct uci_context *ctx, struct uci_section *s,
                               const char *key, const char *fallback,
                               const char **value, struct api_error *e)
{
    struct uci_option *option_value = uci_lookup_option(ctx, s, key);
    if (!option_value) {
        *value = fallback;
        return true;
    }
    if (option_value->type != UCI_TYPE_STRING)
        return fail(e, 409, "unsupported_wifi",
                    "A Wi-Fi option has a malformed UCI type and cannot be interpreted safely.");
    *value = option_value->v.string;
    return true;
}

static bool wifi_disabled_option(struct uci_context *ctx, struct uci_section *s,
                                bool fallback, bool *disabled,
                                struct api_error *e)
{
    const char *value;
    if (!wifi_string_option(ctx, s, "disabled", fallback ? "1" : "0", &value, e))
        return false;
    if (!strcmp(value, "1") || !strcmp(value, "true") ||
        !strcmp(value, "yes") || !strcmp(value, "on")) {
        *disabled = true;
        return true;
    }
    if (!strcmp(value, "0") || !strcmp(value, "false") ||
        !strcmp(value, "no") || !strcmp(value, "off")) {
        *disabled = false;
        return true;
    }
    return fail(e, 409, "unsupported_wifi",
                "A Wi-Fi disabled option has an unsupported value and cannot be interpreted safely.");
}

static bool wifi_encryption_option(struct uci_context *ctx, struct uci_section *s,
                                   const char **encryption,
                                   struct api_error *e)
{
    if (!wifi_string_option(ctx, s, "encryption", "none", encryption, e))
        return false;
    if (strcmp(*encryption, "none") && strcmp(*encryption, "psk2") &&
        strcmp(*encryption, "sae-mixed"))
        return fail(e, 409, "unsupported_wifi",
                    "An AP encryption setting is outside the supported native security modes.");
    return true;
}

static bool wifi_security_options(struct uci_context *ctx, struct uci_section *s,
                                  const char **encryption, const char **key,
                                  bool *disabled, struct api_error *e)
{
    return wifi_encryption_option(ctx, s, encryption, e) &&
           wifi_string_option(ctx, s, "key", "", key, e) &&
           wifi_disabled_option(ctx, s, false, disabled, e);
}

static bool wifi_macfilter_get(struct uci_context *ctx, struct uci_section *iface,
                               const char **filter, struct api_error *e)
{
    struct uci_option *o = uci_lookup_option(ctx, iface, "macfilter");
    *filter = "disable";
    if (!o) return true;
    if (o->type != UCI_TYPE_STRING ||
        (strcmp(o->v.string, "disable") && strcmp(o->v.string, "allow") &&
         strcmp(o->v.string, "deny")))
        return fail(e, 409, "unsupported_wifi",
                    "An AP has a MAC filter value outside the native disable/allow/deny UCI contract.");
    *filter = o->v.string;
    return true;
}

static bool wifi_maclist_get(struct uci_context *ctx, struct uci_section *iface,
                             json_object *array, struct api_error *e)
{
    struct uci_option *o = uci_lookup_option(ctx, iface, "maclist");
    struct uci_element *el;
    size_t count = 0;
    if (!o) return true;
    if (o->type != UCI_TYPE_LIST)
        return fail(e, 409, "unsupported_wifi",
                    "An AP MAC list is not represented by the supported native UCI list type.");
    uci_foreach_element(&o->v.list, el) {
        if (++count > MAX_WIFI_MACS || !v_mac(el->name))
            return fail(e, 409, "unsupported_wifi",
                        "An AP MAC list contains an invalid address or exceeds 64 entries.");
        for (size_t i = 0; i < json_object_array_length(array); i++) {
            const char *previous = json_object_get_string(json_object_array_get_idx(array, i));
            if (!strcasecmp(previous, el->name))
                return fail(e, 409, "unsupported_wifi", "An AP MAC list contains duplicate addresses.");
        }
        json_object_array_add(array, json_object_new_string(el->name));
    }
    return true;
}

static bool wifi_maclist_json_valid(json_object *array, struct api_error *e)
{
    if (!array || !json_object_is_type(array, json_type_array) ||
        json_object_array_length(array) > MAX_WIFI_MACS)
        return invalid(e, "Each wireless MAC list supports at most 64 addresses.");
    for (size_t i = 0; i < json_object_array_length(array); i++) {
        json_object *item = json_object_array_get_idx(array, i);
        const char *mac;
        if (!string_value(item, &mac, e) || !v_mac(mac))
            return invalid(e, "Wireless MAC lists require valid unicast MAC addresses.");
        for (size_t j = 0; j < i; j++)
            if (!strcasecmp(mac, json_object_get_string(json_object_array_get_idx(array, j))))
                return invalid(e, "Duplicate MAC addresses are not allowed in a wireless MAC list.");
    }
    return true;
}

static bool wifi_ap_native_fields_valid(struct uci_context *ctx,
                                        struct uci_section *iface,
                                        struct api_error *e)
{
    const char *ssid, *encryption, *key, *filter;
    bool disabled;
    json_object *maclist = json_object_new_array();
    struct uci_option *macaddr;
    bool ok;
    if (!maclist) return fail(e, 500, "out_of_memory", "Cannot inspect wireless AP settings.");
    ok = wifi_string_option(ctx, iface, "ssid", "", &ssid, e) &&
         wifi_security_options(ctx, iface, &encryption, &key, &disabled, e) &&
         v_ssid(ssid) &&
         (!strcmp(encryption, "none") ? !*key : v_wifi_key(key, encryption)) &&
         wifi_macfilter_get(ctx, iface, &filter, e) &&
         wifi_maclist_get(ctx, iface, maclist, e);
    json_object_put(maclist);
    if (!ok)
        return e->status < 400 ?
            fail(e, 409, "unsupported_wifi",
                 "A wireless AP has invalid SSID or native security settings.") : false;
    macaddr = uci_lookup_option(ctx, iface, "macaddr");
    if (macaddr && (macaddr->type != UCI_TYPE_STRING || !v_mac(macaddr->v.string)))
        return fail(e, 409, "unsupported_wifi",
                    "A wireless AP MAC address is malformed.");
    return true;
}

static bool wifi_ap_delete_fields_valid(struct uci_context *ctx,
                                        struct uci_section *iface,
                                        struct api_error *e)
{
    static const char *const string_options[] = {
        "r3g_managed", "device", "mode", "ssid", "encryption", "key",
        "disabled", "macfilter", "r3g_combined_id", "macaddr", NULL
    };
    struct uci_element *el;
    struct uci_option *managed = uci_lookup_option(ctx, iface, "r3g_managed");
    if (managed) {
        if (managed->type != UCI_TYPE_STRING || strcmp(managed->v.string, "1"))
            return fail(e, 409, "unsupported_wifi",
                        "A wireless AP has an unsupported R3G ownership marker.");
    }
    if (!wifi_ap_native_fields_valid(ctx, iface, e)) return false;
    uci_foreach_element(&iface->options, el) {
        struct uci_option *o = uci_to_option(el);
        bool known = false;
        if (!strcmp(o->e.name, "network")) {
            if (o->type != UCI_TYPE_STRING && o->type != UCI_TYPE_LIST)
                return fail(e, 409, "unsupported_wifi",
                            "A wireless AP network binding has an unsupported UCI type.");
            continue;
        }
        if (!strcmp(o->e.name, "maclist")) {
            if (o->type != UCI_TYPE_LIST)
                return fail(e, 409, "unsupported_wifi",
                            "A wireless AP MAC list has an unsupported UCI type.");
            continue;
        }
        for (size_t i = 0; string_options[i]; i++)
            if (!strcmp(o->e.name, string_options[i])) known = true;
        if (!known || o->type != UCI_TYPE_STRING)
            return fail(e, 409, "unsupported_wifi",
                        "A wireless AP contains an unmanaged or malformed option and cannot be deleted safely.");
    }
    return true;
}

static bool wifi_ap_removable_get(struct uci_context *ctx, struct uci_section *iface,
                                  bool *removable, struct api_error *e)
{
    struct uci_option *managed = uci_lookup_option(ctx, iface, "r3g_managed");
    struct uci_option *pair = uci_lookup_option(ctx, iface, "r3g_combined_id");
    struct api_error local = {0};
    struct uci_section *radio;
    const char *device;
    *removable = false;
    if (managed && managed->type != UCI_TYPE_STRING)
        return fail(e, 409, "unsupported_wifi",
                    "A wireless AP ownership marker has an unsupported UCI type.");
    if (pair && pair->type != UCI_TYPE_STRING)
        return fail(e, 409, "unsupported_wifi",
                    "A combined AP marker has an unsupported UCI type.");
    if (managed && strcmp(managed->v.string, "1"))
        return fail(e, 409, "unsupported_wifi",
                    "A wireless AP ownership marker is outside the supported R3G contract.");
    if (pair && *pair->v.string &&
        (strncmp(pair->v.string, "r3g_pair_", 9) || !v_identifier(pair->v.string)))
        return fail(e, 409, "unsupported_wifi", "A combined AP marker is malformed.");
    device = option(ctx, iface, "device", "");
    radio = named_section(ctx, iface->package, device, "wifi-device");
    if (!radio || (strcmp(radio_band(ctx, radio), "2g") &&
                   strcmp(radio_band(ctx, radio), "5g")) ||
        !lan_ap(ctx, iface, device)) return true;
    if (!wifi_ap_delete_fields_valid(ctx, iface, &local)) {
        if (local.status >= 500)
            return fail(e, local.status, local.code, local.message);
        return true;
    }
    *removable = true;
    return true;
}

static size_t wifi_radio_ap_count(struct uci_context *ctx, struct uci_package *p,
                                  const char *radio)
{
    struct uci_element *el;
    size_t count = 0;
    uci_foreach_element(&p->sections, el) {
        struct uci_section *iface = uci_to_section(el);
        if (!strcmp(iface->type, "wifi-iface") &&
            !strcmp(option(ctx, iface, "device", ""), radio) &&
            !strcmp(option(ctx, iface, "mode", ""), "ap")) count++;
    }
    return count;
}

struct wifi_combined_value {
    const char *id;
    const char *interface_2g;
    const char *interface_5g;
    const char *ssid;
    const char *encryption;
    const char *key;
    bool disabled;
    struct uci_section *ap_2g;
    struct uci_section *ap_5g;
};

static bool wifi_combined_sections(struct uci_context *ctx, struct uci_package *p,
                                   const char *combined_id,
                                   struct uci_section **ap_2g,
                                   struct uci_section **ap_5g,
                                   struct api_error *e)
{
    struct uci_element *el;
    const char *encryption_2g, *encryption_5g, *key_2g, *key_5g;
    bool disabled_2g, disabled_5g;
    *ap_2g = *ap_5g = NULL;
    uci_foreach_element(&p->sections, el) {
        struct uci_section *iface = uci_to_section(el);
        struct uci_section *radio;
        const char *device, *band, *existing_id;
        if (strcmp(iface->type, "wifi-iface") ||
            strcmp(option(ctx, iface, "r3g_combined_id", ""), combined_id)) continue;
        if (!lan_ap(ctx, iface, option(ctx, iface, "device", "")))
            return fail(e, 409, "unsupported_wifi",
                        "A combined wireless pair contains a non-LAN AP.");
        device = option(ctx, iface, "device", "");
        radio = named_section(ctx, p, device, "wifi-device");
        band = radio ? radio_band(ctx, radio) : "unknown";
        existing_id = iface->e.name;
        if (!v_identifier(existing_id) ||
            (strcmp(band, "2g") && strcmp(band, "5g")))
            return fail(e, 409, "unsupported_wifi",
                        "A combined wireless pair does not map to verified 2.4/5 GHz radios.");
        if (!strcmp(band, "2g")) {
            if (*ap_2g) return fail(e, 409, "unsupported_wifi",
                                    "A combined wireless pair has multiple 2.4 GHz APs.");
            *ap_2g = iface;
        } else {
            if (*ap_5g) return fail(e, 409, "unsupported_wifi",
                                    "A combined wireless pair has multiple 5 GHz APs.");
            *ap_5g = iface;
        }
    }
    if (!*ap_2g || !*ap_5g)
        return fail(e, 409, "unsupported_wifi",
                    "A combined wireless pair must contain exactly one existing AP on each band.");
    if (!wifi_security_options(ctx, *ap_2g, &encryption_2g, &key_2g, &disabled_2g, e) ||
        !wifi_security_options(ctx, *ap_5g, &encryption_5g, &key_5g, &disabled_5g, e))
        return false;
    if (strcmp(option(ctx, *ap_2g, "ssid", ""), option(ctx, *ap_5g, "ssid", "")) ||
        strcmp(encryption_2g, encryption_5g) ||
        strcmp(key_2g, key_5g) || disabled_2g != disabled_5g)
        return fail(e, 409, "unsupported_wifi",
                    "Combined 2.4/5 GHz AP settings have diverged and cannot be represented safely.");
    if (!v_ssid(option(ctx, *ap_2g, "ssid", "")) ||
        (!strcmp(encryption_2g, "none") ? *key_2g != 0 :
         !v_wifi_key(key_2g, encryption_2g)))
        return fail(e, 409, "unsupported_wifi",
                    "Combined 2.4/5 GHz AP security settings are invalid.");
    return true;
}

static bool wifi_combined_get(struct uci_context *ctx, struct uci_package *p,
                              json_object *array, struct api_error *e)
{
    struct uci_element *el;
    const char *seen[MAX_WIFI_APS_PER_RADIO];
    size_t count = 0;
    uci_foreach_element(&p->sections, el) {
        struct uci_section *iface = uci_to_section(el), *ap_2g, *ap_5g;
        const char *id;
        bool duplicate = false, removable_2g, removable_5g;
        json_object *item;
        if (strcmp(iface->type, "wifi-iface")) continue;
        {
            struct uci_option *marker = uci_lookup_option(ctx, iface, "r3g_combined_id");
            if (marker && marker->type != UCI_TYPE_STRING)
                return fail(e, 409, "unsupported_wifi", "A combined AP marker is malformed.");
        }
        id = option(ctx, iface, "r3g_combined_id", "");
        if (!*id) continue;
        if (strncmp(id, "r3g_pair_", 9) || !v_identifier(id))
            return fail(e, 409, "unsupported_wifi", "A combined AP marker is malformed.");
        for (size_t i = 0; i < count; i++)
            if (!strcmp(seen[i], id)) duplicate = true;
        if (duplicate) continue;
        if (count >= MAX_WIFI_APS_PER_RADIO ||
            !wifi_combined_sections(ctx, p, id, &ap_2g, &ap_5g, e))
            return false;
        if (!wifi_ap_removable_get(ctx, ap_2g, &removable_2g, e) ||
            !wifi_ap_removable_get(ctx, ap_5g, &removable_5g, e)) return false;
        seen[count++] = id;
        item = json_object_new_object();
        add_string(item, "id", id);
        add_string(item, "interface_2g", ap_2g->e.name);
        add_string(item, "interface_5g", ap_5g->e.name);
        add_bool(item, "removable", removable_2g && removable_5g);
        add_string(item, "ssid", option(ctx, ap_2g, "ssid", ""));
        add_string(item, "encryption", option(ctx, ap_2g, "encryption", "none"));
        add_bool(item, "key_set", *option(ctx, ap_2g, "key", "") != 0);
        add_bool(item, "disabled", option_bool(ctx, ap_2g, "disabled", false));
        json_object_array_add(array, item);
    }
    return true;
}

static bool host_visible(struct uci_context *ctx, struct uci_section *s,
                            const char *lan_ip, const char *mask)
{
    const char *ip, *mac, *name;
    struct uci_element *el;
    if (strcmp(s->type, "host") || !v_identifier(s->e.name) ||
        !lan_binding(ctx, s, "network", true) ||
        !lan_binding(ctx, s, "interface", true)) return false;
    ip = option(ctx, s, "ip", "");
    mac = option(ctx, s, "mac", "");
    name = option(ctx, s, "name", "");
    if (!v_ipv4(ip) || !v_mac(mac) || (*name && !v_hostname(name))) return false;
    if (!strcmp(option(ctx, s, "r3g_managed", ""), "1")) return true;
    /* Do not silently adopt complex hosts (per-instance/tag/DUID/multiple-MAC
     * rules or unknown options). They remain untouched outside the UI's list. */
    uci_foreach_element(&s->options, el) {
        if (strcmp(el->name, "name") && strcmp(el->name, "mac") && strcmp(el->name, "ip") &&
            strcmp(el->name, "network") && strcmp(el->name, "interface")) return false;
    }
    return host_ip_valid(ip, lan_ip, mask);
}

static void dns_array_string(json_object *a, const char *s)
{
    while (*s) {
        char item[INET6_ADDRSTRLEN];
        const char *start;
        size_t n;
        while (isspace((unsigned char)*s)) s++;
        start = s;
        while (*s && !isspace((unsigned char)*s)) s++;
        n = (size_t)(s - start);
        if (n && n < sizeof(item)) {
            memcpy(item, start, n);
            item[n] = 0;
            if (v_dns(item)) json_object_array_add(a, json_object_new_string(item));
        }
    }
}

static void option_array(struct uci_context *ctx, struct uci_section *s,
                         const char *key, json_object *array)
{
    struct uci_option *o = uci_lookup_option(ctx, s, key);
    struct uci_element *el;
    if (!o) return;
    if (o->type == UCI_TYPE_STRING) dns_array_string(array, o->v.string);
    else uci_foreach_element(&o->v.list, el) dns_array_string(array, el->name);
}

static bool replace_list(struct uci_context *ctx, struct uci_section *s,
                         const char *key, json_object *array, struct api_error *e)
{
    if (!delete_option(ctx, s, key, e)) return false;
    for (size_t i = 0; i < json_object_array_length(array); i++) {
        json_object *v = json_object_array_get_idx(array, i);
        if (!v || !json_object_is_type(v, json_type_string) ||
            !add_list(ctx, s, key, json_object_get_string(v), e)) return false;
    }
    return true;
}

static bool list_has(struct uci_context *ctx, struct uci_section *s,
                     const char *key, const char *wanted)
{
    struct uci_option *o = uci_lookup_option(ctx, s, key);
    struct uci_element *el;
    if (!o) return false;
    if (o->type == UCI_TYPE_STRING) {
        const char *p = o->v.string;
        while (*p) {
            const char *start;
            size_t n;
            while (isspace((unsigned char)*p)) p++;
            start = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            n = (size_t)(p - start);
            if (n == strlen(wanted) && !strncmp(start, wanted, n)) return true;
        }
        return false;
    }
    uci_foreach_element(&o->v.list, el) if (!strcmp(el->name, wanted)) return true;
    return false;
}

static bool switch_port_has(struct uci_context *ctx, struct uci_section *s,
                            const char *port)
{
    struct uci_option *o = uci_lookup_option(ctx, s, "ports");
    struct uci_element *el;
    size_t n = strlen(port);
    if (!o) return false;
    if (o->type == UCI_TYPE_STRING) {
        const char *p = o->v.string;
        while (*p) {
            const char *start;
            size_t length;
            while (isspace((unsigned char)*p)) p++;
            start = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            length = (size_t)(p - start);
            if (length == n && !strncmp(start, port, n)) return true;
            if (length == n + 1 && !strncmp(start, port, n) &&
                (start[n] == 't' || start[n] == '*')) return true;
        }
        return false;
    }
    uci_foreach_element(&o->v.list, el) {
        size_t length = strlen(el->name);
        if ((length == n && !strncmp(el->name, port, n)) ||
            (length == n + 1 && !strncmp(el->name, port, n) &&
             (el->name[n] == 't' || el->name[n] == '*'))) return true;
    }
    return false;
}

static bool nat_policy_name(const char *name);

/* UI labels are metadata, never native hostnames, rule names or section IDs.
 * Bound UTF-8 bytes and reject malformed sequences and C0/C1 controls. */
static bool dhcp_route_label_valid(const char *value)
{
    const unsigned char *p = (const unsigned char *)value;
    size_t length;
    if (!value || (length = strnlen(value, 65)) > 64) return false;
    for (size_t i = 0; i < length;) {
        uint32_t code;
        unsigned continuation;
        unsigned char first = p[i++];
        if (first < 0x80) { code = first; continuation = 0; }
        else if (first >= 0xc2 && first <= 0xdf) { code = first & 0x1f; continuation = 1; }
        else if (first >= 0xe0 && first <= 0xef) { code = first & 0x0f; continuation = 2; }
        else if (first >= 0xf0 && first <= 0xf4) { code = first & 0x07; continuation = 3; }
        else return false;
        if (continuation > length - i) return false;
        for (unsigned j = 0; j < continuation; j++) {
            if ((p[i] & 0xc0) != 0x80) return false;
            code = (code << 6) | (p[i++] & 0x3f);
        }
        if ((continuation == 2 && code < 0x800) ||
            (continuation == 3 && code < 0x10000) ||
            code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff) ||
            code < 0x20 || (code >= 0x7f && code <= 0x9f)) return false;
    }
    return true;
}

static bool dhcp_route_label_field(json_object *item, const char *key,
                                    const char **out, struct api_error *e)
{
    if (!string_field(item, key, NULL, out, e)) return false;
    return !*out || dhcp_route_label_valid(*out) ||
           invalid(e, "A table name must contain at most 64 UTF-8 bytes without control characters.");
}

static bool dhcp_route_label_get(struct uci_context *ctx, struct uci_section *section,
                                  const char **out, struct api_error *e)
{
    struct uci_option *label = uci_lookup_option(ctx, section, "r3g_name");
    *out = "";
    if (!label) return true;
    if (label->type != UCI_TYPE_STRING || !dhcp_route_label_valid(label->v.string))
        return fail(e, 409, "table_name_invalid", "A saved table name is not a valid UTF-8 label.");
    *out = label->v.string;
    return true;
}

static json_object *blacklist_find(json_object *array, const char *mac)
{
    for (size_t i = 0; i < json_object_array_length(array); i++) {
        json_object *item = json_object_array_get_idx(array, i);
        if (!strcasecmp(jstr(item, "mac"), mac)) return item;
    }
    return NULL;
}

static bool blacklist_add_time_group(json_object *item, const char *time_group, struct api_error *e)
{
    json_object *value = json_object_new_string(time_group);
    if (value && json_object_object_add(item, "time_group", value) == 0) return true;
    json_object_put(value);
    return fail(e, 500, "out_of_memory", "Cannot allocate DHCP blacklist time group.");
}

static bool blacklist_append(json_object *array, const char *mac, bool disabled,
                             const char *time_group, const char *name,
                             bool require_complete, struct api_error *e)
{
    json_object *item;
    if (!v_mac(mac))
        return !require_complete || fail(e, 409, "blacklist_state_conflict",
                                         "Cannot preserve a DHCP blacklist rule with an invalid MAC address.");
    item = blacklist_find(array, mac);
    if (item) {
        if (jbool(item, "disabled", false) != disabled)
            return fail(e, 409, "blacklist_state_conflict",
                        "A DHCP blacklist MAC has conflicting enable states across firewall zones.");
        if (strcmp(jstr(item, "time_group"), time_group))
            return fail(e, 409, "blacklist_state_conflict",
                        "A DHCP blacklist MAC has conflicting time groups across firewall zones.");
        if (strcmp(jstr(item, "name"), name))
            return fail(e, 409, "blacklist_state_conflict",
                        "A DHCP blacklist MAC has conflicting names across firewall zones.");
        return true;
    }
    if (json_object_array_length(array) >= MAX_LEASES)
        return fail(e, 409, "too_many_blacklist_entries",
                    "At most 64 distinct MAC addresses per DHCP family can be managed.");
    item = json_object_new_object();
    if (!item) return fail(e, 500, "out_of_memory", "Cannot allocate DHCP blacklist entry.");
    add_string(item, "mac", mac);
    add_string(item, "name", name);
    add_bool(item, "disabled", disabled);
    if (*time_group && !blacklist_add_time_group(item, time_group, e)) {
        json_object_put(item);
        return false;
    }
    if (json_object_array_add(array, item) == 0) return true;
    json_object_put(item);
    return fail(e, 500, "out_of_memory", "Cannot allocate DHCP blacklist entry.");
}

static bool read_blacklist_kind(struct uci_context *ctx, struct uci_package *firewall,
                                const char *kind, json_object *array, bool require_complete,
                                struct api_error *e)
{
    struct uci_element *el;
    uci_foreach_element(&firewall->sections, el) {
        struct uci_section *rule = uci_to_section(el);
        struct uci_option *mac, *ref;
        const char *time_group = "", *name;
        bool disabled;
        if (strcmp(rule->type, "rule") || strcmp(option(ctx, rule, "r3g_managed", ""), "1") ||
            strcmp(option(ctx, rule, "r3g_kind", ""), kind)) continue;
        if (!dhcp_route_label_get(ctx, rule, &name, e)) return false;
        mac = uci_lookup_option(ctx, rule, "src_mac");
        /* An implicit rebuild must never prune a rule we could not read. */
        if (!mac || (mac->type != UCI_TYPE_STRING && mac->type != UCI_TYPE_LIST) ||
            (mac->type == UCI_TYPE_LIST && mac->v.list.next == &mac->v.list)) {
            if (require_complete)
                return fail(e, 409, "blacklist_state_conflict",
                            "Cannot preserve a DHCP blacklist rule without a source MAC address.");
            continue;
        }
        ref = uci_lookup_option(ctx, rule, "r3g_time_group");
        if (ref) {
            if (ref->type != UCI_TYPE_STRING || (*ref->v.string && !nat_policy_name(ref->v.string)))
                return fail(e, 409, "time_group_invalid_reference", "A saved DHCP blacklist time group is invalid.");
            time_group = ref->v.string;
        }
        disabled = !option_bool(ctx, rule, "enabled", true);
        if (mac->type == UCI_TYPE_STRING) {
            if (!blacklist_append(array, mac->v.string, disabled, time_group, name, require_complete, e)) return false;
        } else if (mac->type == UCI_TYPE_LIST) {
            struct uci_element *entry;
            uci_foreach_element(&mac->v.list, entry)
                if (!blacklist_append(array, entry->name, disabled, time_group, name, require_complete, e)) return false;
        }
    }
    return true;
}

static bool ipv6_unicast(const char *value)
{
    struct in6_addr address;
    if (!v_ipv6(value) || inet_pton(AF_INET6, value, &address) != 1 ||
        IN6_IS_ADDR_UNSPECIFIED(&address) || IN6_IS_ADDR_MULTICAST(&address) ||
        IN6_IS_ADDR_LOOPBACK(&address)) return false;
    return true;
}

static bool ipv4_unicast(const char *value)
{
    struct in_addr address;
    uint32_t number;
    if (!v_ipv4(value) || inet_pton(AF_INET, value, &address) != 1) return false;
    number = ntohl(address.s_addr);
    /* Exclude "this network", loopback and multicast/reserved space. */
    return (number >> 24) != 0 && (number >> 24) != 127 &&
           (number >> 24) < 224;
}

static bool dns_unicast(const char *value)
{
    struct in6_addr address;
    if (ipv4_unicast(value)) return true;
    /* The API has no interface/scope field for DNS literals.  Link-local and
     * mapped addresses cannot be used safely without that information. */
    return ipv6_unicast(value) && inet_pton(AF_INET6, value, &address) == 1 &&
           !IN6_IS_ADDR_LINKLOCAL(&address) && !IN6_IS_ADDR_V4MAPPED(&address);
}

static const char *ipv6_relay_master_interface(struct uci_context *ctx, struct uci_section *s)
{
    static const char *const keys[] = {
        "r3g_ipv6_relay", "interface", "master", "ra", "dhcpv6", "ndp", NULL
    };
    struct uci_element *el;
    const char *name = option(ctx, s, "interface", "");
    if (!s->anonymous || strcmp(s->type, "dhcp") ||
        (strcmp(name, "wan6") && strcmp(name, "wan2v6")) ||
        strcmp(option(ctx, s, "r3g_ipv6_relay", ""), "1") ||
        strcmp(option(ctx, s, "master", ""), "1") ||
        strcmp(option(ctx, s, "ra", ""), "relay") ||
        strcmp(option(ctx, s, "dhcpv6", ""), "relay") ||
        strcmp(option(ctx, s, "ndp", ""), "relay")) return NULL;
    uci_foreach_element(&s->options, el) {
        size_t i;
        for (i = 0; keys[i] && strcmp(keys[i], el->name); i++) {}
        if (!keys[i] || uci_to_option(el)->type != UCI_TYPE_STRING) return NULL;
    }
    return name;
}

static bool ipv6_relay_master_present(struct uci_context *ctx, struct uci_package *dhcp,
                                      const char *interface)
{
    struct uci_element *el;
    uci_foreach_element(&dhcp->sections, el) {
        const char *name = ipv6_relay_master_interface(ctx, uci_to_section(el));
        if (name && !strcmp(name, interface)) return true;
    }
    return false;
}

static const char *wan2_port(struct uci_context *ctx, struct uci_package *network);
static bool w2_ipv6_prepare(struct uci_context *ctx, struct uci_package *network,
                             struct uci_package *firewall, bool enabled, const char *mode,
                             const char *prefix,
                             struct api_error *e);

static const char *ipv6_wan_mode(struct uci_context *ctx, struct uci_section *w,
                                bool legacy_relay)
{
    const char *saved = option(ctx, w, "r3g_ipv6_saved_mode", "");
    if (!strcmp(saved, "static") || !strcmp(saved, "relay") || !strcmp(saved, "dhcpv6"))
        return saved;
    if (!strcmp(option(ctx, w, "proto", "dhcpv6"), "static")) return "static";
    return legacy_relay ? "relay" : "dhcpv6";
}

static const char *ipv6_wan_prefix(struct uci_context *ctx, struct uci_section *w)
{
    const char *prefix = option(ctx, w, "reqprefix", "auto");
    return !strcmp(prefix, "no") ? "auto" : prefix;
}

static void ipv6_wan_address(struct uci_context *ctx, struct uci_section *w,
                             char address[INET6_ADDRSTRLEN], char bits[4])
{
    const char *value = option(ctx, w, "ip6addr", "");
    const char *slash = strchr(value, '/');
    size_t length = slash ? (size_t)(slash - value) : strlen(value);
    address[0] = 0;
    if (length < INET6_ADDRSTRLEN) {
        memcpy(address, value, length);
        address[length] = 0;
    }
    snprintf(bits, 4, "%s", slash ? slash + 1 : "");
}

static json_object *get_ipv6_wan(struct uci_context *ctx, struct uci_section *s, bool enabled,
                                const char *interface, const char *mode, const char *dns_key)
{
    char address[INET6_ADDRSTRLEN], bits[4];
    json_object *w = json_object_new_object(), *dns = json_object_new_array();
    add_bool(w, "enabled", enabled);
    add_string(w, "interface", interface);
    add_string(w, "mode", mode);
    add_string(w, "prefix", ipv6_wan_prefix(ctx, s));
    add_string(w, "duid", *option(ctx, s, "clientid", "") ? "random" : "default");
    ipv6_wan_address(ctx, s, address, bits);
    add_string(w, "ipaddr", address);
    add_string(w, "prefixlen", bits);
    add_string(w, "gateway", option(ctx, s, "ip6gw", ""));
    if (s) option_array(ctx, s, dns_key, dns);
    json_object_object_add(w, "dns", dns);
    return w;
}

static json_object *get_ipv6(struct uci_context *ctx, struct api_error *e)
{
    struct uci_package *network = load_package(ctx, "network", e);
    struct uci_package *dhcp;
    struct uci_section *wan, *wan6, *lan, *dhcp_lan;
    json_object *root, *l, *dns;
    struct uci_section *wan2v6;
    const char *static_ip6, *uplink, *mode;
    if (!network || !(dhcp = load_package(ctx, "dhcp", e))) return NULL;
    wan = named_section(ctx, network, "wan", "interface");
    wan6 = named_section(ctx, network, "wan6", "interface");
    lan = named_section(ctx, network, "lan", "interface");
    dhcp_lan = named_section(ctx, dhcp, "lan", "dhcp");
    if (!wan || !wan6 || !lan || !dhcp_lan) {
        fail(e, 409, "unsupported_ipv6", "Existing wan6, lan and dhcp.lan sections are required.");
        return NULL;
    }
    wan2v6 = named_section(ctx, network, "wan2v6", "interface");
    uplink = option(ctx, lan, "r3g_ipv6_uplink", "wan");
    bool second = !strcmp(uplink, "wan2"), available = *wan2_port(ctx, network) != '\0';
    if ((!second && strcmp(uplink, "wan")) || (second && !available)) {
        fail(e, 409, "unsupported_ipv6", "The saved IPv6 uplink does not match the managed WAN layout.");
        return NULL;
    }
    root = json_object_new_object(); l = json_object_new_object();
    add_bool(root, "wan2_available", available);
    mode = ipv6_wan_mode(ctx, wan6, ipv6_relay_master_present(ctx, dhcp, "wan6") ||
                         (!second && !strcmp(option(ctx, dhcp_lan, "dhcpv6", ""), "relay")));
    json_object_object_add(root, "wan", get_ipv6_wan(ctx, wan6,
        !option_bool(ctx, wan6, "disabled", false) && strcmp(option(ctx, wan, "ipv6", "auto"), "0"),
        option(ctx, wan6, "network", "wan6"), mode, "dns"));
    if (available) {
        mode = ipv6_wan_mode(ctx, wan2v6, ipv6_relay_master_present(ctx, dhcp, "wan2v6"));
        json_object_object_add(root, "wan2", get_ipv6_wan(ctx, wan2v6,
            wan2v6 && !option_bool(ctx, wan2v6, "disabled", true), "wan2v6", mode, "r3g_dns"));
    }
    {
        add_string(l, "uplink", uplink);
        bool lan_off = !strcmp(option(ctx, lan, "r3g_ipv6_lan_disabled", ""), "1");
        const char *dhcpv6 = lan_off
            ? option(ctx, dhcp_lan, "r3g_ipv6_saved_dhcpv6", "disabled")
            : option(ctx, dhcp_lan, "dhcpv6", "server");
        const char *ra = lan_off
            ? option(ctx, dhcp_lan, "r3g_ipv6_saved_ra", "disabled")
            : option(ctx, dhcp_lan, "ra", "server");
        add_bool(l, "enabled", !lan_off &&
                 strcmp(option(ctx, lan, "ipv6", "auto"), "0"));
        add_string(l, "mode", !strcmp(dhcpv6, "server")
            ? (option_bool(ctx, dhcp_lan,
                lan_off ? "r3g_ipv6_saved_ra_slaac" : "ra_slaac", true) ? "both" : "stateful")
            : "stateless");
        add_string(l, "type", !strcmp(dhcpv6, "relay") ? "relay" :
            *option(ctx, lan, "ip6addr", "") ? "static" : "auto");
        add_string(l, "interface", option(ctx, dhcp_lan, "interface", "lan"));
        static_ip6 = option(ctx, lan, "ip6addr", "");
        {
            const char *slash = strchr(static_ip6, '/');
            if (slash) {
                char address[INET6_ADDRSTRLEN], prefix[4];
                size_t length = (size_t)(slash - static_ip6);
                if (length < sizeof(address)) {
                    memcpy(address, static_ip6, length); address[length] = 0;
                    add_string(l, "ipaddr", address);
                } else add_string(l, "ipaddr", "");
                snprintf(prefix, sizeof(prefix), "%s", slash + 1);
                add_string(l, "prefix", prefix);
            } else {
                add_string(l, "ipaddr", static_ip6);
                add_string(l, "prefix", option(ctx, lan, "ip6assign", "auto"));
            }
        }
        add_string(l, "ra_bind", strcmp(ra, "disabled")
            ? option(ctx, dhcp_lan, "interface", "lan") : "");
        dns = json_object_new_array();
        option_array(ctx, dhcp_lan, lan_off ? "r3g_ipv6_saved_dns" : "dns", dns);
        json_object_object_add(l, "dns", dns);
    }
    json_object_object_add(root, "lan", l);
    return root;
}

static json_object *get_routes(struct uci_context *ctx, struct api_error *e)
{
    struct uci_package *network = load_package(ctx, "network", e);
    struct uci_element *el;
    json_object *root, *configured;
    size_t count = 0;
    if (!network) return NULL;
    root = route_table_get(e);
    if (!root) return NULL;
    configured = json_object_new_array();
    uci_foreach_element(&network->sections, el) {
        struct uci_section *s = uci_to_section(el);
        const char *family, *name;
        json_object *route;
        if (strcmp(s->type, "route") && strcmp(s->type, "route6")) continue;
        if (strcmp(option(ctx, s, "r3g_managed", ""), "1")) continue;
        if (++count > MAX_ROUTES) {
            json_object_put(root);
            json_object_put(configured);
            fail(e, 409, "too_many_routes", "At most 32 managed static routes are supported.");
            return NULL;
        }
        if (!dhcp_route_label_get(ctx, s, &name, e)) {
            json_object_put(root);
            json_object_put(configured);
            return NULL;
        }
        family = !strcmp(s->type, "route6") ? "ipv6" : "ipv4";
        route = json_object_new_object();
        add_string(route, "id", s->e.name);
        add_string(route, "name", name);
        add_string(route, "family", family);
        add_string(route, "protocol", "static");
        add_string(route, "target", option(ctx, s, "target", ""));
        add_string(route, "mask", option(ctx, s, "netmask", ""));
        add_string(route, "distance", "—");
        add_int(route, "metric", option_integer(ctx, s, "metric", 0));
        add_string(route, "gateway", option(ctx, s, "gateway", ""));
        add_string(route, "interface", option(ctx, s, "interface", ""));
        add_bool(route, "enabled", !option_bool(ctx, s, "disabled", false));
        json_object_array_add(configured, route);
    }
    json_object_object_add(root, "routes", configured);
    return root;
}

#define REDIAL_DEFAULT "04:30"
#define WAN2_REDIAL_DEFAULT "05:00"

static bool wan2_redial_available(struct uci_context *ctx, struct uci_package *network);
static json_object *wan_mac_observation(struct uci_context *ctx, struct uci_package *network,
                                         bool second, bool permitted);

static bool redial_time_valid(const char *time)
{
    return strlen(time) == 5 && time[2] == ':' &&
           time[0] >= '0' && time[0] <= '2' &&
           time[1] >= '0' && time[1] <= (time[0] == '2' ? '3' : '9') &&
           time[3] >= '0' && time[3] <= '5' && time[4] >= '0' && time[4] <= '9';
}

static json_object *get_network(struct uci_context *ctx, struct api_error *e)
{
    struct uci_package *p = load_package(ctx, "network", e);
    struct uci_section *wan, *lan, *wan6;
    struct uci_option *dns;
    struct uci_element *el;
    json_object *root, *w, *l, *v6, *a;
    char wan_device[64] = "", lan_device[64] = "";
    if (!p) return NULL;
    wan = named_section(ctx, p, "wan", "interface");
    lan = named_section(ctx, p, "lan", "interface");
    wan6 = named_section(ctx, p, "wan6", "interface");
    if (!wan || !lan) {
        fail(e, 409, "unsupported_network", "Existing wan and lan interface sections are required.");
        return NULL;
    }
    root = json_object_new_object();
    w = json_object_new_object();
    l = json_object_new_object();
    v6 = json_object_new_object();
    a = json_object_new_array();
    add_string(w, "proto", option(ctx, wan, "proto", "dhcp"));
    add_bool(w, "mtu_writable", false);
    add_string(w, "mtu_reason", "DSA custom MTU changes await verification of explicit-device PPPoE carrier semantics; automatic MTU remains available.");
    if (uci_lookup_option(ctx, wan, "mtu")) add_int(w, "mtu", option_integer(ctx, wan, "mtu", -1));
    else json_object_object_add(w, "mtu", NULL);
    add_bool(w, "redial_enabled", !strcmp(option(ctx, wan, "r3g_redial", "0"), "1"));
    add_string(w, "redial_time", option(ctx, wan, "r3g_redial_time", REDIAL_DEFAULT));
    if (wan2_redial_available(ctx, p)) {
        add_bool(w, "wan2_redial_enabled", !strcmp(option(ctx, wan, "r3g_wan2_redial", "0"), "1"));
        add_string(w, "wan2_redial_time", option(ctx, wan, "r3g_wan2_redial_time", WAN2_REDIAL_DEFAULT));
    }
    add_string(w, "username", option(ctx, wan, "username", ""));
    add_bool(w, "password_set", *option(ctx, wan, "password", "") != 0);
    add_string(w, "ipaddr", option(ctx, wan, "ipaddr", ""));
    add_string(w, "netmask", option(ctx, wan, "netmask", ""));
    add_string(w, "gateway", option(ctx, wan, "gateway", ""));
    add_bool(w, "peerdns", option_bool(ctx, wan, "peerdns", true));
    if (device_name(ctx, p, wan, wan_device, sizeof(wan_device), 0))
        add_string(w, "macaddr", device_mac(ctx, p, wan_device));
    else add_string(w, "macaddr", "");
    json_object_object_add(w, "mac_observation", wan_mac_observation(ctx, p, false, true));
    dns = uci_lookup_option(ctx, wan, "dns");
    if (dns && dns->type == UCI_TYPE_STRING) dns_array_string(a, dns->v.string);
    else if (dns) uci_foreach_element(&dns->v.list, el) { dns_array_string(a, el->name); }
    json_object_object_add(w, "dns", a);
    add_string(l, "ipaddr", option(ctx, lan, "ipaddr", ""));
    add_string(l, "netmask", option(ctx, lan, "netmask", ""));
    if (device_name(ctx, p, lan, lan_device, sizeof(lan_device), 0))
        add_string(l, "macaddr", device_mac(ctx, p, lan_device));
    else add_string(l, "macaddr", "");
    add_bool(v6, "enabled", wan6 && !option_bool(ctx, wan6, "disabled", false) &&
             strcmp(option(ctx, wan, "ipv6", "auto"), "0"));
    json_object_object_add(root, "wan", w);
    json_object_object_add(root, "lan", l);
    json_object_object_add(root, "ipv6", v6);
    return root;
}

static const char *physical_name(size_t index)
{
    static const char *const names[] = { "lan1", "lan2", "wan" };
    return index < 3 ? names[index] : "";
}

static const char *physical_switch_port(size_t index)
{
    static const char *const ports[] = { "3", "2", "1" };
    return index < 3 ? ports[index] : "";
}

#define DHCP_DNS_TO_ROUTER "6,0.0.0.0"
#define DHCP_LEASE_DNS_MAX 2
#define DHCP_LEGACY_LEASE_DNS_MAX 3
#define DHCP_POOL_DNS_MAX 4
#define DHCP_DNS_OPTION_SIZE (2 + DHCP_POOL_DNS_MAX * INET6_ADDRSTRLEN)

struct dhcp_dns_addresses {
    size_t count;
    char values[DHCP_POOL_DNS_MAX][INET6_ADDRSTRLEN];
};

static bool dhcp_dns_address_add(struct dhcp_dns_addresses *dns, const char *p, size_t n)
{
    char address[INET6_ADDRSTRLEN];
    if (!n || n >= sizeof(address) || dns->count == sizeof(dns->values) / sizeof(dns->values[0]))
        return false;
    memcpy(address, p, n); address[n] = 0;
    /* Read the old UI's ordered dual-stack values verbatim for explicit repair. */
    if (!dns_unicast(address)) return false;
    for (size_t i = 0; i < dns->count; i++)
        if (!strcasecmp(address, dns->values[i])) return false;
    memcpy(dns->values[dns->count++], address, n + 1);
    return true;
}

static bool dhcp_dns_option_parse(const char *raw, struct dhcp_dns_addresses *dns)
{
    if (!strcmp(raw, DHCP_DNS_TO_ROUTER)) return true;
    if (strncmp(raw, "6,", 2)) return false;
    for (const char *p = raw + 2;;) {
        const char *end = strchr(p, ',');
        if (dns->count >= DHCP_LEGACY_LEASE_DNS_MAX ||
            !dhcp_dns_address_add(dns, p, end ? (size_t)(end - p) : strlen(p))) return false;
        if (!end) return true;
        p = end + 1;
    }
}

static void dhcp_dns_option_format(const struct dhcp_dns_addresses *dns,
                                   char out[DHCP_DNS_OPTION_SIZE])
{
    size_t used = 1;
    out[0] = '6';
    for (size_t i = 0; i < dns->count; i++) {
        size_t n = strlen(dns->values[i]);
        out[used++] = ',';
        memcpy(out + used, dns->values[i], n);
        used += n;
    }
    out[used] = 0;
}

static bool dhcp_pool_dns_get(struct uci_context *ctx, struct uci_section *pool,
                              struct dhcp_dns_addresses *dns, struct api_error *e)
{
    struct uci_option *stored = uci_lookup_option(ctx, pool, "r3g_dns");
    struct uci_element *el;
    if (!stored) return true;
    if (stored->type == UCI_TYPE_STRING) {
        const char *p = stored->v.string;
        if (!*p || dhcp_dns_address_add(dns, p, strlen(p))) return true;
    } else if (stored->type == UCI_TYPE_LIST) {
        uci_foreach_element(&stored->v.list, el)
            if (!dhcp_dns_address_add(dns, el->name, strlen(el->name))) goto bad;
        return true;
    }
bad:
    return fail(e, 409, "unsupported_dhcp_options", "The stored DHCP pool DNS list is malformed.");
}

static bool dhcp_host_dns_get(struct uci_context *ctx, struct uci_package *dhcp,
                              struct uci_section *host, json_object *dns,
                              struct api_error *e);

static struct uci_section *vlan_for_port(struct uci_context *ctx, struct uci_package *p,
                                         const char *port, bool *ambiguous)
{
    struct uci_element *el;
    struct uci_section *match = NULL;
    *ambiguous = false;
    uci_foreach_element(&p->sections, el) {
        struct uci_section *s = uci_to_section(el);
        if (strcmp(s->type, "switch_vlan") || strcmp(option(ctx, s, "device", ""), "switch0") ||
            !switch_port_has(ctx, s, port)) continue;
        if (match) { *ambiguous = true; return NULL; }
        match = s;
    }
    return match;
}

static bool vlan_layout_unique(struct uci_context *ctx, struct uci_package *p,
                               struct api_error *e)
{
    struct uci_element *el;
    int64_t vids[64];
    size_t count = 0;
    uci_foreach_element(&p->sections, el) {
        struct uci_section *s = uci_to_section(el);
        int64_t vid;
        if (strcmp(s->type, "switch_vlan") ||
            strcmp(option(ctx, s, "device", ""), "switch0")) continue;
        vid = option_integer(ctx, s, "vlan", -1);
        if (vid < 1 || vid > 4094)
            return fail(e, 409, "unsupported_vlan",
                        "An existing switch VLAN has an invalid VLAN ID.");
        for (size_t i = 0; i < count; i++)
            if (vids[i] == vid)
                return fail(e, 409, "unsupported_vlan",
                            "LAN1/LAN2 VLAN identification is ambiguous because a VLAN ID is reused.");
        if (count >= sizeof(vids) / sizeof(vids[0]))
            return fail(e, 409, "unsupported_vlan",
                        "Too many switch VLAN sections are configured.");
        vids[count++] = vid;
    }
    return true;
}

static json_object *get_vlan(struct uci_context *ctx, struct api_error *e)
{
    /* Migration tier 1: truthful role view, NOT synthetic VLAN IDs. The old
     * swconfig implementation below is retained as historical material only. */
    {
        struct uci_package *network = load_package(ctx, "network", e);
        struct r3g_dsa_topology topology;
        if (!network) return NULL;
        if (!r3g_dsa_default(ctx, network, &topology)) {
            fail(e, 409, "unsupported_dsa", "Only the unfiltered R3G v1 DSA LAN bridge and dedicated WAN are supported; external or legacy topology is read-only.");
            return NULL;
        }
        json_object *view = json_object_new_object(), *items = json_object_new_array();
        add_string(view, "model", "dsa-default-v1");
        add_bool(view, "editable", false);
        add_string(view, "reason", "DSA port roles only. Arbitrary VLAN ID editing is not supported by this migration tier.");
        for (size_t i = 0; i < 3; i++) {
            struct uci_section *logical = i == 2 ? topology.wan : topology.lan;
            json_object *item = json_object_new_object();
            add_string(item, "id", physical_name(i));
            add_string(item, "device", physical_name(i));
            add_string(item, "role", i == 2 ? "wan" : "lan");
            add_bool(item, "enabled", !option_bool(ctx, logical, "disabled", false));
            json_object_object_add(item, "vid", NULL);
            add_string(item, "ipaddr", option(ctx, logical, "ipaddr", ""));
            add_string(item, "netmask", option(ctx, logical, "netmask", ""));
            add_string(item, "macaddr", device_mac(ctx, network, i == 2 ? "wan" : "br-lan"));
            json_object_array_add(items, item);
        }
        json_object_object_add(view, "ports", items);
        return view;
    }
    struct uci_package *p = load_package(ctx, "network", e);
    json_object *root, *ports;
    struct uci_section *lan1_vlan, *lan2_vlan;
    struct uci_section *lan_iface;
    bool ambiguous, lan1_ambiguous, lan2_ambiguous;
    if (!p) return NULL;
    if (!vlan_layout_unique(ctx, p, e)) return NULL;
    const char *uplink = wan2_port(ctx, p);
    if (!*uplink && uci_lookup_section(ctx, p, "wan2")) {
        fail(e, 409, "unsupported_vlan", "Unverified WAN2 switch layout; VLAN editing is locked.");
        return NULL;
    }
    lan1_vlan = vlan_for_port(ctx, p, physical_switch_port(0), &lan1_ambiguous);
    lan2_vlan = vlan_for_port(ctx, p, physical_switch_port(1), &lan2_ambiguous);
    lan_iface = named_section(ctx, p, "lan", "interface");
    if (lan1_ambiguous || lan2_ambiguous || !lan1_vlan || !lan_iface ||
        (lan2_vlan && lan2_vlan != lan1_vlan &&
         option_integer(ctx, lan2_vlan, "vlan", -1) ==
         option_integer(ctx, lan1_vlan, "vlan", -2))) {
        fail(e, 409, "unsupported_vlan", "The current management LAN VLAN cannot be identified safely.");
        return NULL;
    }
    root = json_object_new_object(); ports = json_object_new_array();
    for (size_t i = 0; i < 3; i++) {
        struct uci_section *sw = vlan_for_port(ctx, p, physical_switch_port(i), &ambiguous);
        struct uci_section *iface;
        struct uci_section *display_iface;
        char id[32], device[64] = "";
        uint64_t fallback_vid = i == 2 ? 2 : 1;
        json_object *port;
        if (ambiguous || (sw && !list_has(ctx, sw, "ports", "6t"))) {
            json_object_put(root);
            fail(e, 409, "unsupported_vlan", "A physical switch port is ambiguous or its switch VLAN lacks the tagged CPU port 6.");
            return NULL;
        }
        bool is_wan2 = !strcmp(physical_name(i), uplink);
        snprintf(id, sizeof(id), "%s", is_wan2 ? "wan2" : i == 2 ? "wan" :
                 i == 0 || *uplink ? "lan" : "r3g_lan2");
        iface = named_section(ctx, p, id, "interface");
        display_iface = iface;
        if (i == 1 && sw == lan1_vlan) {
            if (iface && !option_bool(ctx, iface, "disabled", false)) {
                json_object_put(root);
                fail(e, 409, "unsupported_vlan", "A separate LAN2 interface conflicts with the shared management VLAN.");
                return NULL;
            }
            display_iface = lan_iface;
        } else if (i == 1 && sw && !iface) {
            json_object_put(root);
            fail(e, 409, "unsupported_vlan", "A dedicated LAN2 switch VLAN has no matching logical interface.");
            return NULL;
        }
        if (iface && device_name(ctx, p, iface, device, sizeof(device), 0) &&
            !strncmp(device, "eth0.", 5)) decimal(device + 5, 4094, &fallback_vid);
        port = json_object_new_object();
        add_string(port, "id", physical_name(i));
        if (is_wan2) add_bool(port, "wan2", true);
        add_bool(port, "enabled", !is_wan2 && sw != NULL && display_iface &&
                 !option_bool(ctx, display_iface, "disabled", false));
        add_int(port, "vid", option_integer(ctx, sw, "vlan", (int64_t)fallback_vid));
        add_string(port, "ipaddr", is_wan2 ? "" : option(ctx, display_iface, "ipaddr", ""));
        add_string(port, "netmask", is_wan2 ? "" : option(ctx, display_iface, "netmask", ""));
        if (i == 1 && sw == lan1_vlan) {
            char lan_device[64] = "";
            if (device_name(ctx, p, lan_iface, lan_device, sizeof(lan_device), 0))
                add_string(port, "macaddr", device_mac(ctx, p, lan_device));
            else add_string(port, "macaddr", "");
        } else add_string(port, "macaddr", *device ? device_mac(ctx, p, device) : "");
        json_object_array_add(ports, port);
    }
    json_object_object_add(root, "ports", ports);
    return root;
}

static json_object *get_wifi(struct uci_context *ctx, struct api_error *e)
{
    struct uci_package *p = load_package(ctx, "wireless", e);
    struct uci_element *el, *ie;
    json_object *root, *radios, *combined;
    size_t nr = 0, ni = 0;
    if (!p) return NULL;
    root = json_object_new_object();
    radios = json_object_new_array();
    combined = json_object_new_array();
    json_object_object_add(root, "radios", radios);
    json_object_object_add(root, "combined", combined);
    uci_foreach_element(&p->sections, el) {
        struct uci_section *radio = uci_to_section(el);
        json_object *r, *interfaces, *capabilities;
        size_t radio_ni = 0;
        const char *band;
        bool radio_disabled;
        if (strcmp(radio->type, "wifi-device") || !v_identifier(radio->e.name)) continue;
        if (++nr > MAX_RADIOS) goto too_many;
        band = radio_band(ctx, radio);
        if (strcmp(band, "2g") && strcmp(band, "5g")) continue;
        if (!wifi_disabled_option(ctx, radio, false, &radio_disabled, e)) {
            json_object_put(root);
            return NULL;
        }
        r = json_object_new_object();
        interfaces = json_object_new_array();
        capabilities = json_object_new_object();
        add_string(r, "id", radio->e.name);
        add_string(r, "band", band);
        add_string(r, "channel", option(ctx, radio, "channel", "auto"));
        add_string(r, "htmode", option(ctx, radio, "htmode", ""));
        add_string(r, "country", option(ctx, radio, "country", "00"));
        add_bool(r, "disabled", radio_disabled);
        add_bool(capabilities, "txpower", false);
        add_bool(capabilities, "work_mode", false);
        add_bool(capabilities, "bandwidth", false);
        json_object_object_add(r, "capabilities", capabilities);
        json_object_object_add(r, "interfaces", interfaces);
        json_object_array_add(radios, r);
        uci_foreach_element(&p->sections, ie) {
        struct uci_section *iface = uci_to_section(ie);
        json_object *i;
        const char *encryption, *key;
        bool disabled, removable;
            if (!lan_ap(ctx, iface, radio->e.name)) continue;
            if (++ni > MAX_WIFI_IFACES) goto too_many;
            if (++radio_ni > MAX_WIFI_APS_PER_RADIO &&
                (!strcmp(band, "2g") || !strcmp(band, "5g"))) goto too_many;
            if (!wifi_security_options(ctx, iface, &encryption, &key, &disabled, e)) {
                json_object_put(root);
                return NULL;
            }
            if (!wifi_ap_removable_get(ctx, iface, &removable, e)) {
                json_object_put(root);
                return NULL;
            }
            i = json_object_new_object();
            add_string(i, "id", iface->e.name);
            add_bool(i, "removable", removable);
            add_string(i, "ssid", option(ctx, iface, "ssid", ""));
            add_string(i, "encryption", encryption);
            add_bool(i, "key_set", *key != 0);
            add_bool(i, "disabled", disabled);
            {
                const char *filter;
                json_object *maclist = json_object_new_array();
                if (!wifi_macfilter_get(ctx, iface, &filter, e) ||
                    !wifi_maclist_get(ctx, iface, maclist, e)) {
                    json_object_put(maclist);
                    json_object_put(i);
                    json_object_put(root);
                    return NULL;
                }
                add_string(i, "macfilter", filter);
                add_bool(i, "macfilter_schedule_available", false);
                json_object_object_add(i, "maclist", maclist);
            }
            json_object_array_add(interfaces, i);
        }
    }
    if (!wifi_combined_get(ctx, p, combined, e)) {
        json_object_put(root);
        return NULL;
    }
    return root;
too_many:
    json_object_put(root);
    fail(e, 409, "unsupported_wifi", "Too many wireless devices or interfaces.");
    return NULL;
}

/* Keep native section IDs (especially dhcp.lan) independent of UI names.
 * Use the binding, not section order, for the two supported VLAN defaults. */
static const char *dhcp_pool_name(struct uci_context *ctx, struct uci_section *pool,
                                  const char *binding)
{
    const char *name = option(ctx, pool, "r3g_name", "");
    if (*name) return name;
    if (!strcmp(pool->e.name, "lan")) return "DHCP_1";
    if (pool->anonymous && !strcmp(binding, "r3g_lan2")) return "DHCP_2";
    return pool->e.name;
}

static json_object *get_dhcp(struct uci_context *ctx, struct api_error *e)
{
    struct uci_package *p = load_package(ctx, "dhcp", e);
    struct uci_package *network;
    struct uci_package *firewall;
    struct uci_section *lan;
    struct uci_element *el;
    const char *ip, *mask;
    json_object *root, *leases, *servers, *blacklist, *v4, *v6;
    size_t n = 0, ns = 0;
    if (!p || !(network = load_package(ctx, "network", e)) ||
        !(firewall = load_package(ctx, "firewall", e)) ||
        !lan_address(ctx, network, &ip, &mask, e)) return NULL;
    lan = named_section(ctx, p, "lan", "dhcp");
    if (!lan || strcmp(option(ctx, lan, "interface", ""), "lan")) {
        fail(e, 409, "unsupported_dhcp", "An existing dhcp.lan bound to lan is required.");
        return NULL;
    }
    root = json_object_new_object();
    leases = json_object_new_array();
    servers = json_object_new_array();
    blacklist = json_object_new_object();
    v4 = json_object_new_array(); v6 = json_object_new_array();
    add_int(root, "start", option_integer(ctx, lan, "start", 100));
    add_int(root, "limit", option_integer(ctx, lan, "limit", 150));
    add_string(root, "leasetime", option(ctx, lan, "leasetime", "12h"));
    add_bool(root, "disabled", option_bool(ctx, lan, "ignore", false));
    json_object_object_add(root, "leases", leases);
    json_object_object_add(root, "servers", servers);
    json_object_object_add(blacklist, "ipv4", v4);
    json_object_object_add(blacklist, "ipv6", v6);
    json_object_object_add(root, "blacklist", blacklist);
    uci_foreach_element(&p->sections, el) {
        struct uci_section *pool = uci_to_section(el), *iface;
        const char *binding;
        json_object *server, *dns;
        struct dhcp_dns_addresses addresses = {0};
        if (strcmp(pool->type, "dhcp") ||
            (strcmp(pool->e.name, "lan") && strcmp(option(ctx, pool, "r3g_managed", ""), "1")) ||
            !(binding = option(ctx, pool, "interface", "")) ||
            !v_identifier(binding) || !(iface = named_section(ctx, network, binding, "interface")))
            continue;
        if (++ns > MAX_DHCP_SERVERS) {
            json_object_put(root);
            fail(e, 409, "too_many_dhcp_servers", "At most eight DHCP servers can be managed.");
            return NULL;
        }
        if (!dhcp_pool_dns_get(ctx, pool, &addresses, e)) {
            json_object_put(root);
            return NULL;
        }
        server = json_object_new_object();
        add_string(server, "id", pool->e.name);
        add_string(server, "name", dhcp_pool_name(ctx, pool, binding));
        add_string(server, "interface", binding);
        add_string(server, "ipaddr", option(ctx, iface, "ipaddr", ""));
        add_string(server, "netmask", option(ctx, iface, "netmask", ""));
        add_string(server, "gateway", option(ctx, pool, "r3g_gateway", option(ctx, iface, "ipaddr", "")));
        dns = json_object_new_array();
        for (size_t i = 0; i < addresses.count; i++)
            json_object_array_add(dns, json_object_new_string(addresses.values[i]));
        json_object_object_add(server, "dns", dns);
        add_int(server, "start", option_integer(ctx, pool, "start", 100));
        add_int(server, "limit", option_integer(ctx, pool, "limit", 150));
        add_string(server, "leasetime", option(ctx, pool, "leasetime", "12h"));
        add_bool(server, "disabled", option_bool(ctx, pool, "ignore", false));
        json_object_array_add(servers, server);
    }
    if (!read_blacklist_kind(ctx, firewall, "dhcp4-blacklist", v4, false, e) ||
        !read_blacklist_kind(ctx, firewall, "dhcp6-blacklist", v6, false, e)) {
        json_object_put(root);
        return NULL;
    }
    uci_foreach_element(&p->sections, el) {
        struct uci_section *host = uci_to_section(el);
        json_object *h, *host_dns;
        const char *display_name;
        char host_mask[INET_ADDRSTRLEN];
        if (!host_visible(ctx, host, ip, mask)) continue;
        if (++n > MAX_LEASES) {
            json_object_put(root);
            fail(e, 409, "too_many_leases", "At most 64 LAN reservations can be managed.");
            return NULL;
        }
        if (!dhcp_route_label_get(ctx, host, &display_name, e)) {
            json_object_put(root);
            return NULL;
        }
        h = json_object_new_object();
        host_dns = json_object_new_array();
        if (!dhcp_host_mask_get(ctx, p, host, host_mask, sizeof(host_mask), e)) {
            json_object_put(h);
            json_object_put(host_dns);
            json_object_put(root);
            return NULL;
        }
        if (!dhcp_host_mask_validate(option(ctx, host, "ip", ""), host_mask, ip, mask,
                                     option(ctx, lan, "r3g_gateway", ip), e)) {
            json_object_put(h);
            json_object_put(host_dns);
            json_object_put(root);
            return NULL;
        }
        add_string(h, "id", host->e.name);
        add_string(h, "name", option(ctx, host, "name", ""));
        add_string(h, "display_name", display_name);
        add_string(h, "mac", option(ctx, host, "mac", ""));
        add_string(h, "ip", option(ctx, host, "ip", ""));
        add_string(h, "netmask", host_mask);
        add_bool(h, "disabled", !option_bool(ctx, host, "enable", true));
        if (!dhcp_host_dns_get(ctx, p, host, host_dns, e)) {
            json_object_put(h);
            json_object_put(host_dns);
            json_object_put(root);
            return NULL;
        }
        json_object_object_add(h, "dns", host_dns);
        json_object_array_add(leases, h);
    }
    return root;
}

static struct uci_package *load_optional_package(struct uci_context *ctx,
                                                  const char *name)
{
    const char *path = config_path(name);
    struct uci_package *p = uci_lookup_package(ctx, name);
    if (p) return p;
    if (path && regular_config(path) && uci_load(ctx, path, &p) == UCI_OK) return p;
    return NULL;
}

static struct uci_section *smartdns_main_section(struct uci_context *ctx,
                                                  struct uci_package *p,
                                                  struct api_error *e)
{
    struct uci_element *el;
    struct uci_section *found = NULL;
    uci_foreach_element(&p->sections, el) {
        struct uci_section *s = uci_to_section(el);
        if (strcmp(s->type, "smartdns")) continue;
        if (found) {
            fail(e, 409, "dns_acceleration_unavailable",
                 "SmartDNS has more than one main configuration section.");
            return NULL;
        }
        found = s;
    }
    if (!found || !uci_lookup_option(ctx, found, "enabled") ||
        !uci_lookup_option_string(ctx, found, "enabled")) {
        fail(e, 409, "dns_acceleration_unavailable",
             "SmartDNS main configuration is missing.");
        return NULL;
    }
    return found;
}

static bool smartdns_installed(bool require_mark)
{
    /* The pinned 47.1 init translates this UCI contract. An unrelated binary
     * or init script must never turn an unsupported mode into a false success. */
    static const char *const contract[] = {
        "config_get_bool enabled \"$section\" \"enabled\"",
        "config_get port \"$section\" \"port\"",
        "config_get serve_expired \"$section\" \"serve_expired\"",
        "config_get cache_size \"$section\" \"cache_size\"",
        "config_get force_aaaa_soa \"$section\" \"force_aaaa_soa\"",
        "config_get dualstack_ip_selection \"$section\" \"dualstack_ip_selection\"",
        "config_get proxy_server \"$section\" \"proxy_server\"",
        "config_get server_group \"$section\" \"server_group\"",
        "config_get_bool use_proxy \"$section\" \"use_proxy\"",
        "config_list_foreach \"$section\" \"conf_files\"",
        "config_foreach load_server \"server\"", NULL
    };
    char init[65536];
    if (access("/usr/sbin/smartdns", X_OK) != 0 ||
        access("/etc/init.d/smartdns", X_OK) != 0 ||
        !regular_config("/etc/init.d/smartdns") ||
        !read_text("/etc/init.d/smartdns", init, sizeof(init))) return false;
    for (size_t i = 0; contract[i]; i++)
        if (!strstr(init, contract[i])) return false;
    return !require_mark || (strstr(init, "config_get set_mark \"$section\" \"set_mark\"") &&
                             strstr(init, "-set-mark $set_mark"));
}

static bool dns_https_endpoint(const char *value);
static bool dns_upstream_equal(const char *first, const char *second, bool https);

static struct uci_section *dnsmasq_main_section(struct uci_package *p, struct api_error *e)
{
    struct uci_element *el;
    struct uci_section *found = NULL;
    uci_foreach_element(&p->sections, el) {
        struct uci_section *s = uci_to_section(el);
        if (strcmp(s->type, "dnsmasq")) continue;
        if (found) {
            fail(e, 409, "unsupported_dns", "Multiple dnsmasq instances cannot be managed by this DNS page.");
            return NULL;
        }
        found = s;
    }
    if (!found) fail(e, 409, "unsupported_dns", "An existing dnsmasq configuration section is required.");
    return found;
}

static bool dns_endpoint_value(const char *raw, char *out, size_t cap)
{
    const char *end, *hash;
    size_t length;
    if (!raw || !*raw || !out || cap < 2 || strpbrk(raw, " \t\r\n")) return false;
    if (raw[0] == '[') {
        end = strchr(raw + 1, ']');
        if (!end || end == raw + 1) return false;
        length = (size_t)(end - raw - 1);
        if (end[1] && strcmp(end + 1, "#53")) return false;
    } else {
        hash = strchr(raw, '#');
        if (hash && strcmp(hash, "#53")) return false;
        end = hash ? hash : raw + strlen(raw);
        length = (size_t)(end - raw);
    }
    if (!length || length >= cap) return false;
    memcpy(out, raw + (raw[0] == '[' ? 1 : 0), length);
    out[length] = 0;
    return dns_unicast(out);
}

static bool dnsmasq_server_values(struct uci_context *ctx, struct uci_section *dnsmasq,
                                  const char **primary, const char **secondary,
                                  char *first, size_t first_cap,
                                  char *second, size_t second_cap, json_object *upstreams,
                                  struct api_error *e)
{
    struct uci_option *o = uci_lookup_option(ctx, dnsmasq, "server");
    struct uci_element *el;
    size_t count = 0;
    if (!o) goto done;
    if (o->type == UCI_TYPE_STRING) {
        char item[INET6_ADDRSTRLEN + 16];
        const char *p = o->v.string;
        while (*p) {
            const char *start;
            size_t length;
            while (isspace((unsigned char)*p)) p++;
            start = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            length = (size_t)(p - start);
            if (!length) continue;
            if (length < sizeof(item) && count < 2) {
                memcpy(item, start, length); item[length] = 0;
                char *target = count ? second : first;
                size_t cap = count ? second_cap : first_cap;
                if (!dns_endpoint_value(item, target, cap)) goto unsupported;
                if (count && dns_upstream_equal(
                        json_object_get_string(json_object_array_get_idx(upstreams, 0)),
                        target, false))
                    goto unsupported;
                json_object_array_add(upstreams, json_object_new_string(target));
                count++;
            } else goto unsupported;
        }
    } else if (o->type == UCI_TYPE_LIST) {
        uci_foreach_element(&o->v.list, el) {
            char *target = count ? second : first;
            size_t cap = count ? second_cap : first_cap;
            if (count >= 2 || strlen(el->name) >= INET6_ADDRSTRLEN + 16 ||
                !dns_endpoint_value(el->name, target, cap)) goto unsupported;
            if (count && dns_upstream_equal(
                    json_object_get_string(json_object_array_get_idx(upstreams, 0)),
                    target, false))
                goto unsupported;
            json_object_array_add(upstreams, json_object_new_string(target));
            count++;
        }
    } else goto unsupported;
done:
    *primary = count ? json_object_get_string(json_object_array_get_idx(upstreams, 0)) : "";
    *secondary = count > 1 ? json_object_get_string(json_object_array_get_idx(upstreams, 1)) : "";
    return true;
unsupported:
    return fail(e, 409, "unsupported_dns", "Unmanaged conditional, custom-port or additional dnsmasq servers cannot be overwritten by this page.");
}

static bool dns_rule_domain(const char *domain)
{
    const char *p = domain, *start;
    size_t length;
    if (!domain || !*domain || strlen(domain) > 253 || strchr(domain, '/') ||
        domain[strlen(domain) - 1] == '.') return false;
    while (*p) {
        start = p;
        while (*p && *p != '.') p++;
        length = (size_t)(p - start);
        if (!length || length > 63 || start[0] == '-' || start[length - 1] == '-') return false;
        for (size_t i = 0; i < length; i++)
            if (!isalnum((unsigned char)start[i]) && start[i] != '-') return false;
        if (*p) p++;
    }
    return true;
}

static const struct {
    const char *field, *option;
    size_t limit;
} dns_filter_fields[] = {
    { "blacklist_domains", "r3g_blacklist_domains", 64 },
    { "whitelist_domains", "r3g_whitelist_domains", 64 }
};

struct dns_subscription_fields {
    const char *category, *field, *legacy, *active, *disabled, *names;
};

static const struct dns_subscription_fields dns_subscriptions[] = {
    { "blacklist", "blacklist_subscriptions", "blacklist_urls", "r3g_blacklist_urls",
      "r3g_blacklist_disabled_urls", "r3g_blacklist_subscription_names" },
    { "whitelist", "whitelist_subscriptions", "whitelist_urls", "r3g_whitelist_urls",
      "r3g_whitelist_disabled_urls", "r3g_whitelist_subscription_names" }
};

static const struct dns_subscription_fields *dns_subscription_category(const char *category)
{
    for (size_t i = 0; i < sizeof(dns_subscriptions) / sizeof(dns_subscriptions[0]); i++)
        if (!strcmp(category, dns_subscriptions[i].category)) return &dns_subscriptions[i];
    return NULL;
}

struct dns_subscription_value {
    const char *url, *name;
    bool enabled;
};

static bool dns_filter_value(const char *value, bool url)
{
    static const char *const reserved[] = {
        "localhost", "local", "lan", "internal", "onion", "intranet", "test", "invalid", NULL
    };
    const char *host, *path, *tld;
    char name[254];
    size_t length;
    if (!url) return dns_rule_domain(value) && value[strspn(value, "0123456789.")] != 0;
    if (!v_clean_string(value, 11, MAX_DNS_SUBSCRIPTION_URL) || strncmp(value, "https://", 8))
        return false;
    host = value + 8;
    length = strcspn(host, "/?");
    path = host + length;
    if (!length || length >= sizeof(name)) return false;
    memcpy(name, host, length);
    name[length] = 0;
    if (!dns_rule_domain(name) || !(tld = strrchr(name, '.')) ||
        !strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", tld[1])) return false;
    for (size_t i = 0; reserved[i]; i++)
        if (!strcasecmp(tld + 1, reserved[i])) return false;
    if (!strcasecmp(name, "home.arpa") ||
        (length > 10 && !strcasecmp(name + length - 10, ".home.arpa"))) return false;
    for (const unsigned char *p = (const unsigned char *)path; *p; p++) {
        if (*p == '%') {
            if (!isxdigit(p[1]) || !isxdigit(p[2])) return false;
            p += 2;
        } else if (!strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~!$&()*+;=:@/?-", *p))
            return false;
    }
    return true;
}

static bool dns_subscription_name_valid(const char *name)
{
    return v_clean_string(name, 1, MAX_DNS_SUBSCRIPTION_NAME) && name[strspn(name, " ")] != 0;
}

static void dns_subscription_fallback(const char *url, char name[MAX_DNS_SUBSCRIPTION_NAME + 1])
{
    const char *host = url + 8;
    size_t length = strcspn(host, "/?");
    if (length > MAX_DNS_SUBSCRIPTION_NAME) length = MAX_DNS_SUBSCRIPTION_NAME;
    memcpy(name, host, length);
    name[length] = 0;
}

static void dns_subscription_add(json_object *array, const char *url, const char *name, bool enabled)
{
    char fallback[MAX_DNS_SUBSCRIPTION_NAME + 1];
    json_object *item = json_object_new_object();
    if (!name) {
        dns_subscription_fallback(url, fallback);
        name = fallback;
    }
    add_string(item, "name", name);
    add_string(item, "url", url);
    add_bool(item, "enabled", enabled);
    json_object_object_add(item, "count", NULL);
    json_object_object_add(item, "updated_at", NULL);
    json_object_array_add(array, item);
}

static json_object *dns_subscription_find(json_object *array, const char *url)
{
    for (size_t i = 0; i < json_object_array_length(array); i++) {
        json_object *item = json_object_array_get_idx(array, i);
        if (!strcmp(jstr(item, "url"), url)) return item;
    }
    return NULL;
}

static bool dns_subscriptions_get(struct uci_context *ctx, struct uci_section *main,
                                  const struct dns_subscription_fields *fields,
                                  json_object *array, json_object *legacy, struct api_error *e)
{
    struct dns_subscription_value entries[MAX_DNS_SUBSCRIPTIONS] = {{0}};
    size_t count = 0;
    struct uci_option *o;
    json_object *names = NULL;
    if (!main) return true;
    for (size_t i = 0; i < 2; i++) {
        struct uci_element *el;
        o = uci_lookup_option(ctx, main, i ? fields->disabled : fields->active);
        if (!o) continue;
        if (o->type != UCI_TYPE_LIST) goto bad;
        uci_foreach_element(&o->v.list, el) {
            if (count >= MAX_DNS_SUBSCRIPTIONS || !dns_filter_value(el->name, true)) goto bad;
            for (size_t j = 0; j < count; j++)
                if (!strcmp(entries[j].url, el->name)) goto bad;
            entries[count++] = (struct dns_subscription_value){ .url = el->name, .enabled = i == 0 };
            if (!i && legacy) json_object_array_add(legacy, json_object_new_string(el->name));
        }
    }
    o = uci_lookup_option(ctx, main, fields->names);
    if (o) {
        /* Keep presentation-only names and row order separate from the lists
         * consumed by SmartDNS. Use the same bounded, strict parser as requests. */
        const size_t limit = 2 + MAX_DNS_SUBSCRIPTIONS *
            (2 * MAX_DNS_SUBSCRIPTION_URL + 2 * MAX_DNS_SUBSCRIPTION_NAME + 8);
        if (o->type != UCI_TYPE_STRING || strlen(o->v.string) > limit) goto bad;
        names = parse_json_request_limit(o->v.string, strlen(o->v.string), R3G_MAX_DNS_BODY);
        if (!names || json_object_object_length(names) > MAX_DNS_SUBSCRIPTIONS) goto bad;
        json_object_object_foreach(names, url, name) {
            const char *label;
            if (!dns_filter_value(url, true) || !name || !json_object_is_type(name, json_type_string))
                goto bad;
            label = json_object_get_string(name);
            if (strlen(label) != (size_t)json_object_get_string_len(name) ||
                !dns_subscription_name_valid(label)) goto bad;
            /* Local changes can remove a URL without touching its UI name. */
            for (size_t i = 0; i < count; i++) {
                if (strcmp(entries[i].url, url)) continue;
                dns_subscription_add(array, url, label, entries[i].enabled);
                entries[i].name = label;
                break;
            }
        }
    }
    for (size_t i = 0; i < count; i++)
        if (!entries[i].name) dns_subscription_add(array, entries[i].url, NULL, entries[i].enabled);
    if (names) json_object_put(names);
    return true;
bad:
    if (names) json_object_put(names);
    return fail(e, 409, "unsupported_dns_filter", "Stored DNS subscriptions have an unsupported value or format.");
}

static bool dns_filter_get(struct uci_context *ctx, struct uci_section *main,
                           json_object *root, struct api_error *e)
{
    for (size_t i = 0; i < sizeof(dns_subscriptions) / sizeof(dns_subscriptions[0]); i++) {
        json_object *array = json_object_new_array(), *legacy = json_object_new_array();
        json_object_object_add(root, dns_subscriptions[i].field, array);
        json_object_object_add(root, dns_subscriptions[i].legacy, legacy);
        if (!dns_subscriptions_get(ctx, main, &dns_subscriptions[i], array, legacy, e)) return false;
    }
    for (size_t i = 0; i < sizeof(dns_filter_fields) / sizeof(dns_filter_fields[0]); i++) {
        struct uci_option *o = main ? uci_lookup_option(ctx, main, dns_filter_fields[i].option) : NULL;
        json_object *array = json_object_new_array();
        struct uci_element *el;
        json_object_object_add(root, dns_filter_fields[i].field, array);
        if (!o) continue;
        if (o->type != UCI_TYPE_LIST) goto bad;
        uci_foreach_element(&o->v.list, el) {
            if (json_object_array_length(array) >= dns_filter_fields[i].limit ||
                !dns_filter_value(el->name, false)) goto bad;
            json_object_array_add(array, json_object_new_string(el->name));
        }
    }
    return true;
bad:
    return fail(e, 409, "unsupported_dns_filter", "Stored DNS filter entries have an unsupported value or format.");
}

static void dns_subscriptions_status(json_object *root)
{
    enum { max_rows = 2 * MAX_DNS_SUBSCRIPTIONS };
    /* Category, URL, two numbers, tabs, newline and the final NUL. */
    char text[max_rows * (9 + MAX_DNS_SUBSCRIPTION_URL + 4 + 12 + 4) + 1];
    struct {
        const struct dns_subscription_fields *fields;
        const char *url;
        uint64_t count, epoch;
    } rows[max_rows];
    const char *const argv[] = { DNS_FILTER_SCRIPT, "status", NULL };
    size_t count = 0;
    if (!json_object_array_length(jget(root, "blacklist_subscriptions")) &&
        !json_object_array_length(jget(root, "whitelist_subscriptions"))) return;
    if (run_command(argv, text, sizeof(text), 3)) return;
    for (char *line = text; *line;) {
        char *end = strchr(line, '\n'), *url, *domains, *epoch;
        const struct dns_subscription_fields *fields;
        if (count == max_rows || !end) return;
        *end = 0;
        if (!(url = strchr(line, '\t'))) return;
        *url++ = 0;
        if (!(domains = strchr(url, '\t'))) return;
        *domains++ = 0;
        if (!(epoch = strchr(domains, '\t'))) return;
        *epoch++ = 0;
        fields = dns_subscription_category(line);
        if (!fields || !dns_filter_value(url, true) || strlen(domains) > 4 ||
            (domains[0] == '0' && domains[1]) || !decimal(domains, 8192, &rows[count].count) ||
            strlen(epoch) > 12 || epoch[0] == '0' ||
            !decimal(epoch, 999999999999ULL, &rows[count].epoch)) return;
        for (size_t i = 0; i < count; i++)
            if (rows[i].fields == fields && !strcmp(rows[i].url, url)) return;
        rows[count].fields = fields;
        rows[count++].url = url;
        line = end + 1;
    }
    /* A concurrent settings change can add or remove rows between the reads.
     * Join on the category and literal URL; never infer a match by row order. */
    for (size_t i = 0; i < count; i++) {
        json_object *item = dns_subscription_find(jget(root, rows[i].fields->field), rows[i].url);
        if (item) {
            add_int(item, "count", (int64_t)rows[i].count);
            add_int(item, "updated_at", (int64_t)rows[i].epoch);
        }
    }
}

static bool dns_subscriptions_prepare(struct uci_context *ctx, struct uci_section *main,
                                      const struct dns_subscription_fields *fields,
                                      json_object *body, json_object *current,
                                      bool *configured, struct api_error *e)
{
    static const char *const keys[] = { "name", "url", "enabled", NULL };
    struct dns_subscription_value entries[MAX_DNS_SUBSCRIPTIONS];
    json_object *array, *legacy, *names;
    bool supplied = json_object_object_get_ex(body, fields->field, &array);
    bool legacy_supplied = json_object_object_get_ex(body, fields->legacy, &legacy);
    size_t count = 0;
    if (supplied && legacy_supplied)
        return invalid(e, "Submit either DNS subscriptions or legacy URLs for a list.");
    if (!supplied && !legacy_supplied) {
        for (size_t i = 0; i < json_object_array_length(current); i++)
            if (jbool(json_object_array_get_idx(current, i), "enabled", false)) *configured = true;
        return true;
    }
    if (legacy_supplied) array = legacy;
    if (!array || !json_object_is_type(array, json_type_array) ||
        json_object_array_length(array) > MAX_DNS_SUBSCRIPTIONS)
        return invalid(e, "Each DNS filter supports up to 15 subscriptions, including disabled entries.");
    for (size_t i = 0; i < json_object_array_length(array); i++) {
        json_object *item = json_object_array_get_idx(array, i);
        struct dns_subscription_value entry = { .enabled = true };
        if (legacy_supplied) {
            if (!string_value(item, &entry.url, e)) return false;
        } else {
            if (!object_keys(item, keys, e)) return false;
            if (json_object_object_length(item) != 3)
                return invalid(e, "Each DNS subscription requires name, url and enabled.");
            if (!string_field(item, "name", "", &entry.name, e) ||
                !string_field(item, "url", "", &entry.url, e) ||
                !bool_field(item, "enabled", false, &entry.enabled, e)) return false;
            if (!dns_subscription_name_valid(entry.name))
                return invalid(e, "Subscription names must contain 1 to 64 UTF-8 bytes and no control characters.");
        }
        if (!dns_filter_value(entry.url, true))
            return invalid(e, "Subscription URLs must be plain HTTPS list URLs on port 443.");
        for (size_t j = 0; j < count; j++)
            if (!strcmp(entries[j].url, entry.url))
                return invalid(e, "A subscription URL must be unique within its list.");
        if (legacy_supplied) {
            json_object *existing = dns_subscription_find(current, entry.url);
            if (existing) entry.name = jstr(existing, "name");
        }
        entries[count++] = entry;
    }
    if (legacy_supplied) {
        /* Older clients only know the active URLs. Preserve hidden disabled
         * subscriptions unless an exact URL is supplied to enable it again. */
        for (size_t i = 0; i < json_object_array_length(current); i++) {
            json_object *item = json_object_array_get_idx(current, i);
            const char *url = jstr(item, "url");
            size_t j;
            if (jbool(item, "enabled", false)) continue;
            for (j = 0; j < count && strcmp(entries[j].url, url); j++) {}
            if (j != count) continue;
            if (count == MAX_DNS_SUBSCRIPTIONS)
                return invalid(e, "Each DNS filter supports up to 15 subscriptions, including disabled entries.");
            entries[count++] = (struct dns_subscription_value){ url, jstr(item, "name"), false };
        }
    }
    if (!main) {
        if (!count) return true;
        return fail(e, 409, "dns_acceleration_unavailable", "DNS filtering requires the SmartDNS package.");
    }
    if (!delete_option(ctx, main, fields->active, e) ||
        !delete_option(ctx, main, fields->disabled, e) ||
        !delete_option(ctx, main, fields->names, e)) return false;
    if (!count) return true;
    names = json_object_new_object();
    if (!names) return fail(e, 500, "out_of_memory", "Cannot allocate DNS subscription names.");
    for (size_t i = 0; i < count; i++) {
        char fallback[MAX_DNS_SUBSCRIPTION_NAME + 1];
        const struct dns_subscription_value *entry = &entries[i];
        const char *name = entry->name;
        if (entry->enabled) *configured = true;
        if (!add_list(ctx, main, entry->enabled ? fields->active : fields->disabled, entry->url, e)) {
            json_object_put(names);
            return false;
        }
        if (!name) {
            dns_subscription_fallback(entry->url, fallback);
            name = fallback;
        }
        add_string(names, entry->url, name);
    }
    bool ok = set_option(ctx, main, fields->names,
                         json_object_to_json_string_ext(names,
                             JSON_C_TO_STRING_PLAIN | JSON_C_TO_STRING_NOSLASHESCAPE), e);
    json_object_put(names);
    return ok;
}

static bool dns_filter_prepare(struct uci_context *ctx, struct uci_section *main,
                               json_object *body, json_object *current, bool *configured,
                               struct api_error *e)
{
    *configured = false;
    for (size_t i = 0; i < sizeof(dns_subscriptions) / sizeof(dns_subscriptions[0]); i++)
        if (!dns_subscriptions_prepare(ctx, main, &dns_subscriptions[i], body,
                                       jget(current, dns_subscriptions[i].field), configured, e)) return false;
    for (size_t i = 0; i < sizeof(dns_filter_fields) / sizeof(dns_filter_fields[0]); i++) {
        json_object *array;
        bool supplied = json_object_object_get_ex(body, dns_filter_fields[i].field, &array);
        if (!supplied) array = jget(current, dns_filter_fields[i].field);
        if (!array || !json_object_is_type(array, json_type_array) ||
            json_object_array_length(array) > dns_filter_fields[i].limit)
            return invalid(e, "Each DNS filter supports up to 64 manual domains.");
        size_t count = json_object_array_length(array);
        if (count) *configured = true;
        if (count && !main)
            return fail(e, 409, "dns_acceleration_unavailable", "DNS filtering requires the SmartDNS package.");
        if (supplied && main && !delete_option(ctx, main, dns_filter_fields[i].option, e)) return false;
        for (size_t j = 0; j < count; j++) {
            const char *value;
            if (!string_value(json_object_array_get_idx(array, j), &value, e)) return false;
            if (!dns_filter_value(value, false))
                return invalid(e, "DNS filter entries require a valid domain.");
            for (size_t k = 0; k < j; k++) {
                const char *previous = json_object_get_string(json_object_array_get_idx(array, k));
                if (!strcasecmp(previous, value))
                    return invalid(e, "DNS filter entries must not be duplicated within a list.");
            }
            if (supplied && !add_list(ctx, main, dns_filter_fields[i].option, value, e)) return false;
        }
    }
    return true;
}

static bool dns_domains_overlap(const char *first, const char *second)
{
    size_t first_len = strlen(first), second_len = strlen(second);
    if (!strcasecmp(first, second)) return true;
    if (first_len > second_len &&
        first[first_len - second_len - 1] == '.' &&
        !strcasecmp(first + first_len - second_len, second)) return true;
    return second_len > first_len &&
           second[second_len - first_len - 1] == '.' &&
           !strcasecmp(second + second_len - first_len, first);
}

static bool dns_option_bool(struct uci_context *ctx, struct uci_section *section,
                            const char *key, bool fallback, bool *value,
                            struct api_error *e);
static bool dns_option_string(struct uci_context *ctx, struct uci_section *section,
                              const char *key, const char **value,
                              struct api_error *e);
struct dns_override_value {
    const char *domain;
    const char *ip;
    char name[65];
};

static bool dns_override_address_valid(const char *ip)
{
    return dns_unicast(ip);
}

static bool dns_overrides_get(struct uci_context *ctx, struct uci_package *dhcp,
                              json_object *array, struct api_error *e)
{
    static const char *const managed_keys[] = { "r3g_managed", "name", "ip", "r3g_name", NULL };
    struct dns_override_value values[MAX_DNS_OVERRIDES];
    struct uci_element *el;
    size_t count = 0;
    uci_foreach_element(&dhcp->sections, el) {
        struct uci_section *section = uci_to_section(el);
        struct uci_option *name, *ip;
        struct uci_element *option_el;
        json_object *item;
        const char *label;
        if (strcmp(section->type, "domain") ||
            strcmp(option(ctx, section, "r3g_managed", ""), "1")) continue;
        if (count >= MAX_DNS_OVERRIDES)
            return fail(e, 409, "too_many_dns_overrides",
                        "At most 32 managed DNS domain overrides are supported.");
        name = uci_lookup_option(ctx, section, "name");
        ip = uci_lookup_option(ctx, section, "ip");
        if (!v_identifier(section->e.name) || !name || name->type != UCI_TYPE_STRING ||
            !ip || ip->type != UCI_TYPE_STRING ||
            !dns_rule_domain(name->v.string) || !dns_override_address_valid(ip->v.string))
            return fail(e, 409, "unsupported_dns_overrides",
                        "A managed dnsmasq domain override is malformed or outside the supported unicast format.");
        if (!dhcp_route_label_get(ctx, section, &label, e)) return false;
        uci_foreach_element(&section->options, option_el) {
            struct uci_option *value = uci_to_option(option_el);
            size_t k;
            for (k = 0; managed_keys[k] && strcmp(managed_keys[k], option_el->name); k++) {}
            if (!managed_keys[k] || value->type != UCI_TYPE_STRING)
                return fail(e, 409, "unsupported_dns_overrides",
                            "A managed dnsmasq domain contains an unsupported option and cannot be replaced safely.");
        }
        for (size_t i = 0; i < count; i++)
            if (!strcasecmp(values[i].domain, name->v.string) ||
                dns_domains_overlap(values[i].domain, name->v.string))
                return fail(e, 409, "unsupported_dns_overrides",
                            "Managed DNS domain overrides contain overlapping parent/child domains.");
        uci_foreach_element(&dhcp->sections, option_el) {
            struct uci_section *other = uci_to_section(option_el);
            struct uci_option *other_name;
            if (other == section || strcmp(other->type, "domain")) continue;
            if (!strcmp(option(ctx, other, "r3g_managed", ""), "1")) continue;
            other_name = uci_lookup_option(ctx, other, "name");
            if (!other_name || other_name->type != UCI_TYPE_STRING)
                return fail(e, 409, "unsupported_dns_overrides",
                            "An external dnsmasq domain has an unsupported name representation.");
            if (!dns_rule_domain(other_name->v.string))
                return fail(e, 409, "unsupported_dns_overrides",
                            "An external dnsmasq domain has an unsupported domain name.");
            if (dns_domains_overlap(name->v.string, other_name->v.string))
                return fail(e, 409, "dns_override_conflict",
                            "A managed DNS override overlaps an external dnsmasq parent or child domain.");
        }
        values[count].domain = name->v.string;
        values[count].ip = ip->v.string;
        count++;
        item = json_object_new_object();
        add_string(item, "name", label);
        add_string(item, "domain", name->v.string);
        add_string(item, "ip", ip->v.string);
        json_object_array_add(array, item);
    }
    return true;
}

static bool dns_overrides_prepare(struct uci_context *ctx, struct uci_package *dhcp,
                                  json_object *array,
                                  struct dns_override_value values[MAX_DNS_OVERRIDES],
                                  size_t *count, struct api_error *e)
{
    static const char *const keys[] = { "domain", "ip", "name", NULL };
    struct uci_element *el;
    *count = 0;
    if (!array || !json_object_is_type(array, json_type_array) ||
        json_object_array_length(array) > MAX_DNS_OVERRIDES)
        return invalid(e, "At most 32 DNS domain-to-IP overrides are supported.");
    for (size_t i = 0; i < json_object_array_length(array); i++) {
        json_object *item = json_object_array_get_idx(array, i);
        const char *domain, *ip, *label;
        if (!object_keys(item, keys, e) ||
            !string_field(item, "domain", "", &domain, e) ||
            !string_field(item, "ip", "", &ip, e) ||
            !dhcp_route_label_field(item, "name", &label, e)) return false;
        if (!dns_rule_domain(domain) || !dns_override_address_valid(ip))
            return invalid(e, "DNS overrides require a valid domain and a unicast IPv4 or unscoped IPv6 address.");
        for (size_t j = 0; j < *count; j++)
            if (!strcasecmp(values[j].domain, domain) ||
                dns_domains_overlap(values[j].domain, domain))
                return invalid(e, "DNS override domains must not overlap or be parent/child domains.");
        values[*count].domain = domain;
        values[*count].ip = ip;
        if (!label) {
            /* Older clients identify the same override by DNS domain, not by
             * row position or its newly allocated anonymous UCI section. */
            uci_foreach_element(&dhcp->sections, el) {
                struct uci_section *section = uci_to_section(el);
                if (strcmp(section->type, "domain") ||
                    strcmp(option(ctx, section, "r3g_managed", ""), "1") ||
                    strcasecmp(option(ctx, section, "name", ""), domain)) continue;
                if (!dhcp_route_label_get(ctx, section, &label, e)) return false;
                break;
            }
        }
        /* replace() deletes every old section before writing. Never retain a
         * borrowed pointer into a freed UCI option, including inherited names. */
        snprintf(values[*count].name, sizeof(values[*count].name), "%s", label ? label : "");
        (*count)++;
    }
    /* An unmanaged native domain remains untouched. Refuse a new managed
     * entry that would collide with one whose exact name can be established. */
    uci_foreach_element(&dhcp->sections, el) {
        struct uci_section *section = uci_to_section(el);
        struct uci_option *name;
        if (strcmp(section->type, "domain") ||
            !strcmp(option(ctx, section, "r3g_managed", ""), "1")) continue;
        name = uci_lookup_option(ctx, section, "name");
        if (!name) {
            if (*count)
                return fail(e, 409, "unsupported_dns_overrides",
                            "An external dnsmasq domain has no readable name; override conflicts cannot be checked safely.");
            continue;
        }
        if (name->type != UCI_TYPE_STRING)
            return fail(e, 409, "unsupported_dns_overrides",
                        "An unmanaged dnsmasq domain has an unsupported name representation; overrides cannot be changed safely.");
        if (*count && !dns_rule_domain(name->v.string))
            return fail(e, 409, "unsupported_dns_overrides",
                        "An unmanaged dnsmasq domain has an unsupported name; override conflicts cannot be checked safely.");
        for (size_t i = 0; i < *count; i++)
            if (dns_domains_overlap(values[i].domain, name->v.string))
                return fail(e, 409, "dns_override_conflict",
                            "A requested DNS override overlaps an unmanaged dnsmasq parent or child domain.");
    }
    return true;
}

static bool dns_overrides_replace(struct uci_context *ctx, struct uci_package *dhcp,
                                  const struct dns_override_value values[MAX_DNS_OVERRIDES],
                                  size_t count, struct api_error *e)
{
    struct uci_element *el, *tmp;
    uci_foreach_element_safe(&dhcp->sections, tmp, el) {
        struct uci_section *section = uci_to_section(el);
        if (strcmp(section->type, "domain") ||
            strcmp(option(ctx, section, "r3g_managed", ""), "1")) continue;
        if (!delete_section(ctx, section, e)) return false;
    }
    for (size_t i = 0; i < count; i++) {
        struct uci_section *section = NULL;
        if (uci_add_section(ctx, dhcp, "domain", &section) != UCI_OK)
            return fail(e, 500, "uci_set_failed", "Cannot create a dnsmasq domain override.");
        if (!set_option(ctx, section, "r3g_managed", "1", e) ||
            !set_option(ctx, section, "name", values[i].domain, e) ||
            !set_option(ctx, section, "ip", values[i].ip, e) ||
            !set_option(ctx, section, "r3g_name", values[i].name, e)) return false;
    }
    return true;
}

static bool dns_rules_get(json_object *array, bool proxy, struct api_error *e)
{
    char text[MAX_DNS_RULE_TEXT];
    const char *prefix = "domain-rules /";
    size_t prefix_len = strlen(prefix), used, count = 0;
    bool addresses = false;
    if (!path_exists(R3G_SMARTDNS_RULES)) return true;
    if (!safe_fixed_directory("/etc/smartdns/conf.d") ||
        !regular_config(R3G_SMARTDNS_RULES) ||
        !read_text(R3G_SMARTDNS_RULES, text, sizeof(text)))
        return fail(e, 409, "unsupported_dns_rules", "The managed SmartDNS rule file cannot be read safely.");
    used = strlen(text);
    for (size_t pos = 0; pos < used;) {
        size_t end = pos, domain_len;
        const char *line, *close, *target, *target_end;
        bool rule_proxy = proxy;
        json_object *item;
        char domain[254], group[64];
        while (end < used && text[end] != '\n') end++;
        if (end - pos == sizeof("# r3g-ui-overrides-begin") - 1 &&
            !memcmp(text + pos, "# r3g-ui-overrides-begin", end - pos)) {
            if (addresses) goto bad;
            addresses = true; goto next;
        }
        if (end - pos == sizeof("# r3g-ui-overrides-end") - 1 &&
            !memcmp(text + pos, "# r3g-ui-overrides-end", end - pos)) {
            if (!addresses) goto bad;
            addresses = false; goto next;
        }
        if (addresses) {
            char address_domain[254], ip[INET6_ADDRSTRLEN];
            const char *start, *slash;
            size_t dn, in;
            if (end - pos < 12 || memcmp(text + pos, "address /", 9)) goto bad;
            start = text + pos + 9;
            if (!(slash = memchr(start, '/', (size_t)(text + end - start)))) goto bad;
            dn = (size_t)(slash - start); in = (size_t)(text + end - slash - 1);
            if (!dn || dn >= sizeof(address_domain) || !in || in >= sizeof(ip)) goto bad;
            memcpy(address_domain, start, dn); address_domain[dn] = 0;
            memcpy(ip, slash + 1, in); ip[in] = 0;
            if (!dns_rule_domain(address_domain) || !dns_override_address_valid(ip)) goto bad;
            goto next;
        }
        if (end == pos || text[pos] == '#' ||
            (end - pos == 16 && !memcmp(text + pos, "serve-expired no", 16)) ||
            (end - pos == 17 && !memcmp(text + pos, "serve-expired yes", 17)) ||
            (end - pos == sizeof("dualstack-ip-selection no") - 1 &&
             !memcmp(text + pos, "dualstack-ip-selection no", end - pos)) ||
            (end - pos == sizeof("dualstack-ip-selection yes") - 1 &&
             !memcmp(text + pos, "dualstack-ip-selection yes", end - pos)) ||
            (end - pos == sizeof(DNS_FILTER_INCLUDE) - 1 &&
             !memcmp(text + pos, DNS_FILTER_INCLUDE, end - pos))) goto next;
        if (end - pos <= prefix_len || strncmp(text + pos, prefix, prefix_len)) goto bad;
        line = text + pos + prefix_len;
        close = memchr(line, '/', (size_t)(text + end - line));
        if (!close || text + end - close < 15 || strncmp(close, "/ -nameserver ", 14)) goto bad;
        target = close + 14;
        target_end = text + end;
        if (target_end - target >= 15 &&
            !memcmp(target_end - 15, " # r3g-ui-proxy", 15)) {
            target_end -= 15;
            rule_proxy = true;
        }
        domain_len = (size_t)(close - line);
        if (!domain_len || domain_len >= sizeof(domain) || target >= target_end ||
            (size_t)(target_end - target) >= sizeof(group) || count++ >= MAX_DNS_RULES) goto bad;
        memcpy(domain, line, domain_len); domain[domain_len] = 0;
        memcpy(group, target, (size_t)(target_end - target));
        group[target_end - target] = 0;
        if (!dns_rule_domain(domain) || !v_identifier(group)) goto bad;
        item = json_object_new_object();
        add_string(item, "domain", domain);
        add_string(item, "mode", rule_proxy ? "proxy" : "forward");
        add_string(item, "target", group);
        json_object_array_add(array, item);
next:
        pos = end < used ? end + 1 : used;
    }
    if (addresses) goto bad;
    return true;
bad:
    return fail(e, 409, "unsupported_dns_rules", "Unrecognized managed SmartDNS rules cannot be replaced by this page.");
}

static json_object *dns_rule_find(json_object *array, const char *domain)
{
    for (size_t i = 0; i < json_object_array_length(array); i++) {
        json_object *item = json_object_array_get_idx(array, i);
        if (!strcasecmp(jstr(item, "domain"), domain)) return item;
    }
    return NULL;
}

static bool dns_rule_names_get(struct uci_context *ctx, struct uci_section *main,
                                json_object *rules, struct api_error *e)
{
    struct uci_option *o = main ? uci_lookup_option(ctx, main, "r3g_rule_names") : NULL;
    json_object *names = NULL;
    const char *domains[MAX_DNS_RULES];
    size_t count = 0, length;
    if (o) {
        if (o->type != UCI_TYPE_STRING ||
            (length = strnlen(o->v.string, MAX_DNS_RULE_NAMES + 1)) > MAX_DNS_RULE_NAMES) goto bad;
        names = parse_json_request_limit(o->v.string, length, MAX_DNS_RULE_NAMES);
        if (!names || !json_object_is_type(names, json_type_object) ||
            json_object_object_length(names) > MAX_DNS_RULES) goto bad;
        json_object_object_foreach(names, domain, value) {
            const char *label;
            if (!dns_rule_domain(domain) || !value ||
                !json_object_is_type(value, json_type_string)) goto bad;
            label = json_object_get_string(value);
            if (strlen(label) != (size_t)json_object_get_string_len(value) ||
                !dhcp_route_label_valid(label)) goto bad;
            for (size_t i = 0; i < count; i++)
                if (!strcasecmp(domains[i], domain)) goto bad;
            domains[count++] = domain;
        }
    }
    for (size_t i = 0; i < json_object_array_length(rules); i++)
        add_string(json_object_array_get_idx(rules, i), "name", "");
    if (names) {
        json_object_object_foreach(names, domain, value) {
            json_object *item = dns_rule_find(rules, domain);
            /* Stale metadata from a local rule deletion must never invent a
             * runnable rule. A later explicit rules save prunes these keys. */
            if (item) add_string(item, "name", json_object_get_string(value));
        }
    }
    json_object_put(names);
    return true;
bad:
    json_object_put(names);
    return fail(e, 409, "unsupported_dns_rule_names", "Stored SmartDNS rule names are malformed or exceed their bounded UTF-8 map format.");
}

static bool dns_rule_names_prepare(struct uci_context *ctx, struct uci_section *main,
                                    json_object *rules, json_object *current,
                                    struct api_error *e)
{
    json_object *names = json_object_new_object();
    bool ok;
    if (!names) return fail(e, 500, "out_of_memory", "Cannot allocate DNS rule names.");
    for (size_t i = 0; i < json_object_array_length(rules); i++) {
        json_object *item = json_object_array_get_idx(rules, i), *value;
        const char *domain = jstr(item, "domain"), *label;
        char canonical[254];
        size_t length = strlen(domain);
        if (!dhcp_route_label_field(item, "name", &label, e)) {
            json_object_put(names);
            return false;
        }
        if (!label) label = jstr(dns_rule_find(current, domain), "name");
        if (!*label) continue;
        if (!main) {
            json_object_put(names);
            return fail(e, 409, "dns_acceleration_unavailable", "Rule names require the SmartDNS UCI configuration.");
        }
        for (size_t j = 0; j <= length; j++)
            canonical[j] = (char)tolower((unsigned char)domain[j]);
        value = json_object_new_string(label);
        if (!value || json_object_object_add(names, canonical, value) != 0) {
            json_object_put(value);
            json_object_put(names);
            return fail(e, 500, "out_of_memory", "Cannot allocate a DNS rule name.");
        }
    }
    /* Names are presentation-only UCI metadata. They never enter the managed
     * SmartDNS directive file, server groups, domains or proxy markers. */
    ok = !main || (!json_object_object_length(names)
        ? delete_option(ctx, main, "r3g_rule_names", e)
        : set_option(ctx, main, "r3g_rule_names",
                     json_object_to_json_string_ext(names,
                         JSON_C_TO_STRING_PLAIN | JSON_C_TO_STRING_NOSLASHESCAPE), e));
    json_object_put(names);
    return ok;
}

static bool dns_rule_values_equal(json_object *first, json_object *second)
{
    if (json_object_array_length(first) != json_object_array_length(second)) return false;
    for (size_t i = 0; i < json_object_array_length(first); i++) {
        json_object *a = json_object_array_get_idx(first, i), *b = json_object_array_get_idx(second, i);
        const char *mode = has_key(a, "mode") ? jstr(a, "mode") : "forward";
        const char *target = has_key(a, "target") ? jstr(a, "target") : "default";
        if (strcmp(jstr(a, "domain"), jstr(b, "domain")) ||
            strcmp(mode, jstr(b, "mode")) || strcmp(target, jstr(b, "target"))) return false;
    }
    return true;
}

static json_object *get_dns(struct uci_context *ctx, struct api_error *e)
{
    struct uci_package *dhcp = load_package(ctx, "dhcp", e);
    struct uci_package *smartdns = NULL;
    struct uci_section *dnsmasq, *main = NULL;
    struct uci_element *el;
    json_object *root, *rules, *overrides, *upstreams;
    const char *primary = "", *secondary = "";
    char first[INET6_ADDRSTRLEN + 16] = "", second[INET6_ADDRSTRLEN + 16] = "";
    bool smart_enabled = false, proxy = false, https = false, rules_proxy = false;
    size_t servers = 0;
    if (!dhcp) return NULL;
    upstreams = json_object_new_array();
    dnsmasq = dnsmasq_main_section(dhcp, e);
    if (!dnsmasq) {
        json_object_put(upstreams);
        return NULL;
    }
    if (regular_config(R3G_SMARTDNS_CONFIG) && smartdns_installed(false)) {
        smartdns = load_optional_package(ctx, "smartdns");
        if (!smartdns) {
            fail(e, 409, "dns_acceleration_unavailable",
                 "The SmartDNS configuration exists but cannot be loaded safely.");
            json_object_put(upstreams);
            return NULL;
        }
        main = smartdns_main_section(ctx, smartdns, e);
        if (!main) {
            json_object_put(upstreams);
            return NULL;
        }
        if (!dns_option_bool(ctx, main, "enabled", false, &smart_enabled, e)) {
            json_object_put(upstreams);
            return NULL;
        }
        uci_foreach_element(&smartdns->sections, el) {
            struct uci_section *server = uci_to_section(el);
            if (!strcmp(server->type, "server") &&
                !strcmp(option(ctx, server, "r3g_managed", ""), "1")) {
                bool use_proxy;
                if (!dns_option_bool(ctx, server, "use_proxy", false, &use_proxy, e)) {
                    json_object_put(upstreams);
                    return NULL;
                }
                if (use_proxy) rules_proxy = true;
            }
        }
    }
    if (!smart_enabled &&
        !dnsmasq_server_values(ctx, dnsmasq, &primary, &secondary, first, sizeof(first),
                               second, sizeof(second), upstreams, e)) {
        json_object_put(upstreams);
        return NULL;
    }
    if (smart_enabled) {
        primary = secondary = "";
        uci_foreach_element(&smartdns->sections, el) {
            struct uci_section *server = uci_to_section(el);
            const char *ip;
            const char *type;
            bool active, use_proxy;
            if (strcmp(server->type, "server")) continue;
            if (!dns_option_bool(ctx, server, "enabled", true, &active, e)) {
                json_object_put(upstreams);
                return NULL;
            }
            if (!active) continue;
            if (strcmp(option(ctx, server, "r3g_managed", ""), "1")) {
                json_object_put(upstreams);
                fail(e, 409, "dns_acceleration_unavailable",
                     "An unmanaged active SmartDNS upstream prevents a safe managed configuration.");
                return NULL;
            }
            if (servers >= MAX_DNS_UPSTREAMS ||
                !dns_option_string(ctx, server, "ip", &ip, e) ||
                !dns_option_string(ctx, server, "type", &type, e) ||
                !dns_option_bool(ctx, server, "use_proxy", false, &use_proxy, e)) {
                json_object_put(upstreams);
                if (servers >= MAX_DNS_UPSTREAMS)
                    fail(e, 409, "too_many_dns_upstreams",
                         "At most four active SmartDNS upstream servers are supported.");
                return NULL;
            }
            if (!*ip || (strcmp(type, "udp") && strcmp(type, "https"))) {
                json_object_put(upstreams);
                fail(e, 409, "unsupported_dns",
                     "An active SmartDNS upstream is missing an address or uses an unsupported transport.");
                return NULL;
            }
            if ((!strcmp(type, "https") && !dns_https_endpoint(ip)) ||
                (!strcmp(type, "udp") && !dns_unicast(ip))) {
                json_object_put(upstreams);
                fail(e, 409, "unsupported_dns", "An active SmartDNS upstream is not a supported unicast endpoint.");
                return NULL;
            }
            if (servers && https != !strcmp(type, "https")) {
                json_object_put(upstreams);
                fail(e, 409, "dns_acceleration_unavailable", "Mixed SmartDNS upstream transports are not supported by this page.");
                return NULL;
            }
            for (size_t i = 0; i < servers; i++) {
                const char *previous = json_object_get_string(json_object_array_get_idx(upstreams, i));
                if (dns_upstream_equal(previous, ip, !strcmp(type, "https"))) {
                    json_object_put(upstreams);
                    fail(e, 409, "unsupported_dns",
                         "Active SmartDNS upstream endpoints must be unique.");
                    return NULL;
                }
            }
            https = !strcmp(type, "https");
            if (!servers) primary = ip;
            else if (servers == 1) secondary = ip;
            json_object_array_add(upstreams, json_object_new_string(ip));
            servers++;
            if (use_proxy) proxy = true;
        }
        if (!servers) {
            json_object_put(upstreams);
            fail(e, 409, "unsupported_dns",
                 "Enabled SmartDNS has no active supported upstream server.");
            return NULL;
        }
    }
    root = json_object_new_object();
    add_bool(root, "enabled", smart_enabled ||
             option_bool(ctx, dnsmasq, "r3g_dns_enabled", *primary || *secondary));
    add_string(root, "primary", primary);
    add_string(root, "secondary", secondary);
    json_object_object_add(root, "upstreams", upstreams);
    add_bool(root, "block_aaaa", option_bool(ctx, dnsmasq, "filter_aaaa", false) ||
             (smart_enabled && option_bool(ctx, main, "force_aaaa_soa", false)));
    add_string(root, "mode", !smart_enabled ? "udp" :
               https ? "doh" : proxy ? "proxy" : "multi");
    add_bool(root, "force_proxy", proxy);
    add_bool(root, "serve_expired", smart_enabled &&
             option_bool(ctx, main, "serve_expired", false));
    add_bool(root, "dualstack", main && option_bool(ctx, main, "r3g_dualstack", false));
    add_bool(root, "intercept", smart_enabled && option_bool(ctx, dnsmasq, "r3g_dns_intercept", false));
    add_int(root, "upstream_port", DNS_SMART_PORT);
    add_int(root, "cache_size", smart_enabled ?
            option_integer(ctx, main, "cache_size",
                          option_integer(ctx, dnsmasq, "cachesize", DNS_DEFAULT_CACHE)) :
            option_integer(ctx, dnsmasq, "cachesize", DNS_DEFAULT_CACHE));
    if (!dns_filter_get(ctx, main, root, e)) {
        json_object_put(root);
        return NULL;
    }
    rules = json_object_new_array();
    /* Keep saved labels readable even when the SmartDNS executable is absent.
     * This does not advertise its runtime as installed or enabled. */
    struct uci_section *rule_main = main;
    if (!rule_main && regular_config(R3G_SMARTDNS_CONFIG)) {
        smartdns = load_optional_package(ctx, "smartdns");
        if (!smartdns) {
            fail(e, 409, "unsupported_dns_rule_names", "The stored SmartDNS rule names cannot be read safely.");
            json_object_put(root); json_object_put(rules); return NULL;
        }
        rule_main = smartdns_main_section(ctx, smartdns, e);
        if (!rule_main) {
            json_object_put(root); json_object_put(rules); return NULL;
        }
    }
    if (!dns_rules_get(rules, rules_proxy, e) ||
        !dns_rule_names_get(ctx, rule_main, rules, e)) {
        json_object_put(root); json_object_put(rules); return NULL;
    }
    json_object_object_add(root, "rules", rules);
    overrides = json_object_new_array();
    if (!dns_overrides_get(ctx, dhcp, overrides, e)) {
        json_object_put(root); json_object_put(overrides); return NULL;
    }
    json_object_object_add(root, "overrides", overrides);
    return root;
}

static json_object *get_multiwan(struct uci_context *ctx, struct api_error *e);


static bool wan_networks(struct uci_context *ctx, struct uci_section *s)
{
    struct uci_option *o = uci_lookup_option(ctx, s, "network");
    struct uci_element *el;
    if (!o) return false;
    if (o->type == UCI_TYPE_LIST) {
        uci_foreach_element(&o->v.list, el)
            if (!strcmp(el->name, "wan") || !strcmp(el->name, "wan6")) return true;
    } else {
        const char *p = o->v.string;
        while (*p) {
            const char *start;
            size_t n;
            while (isspace((unsigned char)*p)) p++;
            start = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            n = (size_t)(p - start);
            if ((n == 3 && !strncmp(start, "wan", 3)) ||
                (n == 4 && !strncmp(start, "wan6", 4))) return true;
        }
    }
    return false;
}

static const char *firewall_policy(struct uci_context *ctx, struct uci_section *zone,
                                    struct uci_section *defaults, const char *key)
{
    const char *p = option(ctx, zone, key, option(ctx, defaults, key, "UNKNOWN"));
    if (!strcasecmp(p, "DROP")) return "DROP";
    if (!strcasecmp(p, "REJECT")) return "REJECT";
    if (!strcasecmp(p, "ACCEPT")) return "ACCEPT";
    return "UNKNOWN";
}

static void collect_policy(char *out, size_t cap, const char *policy)
{
    size_t used = strlen(out);
    /* Policy names have no overlapping spellings. Aggregate each actual
     * effective policy once; per-zone detail is exposed separately below. */
    if (strstr(out, policy)) return;
    if (used < cap) snprintf(out + used, cap - used, "%s%s", used ? " / " : "", policy);
}

static bool firewall_mac_enabled(struct uci_context *ctx, struct uci_section *section,
                                 bool *enabled, struct api_error *e)
{
    struct uci_option *value = uci_lookup_option(ctx, section, "enabled");
    if (!value) {
        *enabled = true;
        return true;
    }
    if (value->type != UCI_TYPE_STRING)
        return fail(e, 409, "unsupported_mac_access",
                    "A firewall MAC rule has a malformed enabled option.");
    if (!strcmp(value->v.string, "1") || !strcmp(value->v.string, "true") ||
        !strcmp(value->v.string, "yes") || !strcmp(value->v.string, "on")) {
        *enabled = true;
        return true;
    }
    if (!strcmp(value->v.string, "0") || !strcmp(value->v.string, "false") ||
        !strcmp(value->v.string, "no") || !strcmp(value->v.string, "off")) {
        *enabled = false;
        return true;
    }
    return fail(e, 409, "unsupported_mac_access",
                "A firewall MAC rule has an unsupported enabled value.");
}

static bool firewall_mac_access_options_safe(struct uci_section *section,
                                             struct api_error *e)
{
    static const char *const allowed[] = {
        "name", "r3g_managed", "r3g_kind", "src", "dest", "src_mac",
        "proto", "target", "enabled", NULL
    };
    struct uci_element *el;
    uci_foreach_element(&section->options, el) {
        struct uci_option *value = uci_to_option(el);
        size_t i;
        for (i = 0; allowed[i] && strcmp(allowed[i], el->name); i++) {}
        if (!allowed[i] ||
            (strcmp(el->name, "src_mac") && value->type != UCI_TYPE_STRING) ||
            (!strcmp(el->name, "src_mac") && value->type != UCI_TYPE_LIST))
            return fail(e, 409, "unsupported_mac_access",
                        "A managed MAC firewall rule has an unsupported option or UCI type.");
    }
    return true;
}

static bool firewall_mac_access_get(struct uci_context *ctx, struct uci_package *p,
                                    json_object *array, struct api_error *e)
{
    struct uci_element *el;
    size_t count = 0;
    uci_foreach_element(&p->sections, el) {
        struct uci_section *section = uci_to_section(el);
        struct uci_option *mac_option;
        struct uci_element *mac_element;
        const char *id, *path, *target;
        size_t mac_count = 0;
        bool enabled;
        json_object *item;
        if (strcmp(option(ctx, section, "r3g_managed", ""), "1") ||
            strcmp(option(ctx, section, "r3g_kind", ""), "mac-access")) continue;
        if (strcmp(section->type, "rule") ||
            !v_identifier(section->e.name) || strncmp(section->e.name, "r3g_mac_", 8) ||
            !firewall_mac_access_options_safe(section, e) ||
            !firewall_mac_enabled(ctx, section, &enabled, e))
            return fail(e, 409, "unsupported_mac_access",
                        "A managed MAC firewall rule is malformed and cannot be represented safely.");
        id = section->e.name;
        if (strcmp(option(ctx, section, "name", ""), id) ||
            strcmp(option(ctx, section, "src", ""), "lan"))
            return fail(e, 409, "unsupported_mac_access",
                        "A managed MAC rule is outside the supported LAN firewall scope.");
        if (!strcmp(option(ctx, section, "dest", ""), "wan")) path = "forward";
        else if (!*option(ctx, section, "dest", "")) path = "input";
        else
            return fail(e, 409, "unsupported_mac_access",
                        "A managed MAC rule has an unsupported destination scope.");
        target = option(ctx, section, "target", "");
        if (strcmp(option(ctx, section, "proto", ""), "all") ||
            (strcmp(target, "DROP") && strcmp(target, "drop")))
            return fail(e, 409, "unsupported_mac_access",
                        "A managed MAC rule must be an all-protocol routed-IP drop rule.");
        mac_option = uci_lookup_option(ctx, section, "src_mac");
        if (!mac_option || mac_option->type != UCI_TYPE_LIST)
            return fail(e, 409, "unsupported_mac_access",
                        "A managed MAC rule must contain exactly one native source-MAC list entry.");
        uci_foreach_element(&mac_option->v.list, mac_element) {
            mac_count++;
            if (!v_mac(mac_element->name))
                return fail(e, 409, "unsupported_mac_access",
                            "A managed MAC rule contains an invalid source-MAC address.");
            id = mac_element->name;
        }
        if (mac_count != 1)
            return fail(e, 409, "unsupported_mac_access",
                        "A managed MAC rule must contain exactly one source-MAC address.");
        if (++count > MAX_FIREWALL_MAC_ACCESS)
            return fail(e, 409, "too_many_mac_access", "At most 32 routed-IP MAC deny rules are supported.");
        item = json_object_new_object();
        add_string(item, "id", section->e.name);
        add_string(item, "mac", id);
        add_string(item, "path", path);
        add_bool(item, "enabled", enabled);
        json_object_array_add(array, item);
    }
    return true;
}

static bool firewall_zone_network_add(const char *name, size_t length, bool lan_zone,
                                      bool *lan_network, bool *wan_network)
{
    if (lan_zone && length == 3 && !strncmp(name, "lan", length)) {
        *lan_network = true;
        return true;
    }
    if (lan_zone && length == 8 && !strncmp(name, "r3g_lan2", length))
        return true;
    if (!lan_zone && length == 3 && !strncmp(name, "wan", length)) {
        *wan_network = true;
        return true;
    }
    if (!lan_zone && length == 4 && !strncmp(name, "wan2", length)) return true;
    if (!lan_zone && length == 6 && !strncmp(name, "wan2v6", length)) return true;
    if (!lan_zone && length == 4 && !strncmp(name, "wan6", length)) {
        *wan_network = true;
        return true;
    }
    return false;
}

static bool firewall_zone_networks_safe(struct uci_context *ctx, struct uci_section *zone,
                                        bool lan_zone, bool *lan_network, bool *wan_network,
                                        struct api_error *e)
{
    struct uci_option *networks = uci_lookup_option(ctx, zone, "network");
    struct uci_element *el;
    size_t count = 0;
    if (uci_lookup_option(ctx, zone, "device") || !networks ||
        (networks->type != UCI_TYPE_STRING && networks->type != UCI_TYPE_LIST))
        return fail(e, 409, "unsupported_mac_access",
                    "A firewall zone has a missing or ambiguous network/device binding.");
    if (networks->type == UCI_TYPE_LIST) {
        uci_foreach_element(&networks->v.list, el) {
            count++;
            if (!firewall_zone_network_add(el->name, strlen(el->name), lan_zone,
                                           lan_network, wan_network))
                return fail(e, 409, "unsupported_mac_access",
                            "A firewall zone contains a network outside the supported LAN/WAN scope.");
        }
    } else {
        const char *raw = networks->v.string;
        while (*raw) {
            const char *start;
            size_t length;
            while (isspace((unsigned char)*raw)) raw++;
            if (!*raw) break;
            start = raw;
            while (*raw && !isspace((unsigned char)*raw)) raw++;
            length = (size_t)(raw - start);
            count++;
            if (!firewall_zone_network_add(start, length, lan_zone,
                                           lan_network, wan_network))
                return fail(e, 409, "unsupported_mac_access",
                            "A firewall zone contains a network outside the supported LAN/WAN scope.");
        }
    }
    if (!count || (lan_zone && !*lan_network) || (!lan_zone && !*wan_network))
        return fail(e, 409, "unsupported_mac_access",
                    "A firewall zone does not have the required supported LAN/WAN network binding.");
    return true;
}

static bool firewall_mac_zone_options_safe(struct uci_context *ctx,
                                           struct uci_section *zone,
                                           struct api_error *e)
{
    static const char *const unsupported[] = {
        "device", "subnet", "extra", "extra_src", "extra_dest", NULL
    };
    struct uci_option *family = uci_lookup_option(ctx, zone, "family");
    for (size_t i = 0; unsupported[i]; i++) {
        if (uci_lookup_option(ctx, zone, unsupported[i]))
            return fail(e, 409, "unsupported_mac_access",
                        "A firewall zone has a device, subnet or extra selector outside the supported scope.");
    }
    if (family && (family->type != UCI_TYPE_STRING ||
                   strcmp(family->v.string, "any")))
        return fail(e, 409, "unsupported_mac_access",
                    "A firewall zone family restriction cannot guarantee both IPv4 and IPv6 scope.");
    return true;
}

static bool firewall_mac_zone_safe(struct uci_context *ctx, struct uci_package *p,
                                   bool need_wan, struct api_error *e)
{
    struct uci_element *el;
    size_t lan_count = 0, wan_count = 0, named_wan_count = 0;
    uci_foreach_element(&p->sections, el) {
        struct uci_section *zone = uci_to_section(el);
        const char *name;
        bool lan_network = false, wan_network = false;
        bool enabled;
        if (!strcmp(zone->type, "include")) {
            if (!firewall_mac_enabled(ctx, zone, &enabled, e)) return false;
            if (enabled)
                return fail(e, 409, "unsupported_mac_access",
                            "An active firewall include may add rules outside the checked UCI rule inventory.");
            continue;
        }
        if (strcmp(zone->type, "zone")) continue;
        if (!firewall_mac_enabled(ctx, zone, &enabled, e)) return false;
        if (!enabled) continue;
        name = option(ctx, zone, "name", "");
        if (strcmp(name, "lan") && strcmp(name, "wan"))
            return fail(e, 409, "unsupported_mac_access",
                        "An additional or unrecognized firewall zone may overlap the supported LAN path.");
        if (!firewall_mac_zone_options_safe(ctx, zone, e) ||
            !firewall_zone_networks_safe(ctx, zone, !strcmp(name, "lan"),
                                         &lan_network, &wan_network, e))
            return false;
        if (!strcmp(name, "lan")) {
            if (!lan_network)
                return fail(e, 409, "unsupported_mac_access",
                            "The LAN firewall zone is not bound to the verified LAN network.");
            lan_count++;
        } else {
            if (!wan_network)
                return fail(e, 409, "unsupported_mac_access",
                            "The WAN firewall zone is not bound to a WAN network.");
            wan_count++;
            named_wan_count++;
        }
    }
    if (lan_count != 1 || wan_count > 1 ||
        (need_wan && (wan_count != 1 || named_wan_count != 1)))
        return fail(e, 409, "unsupported_mac_access",
                    "MAC denies require one unambiguous fw4 LAN zone and, for forwarded scope, a unique WAN-network zone named wan.");
    return true;
}

static bool firewall_mac_access_conflicts(struct uci_context *ctx, struct uci_package *p,
                                          const struct firewall_mac_access_value *rows,
                                          size_t count, struct api_error *e)
{
    struct uci_element *el;
    for (size_t i = 0; i < count; i++) {
        for (size_t j = 0; j < i; j++) {
            if (!strcasecmp(rows[i].mac, rows[j].mac) &&
                !strcmp(rows[i].path, rows[j].path))
                return invalid(e, "A MAC may have at most one deny row per routed firewall path.");
        }
    }
    uci_foreach_element(&p->sections, el) {
        struct uci_section *section = uci_to_section(el);
        struct uci_option *mac_option;
        struct uci_option *target_option, *source_option, *destination_option;
        struct uci_element *mac_element;
        bool enabled;
        const char *source, *destination;
        if (strcmp(section->type, "rule") ||
            (!strcmp(option(ctx, section, "r3g_managed", ""), "1") &&
             !strcmp(option(ctx, section, "r3g_kind", ""), "mac-access"))) continue;
        if (!firewall_mac_enabled(ctx, section, &enabled, e)) return false;
        if (!enabled) continue;
        target_option = uci_lookup_option(ctx, section, "target");
        if (target_option && target_option->type != UCI_TYPE_STRING)
            return fail(e, 409, "unsupported_mac_access",
                        "An external firewall rule has a malformed target type.");
        if (strcasecmp(option(ctx, section, "target", ""), "ACCEPT")) continue;
        source_option = uci_lookup_option(ctx, section, "src");
        destination_option = uci_lookup_option(ctx, section, "dest");
        if ((source_option && source_option->type != UCI_TYPE_STRING) ||
            (destination_option && destination_option->type != UCI_TYPE_STRING))
            return fail(e, 409, "unsupported_mac_access",
                        "An external firewall ACCEPT rule has a malformed zone scope.");
        source = option(ctx, section, "src", "");
        destination = option(ctx, section, "dest", "");
        for (size_t i = 0; i < count; i++) {
            bool scope_match = !*source || !strcmp(source, "*") || !strcmp(source, "lan");
            bool path_match = !strcmp(rows[i].path, "input")
                ? !*destination
                : (!strcmp(destination, "*") || !strcmp(destination, "wan"));
            bool mac_match = false;
            if (!rows[i].enabled || !scope_match || !path_match) continue;
            mac_option = uci_lookup_option(ctx, section, "src_mac");
            if (!mac_option) mac_match = true;
            else if (mac_option->type == UCI_TYPE_STRING) {
                const char *raw = mac_option->v.string;
                size_t parsed = 0;
                while (*raw) {
                    const char *start;
                    size_t length;
                    char mac[18];
                    while (isspace((unsigned char)*raw)) raw++;
                    if (!*raw) break;
                    start = raw;
                    while (*raw && !isspace((unsigned char)*raw)) raw++;
                    length = (size_t)(raw - start);
                    if (length != 17)
                        return fail(e, 409, "unsupported_mac_access",
                                    "An external firewall rule has an unsupported source-MAC representation.");
                    memcpy(mac, start, length);
                    mac[length] = 0;
                    parsed++;
                    if (!v_mac(mac))
                        return fail(e, 409, "unsupported_mac_access",
                                    "An external firewall rule has an invalid source-MAC address.");
                    if (!strcasecmp(mac, rows[i].mac)) mac_match = true;
                }
                if (!parsed) mac_match = true;
            } else if (mac_option->type == UCI_TYPE_LIST) {
                size_t parsed = 0;
                uci_foreach_element(&mac_option->v.list, mac_element) {
                    parsed++;
                    if (!v_mac(mac_element->name))
                        return fail(e, 409, "unsupported_mac_access",
                                    "An external firewall rule has an invalid source-MAC address.");
                    if (!strcasecmp(mac_element->name, rows[i].mac)) mac_match = true;
                }
                if (!parsed) mac_match = true;
            } else {
                return fail(e, 409, "unsupported_mac_access",
                            "An external firewall rule has a malformed source-MAC type.");
            }
            if (mac_match)
                return fail(e, 409, "mac_access_conflict",
                            "An external fw4 ACCEPT rule can override a requested MAC deny on this IP path.");
        }
    }
    return true;
}

static json_object *get_firewall(struct uci_context *ctx, struct api_error *e)
{
    const char *const argv[] = { "/etc/init.d/firewall", "enabled", NULL };
    struct uci_package *p = load_package(ctx, "firewall", e);
    struct uci_section *defaults;
    struct uci_element *el;
    json_object *root, *zones, *mac_access, *mac_capability, *connection_capability;
    char input[80] = "", forward[80] = "";
    size_t nz = 0;
    int rc;
    if (!p) return NULL;
    defaults = first_section(p, "defaults");
    if (!defaults) {
        fail(e, 409, "unsupported_firewall", "An existing firewall defaults section is required.");
        return NULL;
    }
    rc = run_command(argv, NULL, 0, 3);
    if (rc != 0 && rc != 1) {
        fail(e, 500, "firewall_status_failed", "Cannot determine firewall service state.");
        return NULL;
    }
    root = json_object_new_object();
    add_bool(root, "enabled", rc == 0);
    add_bool(root, "flow_offloading", option_bool(ctx, defaults, "flow_offloading", false));
    add_bool(root, "flow_offloading_hw", option_bool(ctx, defaults, "flow_offloading_hw", false));
    add_bool(root, "multiwan", *wan2_port(ctx, load_optional_package(ctx, "network")) != 0);
    zones = json_object_new_array();
    json_object_object_add(root, "wan_zones", zones);
    uci_foreach_element(&p->sections, el) {
        struct uci_section *zone = uci_to_section(el);
        const char *in, *fwd;
        json_object *z;
        if (strcmp(zone->type, "zone") ||
            (strcmp(option(ctx, zone, "name", ""), "wan") && !wan_networks(ctx, zone))) continue;
        if (++nz > 32) {
            json_object_put(root);
            fail(e, 409, "unsupported_firewall", "Too many WAN firewall zones.");
            return NULL;
        }
        in = firewall_policy(ctx, zone, defaults, "input");
        fwd = firewall_policy(ctx, zone, defaults, "forward");
        collect_policy(input, sizeof(input), in);
        collect_policy(forward, sizeof(forward), fwd);
        z = json_object_new_object();
        add_string(z, "id", zone->e.name);
        add_string(z, "name", option(ctx, zone, "name", ""));
        add_string(z, "input", in);
        add_string(z, "forward", fwd);
        json_object_array_add(zones, z);
    }
    /* Actual effective policies, not security guarantees or editable fields. */
    add_string(root, "wan_input", *input ? input : "UNKNOWN");
    add_string(root, "wan_forward", *forward ? forward : "UNKNOWN");
    mac_access = json_object_new_array();
    if (!firewall_mac_access_get(ctx, p, mac_access, e)) {
        json_object_put(mac_access);
        json_object_put(root);
        return NULL;
    }
    mac_capability = json_object_new_object();
    {
        struct api_error input_error = {0}, forward_error = {0};
        bool input_available = firewall_mac_zone_safe(ctx, p, false, &input_error);
        bool forward_available = firewall_mac_zone_safe(ctx, p, true, &forward_error);
        for (size_t i = 0; i < json_object_array_length(mac_access); i++) {
            json_object *item = json_object_array_get_idx(mac_access, i);
            struct firewall_mac_access_value row = {
                .id = jstr(item, "id"),
                .mac = jstr(item, "mac"),
                .path = jstr(item, "path"),
                .enabled = jbool(item, "enabled", false),
                .section = NULL
            };
            bool input_path = !strcmp(row.path, "input");
            bool *path_available = input_path ? &input_available : &forward_available;
            struct api_error *path_error = input_path ? &input_error : &forward_error;
            if (row.enabled && *path_available &&
                !firewall_mac_access_conflicts(ctx, p, &row, 1, path_error))
                *path_available = false;
        }
        bool available = input_available || forward_available;
        add_bool(mac_capability, "available", available);
        add_bool(mac_capability, "input_available", input_available);
        add_bool(mac_capability, "forward_available", forward_available);
        add_string(mac_capability, "reason", available ? "" :
                   "Neither supported routed-IP path has a verifiable zone configuration without known rule conflicts.");
        add_string(mac_capability, "input_reason", input_available ? "" :
                   (input_error.message[0] ? input_error.message :
                    "An unambiguous fw4 LAN zone is required."));
        add_string(mac_capability, "forward_reason", forward_available ? "" :
                   (forward_error.message[0] ? forward_error.message :
                    "A unique WAN-network zone named wan is required."));
        add_string(mac_capability, "scope", "Each row selects only the router-routed IPv4/IPv6 input path or LAN-to-WAN forward path.");
        add_string(mac_capability, "limitation",
                   "Enabled describes saved configuration, not verified enforcement. Runtime ubus-generated rules and nftables.d custom rules are not inspected. This is not AP, ARP, same-VLAN, same-L2/bridge or hardware-switched isolation, and MAC addresses can be spoofed. Established conntrack or flow-offloaded traffic may bypass a later deny; this API does not promise full device isolation.");
    }
    json_object_object_add(root, "mac_access", mac_access);
    json_object_object_add(root, "mac_access_capability", mac_capability);
    connection_capability = json_object_new_object();
    add_bool(connection_capability, "available", false);
    add_bool(connection_capability, "writable", false);
    add_int(connection_capability, "max_entries", 0);
    add_string(connection_capability, "reason",
               "Use the separate connection.limits action for availability, settings and changes.");
    add_string(connection_capability, "scope",
               "New tracked LAN-to-WAN connections per source IPv4 address or visible Ethernet source MAC.");
    add_string(connection_capability, "limitation",
               "The firewall action does not manage connection limits. Established flows and same-L2 traffic are outside their scope.");
    json_object_object_add(root, "connection_limits", json_object_new_array());
    json_object_object_add(root, "connection_limits_capability", connection_capability);
    return root;
}

static bool firewall_mac_access_prepare(struct uci_context *ctx, struct uci_package *p,
                                        json_object *array, struct api_error *e)
{
    static const char *const keys[] = { "id", "mac", "path", "enabled", NULL };
    struct firewall_mac_access_value rows[MAX_FIREWALL_MAC_ACCESS];
    json_object *current = json_object_new_array();
    struct uci_element *el, *tmp;
    size_t count;
    bool need_wan = false;
    if (!array || !json_object_is_type(array, json_type_array) ||
        (count = json_object_array_length(array)) > MAX_FIREWALL_MAC_ACCESS) {
        json_object_put(current);
        return invalid(e, "At most 32 routed-IP MAC deny rules are supported.");
    }
    if (!firewall_mac_access_get(ctx, p, current, e)) {
        json_object_put(current);
        return false;
    }
    json_object_put(current);
    for (size_t i = 0; i < count; i++) {
        json_object *item = json_object_array_get_idx(array, i);
        const char *id, *mac, *path;
        bool enabled;
        if (!object_keys(item, keys, e) ||
            !string_field(item, "id", "", &id, e) ||
            !string_field(item, "mac", "", &mac, e) ||
            !string_field(item, "path", "", &path, e) ||
            !bool_field(item, "enabled", true, &enabled, e)) return false;
        if (!v_identifier(id) || strncmp(id, "r3g_mac_", 8) || !v_mac(mac) ||
            (strcmp(path, "input") && strcmp(path, "forward")))
            return invalid(e, "MAC firewall denies require a stable r3g_mac_ ID, a unicast MAC, and input or forward path.");
        if (!strcmp(path, "forward")) need_wan = true;
        for (size_t j = 0; j < i; j++)
            if (!strcmp(rows[j].id, id) ||
                (!strcasecmp(rows[j].mac, mac) && !strcmp(rows[j].path, path)))
                return invalid(e, "MAC firewall deny IDs and MAC/path pairs must be unique.");
        rows[i].id = id;
        rows[i].mac = mac;
        rows[i].path = path;
        rows[i].enabled = enabled;
        rows[i].section = named_section(ctx, p, id, "rule");
        if (uci_lookup_section(ctx, p, id) &&
            (!rows[i].section ||
             strcmp(option(ctx, rows[i].section, "r3g_managed", ""), "1") ||
             strcmp(option(ctx, rows[i].section, "r3g_kind", ""), "mac-access")))
            return fail(e, 409, "mac_access_conflict",
                        "A non-managed firewall section already uses a MAC deny ID.");
        if (rows[i].section &&
            !firewall_mac_access_options_safe(rows[i].section, e))
            return false;
    }
    if (count && (!firewall_mac_zone_safe(ctx, p, need_wan, e) ||
                  !firewall_mac_access_conflicts(ctx, p, rows, count, e)))
        return false;
    uci_foreach_element_safe(&p->sections, tmp, el) {
        struct uci_section *section = uci_to_section(el);
        bool keep = false;
        if (strcmp(option(ctx, section, "r3g_managed", ""), "1") ||
            strcmp(option(ctx, section, "r3g_kind", ""), "mac-access")) continue;
        for (size_t i = 0; i < count; i++)
            if (rows[i].section == section || !strcmp(rows[i].id, section->e.name))
                keep = true;
        if (!keep && !delete_section(ctx, section, e)) return false;
    }
    for (size_t i = 0; i < count; i++) {
        struct uci_section *section = rows[i].section;
        if (!section) {
            struct uci_ptr rename;
            if (uci_add_section(ctx, p, "rule", &section) != UCI_OK)
                return fail(e, 500, "uci_set_failed", "Cannot create a routed-IP MAC deny rule.");
            rename = option_ptr(ctx, section, NULL, NULL);
            rename.value = rows[i].id;
            if (uci_rename(ctx, &rename) != UCI_OK)
                return fail(e, 500, "uci_set_failed", "Cannot assign a stable MAC deny rule ID.");
            rows[i].section = section;
        }
        if (!set_option(ctx, section, "name", rows[i].id, e) ||
            !set_option(ctx, section, "r3g_managed", "1", e) ||
            !set_option(ctx, section, "r3g_kind", "mac-access", e) ||
            !set_option(ctx, section, "src", "lan", e) ||
            (!strcmp(rows[i].path, "forward")
                ? !set_option(ctx, section, "dest", "wan", e)
                : !delete_option(ctx, section, "dest", e)) ||
            !set_option(ctx, section, "proto", "all", e) ||
            !set_option(ctx, section, "target", "DROP", e) ||
            !set_option(ctx, section, "enabled", rows[i].enabled ? "1" : "0", e) ||
            !delete_option(ctx, section, "src_mac", e) ||
            !add_list(ctx, section, "src_mac", rows[i].mac, e))
            return false;
    }
    return true;
}

static bool nat_string_option(struct uci_context *ctx, struct uci_section *section,
                              const char *key, const char **value)
{
    struct uci_option *option_value;
    if (!section || !(option_value = uci_lookup_option(ctx, section, key)) ||
        option_value->type != UCI_TYPE_STRING) return false;
    *value = option_value->v.string;
    return true;
}

static bool nat_optional_string(struct uci_context *ctx, struct uci_section *section,
                                const char *key, const char *fallback,
                                const char **value)
{
    struct uci_option *option_value = uci_lookup_option(ctx, section, key);
    if (!option_value) {
        *value = fallback;
        return true;
    }
    if (option_value->type != UCI_TYPE_STRING) return false;
    *value = option_value->v.string;
    return true;
}

static bool nat_bool_option(struct uci_context *ctx, struct uci_section *section,
                            const char *key, bool fallback, bool *value)
{
    struct uci_option *option_value = uci_lookup_option(ctx, section, key);
    const char *raw;
    if (!option_value) {
        *value = fallback;
        return true;
    }
    if (option_value->type != UCI_TYPE_STRING) return false;
    raw = option_value->v.string;
    if (!strcmp(raw, "1") || !strcmp(raw, "true") ||
        !strcmp(raw, "yes") || !strcmp(raw, "on")) {
        *value = true;
        return true;
    }
    if (!strcmp(raw, "0") || !strcmp(raw, "false") ||
        !strcmp(raw, "no") || !strcmp(raw, "off")) {
        *value = false;
        return true;
    }
    return false;
}

static bool nat_port_range(const char *value, uint64_t *low, uint64_t *high)
{
    const char *dash;
    char first[6], second[6];
    size_t first_length;
    uint64_t local_low, local_high;
    if (!low) low = &local_low;
    if (!high) high = &local_high;
    if (!value || !*value || strlen(value) > 11 ||
        ((dash = strchr(value, '-')) && strchr(dash + 1, '-'))) return false;
    if (!dash) {
        if (!decimal(value, 65535, low) || !*low) return false;
        *high = *low;
        return true;
    }
    first_length = (size_t)(dash - value);
    if (!first_length || first_length >= sizeof(first) ||
        strlen(dash + 1) == 0 || strlen(dash + 1) >= sizeof(second)) return false;
    memcpy(first, value, first_length);
    first[first_length] = 0;
    memcpy(second, dash + 1, strlen(dash + 1) + 1);
    if (!decimal(first, 65535, low) || !decimal(second, 65535, high) ||
        !*low || !*high || *low > *high) return false;
    return true;
}

static bool nat_protocol_token(const char *value, size_t length,
                               bool *tcp, bool *udp)
{
    if (length == 3 && !strncmp(value, "tcp", length)) {
        if (*tcp) return false;
        *tcp = true;
        return true;
    }
    if (length == 3 && !strncmp(value, "udp", length)) {
        if (*udp) return false;
        *udp = true;
        return true;
    }
    if (length == 6 && !strncmp(value, "tcpudp", length)) {
        if (*tcp || *udp) return false;
        *tcp = true;
        *udp = true;
        return true;
    }
    return false;
}

static bool nat_protocol_option(struct uci_context *ctx, struct uci_section *section,
                                char output[8])
{
    struct uci_option *option_value = uci_lookup_option(ctx, section, "proto");
    struct uci_element *element;
    bool tcp = false, udp = false;
    if (!option_value) return false;
    if (option_value->type == UCI_TYPE_STRING) {
        const char *raw = option_value->v.string;
        while (*raw) {
            const char *start;
            size_t length;
            while (isspace((unsigned char)*raw)) raw++;
            if (!*raw) break;
            start = raw;
            while (*raw && !isspace((unsigned char)*raw)) raw++;
            length = (size_t)(raw - start);
            if (!nat_protocol_token(start, length, &tcp, &udp)) return false;
        }
    } else {
        uci_foreach_element(&option_value->v.list, element)
            if (!nat_protocol_token(element->name, strlen(element->name), &tcp, &udp))
                return false;
    }
    if (!tcp && !udp) return false;
    snprintf(output, 8, "%s", tcp && udp ? "tcpudp" : tcp ? "tcp" : "udp");
    return true;
}

static bool nat_set_protocol(struct uci_context *ctx, struct uci_section *section,
                             const char *protocol, struct api_error *e)
{
    if (!delete_option(ctx, section, "proto", e)) return false;
    if (!strcmp(protocol, "tcp") || !strcmp(protocol, "tcpudp"))
        if (!add_list(ctx, section, "proto", "tcp", e)) return false;
    if (!strcmp(protocol, "udp") || !strcmp(protocol, "tcpudp"))
        if (!add_list(ctx, section, "proto", "udp", e)) return false;
    return true;
}

static bool nat_subnets_overlap(const char *first_ip, const char *first_mask,
                                const char *second_ip, const char *second_mask)
{
    uint32_t first = ipv4_number(first_ip), first_netmask = ipv4_number(first_mask);
    uint32_t second = ipv4_number(second_ip), second_netmask = ipv4_number(second_mask);
    return ((first & second_netmask) == (second & second_netmask)) ||
           ((first & first_netmask) == (second & first_netmask));
}

static bool nat_zone_present(struct uci_context *ctx, struct uci_package *firewall,
                             const char *wanted, struct api_error *e)
{
    struct uci_element *element;
    size_t count = 0;
    uci_foreach_element(&firewall->sections, element) {
        struct uci_section *zone = uci_to_section(element);
        if (strcmp(zone->type, "zone") ||
            strcmp(option(ctx, zone, "name", ""), wanted)) continue;
        if ((!strcmp(wanted, "wan") && !list_has(ctx, zone, "network", "wan")) ||
            (!strcmp(wanted, "lan") && !list_has(ctx, zone, "network", "lan")))
            continue;
        count++;
    }
    if (count == 1) return true;
    return fail(e, 409, "unsupported_nat",
                !strcmp(wanted, "wan") ? "An unambiguous WAN firewall zone is required." :
                "An unambiguous LAN firewall zone is required.");
}

static bool nat_runtime_wan_safe(const char *lan_ip, const char *lan_mask,
                                  bool second, bool allow_down, struct api_error *e)
{
    json_object *status = ubus_call(second ? "network.interface.wan2" : "network.interface.wan", "status"), *addresses, *up;
    bool valid = false, overlap = false;
    uint32_t lan = ipv4_number(lan_ip), mask = ipv4_number(lan_mask);
    if (!status || !json_object_is_type(status, json_type_object) ||
        !json_object_object_get_ex(status, "up", &up) ||
        !json_object_is_type(up, json_type_boolean)) goto done;
    /* An explicitly down interface has no usable ingress. Keep the remaining
     * line and removal of inactive mappings manageable. Missing ubus evidence
     * is never treated as a down link. */
    if (!json_object_get_boolean(up)) { valid = allow_down; goto done; }
    if (!json_object_object_get_ex(status, "ipv4-address", &addresses) ||
        !json_object_is_type(addresses, json_type_array) ||
        json_object_array_length(addresses) < 1 ||
        json_object_array_length(addresses) > 8) goto done;
    valid = true;
    for (size_t i = 0; i < json_object_array_length(addresses); i++) {
        json_object *item = json_object_array_get_idx(addresses, i), *address, *prefix;
        int64_t bits;
        uint32_t wan, wan_mask;
        if (!item || !json_object_is_type(item, json_type_object) ||
            !json_object_object_get_ex(item, "address", &address) ||
            !json_object_is_type(address, json_type_string) ||
            !ipv4_unicast(json_object_get_string(address)) ||
            !json_object_object_get_ex(item, "mask", &prefix) ||
            !json_object_is_type(prefix, json_type_int) ||
            (bits = json_object_get_int64(prefix)) < 0 || bits > 32) {
            valid = false;
            break;
        }
        wan = ipv4_number(json_object_get_string(address));
        wan_mask = bits ? UINT32_MAX << (32 - (unsigned)bits) : 0;
        if ((lan & wan_mask) == (wan & wan_mask) || (lan & mask) == (wan & mask))
            overlap = true;
    }
done:
    if (status) json_object_put(status);
    if (!valid)
        return fail(e, 409, "nat_wan_unverified",
                    "The active WAN IPv4 subnet cannot be verified; NAT changes are unavailable.");
    if (overlap)
        return invalid(e, "The active WAN and LAN IPv4 subnets must not overlap.");
    return true;
}

static bool nat_validate_base(struct uci_context *ctx, struct uci_package *firewall,
                              const char **lan_ip, const char **lan_mask,
                              struct api_error *e)
{
    struct uci_package *network;
    struct uci_section *wan;
    json_object *vlan, *ports;
    const char *wan_ip, *wan_mask, *wan_proto;
    bool lan_enabled = false;
    const char *const enabled[] = { "/etc/init.d/firewall", "enabled", NULL };
    if (!first_section(firewall, "defaults"))
        return fail(e, 409, "unsupported_nat", "An existing firewall defaults section is required.");
    if (run_command(enabled, NULL, 0, 3) != 0)
        return fail(e, 409, "nat_firewall_disabled",
                    "NAT requires an enabled firewall service whose state can be verified.");
    if (!(network = load_package(ctx, "network", e)) ||
        !lan_address(ctx, network, lan_ip, lan_mask, e)) return false;
    const char *uplink = wan2_port(ctx, network);
    const char *management = !strcmp(uplink, "lan1") ? "lan2" : "lan1";
    vlan = get_vlan(ctx, e);
    if (!vlan) return false;
    if (!json_object_object_get_ex(vlan, "ports", &ports) ||
        !ports || !json_object_is_type(ports, json_type_array)) {
        json_object_put(vlan);
        return fail(e, 409, "unsupported_nat", "The existing R3G v1 LAN VLAN cannot be verified.");
    }
    for (size_t i = 0; i < json_object_array_length(ports); i++) {
        json_object *port = json_object_array_get_idx(ports, i);
        const char *id = jstr(port, "id");
        if (id && !strcmp(id, management) && jbool(port, "enabled", false)) {
            lan_enabled = true;
            break;
        }
    }
    json_object_put(vlan);
    if (!lan_enabled)
        return fail(e, 409, "unsupported_nat", "The R3G v1 management LAN VLAN must be enabled.");
    if (!nat_zone_present(ctx, firewall, "wan", e) ||
        !nat_zone_present(ctx, firewall, "lan", e)) return false;
    wan = named_section(ctx, network, "wan", "interface");
    if (!wan || option_bool(ctx, wan, "disabled", false))
        return fail(e, 409, "unsupported_nat", "An existing WAN interface is required.");
    wan_proto = option(ctx, wan, "proto", "dhcp");
    wan_ip = option(ctx, wan, "ipaddr", "");
    wan_mask = option(ctx, wan, "netmask", "");
    if (!strcmp(wan_proto, "static")) {
        if (!v_lan_pair(wan_ip, wan_mask))
            return invalid(e, "The configured static WAN IPv4 address or netmask is invalid.");
        if (nat_subnets_overlap(*lan_ip, *lan_mask, wan_ip, wan_mask))
            return invalid(e, "The WAN and LAN IPv4 subnets must not overlap.");
    } else {
        if (strcmp(wan_proto, "dhcp") && strcmp(wan_proto, "pppoe"))
            return fail(e, 409, "unsupported_nat", "Only a verified DHCP, PPPoE or static IPv4 WAN is supported.");
        if (!nat_runtime_wan_safe(*lan_ip, *lan_mask, false, *uplink != 0, e)) return false;
    }
    if (*uplink) {
        struct uci_section *other = named_section(ctx, network, "wan2", "interface");
        if (!strcmp(option(ctx, other, "proto", ""), "static")) {
            const char *ip = option(ctx, other, "ipaddr", ""), *mask = option(ctx, other, "netmask", "");
            if (!v_lan_pair(ip, mask) || nat_subnets_overlap(*lan_ip, *lan_mask, ip, mask))
                return invalid(e, "Check WAN2 address and LAN subnet overlap.");
        } else if (!nat_runtime_wan_safe(*lan_ip, *lan_mask, true, true, e)) return false;
    }
    return true;
}

static bool nat_managed_rule(struct uci_context *ctx, struct uci_section *section)
{
    const char *kind;
    return section && !strcmp(section->type, "redirect") &&
           !strcmp(option(ctx, section, "r3g_managed", ""), "1") &&
           ((kind = option(ctx, section, "r3g_kind", "")) &&
             (!strcmp(kind, "nat") || !strcmp(kind, "nat-rule")));
}

static bool nat_managed_options_safe(struct uci_section *section,
                                     struct api_error *e)
{
    static const char *const allowed[] = {
        "name", "r3g_managed", "r3g_kind", "family", "target", "src",
        "src_dport", "dest", "dest_ip", "dest_port", "enabled",
        "reflection", "proto", "r3g_inlet", NULL
    };
    struct uci_element *el;
    uci_foreach_element(&section->options, el) {
        struct uci_option *value = uci_to_option(el);
        size_t i;
        for (i = 0; allowed[i] && strcmp(allowed[i], el->name); i++) {}
        if (!allowed[i] ||
            (!strcmp(el->name, "proto") ?
             (value->type != UCI_TYPE_STRING && value->type != UCI_TYPE_LIST) :
             value->type != UCI_TYPE_STRING))
            return fail(e, 409, "unsupported_nat",
                        "A managed firewall redirect contains an unsupported option or representation.");
    }
    return true;
}

static bool nat_managed_dmz(struct uci_context *ctx, struct uci_section *section)
{
    return section && !strcmp(section->type, "redirect") &&
           !strcmp(option(ctx, section, "r3g_managed", ""), "1") &&
           !strcmp(option(ctx, section, "r3g_kind", ""), "dmz");
}

static bool nat_inlet_valid(const char *inlet, bool wan2_enabled)
{
    return !strcmp(inlet, "wan") || (wan2_enabled && !strcmp(inlet, "wan2"));
}

static bool nat_add_rule_json(struct uci_context *ctx, struct uci_section *section,
                              const char *lan_ip, const char *lan_mask, bool wan2_enabled,
                              json_object *rules, struct api_error *e)
{
    const char *name, *src_zone, *src_port, *dest_zone, *dest_ip, *dest_port;
    const char *family, *target, *inlet;
    char protocol[8];
    bool enabled, reflection;
    json_object *rule = json_object_new_object();
    if (!nat_managed_options_safe(section, e) ||
        !v_identifier(section->e.name) ||
        !nat_string_option(ctx, section, "name", &name) ||
        !nat_string_option(ctx, section, "src", &src_zone) ||
        !nat_string_option(ctx, section, "src_dport", &src_port) ||
        !nat_string_option(ctx, section, "dest", &dest_zone) ||
        !nat_string_option(ctx, section, "dest_ip", &dest_ip) ||
        !nat_string_option(ctx, section, "dest_port", &dest_port) ||
        !nat_protocol_option(ctx, section, protocol) ||
        !nat_bool_option(ctx, section, "enabled", true, &enabled) ||
        !nat_bool_option(ctx, section, "reflection", false, &reflection)) {
        json_object_put(rule);
        return fail(e, 409, "unsupported_nat", "A managed NAT redirect contains an invalid option.");
    }
    if (!nat_optional_string(ctx, section, "family", "", &family) ||
        !nat_optional_string(ctx, section, "target", "DNAT", &target) ||
        !nat_optional_string(ctx, section, "r3g_inlet", "wan", &inlet) ||
        !nat_inlet_valid(inlet, wan2_enabled) ||
        !v_clean_string(name, 1, 80) || strcmp(src_zone, "wan") ||
        strcmp(dest_zone, "lan") || strcmp(target, "DNAT") ||
        (*family && strcmp(family, "ipv4")) ||
        !nat_port_range(src_port, NULL, NULL) ||
        !nat_port_range(dest_port, NULL, NULL) ||
        !host_ip_valid(dest_ip, lan_ip, lan_mask)) {
        json_object_put(rule);
        return fail(e, 409, "unsupported_nat", "A managed NAT redirect is outside the supported WAN-to-LAN IPv4 scope.");
    }
    add_string(rule, "id", section->e.name);
    add_string(rule, "name", name);
    add_bool(rule, "enabled", enabled);
    add_string(rule, "protocol", protocol);
    add_string(rule, "src_zone", src_zone);
    add_string(rule, "inlet", inlet);
    add_string(rule, "src_port", src_port);
    add_string(rule, "dest_zone", dest_zone);
    add_string(rule, "dest_ip", dest_ip);
    add_string(rule, "dest_port", dest_port);
    add_bool(rule, "reflection", reflection);
    json_object_array_add(rules, rule);
    return true;
}

struct nat_dmz_state {
    bool present;
    bool enabled;
    bool tcp;
    bool udp;
    char host[INET_ADDRSTRLEN];
};

static bool nat_all_ports(const char *value)
{
    uint64_t low, high;
    return nat_port_range(value, &low, &high) && low == 1 && high == 65535;
}

static bool nat_read_dmz(struct uci_context *ctx, struct uci_section *section,
                          const char *lan_ip, const char *lan_mask, bool wan2_enabled,
                          struct nat_dmz_state states[2], struct api_error *e)
{
    const char *src, *src_port, *dest, *dest_ip, *dest_port, *family, *target, *inlet;
    char protocol[8];
    bool enabled, reflection;
    if (!nat_managed_options_safe(section, e) ||
        !nat_string_option(ctx, section, "src", &src) ||
        !nat_string_option(ctx, section, "src_dport", &src_port) ||
        !nat_string_option(ctx, section, "dest", &dest) ||
        !nat_string_option(ctx, section, "dest_ip", &dest_ip) ||
        !nat_string_option(ctx, section, "dest_port", &dest_port) ||
        !nat_protocol_option(ctx, section, protocol) ||
        !nat_bool_option(ctx, section, "enabled", true, &enabled) ||
        !nat_bool_option(ctx, section, "reflection", false, &reflection)) return fail(
            e, 409, "unsupported_nat", "A managed DMZ redirect contains an invalid option.");
    if (!nat_optional_string(ctx, section, "family", "", &family) ||
        !nat_optional_string(ctx, section, "target", "DNAT", &target) ||
        !nat_optional_string(ctx, section, "r3g_inlet", "wan", &inlet) ||
        !nat_inlet_valid(inlet, wan2_enabled) || (!strcmp(inlet, "wan2") && reflection) ||
        strcmp(src, "wan") || strcmp(dest, "lan") || strcmp(target, "DNAT") ||
        (*family && strcmp(family, "ipv4")) || !nat_all_ports(src_port) ||
        !nat_all_ports(dest_port) || !host_ip_valid(dest_ip, lan_ip, lan_mask))
        return fail(e, 409, "unsupported_nat", "A managed DMZ redirect is outside the supported WAN-to-LAN IPv4 scope.");
    struct nat_dmz_state *state = &states[!strcmp(inlet, "wan2")];
    if (state->present && (state->enabled != enabled || strcmp(state->host, dest_ip)))
        return fail(e, 409, "unsupported_nat", "Managed DMZ redirects disagree about their host or enabled state.");
    if (!state->present) {
        state->present = true;
        state->enabled = enabled;
        snprintf(state->host, sizeof(state->host), "%s", dest_ip);
    }
    if (!strcmp(protocol, "tcp")) {
        if (state->tcp) return fail(e, 409, "unsupported_nat", "Duplicate managed DMZ TCP redirects are not supported.");
        state->tcp = true;
    } else if (!strcmp(protocol, "udp")) {
        if (state->udp) return fail(e, 409, "unsupported_nat", "Duplicate managed DMZ UDP redirects are not supported.");
        state->udp = true;
    } else {
        if (state->tcp || state->udp)
            return fail(e, 409, "unsupported_nat", "Duplicate managed DMZ protocol redirects are not supported.");
        state->tcp = true;
        state->udp = true;
    }
    return true;
}

static json_object *get_nat(struct uci_context *ctx, struct api_error *e)
{
    struct uci_package *firewall = load_package(ctx, "firewall", e);
    struct uci_package *network;
    bool wan2_enabled;
    const char *lan_ip, *lan_mask;
    struct uci_element *element;
    struct nat_dmz_state dmz[2] = {{0}};
    json_object *root, *rules, *upnp;
    size_t count = 0;
    if (!firewall || !nat_validate_base(ctx, firewall, &lan_ip, &lan_mask, e) ||
        !(network = load_package(ctx, "network", e))) return NULL;
    wan2_enabled = *wan2_port(ctx, network) != '\0';
    root = json_object_new_object();
    add_bool(root, "wan2_available", wan2_enabled);
    rules = json_object_new_array();
    uci_foreach_element(&firewall->sections, element) {
        struct uci_section *section = uci_to_section(element);
        if (nat_managed_rule(ctx, section)) {
            if (++count > MAX_NAT_RULES) {
                json_object_put(root);
                json_object_put(rules);
                fail(e, 409, "too_many_nat_rules", "At most 32 managed NAT rules are supported.");
                return NULL;
            }
            if (!nat_add_rule_json(ctx, section, lan_ip, lan_mask, wan2_enabled, rules, e)) {
                json_object_put(root);
                json_object_put(rules);
                return NULL;
            }
        } else if (nat_managed_dmz(ctx, section) &&
                   !nat_read_dmz(ctx, section, lan_ip, lan_mask, wan2_enabled, dmz, e)) {
            json_object_put(root);
            json_object_put(rules);
            return NULL;
        }
    }
    for (size_t i = 0; i < (wan2_enabled ? 2u : 1u); i++) {
        if (dmz[i].present && (!dmz[i].tcp || !dmz[i].udp)) {
            json_object_put(root);
            json_object_put(rules);
            fail(e, 409, "unsupported_nat", "Each managed DMZ requires both TCP and UDP redirects.");
            return NULL;
        }
        json_object *value = json_object_new_object();
        add_bool(value, "enabled", dmz[i].present && dmz[i].enabled);
        add_string(value, "host", dmz[i].present ? dmz[i].host : "");
        json_object_object_add(root, i ? "dmz_wan2" : "dmz", value);
    }
    upnp = get_upnp_capability();
    json_object_object_add(root, "rules", rules);
    json_object_object_add(root, "upnp", upnp);
    return root;
}

#define DDNS_UPDATE_SCRIPT "/usr/sbin/r3g-ddns-update"

struct ddns_provider_cap {
    const char *id;
    const char *label;
    const char *service;
    const char *script;
    const char *reason;
    bool ipv6;
};

static const struct ddns_provider_cap ddns_provider_caps[] = {
    { "cloudflare", "Cloudflare", "cloudflare.com-v4",
      "/usr/lib/ddns/update_cloudflare_com_v4.sh",
      "The pinned Cloudflare definition, extension, curl or CA bundle is unavailable.", true },
    { "3322", "3322", "3322.org", NULL,
      "The pinned 3322.org definition uses HTTP; a secure provider endpoint is not verified.", false },
    { "oray", "花生壳", "oray.com", NULL,
      "The pinned oray.com definition uses HTTP; a secure provider endpoint is not verified.", false },
    { "dnspod", "DNSPod", "dnspod.cn",
      "/usr/lib/ddns/update_dnspod_cn.sh",
      "The pinned classic DNSPod definition, extension, curl or CA bundle is unavailable.", true },
    { "aliyun", "阿里云", "", NULL,
      "No pinned ddns-scripts Aliyun provider/package is available.", false },
    { "custom", "自定义", "", NULL,
      "Custom HTTPS updates require the pinned ddns-scripts core, curl and CA bundle.", false }
};

static bool ddns_directory(const char *path)
{
    return safe_fixed_directory(path);
}

static bool ddns_script(const char *path)
{
    struct stat st;
    return path && regular_config(path) && lstat(path, &st) == 0 &&
           st.st_uid == geteuid() && !(st.st_mode & 0022) &&
           access(path, X_OK) == 0;
}

static bool ddns_base_available(void)
{
    char version[32];
    return ddns_directory("/etc/ddns") && ddns_directory("/usr/share/ddns/default") &&
           ddns_directory("/usr/lib/ddns") &&
           ddns_script("/etc/init.d/ddns") &&
           ddns_script("/usr/lib/ddns/dynamic_dns_updater.sh") &&
           regular_config("/usr/lib/ddns/dynamic_dns_functions.sh") &&
           read_text("/usr/share/ddns/version", version, sizeof(version)) &&
           (!strcmp(version, "2.8.2-58\n") || !strcmp(version, "2.8.2-58")) &&
           regular_config(DDNS_CONFIG_PATH);
}

static int ddns_provider_index(const char *id)
{
    for (size_t i = 0; i < sizeof(ddns_provider_caps) / sizeof(ddns_provider_caps[0]); i++)
        if (!strcmp(id, ddns_provider_caps[i].id)) return (int)i;
    return -1;
}

static int ddns_provider_for_service(const char *service)
{
    if (!strcmp(service, "cloudflare.com-v4"))
        return ddns_provider_index("cloudflare");
    if (!strcmp(service, "3322.org")) return ddns_provider_index("3322");
    if (!strcmp(service, "oray.com")) return ddns_provider_index("oray");
    if (!strcmp(service, "dnspod.cn"))
        return ddns_provider_index("dnspod");
    if (!*service) return ddns_provider_index("custom");
    return -1;
}

static bool ddns_provider_available(size_t index)
{
    const struct ddns_provider_cap *provider;
    const char *definition;
    json_object *json, *v4, *v6;
    bool valid;
    if (index >= sizeof(ddns_provider_caps) / sizeof(ddns_provider_caps[0]) ||
        !ddns_base_available()) return false;
    provider = &ddns_provider_caps[index];
    if (!strcmp(provider->id, "aliyun") || !strcmp(provider->id, "3322") ||
        !strcmp(provider->id, "oray") || !ddns_script("/usr/bin/curl") ||
        !ddns_script(DDNS_UPDATE_SCRIPT) ||
        !safe_fixed_directory("/etc/ssl/certs") ||
        !regular_config("/etc/ssl/certs/ca-certificates.crt")) return false;
    if (!strcmp(provider->id, "custom")) return true;
    definition = !strcmp(provider->id, "cloudflare")
        ? "/usr/share/ddns/default/cloudflare.com-v4.json"
        : "/usr/share/ddns/default/dnspod.cn.json";
    if (!ddns_script(provider->script) || !(json = load_json(definition))) return false;
    valid = !strcmp(jstr(json, "name"), provider->service) &&
            json_object_object_get_ex(json, "ipv4", &v4) &&
            json_object_is_type(v4, json_type_object) &&
            json_object_object_get_ex(json, "ipv6", &v6) &&
            json_object_is_type(v6, json_type_object) &&
            !strcmp(jstr(v4, "url"), strrchr(provider->script, '/') + 1) &&
            !strcmp(jstr(v6, "url"), strrchr(provider->script, '/') + 1);
    json_object_put(json);
    return valid;
}

static bool ddns_https_update_url(const char *value)
{
    static const char *const substitutions[] = {
        "[DOMAIN]", "[USERNAME]", "[PASSWORD]", "[IP]", "[PARAMENC]", "[PARAMOPT]", NULL
    };
    const char *path;
    if (!dns_https_endpoint(value) || !(path = strchr(value + 8, '/'))) return false;
    for (const unsigned char *p = (const unsigned char *)value; *p; p++) {
        if (*p <= 32 || *p >= 127 || strchr(";|&$'\"`<>\\{}!*()", *p)) return false;
        if (*p == '[') {
            bool matched = false;
            if ((const char *)p < path) return false; /* No templated hosts. */
            for (size_t i = 0; substitutions[i]; i++) {
                size_t n = strlen(substitutions[i]);
                if (!strncmp((const char *)p, substitutions[i], n)) {
                    p += n - 1;
                    matched = true;
                    break;
                }
            }
            if (!matched) return false;
        } else if (*p == ']') return false;
        else if (*p == '%') {
            if (!p[1] || !p[2] || !isxdigit(p[1]) || !isxdigit(p[2])) return false;
            p += 2;
        }
    }
    return true;
}

static bool ddns_unavailable_error(struct api_error *e, const char *message)
{
    return fail(e, 409, "ddns_unavailable", message);
}

static bool ddns_interface_valid(struct uci_context *ctx, struct uci_package *network,
                                 const char *value, bool use_ipv6)
{
    struct uci_section *iface;
    char device[64];
    if (use_ipv6 ? strcmp(value, "wan6") :
        strcmp(value, "wan") && (strcmp(value, "wan2") || !*wan2_port(ctx, network)))
        return false;
    iface = named_section(ctx, network, value, "interface");
    /* Preserve a disabled wan6 binding for reading and removing AAAA records.
     * Enabling a record still requires an active administrative interface. */
    return iface && (use_ipv6 || !option_bool(ctx, iface, "disabled", false)) &&
           device_name(ctx, network, iface, device, sizeof(device), 0);
}

static bool ddns_add_interfaces(struct uci_context *ctx, struct uci_package *network,
                                json_object *array)
{
    static const char *const allowed[] = { "wan", "wan2", "wan6", NULL };
    for (size_t i = 0; allowed[i]; i++)
        if (ddns_interface_valid(ctx, network, allowed[i], !strcmp(allowed[i], "wan6")))
            json_object_array_add(array, json_object_new_string(allowed[i]));
    return true;
}

static bool ddns_service_string(struct uci_context *ctx, struct uci_section *section,
                                const char *key, const char *fallback,
                                const char **value, size_t max, struct api_error *e)
{
    struct uci_option *entry = uci_lookup_option(ctx, section, key);
    const char *raw = option(ctx, section, key, fallback);
    if ((entry && entry->type != UCI_TYPE_STRING) || strlen(raw) > max ||
        (*raw && !v_clean_string(raw, 1, max)))
        return invalid(e, "A DDNS configuration string exceeds its bounded format.");
    *value = raw;
    return true;
}

static bool ddns_domain_host(const char *domain, bool zone_format,
                              char host[254])
{
    const char *at;
    char record[254];
    size_t domain_length, record_length;
    if (!domain || (domain_length = strlen(domain)) > 253) return false;
    if (!zone_format) {
        if (!strchr(domain, '.') || !dns_rule_domain(domain)) return false;
        memcpy(host, domain, domain_length + 1);
        return true;
    }
    at = strchr(domain, '@');
    if (!at || strchr(at + 1, '@') || !strchr(at + 1, '.') ||
        !dns_rule_domain(at + 1)) return false;
    if (at == domain) {
        /* Omit the leading '@' for the zone apex; include the terminator. */
        memcpy(host, at + 1, domain_length);
        return true;
    }
    record_length = (size_t)(at - domain);
    memcpy(record, domain, record_length);
    record[record_length] = '\0';
    if (!dns_rule_domain(record)) return false;
    memcpy(host, domain, domain_length + 1);
    host[record_length] = '.';
    return true;
}

static bool ddns_wan_vlan_supported(struct uci_context *ctx, struct api_error *e)
{
    json_object *vlan = get_vlan(ctx, e), *ports;
    bool enabled = false;
    if (!vlan) return false;
    if (json_object_object_get_ex(vlan, "ports", &ports) &&
        json_object_is_type(ports, json_type_array)) {
        for (size_t i = 0; i < json_object_array_length(ports); i++) {
            json_object *port = json_object_array_get_idx(ports, i);
            if (!strcmp(jstr(port, "id"), "wan") && jbool(port, "enabled", false))
                enabled = true;
        }
    }
    json_object_put(vlan);
    return enabled || ddns_unavailable_error(e, "DDNS requires a verified enabled R3G v1 WAN VLAN.");
}

static bool ddns_add_service_json(struct uci_context *ctx, struct uci_package *network,
                                  struct uci_section *section, json_object *services,
                                  struct api_error *e)
{
    const char *service, *domain, *interface, *network_name, *ip_source;
    const char *name, *lookup_host, *script, *binding;
    char host[254];
    int provider;
    bool use_ipv6, enabled;
    json_object *item;
    if (!v_identifier(section->e.name) ||
        !ddns_service_string(ctx, section, "service_name", "", &service, 64, e) ||
        !ddns_service_string(ctx, section, "domain", "", &domain, 253, e) ||
        !ddns_service_string(ctx, section, "interface", "", &interface, 63, e) ||
        !ddns_service_string(ctx, section, "ip_network", "", &network_name, 63, e) ||
        !ddns_service_string(ctx, section, "bind_network", "", &binding, 63, e) ||
        !ddns_service_string(ctx, section, "update_script", "", &script, 128, e) ||
        !ddns_service_string(ctx, section, "ip_source", "network", &ip_source, 16, e) ||
        !ddns_service_string(ctx, section, "lookup_host", "", &lookup_host, 253, e) ||
        !ddns_service_string(ctx, section, "r3g_name", section->e.name, &name, 64, e))
        return false;
    provider = ddns_provider_index(option(ctx, section, "r3g_provider", ""));
    if (provider < 0 && !*script) provider = ddns_provider_for_service(service);
    /* Legacy WAN/WAN6 records use the upstream service_name. A named service
     * overrides update_script in 2.8.2-58, so a bound record must omit it. */
    if (provider < 0 || !nat_bool_option(ctx, section, "use_ipv6", false, &use_ipv6) ||
        (*script ? strcmp(script, DDNS_UPDATE_SCRIPT) || *service || strcmp(interface, binding) ||
                   !*option(ctx, section, "r3g_generation", "") :
                   strcmp(service, ddns_provider_caps[provider].service) || !strcmp(interface, "wan2") ||
                   (*binding && strcmp(interface, binding))) ||
        !ddns_domain_host(domain, !strcmp(ddns_provider_caps[provider].id, "cloudflare") ||
                                  !strcmp(ddns_provider_caps[provider].id, "dnspod"), host) ||
        !ddns_interface_valid(ctx, network, interface, use_ipv6) ||
        strcmp(interface, network_name) ||
        (*lookup_host && !dns_rule_domain(lookup_host)) ||
        strcmp(ip_source, "network"))
        return fail(e, 409, "ddns_invalid_service",
                    "A DDNS service contains an invalid provider, domain, interface or address source.");
    if (!nat_bool_option(ctx, section, "enabled", false, &enabled))
        return fail(e, 409, "ddns_invalid_service",
                    "A DDNS service has an invalid address-family or enabled option.");
    item = json_object_new_object();
    if (!item) return fail(e, 500, "out_of_memory", "Cannot build DDNS status.");
    add_string(item, "id", section->e.name);
    add_string(item, "name", name);
    add_string(item, "provider", ddns_provider_caps[provider].id);
    add_string(item, "domain", domain);
    add_string(item, "ip_source", ip_source);
    add_string(item, "interface", interface);
    add_string(item, "ip_network", network_name);
    add_bool(item, "use_ipv6", use_ipv6);
    add_string(item, "record_type",
               use_ipv6 && !ddns_provider_caps[provider].ipv6 ? "unavailable" :
               use_ipv6 ? "AAAA" : "A");
    add_bool(item, "enabled", enabled);
    add_bool(item, "available", ddns_provider_available((size_t)provider));
    add_bool(item, "family_supported",
             !use_ipv6 || ddns_provider_caps[provider].ipv6);
    add_string(item, "lookup_host", lookup_host);
    /* No DDNS runtime evidence is read from credentials/logs or invented from
     * R3G UCI options.  A successful save is not a successful DNS update. */
    add_string(item, "mac", "");
    add_string(item, "last_result", "unknown");
    json_object_object_add(item, "last_update", json_object_new_null());
    add_bool(item, "credentials_set",
             *option(ctx, section, "username", "") ||
             *option(ctx, section, "password", ""));
    add_bool(item, "update_url_set", *option(ctx, section, "update_url", ""));
    add_bool(item, "username_set", *option(ctx, section, "username", ""));
    add_bool(item, "password_set", *option(ctx, section, "password", ""));
    add_bool(item, "token_id_set", !strcmp(ddns_provider_caps[provider].id, "dnspod") &&
             *option(ctx, section, "username", ""));
    add_bool(item, "token_key_set", !strcmp(ddns_provider_caps[provider].id, "dnspod") &&
             *option(ctx, section, "password", ""));
    add_bool(item, "token_set", !strcmp(ddns_provider_caps[provider].id, "cloudflare") &&
             !strcmp(option(ctx, section, "username", ""), "Bearer") &&
             *option(ctx, section, "password", ""));
    json_object_array_add(services, item);
    return true;
}

static json_object *ddns_capability_object(void)
{
    json_object *root = json_object_new_object(), *providers = json_object_new_array();
    bool base = ddns_base_available();
    for (size_t i = 0; i < sizeof(ddns_provider_caps) / sizeof(ddns_provider_caps[0]); i++) {
        const struct ddns_provider_cap *provider = &ddns_provider_caps[i];
        json_object *item = json_object_new_object();
        bool available = ddns_provider_available(i);
        add_string(item, "id", provider->id);
        add_string(item, "label", provider->label);
        add_string(item, "service", provider->service);
        add_bool(item, "available", available);
        add_bool(item, "ipv6", provider->ipv6);
        add_string(item, "reason", available ? "" :
                   !base ? "The pinned ddns-scripts base package is unavailable." :
                   provider->reason);
        json_object_array_add(providers, item);
    }
    add_bool(root, "available", base);
    add_int(root, "max_services", MAX_DDNS_SERVICES);
    add_string(root, "reason", base ? "" : "The pinned ddns-scripts 2.8.2-58 installation is unavailable.");
    json_object_object_add(root, "providers", providers);
    return root;
}

static json_object *get_ddns(struct uci_context *ctx, struct api_error *e)
{
    struct uci_package *ddns, *network;
    struct uci_element *el;
    json_object *root, *interfaces, *services;
    size_t count = 0;
    root = ddns_capability_object();
    interfaces = json_object_new_array();
    services = json_object_new_array();
    json_object_object_add(root, "interfaces", interfaces);
    json_object_object_add(root, "services", services);
    if (!jbool(root, "available", false)) return root;
    if (!(ddns = load_package(ctx, "ddns", e)) ||
        !(network = load_package(ctx, "network", e))) {
        json_object_put(root);
        return NULL;
    }
    if (!ddns_wan_vlan_supported(ctx, e) ||
        !ddns_add_interfaces(ctx, network, interfaces)) {
        json_object_put(root);
        return NULL;
    }
    uci_foreach_element(&ddns->sections, el) {
        struct uci_section *section = uci_to_section(el);
        if (strcmp(section->type, "service") ||
            strcmp(option(ctx, section, "r3g_managed", ""), "1")) continue;
        if (++count > MAX_DDNS_SERVICES) {
            json_object_put(root);
            fail(e, 409, "too_many_ddns_services", "At most eight DDNS services are supported.");
            return NULL;
        }
        if (!ddns_add_service_json(ctx, network, section, services, e)) {
            json_object_put(root);
            return NULL;
        }
    }
    return root;
}

static bool ddns_credential_valid(const char *value)
{
    if (!value || strlen(value) > 256) return false;
    /* The pinned extensions build eval command strings from raw credentials.
     * Do not pass quoting, whitespace, shell or form-data delimiters to them. */
    for (const unsigned char *p = (const unsigned char *)value; *p; p++)
        if (!((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') ||
              (*p >= '0' && *p <= '9') || strchr("-._~@:+/=", *p))) return false;
    return true;
}

static bool ddns_sections_safe(struct uci_context *ctx, struct uci_package *package,
                               struct api_error *e)
{
    static const char *const managed_keys[] = {
        "r3g_managed", "r3g_name", "r3g_provider", "service_name", "lookup_host",
        "domain", "username", "password", "interface", "ip_source", "ip_network",
        "use_ipv6", "enabled", "update_url", "use_https", "cacert", "use_logfile",
        "use_syslog", "bind_network", "r3g_generation", "update_script", NULL
    };
    static const char *const global_keys[] = {
        "ddns_dateformat", "ddns_rundir", "ddns_logdir", "ddns_loglines",
        "upd_privateip", "use_curl", NULL
    };
    struct uci_element *el, *entry;
    size_t globals = 0;
    uci_foreach_element(&package->sections, el) {
        struct uci_section *section = uci_to_section(el);
        const char *const *allowed;
        if (!strcmp(section->type, "ddns")) {
            uint64_t lines;
            bool flag;
            if (strcmp(section->e.name, "global") || ++globals > 1 ||
                strcmp(option(ctx, section, "ddns_dateformat", "%F %R"), "%F %R") ||
                strcmp(option(ctx, section, "ddns_rundir", "/var/run/ddns"), "/var/run/ddns") ||
                strcmp(option(ctx, section, "ddns_logdir", "/var/log/ddns"), "/var/log/ddns") ||
                !decimal(option(ctx, section, "ddns_loglines", "250"), 1000, &lines) || !lines ||
                !nat_bool_option(ctx, section, "upd_privateip", false, &flag) ||
                !nat_bool_option(ctx, section, "use_curl", false, &flag))
                return ddns_unavailable_error(e, "Unmanaged DDNS global command/path options prevent a safe service reload.");
            allowed = global_keys;
        } else if (!strcmp(section->type, "service")) {
            bool enabled;
            if (!nat_bool_option(ctx, section, "enabled", false, &enabled))
                return ddns_unavailable_error(e, "An existing DDNS service has an invalid enabled state.");
            if (strcmp(option(ctx, section, "r3g_managed", ""), "1")) {
                if (enabled)
                    return ddns_unavailable_error(e, "An enabled external DDNS service must be reviewed or disabled before this page can reload DDNS.");
                continue; /* Preserve disabled native placeholders unchanged. */
            }
            if (uci_lookup_option(ctx, section, "update_script") &&
                strcmp(option(ctx, section, "update_script", ""), DDNS_UPDATE_SCRIPT))
                return ddns_unavailable_error(e, "Unexpected DDNS update script.");
            allowed = managed_keys;
        } else {
            return ddns_unavailable_error(e, "An unsupported DDNS configuration section prevents a safe service reload.");
        }
        uci_foreach_element(&section->options, entry) {
            struct uci_option *value = uci_to_option(entry);
            size_t i;
            for (i = 0; allowed[i] && strcmp(allowed[i], entry->name); i++) {}
            if (!allowed[i] || value->type != UCI_TYPE_STRING)
                return ddns_unavailable_error(e, "Unsupported DDNS script, URL or command options will not be activated by this page.");
        }
    }
    return true;
}

static struct uci_section *ddns_new_service(struct uci_context *ctx,
                                            struct uci_package *package,
                                            struct api_error *e)
{
    struct uci_section *section;
    char name[32];
    for (unsigned i = 0; i < 1000; i++) {
        struct uci_ptr ptr;
        snprintf(name, sizeof(name), "r3g_ddns_%u", i);
        if (uci_lookup_section(ctx, package, name)) continue;
        if (uci_add_section(ctx, package, "service", &section) != UCI_OK) break;
        ptr = option_ptr(ctx, section, NULL, name);
        if (uci_rename(ctx, &ptr) == UCI_OK) return section;
        break;
    }
    fail(e, 500, "uci_set_failed", "Cannot create a named DDNS service.");
    return NULL;
}

static bool prepare_ddns(struct uci_context *ctx, json_object *body,
                         struct changes *ch, struct api_error *e)
{
    static const char *const topkeys[] = { "services", NULL };
    static const char *const servicekeys[] = {
        "id", "name", "provider", "domain", "ip_source", "interface", "ip_network",
        "use_ipv6", "enabled", "lookup_host", "username", "password", "token",
        "token_id", "token_key",
        "username_clear", "password_clear", "token_clear", "update_url",
        "update_url_clear", NULL
    };
    struct uci_package *package, *network;
    struct uci_section *seen[MAX_DDNS_SERVICES], *global;
    struct uci_element *el, *tmp;
    json_object *services;
    size_t count;
    if (!ddns_base_available())
        return ddns_unavailable_error(e, "The pinned ddns-scripts 2.8.2-58 installation is unavailable.");
    if (!object_keys(body, topkeys, e) ||
        !json_object_object_get_ex(body, "services", &services) || !services ||
        !json_object_is_type(services, json_type_array) ||
        (count = json_object_array_length(services)) > MAX_DDNS_SERVICES)
        return invalid(e, "Supply at most eight DDNS services.");
    if (!(package = load_package(ctx, "ddns", e)) ||
        !(network = load_package(ctx, "network", e)) ||
        !ddns_wan_vlan_supported(ctx, e) || !ddns_sections_safe(ctx, package, e)) return false;
    for (size_t i = 0; i < count; i++) {
        json_object *item = json_object_array_get_idx(services, i), *value;
        struct uci_section *section = NULL;
        const char *id, *name, *provider_id, *domain, *ip_source;
        const char *interface, *binding, *lookup, *username = "", *password = "", *token = "";
        const char *token_id = "", *token_key = "";
        const char *update_url = "";
        bool enabled, use_ipv6, clear_user, clear_password, clear_token, clear_url;
        bool user_present, password_present, token_present, token_id_present;
        bool token_key_present, url_present;
        char user[257], secret[257], url[256], host[254], generation[33];
        int provider;
        if (!object_keys(item, servicekeys, e) ||
            !string_field(item, "id", "", &id, e) ||
            !string_field(item, "name", "", &name, e) ||
            !string_field(item, "provider", "", &provider_id, e) ||
            !string_field(item, "domain", "", &domain, e) ||
            !string_field(item, "ip_source", "network", &ip_source, e) ||
            !string_field(item, "interface", "", &interface, e) ||
            !string_field(item, "ip_network", interface, &binding, e) ||
            !string_field(item, "lookup_host", "", &lookup, e) ||
            !bool_field(item, "enabled", false, &enabled, e) ||
            !bool_field(item, "use_ipv6", false, &use_ipv6, e) ||
            !bool_field(item, "username_clear", false, &clear_user, e) ||
            !bool_field(item, "password_clear", false, &clear_password, e) ||
            !bool_field(item, "token_clear", false, &clear_token, e) ||
            !bool_field(item, "update_url_clear", false, &clear_url, e)) return false;
        provider = ddns_provider_index(provider_id);
        if (provider < 0 || !ddns_provider_available((size_t)provider) ||
            (use_ipv6 && !ddns_provider_caps[provider].ipv6))
            return ddns_unavailable_error(e, "The requested DDNS provider/address family has no verified secure installed implementation.");
        if (!v_clean_string(name, 1, 64) || strcmp(ip_source, "network") ||
            !ddns_interface_valid(ctx, network, interface, use_ipv6) || strcmp(binding, interface) ||
            (enabled && use_ipv6 &&
             (option_bool(ctx, named_section(ctx, network, "wan6", "interface"), "disabled", false) ||
              !strcmp(option(ctx, named_section(ctx, network, "wan", "interface"), "ipv6", "auto"), "0"))) ||
            !ddns_domain_host(domain, !strcmp(provider_id, "cloudflare") ||
                                      !strcmp(provider_id, "dnspod"), host) ||
            (*lookup && (!strchr(lookup, '.') || !dns_rule_domain(lookup))))
            return invalid(e, "DDNS requires a valid domain and a matching WAN or managed WAN2 (A) or WAN6 (AAAA) source.");
        if (!*lookup) lookup = host;
        if (*id) {
            section = named_section(ctx, package, id, "service");
            if (!v_identifier(id) || !section ||
                strcmp(option(ctx, section, "r3g_managed", ""), "1"))
                return invalid(e, "Only an existing R3G-managed DDNS service may supply an identifier.");
        }
        for (size_t j = 0; j < i; j++) {
            json_object *prior = json_object_array_get_idx(services, j);
            if (enabled && jbool(prior, "enabled", false) && !use_ipv6 &&
                !jbool(prior, "use_ipv6", false) && strcmp(interface, jstr(prior, "interface"))) {
                char prior_host[254];
                if (!ddns_domain_host(jstr(prior, "domain"), strcmp(jstr(prior, "provider"), "custom") != 0,
                                      prior_host) || !strcasecmp(host, prior_host))
                    return invalid(e, "Two uplinks cannot update the same DDNS A record.");
            }
            if ((section && section == seen[j]) ||
                (!strcasecmp(domain, jstr(prior, "domain")) &&
                 !strcmp(provider_id, jstr(prior, "provider")) &&
                 use_ipv6 == jbool(prior, "use_ipv6", false)))
                return invalid(e, "Duplicate DDNS service identifiers or provider/domain/family entries are not allowed.");
        }
        user_present = json_object_object_get_ex(item, "username", &value);
        if (user_present && !string_value(value, &username, e)) return false;
        password_present = json_object_object_get_ex(item, "password", &value);
        if (password_present && !string_value(value, &password, e)) return false;
        token_present = json_object_object_get_ex(item, "token", &value);
        if (token_present && !string_value(value, &token, e)) return false;
        token_id_present = json_object_object_get_ex(item, "token_id", &value);
        if (token_id_present && !string_value(value, &token_id, e)) return false;
        token_key_present = json_object_object_get_ex(item, "token_key", &value);
        if (token_key_present && !string_value(value, &token_key, e)) return false;
        url_present = json_object_object_get_ex(item, "update_url", &value);
        if (url_present && !string_value(value, &update_url, e)) return false;
        if (!ddns_credential_valid(username) || !ddns_credential_valid(password) ||
            !ddns_credential_valid(token) || !ddns_credential_valid(token_id) ||
            !ddns_credential_valid(token_key) || strlen(update_url) > 255 ||
            (password_present && token_present) ||
            (token_present && strcmp(provider_id, "cloudflare")) ||
            ((token_id_present || token_key_present) && strcmp(provider_id, "dnspod")) ||
            (token_id_present && user_present) ||
            (token_key_present && password_present) ||
            (clear_user && user_present && *username) ||
            (clear_user && token_id_present && *token_id) ||
            ((clear_password || clear_token) && (*password || *token || *token_key)) ||
            (clear_url && *update_url))
            return invalid(e, "DDNS credentials contain unsupported characters, conflicting aliases or set/clear flags.");
        snprintf(user, sizeof(user), "%s", clear_user ? "" :
                 token_id_present && *token_id ? token_id :
                 user_present && *username ? username : option(ctx, section, "username", ""));
        snprintf(secret, sizeof(secret), "%s", clear_password || clear_token ? "" :
                 token_present && *token ? token :
                 token_key_present && *token_key ? token_key :
                 password_present && *password ? password : option(ctx, section, "password", ""));
        if (token_present && *token) snprintf(user, sizeof(user), "%s", "Bearer");
        snprintf(url, sizeof(url), "%s", clear_url ? "" :
                 url_present && *update_url ? update_url : option(ctx, section, "update_url", ""));
        if (!ddns_credential_valid(user) || !ddns_credential_valid(secret) ||
            (enabled && strcmp(provider_id, "custom") && (!*user || !*secret)))
            return invalid(e, "Enabled provider DDNS requires safe stored credentials; omitted or empty credentials are preserved.");
        if (!strcmp(provider_id, "custom")) {
            if (enabled && !strstr(url, "[IP]"))
                return invalid(e, "Enabled custom DDNS requires an explicit [IP] in the HTTPS URL.");
            if ((*url && !ddns_https_update_url(url)) || (enabled && !*url))
                return invalid(e, "Custom DDNS requires an HTTPS URL using only [DOMAIN], [USERNAME], [PASSWORD], [IP], [PARAMENC] and [PARAMOPT] substitutions.");
        } else if (url_present && *update_url) {
            return invalid(e, "Only custom DDNS accepts an update URL.");
        }
        if (!section && !(section = ddns_new_service(ctx, package, e))) return false;
        if (!random_hex(generation, 16))
            return fail(e, 500, "random_failed", "Cannot identify the saved DDNS configuration.");
        seen[i] = section;
        if (!set_option(ctx, section, "r3g_managed", "1", e) ||
            !set_option(ctx, section, "r3g_name", name, e) ||
            !set_option(ctx, section, "r3g_provider", provider_id, e) ||
            !set_option(ctx, section, "domain", domain, e) ||
            !set_option(ctx, section, "lookup_host", lookup, e) ||
            !set_option(ctx, section, "interface", interface, e) ||
            !set_option(ctx, section, "ip_source", "network", e) ||
            !set_option(ctx, section, "ip_network", binding, e) ||
            !set_option(ctx, section, "bind_network", binding, e) ||
            !set_option(ctx, section, "r3g_generation", generation, e) ||
            !set_option(ctx, section, "update_script", DDNS_UPDATE_SCRIPT, e) ||
            !delete_option(ctx, section, "service_name", e) ||
            !set_option(ctx, section, "enabled", enabled ? "1" : "0", e) ||
            !set_option(ctx, section, "use_ipv6", use_ipv6 ? "1" : "0", e) ||
            !set_option(ctx, section, "use_https", "1", e) ||
            !set_option(ctx, section, "cacert", "/etc/ssl/certs/ca-certificates.crt", e) ||
            !set_option(ctx, section, "use_logfile", "0", e) ||
            !set_option(ctx, section, "use_syslog", "0", e)) return false;
        if (*user ? !set_option(ctx, section, "username", user, e) :
                    !delete_option(ctx, section, "username", e)) return false;
        if (*secret ? !set_option(ctx, section, "password", secret, e) :
                      !delete_option(ctx, section, "password", e)) return false;
        if (!strcmp(provider_id, "custom") && *url) {
            if (!set_option(ctx, section, "update_url", url, e)) return false;
        } else if (!delete_option(ctx, section, "update_url", e)) return false;
        memset(user, 0, sizeof(user)); memset(secret, 0, sizeof(secret)); memset(url, 0, sizeof(url));
    }
    uci_foreach_element_safe(&package->sections, tmp, el) {
        struct uci_section *section = uci_to_section(el);
        bool keep = false;
        if (strcmp(section->type, "service") ||
            strcmp(option(ctx, section, "r3g_managed", ""), "1")) continue;
        for (size_t i = 0; i < count; i++) if (seen[i] == section) keep = true;
        if (!keep && !delete_section(ctx, section, e)) return false;
    }
    global = named_section(ctx, package, "global", "ddns");
    if (!global) return ddns_unavailable_error(e, "The fixed DDNS global section is required.");
    if (!set_option(ctx, global, "use_curl", "1", e)) return false;
    ch->packages[ch->count++] = package;
    return true;
}

static bool ntp_shell_safe(const char *value)
{
    if (!value || !*value || strlen(value) > 253) return false;
    for (const unsigned char *p = (const unsigned char *)value; *p; p++)
        if (*p <= 32 || *p >= 127 || strchr(";|&$'\"`<>\\{}!*()[]?", *p))
            return false;
    return true;
}

static bool ntp_domain_valid(const char *value)
{
    const char *p = value, *start;
    size_t length;
    if (!value || !*value || strlen(value) > 253 || value[strlen(value) - 1] == '.' ||
        value[strspn(value, "0123456789.")] == '\0')
        return false;
    while (*p) {
        start = p;
        while (*p && *p != '.') p++;
        length = (size_t)(p - start);
        if (!length || length > 63 || start[0] == '-' || start[length - 1] == '-')
            return false;
        for (size_t i = 0; i < length; i++)
            if (!isalnum((unsigned char)start[i]) && start[i] != '-') return false;
        if (*p) p++;
    }
    return true;
}

static bool ntp_server_valid(const char *value)
{
    return ntp_shell_safe(value) &&
           (ipv4_unicast(value) || ipv6_unicast(value) || ntp_domain_valid(value));
}

static bool ntp_fixed_executable(const char *path)
{
    struct stat st;
    return path && stat(path, &st) == 0 && S_ISREG(st.st_mode) &&
           st.st_uid == geteuid() && (st.st_mode & 0111) &&
           !(st.st_mode & 0022);
}

static bool ntp_runtime_available(char *reason, size_t capacity)
{
    struct stat st;
    char script[65536];
    static const char *const required[] = {
        "PROG=/usr/sbin/ntpd",
        "timeserver",
        "'server:list(host)'",
        "'enabled:bool:",
        "'enable_server:bool:",
        "'use_dhcp:bool:",
        "'dhcp_interface:list(string)'",
        "'interface:string'",
        "procd_append_param command -p",
        "procd_append_param command -I",
        "procd_append_param netdev",
        NULL
    };
    if (!reason || !capacity) return false;
    reason[0] = 0;
    if (lstat("/etc/init.d/sysntpd", &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 0022) || access("/etc/init.d/sysntpd", X_OK) != 0 ||
        !read_text("/etc/init.d/sysntpd", script, sizeof(script))) {
        snprintf(reason, capacity, "%s", "The fixed /etc/init.d/sysntpd service is unavailable or unsafe.");
        return false;
    }
    if (!ntp_fixed_executable("/usr/sbin/ntpd")) {
        snprintf(reason, capacity, "%s", "The fixed /usr/sbin/ntpd BusyBox executable is unavailable or unsafe.");
        return false;
    }
    for (size_t i = 0; required[i]; i++) {
        if (!strstr(script, required[i])) {
            snprintf(reason, capacity, "%s",
                     "The installed sysntpd script does not expose the supported BusyBox NTP fields.");
            return false;
        }
    }
    return true;
}

static void ntp_capability_set(json_object *root, bool available, const char *reason)
{
    json_object *capability = json_object_new_object();
    const char *message = available ? "" : (reason && *reason ? reason : "NTP is unavailable.");
    add_bool(root, "available", available);
    add_string(root, "reason", message);
    add_bool(capability, "available", available);
    add_string(capability, "reason", message);
    add_string(capability, "implementation", "busybox-ntpd");
    add_int(capability, "max_servers", MAX_NTP_SERVERS);
    add_bool(capability, "server_mode_lan_only", true);
    json_object_object_add(root, "capability", capability);
}

static bool ntp_lan_ready(struct uci_context *ctx, struct uci_package *network,
                          const char **ip, const char **mask, struct api_error *e)
{
    struct uci_section *lan;
    char device[64];
    if (!network || !(lan = named_section(ctx, network, "lan", "interface")) ||
        option_bool(ctx, lan, "disabled", false) ||
        strcmp(option(ctx, lan, "proto", ""), "static") ||
        !v_lan_pair(option(ctx, lan, "ipaddr", ""), option(ctx, lan, "netmask", "")) ||
        !device_name(ctx, network, lan, device, sizeof(device), 0))
        return fail(e, 409, "ntp_unavailable",
                    "An enabled, static and physically identified LAN management interface is required.");
    *ip = option(ctx, lan, "ipaddr", "");
    *mask = option(ctx, lan, "netmask", "");
    return true;
}

static bool ntp_logical_interface_valid(struct uci_context *ctx, struct uci_package *network,
                                        const char *value, bool lan_only,
                                        struct api_error *e)
{
    static const char *const allowed[] = { "lan", "wan", "wan6", NULL };
    struct uci_section *iface;
    char device[64];
    bool known = false;
    if (!value || !*value || !v_identifier(value))
        return fail(e, 400, "invalid_config", "NTP interface names must be existing logical interface identifiers.");
    if (lan_only && strcmp(value, "lan"))
        return fail(e, 409, "ntp_unavailable",
                    "NTP server mode is restricted to the verified LAN management interface.");
    for (size_t i = 0; allowed[i]; i++)
        if (!strcmp(value, allowed[i])) known = true;
    if (!known || !(iface = named_section(ctx, network, value, "interface")) ||
        option_bool(ctx, iface, "disabled", false) ||
        !device_name(ctx, network, iface, device, sizeof(device), 0))
        return fail(e, 409, "ntp_unavailable",
                    "The requested NTP interface is not an existing enabled logical interface.");
    return true;
}

static bool ntp_append_value(json_object *array, const char *value, size_t maximum,
                             bool server, struct api_error *e)
{
    if (!value || !*value || json_object_array_length(array) >= maximum ||
        (server ? !ntp_server_valid(value) :
                  (!v_identifier(value) || strlen(value) > 63)))
        return invalid(e, server ? "NTP servers must be bounded hostnames or IP addresses." :
                       "NTP DHCP interfaces must be bounded logical interface identifiers.");
    for (size_t i = 0; i < json_object_array_length(array); i++)
        if (!strcmp(json_object_get_string(json_object_array_get_idx(array, i)), value))
            return invalid(e, server ? "Duplicate NTP servers are not allowed." :
                           "Duplicate NTP DHCP interfaces are not allowed.");
    json_object_array_add(array, json_object_new_string(value));
    return true;
}

static bool ntp_uci_array(struct uci_context *ctx, struct uci_section *section,
                          const char *key, json_object *array, size_t maximum,
                          bool server, struct api_error *e)
{
    struct uci_option *o = uci_lookup_option(ctx, section, key);
    struct uci_element *el;
    if (!o) return true;
    if (o->type == UCI_TYPE_STRING) {
        const char *p = o->v.string;
        while (*p) {
            const char *start;
            size_t length;
            while (isspace((unsigned char)*p)) p++;
            start = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            length = (size_t)(p - start);
            if (!length) continue;
            if (length >= 254) return invalid(e, "An NTP list item is too long.");
            {
                char item[254];
                memcpy(item, start, length);
                item[length] = 0;
                if (!ntp_append_value(array, item, maximum, server, e)) return false;
            }
        }
    } else if (o->type == UCI_TYPE_LIST) {
        uci_foreach_element(&o->v.list, el)
            if (!ntp_append_value(array, el->name, maximum, server, e)) return false;
    } else return invalid(e, "An NTP list option has an unsupported UCI type.");
    return true;
}

static bool ntp_json_array(json_object *value, json_object *array, size_t maximum,
                           bool server, struct api_error *e)
{
    if (!value || !json_object_is_type(value, json_type_array) ||
        json_object_array_length(value) > maximum)
        return invalid(e, server ? "At most four NTP servers are allowed." :
                       "At most four NTP DHCP interfaces are allowed.");
    for (size_t i = 0; i < json_object_array_length(value); i++) {
        const char *item;
        if (!string_value(json_object_array_get_idx(value, i), &item, e) ||
            !ntp_append_value(array, item, maximum, server, e)) return false;
    }
    return true;
}

static bool ntp_servers_copy(struct uci_context *ctx, struct uci_section *section,
                             char servers[MAX_NTP_SERVERS][254], size_t *count,
                             struct api_error *e)
{
    json_object *array = json_object_new_array();
    bool ok;
    *count = 0;
    ok = ntp_uci_array(ctx, section, "server", array, MAX_NTP_SERVERS, true, e);
    if (ok) {
        *count = json_object_array_length(array);
        for (size_t i = 0; i < *count; i++)
            snprintf(servers[i], 254, "%s",
                     json_object_get_string(json_object_array_get_idx(array, i)));
    }
    json_object_put(array);
    return ok;
}

static json_object *get_system(struct uci_context *ctx, struct api_error *e)
{
    struct uci_package *p = load_package(ctx, "system", e);
    struct uci_section *s;
    json_object *root;
    if (!p) return NULL;
    s = first_section(p, "system");
    if (!s) {
        fail(e, 409, "unsupported_system", "An existing system section is required.");
        return NULL;
    }
    root = json_object_new_object();
    add_string(root, "hostname", option(ctx, s, "hostname", "OpenWrt"));
    add_string(root, "timezone", option(ctx, s, "timezone", "UTC0"));
    add_string(root, "zonename", option(ctx, s, "zonename", "UTC"));
    add_string(root, "description", option(ctx, s, "description", ""));
    return root;
}

static json_object *get_ntp(struct uci_context *ctx, struct api_error *e)
{
    struct uci_package *system, *network;
    struct uci_section *section;
    json_object *root, *servers, *dhcp_interfaces;
    struct api_error local = {0};
    const char *interface, *lan_ip, *lan_mask;
    char reason[256];
    bool runtime, enabled, use_dhcp, enable_server;

    runtime = ntp_runtime_available(reason, sizeof(reason));
    root = json_object_new_object();
    servers = json_object_new_array();
    dhcp_interfaces = json_object_new_array();
    add_bool(root, "enabled", true);
    add_bool(root, "use_dhcp", true);
    add_bool(root, "enable_server", false);
    add_string(root, "interface", "");
    json_object_object_add(root, "servers", servers);
    json_object_object_add(root, "dhcp_interface", dhcp_interfaces);
    ntp_capability_set(root, runtime, runtime ? "" : reason);
    if (!runtime) return root;
    if (!(system = load_optional_package(ctx, "system")) ||
        !(section = named_section(ctx, system, "ntp", "timeserver"))) {
        ntp_capability_set(root, false,
                           "An existing system.timeserver ntp section is required.");
        return root;
    }
    if (!(network = load_optional_package(ctx, "network")) ||
        !ntp_lan_ready(ctx, network, &lan_ip, &lan_mask, &local)) {
        ntp_capability_set(root, false, local.message[0] ? local.message :
                           "The verified LAN management network is unavailable.");
        return root;
    }
    (void)lan_ip;
    (void)lan_mask;
    if (!nat_bool_option(ctx, section, "enabled", true, &enabled) ||
        !nat_bool_option(ctx, section, "use_dhcp", true, &use_dhcp) ||
        !nat_bool_option(ctx, section, "enable_server", false, &enable_server) ||
        ((uci_lookup_option(ctx, section, "interface") &&
          uci_lookup_option(ctx, section, "interface")->type != UCI_TYPE_STRING))) {
        ntp_capability_set(root, false, "The system.timeserver ntp boolean or interface options are malformed.");
        return root;
    }
    interface = option(ctx, section, "interface", "");
    if (*interface &&
        !ntp_logical_interface_valid(ctx, network, interface, true, &local)) {
        ntp_capability_set(root, false, local.message[0] ? local.message :
                           "The configured NTP interface is unavailable.");
        return root;
    }
    if (enable_server && strcmp(interface, "lan")) {
        ntp_capability_set(root, false,
                           "NTP server mode must be explicitly bound to the LAN management interface.");
        return root;
    }
    if (!ntp_uci_array(ctx, section, "server", servers, MAX_NTP_SERVERS, true, &local) ||
        !ntp_uci_array(ctx, section, "dhcp_interface", dhcp_interfaces,
                       MAX_NTP_INTERFACES, false, &local)) {
        ntp_capability_set(root, false, local.message[0] ? local.message :
                           "The system.timeserver ntp list options are malformed.");
        return root;
    }
    for (size_t i = 0; i < json_object_array_length(dhcp_interfaces); i++) {
        const char *name = json_object_get_string(json_object_array_get_idx(dhcp_interfaces, i));
        if (!ntp_logical_interface_valid(ctx, network, name, false, &local)) {
            ntp_capability_set(root, false, local.message[0] ? local.message :
                               "A configured NTP DHCP interface is unavailable.");
            return root;
        }
    }
    add_bool(root, "enabled", enabled);
    add_bool(root, "use_dhcp", use_dhcp);
    add_bool(root, "enable_server", enable_server);
    add_string(root, "interface", interface);
    ntp_capability_set(root, true, "");
    (void)e;
    return root;
}

static bool lan_arp_valid(struct uci_context *ctx, struct uci_package *network,
                          const char *binding, const char *ip, const char *mask, struct api_error *e)
{
    struct uci_element *el;
    uci_foreach_element(&network->sections, el) {
        struct uci_section *s = uci_to_section(el);
        if ((!strcmp(s->type, "neighbor") || !strcmp(s->type, "r3g_arp")) &&
            !strcmp(option(ctx, s, "r3g_managed", ""), "1") &&
            !strcmp(option(ctx, s, "interface", ""), binding) &&
            (!ip || !host_ip_valid(option(ctx, s, "ipaddr", ""), ip, mask)))
            return invalid(e, "Update or remove ARP bindings before changing their LAN interface or subnet.");
    }
    return true;
}

static bool lan_destinations_valid(struct uci_context *ctx, const char *ip, const char *mask,
                                   struct api_error *e)
{
    struct uci_package *network = load_package(ctx, "network", e);
    struct uci_package *firewall = load_package(ctx, "firewall", e);
    struct uci_element *el;
    if (!network || !firewall) return false;
    uci_foreach_element(&firewall->sections, el) {
        struct uci_section *s = uci_to_section(el);
        if ((nat_managed_rule(ctx, s) || nat_managed_dmz(ctx, s)) &&
            !host_ip_valid(option(ctx, s, "dest_ip", ""), ip, mask))
            return invalid(e, "Update or remove port mappings and DMZ hosts outside the new LAN first.");
    }
    return lan_arp_valid(ctx, network, "lan", ip, mask, e);
}

static bool sync_lan_options(struct uci_context *ctx, struct uci_package *dhcp,
                             struct uci_section *lan, const char *mask,
                             const char *gateway, struct changes *ch, struct api_error *e);

/* For network/VLAN edits, preserve an explicit alternate gateway but move
 * the default gateway with the router. DHCP edits supply their own pool. */
static bool check_lan_pool(struct uci_context *ctx, const char *ip, const char *mask,
                            const char *old_ip, const char *old_mask, const char *gateway,
                            struct changes *ch, struct api_error *e)
{
    struct uci_package *p = load_package(ctx, "dhcp", e);
    struct uci_section *lan;
    struct uci_element *el;
    if (!p) return false;
    lan = named_section(ctx, p, "lan", "dhcp");
    if (!lan || strcmp(option(ctx, lan, "interface", ""), "lan"))
        return fail(e, 409, "unsupported_dhcp", "An existing LAN DHCP section is required.");
    if ((strcmp(ip, old_ip) || strcmp(mask, old_mask)) && !lan_destinations_valid(ctx, ip, mask, e)) return false;
    if (ch && !pool_valid(ip, mask, option_integer(ctx, lan, "start", 100),
                    option_integer(ctx, lan, "limit", 150)))
        return invalid(e, "The LAN address would invalidate the DHCP pool or place the router in it.");
    if (ch) {
        gateway = option(ctx, lan, "r3g_gateway", old_ip);
        if (!*gateway || !strcmp(gateway, old_ip)) gateway = ip;
        else if (!host_ip_valid(gateway, ip, mask))
            return invalid(e, "Update the alternate DHCP gateway before moving LAN.");
    }
    uci_foreach_element(&p->sections, el) {
        struct uci_section *host = uci_to_section(el);
        /* Select reservations from either side of the move, then validate
         * every selected address against the candidate subnet.  Looking only
         * through the old subnet can hide a managed/new-subnet lease. */
        if (!host_visible(ctx, host, old_ip, old_mask) && !host_visible(ctx, host, ip, mask)) continue;
        if (!host_ip_valid(option(ctx, host, "ip", ""), ip, mask))
            return invalid(e, "Update LAN reservations before moving their subnet or assigning a reserved router address.");
        char host_mask[INET_ADDRSTRLEN];
        if (!dhcp_host_mask_get(ctx, p, host, host_mask, sizeof(host_mask), e) ||
            !dhcp_host_mask_validate(option(ctx, host, "ip", ""), host_mask, ip, mask, gateway, e))
            return false;
    }
    return !ch || sync_lan_options(ctx, p, lan, mask, gateway, ch, e);
}

/* Match config_generate: ppp.sh treats an absent/auto ipv6 as AUTOIPV6,
 * so ppp6-up would create wan_6 without the configured wan6 DNS or DUID.
 * Call before changing WAN protocol/device so we can recognize the old VLAN. */
static bool wan6_sync(struct uci_context *ctx, struct uci_package *p,
                      struct uci_section *wan, const char *proto, const char *device,
                      bool enable, struct api_error *e)
{
    struct uci_section *v6 = named_section(ctx, p, "wan6", "interface");
    const char *old = option(ctx, wan, "device", "");
    const char *ipv6 = option(ctx, wan, "ipv6", "auto");
    const char *binding, *mode;
    bool was_ppp = !strcmp(option(ctx, wan, "proto", ""), "pppoe");
    if (!v6) return true;
    binding = option(ctx, v6, "device", "");
    mode = option(ctx, v6, "proto", "");
    if (!*old || uci_lookup_option(ctx, v6, "ifname") || uci_lookup_option(ctx, v6, "ports") ||
        uci_lookup_option(ctx, v6, "network") || (strcmp(binding, "@wan") && strcmp(binding, old)) ||
        (strcmp(mode, "dhcpv6") && strcmp(mode, "static")))
        return !enable || strcmp(ipv6, "0") || set_option(ctx, wan, "ipv6", "auto", e);
    if (!enable && (!strcmp(ipv6, "0") || option_bool(ctx, v6, "disabled", false))) {
        if (!strcmp(binding, old) && strcmp(old, device) && !set_option(ctx, v6, "device", device, e))
            return false;
        return !strcmp(ipv6, "0") || set_option(ctx, wan, "ipv6", "0", e);
    }
    if (!strcmp(proto, "pppoe"))
        return set_option(ctx, wan, "ipv6", "1", e) && set_option(ctx, v6, "device", "@wan", e);
    if ((enable || was_ppp || !strcmp(binding, old)) && strcmp(binding, device) &&
        !set_option(ctx, v6, "device", device, e)) return false;
    return (!enable && !was_ppp) || set_option(ctx, wan, "ipv6", "auto", e);
}

/* Pinned netifd only inherits interface settings on implicit devices. Keep
 * the WAN VLAN explicit so pppd's MTU never shrinks the Ethernet carrier.
 * For DHCP/static mirror the override on that VLAN, never on eth0. */
static bool wan_mtu_sync(struct uci_context *ctx, struct uci_package *p,
                         struct uci_section *wan, struct api_error *e)
{
    /* Automatic MTU only in tier 1. Never infer or migrate ownership of an
     * old eth0.VID device, nor let PPP MTU shrink the Ethernet conduit. */
    if (!r3g_dsa_default(ctx, p, NULL) || uci_lookup_option(ctx, wan, "mtu") ||
        uci_lookup_option(ctx, wan, "r3g_mtu_device"))
        return fail(e, 409, "dsa_mtu_unverified", "Custom DSA MTU changes are unavailable pending explicit-device and PPPoE carrier validation.");
    return true;
    struct uci_section *vlan, *dev;
    struct uci_element *el;
    const char *mtu = option(ctx, wan, "mtu", NULL);
    const char *previous = option(ctx, wan, "r3g_mtu_device", NULL);
    char name[32];
    bool ambiguous;
    int64_t vid;
    if (previous) {
        uint64_t old_vid;
        struct uci_section *s = device_section(ctx, p, previous, NULL, &ambiguous);
        if (!s || ambiguous || strncmp(previous, "eth0.", 5) || !decimal(previous + 5, 4094, &old_vid) ||
            !old_vid || *option(ctx, s, "type", "")) goto unsupported;
        if (uci_lookup_option(ctx, s, "r3g_wan_mtu")) {
            if (strcmp(option(ctx, s, "r3g_wan_mtu", ""), option(ctx, s, "mtu", "-")))
                return fail(e, 409, "unsupported_device", "The managed WAN device MTU was changed externally.");
            if (!delete_option(ctx, s, "mtu", e) || !delete_option(ctx, s, "r3g_wan_mtu", e)) return false;
        }
        if (!strcmp(option(ctx, s, "r3g_mtu_created", ""), "1")) {
            struct uci_element *o;
            bool empty = true;
            uci_foreach_element(&s->options, o) {
                if (strcmp(o->name, "name") && strcmp(o->name, "r3g_mtu_created")) empty = false;
            }
            if (empty) {
                if (!delete_section(ctx, s, e)) return false;
            } else if (!delete_option(ctx, s, "r3g_mtu_created", e)) return false;
        }
        if (!delete_option(ctx, wan, "r3g_mtu_device", e)) return false;
    }
    if (!mtu || option_bool(ctx, wan, "disabled", false)) return true;
    if (!vlan_layout_unique(ctx, p, e)) return false;
    vlan = vlan_for_port(ctx, p, physical_switch_port(2), &ambiguous);
    if (!vlan || ambiguous || !list_has(ctx, vlan, "ports", "6t") ||
        !list_has(ctx, vlan, "ports", "1")) goto unsupported;
    for (unsigned i = 0; i <= 5; i++) {
        char port[] = { (char)('0' + i), '\0' };
        if (i != 1 && switch_port_has(ctx, vlan, port)) goto unsupported;
    }
    vid = option_integer(ctx, vlan, "vlan", -1);
    snprintf(name, sizeof(name), "eth0.%lld", (long long)vid);
    if (strcmp(option(ctx, wan, "device", ""), name) || option_integer(ctx, vlan, "vid", vid) != vid)
        goto unsupported;
    uci_foreach_element(&p->sections, el) {
        struct uci_section *s = uci_to_section(el);
        if (s == wan) continue;
        /* The stock WAN IPv6 interface can bind to the same VLAN. */
        if (!strcmp(s->type, "interface") && !strcmp(s->e.name, "wan6") &&
            !strcmp(option(ctx, s, "device", ""), name) &&
            !uci_lookup_option(ctx, s, "ifname") && !uci_lookup_option(ctx, s, "ports") &&
            (!strcmp(option(ctx, s, "proto", ""), "dhcpv6") ||
             !strcmp(option(ctx, s, "proto", ""), "static"))) continue;
        if (list_has(ctx, s, "ports", name) || list_has(ctx, s, "ifname", name) ||
            list_has(ctx, s, "device", name)) goto unsupported;
    }
    dev = device_section(ctx, p, name, NULL, &ambiguous);
    if (ambiguous || (dev && (*option(ctx, dev, "type", "") || uci_lookup_option(ctx, dev, "mtu"))))
        goto unsupported;
    if (!dev) {
        if (uci_add_section(ctx, p, "device", &dev) != UCI_OK)
            return fail(e, 500, "uci_set_failed", "Cannot create the WAN VLAN device section.");
        if (!set_option(ctx, dev, "name", name, e) || !set_option(ctx, dev, "r3g_mtu_created", "1", e)) return false;
    }
    if (!set_option(ctx, wan, "r3g_mtu_device", name, e)) return false;
    if (!strcmp(option(ctx, wan, "proto", "dhcp"), "pppoe")) return true;
    return set_option(ctx, dev, "mtu", mtu, e) && set_option(ctx, dev, "r3g_wan_mtu", mtu, e);
unsupported:
    return fail(e, 409, "unsupported_device", "WAN MTU requires a dedicated WAN VLAN without a separate device MTU.");
}

/* Keep both schedules on wan. The managed wan2 interface has a closed
 * option list and is removed when returning its port to the LAN. */
static bool prepare_wan2_redial(struct uci_context *ctx, struct uci_package *network,
                                struct uci_section *wan, json_object *w, struct api_error *e)
{
    json_object *field;
    const char *time = NULL;
    bool enabled, was_enabled = !strcmp(option(ctx, wan, "r3g_wan2_redial", "0"), "1");
    bool toggle = json_object_object_get_ex(w, "wan2_redial_enabled", &field);
    if (!bool_field(w, "wan2_redial_enabled", was_enabled, &enabled, e) ||
        !string_field(w, "wan2_redial_time", NULL, &time, e)) return false;
    if (!toggle && !time && !was_enabled) return true;
    if (!wan2_redial_available(ctx, network)) {
        if (!toggle && !time) return true;
        return fail(e, 409, "wan2_redial_unavailable", "WAN2 redial requires a managed PPPoE uplink.");
    }
    if (toggle && enabled && !time && !uci_lookup_option(ctx, wan, "r3g_wan2_redial_time"))
        time = WAN2_REDIAL_DEFAULT;
    const char *effective = time ? time : option(ctx, wan, "r3g_wan2_redial_time", "");
    if ((time || (toggle && enabled)) && !redial_time_valid(effective))
        return invalid(e, "WAN2 redial time must be HH:MM from 00:00 to 23:59.");
    if (enabled && !strcmp(option(ctx, wan, "proto", ""), "pppoe") &&
        !strcmp(option(ctx, wan, "r3g_redial", "0"), "1") &&
        !strcmp(effective, option(ctx, wan, "r3g_redial_time", REDIAL_DEFAULT)))
        return invalid(e, "Choose different PPPoE redial times for WAN and WAN2.");
    return (!toggle || set_option(ctx, wan, "r3g_wan2_redial", enabled ? "1" : "0", e)) &&
           (!time || set_option(ctx, wan, "r3g_wan2_redial_time", time, e));
}

static bool check_second_subnet(struct uci_context *ctx, struct uci_package *network,
                                const char *ip, const char *mask, struct api_error *e)
{
    struct uci_section *second = named_section(ctx, network, "wan2", "interface");
    if (!second || strcmp(option(ctx, second, "r3g_wan2", ""), "1")) return true;
    if (strcmp(option(ctx, second, "proto", ""), "static"))
        return nat_runtime_wan_safe(ip, mask, true, true, e);
    const char *addr = option(ctx, second, "ipaddr", ""), *prefix = option(ctx, second, "netmask", "");
    if (!v_lan_pair(addr, prefix) || ipv4_subnets_overlap(ip, mask, addr, prefix))
        return fail(e, 409, "wan2_overlap", "Check the WAN2 subnet for overlap with LAN or WAN.");
    return true;
}

static bool prepare_network(struct uci_context *ctx, json_object *body,
                               struct changes *ch, struct api_error *e)
{
    static const char *const topkeys[] = { "wan", "lan", NULL };
    static const char *const wankeys[] = {
        "proto", "username", "password", "password_clear", "ipaddr", "netmask",
        "gateway", "dns", "peerdns", "macaddr", "mtu", "redial_enabled", "redial_time",
        "wan2_redial_enabled", "wan2_redial_time", NULL
    };
    static const char *const lankeys[] = { "ipaddr", "netmask", "macaddr", NULL };
    struct uci_package *p;
    struct uci_section *wan, *lan;
    json_object *w = NULL, *l = NULL, *dns = NULL;
    const char *proto, *username, *password = "", *ip, *mask, *gateway;
    const char *lan_ip, *lan_mask;
    const char *wan_mac = "", *lan_mac = "";
    bool clear = false, peerdns, pppoe, is_static, lan_changed;
    bool redial = false, set_redial = false, set_mtu = false, sync_mtu = false;
    const char *redial_time = NULL;
    int64_t mtu = 0;
    if (!object_keys(body, topkeys, e) || !json_object_object_length(body))
        return invalid(e, "No network fields were supplied.");
    if (!(p = load_package(ctx, "network", e))) return false;
    if (!r3g_dsa_default(ctx, p, NULL))
        return fail(e, 409, "unsupported_dsa", "Network writes require the verified default R3G v1 DSA topology.");
    wan = named_section(ctx, p, "wan", "interface");
    lan = named_section(ctx, p, "lan", "interface");
    if (!wan || !lan)
        return fail(e, 409, "unsupported_network", "Existing wan and lan interface sections are required.");
    if (!lan_address(ctx, p, &lan_ip, &lan_mask, e)) return false;
    proto = option(ctx, wan, "proto", "dhcp");
    username = option(ctx, wan, "username", "");
    ip = option(ctx, wan, "ipaddr", "");
    mask = option(ctx, wan, "netmask", "");
    gateway = option(ctx, wan, "gateway", "");
    peerdns = option_bool(ctx, wan, "peerdns", true);
    {
        char device[64];
        if (device_name(ctx, p, wan, device, sizeof(device), 0)) wan_mac = device_mac(ctx, p, device);
        if (device_name(ctx, p, lan, device, sizeof(device), 0)) lan_mac = device_mac(ctx, p, device);
    }
    if (json_object_object_get_ex(body, "wan", &w)) {
        json_object *field;
        if (!object_keys(w, wankeys, e) ||
            !string_field(w, "proto", proto, &proto, e) ||
            !string_field(w, "username", username, &username, e) ||
            !string_field(w, "password", "", &password, e) ||
            !string_field(w, "ipaddr", ip, &ip, e) ||
            !string_field(w, "netmask", mask, &mask, e) ||
            !string_field(w, "gateway", gateway, &gateway, e) ||
            !string_field(w, "macaddr", wan_mac, &wan_mac, e) ||
            !bool_field(w, "password_clear", false, &clear, e) ||
            !bool_field(w, "peerdns", peerdns, &peerdns, e)) return false;
        set_redial = json_object_object_get_ex(w, "redial_enabled", &field);
        if (!bool_field(w, "redial_enabled", false, &redial, e) ||
            !string_field(w, "redial_time", NULL, &redial_time, e)) return false;
        if (redial && !redial_time && !uci_lookup_option(ctx, wan, "r3g_redial_time"))
            redial_time = REDIAL_DEFAULT;
        if ((redial_time || redial) && !redial_time_valid(redial_time ? redial_time :
                option(ctx, wan, "r3g_redial_time", "")))
            return invalid(e, "Redial time must be HH:MM from 00:00 to 23:59.");
        set_mtu = json_object_object_get_ex(w, "mtu", &field);
        sync_mtu = set_mtu || (strcmp(proto, option(ctx, wan, "proto", "dhcp")) &&
                               uci_lookup_option(ctx, wan, "mtu"));
        if (sync_mtu && (!set_mtu || field)) {
            if (!int_field(w, "mtu", option_integer(ctx, wan, "mtu", -1), &mtu, e)) return false;
            if (mtu < 1280 || mtu > (!strcmp(proto, "pppoe") ? 1492 : 1500))
                return invalid(e, "WAN MTU must be 1280-1492 for PPPoE or 1280-1500 for DHCP/static.");
        }
        if (!v_clean_string(username, 0, 128) || !v_clean_string(password, 0, 128))
            return invalid(e, "PPP credentials must be at most 128 bytes without control characters.");
        if (clear && *password)
            return invalid(e, "Do not set and clear the PPP password in the same request.");
        if (json_object_object_get_ex(w, "dns", &dns)) {
            if (!dns || !json_object_is_type(dns, json_type_array) ||
                json_object_array_length(dns) > MAX_NETWORK_DNS)
                return invalid(e, "At most four DNS addresses are allowed.");
            for (size_t i = 0; i < json_object_array_length(dns); i++) {
                const char *d;
                if (!string_value(json_object_array_get_idx(dns, i), &d, e)) return false;
                if (!dns_unicast(d)) return invalid(e, "DNS entries must be unicast IPv4 or unscoped global/ULA IPv6 addresses.");
                for (size_t j = 0; j < i; j++)
                    if (!strcmp(d, json_object_get_string(json_object_array_get_idx(dns, j))))
                        return invalid(e, "Duplicate DNS addresses are not allowed.");
            }
        }
    }
    if (json_object_object_get_ex(body, "lan", &l)) {
        if (!object_keys(l, lankeys, e) ||
            !string_field(l, "ipaddr", lan_ip, &lan_ip, e) ||
            !string_field(l, "netmask", lan_mask, &lan_mask, e) ||
            !string_field(l, "macaddr", lan_mac, &lan_mac, e)) return false;
    }
    if (!v_lan_pair(lan_ip, lan_mask)) return invalid(e, "Invalid LAN IPv4 address or netmask.");
    if ((*wan_mac && !v_mac(wan_mac)) || (*lan_mac && !v_mac(lan_mac)))
        return invalid(e, "WAN and LAN MAC values must be empty or valid unicast addresses.");
    if (*wan_mac && *lan_mac && !strcasecmp(wan_mac, lan_mac))
        return invalid(e, "WAN and LAN MAC addresses must be different.");
    {
        struct uci_section *device = named_section(ctx, p, "r3g_wan2_device", "device");
        const char *mac = option(ctx, device, "macaddr", "");
        if (*mac && !strcmp(option(ctx, device, "r3g_wan2", ""), "1") &&
            !strcmp(option(ctx, device, "name", ""), "eth0.3") &&
            (!strcasecmp(mac, wan_mac) || !strcasecmp(mac, lan_mac)))
            return fail(e, 409, "wan2_mac_conflict", "WAN1, WAN2 and LAN custom MAC addresses must be different.");
    }
    pppoe = !strcmp(proto, "pppoe");
    is_static = !strcmp(proto, "static");
    if (strcmp(proto, "dhcp") && !pppoe && !is_static)
        return invalid(e, "Only dhcp, pppoe and static WAN protocols are supported.");
    if (pppoe && (!v_clean_string(username, 1, 128) ||
                  !v_clean_string(clear ? "" : (*password ? password : option(ctx, wan, "password", "")), 0, 128)))
        return invalid(e, "PPPoE requires a valid username and a password of at most 128 bytes.");
    if (is_static) {
        uint32_t a, g, m, lm;
        if (!v_lan_pair(ip, mask) || !v_ipv4(gateway))
            return invalid(e, "Static WAN requires a valid address, contiguous netmask and gateway.");
        a = ipv4_number(ip); g = ipv4_number(gateway); m = ipv4_number(mask);
        lm = ipv4_number(lan_mask);
        if (!host_ip_valid(gateway, ip, mask) || a == g)
            return invalid(e, "The WAN gateway must be a different usable host in the WAN subnet.");
        if ((a & m & lm) == (ipv4_number(lan_ip) & m & lm))
            return invalid(e, "WAN and LAN IPv4 subnets must not overlap.");
    }
    if (!check_second_subnet(ctx, p, lan_ip, lan_mask, e) ||
        (is_static && !check_second_subnet(ctx, p, ip, mask, e))) return false;
    lan_changed = strcmp(lan_ip, option(ctx, lan, "ipaddr", "")) ||
                  strcmp(lan_mask, option(ctx, lan, "netmask", ""));
    if (lan_changed && !is_static && !strcmp(proto, option(ctx, wan, "proto", "dhcp")) &&
        !nat_runtime_wan_safe(lan_ip, lan_mask, false, true, e)) return false;
    if (lan_changed || is_static) {
        struct uci_section *other = named_section(ctx, p, "r3g_lan2", "interface");
        const char *addr = option(ctx, other, "ipaddr", ""), *prefix = option(ctx, other, "netmask", "");
        if (other && !option_bool(ctx, other, "disabled", false) &&
            !strcmp(option(ctx, other, "proto", ""), "static") &&
            (!v_lan_pair(addr, prefix) || ipv4_subnets_overlap(lan_ip, lan_mask, addr, prefix) ||
             (is_static && ipv4_subnets_overlap(ip, mask, addr, prefix))))
            return invalid(e, "Check the separate LAN2 subnet for overlap with LAN or WAN.");
    }
    if (lan_changed && !check_lan_pool(ctx, lan_ip, lan_mask,
                                     option(ctx, lan, "ipaddr", ""),
                                     option(ctx, lan, "netmask", ""), NULL, ch, e)) return false;
    snprintf(ch->lan_ip, sizeof(ch->lan_ip), "%s", lan_ip);
    if (w) {
        if (!wan6_sync(ctx, p, wan, proto, option(ctx, wan, "device", ""), false, e) ||
            !set_option(ctx, wan, "proto", proto, e) ||
            !set_option(ctx, wan, "username", username, e) ||
            !set_option(ctx, wan, "peerdns", peerdns ? "1" : "0", e)) return false;
        if (clear) {
            if (!delete_option(ctx, wan, "password", e)) return false;
        } else if (*password && !set_option(ctx, wan, "password", password, e)) return false;
        if (is_static) {
            if (!set_option(ctx, wan, "ipaddr", ip, e) ||
                !set_option(ctx, wan, "netmask", mask, e) ||
                !set_option(ctx, wan, "gateway", gateway, e)) return false;
        } else if (!delete_option(ctx, wan, "ipaddr", e) ||
                   !delete_option(ctx, wan, "netmask", e) ||
                   !delete_option(ctx, wan, "gateway", e)) return false;
        if (dns) {
            if (!delete_option(ctx, wan, "dns", e)) return false;
            for (size_t i = 0; i < json_object_array_length(dns); i++)
                if (!add_list(ctx, wan, "dns", json_object_get_string(json_object_array_get_idx(dns, i)), e))
                    return false;
        }
        if (!set_device_mac(ctx, p, wan, wan_mac, e)) return false;
        if (set_redial && !set_option(ctx, wan, "r3g_redial", redial ? "1" : "0", e)) return false;
        if (redial_time && !set_option(ctx, wan, "r3g_redial_time", redial_time, e)) return false;
        if (!prepare_wan2_redial(ctx, p, wan, w, e)) return false;
        if (set_mtu) {
            char value[24];
            snprintf(value, sizeof(value), "%lld", (long long)mtu);
            if (mtu) {
                if (!set_option(ctx, wan, "mtu", value, e)) return false;
            } else if (!delete_option(ctx, wan, "mtu", e)) return false;
        }
        if (sync_mtu) {
            if (!wan_mtu_sync(ctx, p, wan, e)) return false;
            if (mtu) {
                if (!set_option(ctx, wan, "r3g_mtu_managed", "1", e)) return false;
            } else if (!delete_option(ctx, wan, "r3g_mtu_managed", e)) return false;
        }
    }
    if (l && (!set_option(ctx, lan, "ipaddr", lan_ip, e) ||
              !set_option(ctx, lan, "netmask", lan_mask, e) ||
              !set_device_mac(ctx, p, lan, lan_mac, e))) return false;
    ch->packages[ch->count++] = p;
    if (lan_changed) {
        struct uci_package *http = load_package(ctx, "uhttpd", e);
        struct uci_section *main;
        char binding[40];
        if (!http) return false;
        main = named_section(ctx, http, "main", "uhttpd");
        if (!main) return fail(e, 409, "unsupported_uhttpd", "An existing uhttpd.main section is required.");
        snprintf(binding, sizeof(binding), "%s:443", ch->lan_ip);
        if (!delete_option(ctx, main, "listen_https", e) ||
            !add_list(ctx, main, "listen_https", binding, e) ||
            !delete_option(ctx, main, "listen_http", e)) return false;
        ch->packages[ch->count++] = http;
    }
    return true;
}

static bool json_dns_valid(json_object *array, size_t max, const char *limit_error,
                           struct api_error *e)
{
    if (!array || !json_object_is_type(array, json_type_array) ||
        json_object_array_length(array) > max) return invalid(e, limit_error);
    for (size_t i = 0; i < json_object_array_length(array); i++) {
        const char *value;
        if (!string_value(json_object_array_get_idx(array, i), &value, e)) return false;
        if (!dns_unicast(value)) return invalid(e, "DNS entries must be unicast IPv4 or unscoped global/ULA IPv6 addresses.");
        for (size_t j = 0; j < i; j++)
            if (!strcasecmp(value, json_object_get_string(json_object_array_get_idx(array, j))))
                return invalid(e, "Duplicate DNS addresses are not allowed.");
    }
    return true;
}

static bool json_ipv6_dns_valid(json_object *array, struct api_error *e)
{
    if (!json_dns_valid(array, MAX_NETWORK_DNS,
                        "At most four IPv4 or IPv6 DNS addresses are allowed.", e)) return false;
    for (size_t i = 0; i < json_object_array_length(array); i++)
        if (!ipv6_unicast(json_object_get_string(json_object_array_get_idx(array, i))))
            return invalid(e, "IPv6 DNS entries must be usable unicast IPv6 addresses.");
    return true;
}

static bool json_ipv4_dns_valid(json_object *array, size_t max, struct api_error *e)
{
    if (!json_dns_valid(array, max, max == DHCP_LEASE_DNS_MAX ?
                        "A static lease accepts at most two DNS addresses." :
                        "A DHCP pool accepts at most four DNS addresses.", e)) return false;
    for (size_t i = 0; i < json_object_array_length(array); i++)
        if (!ipv4_unicast(json_object_get_string(json_object_array_get_idx(array, i))))
            return invalid(e, "DHCPv4 DNS entries must be usable unicast IPv4 addresses.");
    return true;
}

static bool ipv6_relay_master(struct uci_context *ctx, struct uci_package *dhcp,
                              const char *interface, struct api_error *e)
{
    static const char *const modes[] = { "ra", "dhcpv6", "ndp", NULL };
    struct uci_element *el;
    struct uci_section *master = NULL;
    if (interface && uci_lookup_section(ctx, dhcp, interface))
        return fail(e, 409, "unsupported_ipv6_relay", "The selected DHCP section name is already in use.");
    uci_foreach_element(&dhcp->sections, el) {
        struct uci_section *section = uci_to_section(el);
        if (uci_lookup_option(ctx, section, "r3g_ipv6_relay")) {
            if (master || !ipv6_relay_master_interface(ctx, section))
                return fail(e, 409, "unsupported_ipv6_relay",
                            "The managed DHCPv6 relay master configuration is ambiguous.");
            master = section;
        } else if (interface && !strcmp(section->type, "dhcp")) {
            const char *bound = option(ctx, section, "interface", section->e.name);
            if (!strcmp(bound, interface) || !strcmp(section->e.name, interface))
                return fail(e, 409, "unsupported_ipv6_relay",
                            "An external DHCP section already uses the selected IPv6 uplink.");
            if (option_bool(ctx, section, "master", false))
                return fail(e, 409, "unsupported_ipv6_relay",
                            "An external IPv6 relay master would conflict with the selected uplink.");
            if (!strcmp(section->e.name, "lan")) {
                if (uci_lookup_option(ctx, section, "ifname") || uci_lookup_option(ctx, section, "networkid"))
                    return fail(e, 409, "unsupported_ipv6_relay",
                                "The LAN DHCP section has an external device binding.");
                continue;
            }
            if (!strcmp(bound, "lan"))
                return fail(e, 409, "unsupported_ipv6_relay", "An external DHCP section already uses LAN.");
            for (size_t i = 0; modes[i]; i++) {
                const char *mode = option(ctx, section, modes[i], "disabled");
                if (!strcmp(mode, "relay") || !strcmp(mode, "hybrid"))
                    return fail(e, 409, "unsupported_ipv6_relay",
                                "Another DHCP section is configured for IPv6 relay or hybrid mode.");
            }
        }
    }
    if (!interface) return !master || delete_section(ctx, master, e);
    if (!master) {
        if (uci_add_section(ctx, dhcp, "dhcp", &master) != UCI_OK)
            return fail(e, 500, "uci_set_failed", "Cannot create the DHCPv6 relay master section.");
    }
    return set_option(ctx, master, "r3g_ipv6_relay", "1", e) &&
           set_option(ctx, master, "interface", interface, e) &&
           set_option(ctx, master, "master", "1", e) &&
           set_option(ctx, master, "ra", "relay", e) &&
           set_option(ctx, master, "dhcpv6", "relay", e) &&
           set_option(ctx, master, "ndp", "relay", e);
}

static bool copy_option_value(struct uci_context *ctx, struct uci_section *source,
                              const char *source_key, struct uci_section *target,
                              const char *target_key, struct api_error *e)
{
    struct uci_option *value = uci_lookup_option(ctx, source, source_key);
    struct uci_element *el;
    if (!delete_option(ctx, target, target_key, e)) return false;
    if (!value) return true;
    if (value->type == UCI_TYPE_STRING)
        return set_option(ctx, target, target_key, value->v.string, e);
    uci_foreach_element(&value->v.list, el)
        if (!add_list(ctx, target, target_key, el->name, e)) return false;
    return true;
}

struct ipv6_wan_edit {
    bool enabled;
    const char *mode, *prefix, *duid, *ipaddr, *gateway;
    uint64_t prefixlen;
    json_object *dns;
    char saved_ipaddr[INET6_ADDRSTRLEN], saved_prefixlen[4];
};

static bool ipv6_wan_literal(const char *value)
{
    struct in6_addr address;
    return ipv6_unicast(value) && inet_pton(AF_INET6, value, &address) == 1 &&
           !IN6_IS_ADDR_V4MAPPED(&address);
}

static bool ipv6_wan_fields(struct uci_context *ctx, json_object *body, struct uci_section *saved,
                            const char *name, struct ipv6_wan_edit *w, struct api_error *e)
{
    static const char *const keys[] = {
        "enabled", "interface", "mode", "prefix", "duid", "ipaddr", "prefixlen", "gateway", "dns", NULL
    };
    const char *interface, *prefixlen;
    ipv6_wan_address(ctx, saved, w->saved_ipaddr, w->saved_prefixlen);
    if (!object_keys(body, keys, e) ||
        !bool_field(body, "enabled", w->enabled, &w->enabled, e) ||
        !string_field(body, "interface", name, &interface, e) ||
        !string_field(body, "mode", w->mode, &w->mode, e) ||
        !string_field(body, "prefix", ipv6_wan_prefix(ctx, saved), &w->prefix, e) ||
        !string_field(body, "duid", *option(ctx, saved, "clientid", "") ? "random" : "default", &w->duid, e) ||
        !string_field(body, "ipaddr", w->saved_ipaddr, &w->ipaddr, e) ||
        !string_field(body, "prefixlen", w->saved_prefixlen, &prefixlen, e) ||
        !string_field(body, "gateway", option(ctx, saved, "ip6gw", ""), &w->gateway, e)) return false;
    if (strcmp(interface, name)) return invalid(e, "Choose the fixed logical IPv6 interface for this WAN.");
    if (strcmp(w->mode, "dhcpv6") && strcmp(w->mode, "static") && strcmp(w->mode, "relay"))
        return invalid(e, "IPv6 WAN access must be dhcpv6, relay or static.");
    if (strcmp(w->prefix, "auto") && strcmp(w->prefix, "60") && strcmp(w->prefix, "62") && strcmp(w->prefix, "64"))
        return invalid(e, "Requested IPv6 prefix length must be automatic, 60, 62 or 64.");
    if (strcmp(w->duid, "default") && strcmp(w->duid, "random"))
        return invalid(e, "IPv6 client DUID must be default or random.");
    if (w->enabled && json_object_object_get_ex(body, "dns", &w->dns) && !json_ipv6_dns_valid(w->dns, e)) return false;
    if (w->enabled && !strcmp(w->mode, "static") &&
        (!ipv6_wan_literal(w->ipaddr) || !decimal(prefixlen, 128, &w->prefixlen) || !w->prefixlen ||
         (*w->gateway && !ipv6_wan_literal(w->gateway))))
        return invalid(e, "Static IPv6 WAN requires an address, prefix length and valid optional gateway.");
    return true;
}

static bool ipv6_wan_options(struct uci_context *ctx, struct uci_section *s,
                             const struct ipv6_wan_edit *w, const char *dns_key,
                             bool keep_duid, struct api_error *e)
{
    if (!strcmp(w->mode, "static")) {
        char address[INET6_ADDRSTRLEN + 5];
        snprintf(address, sizeof(address), "%s/%u", w->ipaddr, (unsigned)w->prefixlen);
        if (!set_option(ctx, s, "ip6addr", address, e) ||
            !delete_option(ctx, s, "clientid", e)) return false;
        if (*w->gateway ? !set_option(ctx, s, "ip6gw", w->gateway, e) : !delete_option(ctx, s, "ip6gw", e))
            return false;
    } else {
        if (!delete_option(ctx, s, "ip6addr", e) || !delete_option(ctx, s, "ip6gw", e)) return false;
        if (!strcmp(w->duid, "random")) {
            if (!keep_duid || !*option(ctx, s, "clientid", "")) {
                char random[33], duid[37];
                if (!random_hex(random, 16)) return fail(e, 500, "random_failed", "Cannot create a random DHCPv6 DUID.");
                snprintf(duid, sizeof(duid), "0004%s", random);
                if (!set_option(ctx, s, "clientid", duid, e)) return false;
            }
        } else if (!delete_option(ctx, s, "clientid", e)) return false;
    }
    return !w->dns || replace_list(ctx, s, dns_key, w->dns, e);
}

static bool prepare_ipv6(struct uci_context *ctx, json_object *body,
                         struct changes *ch, struct api_error *e)
{
    static const char *const topkeys[] = { "wan", "wan2", "lan", NULL };
    static const char *const lankeys[] = {
        "enabled", "mode", "type", "interface", "prefix", "ra_bind", "dns", "ipaddr", "uplink", NULL
    };
    struct uci_package *network, *dhcp, *firewall = NULL;
    struct uci_section *wan, *wan6, *wan2v6, *lan, *dhcp_lan;
    struct ipv6_wan_edit first = { .enabled = true, .mode = "dhcpv6" }, second = {0};
    const char *lan_ip, *lan_mask;
    json_object *w, *w2 = NULL, *l, *dns;
    json_object *wan_enabled_value, *lan_enabled_value;
    const char *uplink, *relay_interface = NULL, *old_second_mode;
    const char *lan_mode, *lan_type, *lan_interface, *lan_prefix, *lan_ip6;
    const char *ra_bind;
    bool lan_enabled, edit_second, bind_lan, relay_first, relay_second;
    if (!object_keys(body, topkeys, e) ||
        !json_object_object_get_ex(body, "wan", &w) ||
        !json_object_object_get_ex(body, "lan", &l) ||
        !json_object_object_get_ex(w, "enabled", &wan_enabled_value) ||
        !object_keys(l, lankeys, e) ||
        !json_object_object_get_ex(l, "enabled", &lan_enabled_value))
        return invalid(e, "IPv6 WAN and LAN objects are required.");
    if (!(network = load_package(ctx, "network", e)) ||
        !(dhcp = load_package(ctx, "dhcp", e)) ||
        !lan_address(ctx, network, &lan_ip, &lan_mask, e)) return false;
    (void)lan_mask;
    snprintf(ch->lan_ip, sizeof(ch->lan_ip), "%s", lan_ip);
    wan = named_section(ctx, network, "wan", "interface");
    wan6 = named_section(ctx, network, "wan6", "interface");
    wan2v6 = named_section(ctx, network, "wan2v6", "interface");
    lan = named_section(ctx, network, "lan", "interface");
    dhcp_lan = named_section(ctx, dhcp, "lan", "dhcp");
    if (!wan || !wan6 || !lan || !dhcp_lan)
        return fail(e, 409, "unsupported_ipv6", "Existing wan, wan6, lan and dhcp.lan sections are required.");
    edit_second = json_object_object_get_ex(body, "wan2", &w2);
    second.enabled = wan2v6 && !option_bool(ctx, wan2v6, "disabled", true);
    old_second_mode = ipv6_wan_mode(ctx, wan2v6, ipv6_relay_master_present(ctx, dhcp, "wan2v6"));
    second.mode = old_second_mode;
    if (!ipv6_wan_fields(ctx, w, NULL, "wan6", &first, e) ||
        (edit_second && !ipv6_wan_fields(ctx, w2, wan2v6, "wan2v6", &second, e)) ||
        !bool_field(l, "enabled", true, &lan_enabled, e) ||
        !string_field(l, "uplink", option(ctx, lan, "r3g_ipv6_uplink", "wan"), &uplink, e) ||
        !string_field(l, "mode", "both", &lan_mode, e) ||
        !string_field(l, "type", "auto", &lan_type, e) ||
        !string_field(l, "interface", "lan", &lan_interface, e) ||
        !string_field(l, "prefix", "auto", &lan_prefix, e) ||
        !string_field(l, "ipaddr", "", &lan_ip6, e) ||
        !string_field(l, "ra_bind", lan_interface, &ra_bind, e)) return false;
    if (strcmp(lan_interface, "lan")) return invalid(e, "Only the existing LAN interface is supported.");
    bool use_second = !strcmp(uplink, "wan2");
    if (!use_second && strcmp(uplink, "wan")) return invalid(e, "Choose WAN1 or WAN2 for IPv6.");
    if ((use_second || edit_second || second.enabled) && !*wan2_port(ctx, network))
        return fail(e, 409, "wan2_ipv6_unavailable", "Enable and verify managed WAN2 before assigning IPv6 to it.");
    if (use_second && lan_enabled && !second.enabled)
        return invalid(e, "LAN on WAN2 requires an enabled WAN2 IPv6 uplink.");
    relay_first = first.enabled && !strcmp(first.mode, "relay");
    relay_second = second.enabled && !strcmp(second.mode, "relay");
    if (relay_first && relay_second) return invalid(e, "Only one IPv6 WAN relay may be enabled.");
    if (use_second ? relay_first : relay_second)
        return invalid(e, "An enabled IPv6 relay must use the uplink selected for LAN.");
    if (*ra_bind && (!v_identifier(ra_bind) || strcmp(ra_bind, lan_interface)))
        return invalid(e, "RA advertisements can only bind to the same LAN interface as this DHCPv6 configuration.");
    if (lan_enabled && strcmp(lan_mode, "stateful") && strcmp(lan_mode, "stateless") && strcmp(lan_mode, "both"))
        return invalid(e, "LAN DHCPv6 mode must be stateful, stateless or both.");
    if (lan_enabled && strcmp(lan_type, "auto") && strcmp(lan_type, "static") && strcmp(lan_type, "relay"))
        return invalid(e, "LAN IPv6 configuration type must be auto, static or relay.");
    if (lan_enabled) {
        bool lan_relay = !strcmp(lan_type, "relay");
        if (lan_relay != (use_second ? relay_second : relay_first))
            return invalid(e, "LAN relay requires relay mode on the selected enabled IPv6 uplink.");
        if (lan_relay) {
            if (!*ra_bind) return invalid(e, "IPv6 relay mode requires RA relay to be bound to LAN.");
            relay_interface = use_second ? "wan2v6" : "wan6";
        }
    }
    if (lan_enabled && strcmp(lan_prefix, "auto") && strcmp(lan_prefix, "60") &&
        strcmp(lan_prefix, "62") && strcmp(lan_prefix, "64"))
        return invalid(e, "LAN IPv6 prefix length must be automatic, 60, 62 or 64.");
    if (lan_enabled && json_object_object_get_ex(l, "dns", &dns) && !json_ipv6_dns_valid(dns, e)) return false;
    if (lan_enabled && !strcmp(lan_type, "static") &&
        (!ipv6_unicast(lan_ip6) || (strcmp(lan_prefix, "60") && strcmp(lan_prefix, "62") &&
                             strcmp(lan_prefix, "64"))))
        return invalid(e, "Static LAN IPv6 requires a valid unicast address and prefix length 60, 62 or 64.");
    if (lan_enabled && strcmp(lan_type, "static") && *lan_ip6)
        return invalid(e, "Automatic or relay LAN IPv6 mode must not include a static address.");
    if (!ipv6_relay_master(ctx, dhcp, relay_interface, e)) return false;
    if (edit_second && (second.enabled || wan2v6 || strcmp(second.mode, "dhcpv6") || strcmp(second.prefix, "auto"))) {
        bool mode_changed = strcmp(second.mode, old_second_mode) != 0;
        firewall = load_package(ctx, "firewall", e);
        if (!firewall || !w2_ipv6_prepare(ctx, network, firewall, second.enabled, second.mode, second.prefix, e))
            return false;
        wan2v6 = named_section(ctx, network, "wan2v6", "interface");
        if (!wan2v6) return fail(e, 500, "uci_set_failed", "Cannot find the prepared WAN2 IPv6 interface.");
        /* Neither DHCPv6 peer DNS nor the manually entered WAN2 DNS may
         * contribute to the shared router resolver. */
        if (second.enabled) {
            if (!ipv6_wan_options(ctx, wan2v6, &second, "r3g_dns", true, e)) return false;
        } else if (mode_changed &&
                   (!delete_option(ctx, wan2v6, "ip6addr", e) || !delete_option(ctx, wan2v6, "ip6gw", e) ||
                    (!strcmp(second.mode, "static") && !delete_option(ctx, wan2v6, "clientid", e)))) return false;
    }
    bind_lan = edit_second || second.enabled || json_object_object_get_ex(l, "uplink", &dns) ||
               uci_lookup_option(ctx, lan, "r3g_ipv6_uplink");
    if (bind_lan) {
        if (!set_option(ctx, lan, "r3g_ipv6_uplink", uplink, e) ||
            !delete_option(ctx, lan, "ip6class", e) ||
            (!strcmp(lan_type, "auto") &&
             !add_list(ctx, lan, "ip6class", use_second ? "wan2v6" : "wan6", e))) return false;
    }
    if (first.enabled) {
        bool dynamic = strcmp(first.mode, "static") != 0;
        if (!set_option(ctx, wan6, "disabled", "0", e) ||
            !wan6_sync(ctx, network, wan, option(ctx, wan, "proto", "dhcp"),
                       option(ctx, wan, "device", ""), true, e) ||
            (!strcmp(first.mode, "relay") ? !set_option(ctx, wan6, "r3g_ipv6_saved_mode", "relay", e) :
                                           !delete_option(ctx, wan6, "r3g_ipv6_saved_mode", e)) ||
            !set_option(ctx, wan6, "proto", dynamic ? "dhcpv6" : "static", e) ||
            !set_option(ctx, wan6, "reqprefix", !strcmp(first.mode, "dhcpv6") ? first.prefix : "no", e) ||
            !ipv6_wan_options(ctx, wan6, &first, "dns", false, e)) return false;
    } else {
        if (!set_option(ctx, wan6, "disabled", "1", e) ||
            !set_option(ctx, wan, "ipv6", "0", e) ||
            !set_option(ctx, wan6, "r3g_ipv6_saved_mode", first.mode, e)) return false;
    }
    if (lan_enabled) {
        if (!strcmp(option(ctx, lan, "r3g_ipv6_lan_disabled", ""), "1") &&
            !has_key(l, "dns") && strcmp(lan_type, "relay")) {
            json_object *saved_dns = json_object_new_array();
            if (!saved_dns) return fail(e, 500, "out_of_memory", "Cannot restore LAN IPv6 DNS.");
            option_array(ctx, dhcp_lan, "r3g_ipv6_saved_dns", saved_dns);
            bool restored = json_ipv6_dns_valid(saved_dns, e) && replace_list(ctx, dhcp_lan, "dns", saved_dns, e);
            json_object_put(saved_dns);
            if (!restored) return false;
        }
        if (!set_option(ctx, lan, "ipv6", "auto", e) ||
            !delete_option(ctx, lan, "r3g_ipv6_lan_disabled", e)) return false;
        /* netifd needs ip6assign in addition to ip6class for managed
         * automatic assignment. Relay takes its prefix from upstream RA. */
        if (!strcmp(lan_type, "auto") || (!bind_lan && !strcmp(lan_type, "relay"))) {
            const char *existing = option(ctx, lan, "ip6assign", "");
            uint64_t previous;
            char default_assignment[4] = "64";
            const char *assignment = lan_prefix;
            if (!strcmp(lan_prefix, "auto"))
                assignment = decimal(existing, 128, &previous) && previous > 0 ? existing : default_assignment;
            if (!set_option(ctx, lan, "ip6assign", assignment, e)) return false;
        } else if (!delete_option(ctx, lan, "ip6assign", e)) return false;
        if (!strcmp(lan_type, "static")) {
            char value[INET6_ADDRSTRLEN + 6];
            snprintf(value, sizeof(value), "%s/%s", lan_ip6, lan_prefix);
            if (!set_option(ctx, lan, "ip6addr", value, e)) return false;
        } else if (!delete_option(ctx, lan, "ip6addr", e)) return false;
        if (!set_option(ctx, dhcp_lan, "interface", lan_interface, e) ||
            !set_option(ctx, dhcp_lan, "dhcpv6",
                !strcmp(lan_type, "relay") ? "relay" :
                !strcmp(lan_mode, "stateless") ? "disabled" : "server", e) ||
            !set_option(ctx, dhcp_lan, "ra",
                !*ra_bind ? "disabled" : !strcmp(lan_type, "relay") ? "relay" : "server", e) ||
            !set_option(ctx, dhcp_lan, "ndp", !strcmp(lan_type, "relay") ? "relay" : "disabled", e) ||
            !set_option(ctx, dhcp_lan, "ra_slaac",
                (!strcmp(lan_mode, "stateless") || !strcmp(lan_mode, "both")) ? "1" : "0", e))
            return false;
        if (!delete_option(ctx, dhcp_lan, "upstream", e)) return false;
        if (!strcmp(lan_mode, "both") || !strcmp(lan_mode, "stateful")) {
            if (!delete_option(ctx, dhcp_lan, "ra_flags", e)) return false;
            if (!add_list(ctx, dhcp_lan, "ra_flags", "managed-config", e) ||
                (!strcmp(lan_mode, "both") && !add_list(ctx, dhcp_lan, "ra_flags", "other-config", e)))
                return false;
        } else if (!delete_option(ctx, dhcp_lan, "ra_flags", e) ||
                   !add_list(ctx, dhcp_lan, "ra_flags", "other-config", e)) return false;
        if (json_object_object_get_ex(l, "dns", &dns) && !replace_list(ctx, dhcp_lan, "dns", dns, e))
            return false;
        {
            static const char *const saved[] = {
                "r3g_ipv6_saved_dhcpv6", "r3g_ipv6_saved_ra", "r3g_ipv6_saved_ndp",
                "r3g_ipv6_saved_ra_slaac", "r3g_ipv6_saved_ra_flags", "r3g_ipv6_saved_dns", NULL
            };
            for (size_t i = 0; saved[i]; i++)
                if (!delete_option(ctx, dhcp_lan, saved[i], e)) return false;
        }
    } else {
        if (strcmp(option(ctx, lan, "r3g_ipv6_lan_disabled", ""), "1")) {
            static const char *const source[] = { "dhcpv6", "ra", "ndp", "ra_slaac", "ra_flags", NULL };
            static const char *const saved[] = {
                "r3g_ipv6_saved_dhcpv6", "r3g_ipv6_saved_ra", "r3g_ipv6_saved_ndp",
                "r3g_ipv6_saved_ra_slaac", "r3g_ipv6_saved_ra_flags", NULL
            };
            for (size_t i = 0; source[i]; i++)
                if (!copy_option_value(ctx, dhcp_lan, source[i], dhcp_lan, saved[i], e)) return false;
            if (!copy_option_value(ctx, dhcp_lan, "dns", dhcp_lan,
                                   "r3g_ipv6_saved_dns", e)) return false;
        }
        if (!set_option(ctx, lan, "r3g_ipv6_lan_disabled", "1", e) ||
            !set_option(ctx, lan, "ipv6", "0", e) ||
            !set_option(ctx, dhcp_lan, "dhcpv6", "disabled", e) ||
            !set_option(ctx, dhcp_lan, "ra", "disabled", e) ||
            !set_option(ctx, dhcp_lan, "ndp", "disabled", e) ||
            !delete_option(ctx, dhcp_lan, "dns", e)) return false;
    }
    if (firewall) ch->packages[ch->count++] = firewall;
    ch->packages[ch->count++] = network;
    ch->packages[ch->count++] = dhcp;
    return true;
}

/* Pinned swconfig's swlib_map_settings ignores UCI lists. Recognize the
 * previous UI's list form for migration only. Never turn arbitrary list
 * entries into active hardware memberships when saving another VLAN. */
static bool switch_port_collect(const char *word, size_t length, unsigned *seen)
{
    unsigned bit;
    if (length == 2 && !memcmp(word, "6t", 2)) bit = 1U << 6;
    else if (length == 1 && *word >= '1' && *word <= '3') bit = 1U << (*word - '0');
    else return false;
    if (*seen & bit) return false;
    *seen |= bit;
    return true;
}

static bool switch_ports_supported(struct uci_context *ctx, struct uci_section *s)
{
    struct uci_option *o = uci_lookup_option(ctx, s, "ports");
    const char *vlan = option(ctx, s, "vlan", "");
    unsigned seen = 0;
    /* swconfig parses vlan in base 0; our VLAN IDs are decimal. */
    if (!o || *vlan == '0' || (uci_lookup_option(ctx, s, "vid") &&
                               strcmp(option(ctx, s, "vid", ""), vlan))) return false;
    if (o->type == UCI_TYPE_STRING) {
        const char *p = o->v.string;
        while (*p) {
            p += strspn(p, " \t\r\n");
            if (!*p) break;
            size_t n = strcspn(p, " \t\r\n");
            if (!switch_port_collect(p, n, &seen)) return false;
            p += n;
        }
    } else if (o->type == UCI_TYPE_LIST) {
        struct uci_element *el;
        uci_foreach_element(&o->v.list, el)
            if (!switch_port_collect(el->name, strlen(el->name), &seen)) return false;
    }
    return (seen & (1U << 6)) != 0;
}

static bool device_ports_replace(struct uci_context *ctx, struct uci_section *device,
                                 const char *remove, const char *add,
                                 struct api_error *e)
{
    struct uci_option *o = uci_lookup_option(ctx, device, "ports");
    char entries[32][64];
    size_t count = 0;
    bool inserted = false;
    if (o) {
        if (o->type == UCI_TYPE_STRING) {
            const char *p = o->v.string;
            while (*p) {
                const char *start;
                size_t n;
                while (isspace((unsigned char)*p)) p++;
                start = p;
                while (*p && !isspace((unsigned char)*p)) p++;
                n = (size_t)(p - start);
                if (!n) continue;
                if (n >= sizeof(entries[0]) || count == 32)
                    return fail(e, 409, "unsupported_vlan", "The LAN bridge port list is outside the supported size.");
                memcpy(entries[count], start, n); entries[count++][n] = 0;
            }
        } else {
            struct uci_element *el;
            uci_foreach_element(&o->v.list, el) {
                if (strlen(el->name) >= sizeof(entries[0]) || count == 32)
                    return fail(e, 409, "unsupported_vlan", "The LAN bridge port list is outside the supported size.");
                snprintf(entries[count++], sizeof(entries[0]), "%s", el->name);
            }
        }
    }
    if (!delete_option(ctx, device, "ports", e)) return false;
    for (size_t i = 0; i < count; i++) {
        if (!strcmp(entries[i], remove)) {
            if (add && !inserted) {
                if (!add_list(ctx, device, "ports", add, e)) return false;
                inserted = true;
            }
            continue;
        }
        if (!add_list(ctx, device, "ports", entries[i], e)) return false;
    }
    return inserted || !add || add_list(ctx, device, "ports", add, e);
}

static struct uci_section *device_section(struct uci_context *ctx, struct uci_package *p,
                                          const char *name, const char *type, bool *ambiguous)
{
    struct uci_element *el;
    struct uci_section *found = NULL;
    *ambiguous = false;
    uci_foreach_element(&p->sections, el) {
        struct uci_section *s = uci_to_section(el);
        if (!strcmp(s->type, "device") && !strcmp(option(ctx, s, "name", ""), name) &&
            (!type || !strcmp(option(ctx, s, "type", ""), type))) {
            if (found) { *ambiguous = true; return NULL; }
            found = s;
        }
    }
    return found;
}

static bool replace_exact_option(struct uci_context *ctx, struct uci_section *s,
                                 const char *key, const char *remove_a, const char *remove_b,
                                 const char *add_a, const char *add_b, struct api_error *e);

static bool vlan_firewall_binding(struct uci_context *ctx, struct uci_package *firewall,
                                  bool separate_lan2, struct api_error *e)
{
    struct uci_element *el;
    struct uci_section *lan_zone = NULL;
    bool assigned_elsewhere = false;
    uci_foreach_element(&firewall->sections, el) {
        struct uci_section *zone = uci_to_section(el);
        if (strcmp(zone->type, "zone")) continue;
        if (!strcmp(option(ctx, zone, "name", ""), "lan")) {
            if (lan_zone && lan_zone != zone)
                return fail(e, 409, "unsupported_vlan",
                            "Multiple firewall LAN zones make VLAN membership ambiguous.");
            lan_zone = zone;
        }
        if (list_has(ctx, zone, "network", "r3g_lan2") &&
            strcmp(option(ctx, zone, "name", ""), "lan")) assigned_elsewhere = true;
    }
    if (assigned_elsewhere)
        return fail(e, 409, "unsupported_vlan",
                    "The LAN2 VLAN interface belongs to a non-LAN firewall zone.");
    if (separate_lan2 && !lan_zone)
        return fail(e, 409, "unsupported_vlan", "An existing LAN firewall zone is required for an isolated LAN2 VLAN.");
    if (!lan_zone) return true;
    if (separate_lan2) {
        if (!list_has(ctx, lan_zone, "network", "r3g_lan2") &&
            !add_list(ctx, lan_zone, "network", "r3g_lan2", e)) return false;
    } else if (!replace_exact_option(ctx, lan_zone, "network", "r3g_lan2", NULL,
                                     NULL, NULL, e)) return false;
    return true;
}

static bool vlan_dhcp_binding_safe(struct uci_context *ctx, struct uci_package *network,
                                   struct uci_package *dhcp,
                                   bool separate_lan2, const char *ip, const char *mask,
                                   struct api_error *e)
{
    struct uci_element *el;
    struct uci_section *lan = named_section(ctx, network, "lan", "interface");
    struct uci_section *lan2_vlan;
    bool lan1_ambiguous, lan2_ambiguous;
    char lan_device[64] = "", lan2_device[32] = "";
    if (!lan || !device_name(ctx, network, lan, lan_device, sizeof(lan_device), 0))
        return fail(e, 409, "unsupported_vlan",
                    "The existing LAN interface device cannot be identified safely.");
    (void)vlan_for_port(ctx, network, physical_switch_port(0), &lan1_ambiguous);
    lan2_vlan = vlan_for_port(ctx, network, physical_switch_port(1), &lan2_ambiguous);
    if (lan1_ambiguous || lan2_ambiguous)
        return fail(e, 409, "unsupported_vlan",
                    "The existing LAN1/LAN2 switch VLAN mapping is ambiguous.");
    if (lan2_vlan) {
        int64_t vid = option_integer(ctx, lan2_vlan, "vlan", -1);
        if (vid < 1 || vid > 4094)
            return fail(e, 409, "unsupported_vlan",
                        "The existing LAN2 switch VLAN has an invalid VLAN ID.");
        snprintf(lan2_device, sizeof(lan2_device), "eth0.%lld", (long long)vid);
    }
    uci_foreach_element(&dhcp->sections, el) {
        struct uci_section *pool = uci_to_section(el);
        struct uci_section *iface = NULL;
        const char *binding;
        char device[64] = "";
        bool on_lan2 = false;
        if (strcmp(pool->type, "dhcp") ||
            option_bool(ctx, pool, "ignore", false)) continue;
        binding = option(ctx, pool, "interface", "");
        if (!strcmp(binding, "r3g_lan2") || !strcmp(binding, "lan2")) {
            on_lan2 = true;
            iface = named_section(ctx, network, binding, "interface");
        } else if (strcmp(binding, "lan")) {
            iface = named_section(ctx, network, binding, "interface");
            if (!iface || !device_name(ctx, network, iface, device, sizeof(device), 0))
                return fail(e, 409, "unsupported_vlan",
                            "An active DHCP service has an unverified network interface.");
            on_lan2 = !strcmp(device, lan_device) ||
                      (*lan2_device && !strcmp(device, lan2_device));
        }
        if (!on_lan2) continue;
        if (!separate_lan2)
            return fail(e, 409, "unsupported_vlan",
                        "Disable or remove the active LAN2 DHCP server before sharing or disabling its VLAN.");
        if (!iface || strcmp(option(ctx, iface, "ipaddr", ""), ip) ||
            strcmp(option(ctx, iface, "netmask", ""), mask))
            return fail(e, 409, "unsupported_vlan",
                        "Disable or update the active LAN2 DHCP server before changing its VLAN subnet.");
    }
    return true;
}

static bool prepare_vlan(struct uci_context *ctx, json_object *body,
                         struct changes *ch, struct api_error *e)
{
    /* No mutation, load, service call or swconfig fallback before this gate. */
    return fail(e, 409, "dsa_vlan_read_only", "DSA VLAN ID editing is not supported. The port-role page is read-only.");
    static const char *const topkeys[] = { "ports", NULL };
    static const char *const keys[] = { "id", "enabled", "vid", "ipaddr", "netmask", "macaddr", NULL };
    struct vlan_entry {
        const char *id, *ip, *mask, *mac;
        int64_t vid;
        bool enabled;
        struct uci_section *section;
    } entries[3];
    struct uci_package *network, *http, *firewall, *dhcp;
    struct uci_section *iface, *lan_bridge, *current_lan_vlan;
    struct uci_element *el;
    json_object *array;
    const char *old_lan_ip, *old_lan_mask;
    size_t count;
    bool lan_changed, ambiguous, lan1_ambiguous, lan2_ambiguous, wan_ambiguous;
    bool shared_lan2, separate_lan2;
    char original_lan_ip[INET_ADDRSTRLEN], original_lan_mask[INET_ADDRSTRLEN];
    char old_lan_device[64], new_lan_device[32];
    if (!object_keys(body, topkeys, e) ||
        !json_object_object_get_ex(body, "ports", &array) || !array ||
        !json_object_is_type(array, json_type_array) ||
        (count = json_object_array_length(array)) != 3)
        return invalid(e, "Supply exactly the three R3G v1 ports: lan1, lan2 and wan.");
    if (!(network = load_package(ctx, "network", e)) ||
        !lan_address(ctx, network, &old_lan_ip, &old_lan_mask, e)) return false;
    if (uci_lookup_section(ctx, network, "wan2") || uci_lookup_section(ctx, network, "r3g_wan2_vlan"))
        return fail(e, 409, "wan2_in_use", "Disable WAN2 before editing switch VLANs.");
    /* The VLAN writes below can replace the UCI options backing these pointers. */
    snprintf(original_lan_ip, sizeof(original_lan_ip), "%s", old_lan_ip);
    snprintf(original_lan_mask, sizeof(original_lan_mask), "%s", old_lan_mask);
    if (!vlan_layout_unique(ctx, network, e)) return false;
    iface = named_section(ctx, network, "lan", "interface");
    if (!iface || !device_name(ctx, network, iface, old_lan_device, sizeof(old_lan_device), 0))
        return fail(e, 409, "unsupported_vlan", "The existing LAN interface device is not supported.");
    lan_bridge = device_section(ctx, network, old_lan_device, "bridge", &ambiguous);
    current_lan_vlan = vlan_for_port(ctx, network, physical_switch_port(0), &lan1_ambiguous);
    (void)vlan_for_port(ctx, network, physical_switch_port(1), &lan2_ambiguous);
    (void)vlan_for_port(ctx, network, physical_switch_port(2), &wan_ambiguous);
    if (ambiguous || lan1_ambiguous || lan2_ambiguous || wan_ambiguous ||
        !lan_bridge || !current_lan_vlan)
        return fail(e, 409, "unsupported_vlan", "The existing LAN bridge or switch VLAN cannot be identified safely.");
    snprintf(new_lan_device, sizeof(new_lan_device), "eth0.%lld",
             (long long)option_integer(ctx, current_lan_vlan, "vlan", -1));
    if (!list_has(ctx, lan_bridge, "ports", new_lan_device))
        return fail(e, 409, "unsupported_vlan", "The LAN bridge does not contain its current switch VLAN device.");
    for (size_t i = 0; i < 3; i++) {
        json_object *item = json_object_array_get_idx(array, i);
        const char *id;
        entries[i].section = NULL;
        if (!object_keys(item, keys, e) ||
            !string_field(item, "id", "", &id, e) ||
            !int_field(item, "vid", 0, &entries[i].vid, e) ||
            !string_field(item, "ipaddr", "", &entries[i].ip, e) ||
            !string_field(item, "netmask", "", &entries[i].mask, e) ||
            !string_field(item, "macaddr", "", &entries[i].mac, e) ||
            !bool_field(item, "enabled", true, &entries[i].enabled, e)) return false;
        if (strcmp(id, physical_name(i)) || entries[i].vid < 1 || entries[i].vid > 4094)
            return invalid(e, "Port order/ID or VLAN ID is invalid.");
        entries[i].id = id;
        if ((*entries[i].ip || *entries[i].mask) &&
            !v_lan_pair(entries[i].ip, entries[i].mask))
            return invalid(e, "VLAN port IPv4 address/mask must be a valid pair and MAC must be unicast.");
        if (*entries[i].mac && !v_mac(entries[i].mac))
            return invalid(e, "VLAN port MAC must be a valid unicast address.");
        if (entries[i].enabled && i == 0 && !v_lan_pair(entries[i].ip, entries[i].mask))
            return invalid(e, "The enabled LAN1 management VLAN requires a valid IPv4 address and subnet mask.");
    }
    shared_lan2 = entries[0].enabled && entries[1].enabled &&
                  entries[0].vid == entries[1].vid;
    separate_lan2 = entries[1].enabled && !shared_lan2;
    if (shared_lan2) {
        if ((*entries[1].ip || *entries[1].mask) &&
            (strcmp(entries[1].ip, entries[0].ip) ||
             strcmp(entries[1].mask, entries[0].mask)))
            return invalid(e, "LAN1 and LAN2 sharing one VLAN must use the same router IPv4 address and mask.");
        entries[1].ip = entries[0].ip;
        entries[1].mask = entries[0].mask;
    } else if (separate_lan2 && !v_lan_pair(entries[1].ip, entries[1].mask)) {
        return invalid(e, "A separate enabled LAN2 VLAN requires its own IPv4 address and subnet mask.");
    }
    if (!lan_arp_valid(ctx, network, "r3g_lan2", separate_lan2 ? entries[1].ip : NULL,
                       entries[1].mask, e)) return false;
    if (entries[2].enabled) {
        struct uci_section *wan = named_section(ctx, network, "wan", "interface");
        const char *gateway = option(ctx, wan, "gateway", "");
        if (!*entries[2].ip && !strcmp(option(ctx, wan, "proto", ""), "static")) {
            const char *ip = option(ctx, wan, "ipaddr", ""), *mask = option(ctx, wan, "netmask", "");
            if (!v_lan_pair(ip, mask) || ipv4_subnets_overlap(ip, mask, entries[0].ip, entries[0].mask) ||
                (separate_lan2 && ipv4_subnets_overlap(ip, mask, entries[1].ip, entries[1].mask)))
                return invalid(e, "Check the retained static WAN address for overlap with the LAN VLANs.");
        } else if (*entries[2].ip && *gateway && !host_ip_valid(gateway, entries[2].ip, entries[2].mask))
            return invalid(e, "Update the static WAN address and gateway together in Network settings first.");
    }
    for (size_t i = 0; i < 3; i++) {
        for (size_t j = 0; j < i; j++) {
            if (entries[i].enabled && entries[j].enabled && entries[i].vid == entries[j].vid &&
                !(i == 1 && j == 0 && shared_lan2))
                return invalid(e, "Only LAN1 and LAN2 may share a VLAN; WAN and routed VLANs must remain distinct.");
            if (entries[i].enabled && entries[j].enabled &&
                *entries[i].ip && *entries[j].ip && entries[i].vid != entries[j].vid) {
                uint32_t mi = ipv4_number(entries[i].mask), mj = ipv4_number(entries[j].mask);
                if ((ipv4_number(entries[i].ip) & mi) == (ipv4_number(entries[j].ip) & mi) ||
                    (ipv4_number(entries[i].ip) & mj) == (ipv4_number(entries[j].ip) & mj))
                    return invalid(e, "VLAN port IPv4 subnets must not overlap.");
            }
        }
    }
    uci_foreach_element(&network->sections, el) {
        struct uci_section *s = uci_to_section(el);
        if (!strcmp(s->type, "switch_vlan") && !strcmp(option(ctx, s, "device", ""), "switch0") &&
            !switch_ports_supported(ctx, s))
            return fail(e, 409, "unsupported_vlan", "A switch VLAN has unsupported port membership or a conflicting VID.");
    }
    if (!(dhcp = load_package(ctx, "dhcp", e)) ||
        !(firewall = load_package(ctx, "firewall", e)) ||
        !vlan_dhcp_binding_safe(ctx, network, dhcp, separate_lan2,
                                entries[1].ip, entries[1].mask, e) ||
        !vlan_firewall_binding(ctx, firewall, separate_lan2, e)) return false;
    /* All old members were verified above. Retain the tagged CPU on old
     * VLANs and rebuild each selected VLAN as one scalar, including shared LAN. */
    uci_foreach_element(&network->sections, el) {
        struct uci_section *s = uci_to_section(el);
        if (strcmp(s->type, "switch_vlan") || strcmp(option(ctx, s, "device", ""), "switch0"))
            continue;
        if (!set_option(ctx, s, "ports", "6t", e)) return false;
    }
    for (size_t i = 0; i < 3; i++) {
        struct uci_section *vlan = NULL;
        char value[16], device[32], interface_name[32], members[16];
        snprintf(interface_name, sizeof(interface_name),
                 "%s", i == 0 ? "lan" : i == 1 ? "r3g_lan2" : "wan");
        if (!entries[i].enabled) {
            iface = named_section(ctx, network, interface_name, "interface");
            if (iface && !set_option(ctx, iface, "disabled", "1", e)) return false;
            continue;
        }
        if (i == 1 && shared_lan2) {
            iface = named_section(ctx, network, interface_name, "interface");
            if (iface && !set_option(ctx, iface, "disabled", "1", e)) return false;
            continue;
        }
        uci_foreach_element(&network->sections, el) {
            struct uci_section *s = uci_to_section(el);
            if (!strcmp(s->type, "switch_vlan") &&
                !strcmp(option(ctx, s, "device", ""), "switch0") &&
                option_integer(ctx, s, "vlan", -1) == entries[i].vid) {
                if (vlan) return invalid(e, "Requested VLAN ID is already used by another switch VLAN.");
                vlan = s;
            }
        }
        if (!vlan && uci_add_section(ctx, network, "switch_vlan", &vlan) != UCI_OK)
            return fail(e, 500, "uci_set_failed", "Cannot create a switch VLAN.");
        snprintf(value, sizeof(value), "%lld", (long long)entries[i].vid);
        snprintf(device, sizeof(device), "eth0.%lld", (long long)entries[i].vid);
        if (i == 0 && shared_lan2)
            snprintf(members, sizeof(members), "6t %s %s", physical_switch_port(0), physical_switch_port(1));
        else snprintf(members, sizeof(members), "6t %s", physical_switch_port(i));
        if (!set_option(ctx, vlan, "device", "switch0", e) ||
            !set_option(ctx, vlan, "vlan", value, e) ||
            !set_option(ctx, vlan, "ports", members, e)) return false;
        iface = named_section(ctx, network, interface_name, "interface");
        if (!iface) {
            struct uci_ptr rename;
            if (uci_lookup_section(ctx, network, interface_name))
                return fail(e, 409, "unsupported_vlan",
                            "A non-interface section already uses the required LAN2 identifier.");
            if (uci_add_section(ctx, network, "interface", &iface) != UCI_OK)
                return fail(e, 500, "uci_set_failed", "Cannot create a routed VLAN interface.");
            if (i == 1) {
                rename = option_ptr(ctx, iface, NULL, NULL);
                rename.value = interface_name;
                if (uci_rename(ctx, &rename) != UCI_OK)
                    return fail(e, 500, "uci_set_failed", "Cannot assign the stable LAN2 interface identifier.");
            }
        }
        if (i == 0) {
            if (!device_ports_replace(ctx, lan_bridge, new_lan_device, device, e) ||
                !set_option(ctx, iface, "device", old_lan_device, e) ||
                !set_option(ctx, iface, "proto", "static", e) ||
                !set_option(ctx, iface, "ipaddr", entries[i].ip, e) ||
                !set_option(ctx, iface, "netmask", entries[i].mask, e)) return false;
        } else {
            if (i == 2 && !wan6_sync(ctx, network, iface,
                    *entries[i].ip ? "static" : option(ctx, iface, "proto", "dhcp"),
                    device, false, e)) return false;
            if (!set_option(ctx, iface, "device", device, e)) return false;
        }
        if (i == 1 && !*entries[i].ip) {
            if (!set_option(ctx, iface, "proto", "none", e) ||
                !delete_option(ctx, iface, "ipaddr", e) ||
                !delete_option(ctx, iface, "netmask", e)) return false;
        } else if (i == 2 && !*entries[i].ip) {
            /* Preserve WAN DHCP/PPPoE/static mode when only the physical
             * switch VLAN assignment changes. */
        } else if (i != 0 &&
                   (!set_option(ctx, iface, "proto", "static", e) ||
                    !set_option(ctx, iface, "ipaddr", entries[i].ip, e) ||
                    !set_option(ctx, iface, "netmask", entries[i].mask, e))) return false;
        if (!set_option(ctx, iface, "disabled", "0", e) ||
            !set_device_mac(ctx, network, iface, entries[i].mac, e)) return false;
    }
    iface = named_section(ctx, network, "wan", "interface");
    if (iface && !strcmp(option(ctx, iface, "r3g_mtu_managed", ""), "1") &&
        !wan_mtu_sync(ctx, network, iface, e)) return false;
    ch->packages[ch->count++] = firewall;
    {
        struct uci_section *lan = named_section(ctx, network, "lan", "interface");
        if (!lan || !entries[0].enabled)
            return invalid(e, "The lan1 VLAN must remain enabled as the management LAN.");
        if (strcmp(original_lan_ip, entries[0].ip) || strcmp(original_lan_mask, entries[0].mask)) {
            if (!check_lan_pool(ctx, entries[0].ip, entries[0].mask,
                                original_lan_ip, original_lan_mask, NULL, ch, e))
                return false;
            lan_changed = true;
        } else lan_changed = false;
        snprintf(ch->lan_ip, sizeof(ch->lan_ip), "%s", entries[0].ip);
    }
    ch->packages[ch->count++] = network;
    if (lan_changed) {
        char binding[40];
        http = load_package(ctx, "uhttpd", e);
        if (!http) return false;
        iface = named_section(ctx, http, "main", "uhttpd");
        if (!iface) return fail(e, 409, "unsupported_uhttpd", "An existing uhttpd.main section is required.");
        snprintf(binding, sizeof(binding), "%s:443", ch->lan_ip);
        if (!delete_option(ctx, iface, "listen_https", e) ||
            !add_list(ctx, iface, "listen_https", binding, e) ||
            !delete_option(ctx, iface, "listen_http", e)) return false;
        ch->packages[ch->count++] = http;
    }
    return true;
}

static bool channel_valid(const char *s, const char *band)
{
    uint64_t n;
    if (!strcmp(s, "auto")) return strcmp(band, "unknown") != 0;
    if (strlen(s) > 3 || *s == '0' || !decimal(s, 233, &n)) return false;
    if (!strcmp(band, "2g")) return n >= 1 && n <= 14;
    if (!strcmp(band, "5g"))
        return (n >= 36 && n <= 64 && n % 4 == 0) ||
               (n >= 100 && n <= 144 && n % 4 == 0) ||
               (n >= 149 && n <= 177 && (n - 149) % 4 == 0);
    if (!strcmp(band, "6g")) return n >= 1 && n <= 233 && (n - 1) % 4 == 0;
    return false;
}

static bool wifi_ap_mac_options(struct uci_context *ctx, struct uci_section *iface,
                                json_object *item, bool creating,
                                struct api_error *e)
{
    json_object *maclist;
    const char *old_filter, *filter;
    json_object *existing;
    bool filter_present, list_present;
    if (!wifi_macfilter_get(ctx, iface, &old_filter, e)) return false;
    filter_present = json_object_object_get_ex(item, "macfilter", &existing);
    if (filter_present) {
        if (!string_value(existing, &filter, e)) return false;
    } else filter = creating ? "disable" : old_filter;
    if (strcmp(filter, "disable") && strcmp(filter, "allow") && strcmp(filter, "deny"))
        return invalid(e, "Wireless MAC filter must be disable, allow or deny.");
    list_present = json_object_object_get_ex(item, "maclist", &maclist);
    if (!creating) {
        json_object *current = json_object_new_array();
        bool safe = wifi_maclist_get(ctx, iface, current, e);
        json_object_put(current);
        if (!safe) return false;
    }
    if (list_present && !wifi_maclist_json_valid(maclist, e)) return false;
    if (filter_present && !set_option(ctx, iface, "macfilter", filter, e)) return false;
    if (list_present) {
        if (!replace_list(ctx, iface, "maclist", maclist, e)) return false;
    } else if (creating && !delete_option(ctx, iface, "maclist", e)) return false;
    return true;
}

static struct uci_section *wifi_add_ap(struct uci_context *ctx,
                                       struct uci_package *p,
                                       struct uci_section *radio,
                                       json_object *item,
                                       struct api_error *e)
{
    static const char *const keys[] = {
        "id", "ssid", "encryption", "key", "disabled", "macfilter", "maclist", NULL
    };
    struct uci_section *iface = NULL;
    struct uci_ptr ptr;
    const char *id, *ssid, *enc, *key, *filter;
    bool disabled;
    json_object *maclist = NULL;
    if (!object_keys(item, keys, e) ||
        !string_field(item, "id", "", &id, e) ||
        !string_field(item, "ssid", "", &ssid, e) ||
        !string_field(item, "encryption", "psk2", &enc, e) ||
        !string_field(item, "key", "", &key, e) ||
        !string_field(item, "macfilter", "disable", &filter, e) ||
        !bool_field(item, "disabled", false, &disabled, e)) return NULL;
    if (json_object_object_get_ex(item, "maclist", &maclist) &&
        !wifi_maclist_json_valid(maclist, e)) return NULL;
    if (!v_identifier(id) || strncmp(id, "r3g_ap_", 7) ||
        !radio || (strcmp(radio_band(ctx, radio), "2g") &&
                   strcmp(radio_band(ctx, radio), "5g")) ||
        !v_ssid(ssid) ||
        (strcmp(enc, "psk2") && strcmp(enc, "sae-mixed") && strcmp(enc, "none")) ||
        (!strcmp(enc, "none") ? *key != 0 : !v_wifi_key(key, enc)) ||
        (strcmp(filter, "disable") && strcmp(filter, "allow") && strcmp(filter, "deny")))
        { invalid(e, "New APs require an r3g_ap_ identifier, an existing 2.4/5 GHz radio, a valid SSID/security/key and a native MAC filter."); return NULL; }
    if (uci_lookup_section(ctx, p, id)) {
        fail(e, 409, "wifi_interface_conflict",
             "A UCI section already uses the requested new AP identifier.");
        return NULL;
    }
    if (uci_add_section(ctx, p, "wifi-iface", &iface) != UCI_OK) {
        fail(e, 500, "uci_set_failed", "Cannot create a wireless AP section.");
        return NULL;
    }
    ptr = option_ptr(ctx, iface, NULL, id);
    if (uci_rename(ctx, &ptr) != UCI_OK) {
        fail(e, 500, "uci_set_failed", "Cannot name the wireless AP section.");
        return NULL;
    }
    if (!set_option(ctx, iface, "r3g_managed", "1", e) ||
        !set_option(ctx, iface, "device", radio->e.name, e) ||
        !set_option(ctx, iface, "mode", "ap", e) ||
        !set_option(ctx, iface, "network", "lan", e) ||
        !set_option(ctx, iface, "ssid", ssid, e) ||
        !set_option(ctx, iface, "encryption", enc, e) ||
        !set_option(ctx, iface, "disabled", disabled ? "1" : "0", e) ||
        !set_option(ctx, iface, "macfilter", filter, e) ||
        (*key && !set_option(ctx, iface, "key", key, e)) ||
        (!*key && !delete_option(ctx, iface, "key", e)) ||
        (maclist && !replace_list(ctx, iface, "maclist", maclist, e))) return NULL;
    return iface;
}

static bool wifi_combined_validate(struct uci_context *ctx, struct uci_package *p,
                                   json_object *array,
                                   struct wifi_combined_value values[MAX_WIFI_APS_PER_RADIO],
                                   size_t *count, struct api_error *e)
{
    static const char *const keys[] = {
        "id", "interface_2g", "interface_5g", "ssid", "encryption", "key", "disabled", NULL
    };
    *count = 0;
    if (!array || !json_object_is_type(array, json_type_array) ||
        json_object_array_length(array) > MAX_WIFI_APS_PER_RADIO)
        return invalid(e, "At most four dual-band combined Wi-Fi settings are supported.");
    for (size_t i = 0; i < json_object_array_length(array); i++) {
        json_object *item = json_object_array_get_idx(array, i);
        struct wifi_combined_value *value = &values[i];
        struct uci_section *radio_2g, *radio_5g;
        const char *device_2g, *device_5g;
        const char *old_key_2g, *old_key_5g;
        if (!object_keys(item, keys, e) ||
            !string_field(item, "id", "", &value->id, e) ||
            !string_field(item, "interface_2g", "", &value->interface_2g, e) ||
            !string_field(item, "interface_5g", "", &value->interface_5g, e) ||
            !string_field(item, "ssid", "", &value->ssid, e) ||
            !string_field(item, "encryption", "", &value->encryption, e) ||
            !string_field(item, "key", "", &value->key, e) ||
            !bool_field(item, "disabled", false, &value->disabled, e))
            return false;
        if (!v_identifier(value->id) || strncmp(value->id, "r3g_pair_", 9) ||
            !v_identifier(value->interface_2g) || !v_identifier(value->interface_5g) ||
            !strcmp(value->interface_2g, value->interface_5g) || !v_ssid(value->ssid) ||
            (strcmp(value->encryption, "psk2") && strcmp(value->encryption, "sae-mixed") &&
             strcmp(value->encryption, "none")) ||
            (!strcmp(value->encryption, "none") && *value->key) ||
            (*value->key && strcmp(value->encryption, "none") &&
             !v_wifi_key(value->key, value->encryption)))
            return invalid(e, "Combined Wi-Fi settings require valid IDs, SSID, security and key fields.");
        value->ap_2g = named_section(ctx, p, value->interface_2g, "wifi-iface");
        value->ap_5g = named_section(ctx, p, value->interface_5g, "wifi-iface");
        if (!value->ap_2g || !value->ap_5g ||
            !lan_ap(ctx, value->ap_2g, option(ctx, value->ap_2g, "device", "")) ||
            !lan_ap(ctx, value->ap_5g, option(ctx, value->ap_5g, "device", "")))
            return fail(e, 409, "unsupported_wifi",
                        "Combined Wi-Fi settings may target only existing LAN AP interfaces.");
        device_2g = option(ctx, value->ap_2g, "device", "");
        device_5g = option(ctx, value->ap_5g, "device", "");
        radio_2g = named_section(ctx, p, device_2g, "wifi-device");
        radio_5g = named_section(ctx, p, device_5g, "wifi-device");
        if (!radio_2g || !radio_5g || radio_2g == radio_5g ||
            strcmp(radio_band(ctx, radio_2g), "2g") ||
            strcmp(radio_band(ctx, radio_5g), "5g"))
            return fail(e, 409, "unsupported_wifi",
                        "Combined Wi-Fi settings require one existing 2.4 GHz and one existing 5 GHz radio.");
        old_key_2g = option(ctx, value->ap_2g, "key", "");
        old_key_5g = option(ctx, value->ap_5g, "key", "");
        if (!*value->key && strcmp(value->encryption, "none") &&
            (strcmp(old_key_2g, old_key_5g) || !v_wifi_key(old_key_2g, value->encryption)))
            return invalid(e, "Combined Wi-Fi keys must be supplied when existing band keys differ or are invalid.");
        for (size_t j = 0; j < i; j++) {
            if (!strcmp(value->id, values[j].id) ||
                !strcmp(value->interface_2g, values[j].interface_2g) ||
                !strcmp(value->interface_5g, values[j].interface_5g))
                return invalid(e, "Combined Wi-Fi pair IDs and AP interfaces must be unique.");
        }
        *count = i + 1;
    }
    return true;
}

static bool wifi_remove_interfaces(struct uci_context *ctx, json_object *array,
                                   struct changes *ch, struct api_error *e)
{
    struct uci_package *p;
    struct uci_section *targets[8];
    size_t count;
    if (!array || !json_object_is_type(array, json_type_array) ||
        !(count = json_object_array_length(array)) || count > 8)
        return invalid(e, "Remove between one and eight saved Wi-Fi AP interfaces.");
    p = load_package(ctx, "wireless", e);
    if (!p) return false;
    for (size_t i = 0; i < count; i++) {
        json_object *item = json_object_array_get_idx(array, i);
        struct uci_section *iface, *radio;
        const char *id, *device;
        bool removable;
        if (!string_value(item, &id, e) || !v_identifier(id))
            return invalid(e, "Wi-Fi removal requires stable interface IDs.");
        for (size_t j = 0; j < i; j++)
            if (!strcmp(id, targets[j]->e.name))
                return invalid(e, "Duplicate Wi-Fi interface IDs are not allowed.");
        iface = named_section(ctx, p, id, "wifi-iface");
        if (!iface || strcmp(iface->e.name, id))
            return fail(e, 409, "wifi_interface_conflict",
                        "A requested Wi-Fi interface no longer exists.");
        device = option(ctx, iface, "device", "");
        radio = named_section(ctx, p, device, "wifi-device");
        if (!radio || (strcmp(radio_band(ctx, radio), "2g") &&
                       strcmp(radio_band(ctx, radio), "5g")) ||
            !lan_ap(ctx, iface, device))
            return fail(e, 409, "unsupported_wifi",
                        "Only an existing LAN AP on a verified 2.4/5 GHz radio may be removed.");
        if (*option(ctx, iface, "r3g_combined_id", ""))
            return fail(e, 409, "wifi_pair_requires_combined_delete",
                        "A member of a combined SSID must be removed by its exact pair ID.");
        if (!wifi_ap_removable_get(ctx, iface, &removable, e)) return false;
        if (!removable || !wifi_ap_delete_fields_valid(ctx, iface, e)) {
            if (e->status >= 400) return false;
            return fail(e, 409, "unsupported_wifi",
                        "Only managed saved Wi-Fi AP interfaces may be removed.");
        }
        targets[i] = iface;
    }
    for (size_t i = 0; i < count; i++)
        if (!delete_section(ctx, targets[i], e)) return false;
    ch->packages[ch->count++] = p;
    return true;
}

static bool wifi_remove_combined(struct uci_context *ctx, json_object *array,
                                 struct changes *ch, struct api_error *e)
{
    struct uci_package *p;
    struct uci_section *ap_2g[4], *ap_5g[4];
    const char *ids[4];
    size_t count;
    if (!array || !json_object_is_type(array, json_type_array) ||
        !(count = json_object_array_length(array)) || count > 4)
        return invalid(e, "Remove between one and four saved dual-band pair IDs.");
    p = load_package(ctx, "wireless", e);
    if (!p) return false;
    for (size_t i = 0; i < count; i++) {
        json_object *item = json_object_array_get_idx(array, i);
        bool removable_2g, removable_5g;
        if (!string_value(item, &ids[i], e) || !v_identifier(ids[i]) ||
            strncmp(ids[i], "r3g_pair_", 9))
            return invalid(e, "Combined Wi-Fi removal requires stable r3g_pair_ IDs.");
        for (size_t j = 0; j < i; j++)
            if (!strcmp(ids[i], ids[j]))
                return invalid(e, "Duplicate combined Wi-Fi pair IDs are not allowed.");
        if (!wifi_combined_sections(ctx, p, ids[i], &ap_2g[i], &ap_5g[i], e))
            return false;
        if (!wifi_ap_removable_get(ctx, ap_2g[i], &removable_2g, e) ||
            !wifi_ap_removable_get(ctx, ap_5g[i], &removable_5g, e) ||
            !removable_2g || !removable_5g ||
            !wifi_ap_delete_fields_valid(ctx, ap_2g[i], e) ||
            !wifi_ap_delete_fields_valid(ctx, ap_5g[i], e)) {
            if (e->status >= 400) return false;
            return fail(e, 409, "unsupported_wifi",
                        "Only a valid managed 2.4/5 GHz pair may be deleted.");
        }
        for (size_t j = 0; j < i; j++)
            if (ap_2g[i] == ap_2g[j] || ap_2g[i] == ap_5g[j] ||
                ap_5g[i] == ap_2g[j] || ap_5g[i] == ap_5g[j])
                return fail(e, 409, "unsupported_wifi",
                            "Combined Wi-Fi pair ownership overlaps another removal target.");
    }
    for (size_t i = 0; i < count; i++)
        if (!delete_section(ctx, ap_2g[i], e) ||
            !delete_section(ctx, ap_5g[i], e)) return false;
    ch->packages[ch->count++] = p;
    return true;
}

static bool wifi_combined_apply(struct uci_context *ctx, struct uci_package *p,
                                struct wifi_combined_value values[MAX_WIFI_APS_PER_RADIO],
                                size_t count, struct api_error *e)
{
    struct uci_element *el;
    uci_foreach_element(&p->sections, el) {
        struct uci_section *iface = uci_to_section(el);
        struct uci_option *pair;
        if (strcmp(iface->type, "wifi-iface")) continue;
        pair = uci_lookup_option(ctx, iface, "r3g_combined_id");
        if (!pair) continue;
        if (pair->type != UCI_TYPE_STRING ||
            strncmp(pair->v.string, "r3g_pair_", 9) ||
            !v_identifier(pair->v.string))
            return fail(e, 409, "unsupported_wifi",
                        "An existing combined AP marker is malformed and cannot be replaced safely.");
        if (!delete_option(ctx, iface, "r3g_combined_id", e)) return false;
    }
    for (size_t i = 0; i < count; i++) {
        struct wifi_combined_value *value = &values[i];
        const char *key = value->key;
        if (!*key) key = option(ctx, value->ap_2g, "key", "");
        if (!set_option(ctx, value->ap_2g, "r3g_combined_id", value->id, e) ||
            !set_option(ctx, value->ap_5g, "r3g_combined_id", value->id, e) ||
            !set_option(ctx, value->ap_2g, "ssid", value->ssid, e) ||
            !set_option(ctx, value->ap_5g, "ssid", value->ssid, e) ||
            !set_option(ctx, value->ap_2g, "encryption", value->encryption, e) ||
            !set_option(ctx, value->ap_5g, "encryption", value->encryption, e) ||
            !set_option(ctx, value->ap_2g, "disabled", value->disabled ? "1" : "0", e) ||
            !set_option(ctx, value->ap_5g, "disabled", value->disabled ? "1" : "0", e))
            return false;
        if (!strcmp(value->encryption, "none")) {
            if (!delete_option(ctx, value->ap_2g, "key", e) ||
                !delete_option(ctx, value->ap_5g, "key", e)) return false;
        } else if (*value->key &&
                   (!set_option(ctx, value->ap_2g, "key", key, e) ||
                    !set_option(ctx, value->ap_5g, "key", key, e))) return false;
    }
    return true;
}

static bool wifi_combined_individual_consistent(
    struct wifi_combined_value values[MAX_WIFI_APS_PER_RADIO], size_t count,
    struct uci_section *iface, const char *ssid, const char *encryption,
    const char *key, bool disabled, struct uci_context *ctx,
    struct api_error *e)
{
    for (size_t i = 0; i < count; i++) {
        struct wifi_combined_value *pair = &values[i];
        const char *retained;
        if (pair->ap_2g != iface && pair->ap_5g != iface) continue;
        if (strcmp(pair->ssid, ssid) || strcmp(pair->encryption, encryption) ||
            pair->disabled != disabled)
            return invalid(e, "Individual AP fields must match the submitted dual-band combined settings.");
        if (*key) {
            retained = *pair->key ? pair->key : option(ctx, pair->ap_2g, "key", "");
            if (strcmp(key, retained))
                return invalid(e, "Change a dual-band WPA key through the combined settings field.");
        }
    }
    return true;
}

static bool prepare_wifi(struct uci_context *ctx, json_object *body,
                            struct changes *ch, struct api_error *e)
{
    static const char *const topkeys[] = {
        "radios", "combined", "remove_interfaces", "remove_combined", NULL
    };
    static const char *const radiokeys[] = {
        "id", "channel", "country", "disabled", "interfaces", NULL
    };
    static const char *const ifacekeys[] = {
        "id", "ssid", "encryption", "key", "disabled", "macfilter", "maclist", NULL
    };
    struct uci_package *p;
    struct uci_package *network;
    struct uci_section *seen_radios[MAX_RADIOS], *seen_ifaces[MAX_WIFI_IFACES];
    struct wifi_combined_value combined_values[MAX_WIFI_APS_PER_RADIO];
    size_t nr = 0, ni = 0, combined_count = 0;
    const char *lan_ip, *lan_mask;
    json_object *radios, *combined = NULL;
    bool combined_present;
    if (!object_keys(body, topkeys, e)) return false;
    {
        json_object *remove_interfaces = NULL, *remove_combined = NULL;
        bool has_interfaces = json_object_object_get_ex(body, "remove_interfaces",
                                                        &remove_interfaces);
        bool has_combined = json_object_object_get_ex(body, "remove_combined",
                                                      &remove_combined);
        if (has_interfaces || has_combined) {
            if (json_object_object_length(body) != 1 || (has_interfaces && has_combined))
                return invalid(e, "Wi-Fi removal operations must be submitted alone, without radio or pair edits.");
            return has_interfaces ?
                wifi_remove_interfaces(ctx, remove_interfaces, ch, e) :
                wifi_remove_combined(ctx, remove_combined, ch, e);
        }
    }
    if (!json_object_object_get_ex(body, "radios", &radios) || !radios ||
        !json_object_is_type(radios, json_type_array) ||
        !json_object_array_length(radios) || json_object_array_length(radios) > MAX_RADIOS)
        return invalid(e, "Supply between one and eight existing radios.");
    if (!(p = load_package(ctx, "wireless", e)) ||
        !(network = load_package(ctx, "network", e)) ||
        !lan_address(ctx, network, &lan_ip, &lan_mask, e)) return false;
    combined_present = json_object_object_get_ex(body, "combined", &combined);
    {
        struct uci_element *element;
        uci_foreach_element(&p->sections, element) {
            struct uci_section *iface = uci_to_section(element);
            struct uci_option *marker;
            if (strcmp(iface->type, "wifi-iface")) continue;
            marker = uci_lookup_option(ctx, iface, "r3g_combined_id");
            if (!marker) continue;
            if (marker->type != UCI_TYPE_STRING)
                return fail(e, 409, "unsupported_wifi",
                            "A combined AP marker is malformed and cannot be edited safely.");
            if (*marker->v.string &&
                (strncmp(marker->v.string, "r3g_pair_", 9) ||
                 !v_identifier(marker->v.string)))
                return fail(e, 409, "unsupported_wifi",
                            "A combined AP marker is malformed and cannot be edited safely.");
            if (*marker->v.string && !combined_present)
                return fail(e, 409, "unsupported_wifi",
                            "A combined Wi-Fi pair must be updated through the combined settings field.");
        }
    }
    if (combined_present &&
        !wifi_combined_validate(ctx, p, combined, combined_values, &combined_count, e))
        return false;
    (void)lan_mask;
    snprintf(ch->lan_ip, sizeof(ch->lan_ip), "%s", lan_ip);
    {
        struct uci_element *el;
        uci_foreach_element(&p->sections, el) {
            struct uci_section *radio = uci_to_section(el);
            const char *band;
            if (strcmp(radio->type, "wifi-device")) continue;
            band = radio_band(ctx, radio);
            if ((!strcmp(band, "2g") || !strcmp(band, "5g")) &&
                wifi_radio_ap_count(ctx, p, radio->e.name) > MAX_WIFI_APS_PER_RADIO)
                return fail(e, 409, "unsupported_wifi",
                            "A 2.4/5 GHz radio already has more than four LAN AP interfaces.");
        }
    }
    for (size_t ri = 0; ri < json_object_array_length(radios); ri++) {
        json_object *r = json_object_array_get_idx(radios, ri), *interfaces = NULL;
        struct uci_section *radio;
        const char *id, *channel, *country;
        const char *band;
        bool old_disabled;
        bool disabled;
        if (!object_keys(r, radiokeys, e) || !string_field(r, "id", "", &id, e)) return false;
        radio = named_section(ctx, p, id, "wifi-device");
        if (!radio) return invalid(e, "Unknown wireless device identifier.");
        band = radio_band(ctx, radio);
        if (strcmp(band, "2g") && strcmp(band, "5g"))
            return fail(e, 409, "unsupported_wifi",
                        "Only the existing R3G v1 2.4 GHz and 5 GHz radios are writable.");
        for (size_t j = 0; j < nr; j++)
            if (seen_radios[j] == radio) return invalid(e, "Duplicate wireless device identifier.");
        seen_radios[nr++] = radio;
        if (!wifi_disabled_option(ctx, radio, false, &old_disabled, e)) return false;
        if (!string_field(r, "channel", option(ctx, radio, "channel", "auto"), &channel, e) ||
            !string_field(r, "country", option(ctx, radio, "country", "00"), &country, e) ||
            !bool_field(r, "disabled", old_disabled, &disabled, e)) return false;
        if (!channel_valid(channel, band))
            return invalid(e, "Invalid channel for the existing wireless device band.");
        if (strcmp(country, "00") && (strlen(country) != 2 || country[0] < 'A' || country[0] > 'Z' ||
                                      country[1] < 'A' || country[1] > 'Z'))
            return invalid(e, "Wireless country must be two uppercase ASCII letters or the world domain 00.");
        if (json_object_object_get_ex(r, "interfaces", &interfaces)) {
            if (!interfaces || !json_object_is_type(interfaces, json_type_array) ||
                json_object_array_length(interfaces) > MAX_WIFI_IFACES - ni)
                return invalid(e, "Too many wireless interfaces.");
            for (size_t ii = 0; ii < json_object_array_length(interfaces); ii++) {
                json_object *i = json_object_array_get_idx(interfaces, ii);
                struct uci_section *iface;
                const char *iid, *ssid, *enc, *key = "", *effective_key;
                const char *old_enc, *old_key;
                bool old_off, off;
                if (!object_keys(i, ifacekeys, e) || !string_field(i, "id", "", &iid, e)) return false;
                iface = named_section(ctx, p, iid, "wifi-iface");
                if (!iface) {
                    if (strncmp(iid, "r3g_ap_", 7) ||
                        (strcmp(radio_band(ctx, radio), "2g") &&
                         strcmp(radio_band(ctx, radio), "5g")))
                        return invalid(e, "Only new r3g_ap_ sections on an existing 2.4/5 GHz radio may be created.");
                    if (wifi_radio_ap_count(ctx, p, id) >= MAX_WIFI_APS_PER_RADIO)
                        return invalid(e, "A 2.4/5 GHz radio supports at most four LAN AP interfaces.");
                    iface = wifi_add_ap(ctx, p, radio, i, e);
                    if (!iface) return false;
                    for (size_t j = 0; j < ni; j++)
                        if (seen_ifaces[j] == iface)
                            return invalid(e, "Duplicate wireless interface identifier.");
                    if (ni >= MAX_WIFI_IFACES)
                        return invalid(e, "Too many wireless AP interfaces.");
                    seen_ifaces[ni++] = iface;
                    continue;
                }
                if (!lan_ap(ctx, iface, id))
                    return invalid(e, "Only existing LAN AP interfaces on the specified radio may be changed.");
                if (!wifi_security_options(ctx, iface, &old_enc, &old_key, &old_off, e))
                    return false;
                for (size_t j = 0; j < ni; j++)
                    if (seen_ifaces[j] == iface) return invalid(e, "Duplicate wireless interface identifier.");
                seen_ifaces[ni++] = iface;
                for (size_t j = 0; j < combined_count; j++)
                    if (combined_values[j].ap_2g == iface || combined_values[j].ap_5g == iface)
                        return invalid(e, "Combined AP interfaces must not also be submitted as individual interface edits.");
                if (!string_field(i, "ssid", option(ctx, iface, "ssid", ""), &ssid, e) ||
                    !string_field(i, "encryption", old_enc, &enc, e) ||
                    !string_field(i, "key", "", &key, e) ||
                    !bool_field(i, "disabled", old_off, &off, e)) return false;
                if (combined_present &&
                    !wifi_combined_individual_consistent(combined_values, combined_count,
                                                         iface, ssid, enc, key, off, ctx, e))
                    return false;
                if (!v_ssid(ssid)) return invalid(e, "SSID must contain 1 to 32 bytes without control characters.");
                if (strcmp(enc, "psk2") && strcmp(enc, "sae-mixed") && strcmp(enc, "none"))
                    return invalid(e, "Only psk2, sae-mixed and none encryption are supported.");
                effective_key = *key ? key : old_key;
                if (!strcmp(enc, "none")) {
                    if (*key) return invalid(e, "An open wireless network must not include a key.");
                } else if (!v_wifi_key(effective_key, enc))
                    return invalid(e, "The new or retained key is not valid for the selected encryption.");
                if (!set_option(ctx, iface, "ssid", ssid, e) ||
                    !set_option(ctx, iface, "encryption", enc, e) ||
                    !set_option(ctx, iface, "disabled", off ? "1" : "0", e)) return false;
                if (!wifi_ap_mac_options(ctx, iface, i, false, e)) return false;
                if (!strcmp(enc, "none")) {
                    if (!delete_option(ctx, iface, "key", e)) return false;
                } else if (*key && !set_option(ctx, iface, "key", key, e)) return false;
            }
        }
        if (!set_option(ctx, radio, "channel", channel, e) ||
            !set_option(ctx, radio, "country", country, e) ||
            !set_option(ctx, radio, "disabled", disabled ? "1" : "0", e)) return false;
    }
    if (combined_present && !wifi_combined_apply(ctx, p, combined_values, combined_count, e))
        return false;
    ch->packages[ch->count++] = p;
    return true;
}

static bool lease_time_valid(const char *s)
{
    uint64_t n, multiplier;
    size_t length = strlen(s);
    char number[9];
    if (length < 2 || length > 8 || s[0] == '0') return false;
    if (s[length - 1] == 'm') multiplier = 60;
    else if (s[length - 1] == 'h') multiplier = 3600;
    else if (s[length - 1] == 'd') multiplier = 86400;
    else return false;
    memcpy(number, s, length - 1);
    number[length - 1] = 0;
    return decimal(number, 43200, &n) && n > 0 && n * multiplier <= 30U * 86400U;
}

static bool route_mask_valid(const char *mask)
{
    struct in_addr addr;
    uint32_t value, inverse;
    if (!v_ipv4(mask) || inet_pton(AF_INET, mask, &addr) != 1) return false;
    value = ntohl(addr.s_addr);
    inverse = ~value;
    return (inverse & (inverse + 1U)) == 0;
}

static bool route_ipv4_target_valid(const char *target, const char *mask)
{
    uint32_t address, netmask;
    if (!v_ipv4(target) || !route_mask_valid(mask)) return false;
    address = ipv4_number(target);
    netmask = ipv4_number(mask);
    if ((address & netmask) != address) return false;
    return netmask == 0 ? address == 0 : ipv4_unicast(target);
}

static bool route_ipv6_target_valid(const char *target, uint64_t prefix)
{
    struct in6_addr address;
    size_t whole;
    unsigned remainder;
    if (!v_ipv6(target) || prefix > 128 ||
        inet_pton(AF_INET6, target, &address) != 1) return false;
    whole = (size_t)(prefix / 8);
    remainder = (unsigned)(prefix % 8);
    if (remainder && (address.s6_addr[whole] & (unsigned char)(0xffU >> remainder)))
        return false;
    for (size_t i = whole + (remainder ? 1U : 0U); i < sizeof(address.s6_addr); i++)
        if (address.s6_addr[i]) return false;
    if (!prefix) return IN6_IS_ADDR_UNSPECIFIED(&address);
    return !IN6_IS_ADDR_UNSPECIFIED(&address) &&
           !IN6_IS_ADDR_LOOPBACK(&address) &&
           !IN6_IS_ADDR_MULTICAST(&address);
}

static bool route_target_equal(const char *family, const char *first, const char *second)
{
    struct in6_addr a, b;
    if (strcmp(family, "ipv6")) return !strcmp(first, second);
    return inet_pton(AF_INET6, first, &a) == 1 &&
           inet_pton(AF_INET6, second, &b) == 1 &&
           !memcmp(&a, &b, sizeof(a));
}

static bool route_mask_equal(const char *family, const char *first, const char *second)
{
    uint64_t a, b;
    if (!strcmp(family, "ipv4")) return !strcmp(first, second);
    return decimal(first, 128, &a) && decimal(second, 128, &b) && a == b;
}

struct route_vlan_state {
    bool wan2;
    bool wan;
    bool lan1;
    bool lan2;
};

static bool route_vlan_state_get(struct uci_context *ctx, struct uci_package *network,
                                 struct route_vlan_state *state, struct api_error *e)
{
    {
        struct r3g_dsa_topology topology;
        if (!state || !r3g_dsa_default(ctx, network, &topology))
            return fail(e, 409, "unsupported_dsa", "The default DSA logical LAN/WAN bindings cannot be verified.");
        memset(state, 0, sizeof(*state));
        state->lan1 = true; /* Logical management LAN, not a synthetic VID. */
        state->wan = !option_bool(ctx, topology.wan, "disabled", false);
        return true;
    }
    json_object *vlan, *ports;
    const char *const ids[] = { "wan", "lan1", "lan2" };
    bool found[3] = { false, false, false };
    bool enabled[3] = { false, false, false };
    int64_t vids[3] = { -1, -1, -1 };
    (void)network;
    if (!state || !(vlan = get_vlan(ctx, e))) return false;
    if (!json_object_object_get_ex(vlan, "ports", &ports) ||
        !ports || !json_object_is_type(ports, json_type_array)) {
        json_object_put(vlan);
        return fail(e, 409, "unsupported_vlan", "The configured R3G v1 VLAN ports cannot be verified.");
    }
    for (size_t i = 0; i < json_object_array_length(ports); i++) {
        json_object *port = json_object_array_get_idx(ports, i);
        json_object *id_value, *vid_value, *enabled_value;
        const char *id;
        size_t index = 3;
        if (!port || !json_object_is_type(port, json_type_object) ||
            !json_object_object_get_ex(port, "id", &id_value) ||
            !json_object_is_type(id_value, json_type_string) ||
            !json_object_object_get_ex(port, "vid", &vid_value) ||
            !json_object_is_type(vid_value, json_type_int) ||
            !json_object_object_get_ex(port, "enabled", &enabled_value) ||
            !json_object_is_type(enabled_value, json_type_boolean)) {
            json_object_put(vlan);
            return fail(e, 409, "unsupported_vlan",
                        "The configured R3G v1 VLAN ports contain malformed state.");
        }
        id = json_object_get_string(id_value);
        for (size_t j = 0; j < 3; j++)
            if (!strcmp(id, ids[j])) index = j;
        if (index == 3 || found[index]) {
            json_object_put(vlan);
            return fail(e, 409, "unsupported_vlan",
                        "The configured R3G v1 VLAN ports are ambiguous.");
        }
        found[index] = true;
        enabled[index] = json_object_get_boolean(enabled_value);
        vids[index] = json_object_get_int64(vid_value);
    }
    json_object_put(vlan);
    if (!found[0] || !found[1] || !found[2] ||
        vids[0] < 1 || vids[0] > 4094 ||
        vids[1] < 1 || vids[1] > 4094 ||
        vids[2] < 1 || vids[2] > 4094)
        return fail(e, 409, "unsupported_vlan",
                    "The configured R3G v1 VLAN ports are incomplete or invalid.");
    state->wan = enabled[0];
    const char *uplink = wan2_port(ctx, network);
    state->wan2 = *uplink != 0;
    /* lan1 here denotes the management bridge, even if only LAN2 remains. */
    state->lan1 = enabled[!strcmp(uplink, "lan1") ? 2 : 1];
    state->lan2 = !state->wan2 && enabled[2] && vids[1] != vids[2];
    return true;
}

static bool route_interface_active(struct uci_context *ctx, struct uci_package *network,
                                   const char *family, const char *wanted, const struct route_vlan_state *state,
                                   struct api_error *e)
{
    (void)ctx;
    (void)network;
    if (!state || !family || !wanted)
        return fail(e, 409, "unsupported_vlan", "The configured route interface cannot be verified.");
    if (!strcmp(wanted, "wan")) return state->wan;
    if (!strcmp(wanted, "wan2")) return state->wan2 && !strcmp(family, "ipv4");
    if (!strcmp(wanted, "lan")) return state->lan1;
    if (!strcmp(wanted, "r3g_lan2")) return state->lan2;
    return false;
}

static bool firewall_zones_for_binding(struct uci_context *ctx, struct uci_package *firewall,
                                       const char *binding, char names[MAX_DHCP_SERVERS][64],
                                       size_t *zone_count, struct api_error *e)
{
    struct uci_element *el;
    bool matched = false;
    if (!v_identifier(binding))
        return invalid(e, "A DHCP server interface is invalid.");
    uci_foreach_element(&firewall->sections, el) {
        struct uci_section *zone = uci_to_section(el);
        const char *name;
        size_t j;
        if (strcmp(zone->type, "zone") || !list_has(ctx, zone, "network", binding)) continue;
        name = option(ctx, zone, "name", zone->e.name);
        if (!v_identifier(name)) return invalid(e, "Firewall zone names must be valid identifiers.");
        matched = true;
        for (j = 0; j < *zone_count; j++) if (!strcmp(names[j], name)) break;
        if (j == *zone_count) {
            if (*zone_count >= MAX_DHCP_SERVERS)
                return invalid(e, "DHCP blacklist spans too many firewall zones.");
            snprintf(names[(*zone_count)++], 64, "%s", name);
        }
    }
    return matched;
}

static bool firewall_zones_for_servers(struct uci_context *ctx, struct uci_package *firewall,
                                       struct uci_package *dhcp, struct uci_package *network,
                                       char names[MAX_DHCP_SERVERS][64],
                                       size_t *zone_count, struct api_error *e)
{
    struct uci_element *el;
    *zone_count = 0;
    /* An ignored IPv4 pool may still serve DHCPv6. Only a disabled LAN2
     * interface can retain an ignored pool after losing its VLAN zone. */
    uci_foreach_element(&dhcp->sections, el) {
        struct uci_section *pool = uci_to_section(el);
        if (strcmp(pool->type, "dhcp") ||
            (strcmp(pool->e.name, "lan") && strcmp(option(ctx, pool, "r3g_managed", ""), "1"))) continue;
        const char *binding = option(ctx, pool, "interface", "");
        if (!strcmp(binding, "r3g_lan2") && option_bool(ctx, pool, "ignore", false)) {
            struct uci_section *iface = named_section(ctx, network, binding, "interface");
            if (iface && option_bool(ctx, iface, "disabled", false)) continue;
        }
        if ((strcmp(binding, "lan") && strcmp(binding, "r3g_lan2")) ||
            !firewall_zones_for_binding(ctx, firewall, binding, names, zone_count, e))
            return fail(e, 409, "blacklist_zone_missing",
                        "A managed DHCP server must belong to a LAN firewall zone for blacklist enforcement.");
    }
    if (!*zone_count)
        return fail(e, 409, "blacklist_zone_missing",
                    "No managed DHCP server firewall zone is available for blacklist enforcement.");
    return true;
}

static bool replace_exact_option(struct uci_context *ctx, struct uci_section *s,
                                 const char *key, const char *remove_a, const char *remove_b,
                                 const char *add_a, const char *add_b, struct api_error *e)
{
    struct uci_option *old = uci_lookup_option(ctx, s, key);
    char retained[32][DHCP_DNS_OPTION_SIZE];
    size_t count = 0;
    if (old) {
        if (old->type == UCI_TYPE_STRING) {
            const char *p = old->v.string;
            while (*p) {
                const char *start;
                size_t n;
                while (isspace((unsigned char)*p)) p++;
                start = p;
                while (*p && !isspace((unsigned char)*p)) p++;
                n = (size_t)(p - start);
                if (!n) continue;
                if (n >= sizeof(retained[0]) || count == 32)
                    return invalid(e, "Too many DHCP option entries are configured.");
                memcpy(retained[count], start, n); retained[count++][n] = 0;
            }
        } else {
            struct uci_element *el;
            uci_foreach_element(&old->v.list, el) {
                if (strlen(el->name) >= sizeof(retained[0]) || count == 32)
                    return invalid(e, "Too many DHCP option entries are configured.");
                snprintf(retained[count++], sizeof(retained[0]), "%s", el->name);
            }
        }
    }
    if (!delete_option(ctx, s, key, e)) return false;
    for (size_t i = 0; i < count; i++)
        if ((!remove_a || strcmp(retained[i], remove_a)) &&
            (!remove_b || strcmp(retained[i], remove_b)) &&
            !add_list(ctx, s, key, retained[i], e)) return false;
    if (add_a && !add_list(ctx, s, key, add_a, e)) return false;
    if (add_b && !add_list(ctx, s, key, add_b, e)) return false;
    return true;
}

static bool dhcp_option_is_dns(const char *value);
static bool dhcp_options_have_dns(struct uci_option *options);

static bool dhcp_option_value_safe(const char *value, const char *old1,
                                  const char *old3, const char *old6, bool update_dns,
                                  bool *seen_dns)
{
    const char *comma = strchr(value, ',');
    char code[4];
    size_t n;
    if (dhcp_option_is_dns(value)) {
        if (!update_dns) return true;
        if (*seen_dns || !old6 || strcmp(value, old6)) return false;
        *seen_dns = true;
        return true;
    }
    if (!comma || comma == value || (n = (size_t)(comma - value)) >= sizeof(code)) return true;
    memcpy(code, value, n); code[n] = 0;
    if (!strcmp(code, "1")) return old1 && !strcmp(value, old1);
    if (!strcmp(code, "3")) return old3 && !strcmp(value, old3);
    return true;
}

static bool dhcp_options_safe(struct uci_context *ctx, struct uci_section *s,
                              const char *old1, const char *old3, const char *old6,
                              bool update_dns)
{
    struct uci_option *o = uci_lookup_option(ctx, s, "dhcp_option");
    struct uci_element *el;
    bool seen_dns = false;
    if (update_dns && dhcp_options_have_dns(uci_lookup_option(ctx, s, "dhcp_option_force"))) return false;
    if (!o) return true;
    if (o->type == UCI_TYPE_STRING) {
        const char *p = o->v.string;
        while (*p) {
            const char *start;
            size_t n;
            char item[DHCP_DNS_OPTION_SIZE];
            while (isspace((unsigned char)*p)) p++;
            start = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            n = (size_t)(p - start);
            if (!n) continue;
            if (n >= sizeof(item)) return false;
            memcpy(item, start, n); item[n] = 0;
            if (!dhcp_option_value_safe(item, old1, old3, old6, update_dns, &seen_dns)) return false;
        }
        return true;
    }
    uci_foreach_element(&o->v.list, el)
        if (!dhcp_option_value_safe(el->name, old1, old3, old6, update_dns, &seen_dns)) return false;
    return true;
}

static bool sync_lan_options(struct uci_context *ctx, struct uci_package *dhcp,
                             struct uci_section *lan, const char *mask,
                             const char *gateway, struct changes *ch, struct api_error *e)
{
    const char *old_mask = option(ctx, lan, "r3g_netmask", "");
    const char *old_gateway = option(ctx, lan, "r3g_gateway", "");
    char old1[20] = "", old3[20] = "", next1[20], next3[20];
    if (*old_mask) snprintf(old1, sizeof(old1), "1,%s", old_mask);
    if (*old_gateway) snprintf(old3, sizeof(old3), "3,%s", old_gateway);
    if (!dhcp_options_safe(ctx, lan, old1, old3, NULL, false) ||
        ((*old_mask || *old_gateway) && (!v_netmask(old_mask) || !v_ipv4(old_gateway) ||
         !option_bool(ctx, lan, "r3g_managed", false))))
        return fail(e, 409, "unsupported_dhcp_options", "Check the existing DHCP mask and gateway before moving LAN.");
    if (!*old_mask || (!strcmp(mask, old_mask) && !strcmp(gateway, old_gateway))) return true;
    snprintf(next1, sizeof(next1), "1,%s", mask);
    snprintf(next3, sizeof(next3), "3,%s", gateway);
    if (!replace_exact_option(ctx, lan, "dhcp_option", old1, old3, next1, next3, e) ||
        !set_option(ctx, lan, "r3g_netmask", mask, e) ||
        (strcmp(gateway, old_gateway) && !set_option(ctx, lan, "r3g_gateway", gateway, e))) return false;
    ch->packages[ch->count++] = dhcp;
    return true;
}

static bool dhcp_option_is_mask(const char *value)
{
    static const char *const names[] = {
        "option:subnet-mask", "option:netmask", "option:1", NULL
    };
    const char *comma;
    if (!value) return false;
    comma = strchr(value, ',');
    if (isdigit((unsigned char)value[0])) {
        uint32_t number = 0;
        const char *p = value;
        while (p < (comma ? comma : value + strlen(value)) &&
               isdigit((unsigned char)*p)) {
            number = number * 10U + (uint32_t)(*p - '0');
            if (number > 255U) break;
            p++;
        }
        if (p == (comma ? comma : value + strlen(value)) && number == 1U)
            return true;
    }
    for (size_t i = 0; names[i]; i++) {
        size_t length = strlen(names[i]);
        if (!strncasecmp(value, names[i], length) &&
            (!value[length] || value[length] == ',')) return true;
    }
    return false;
}

static bool dhcp_option_collection_has_mask(struct uci_context *ctx,
                                            struct uci_option *options,
                                            struct api_error *e)
{
    struct uci_element *el;
    (void)ctx;
    if (!options) return false;
    if (options->type == UCI_TYPE_STRING) {
        const char *p = options->v.string;
        while (*p) {
            const char *start;
            size_t length;
            char item[128];
            while (isspace((unsigned char)*p)) p++;
            start = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            length = (size_t)(p - start);
            if (!length) continue;
            if (length >= sizeof(item))
                return fail(e, 409, "unsupported_dhcp_host_mask",
                            "A DHCP tag option is too long to inspect safely.");
            memcpy(item, start, length); item[length] = 0;
            if (dhcp_option_is_mask(item)) return true;
        }
        return false;
    }
    if (options->type != UCI_TYPE_LIST)
        return fail(e, 409, "unsupported_dhcp_host_mask",
                    "A DHCP tag option has an unsupported UCI type.");
    uci_foreach_element(&options->v.list, el)
        if (dhcp_option_is_mask(el->name)) return true;
    return false;
}

static bool dhcp_tag_has_mask_option(struct uci_context *ctx,
                                     struct uci_section *tag,
                                     struct api_error *e)
{
    return dhcp_option_collection_has_mask(ctx,
                                           uci_lookup_option(ctx, tag, "dhcp_option"),
                                           e);
}

static bool dhcp_host_tag_references(struct uci_context *ctx,
                                     struct uci_section *host, const char *tag_id,
                                     size_t *matches, struct api_error *e)
{
    struct uci_option *tags = uci_lookup_option(ctx, host, "tag");
    struct uci_element *el;
    size_t count = 0, tag_length = strlen(tag_id);
    *matches = 0;
    if (!tags) return true;
    if (tags->type == UCI_TYPE_STRING) {
        const char *p = tags->v.string;
        while (*p) {
            const char *start;
            size_t length;
            while (isspace((unsigned char)*p)) p++;
            start = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            length = (size_t)(p - start);
            if (!length) continue;
            if (++count > 32)
                return fail(e, 409, "unsupported_dhcp_host_mask",
                            "A DHCP host has too many tag references.");
            if (length == tag_length && !strncmp(start, tag_id, length)) (*matches)++;
        }
        return true;
    }
    if (tags->type != UCI_TYPE_LIST)
        return fail(e, 409, "unsupported_dhcp_host_mask",
                    "A DHCP host tag option has an unsupported UCI type.");
    uci_foreach_element(&tags->v.list, el) {
        if (++count > 32)
            return fail(e, 409, "unsupported_dhcp_host_mask",
                        "A DHCP host has too many tag references.");
        if (!strcmp(el->name, tag_id)) (*matches)++;
    }
    return true;
}

static bool dhcp_host_mask_external_tag(struct uci_context *ctx,
                                        struct uci_package *dhcp,
                                        const char *tag_id, const char *owned_id,
                                        struct api_error *e)
{
    struct uci_section *tag;
    if (owned_id && *owned_id && !strcmp(tag_id, owned_id)) return true;
    tag = named_section(ctx, dhcp, tag_id, "tag");
    if (tag && dhcp_tag_has_mask_option(ctx, tag, e))
        return fail(e, 409, "dhcp_host_mask_conflict",
                    "A static lease already has an external tag-specific subnet mask option.");
    return e->status < 400;
}

static bool dhcp_mask_tag_owned_safe(struct uci_context *ctx,
                                     struct uci_package *dhcp,
                                     struct uci_section *tag,
                                     struct api_error *e);

static bool dhcp_host_mask_external_safe(struct uci_context *ctx,
                                         struct uci_package *dhcp,
                                         struct uci_section *host,
                                         const char *owned_id,
                                         struct api_error *e)
{
    struct uci_option *direct = uci_lookup_option(ctx, host, "dhcp_option");
    struct uci_option *tags = uci_lookup_option(ctx, host, "tag");
    struct uci_element *el;
    if (direct && dhcp_option_collection_has_mask(ctx, direct, e))
        return fail(e, 409, "dhcp_host_mask_conflict",
                    "A static lease has an external host-specific subnet mask option.");
    if (tags) {
        if (tags->type == UCI_TYPE_STRING) {
            const char *p = tags->v.string;
            while (*p) {
                const char *start;
                size_t length;
                char id[128];
                while (isspace((unsigned char)*p)) p++;
                start = p;
                while (*p && !isspace((unsigned char)*p)) p++;
                length = (size_t)(p - start);
                if (!length) continue;
                if (length >= sizeof(id))
                    return fail(e, 409, "unsupported_dhcp_host_mask",
                                "A DHCP host tag reference is too long to inspect safely.");
                memcpy(id, start, length); id[length] = 0;
                if (!dhcp_host_mask_external_tag(ctx, dhcp, id, owned_id, e)) return false;
            }
        } else if (tags->type == UCI_TYPE_LIST) {
            uci_foreach_element(&tags->v.list, el)
                if (!dhcp_host_mask_external_tag(ctx, dhcp, el->name, owned_id, e)) return false;
        } else {
            return fail(e, 409, "unsupported_dhcp_host_mask",
                        "A DHCP host tag option has an unsupported UCI type.");
        }
    }
    uci_foreach_element(&dhcp->sections, el) {
        struct uci_section *tag = uci_to_section(el);
        if (strcmp(tag->type, "tag") ||
            (owned_id && *owned_id && !strcmp(tag->e.name, owned_id))) continue;
        if (!strcmp(option(ctx, tag, "r3g_lease_mask", ""), "1")) {
            if (!dhcp_mask_tag_owned_safe(ctx, dhcp, tag, e)) return false;
            continue;
        }
        if (dhcp_tag_has_mask_option(ctx, tag, e))
            return fail(e, 409, "dhcp_host_mask_conflict",
                        "An external dnsmasq tag has a subnet mask option; remove it before managing per-lease masks.");
        if (e->status >= 400) return false;
    }
    return e->status < 400;
}

static struct uci_section *lease_mask_tag(struct uci_context *ctx,
                                          struct uci_package *dhcp,
                                          struct uci_section *host,
                                          const char **tag_id,
                                          struct api_error *e)
{
    struct uci_section *tag;
    *tag_id = option(ctx, host, "r3g_mask_tag", "");
    tag = named_section(ctx, dhcp, *tag_id, "tag");
    if (!tag || strcmp(option(ctx, tag, "r3g_lease_mask", ""), "1") ||
        strcmp(option(ctx, tag, "r3g_host", ""), host->e.name) ||
        strcmp(option(ctx, tag, "force", ""), "1")) {
        fail(e, 409, "unsupported_dhcp_host_mask",
             "A static lease subnet mask has a missing, unforced or unrelated dnsmasq tag.");
        return NULL;
    }
    return tag;
}

static bool dhcp_mask_tag_value_add(const char *value, char *out, size_t capacity,
                                    size_t *found, struct api_error *e)
{
    size_t length;
    if (strncmp(value, "1,", 2))
        return fail(e, 409, "unsupported_dhcp_host_mask",
                    "A managed static lease mask tag contains an unsupported DHCP option.");
    value += 2;
    length = strlen(value);
    if (!length || length >= capacity || !v_netmask(value) ||
        ipv4_mask_prefix(value) < 1 || ipv4_mask_prefix(value) > 30)
        return fail(e, 409, "unsupported_dhcp_host_mask",
                    "A managed static lease mask tag contains an invalid subnet mask.");
    if (++*found != 1)
        return fail(e, 409, "unsupported_dhcp_host_mask",
                    "A managed static lease mask tag contains multiple subnet masks.");
    snprintf(out, capacity, "%s", value);
    return true;
}

static bool dhcp_mask_tag_value_get(struct uci_context *ctx,
                                    struct uci_section *tag, char *out,
                                    size_t capacity, struct api_error *e)
{
    struct uci_option *options = uci_lookup_option(ctx, tag, "dhcp_option");
    struct uci_element *el;
    size_t found = 0;
    out[0] = 0;
    if (!options)
        return fail(e, 409, "unsupported_dhcp_host_mask",
                    "A managed static lease mask tag is missing its DHCP option.");
    if (options->type == UCI_TYPE_STRING) {
        const char *p = options->v.string;
        while (*p) {
            const char *start;
            size_t length;
            char item[128];
            while (isspace((unsigned char)*p)) p++;
            start = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            length = (size_t)(p - start);
            if (!length) continue;
            if (length >= sizeof(item))
                return fail(e, 409, "unsupported_dhcp_host_mask",
                            "A managed static lease mask tag option is too long.");
            memcpy(item, start, length); item[length] = 0;
            if (!dhcp_mask_tag_value_add(item, out, capacity, &found, e)) return false;
        }
    } else if (options->type == UCI_TYPE_LIST) {
        uci_foreach_element(&options->v.list, el)
            if (!dhcp_mask_tag_value_add(el->name, out, capacity, &found, e)) return false;
    } else {
        return fail(e, 409, "unsupported_dhcp_host_mask",
                    "A managed static lease mask tag has an unsupported DHCP option type.");
    }
    return found == 1 || fail(e, 409, "unsupported_dhcp_host_mask",
                               "A managed static lease mask tag has no subnet mask value.");
}

static bool dhcp_host_mask_shared(struct uci_context *ctx,
                                  struct uci_package *dhcp,
                                  struct uci_section *host, const char *tag_id,
                                  struct api_error *e)
{
    struct uci_element *el;
    char negated[66];
    snprintf(negated, sizeof(negated), "!%s", tag_id);
    uci_foreach_element(&dhcp->sections, el) {
        struct uci_section *other = uci_to_section(el);
        size_t matches;
        if (!strcmp(option(ctx, other, "networkid", ""), tag_id) ||
            list_has(ctx, other, "match_tag", tag_id) || list_has(ctx, other, "match_tag", negated) ||
            (other != host && !strcmp(option(ctx, other, "r3g_mask_tag", ""), tag_id)) ||
            !strcmp(option(ctx, other, "r3g_dns_tag", ""), tag_id))
            return fail(e, 409, "dhcp_host_mask_conflict", "Another setting references this static lease mask tag.");
        if (other == host || strcmp(other->type, "host")) continue;
        if (!dhcp_host_tag_references(ctx, other, tag_id, &matches, e)) return false;
        if (matches)
            return fail(e, 409, "dhcp_host_mask_conflict",
                        "A managed static lease mask tag is shared by another host.");
    }
    return true;
}

static bool dhcp_mask_tag_options_safe(struct uci_section *tag, struct api_error *e)
{
    struct uci_element *el;
    uci_foreach_element(&tag->options, el) {
        if (strcmp(el->name, "r3g_lease_mask") &&
            strcmp(el->name, "r3g_host") && strcmp(el->name, "force") &&
            strcmp(el->name, "dhcp_option"))
            return fail(e, 409, "unsupported_dhcp_host_mask",
                        "A managed static lease mask tag contains an unknown option.");
    }
    return true;
}

static bool dhcp_mask_tag_owned_safe(struct uci_context *ctx,
                                     struct uci_package *dhcp,
                                     struct uci_section *tag,
                                     struct api_error *e)
{
    struct uci_section *host;
    const char *host_id = option(ctx, tag, "r3g_host", "");
    struct uci_option *marker;
    char value[INET_ADDRSTRLEN];
    size_t references;
    if (!dhcp_mask_tag_options_safe(tag, e)) return false;
    host = named_section(ctx, dhcp, host_id, "host");
    marker = host ? uci_lookup_option(ctx, host, "r3g_mask_tag") : NULL;
    if (!host || !marker || marker->type != UCI_TYPE_STRING ||
        strcmp(marker->v.string, tag->e.name) ||
        strcmp(option(ctx, tag, "r3g_lease_mask", ""), "1") ||
        strcmp(option(ctx, tag, "force", ""), "1") ||
        !dhcp_host_tag_references(ctx, host, tag->e.name, &references, e) ||
        references != 1 ||
        !dhcp_mask_tag_value_get(ctx, tag, value, sizeof(value), e) ||
        !dhcp_host_mask_shared(ctx, dhcp, host, tag->e.name, e))
        return e->status < 400 ?
            fail(e, 409, "unsupported_dhcp_host_mask",
                 "A managed static lease mask tag has invalid ownership or provenance.") : false;
    return true;
}

static bool dhcp_host_mask_get(struct uci_context *ctx, struct uci_package *dhcp,
                               struct uci_section *host, char *out, size_t capacity,
                               struct api_error *e)
{
    struct uci_option *marker = uci_lookup_option(ctx, host, "r3g_mask_tag");
    const char *tag_id;
    struct uci_section *tag;
    size_t references;
    out[0] = 0;
    if (marker && marker->type != UCI_TYPE_STRING)
        return fail(e, 409, "unsupported_dhcp_host_mask",
                    "A static lease subnet mask marker has an unsupported UCI type.");
    tag_id = option(ctx, host, "r3g_mask_tag", "");
    if (!*tag_id)
        return dhcp_host_mask_external_safe(ctx, dhcp, host, "", e);
    tag = lease_mask_tag(ctx, dhcp, host, &tag_id, e);
    if (!tag || !dhcp_mask_tag_options_safe(tag, e)) return false;
    if (!dhcp_host_tag_references(ctx, host, tag_id, &references, e) || references != 1)
        return fail(e, 409, "unsupported_dhcp_host_mask",
                    "A static lease subnet mask tag is not referenced exactly once by its host.");
    if (!dhcp_host_mask_shared(ctx, dhcp, host, tag_id, e) ||
        !dhcp_host_mask_external_safe(ctx, dhcp, host, tag_id, e) ||
        !dhcp_mask_tag_value_get(ctx, tag, out, capacity, e)) return false;
    return true;
}

static bool dhcp_host_mask_set(struct uci_context *ctx, struct uci_package *dhcp,
                               struct uci_section *host, const char *mask,
                               struct api_error *e)
{
    const char *old_id;
    struct uci_section *tag = NULL;
    char option_value[64], previous[INET_ADDRSTRLEN];
    old_id = option(ctx, host, "r3g_mask_tag", "");
    if (*old_id) {
        if (!dhcp_host_mask_get(ctx, dhcp, host, previous, sizeof(previous), e)) return false;
        tag = lease_mask_tag(ctx, dhcp, host, &old_id, e);
        if (!tag) return false;
    } else if (!dhcp_host_mask_external_safe(ctx, dhcp, host, "", e)) {
        return false;
    }
    if (!v_netmask(mask) || ipv4_mask_prefix(mask) < 1 || ipv4_mask_prefix(mask) > 30)
        return invalid(e, "A static lease subnet mask must be a contiguous IPv4 mask from /1 through /30.");
    snprintf(option_value, sizeof(option_value), "1,%s", mask);
    if (!tag && uci_add_section(ctx, dhcp, "tag", &tag) != UCI_OK)
        return fail(e, 500, "uci_set_failed", "Cannot create a static lease mask tag.");
    if (!dhcp_stable_section(ctx, tag, "r3g_mask_", e)) return false;
    /* Keep this tag separate from the option-6 DNS tag: UCI's force flag is
     * section-wide, and option 1 must be sent even when a client omits it
     * from its parameter request list. */
    if (!set_option(ctx, tag, "r3g_lease_mask", "1", e) ||
        !set_option(ctx, tag, "r3g_host", host->e.name, e) ||
        !set_option(ctx, tag, "force", "1", e) ||
        !delete_option(ctx, tag, "dhcp_option", e) ||
        !add_list(ctx, tag, "dhcp_option", option_value, e) ||
        !replace_exact_option(ctx, host, "tag", old_id, NULL, tag->e.name, NULL, e) ||
        !set_option(ctx, host, "r3g_mask_tag", tag->e.name, e)) return false;
    return true;
}

static bool dhcp_host_mask_clear(struct uci_context *ctx, struct uci_package *dhcp,
                                 struct uci_section *host, struct api_error *e)
{
    const char *tag_id = option(ctx, host, "r3g_mask_tag", "");
    struct uci_section *tag;
    char previous[INET_ADDRSTRLEN];
    if (!*tag_id) return dhcp_host_mask_external_safe(ctx, dhcp, host, "", e);
    if (!dhcp_host_mask_get(ctx, dhcp, host, previous, sizeof(previous), e)) return false;
    tag = lease_mask_tag(ctx, dhcp, host, &tag_id, e);
    if (!tag || !dhcp_host_mask_shared(ctx, dhcp, host, tag_id, e) ||
        !dhcp_host_mask_external_safe(ctx, dhcp, host, tag_id, e)) return false;
    if (!replace_exact_option(ctx, host, "tag", tag_id, NULL, NULL, NULL, e) ||
        !delete_option(ctx, host, "r3g_mask_tag", e) ||
        !delete_section(ctx, tag, e)) return false;
    return true;
}

static bool dhcp_host_mask_validate(const char *host_ip, const char *mask,
                                    const char *server_ip, const char *server_mask,
                                    const char *server_gateway, struct api_error *e)
{
    uint32_t explicit_mask, server_number, gateway_number, host_number;
    int explicit_prefix, server_prefix;
    if (!*mask) return true;
    explicit_prefix = ipv4_mask_prefix(mask);
    server_prefix = ipv4_mask_prefix(server_mask);
    if (explicit_prefix < 1 || explicit_prefix > 30 || server_prefix < 1 ||
        server_prefix > 30 || !v_ipv4(server_ip) || !v_ipv4(server_gateway) ||
        !v_lan_pair(server_ip, server_mask))
        return invalid(e, "A static lease subnet mask or LAN1 DHCP server address is invalid.");
    if (!host_ip_valid(host_ip, server_ip, server_mask))
        return invalid(e, "A static lease address must remain in the LAN1 DHCP server subnet.");
    if (explicit_prefix < server_prefix)
        return invalid(e, "A static lease subnet mask must not be wider than the LAN1 DHCP server mask.");
    explicit_mask = ipv4_number(mask);
    server_number = ipv4_number(server_ip);
    gateway_number = ipv4_number(server_gateway);
    host_number = ipv4_number(host_ip);
    if ((host_number & explicit_mask) != (server_number & explicit_mask) ||
        (gateway_number & explicit_mask) != (server_number & explicit_mask) ||
        (server_number & ~explicit_mask) == 0 ||
        (server_number & ~explicit_mask) == ~explicit_mask ||
        (gateway_number & ~explicit_mask) == 0 ||
        (gateway_number & ~explicit_mask) == ~explicit_mask ||
        !host_ip_valid(host_ip, server_ip, mask))
        return invalid(e, "A static lease subnet mask must keep the lease, LAN1 server and gateway on-link.");
    return true;
}

static struct uci_section *lease_dns_tag(struct uci_context *ctx, struct uci_package *dhcp,
                                         struct uci_section *host, const char **tag_id,
                                         struct api_error *e)
{
    struct uci_option *marker = uci_lookup_option(ctx, host, "r3g_dns_tag");
    struct uci_section *tag;
    *tag_id = "";
    if (!marker) return NULL;
    if (marker->type != UCI_TYPE_STRING || !v_identifier(marker->v.string)) goto bad;
    *tag_id = marker->v.string;
    tag = named_section(ctx, dhcp, *tag_id, "tag");
    if (!tag || strcmp(option(ctx, tag, "r3g_lease_dns", ""), "1") ||
        strcmp(option(ctx, tag, "r3g_host", ""), host->e.name)) goto bad;
    return tag;
bad:
    fail(e, 409, "unsupported_dhcp_host_dns",
         "A static lease DNS override has a missing or unrelated dnsmasq tag.");
    return NULL;
}

static bool dhcp_option_is_dns(const char *value)
{
    static const char named[] = "option:dns-server";
    while (isspace((unsigned char)*value)) value++;
    while (!strncmp(value, "tag:", 4) || !strncmp(value, "net:", 4)) {
        value = strchr(value, ',');
        if (!value) return false;
        value++;
        while (isspace((unsigned char)*value)) value++;
    }
    if (!strncasecmp(value, named, sizeof(named) - 1) &&
        (!value[sizeof(named) - 1] || value[sizeof(named) - 1] == ',')) return true;
    while (*value == '0') value++;
    return *value == '6' && (!value[1] || value[1] == ',');
}

static bool dhcp_options_have_dns(struct uci_option *options)
{
    struct uci_element *el;
    if (!options) return false;
    if (options->type == UCI_TYPE_STRING) {
        const char *p = options->v.string;
        while (*p) {
            const char *start;
            size_t length;
            char item[128];
            while (isspace((unsigned char)*p)) p++;
            start = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            length = (size_t)(p - start);
            if (!length) continue;
            if (length >= sizeof(item)) return true;
            memcpy(item, start, length); item[length] = 0;
            if (dhcp_option_is_dns(item)) return true;
        }
        return false;
    }
    if (options->type != UCI_TYPE_LIST) return true;
    uci_foreach_element(&options->v.list, el)
        if (dhcp_option_is_dns(el->name)) return true;
    return false;
}

static bool lease_dns_tags_safe(struct uci_context *ctx, struct uci_package *dhcp,
                                struct uci_section *host, struct api_error *e)
{
    struct uci_option *tags = uci_lookup_option(ctx, host, "tag");
    struct uci_element *el;
    const char *managed = option(ctx, host, "r3g_dns_tag", "");
    const char *networkid = option(ctx, host, "networkid", "");
    if (dhcp_options_have_dns(uci_lookup_option(ctx, host, "dhcp_option")) ||
        dhcp_options_have_dns(uci_lookup_option(ctx, host, "dhcp_option_force")))
        goto conflict;
    if (*networkid) {
        struct uci_section *tag = named_section(ctx, dhcp, networkid, "tag");
        if (tag && dhcp_options_have_dns(uci_lookup_option(ctx, tag, "dhcp_option")))
            goto conflict;
    }
    if (!tags) return true;
    if (tags->type == UCI_TYPE_STRING) {
        const char *p = tags->v.string;
        while (*p) {
            const char *start;
            size_t length;
            char id[64];
            struct uci_section *tag;
            while (isspace((unsigned char)*p)) p++;
            start = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            length = (size_t)(p - start);
            if (!length) continue;
            if (length >= sizeof(id)) return invalid(e, "A DHCP host tag is too long to verify safely.");
            memcpy(id, start, length); id[length] = 0;
            if (!strcmp(id, managed)) continue;
            tag = named_section(ctx, dhcp, id, "tag");
            if (tag && dhcp_options_have_dns(uci_lookup_option(ctx, tag, "dhcp_option")))
                goto conflict;
        }
        return true;
    }
    if (tags->type != UCI_TYPE_LIST)
        return fail(e, 409, "unsupported_dhcp_host_dns", "A DHCP host tag has an unsupported UCI type.");
    uci_foreach_element(&tags->v.list, el) {
        struct uci_section *tag;
        if (!strcmp(el->name, managed)) continue;
        tag = named_section(ctx, dhcp, el->name, "tag");
        if (tag && dhcp_options_have_dns(uci_lookup_option(ctx, tag, "dhcp_option")))
            goto conflict;
    }
    return true;
conflict:
    return fail(e, 409, "dhcp_host_dns_conflict",
                "A static lease already has an external host-specific DHCPv4 DNS option.");
}

static bool lease_dns_read(struct uci_context *ctx, struct uci_package *dhcp,
                           struct uci_section *host, struct uci_section **tag_out,
                           struct dhcp_dns_addresses *addresses, struct api_error *e)
{
    const char *tag_id, *raw = NULL;
    struct uci_section *tag = lease_dns_tag(ctx, dhcp, host, &tag_id, e);
    struct uci_option *options;
    struct uci_element *el;
    size_t matches;
    char negated_tag[65];
    *tag_out = tag;
    if (!tag) return e->status < 400;
    uci_foreach_element(&tag->options, el)
        if (strcmp(el->name, "r3g_lease_dns") && strcmp(el->name, "r3g_host") &&
            strcmp(el->name, "dhcp_option")) goto bad;
    if (!dhcp_host_tag_references(ctx, host, tag_id, &matches, e)) return false;
    if (matches != 1) goto bad;
    snprintf(negated_tag, sizeof(negated_tag), "!%s", tag_id);
    uci_foreach_element(&dhcp->sections, el) {
        struct uci_section *other = uci_to_section(el);
        if (other == tag) continue;
        /* LEDE also uses networkid on class/match/boot sections and hosts. */
        if (!strcmp(option(ctx, other, "networkid", ""), tag_id)) goto bad;
        if (!strcmp(other->type, "host") &&
            (list_has(ctx, other, "match_tag", tag_id) ||
             list_has(ctx, other, "match_tag", negated_tag))) goto bad;
        if (other == host || strcmp(other->type, "host")) continue;
        if (!dhcp_host_tag_references(ctx, other, tag_id, &matches, e)) return false;
        if (matches || !strcmp(option(ctx, other, "r3g_dns_tag", ""), tag_id)) goto bad;
    }
    options = uci_lookup_option(ctx, tag, "dhcp_option");
    if (!options) goto bad;
    if (options->type == UCI_TYPE_STRING) raw = options->v.string;
    else if (options->type == UCI_TYPE_LIST) {
        uci_foreach_element(&options->v.list, el) {
            if (raw) goto bad;
            raw = el->name;
        }
    }
    if (raw && dhcp_dns_option_parse(raw, addresses)) return true;
bad:
    return fail(e, 409, "unsupported_dhcp_host_dns",
                "A static lease DNS tag must belong to one host and contain only its managed DNS list.");
}

static bool dhcp_host_dns_get(struct uci_context *ctx, struct uci_package *dhcp,
                              struct uci_section *host, json_object *dns,
                              struct api_error *e)
{
    struct uci_section *tag;
    struct dhcp_dns_addresses addresses = {0};
    if (!lease_dns_read(ctx, dhcp, host, &tag, &addresses, e)) return false;
    for (size_t i = 0; i < addresses.count; i++)
        json_object_array_add(dns, json_object_new_string(addresses.values[i]));
    return true;
}

static bool dhcp_stable_section(struct uci_context *ctx, struct uci_section *s,
                                const char *prefix, struct api_error *e)
{
    char id[40], suffix[17];
    struct uci_ptr ptr;
    if (!s->anonymous) return true;
    if (!random_hex(suffix, 8))
        return fail(e, 500, "random_failed", "Cannot generate a stable DHCP section identifier.");
    snprintf(id, sizeof(id), "%s%s", prefix, suffix);
    ptr = option_ptr(ctx, s, NULL, id);
    if (uci_lookup_section(ctx, s->package, id) || uci_rename(ctx, &ptr) != UCI_OK)
        return fail(e, 500, "uci_set_failed", "Cannot assign a stable DHCP section identifier.");
    return true;
}

static bool dhcp_stabilize_tag(struct uci_context *ctx, struct uci_section *host,
                                struct uci_section *tag, const char *marker,
                                const char *prefix, struct api_error *e)
{
    if (tag->anonymous) {
        const char *old = option(ctx, host, marker, "");
        if (!dhcp_stable_section(ctx, tag, prefix, e) ||
            !replace_exact_option(ctx, host, "tag", old, NULL, tag->e.name, NULL, e) ||
            !set_option(ctx, host, marker, tag->e.name, e)) return false;
    }
    return set_option(ctx, tag, "r3g_host", host->e.name, e);
}

static bool lease_dns_clear(struct uci_context *ctx, struct uci_package *dhcp,
                            struct uci_section *host, struct api_error *e)
{
    struct dhcp_dns_addresses addresses = {0};
    struct uci_section *tag;
    if (!lease_dns_read(ctx, dhcp, host, &tag, &addresses, e)) return false;
    return !tag || (replace_exact_option(ctx, host, "tag", tag->e.name, NULL, NULL, NULL, e) &&
                    delete_option(ctx, host, "r3g_dns_tag", e) && delete_section(ctx, tag, e));
}

static bool lease_dns_set(struct uci_context *ctx, struct uci_package *dhcp,
                          struct uci_section *host, json_object *dns,
                          struct api_error *e)
{
    struct dhcp_dns_addresses addresses = {0};
    struct uci_section *tag, *mask_tag = NULL;
    const char *mask_id;
    char option_value[DHCP_DNS_OPTION_SIZE], saved_mask[INET_ADDRSTRLEN];
    if (!lease_dns_read(ctx, dhcp, host, &tag, &addresses, e)) return false;
    if (!dns && !tag) {
        struct api_error conflict = {0};
        /* An implicit upgrade must leave externally configured host DNS alone. */
        if (!lease_dns_tags_safe(ctx, dhcp, host, &conflict)) return true;
    } else if (dns && !lease_dns_tags_safe(ctx, dhcp, host, e)) return false;
    if (uci_lookup_option(ctx, host, "r3g_mask_tag")) {
        if (!dhcp_host_mask_get(ctx, dhcp, host, saved_mask, sizeof(saved_mask), e)) return false;
        if (*saved_mask && !(mask_tag = lease_mask_tag(ctx, dhcp, host, &mask_id, e))) return false;
    }
    if (!dhcp_stable_section(ctx, host, "r3g_lease_", e) ||
        (mask_tag && !dhcp_stabilize_tag(ctx, host, mask_tag, "r3g_mask_tag", "r3g_mask_", e)) ||
        (tag && !dhcp_stabilize_tag(ctx, host, tag, "r3g_dns_tag", "r3g_dns_", e))) return false;
    /* Omission keeps even legacy values. Stabilize both references first so
     * deleting an earlier anonymous host cannot invalidate them on reload. */
    if (tag && !dns) return true;
    if (!tag) {
        if (uci_add_section(ctx, dhcp, "tag", &tag) != UCI_OK)
            return fail(e, 500, "uci_set_failed", "Cannot create a per-lease DNS tag.");
        if (!dhcp_stable_section(ctx, tag, "r3g_dns_", e) ||
            !set_option(ctx, tag, "r3g_lease_dns", "1", e) ||
            !set_option(ctx, tag, "r3g_host", host->e.name, e) ||
            !replace_exact_option(ctx, host, "tag", NULL, NULL, tag->e.name, NULL, e) ||
            !set_option(ctx, host, "r3g_dns_tag", tag->e.name, e)) return false;
    }
    addresses.count = 0;
    for (size_t i = 0; dns && i < json_object_array_length(dns); i++) {
        const char *address = json_object_get_string(json_object_array_get_idx(dns, i));
        if (!ipv4_unicast(address) ||
            !dhcp_dns_address_add(&addresses, address, strlen(address)))
            return invalid(e, "A static lease DNS override must contain distinct unicast IPv4 addresses.");
    }
    /* A host tag takes precedence over pool option 6. dnsmasq expands the
     * zero address to the local address of this DHCP context. */
    if (addresses.count) dhcp_dns_option_format(&addresses, option_value);
    else snprintf(option_value, sizeof(option_value), "%s", DHCP_DNS_TO_ROUTER);
    return delete_option(ctx, tag, "dhcp_option", e) &&
           add_list(ctx, tag, "dhcp_option", option_value, e);
}

static bool mac_array_validate(json_object *array, struct api_error *e)
{
    static const char *const mac_keys[] = { "mac", "disabled", "time_group", "name", NULL };
    if (!array || !json_object_is_type(array, json_type_array) ||
        json_object_array_length(array) > MAX_LEASES)
        return invalid(e, "Each DHCP blacklist supports at most 64 MAC addresses.");
    for (size_t i = 0; i < json_object_array_length(array); i++) {
        json_object *item = json_object_array_get_idx(array, i);
        json_object *disabled_value;
        const char *mac, *name;
        bool disabled;
        if (!object_keys(item, mac_keys, e) ||
            !json_object_object_get_ex(item, "disabled", &disabled_value) ||
            !string_field(item, "mac", "", &mac, e) ||
            !bool_field(item, "disabled", false, &disabled, e) || !v_mac(mac))
            return invalid(e, "DHCP blacklist entries require a valid unicast MAC address.");
        if (!dhcp_route_label_field(item, "name", &name, e)) return false;
        if (!time_group_ref_valid(item, e)) return false;
        for (size_t j = 0; j < i; j++)
            if (!strcasecmp(mac, jstr(json_object_array_get_idx(array, j), "mac")))
                return invalid(e, "Duplicate MAC addresses are not allowed in a DHCP blacklist.");
    }
    return true;
}

/* Older clients can toggle an existing MAC without knowing its time group/name.
 * Resolve omissions before regenerating the zone copies, since the set of
 * zones and the section IDs can change in the same request. */
static bool blacklist_inherit_time_groups(struct uci_context *ctx, struct uci_package *firewall,
                                          json_object *array, const char *kind, struct api_error *e)
{
    json_object *saved = json_object_new_array();
    bool ok;
    if (!saved) return fail(e, 500, "out_of_memory", "Cannot allocate DHCP blacklist entries.");
    ok = read_blacklist_kind(ctx, firewall, kind, saved, false, e);
    for (size_t i = 0; ok && i < json_object_array_length(array); i++) {
        json_object *item = json_object_array_get_idx(array, i);
        json_object *prior;
        const char *time_group, *name;
        prior = blacklist_find(saved, jstr(item, "mac"));
        time_group = jstr(prior, "time_group");
        if (!has_key(item, "time_group") && *time_group)
            ok = blacklist_add_time_group(item, time_group, e) && time_group_ref_valid(item, e);
        name = jstr(prior, "name");
        if (ok && !has_key(item, "name") && *name) {
            json_object *label = json_object_new_string(name);
            if (!label || json_object_object_add(item, "name", label) != 0) {
                json_object_put(label);
                ok = fail(e, 500, "out_of_memory", "Cannot preserve a DHCP blacklist name.");
            }
        }
    }
    json_object_put(saved);
    return ok;
}

#define DHCP_BLACKLIST_ID_SIZE 32

/* mac_array_validate() has checked the six colon-separated octets. */
static void blacklist_rule_id(char id[DHCP_BLACKLIST_ID_SIZE], const char *kind,
                              const char *mac, unsigned int zone_index)
{
    char compact[13];
    for (size_t i = 0; i < sizeof(compact) - 1; i++)
        compact[i] = (char)tolower((unsigned char)mac[i + i / 2]);
    compact[sizeof(compact) - 1] = '\0';
    snprintf(id, DHCP_BLACKLIST_ID_SIZE, "r3g%c_%s_%u",
             !strcmp(kind, "dhcp4-blacklist") ? '4' : '6', compact, zone_index);
}

static bool update_blacklist_kind(struct uci_context *ctx, struct uci_package *firewall,
                                  json_object *array, const char *kind,
                                  const char zones[MAX_DHCP_SERVERS][64], size_t zone_count,
                                  const char *family, const char *port,
                                  struct api_error *e)
{
    struct uci_element *el, *tmp;
    if (zone_count > MAX_DHCP_SERVERS)
        return fail(e, 500, "blacklist_zone_limit", "Too many DHCP blacklist zones.");
    for (size_t i = 0; i < json_object_array_length(array); i++) {
        json_object *item = json_object_array_get_idx(array, i);
        const char *mac = jstr(item, "mac");
        const char *time_group = jstr(item, "time_group");
        const char *name = jstr(item, "name");
        bool disabled = json_object_get_boolean(json_object_object_get(item, "disabled"));
        for (unsigned int zi = 0; zi < zone_count; zi++) {
            char id[DHCP_BLACKLIST_ID_SIZE];
            struct uci_section *rule;
            struct uci_element *existing;
            struct uci_ptr rename;
            blacklist_rule_id(id, kind, mac, zi);
            rule = named_section(ctx, firewall, id, "rule");
            if (uci_lookup_section(ctx, firewall, id) &&
                (!rule || strcmp(option(ctx, rule, "r3g_managed", ""), "1") ||
                 strcmp(option(ctx, rule, "r3g_kind", ""), kind)))
                return fail(e, 409, "blacklist_state_conflict",
                            "A non-managed firewall section already uses a DHCP blacklist rule ID.");
            if (!rule) {
                uci_foreach_element(&firewall->sections, existing) {
                    struct uci_section *candidate = uci_to_section(existing);
                    struct uci_option *source;
                    struct uci_element *entry;
                    bool source_match = false;
                    if (strcmp(candidate->type, "rule") ||
                        strcmp(option(ctx, candidate, "name", ""), id) ||
                        strcmp(option(ctx, candidate, "r3g_managed", ""), "1") ||
                        strcmp(option(ctx, candidate, "r3g_kind", ""), kind) ||
                        strcmp(option(ctx, candidate, "r3g_zone", ""), zones[zi]))
                        continue;
                    source = uci_lookup_option(ctx, candidate, "src_mac");
                    if (!source || source->type != UCI_TYPE_LIST) continue;
                    uci_foreach_element(&source->v.list, entry)
                        if (!strcasecmp(entry->name, mac)) source_match = true;
                    if (!source_match) continue;
                    if (rule && rule != candidate)
                        return fail(e, 409, "blacklist_state_conflict",
                                    "Multiple anonymous managed blacklist rules match one stable rule ID.");
                    rule = candidate;
                }
            }
            if (!rule && uci_add_section(ctx, firewall, "rule", &rule) != UCI_OK)
                return fail(e, 500, "uci_set_failed", "Cannot create a DHCP blacklist firewall rule.");
            if (strcmp(rule->e.name, id)) {
                if (uci_lookup_section(ctx, firewall, id))
                    return fail(e, 409, "blacklist_state_conflict",
                                "A non-managed firewall section already uses a DHCP blacklist rule ID.");
                rename = option_ptr(ctx, rule, NULL, NULL);
                rename.value = id;
                if (uci_rename(ctx, &rename) != UCI_OK)
                    return fail(e, 500, "uci_set_failed", "Cannot assign a stable DHCP blacklist firewall rule ID.");
            }
            if (!set_option(ctx, rule, "name", id, e) ||
                !set_option(ctx, rule, "r3g_name", name, e) ||
                !set_option(ctx, rule, "r3g_managed", "1", e) ||
                !set_option(ctx, rule, "r3g_kind", kind, e) ||
                !set_option(ctx, rule, "r3g_zone", zones[zi], e) ||
                !set_option(ctx, rule, "src", zones[zi], e) ||
                !set_option(ctx, rule, "family", family, e) ||
                !set_option(ctx, rule, "proto", "udp", e) ||
                !set_option(ctx, rule, "dest_port", port, e) ||
                !set_option(ctx, rule, "target", "REJECT", e) ||
                !set_option(ctx, rule, "enabled", disabled ? "0" : "1", e) ||
                !(*time_group ? set_option(ctx, rule, "r3g_time_group", time_group, e) :
                                delete_option(ctx, rule, "r3g_time_group", e)) ||
                !delete_option(ctx, rule, "src_mac", e) ||
                !add_list(ctx, rule, "src_mac", mac, e))
                return false;
        }
    }
    uci_foreach_element_safe(&firewall->sections, tmp, el) {
        struct uci_section *rule = uci_to_section(el);
        bool keep = false;
        if (strcmp(rule->type, "rule") || strcmp(option(ctx, rule, "r3g_managed", ""), "1") ||
            strcmp(option(ctx, rule, "r3g_kind", ""), kind)) continue;
        for (unsigned int zi = 0; zi < zone_count && !keep; zi++) {
            for (size_t i = 0; i < json_object_array_length(array); i++) {
                char id[DHCP_BLACKLIST_ID_SIZE];
                const char *mac = jstr(json_object_array_get_idx(array, i), "mac");
                blacklist_rule_id(id, kind, mac, zi);
                if (!strcmp(rule->e.name, id) &&
                    !strcmp(option(ctx, rule, "r3g_zone", ""), zones[zi]))
                    keep = true;
            }
        }
        if (!keep && !delete_section(ctx, rule, e)) return false;
    }
    return true;
}

static bool prepare_routes(struct uci_context *ctx, json_object *body,
                           struct changes *ch, struct api_error *e)
{
    static const char *const topkeys[] = { "routes", NULL };
    static const char *const routekeys[] = {
        "id", "family", "target", "mask", "gateway", "metric", "interface", "enabled", "name", NULL
    };
    struct uci_package *network = load_package(ctx, "network", e);
    struct uci_section *seen[MAX_ROUTES];
    const char *seen_target[MAX_ROUTES], *seen_mask[MAX_ROUTES], *seen_iface[MAX_ROUTES], *seen_family[MAX_ROUTES];
    json_object *array;
    size_t count;
    struct uci_element *el, *tmp;
    struct route_vlan_state vlan_state;
    if (!network || !object_keys(body, topkeys, e) ||
        !json_object_object_get_ex(body, "routes", &array) || !array ||
        !json_object_is_type(array, json_type_array) ||
        (count = json_object_array_length(array)) > MAX_ROUTES)
        return invalid(e, "Supply at most 32 static routes.");
    if (!route_vlan_state_get(ctx, network, &vlan_state, e)) return false;
    {
        const char *lan_ip, *lan_mask;
        if (!lan_address(ctx, network, &lan_ip, &lan_mask, e)) return false;
        (void)lan_mask;
        snprintf(ch->lan_ip, sizeof(ch->lan_ip), "%s", lan_ip);
    }
    for (size_t i = 0; i < count; i++) {
        json_object *item = json_object_array_get_idx(array, i);
        const char *id, *family, *target, *mask, *gateway, *iface, *name;
        int64_t metric;
        bool enabled;
        struct uci_section *route = NULL;
        char metric_text[16];
        if (!object_keys(item, routekeys, e) ||
            !string_field(item, "id", "", &id, e) ||
            !string_field(item, "family", "", &family, e) ||
            !string_field(item, "target", "", &target, e) ||
            !string_field(item, "mask", "", &mask, e) ||
            !string_field(item, "gateway", "", &gateway, e) ||
            !string_field(item, "interface", "", &iface, e) ||
            !int_field(item, "metric", 0, &metric, e) ||
            !bool_field(item, "enabled", true, &enabled, e) ||
            !dhcp_route_label_field(item, "name", &name, e)) return false;
        if ((strcmp(family, "ipv4") && strcmp(family, "ipv6")) || !*target ||
            !v_identifier(iface) || metric < 0 || metric > 65535 ||
            !named_section(ctx, network, iface, "interface"))
            return invalid(e, "Route family, interface or metric is invalid.");
        /* Even a disabled WAN2 reference prevents releasing its switch port. */
        if ((enabled || !*id || !strcmp(iface, "wan2")) &&
            !route_interface_active(ctx, network, family, iface, &vlan_state, e))
            return fail(e, 409, "unsupported_route_interface",
                        "Enabled static routes and new routes must use an enabled R3G v1 WAN, LAN1 or separate LAN2 VLAN interface. WAN2 requires active Multi-WAN and IPv4.");
        if (!strcmp(family, "ipv4")) {
            if (!route_ipv4_target_valid(target, mask) ||
                (*gateway && !ipv4_unicast(gateway)))
                return invalid(e, "IPv4 routes require a canonical destination and an optional unicast gateway.");
            if (vlan_state.wan2 && enabled && !ipv4_number(mask))
                return fail(e, 409, "multiwan_default_route",
                            "Multi-WAN manages the IPv4 default routes. Disable the static default route or choose a more specific destination.");
        } else {
            uint64_t bits;
            if (!decimal(mask, 128, &bits) ||
                !route_ipv6_target_valid(target, bits) ||
                (*gateway && !ipv6_unicast(gateway)))
                return invalid(e, "IPv6 routes require a canonical destination and an optional unicast gateway.");
        }
        for (size_t j = 0; j < i; j++)
            if (!strcmp(family, seen_family[j]) && route_target_equal(family, target, seen_target[j]) &&
                route_mask_equal(family, mask, seen_mask[j]) &&
                !strcmp(iface, seen_iface[j]))
                return invalid(e, "Duplicate static routes are not allowed.");
        if (*id) {
            if (!v_identifier(id)) return invalid(e, "Invalid static route identifier.");
            route = named_section(ctx, network, id, !strcmp(family, "ipv4") ? "route" : "route6");
            if (!route || strcmp(option(ctx, route, "r3g_managed", ""), "1"))
                return invalid(e, "Only an existing managed static route may be updated.");
            for (size_t j = 0; j < i; j++)
                if (seen[j] == route) return invalid(e, "Duplicate static route identifier.");
            if (!name) {
                const char *saved_name;
                if (!dhcp_route_label_get(ctx, route, &saved_name, e)) return false;
            }
        } else if (uci_add_section(ctx, network, !strcmp(family, "ipv4") ? "route" : "route6", &route) != UCI_OK)
            return fail(e, 500, "uci_set_failed", "Cannot create a static route.");
        seen[i] = route;
        seen_target[i] = target; seen_mask[i] = mask; seen_iface[i] = iface; seen_family[i] = family;
        snprintf(metric_text, sizeof(metric_text), "%lld", (long long)metric);
        if (!set_option(ctx, route, "r3g_managed", "1", e) ||
            (name && !set_option(ctx, route, "r3g_name", name, e)) ||
            !set_option(ctx, route, "target", target, e) ||
            !set_option(ctx, route, "netmask", mask, e) ||
            !set_option(ctx, route, "interface", iface, e) ||
            !set_option(ctx, route, "metric", metric_text, e) ||
            !set_option(ctx, route, "disabled", enabled ? "0" : "1", e)) return false;
        if (*gateway) {
            if (!set_option(ctx, route, "gateway", gateway, e)) return false;
        } else if (!delete_option(ctx, route, "gateway", e)) return false;
    }
    uci_foreach_element_safe(&network->sections, tmp, el) {
        struct uci_section *route = uci_to_section(el);
        bool keep = false;
        if ((strcmp(route->type, "route") && strcmp(route->type, "route6")) ||
            strcmp(option(ctx, route, "r3g_managed", ""), "1")) continue;
        for (size_t i = 0; i < count; i++) if (route == seen[i]) keep = true;
        if (!keep && !delete_section(ctx, route, e)) return false;
    }
    ch->packages[ch->count++] = network;
    return true;
}

static bool dhcp_servers_topology(struct uci_context *ctx, struct uci_package *network,
                                  json_object *servers, struct api_error *e)
{
    struct route_vlan_state state;
    if (!servers) return true;
    if (!route_vlan_state_get(ctx, network, &state, e)) return false;
    for (size_t i = 0; i < json_object_array_length(servers); i++) {
        json_object *item = json_object_array_get_idx(servers, i);
        const char *binding;
        struct uci_section *iface;
        if (!item || !json_object_is_type(item, json_type_object) ||
            !string_field(item, "interface", "", &binding, e))
            return false;
        iface = named_section(ctx, network, binding, "interface");
        if (!strcmp(binding, "lan")) {
            if (!state.lan1 || !iface || option_bool(ctx, iface, "disabled", false))
                return fail(e, 409, "unsupported_dhcp",
                            "The candidate DHCP configuration requires an enabled LAN1 VLAN interface.");
        } else if (!strcmp(binding, "r3g_lan2")) {
            if (!state.lan2 || !iface || option_bool(ctx, iface, "disabled", false))
                return fail(e, 409, "unsupported_dhcp",
                            "The candidate DHCP configuration requires a separate enabled LAN2 VLAN interface.");
        } else {
            return invalid(e, "DHCP servers may bind only to the verified LAN1 or separate LAN2 interface.");
        }
    }
    return true;
}

static bool prepare_dhcp(struct uci_context *ctx, json_object *body,
                         struct changes *ch, struct api_error *e)
{
    static const char *const keys[] = {
        "start", "limit", "leasetime", "disabled", "leases", "servers", "blacklist", NULL
    };
    static const char *const hostkeys[] = {
        "id", "name", "mac", "ip", "netmask", "dns", "disabled", "display_name", NULL
    };
    static const char *const serverkeys[] = {
        "id", "name", "interface", "ipaddr", "netmask", "gateway", "dns", "start", "limit", "leasetime", "disabled", NULL
    };
    static const char *const blacklistkeys[] = { "ipv4", "ipv6", NULL };
    struct reservation {
        struct uci_section *section;
        const char *name, *mac, *ip, *display_name;
        bool disabled;
        json_object *dns;
        bool dns_present, netmask_present;
        char netmask[INET_ADDRSTRLEN];
    } reservations[MAX_LEASES];
    struct uci_package *p, *network, *firewall = NULL, *http = NULL;
    struct uci_section *lan, *whitelist[MAX_LEASES];
    struct uci_element *el, *tmp;
    const char *lan_ip, *mask, *leasetime;
    const char *reservation_lan_ip, *reservation_lan_mask;
    char reservation_gateway[INET_ADDRSTRLEN];
    char original_lan_ip[INET_ADDRSTRLEN], original_lan_mask[INET_ADDRSTRLEN];
    int64_t start, limit;
    bool disabled, lan_changed = false, pools_changed = false;
    size_t nw = 0, nr = 0;
    json_object *leases = NULL;
    json_object *servers = NULL, *blacklist = NULL, *v4_blacklist = NULL, *v6_blacklist = NULL;
    char blacklist_zones[MAX_DHCP_SERVERS][64];
    size_t blacklist_zone_count = 0;
    char value[32];
    if (!object_keys(body, keys, e)) return false;
    if (json_object_object_get_ex(body, "servers", &servers) &&
        (!servers || !json_object_is_type(servers, json_type_array) ||
         json_object_array_length(servers) < 1 ||
         json_object_array_length(servers) > MAX_DHCP_SERVERS))
        return invalid(e, "Supply between one and eight DHCP server configurations.");
    if (json_object_object_get_ex(body, "blacklist", &blacklist)) {
        if (!object_keys(blacklist, blacklistkeys, e) ||
            !json_object_object_get_ex(blacklist, "ipv4", &v4_blacklist) ||
            !json_object_object_get_ex(blacklist, "ipv6", &v6_blacklist))
            return invalid(e, "IPv4 and IPv6 DHCP blacklist arrays are required.");
        if (!mac_array_validate(v4_blacklist, e) || !mac_array_validate(v6_blacklist, e)) return false;
    }
    if (!(p = load_package(ctx, "dhcp", e)) || !(network = load_package(ctx, "network", e)) ||
        !dhcp_servers_topology(ctx, network, servers, e) ||
        !lan_address(ctx, network, &lan_ip, &mask, e)) return false;
    if (!r3g_dsa_default(ctx, network, NULL))
        return fail(e, 409, "unsupported_dsa", "DHCP writes require the verified default DSA management bridge.");
    snprintf(original_lan_ip, sizeof(original_lan_ip), "%s", lan_ip);
    snprintf(original_lan_mask, sizeof(original_lan_mask), "%s", mask);
    snprintf(ch->lan_ip, sizeof(ch->lan_ip), "%s", lan_ip);
    if (blacklist && (!(firewall = load_package(ctx, "firewall", e)) ||
        !blacklist_inherit_time_groups(ctx, firewall, v4_blacklist, "dhcp4-blacklist", e) ||
        !blacklist_inherit_time_groups(ctx, firewall, v6_blacklist, "dhcp6-blacklist", e))) return false;
    lan = named_section(ctx, p, "lan", "dhcp");
    if (!lan || strcmp(option(ctx, lan, "interface", ""), "lan"))
        return fail(e, 409, "unsupported_dhcp", "An existing dhcp.lan bound to lan is required.");
    reservation_lan_ip = lan_ip;
    reservation_lan_mask = mask;
    snprintf(reservation_gateway, sizeof(reservation_gateway), "%s",
             option(ctx, lan, "r3g_gateway", lan_ip));
    if (servers) {
        for (size_t i = 0; i < json_object_array_length(servers); i++) {
            json_object *item = json_object_array_get_idx(servers, i);
            if (!strcmp(jstr(item, "interface"), "lan")) {
                reservation_lan_ip = jstr(item, "ipaddr");
                reservation_lan_mask = jstr(item, "netmask");
                snprintf(reservation_gateway, sizeof(reservation_gateway), "%s",
                         jstr(item, "gateway"));
                if (!reservation_gateway[0])
                    snprintf(reservation_gateway, sizeof(reservation_gateway), "%s",
                             reservation_lan_ip);
                break;
            }
        }
    }
    if (!v_lan_pair(reservation_lan_ip, reservation_lan_mask))
        return invalid(e, "The LAN1 DHCP server requires a valid IPv4 address and netmask.");
    if (!int_field(body, "start", option_integer(ctx, lan, "start", 100), &start, e) ||
        !int_field(body, "limit", option_integer(ctx, lan, "limit", 150), &limit, e) ||
        !string_field(body, "leasetime", option(ctx, lan, "leasetime", "12h"), &leasetime, e) ||
        !bool_field(body, "disabled", option_bool(ctx, lan, "ignore", false), &disabled, e)) return false;
    if (!servers && !pool_valid(lan_ip, mask, start, limit))
        return invalid(e, "The DHCP pool must fit the LAN subnet and must not include the router.");
    if (!lease_time_valid(leasetime))
        return invalid(e, "Lease time must be a positive number of m, h or d, at most 30 days.");
    uci_foreach_element(&p->sections, el) {
        struct uci_section *host = uci_to_section(el);
        if (!host_visible(ctx, host, lan_ip, mask)) continue;
        if (nw == MAX_LEASES) return invalid(e, "At most 64 LAN reservations can be managed.");
        whitelist[nw++] = host;
    }
    if (json_object_object_get_ex(body, "leases", &leases)) {
        if (!leases || !json_object_is_type(leases, json_type_array) ||
            (nr = json_object_array_length(leases)) > MAX_LEASES)
            return invalid(e, "At most 64 static reservations are allowed.");
        for (size_t i = 0; i < nr; i++) {
            json_object *h = json_object_array_get_idx(leases, i);
            json_object *netmask_value = NULL;
            const char *id;
            struct reservation *r = &reservations[i];
            r->section = NULL;
            r->dns = NULL;
            r->dns_present = false;
            r->netmask_present = false;
            r->netmask[0] = 0;
            if (!object_keys(h, hostkeys, e) || !string_field(h, "id", "", &id, e) ||
                !string_field(h, "name", "", &r->name, e) ||
                !string_field(h, "mac", "", &r->mac, e) ||
                !string_field(h, "ip", "", &r->ip, e) ||
                !dhcp_route_label_field(h, "display_name", &r->display_name, e)) return false;
            if (*id) {
                if (!v_identifier(id)) return invalid(e, "Invalid reservation identifier.");
                for (size_t j = 0; j < nw; j++)
                    if (!strcmp(whitelist[j]->e.name, id)) r->section = whitelist[j];
                if (!r->section) return invalid(e, "Reservation identifier is not an existing LAN host.");
            } else if (v_mac(r->mac) && v_ipv4(r->ip)) {
                /* Legacy clients may omit IDs. Keep the same host (and its
                 * optional metadata) only for an exact MAC/address identity. */
                for (size_t j = 0; j < nw; j++)
                    if (!strcasecmp(option(ctx, whitelist[j], "mac", ""), r->mac) &&
                        ipv4_number(option(ctx, whitelist[j], "ip", "")) == ipv4_number(r->ip)) {
                        if (r->section) return invalid(e, "A legacy reservation matches multiple LAN hosts.");
                        r->section = whitelist[j];
                    }
            }
            if (r->section && !r->display_name) {
                const char *saved_name;
                if (!dhcp_route_label_get(ctx, r->section, &saved_name, e)) return false;
            }
            if (r->section &&
                !dhcp_host_mask_get(ctx, p, r->section, r->netmask,
                                    sizeof(r->netmask), e)) return false;
            if (json_object_object_get_ex(h, "netmask", &netmask_value)) {
                const char *requested_mask;
                if (!string_value(netmask_value, &requested_mask, e)) return false;
                if (strlen(requested_mask) >= sizeof(r->netmask))
                    return invalid(e, "A static lease subnet mask is too long.");
                snprintf(r->netmask, sizeof(r->netmask), "%s", requested_mask);
                r->netmask_present = true;
            }
            if (!bool_field(h, "disabled",
                            r->section ? !option_bool(ctx, r->section, "enable", true) : false,
                            &r->disabled, e)) return false;
            r->dns_present = json_object_object_get_ex(h, "dns", &r->dns);
            if (r->dns_present && !json_ipv4_dns_valid(r->dns, DHCP_LEASE_DNS_MAX, e)) return false;
            if (*r->name && !v_hostname(r->name))
                return invalid(e, "Reservation name must be empty or an ASCII hostname of 1-63 bytes (letters, digits, internal hyphens).");
            if (!v_mac(r->mac) || !host_ip_valid(r->ip, reservation_lan_ip, reservation_lan_mask))
                return invalid(e, "Reservations require a unicast MAC and a usable LAN address, excluding router/network/broadcast.");
            if (!dhcp_host_mask_validate(r->ip, r->netmask, reservation_lan_ip,
                                         reservation_lan_mask, reservation_gateway, e))
                return false;
            for (size_t j = 0; j < i; j++) {
                if (!strcasecmp(r->mac, reservations[j].mac) ||
                    ipv4_number(r->ip) == ipv4_number(reservations[j].ip) ||
                    (r->section && r->section == reservations[j].section))
                    return invalid(e, "Reservation MACs, addresses and identifiers must be unique.");
            }
        }
        /* Unknown/other-network hosts are never removed. Also avoid introducing
         * conflicts with their individual MAC/IP entries, including list MACs. */
        uci_foreach_element(&p->sections, el) {
            struct uci_section *host = uci_to_section(el);
            bool allowed = false;
            if (strcmp(host->type, "host")) continue;
            for (size_t j = 0; j < nw; j++) if (host == whitelist[j]) allowed = true;
            if (allowed) continue;
            for (size_t i = 0; i < nr; i++) {
                struct uci_option *mac = uci_lookup_option(ctx, host, "mac");
                const char *other_ip = option(ctx, host, "ip", "");
                if (v_ipv4(other_ip) && ipv4_number(other_ip) == ipv4_number(reservations[i].ip))
                    return invalid(e, "A reservation conflicts with an unmanaged DHCP host.");
                if (mac && mac->type == UCI_TYPE_STRING && !strcasecmp(mac->v.string, reservations[i].mac))
                    return invalid(e, "A reservation MAC is already used by an unmanaged DHCP host.");
                if (mac && mac->type == UCI_TYPE_LIST) {
                    struct uci_element *entry;
                    uci_foreach_element(&mac->v.list, entry)
                        if (!strcasecmp(entry->name, reservations[i].mac))
                            return invalid(e, "A reservation MAC is already used by an unmanaged DHCP host.");
                }
            }
        }
        /* Removing a host can also free the next section (a DNS or mask
         * tag). Walk only the captured whitelist of visible LAN hosts. */
        for (size_t i = 0; i < nw; i++) {
            struct uci_section *host = whitelist[i];
            bool keep = false;
            for (size_t j = 0; j < nr; j++) if (reservations[j].section == host) keep = true;
            if (!keep &&
                (!lease_dns_clear(ctx, p, host, e) ||
                 !dhcp_host_mask_clear(ctx, p, host, e) ||
                 !delete_section(ctx, host, e))) return false;
        }
        for (size_t i = 0; i < nr; i++) {
            struct reservation *r = &reservations[i];
            if (!r->section && uci_add_section(ctx, p, "host", &r->section) != UCI_OK)
                return fail(e, 500, "uci_set_failed", "Cannot create DHCP reservation.");
            if (!set_option(ctx, r->section, "name", r->name, e) ||
                (r->display_name && !set_option(ctx, r->section, "r3g_name", r->display_name, e)) ||
                !set_option(ctx, r->section, "mac", r->mac, e) ||
                !set_option(ctx, r->section, "ip", r->ip, e) ||
                !set_option(ctx, r->section, "r3g_managed", "1", e) ||
                !set_option(ctx, r->section, "enable", r->disabled ? "0" : "1", e)) return false;
            if (!lease_dns_set(ctx, p, r->section, r->dns, e)) return false;
            if (r->netmask_present &&
                (*r->netmask ? !dhcp_host_mask_set(ctx, p, r->section, r->netmask, e) :
                               !dhcp_host_mask_clear(ctx, p, r->section, e))) return false;
        }
    } else {
        for (size_t i = 0; i < nw; i++)
            if (!strcmp(option(ctx, whitelist[i], "r3g_managed", ""), "1") &&
                !lease_dns_set(ctx, p, whitelist[i], NULL, e)) return false;
    }
    /* With servers present, compare the authoritative LAN row against the
     * original ignore flag below, before writing any top-level default. */
    if (!servers && !disabled && option_bool(ctx, lan, "ignore", false)) pools_changed = true;
    snprintf(value, sizeof(value), "%lld", (long long)start);
    if (!set_option(ctx, lan, "start", value, e)) return false;
    snprintf(value, sizeof(value), "%lld", (long long)limit);
    if (!set_option(ctx, lan, "limit", value, e) ||
        !set_option(ctx, lan, "leasetime", leasetime, e) ||
        (!servers && !set_option(ctx, lan, "ignore", disabled ? "1" : "0", e))) return false;
    if (servers) {
        struct uci_section *seen_servers[MAX_DHCP_SERVERS];
        const char *seen_interfaces[MAX_DHCP_SERVERS];
        size_t nservers = json_object_array_length(servers);
        bool has_lan = false;
        for (size_t i = 0; i < nservers; i++) {
            json_object *item = json_object_array_get_idx(servers, i), *dns = NULL;
            struct uci_section *netif, *pool = NULL;
            const char *id, *binding, *server_ip, *server_mask, *server_gateway, *server_lease;
            const char *name, *current_name;
            int64_t server_start, server_limit;
            bool server_disabled, dns_present;
            char opt1[64], opt3[64], opt6[DHCP_DNS_OPTION_SIZE], old1[64], old3[64];
            char old6[DHCP_DNS_OPTION_SIZE], num[16];
            if (!object_keys(item, serverkeys, e) ||
                !string_field(item, "id", "", &id, e) ||
                !string_field(item, "name", NULL, &name, e) ||
                !string_field(item, "interface", "", &binding, e) ||
                !string_field(item, "ipaddr", "", &server_ip, e) ||
                !string_field(item, "netmask", "", &server_mask, e) ||
                !string_field(item, "gateway", "", &server_gateway, e) ||
                !int_field(item, "start", 100, &server_start, e) ||
                !int_field(item, "limit", 150, &server_limit, e) ||
                !string_field(item, "leasetime", "12h", &server_lease, e) ||
                !bool_field(item, "disabled", false, &server_disabled, e)) return false;
            if (!*server_gateway) server_gateway = server_ip;
            if ((*id && !v_identifier(id)) || !v_identifier(binding) ||
                (!strcmp(binding, "lan") != !strcmp(id, "lan")) ||
                (!strcmp(binding, "wan") || !strcmp(binding, "wan6") || !strcmp(binding, "loopback")) ||
                (strcmp(binding, "lan") && strcmp(binding, "r3g_lan2")))
                return invalid(e, "DHCP servers may bind only to the LAN1 or LAN2 logical interface.");
            netif = named_section(ctx, network, binding, "interface");
            if (!netif || option_bool(ctx, netif, "disabled", false) ||
                !v_lan_pair(server_ip, server_mask) ||
                !pool_valid(server_ip, server_mask, server_start, server_limit) ||
                (strcmp(server_gateway, server_ip) && !host_ip_valid(server_gateway, server_ip, server_mask)) ||
                !lease_time_valid(server_lease))
                return invalid(e, "DHCP server address, pool, gateway, mask or lease time is invalid.");
            if (!strcmp(binding, "r3g_lan2")) {
                bool lan2_ambiguous, lan1_ambiguous;
                char expected[32], resolved[64];
                struct uci_section *vlan;
                struct uci_section *lan_vlan;
                if (!vlan_layout_unique(ctx, network, e)) return false;
                vlan = vlan_for_port(ctx, network, physical_switch_port(1), &lan2_ambiguous);
                lan_vlan = vlan_for_port(ctx, network, physical_switch_port(0), &lan1_ambiguous);
                if (lan2_ambiguous || lan1_ambiguous || !vlan || vlan == lan_vlan ||
                    option_integer(ctx, vlan, "vlan", -1) ==
                    option_integer(ctx, lan_vlan, "vlan", -2) ||
                    !list_has(ctx, vlan, "ports", "6t") ||
                    !device_name(ctx, network, netif, resolved, sizeof(resolved), 0))
                    return fail(e, 409, "unsupported_dhcp", "LAN2 DHCP requires a separate enabled LAN2 VLAN and logical interface.");
                snprintf(expected, sizeof(expected), "eth0.%lld",
                         (long long)option_integer(ctx, vlan, "vlan", -1));
                if (strcmp(resolved, expected))
                    return fail(e, 409, "unsupported_dhcp", "The LAN2 logical interface does not match its R3G v1 switch VLAN.");
            }
            dns_present = json_object_object_get_ex(item, "dns", &dns);
            if (dns_present && !json_ipv4_dns_valid(dns, DHCP_POOL_DNS_MAX, e)) return false;
            for (size_t j = 0; j < i; j++)
                if (!strcmp(binding, seen_interfaces[j]))
                    return invalid(e, "Each DHCP server must bind to a different interface.");
            if (!strcmp(binding, "lan")) has_lan = true;
            for (size_t j = 0; j < nservers; j++) {
                json_object *other;
                const char *other_ip, *other_mask, *other_id;
                if (j >= i) break;
                other = json_object_array_get_idx(servers, j);
                other_ip = jstr(other, "ipaddr"); other_mask = jstr(other, "netmask"); other_id = jstr(other, "id");
                if ((*id && *other_id && !strcmp(id, other_id)) ||
                    (v_ipv4(other_ip) && v_netmask(other_mask) &&
                     ((ipv4_number(server_ip) & ipv4_number(server_mask)) == (ipv4_number(other_ip) & ipv4_number(server_mask)) ||
                      (ipv4_number(server_ip) & ipv4_number(other_mask)) == (ipv4_number(other_ip) & ipv4_number(other_mask)))))
                    return invalid(e, "DHCP server identifiers and IPv4 subnets must be unique.");
            }
            if (*id) {
                pool = named_section(ctx, p, id, "dhcp");
                if (pool && strcmp(id, "lan") && strcmp(option(ctx, pool, "r3g_managed", ""), "1"))
                    return invalid(e, "Only an existing managed DHCP server can be updated.");
            }
            uci_foreach_element(&p->sections, el) {
                struct uci_section *other = uci_to_section(el);
                if (other != pool && !strcmp(other->type, "dhcp") &&
                    !strcmp(option(ctx, other, "interface", ""), binding))
                    return fail(e, 409, "unsupported_dhcp",
                                "Another managed or unmanaged DHCP pool already uses this interface.");
            }
            if (!pool || strcmp(option(ctx, pool, "interface", ""), binding) ||
                (!server_disabled && option_bool(ctx, pool, "ignore", false))) pools_changed = true;
            if (!pool && uci_add_section(ctx, p, "dhcp", &pool) != UCI_OK)
                return fail(e, 500, "uci_set_failed", "Cannot create a DHCP server section.");
            current_name = dhcp_pool_name(ctx, pool, binding);
            if (!name) name = current_name;
            if (strcmp(name, current_name)) {
                if (!v_identifier(name) || strlen(name) > 32)
                    return invalid(e, "A DHCP server name requires 1-32 letters, digits or underscores.");
                if (!set_option(ctx, pool, "r3g_name", name, e)) return false;
            }
            for (size_t j = 0; j < i; j++)
                if (!strcmp(name, dhcp_pool_name(ctx, seen_servers[j], seen_interfaces[j])))
                    return invalid(e, "DHCP server names must be unique.");
            seen_servers[i] = pool; seen_interfaces[i] = binding;
            if (strcmp(server_ip, option(ctx, netif, "ipaddr", "")) ||
                strcmp(server_mask, option(ctx, netif, "netmask", ""))) {
                struct uci_section *wan = named_section(ctx, network, "wan", "interface");
                if (!strcmp(option(ctx, wan, "proto", ""), "static")) {
                    const char *addr = option(ctx, wan, "ipaddr", ""), *prefix = option(ctx, wan, "netmask", "");
                    if (!v_lan_pair(addr, prefix) || ipv4_subnets_overlap(server_ip, server_mask, addr, prefix))
                        return invalid(e, "The DHCP server subnet must not overlap the configured WAN.");
                } else if (!nat_runtime_wan_safe(server_ip, server_mask, false, true, e)) return false;
                if (!check_second_subnet(ctx, network, server_ip, server_mask, e)) return false;
                if (!strcmp(binding, "r3g_lan2") &&
                    !lan_arp_valid(ctx, network, binding, server_ip, server_mask, e)) return false;
            }
            if (!strcmp(binding, "lan") &&
                (strcmp(server_ip, original_lan_ip) || strcmp(server_mask, original_lan_mask) ||
                 strcmp(server_gateway, option(ctx, pool, "r3g_gateway", original_lan_ip))) &&
                !check_lan_pool(ctx, server_ip, server_mask, original_lan_ip, original_lan_mask,
                                server_gateway, NULL, e)) return false;
            if (!strcmp(binding, "lan") &&
                (strcmp(server_ip, original_lan_ip) || strcmp(server_mask, original_lan_mask))) {
                lan_changed = true;
                snprintf(ch->lan_ip, sizeof(ch->lan_ip), "%s", server_ip);
            }
            old1[0] = old3[0] = old6[0] = opt6[0] = 0;
            if (*option(ctx, pool, "r3g_netmask", "")) snprintf(old1, sizeof(old1), "1,%s", option(ctx, pool, "r3g_netmask", ""));
            if (*option(ctx, pool, "r3g_gateway", "")) snprintf(old3, sizeof(old3), "3,%s", option(ctx, pool, "r3g_gateway", ""));
            if (dns_present) {
                struct dhcp_dns_addresses prior = {0};
                if (!dhcp_pool_dns_get(ctx, pool, &prior, e)) return false;
                if (prior.count) dhcp_dns_option_format(&prior, old6);
            }
            for (size_t j = 0; dns && j < json_object_array_length(dns); j++) {
                const char *d = json_object_get_string(json_object_array_get_idx(dns, j));
                size_t used = strlen(opt6);
                snprintf(opt6 + used, sizeof(opt6) - used, "%s%s", used ? "," : "6,", d);
            }
            if (!dhcp_options_safe(ctx, pool, old1, old3, old6, dns_present))
                return fail(e, 409, "unsupported_dhcp_options",
                            "An existing DHCP option 1, 3 or 6 is not managed by R3G Lite; edit that option manually before adding per-server settings.");
            snprintf(opt1, sizeof(opt1), "1,%s", server_mask);
            snprintf(opt3, sizeof(opt3), "3,%s", server_gateway);
            snprintf(num, sizeof(num), "%lld", (long long)server_start);
            if (!set_option(ctx, netif, "proto", "static", e) ||
                !set_option(ctx, netif, "ipaddr", server_ip, e) ||
                !set_option(ctx, netif, "netmask", server_mask, e) ||
                !set_option(ctx, pool, "interface", binding, e) ||
                !set_option(ctx, pool, "start", num, e)) return false;
            snprintf(num, sizeof(num), "%lld", (long long)server_limit);
            if (!set_option(ctx, pool, "limit", num, e) ||
                !set_option(ctx, pool, "leasetime", server_lease, e) ||
                !set_option(ctx, pool, "ignore", server_disabled ? "1" : "0", e) ||
                !set_option(ctx, pool, "r3g_managed", "1", e) ||
                !set_option(ctx, pool, "r3g_gateway", server_gateway, e) ||
                !set_option(ctx, pool, "r3g_netmask", server_mask, e)) return false;
            if (!replace_exact_option(ctx, pool, "dhcp_option", old1, old3, opt1, opt3, e) ||
                (dns_present && (!replace_list(ctx, pool, "r3g_dns", dns, e) ||
                 !replace_exact_option(ctx, pool, "dhcp_option", old6, NULL, *opt6 ? opt6 : NULL, NULL, e))))
                return false;
        }
        if (!has_lan) return invalid(e, "Keep an explicit DHCP server bound to the LAN interface; disable it instead of removing it.");
        /* A routed LAN2 remains present even when its pool is removed. */
        struct uci_section *lan2 = named_section(ctx, network, "r3g_lan2", "interface");
        if (lan2 && !option_bool(ctx, lan2, "disabled", false) &&
            !strcmp(option(ctx, lan2, "proto", ""), "static")) {
            const char *ip2 = option(ctx, lan2, "ipaddr", ""), *mask2 = option(ctx, lan2, "netmask", "");
            if (!v_lan_pair(ip2, mask2) || ipv4_subnets_overlap(reservation_lan_ip, reservation_lan_mask, ip2, mask2))
                return invalid(e, "The LAN1 and LAN2 subnets must remain distinct even without a DHCP pool.");
        }
        uci_foreach_element_safe(&p->sections, tmp, el) {
            struct uci_section *pool = uci_to_section(el);
            bool keep = false;
            if (strcmp(pool->type, "dhcp") || strcmp(option(ctx, pool, "r3g_managed", ""), "1")) continue;
            for (size_t i = 0; i < nservers; i++) if (pool == seen_servers[i]) keep = true;
            if (!keep) {
                pools_changed = true;
                if (!delete_section(ctx, pool, e)) return false;
            }
        }
        if (lan_changed) {
            char binding[40];
            http = load_package(ctx, "uhttpd", e);
            if (!http) return false;
            {
                struct uci_section *main = named_section(ctx, http, "main", "uhttpd");
                if (!main) return fail(e, 409, "unsupported_uhttpd", "An existing uhttpd.main section is required.");
                snprintf(binding, sizeof(binding), "%s:443", ch->lan_ip);
                if (!delete_option(ctx, main, "listen_https", e) ||
                    !add_list(ctx, main, "listen_https", binding, e) ||
                    !delete_option(ctx, main, "listen_http", e)) return false;
            }
        }
    }
    if (blacklist || pools_changed) {
        /* Rebuild zone copies on pool changes, including reactivation. */
        if (!blacklist) {
            if (!(firewall = load_package(ctx, "firewall", e))) return false;
            v4_blacklist = json_object_new_array();
            v6_blacklist = json_object_new_array();
            if (!v4_blacklist || !v6_blacklist) {
                json_object_put(v4_blacklist);
                json_object_put(v6_blacklist);
                return fail(e, 500, "out_of_memory", "Cannot preserve DHCP blacklist rules.");
            }
        }
        bool ok = blacklist || (read_blacklist_kind(ctx, firewall, "dhcp4-blacklist", v4_blacklist, true, e) &&
                                read_blacklist_kind(ctx, firewall, "dhcp6-blacklist", v6_blacklist, true, e) &&
                                mac_array_validate(v4_blacklist, e) && mac_array_validate(v6_blacklist, e));
        bool any = json_object_array_length(v4_blacklist) || json_object_array_length(v6_blacklist);
        if (ok && any)
            ok = firewall_zones_for_servers(ctx, firewall, p, network, blacklist_zones, &blacklist_zone_count, e);
        if (ok && (any || blacklist)) {
            ok = update_blacklist_kind(ctx, firewall, v4_blacklist, "dhcp4-blacklist",
                                       blacklist_zones, blacklist_zone_count, "ipv4", "67", e) &&
                 update_blacklist_kind(ctx, firewall, v6_blacklist, "dhcp6-blacklist",
                                       blacklist_zones, blacklist_zone_count, "ipv6", "547", e);
            if (ok) ch->packages[ch->count++] = firewall;
        }
        if (!blacklist) {
            json_object_put(v4_blacklist);
            json_object_put(v6_blacklist);
        }
        if (!ok) return false;
    }
    if (servers) ch->packages[ch->count++] = network;
    if (http) ch->packages[ch->count++] = http;
    ch->packages[ch->count++] = p;
    return true;
}

struct nat_rule_spec {
    const char *id;
    const char *name;
    const char *protocol;
    const char *src_zone;
    const char *inlet;
    const char *src_port;
    const char *dest_zone;
    const char *dest_ip;
    const char *dest_port;
    uint64_t low, high;
    bool enabled;
    bool changed;
    bool reflection;
    struct uci_section *section;
};

static bool vpn_check_nat_rules(const struct nat_rule_spec *specs, size_t count, struct api_error *e);
static bool vpn_check_dmz(bool secondary, struct api_error *e);
static bool upnp_check_nat_rules(const struct nat_rule_spec *specs, size_t count, struct api_error *e);

static bool nat_protocol_overlaps(const char *a, const char *b)
{
    return !strcmp(a, b) || !strcmp(a, "tcpudp") || !strcmp(b, "tcpudp");
}

static bool nat_mapping_conflict(const struct nat_rule_spec *a, const struct nat_rule_spec *b)
{
    if (!a->enabled || !b->enabled || (!a->changed && !b->changed) ||
        a->low > b->high || b->low > a->high || !nat_protocol_overlaps(a->protocol, b->protocol))
        return false;
    /* Keep the duplicate rule guard even for different spellings of one port. */
    return strcmp(a->dest_ip, b->dest_ip) || strcmp(a->dest_port, b->dest_port) ||
           (a->low == b->low && a->high == b->high && !strcmp(a->protocol, b->protocol));
}

static bool nat_read_rule_spec(struct uci_context *ctx, struct uci_package *firewall,
                               json_object *item, const char *lan_ip,
                               const char *lan_mask, bool wan2_enabled, struct nat_rule_spec *spec,
                               struct api_error *e)
{
    static const char *const keys[] = {
        "id", "name", "enabled", "protocol", "src_zone", "inlet", "src_port",
        "dest_zone", "dest_ip", "dest_port", "reflection", NULL
    };
    if (!object_keys(item, keys, e) ||
        !string_field(item, "id", "", &spec->id, e) ||
        !string_field(item, "name", "", &spec->name, e) ||
        !string_field(item, "protocol", "tcp", &spec->protocol, e) ||
        !string_field(item, "src_zone", "wan", &spec->src_zone, e) ||
        !string_field(item, "src_port", "", &spec->src_port, e) ||
        !string_field(item, "dest_zone", "lan", &spec->dest_zone, e) ||
        !string_field(item, "dest_ip", "", &spec->dest_ip, e) ||
        !string_field(item, "dest_port", "", &spec->dest_port, e) ||
        !bool_field(item, "enabled", true, &spec->enabled, e) ||
        !bool_field(item, "reflection", false, &spec->reflection, e)) return false;
    spec->section = NULL;
    if (*spec->id) {
        if (!v_identifier(spec->id))
            return invalid(e, "Only an existing managed NAT rule may supply an identifier.");
        spec->section = named_section(ctx, firewall, spec->id, "redirect");
        if (!spec->section || !nat_managed_rule(ctx, spec->section))
            return invalid(e, "Only an existing managed NAT redirect may be updated.");
    }
    /* A legacy client editing by ID must not move an existing WAN2 port to WAN. */
    if (!string_field(item, "inlet", option(ctx, spec->section, "r3g_inlet", "wan"),
                      &spec->inlet, e)) return false;
    if (!nat_inlet_valid(spec->inlet, wan2_enabled))
        return invalid(e, "Select WAN or an enabled WAN2 for the port mapping.");
    if (!v_clean_string(spec->name, 1, 80) ||
        (strcmp(spec->protocol, "tcp") && strcmp(spec->protocol, "udp") &&
         strcmp(spec->protocol, "tcpudp")) ||
        strcmp(spec->src_zone, "wan") || strcmp(spec->dest_zone, "lan") ||
        !nat_port_range(spec->src_port, &spec->low, &spec->high) ||
        !nat_port_range(spec->dest_port, NULL, NULL) ||
        !host_ip_valid(spec->dest_ip, lan_ip, lan_mask))
        return invalid(e, "Invalid NAT rule name, protocol, zone, port or destination address.");
    /* get_nat already validated the saved inventory. Only new or changed
     * active tuples can introduce a conflict. Allow incremental cleanup. */
    struct uci_section *old = spec->section;
    char protocol[8];
    bool enabled;
    spec->changed = spec->enabled && (!old || !nat_bool_option(ctx, old, "enabled", true, &enabled) ||
        !enabled || !nat_protocol_option(ctx, old, protocol) || strcmp(protocol, spec->protocol) ||
        strcmp(option(ctx, old, "r3g_inlet", "wan"), spec->inlet) ||
        strcmp(option(ctx, old, "src_dport", ""), spec->src_port) ||
        strcmp(option(ctx, old, "dest_ip", ""), spec->dest_ip) ||
        strcmp(option(ctx, old, "dest_port", ""), spec->dest_port));
    return true;
}

static bool nat_rename_section(struct uci_context *ctx, struct uci_section *section,
                               const char *name, struct api_error *e)
{
    struct uci_ptr ptr = option_ptr(ctx, section, NULL, NULL);
    ptr.value = name;
    if (uci_rename(ctx, &ptr) == UCI_OK) return true;
    return fail(e, 500, "uci_set_failed", "Cannot name a managed NAT redirect.");
}

static struct uci_section *nat_new_section(struct uci_context *ctx,
                                           struct uci_package *firewall,
                                           struct api_error *e)
{
    struct uci_section *section = NULL;
    char name[64];
    for (unsigned int index = 0; index < 10000; index++) {
        snprintf(name, sizeof(name), "r3g_nat_%u", index);
        if (uci_lookup_section(ctx, firewall, name)) continue;
        if (uci_add_section(ctx, firewall, "redirect", &section) != UCI_OK)
            return fail(e, 500, "uci_set_failed", "Cannot create a managed NAT redirect."), NULL;
        if (!nat_rename_section(ctx, section, name, e)) return NULL;
        return section;
    }
    fail(e, 409, "too_many_nat_rules", "No available managed NAT rule identifier exists.");
    return NULL;
}

static bool nat_set_redirect(struct uci_context *ctx, struct uci_section *section,
                             const char *name, const char *protocol, bool enabled,
                             const char *src_port, const char *dest_ip,
                             const char *dest_port, bool reflection,
                             struct api_error *e)
{
    if (!set_option(ctx, section, "name", name, e) ||
        !set_option(ctx, section, "r3g_managed", "1", e) ||
        !set_option(ctx, section, "r3g_kind", "nat", e) ||
        !set_option(ctx, section, "family", "ipv4", e) ||
        !set_option(ctx, section, "target", "DNAT", e) ||
        !set_option(ctx, section, "src", "wan", e) ||
        !set_option(ctx, section, "src_dport", src_port, e) ||
        !set_option(ctx, section, "dest", "lan", e) ||
        !set_option(ctx, section, "dest_ip", dest_ip, e) ||
        !set_option(ctx, section, "dest_port", dest_port, e) ||
        !set_option(ctx, section, "enabled", enabled ? "1" : "0", e) ||
        !set_option(ctx, section, "reflection", reflection ? "1" : "0", e) ||
        !nat_set_protocol(ctx, section, protocol, e)) return false;
    return true;
}

static bool nat_set_dmz_redirect(struct uci_context *ctx, struct uci_section *section,
                                 const char *name, const char *protocol, bool enabled,
                                 const char *host, bool secondary, struct api_error *e)
{
    return nat_set_redirect(ctx, section, name, protocol, enabled,
                            "1-65535", host, "1-65535", false, e) &&
           set_option(ctx, section, "r3g_kind", "dmz", e) &&
           (secondary ? set_option(ctx, section, "r3g_inlet", "wan2", e) :
                        delete_option(ctx, section, "r3g_inlet", e));
}

static bool nat_apply_dmz(struct uci_context *ctx, struct uci_package *firewall,
                          bool enabled, const char *host, bool secondary, struct api_error *e)
{
    const char *inlet = secondary ? "wan2" : "wan";
    const char *tcp_id = secondary ? "r3g_dmz2_tcp" : "r3g_dmz_tcp";
    const char *udp_id = secondary ? "r3g_dmz2_udp" : "r3g_dmz_udp";
    struct uci_section *tcp = uci_lookup_section(ctx, firewall, tcp_id);
    struct uci_section *udp = uci_lookup_section(ctx, firewall, udp_id);
    struct uci_element *element, *temporary;
    if (*host) {
        if ((tcp && (!nat_managed_dmz(ctx, tcp) || strcmp(option(ctx, tcp, "r3g_inlet", "wan"), inlet))) ||
            (udp && (!nat_managed_dmz(ctx, udp) || strcmp(option(ctx, udp, "r3g_inlet", "wan"), inlet))))
            return fail(e, 409, "nat_identifier_conflict",
                        "An unrelated firewall section already uses this WAN's DMZ identifier.");
        if (!tcp) {
            tcp = nat_new_section(ctx, firewall, e);
            if (!tcp || !nat_rename_section(ctx, tcp, tcp_id, e)) return false;
        }
        if (!udp) {
            udp = nat_new_section(ctx, firewall, e);
            if (!udp || !nat_rename_section(ctx, udp, udp_id, e)) return false;
        }
        if (!nat_set_dmz_redirect(ctx, tcp, secondary ? "WAN2 DMZ TCP" : "DMZ TCP", "tcp", enabled, host, secondary, e) ||
            !nat_set_dmz_redirect(ctx, udp, secondary ? "WAN2 DMZ UDP" : "DMZ UDP", "udp", enabled, host, secondary, e)) return false;
    }
    uci_foreach_element_safe(&firewall->sections, temporary, element) {
        struct uci_section *section = uci_to_section(element);
        if (nat_managed_dmz(ctx, section) && !strcmp(option(ctx, section, "r3g_inlet", "wan"), inlet) &&
            (!*host || (section != tcp && section != udp)) &&
            !delete_section(ctx, section, e)) return false;
    }
    return true;
}

static bool prepare_nat(struct uci_context *ctx, json_object *body,
                        struct changes *ch, struct api_error *e)
{
    static const char *const topkeys[] = { "rules", "dmz", "dmz_wan2", "upnp", NULL };
    static const char *const dmzkeys[] = { "enabled", "host", NULL };
    struct uci_package *firewall, *network;
    struct uci_element *element, *temporary;
    struct nat_rule_spec specs[MAX_NAT_RULES];
    struct uci_section *seen[MAX_NAT_RULES];
    json_object *rules = NULL, *upnp = NULL, *current = NULL;
    const char *lan_ip, *lan_mask;
    static const char *const dmz_names[] = {"dmz", "dmz_wan2"};
    struct { const char *host; bool provided, enabled, unchanged; } dmz[2] = {{0}};
    bool has_rules, wan2_enabled;
    size_t count = 0;
    if (!object_keys(body, topkeys, e)) return false;
    if (json_object_object_get_ex(body, "upnp", &upnp))
        return fail(e, 409, "upnp_separate_action", "Use the UPnP settings action to change UPnP.");
    has_rules = json_object_object_get_ex(body, "rules", &rules);
    if (has_rules && !json_object_is_type(rules, json_type_array)) return invalid(e, "NAT rules must be an array.");
    for (size_t i = 0; i < 2; i++) {
        json_object *value;
        dmz[i].provided = json_object_object_get_ex(body, dmz_names[i], &value);
        if (dmz[i].provided && (!object_keys(value, dmzkeys, e) ||
            !string_field(value, "host", "", &dmz[i].host, e) ||
            !bool_field(value, "enabled", false, &dmz[i].enabled, e))) return false;
    }
    if (!has_rules && !dmz[0].provided && !dmz[1].provided)
        return invalid(e, "Supply NAT rules or a DMZ configuration.");
    /* Validate the complete current managed redirect inventory before any
     * replacement/removal so an unknown marked option cannot be discarded. */
    current = get_nat(ctx, e);
    if (!current) return false;
    wan2_enabled = jbool(current, "wan2_available", false);
    for (size_t i = 0; i < 2; i++) if (dmz[i].provided) {
        json_object *saved_dmz = jget(current, dmz_names[i]);
        dmz[i].unchanged = jbool(saved_dmz, "enabled", false) && !strcmp(dmz[i].host, jstr(saved_dmz, "host"));
    }
    json_object_put(current);
    if (dmz[1].provided && !wan2_enabled)
        return fail(e, 409, "wan2_dmz_unavailable", "Enable managed WAN2 before configuring its DMZ.");
    if (!(firewall = load_package(ctx, "firewall", e)) ||
        !(network = load_package(ctx, "network", e)) ||
        !lan_address(ctx, network, &lan_ip, &lan_mask, e)) return false;
    for (size_t i = 0; i < 2; i++) if (dmz[i].provided) {
        const char *host = dmz[i].host;
        if (*host && !host_ip_valid(host, lan_ip, lan_mask))
            return invalid(e, "The DMZ host must be a usable IPv4 address in the existing LAN subnet.");
        if (dmz[i].enabled && !*host)
            return invalid(e, "An enabled DMZ requires a usable IPv4 host in the existing LAN subnet.");
        if (dmz[i].enabled && !dmz[i].unchanged && !vpn_check_dmz(i == 1, e)) return false;
    }
    snprintf(ch->lan_ip, sizeof(ch->lan_ip), "%s", lan_ip);
    memset(specs, 0, sizeof(specs));
    if (rules) {
        if (!json_object_is_type(rules, json_type_array) ||
            (count = json_object_array_length(rules)) > MAX_NAT_RULES)
            return invalid(e, "At most 32 managed NAT rules are allowed.");
        for (size_t i = 0; i < count; i++) {
            if (!nat_read_rule_spec(ctx, firewall, json_object_array_get_idx(rules, i),
                                    lan_ip, lan_mask, wan2_enabled, &specs[i], e)) return false;
            for (size_t j = 0; j < i; j++) {
                if (specs[i].section && specs[i].section == specs[j].section)
                    return invalid(e, "NAT rule identifiers must be unique.");
                if (!strcmp(specs[i].inlet, specs[j].inlet) && nat_mapping_conflict(&specs[i], &specs[j]))
                    return fail(e, 409, "nat_port_conflict", "Active port mappings overlap on the same WAN and protocol.");
            }
        }
        if (!vpn_check_nat_rules(specs, count, e) || !upnp_check_nat_rules(specs, count, e)) return false;
        for (size_t i = 0; i < count; i++) {
            if (!specs[i].section && !(specs[i].section = nat_new_section(ctx, firewall, e)))
                return false;
            if (!nat_set_redirect(ctx, specs[i].section, specs[i].name, specs[i].protocol,
                                  specs[i].enabled, specs[i].src_port, specs[i].dest_ip,
                                  specs[i].dest_port, specs[i].reflection, e)) return false;
            /* Both logical interfaces share the wan zone. fw4 resolves the
             * chosen interface at render time, including DHCP and PPPoE. */
            if (!strcmp(specs[i].inlet, "wan2")) {
                if (!set_option(ctx, specs[i].section, "r3g_inlet", "wan2", e)) return false;
            } else if (!delete_option(ctx, specs[i].section, "r3g_inlet", e)) return false;
            seen[i] = specs[i].section;
        }
        uci_foreach_element_safe(&firewall->sections, temporary, element) {
            struct uci_section *section = uci_to_section(element);
            bool keep = false;
            if (!nat_managed_rule(ctx, section)) continue;
            for (size_t i = 0; i < count; i++) if (seen[i] == section) keep = true;
            if (!keep && !delete_section(ctx, section, e)) return false;
        }
    }
    for (size_t i = 0; i < 2; i++)
        if (dmz[i].provided && !nat_apply_dmz(ctx, firewall, dmz[i].enabled, dmz[i].host, i == 1, e)) return false;
    ch->packages[ch->count++] = firewall;
    return true;
}

/* General IPv4 NAT policies use the fw4 renderer's independent policy file. */
static const char *const nat_policy_interfaces[] = {"lan", "r3g_lan2", "wan", "wan2", NULL};

static bool nat_policy_array(json_object *array, size_t max)
{
    return array && json_object_is_type(array, json_type_array) &&
           json_object_array_length(array) <= max;
}

static bool nat_policy_name(const char *name)
{
    if (!v_clean_string(name, 1, MAX_NAT_POLICY_NAME)) return false;
    return name[0] != ' ' && name[strlen(name) - 1] != ' ';
}

static bool nat_policy_interface(const char *name)
{
    if (!name || !*name) return name != NULL;
    for (size_t i = 0; nat_policy_interfaces[i]; i++)
        if (!strcmp(name, nat_policy_interfaces[i])) return true;
    return false;
}

static int nat_policy_name_index(json_object *items, const char *name)
{
    for (size_t i = 0; i < json_object_array_length(items); i++) {
        const char *other = jstr(json_object_array_get_idx(items, i), "name");
        if (other && !strcmp(other, name)) return (int)i;
    }
    return -1;
}

struct nat_policy_interval { uint32_t first, last; };

static bool nat_policy_parse_cidr(const char *text, char out[19],
                                  struct nat_policy_interval *interval)
{
    const char *slash = strchr(text, '/');
    size_t length = slash ? (size_t)(slash - text) : strlen(text);
    struct in_addr address;
    char ip[INET_ADDRSTRLEN];
    unsigned prefix = 32;
    if (!length || length >= sizeof(ip)) return false;
    memcpy(ip, text, length);
    ip[length] = 0;
    if (inet_pton(AF_INET, ip, &address) != 1) return false;
    if (slash) {
        const char *digits = slash + 1;
        size_t n = strlen(digits);
        if (!n || n > 2 || (n == 2 && digits[0] == '0')) return false;
        prefix = 0;
        for (size_t i = 0; i < n; i++) {
            if (digits[i] < '0' || digits[i] > '9') return false;
            prefix = prefix * 10 + (unsigned)(digits[i] - '0');
        }
        if (prefix > 32) return false;
    }
    uint32_t host_mask = prefix == 32 ? 0 : UINT32_MAX >> prefix;
    uint32_t first = ntohl(address.s_addr) & ~host_mask;
    if (interval) *interval = (struct nat_policy_interval){first, first | host_mask};
    if (!out) return true;
    address.s_addr = htonl(first);
    if (!inet_ntop(AF_INET, &address, ip, sizeof(ip))) return false;
    if (prefix == 32) snprintf(out, 19, "%s", ip);
    else snprintf(out, 19, "%s/%u", ip, prefix);
    return true;
}

static bool nat_policy_cidr(const char *text, char out[19])
{
    return nat_policy_parse_cidr(text, out, NULL);
}

/* Parse a canonical, inclusive IPv4 range into host-order endpoints. */
static bool nat_policy_group_range(const char *text, uint32_t *first, uint32_t *last)
{
    const char *dash = text ? strchr(text, '-') : NULL;
    char start[INET_ADDRSTRLEN], canonical[INET_ADDRSTRLEN];
    struct in_addr a, b;
    size_t length;
    if (!dash || (length = (size_t)(dash - text)) == 0 || length >= sizeof(start)) return false;
    memcpy(start, text, length);
    start[length] = 0;
    if (inet_pton(AF_INET, start, &a) != 1 || inet_pton(AF_INET, dash + 1, &b) != 1 ||
        ntohl(a.s_addr) > ntohl(b.s_addr)) return false;
    if (!inet_ntop(AF_INET, &a, canonical, sizeof(canonical)) || strcmp(start, canonical) ||
        !inet_ntop(AF_INET, &b, canonical, sizeof(canonical)) || strcmp(dash + 1, canonical)) return false;
    *first = ntohl(a.s_addr);
    *last = ntohl(b.s_addr);
    return true;
}

static bool nat_policy_normalize_addresses(json_object *array, struct api_error *e)
{
    if (!nat_policy_array(array, MAX_NAT_POLICY_ADDRESSES))
        return invalid(e, "Each NAT address list must contain at most 16 IPv4 addresses or CIDRs.");
    for (size_t i = 0; i < json_object_array_length(array); i++) {
        json_object *entry = json_object_array_get_idx(array, i);
        const char *text;
        char normalized[19];
        if (!string_value(entry, &text, e)) return false;
        if (!nat_policy_cidr(text, normalized))
            return invalid(e, "NAT matches require IPv4 literals or IPv4 CIDRs.");
        if (strcmp(normalized, text) && !json_object_set_string(entry, normalized))
            return fail(e, 500, "out_of_memory", "Cannot normalize NAT addresses.");
    }
    return true;
}

static int nat_policy_compare_intervals(const void *a, const void *b)
{
    const struct nat_policy_interval *x = a, *y = b;
    return x->first < y->first ? -1 : x->first > y->first ? 1 : 0;
}

static bool nat_policy_destination_scoped(json_object *list, json_object *group_list)
{
    struct nat_policy_interval intervals[2 * MAX_NAT_POLICY_ADDRESSES];
    json_object *const lists[] = {list, group_list};
    size_t count = 0;
    uint32_t next = 0;
    /* Both lists have already been validated and bounded. */
    for (size_t i = 0; i < sizeof(lists) / sizeof(lists[0]); i++) {
        if (!lists[i]) continue;
        for (size_t j = 0; j < json_object_array_length(lists[i]); j++) {
            const char *value = json_object_get_string(json_object_array_get_idx(lists[i], j));
            struct nat_policy_interval *interval = &intervals[count++];
            if (i && strchr(value, '-')) {
                if (!nat_policy_group_range(value, &interval->first, &interval->last)) return false;
            } else if (!nat_policy_parse_cidr(value, NULL, interval)) return false;
        }
    }
    qsort(intervals, count, sizeof(intervals[0]), nat_policy_compare_intervals);
    /* Find the first uncovered address, counting adjacent intervals as contiguous. */
    for (size_t i = 0; i < count; i++) {
        if (intervals[i].first > next) return true;
        if (intervals[i].last == UINT32_MAX) return false;
        if (intervals[i].last >= next) next = intervals[i].last + 1;
    }
    return count != 0;
}

static bool nat_policy_match(json_object *rule, json_object *groups, const char *addresses,
                             const char *reference, const char *inversion, bool scoped, bool saving,
                             struct api_error *e)
{
    json_object *list = jget(rule, addresses), *group_list = NULL;
    const char *group;
    bool invert, selected;
    int index;
    if (!nat_policy_normalize_addresses(list, e) ||
        !string_field(rule, reference, NULL, &group, e) ||
        !bool_field(rule, inversion, false, &invert, e)) return false;
    if (!group || !has_key(rule, inversion)) return invalid(e, "Missing NAT match fields.");
    selected = json_object_array_length(list) != 0;
    if (*group) {
        index = nat_policy_name_index(groups, group);
        if (index < 0) return invalid(e, "NAT rule references an unknown IP group.");
        group_list = jget(json_object_array_get_idx(groups, (size_t)index), "addresses");
        selected = selected || json_object_array_length(group_list) != 0;
        /* A legacy empty reference stays readable for repair. The renderer
         * leaves it inactive, and no new save may turn it into a wildcard. */
        if (saving && !selected) return invalid(e, "An empty NAT group needs a direct address or a group member.");
    }
    if (invert && !selected) return invalid(e, "An inverted NAT list must contain addresses.");
    if (scoped && (invert || !nat_policy_destination_scoped(list, group_list)))
        return invalid(e, "DNAT requires a positive, scoped original destination list.");
    return true;
}

static bool nat_policy_validate_groups(json_object *groups, struct api_error *e)
{
    static const char *const group_keys[] = {"name", "addresses", NULL};
    if (!nat_policy_array(groups, MAX_NAT_POLICY_GROUPS))
        return invalid(e, "Supply an array of at most 8 IP groups.");
    for (size_t i = 0; i < json_object_array_length(groups); i++) {
        json_object *entry = json_object_array_get_idx(groups, i);
        json_object *addresses = jget(entry, "addresses");
        const char *name;
        if (!object_keys(entry, group_keys, e) || !string_field(entry, "name", NULL, &name, e)) return false;
        if (!nat_policy_name(name) || nat_policy_name_index(groups, name) != (int)i)
            return invalid(e, "IP group names must be unique and use 1 to 48 bytes.");
        if (!nat_policy_array(addresses, MAX_NAT_POLICY_ADDRESSES))
            return invalid(e, "Each IP group must contain at most 16 IPv4 addresses, CIDRs, or ranges.");
        /* Preserve legacy exact duplicates: validation also reads saved groups,
         * and active UPnP compares a referenced group's canonical list as saved. */
        for (size_t j = 0; j < json_object_array_length(addresses); j++) {
            json_object *address = json_object_array_get_idx(addresses, j);
            const char *text;
            char normalized[19];
            uint32_t first, last;
            if (!string_value(address, &text, e)) return false;
            if (strchr(text, '-')) {
                if (!nat_policy_group_range(text, &first, &last))
                    return invalid(e, "IP groups require IPv4 ranges with ordered endpoints.");
                if (first != last) continue;
                struct in_addr a = {.s_addr = htonl(first)};
                if (!inet_ntop(AF_INET, &a, normalized, sizeof(normalized)))
                    return fail(e, 500, "address_format_failed", "Cannot format the IPv4 address.");
            } else if (!nat_policy_cidr(text, normalized)) {
                return invalid(e, "IP groups require IPv4 addresses, CIDRs, or ranges.");
            }
            if (strcmp(normalized, text) && !json_object_set_string(address, normalized))
                return fail(e, 500, "out_of_memory", "Cannot normalize IP group addresses.");
        }
    }
    return true;
}

static bool nat_policy_validate(json_object *body, struct uci_context *ctx, struct api_error *e)
{
    static const char *const keys[] = {"groups", "rules", NULL};
    static const char *const rule_keys[] = {
        "name", "enabled", "action", "ingress", "egress", "source", "destination",
        "source_group", "destination_group", "source_invert", "destination_invert", "translation",
        "time_group", NULL
    };
    json_object *groups = jget(body, "groups"), *rules = jget(body, "rules");
    const char *lan_ip = NULL, *lan_mask = NULL;
    struct uci_package *network = NULL;
    if (!object_keys(body, keys, e) || !nat_policy_validate_groups(groups, e)) return false;
    if (!nat_policy_array(rules, MAX_NAT_POLICIES))
        return invalid(e, "Supply an array of at most 16 NAT rules.");
    for (size_t i = 0; i < json_object_array_length(rules); i++) {
        json_object *rule = json_object_array_get_idx(rules, i);
        const char *name, *action, *ingress, *egress, *translation, *time_group;
        bool enabled, dnat, filter;
        if (!object_keys(rule, rule_keys, e) ||
            !string_field(rule, "name", NULL, &name, e) ||
            !string_field(rule, "action", NULL, &action, e) ||
            !string_field(rule, "ingress", NULL, &ingress, e) ||
            !string_field(rule, "egress", NULL, &egress, e) ||
            !string_field(rule, "translation", NULL, &translation, e) ||
            !string_field(rule, "time_group", "", &time_group, e) ||
            !bool_field(rule, "enabled", false, &enabled, e)) return false;
        if (!nat_policy_name(name) || nat_policy_name_index(rules, name) != (int)i)
            return invalid(e, "NAT rule names must be unique and use 1 to 48 bytes.");
        if (!action || !translation || !has_key(rule, "enabled") ||
            !nat_policy_interface(ingress) || !nat_policy_interface(egress))
            return invalid(e, "Invalid or missing NAT rule fields.");
        /* Reads check syntax only; a group save must be able to restore a
         * missing group while inspecting the stored rules under the lock. */
        if (*time_group) {
            if (ctx) {
                if (!time_group_ref_valid(rule, e)) return false;
            } else if (!nat_policy_name(time_group))
                return invalid(e, "Invalid time group name.");
        }
        dnat = !strcmp(action, "dnat");
        filter = !strcmp(action, "filter");
        if ((!dnat && !filter && strcmp(action, "snat")) ||
            (dnat ? ((strcmp(ingress, "wan") && strcmp(ingress, "wan2")) || *egress) : !*egress) ||
            (filter ? *translation != 0 : !ipv4_unicast(translation)))
            return invalid(e, "Invalid NAT action, interface selection, or translation address.");
        if (ctx && (!strcmp(ingress, "wan2") || !strcmp(egress, "wan2"))) {
            if (!network) network = load_package(ctx, "network", e);
            if (!network) return false;
            if (!*wan2_port(ctx, network))
                return invalid(e, "Enable multi-WAN before selecting WAN2 in a NAT rule.");
        }
        if (!nat_policy_match(rule, groups, "source", "source_group", "source_invert", false, ctx != NULL, e) ||
            !nat_policy_match(rule, groups, "destination", "destination_group", "destination_invert", dnat, ctx != NULL, e))
            return false;
        if (dnat && enabled && ctx) {
            if (!lan_ip) {
                if (!network) network = load_package(ctx, "network", e);
                if (!network || !lan_address(ctx, network, &lan_ip, &lan_mask, e)) return false;
            }
            if (!host_ip_valid(translation, lan_ip, lan_mask))
                return invalid(e, "An enabled DNAT translation must be a usable host on the primary LAN.");
        }
    }
    return true;
}

static bool nat_policy_supported(void)
{
    char source[32768];
    return access(NAT_POLICY_TEMPLATE, R_OK) == 0 &&
           access("/sbin/fw4", X_OK) == 0 &&
           read_text(FW4_RULESET_TEMPLATE, source, sizeof(source)) && strstr(source, "r3g-nat.uc");
}

/* The caller holds global_lock for a read or read-modify-write. */
static json_object *read_nat_policies(struct api_error *e)
{
    json_object *out = NULL;
    if (path_exists(NAT_POLICY_FILE)) {
        char source[R3G_MAX_BODY + 1];
        struct api_error validation = {0};
        if (read_text(NAT_POLICY_FILE, source, sizeof(source))) out = parse_json_request(source, strlen(source));
        if (!out || !nat_policy_validate(out, NULL, &validation)) {
            if (out) json_object_put(out);
            fail(e, 500, "nat_policy_invalid_file", "The stored NAT policy file is unreadable or invalid.");
            return NULL;
        }
    } else {
        out = json_object_new_object();
        json_object_object_add(out, "groups", json_object_new_array());
        json_object_object_add(out, "rules", json_object_new_array());
    }
    return out;
}

static json_object *get_nat_policies(struct uci_context *ctx, struct api_error *e)
{
    struct uci_package *network = load_package(ctx, "network", e);
    if (!network) return NULL;
    bool wan2_enabled = *wan2_port(ctx, network) != '\0';
    bool available = nat_policy_supported();
    json_object *out = read_nat_policies(e), *interfaces;
    if (!out) return NULL;
    add_bool(out, "available", available);
    add_string(out, "reason", available ? "" : "This firmware does not have the NAT policy firewall hooks.");
    interfaces = json_object_new_array();
    for (size_t i = 0; nat_policy_interfaces[i]; i++) {
        if (!wan2_enabled && !strcmp(nat_policy_interfaces[i], "wan2")) continue;
        json_object_array_add(interfaces, json_object_new_string(nat_policy_interfaces[i]));
    }
    json_object_object_add(out, "interfaces", interfaces);
    return out;
}

static json_object *apply_nat_policies(json_object *body, bool apply_firewall, struct api_error *e)
{
    const char *const enabled[] = {"/etc/init.d/firewall", "enabled", NULL};
    const char *const check[] = {"/bin/sh", "-c", "R3G_NAT_CANDIDATE=1 exec /sbin/fw4 check", NULL};
    const char *const reload[] = {"/sbin/fw4", "reload", NULL};
    const char *data;
    size_t length;
    json_object *out;
    if (apply_firewall && run_command(enabled, NULL, 0, 3) != 0) {
        fail(e, 409, "nat_firewall_disabled", "The firewall service must be enabled.");
        return NULL;
    }
    data = json_object_to_json_string_ext(body, JSON_C_TO_STRING_PLAIN | JSON_C_TO_STRING_NOSLASHESCAPE);
    if (!data || (length = strlen(data)) > R3G_MAX_BODY) {
        fail(e, 400, "invalid_config", "The normalized NAT policy document exceeds the size limit.");
        return NULL;
    }
    if (apply_firewall) {
        if (!runtime_directory() || !write_atomic(NAT_POLICY_CANDIDATE, data, length, 0600)) {
            fail(e, 500, "nat_policy_stage_failed", "Cannot stage NAT policies for firewall validation.");
            return NULL;
        }
        int checked = run_command(check, NULL, 0, RELOAD_TIMEOUT);
        int removed = unlink(NAT_POLICY_CANDIDATE);
        if (checked != 0 || removed != 0) {
            fail(e, 500, "nat_policy_check_failed", "Firewall validation failed; saved NAT policies were not changed.");
            return NULL;
        }
    }
    if (!private_directory("/etc/r3g-ui", "/etc")) {
        fail(e, 500, "nat_policy_stage_failed", "Cannot prepare the persistent NAT policy directory.");
        return NULL;
    }
    if (!write_atomic(NAT_POLICY_FILE, data, length, 0600)) {
        fail(e, 500, "commit_failed_may_be_applied", "Cannot confirm that NAT policies were committed.");
        return NULL;
    }
    if (apply_firewall && run_command(reload, NULL, 0, RELOAD_TIMEOUT) != 0) {
        fail(e, 500, "reload_failed_committed", "NAT policies were saved, but firewall reload failed. The active rules may differ.");
        return NULL;
    }
    out = json_object_new_object();
    add_bool(out, "applied", true);
    return out;
}

static const char *const group_document_keys[] = {"groups", NULL};

/* Attach a borrowed value while keeping its original owner responsible for it. */
static bool add_policy_member(json_object *document, const char *key, json_object *value,
                              struct api_error *e)
{
    if (!document || json_object_object_add(document, key, json_object_get(value)) != 0) {
        if (document) json_object_put(value);
        return fail(e, 500, "out_of_memory", "Cannot assemble group or NAT configuration.");
    }
    return true;
}

static json_object *get_ip_groups(struct api_error *e)
{
    json_object *policy = read_nat_policies(e), *out;
    if (!policy) return NULL;
    out = json_object_new_object();
    if (!add_policy_member(out, "groups", jget(policy, "groups"), e)) {
        json_object_put(out);
        out = NULL;
    }
    json_object_put(policy);
    return out;
}

static bool cl_keep_refs(const char *kind, json_object *groups, bool *reload, struct api_error *e);
enum cl_document { CL_RULES, CL_MAC_GROUPS, CL_IPV6_GROUPS };
static json_object *cl_apply_document(json_object *body, enum cl_document document, struct api_error *e);

static json_object *set_ip_groups(struct uci_context *ctx, json_object *body, struct api_error *e)
{
    json_object *policy, *rules, *groups = jget(body, "groups"), *out = NULL;
    if (!object_keys(body, group_document_keys, e) || !nat_policy_validate_groups(groups, e))
        return NULL;
    policy = read_nat_policies(e);
    if (!policy) return NULL;
    rules = jget(policy, "rules");
    for (size_t i = 0; i < json_object_array_length(rules); i++) {
        json_object *rule = json_object_array_get_idx(rules, i);
        const char *source = jstr(rule, "source_group"), *destination = jstr(rule, "destination_group");
        if ((*source && nat_policy_name_index(groups, source) < 0) ||
            (*destination && nat_policy_name_index(groups, destination) < 0)) {
            fail(e, 409, "ip_group_in_use", "An IP group is still referenced by a saved NAT rule.");
            goto done;
        }
    }
    if (!upnp_groups_valid(groups, jget(policy, "groups"), e) || !add_policy_member(policy, "groups", groups, e) ||
        !nat_policy_validate(policy, ctx, e)) goto done;
    /* A referenced IP group can affect the live firewall even without NAT rules. */
    bool apply_firewall = json_object_array_length(rules) != 0;
    if (!cl_keep_refs("ipv4", groups, &apply_firewall, e)) goto done;
    if (apply_firewall && !nat_policy_supported()) {
        fail(e, 409, "nat_policy_unavailable", "The NAT policy firewall hooks are unavailable.");
        goto done;
    }
    out = apply_nat_policies(policy, apply_firewall, e);
done:
    json_object_put(policy);
    return out;
}

static bool mac_groups_validate(json_object *groups, struct api_error *e)
{
    static const char *const keys[] = {"name", "addresses", NULL};
    if (!nat_policy_array(groups, MAX_MAC_GROUPS))
        return invalid(e, "Supply an array of at most 8 MAC groups.");
    for (size_t i = 0; i < json_object_array_length(groups); i++) {
        json_object *entry = json_object_array_get_idx(groups, i);
        json_object *addresses = jget(entry, "addresses");
        const char *name;
        if (!object_keys(entry, keys, e) || !string_field(entry, "name", NULL, &name, e)) return false;
        if (!v_clean_string(name, 1, MAX_MAC_GROUP_NAME) || name[0] == ' ' ||
            name[strlen(name) - 1] == ' ' || nat_policy_name_index(groups, name) != (int)i)
            return invalid(e, "MAC group names must be unique and use 1 to 48 bytes.");
        if (!nat_policy_array(addresses, MAX_MAC_GROUP_ADDRESSES))
            return invalid(e, "Each MAC group must contain at most 16 MAC addresses.");
        for (size_t j = 0; j < json_object_array_length(addresses); j++) {
            json_object *address = json_object_array_get_idx(addresses, j);
            const char *text;
            char normalized[18];
            if (!string_value(address, &text, e)) return false;
            if (!v_mac(text)) return invalid(e, "MAC groups require nonzero unicast MAC addresses.");
            for (size_t k = 0; k < sizeof(normalized); k++)
                normalized[k] = (char)toupper((unsigned char)text[k]);
            for (size_t k = 0; k < j; k++)
                if (!strcmp(normalized, json_object_get_string(json_object_array_get_idx(addresses, k))))
                    return invalid(e, "Duplicate MAC address within a group.");
            if (strcmp(text, normalized) && !json_object_set_string(address, normalized))
                return fail(e, 500, "out_of_memory", "Cannot normalize MAC addresses.");
        }
    }
    return true;
}

/* The caller holds global_lock; the reader returns a {groups} document. */
static json_object *read_mac_groups(struct api_error *e)
{
    struct stat st;
    json_object *out = NULL;
    if (lstat(MAC_GROUP_FILE, &st) == 0) {
        char source[R3G_MAX_BODY + 1];
        struct api_error validation = {0};
        if (S_ISREG(st.st_mode) && st.st_uid == geteuid() && st.st_nlink == 1 &&
            (st.st_mode & 07777) == 0600 && safe_fixed_directory("/etc/r3g-ui") &&
            read_text(MAC_GROUP_FILE, source, sizeof(source)))
            out = parse_json_request(source, strlen(source));
        if (out && object_keys(out, group_document_keys, &validation) &&
            mac_groups_validate(jget(out, "groups"), &validation)) return out;
        json_object_put(out);
    } else if (errno == ENOENT) {
        json_object *groups = json_object_new_array();
        out = json_object_new_object();
        if (groups && add_policy_member(out, "groups", groups, e)) {
            json_object_put(groups);
            return out;
        }
        json_object_put(groups);
        json_object_put(out);
        fail(e, 500, "out_of_memory", "Cannot allocate MAC groups.");
        return NULL;
    }
    fail(e, 500, "mac_groups_invalid_file", "The stored MAC group file is unreadable or invalid.");
    return NULL;
}

static bool mac_access_keep_mac_refs(json_object *groups, bool *reload, struct api_error *e);

static json_object *set_mac_groups(json_object *body, struct api_error *e)
{
    json_object *out;
    bool reload = false;
    if (!object_keys(body, group_document_keys, e) || !mac_groups_validate(jget(body, "groups"), e))
        return NULL;
    if (!cl_keep_refs("mac", jget(body, "groups"), &reload, e) ||
        !mac_access_keep_mac_refs(jget(body, "groups"), &reload, e)) return NULL;
    if (reload) return cl_apply_document(body, CL_MAC_GROUPS, e);
    if (!private_directory("/etc/r3g-ui", "/etc")) {
        fail(e, 500, "mac_groups_stage_failed", "Cannot prepare the persistent MAC group directory.");
        return NULL;
    }
    if (!save_json(MAC_GROUP_FILE, "/etc/r3g-ui", body)) {
        fail(e, 500, "commit_failed_may_be_applied", "Cannot confirm that MAC groups were committed.");
        return NULL;
    }
    out = json_object_new_object();
    add_bool(out, "applied", true);
    return out;
}

static bool ipv6_group_literal(const char *text, size_t length, struct in6_addr *address)
{
    char literal[INET6_ADDRSTRLEN];
    if (!length || length >= sizeof(literal) || !memchr(text, ':', length) ||
        memchr(text, '%', length)) return false;
    memcpy(literal, text, length);
    literal[length] = 0;
    return inet_pton(AF_INET6, literal, address) == 1;
}

static bool ipv6_selector_address(json_object *item, bool allow_range, struct api_error *e)
{
    struct in6_addr first, last;
    char normalized[2 * INET6_ADDRSTRLEN];
    const char *text, *dash, *slash, *end;
    unsigned prefix = 128;
    if (!string_value(item, &text, e)) return false;
    dash = strchr(text, '-');
    slash = strchr(text, '/');
    end = dash ? dash : slash ? slash : text + strlen(text);
    if (dash && !allow_range)
        return invalid(e, "Supply an IPv6 address or CIDR as the direct source.");
    if ((dash && slash) || !ipv6_group_literal(text, (size_t)(end - text), &first))
        return invalid(e, allow_range ? "IPv6 groups require IPv6 literals, CIDRs, or ranges without zone identifiers." :
                       "Supply an IPv6 address or CIDR without a zone identifier.");
    if (dash && (!ipv6_group_literal(dash + 1, strlen(dash + 1), &last) ||
                 memcmp(first.s6_addr, last.s6_addr, sizeof(first.s6_addr)) > 0))
        return invalid(e, "IPv6 ranges require IPv6 literals with ordered endpoints.");
    if (slash) {
        const char *digits = slash + 1;
        size_t length = strlen(digits);
        if (!length || length > 3 || (length > 1 && digits[0] == '0'))
            return invalid(e, "IPv6 prefixes must be decimal integers from 0 to 128.");
        prefix = 0;
        for (size_t i = 0; i < length; i++) {
            if (digits[i] < '0' || digits[i] > '9')
                return invalid(e, "IPv6 prefixes must be decimal integers from 0 to 128.");
            prefix = prefix * 10 + (unsigned)(digits[i] - '0');
        }
        if (prefix > 128)
            return invalid(e, "IPv6 prefixes must be decimal integers from 0 to 128.");
        size_t byte = prefix / 8;
        unsigned bits = prefix % 8;
        if (bits) {
            first.s6_addr[byte] &= (unsigned char)(0xffU << (8 - bits));
            byte++;
        }
        memset(first.s6_addr + byte, 0, sizeof(first.s6_addr) - byte);
    }
    if (!inet_ntop(AF_INET6, &first, normalized, INET6_ADDRSTRLEN))
        return fail(e, 500, "address_format_failed", "Cannot format the IPv6 address.");
    size_t length = strlen(normalized);
    if (dash && memcmp(first.s6_addr, last.s6_addr, sizeof(first.s6_addr)) != 0) {
        normalized[length++] = '-';
        if (!inet_ntop(AF_INET6, &last, normalized + length, sizeof(normalized) - length))
            return fail(e, 500, "address_format_failed", "Cannot format the IPv6 range endpoint.");
    } else if (prefix != 128) {
        snprintf(normalized + length, sizeof(normalized) - length, "/%u", prefix);
    }
    if (strcmp(text, normalized) && !json_object_set_string(item, normalized))
        return fail(e, 500, "out_of_memory", "Cannot normalize the IPv6 address selector.");
    return true;
}

static bool ipv6_groups_validate(json_object *body, struct api_error *e)
{
    static const char *const keys[] = {"name", "addresses", NULL};
    json_object *groups = jget(body, "groups");
    if (!object_keys(body, group_document_keys, e)) return false;
    if (!nat_policy_array(groups, MAX_IPV6_GROUPS))
        return invalid(e, "Supply an array of at most 8 IPv6 groups.");
    for (size_t i = 0; i < json_object_array_length(groups); i++) {
        json_object *entry = json_object_array_get_idx(groups, i);
        json_object *addresses = jget(entry, "addresses");
        const char *name;
        if (!object_keys(entry, keys, e) || !string_field(entry, "name", NULL, &name, e)) return false;
        if (!v_clean_string(name, 1, MAX_IPV6_GROUP_NAME) || name[0] == ' ' ||
            name[strlen(name) - 1] == ' ' || nat_policy_name_index(groups, name) != (int)i)
            return invalid(e, "IPv6 group names must be unique and use 1 to 48 bytes.");
        if (!nat_policy_array(addresses, MAX_IPV6_GROUP_ADDRESSES))
            return invalid(e, "Each IPv6 group must contain at most 16 IPv6 addresses, CIDRs, or ranges.");
        for (size_t j = 0; j < json_object_array_length(addresses); j++) {
            json_object *address = json_object_array_get_idx(addresses, j);
            if (!ipv6_selector_address(address, true, e)) return false;
            const char *normalized = json_object_get_string(address);
            for (size_t k = 0; k < j; k++)
                if (!strcmp(normalized, json_object_get_string(json_object_array_get_idx(addresses, k))))
                    return invalid(e, "Duplicate IPv6 address, CIDR, or range within a group.");
        }
    }
    return true;
}

/* These standalone groups are never read by NAT or UPnP. The caller holds global_lock. */
static json_object *read_ipv6_groups(struct api_error *e)
{
    struct stat st;
    json_object *out = NULL;
    if (lstat(IPV6_GROUP_FILE, &st) == 0) {
        char source[R3G_MAX_BODY + 1];
        struct api_error validation = {0};
        if (S_ISREG(st.st_mode) && st.st_uid == geteuid() && st.st_nlink == 1 &&
            (st.st_mode & 07777) == 0600 && safe_fixed_directory("/etc/r3g-ui") &&
            read_text(IPV6_GROUP_FILE, source, sizeof(source)))
            out = parse_json_request(source, strlen(source));
        if (out && ipv6_groups_validate(out, &validation)) return out;
        json_object_put(out);
    } else if (errno == ENOENT) {
        json_object *groups = json_object_new_array();
        out = json_object_new_object();
        if (out && groups && json_object_object_add(out, "groups", groups) == 0) return out;
        json_object_put(groups);
        json_object_put(out);
        fail(e, 500, "out_of_memory", "Cannot allocate IPv6 groups.");
        return NULL;
    }
    fail(e, 500, "ipv6_groups_invalid_file", "The stored IPv6 group file is unreadable or invalid.");
    return NULL;
}

static json_object *set_ipv6_groups(json_object *body, struct api_error *e)
{
    json_object *out;
    bool reload = false;
    if (!ipv6_groups_validate(body, e)) return NULL;
    if (!cl_keep_refs("ipv6", jget(body, "groups"), &reload, e)) return NULL;
    if (reload) return cl_apply_document(body, CL_IPV6_GROUPS, e);
    if (!private_directory("/etc/r3g-ui", "/etc")) {
        fail(e, 500, "ipv6_groups_stage_failed", "Cannot prepare the persistent IPv6 group directory.");
        return NULL;
    }
    if (!save_json(IPV6_GROUP_FILE, "/etc/r3g-ui", body)) {
        fail(e, 500, "commit_failed_may_be_applied", "Cannot confirm that IPv6 groups were committed.");
        return NULL;
    }
    out = json_object_new_object();
    add_bool(out, "applied", true);
    return out;
}

static bool vpn_check_dnat_policies(json_object *next, json_object *previous, struct api_error *e);

static json_object *set_nat_policies(struct uci_context *ctx, json_object *body, struct api_error *e)
{
    static const char *const keys[] = {"groups", "rules", NULL};
    json_object *previous, *policy = NULL, *out = NULL;
    bool has_groups;
    if (!nat_policy_supported()) {
        fail(e, 409, "nat_policy_unavailable", "The NAT policy firewall hooks are unavailable.");
        return NULL;
    }
    if (!object_keys(body, keys, e)) return NULL;
    has_groups = has_key(body, "groups");
    /* A full replacement may repair an unreadable file. Treat its rules as
     * new because no previous policy can be used to establish equivalence. */
    struct api_error previous_error = {0};
    previous = read_nat_policies(has_groups ? &previous_error : e);
    if (!previous && !has_groups) return NULL;
    policy = has_groups ? json_object_get(body) : json_object_new_object();
    if (!policy) {
        fail(e, 500, "out_of_memory", "Cannot allocate NAT policy settings.");
        goto done;
    }
    if ((!has_groups && (!add_policy_member(policy, "groups", jget(previous, "groups"), e) ||
                         !add_policy_member(policy, "rules", jget(body, "rules"), e))) ||
        !nat_policy_validate(policy, ctx, e) || !vpn_check_dnat_policies(policy, previous, e) ||
        (has_groups && (!upnp_groups_valid(jget(policy, "groups"), jget(previous, "groups"), e) ||
                        !cl_keep_refs("ipv4", jget(policy, "groups"), NULL, e)))) goto done;
    out = apply_nat_policies(policy, true, e);
done:
    json_object_put(policy);
    json_object_put(previous);
    return out;
}

#include "upnp.inc"
static bool mac_access_keep_time_refs(json_object *groups, bool *reload, struct api_error *e);
#include "time_groups.inc"
#include "connection_limits.inc"
#include "mac_access_schedule.inc"
#include "vpn.inc"

static bool dns_unavailable(struct api_error *e, const char *message)
{
    return fail(e, 409, "dns_acceleration_unavailable", message);
}

static bool dns_https_endpoint(const char *value)
{
    const char *host, *end, *port = NULL;
    char address[254], port_text[6];
    size_t length;
    uint64_t number;
    if (!v_clean_string(value, 9, 255) || strncmp(value, "https://", 8)) return false;
    for (const unsigned char *p = (const unsigned char *)value; *p; p++)
        if (*p <= 32 || *p >= 127 || strchr("#'\"\\", *p)) return false;
    host = value + 8;
    end = strchr(host, '/');
    if (!end || end == host || memchr(host, '@', (size_t)(end - host))) return false;
    if (*host == '[') {
        const char *close = memchr(host, ']', (size_t)(end - host));
        if (!close || close == host + 1) return false;
        length = (size_t)(close - host - 1);
        if (length >= sizeof(address)) return false;
        memcpy(address, host + 1, length); address[length] = 0;
        if (!v_ipv6(address)) return false;
        if (close + 1 != end) {
            if (close[1] != ':') return false;
            port = close + 2;
        }
    } else {
        const char *colon = memchr(host, ':', (size_t)(end - host));
        length = (size_t)((colon ? colon : end) - host);
        if (!length || length >= sizeof(address)) return false;
        memcpy(address, host, length); address[length] = 0;
        if (!v_ipv4(address) && !dns_rule_domain(address)) return false;
        if (colon) port = colon + 1;
    }
    if (port) {
        length = (size_t)(end - port);
        if (!length || length >= sizeof(port_text)) return false;
        memcpy(port_text, port, length); port_text[length] = 0;
        if (!decimal(port_text, 65535, &number) || !number) return false;
    }
    return true;
}

static bool dns_upstream_equal(const char *first, const char *second, bool https)
{
    struct in_addr first4, second4;
    struct in6_addr first6, second6;
    if (https) return !strcasecmp(first, second);
    if (inet_pton(AF_INET, first, &first4) == 1 &&
        inet_pton(AF_INET, second, &second4) == 1)
        return first4.s_addr == second4.s_addr;
    return inet_pton(AF_INET6, first, &first6) == 1 &&
           inet_pton(AF_INET6, second, &second6) == 1 &&
           !memcmp(&first6, &second6, sizeof(first6));
}

static bool dns_option_bool(struct uci_context *ctx, struct uci_section *section,
                            const char *key, bool fallback, bool *value,
                            struct api_error *e)
{
    struct uci_option *option_value = uci_lookup_option(ctx, section, key);
    if (!option_value) {
        *value = fallback;
        return true;
    }
    if (option_value->type != UCI_TYPE_STRING)
        return fail(e, 409, "unsupported_dns",
                    "A SmartDNS boolean option has a malformed UCI type.");
    if (!strcmp(option_value->v.string, "1") ||
        !strcmp(option_value->v.string, "true") ||
        !strcmp(option_value->v.string, "yes") ||
        !strcmp(option_value->v.string, "on")) {
        *value = true;
        return true;
    }
    if (!strcmp(option_value->v.string, "0") ||
        !strcmp(option_value->v.string, "false") ||
        !strcmp(option_value->v.string, "no") ||
        !strcmp(option_value->v.string, "off")) {
        *value = false;
        return true;
    }
    return fail(e, 409, "unsupported_dns",
                "A SmartDNS boolean option has an unsupported value.");
}

static bool dns_option_string(struct uci_context *ctx, struct uci_section *section,
                              const char *key, const char **value,
                              struct api_error *e)
{
    struct uci_option *option_value = uci_lookup_option(ctx, section, key);
    if (!option_value || option_value->type != UCI_TYPE_STRING)
        return fail(e, 409, "unsupported_dns",
                    "An active SmartDNS upstream has a missing or malformed string option.");
    *value = option_value->v.string;
    return true;
}

static bool smartdns_conf_files_managed(struct uci_context *ctx,
                                        struct uci_section *main,
                                        struct api_error *e)
{
    struct uci_option *o = uci_lookup_option(ctx, main, "conf_files");
    struct uci_element *el;
    if (!o) return true;
    if (o->type == UCI_TYPE_STRING)
        return !strcmp(o->v.string, R3G_SMARTDNS_RULES) || !*o->v.string ||
               dns_unavailable(e, "Unmanaged SmartDNS config files are present.");
    if (o->type != UCI_TYPE_LIST)
        return dns_unavailable(e, "SmartDNS config-file entries have an unsupported type.");
    uci_foreach_element(&o->v.list, el)
        if (strcmp(el->name, R3G_SMARTDNS_RULES))
            return dns_unavailable(e, "Unmanaged SmartDNS config files are present.");
    return true;
}

static bool smartdns_comment_file(const char *path)
{
    char text[65536];
    bool comment = false;
    if (!regular_config(path) || !read_text(path, text, sizeof(text))) return false;
    for (const unsigned char *p = (const unsigned char *)text; *p; p++) {
        if (*p == '\n') { comment = false; continue; }
        if (comment || isspace(*p)) continue;
        if (*p != '#') return false;
        comment = true;
    }
    return true;
}

static bool smartdns_managed_contract(struct uci_context *ctx, struct uci_package *p,
                                      struct uci_section *main, struct api_error *e)
{
    static const char *const files[] = {
        "/etc/smartdns/address.conf", "/etc/smartdns/blacklist-ip.conf",
        "/etc/smartdns/custom.conf", "/etc/smartdns/domain-block.list",
        "/etc/smartdns/domain-forwarding.list", NULL
    };
    static const char *const unsupported[] = {
        "hosts_files", "server_flags", "redirect", "ipset_name", "nftset_name", NULL
    };
    struct uci_element *el;
    if (!safe_fixed_directory("/etc/smartdns/conf.d"))
        return dns_unavailable(e, "The fixed SmartDNS rules directory is missing, writable by others or contains a symlink.");
    if (!smartdns_conf_files_managed(ctx, main, e)) return false;
    for (size_t i = 0; files[i]; i++)
        if (!smartdns_comment_file(files[i]))
            return dns_unavailable(e, "Unmanaged SmartDNS rule/config content prevents a guaranteed managed DNS configuration.");
    for (size_t i = 0; unsupported[i]; i++) {
        struct uci_option *o = uci_lookup_option(ctx, main, unsupported[i]);
        if (o && (o->type != UCI_TYPE_STRING || *o->v.string))
            return dns_unavailable(e, "Unmanaged SmartDNS options prevent a guaranteed managed DNS configuration.");
    }
    uci_foreach_element(&p->sections, el) {
        struct uci_section *s = uci_to_section(el);
        if (!strcmp(s->type, "smartdns") || !strcmp(s->type, "server")) continue;
        if (!strcmp(s->type, "domain-rule")) {
            struct uci_element *option_el;
            uci_foreach_element(&s->options, option_el) {
                struct uci_option *o = uci_to_option(option_el);
                if (o->type != UCI_TYPE_STRING || *o->v.string)
                    return dns_unavailable(e, "Unmanaged SmartDNS domain rules cannot be silently replaced.");
            }
        } else {
            bool active;
            if (!dns_option_bool(ctx, s, "enabled", false, &active, e)) return false;
            if (active)
                return dns_unavailable(e, "Other active SmartDNS rule sections prevent a guaranteed managed DNS configuration.");
        }
    }
    return true;
}

static bool smartdns_add_server(struct uci_context *ctx, struct uci_package *p,
                                const char *ip, const char *type, const char *group,
                                bool proxy,
                                struct api_error *e)
{
    struct uci_section *server = NULL;
    if (uci_add_section(ctx, p, "server", &server) != UCI_OK)
        return fail(e, 500, "uci_set_failed", "Cannot create a SmartDNS upstream server.");
    return set_option(ctx, server, "r3g_managed", "1", e) &&
           set_option(ctx, server, "enabled", "1", e) &&
           set_option(ctx, server, "ip", ip, e) &&
           set_option(ctx, server, "type", type, e) &&
           set_option(ctx, server, "set_mark", DNS_UPSTREAM_MARK, e) &&
           set_option(ctx, server, "server_group", group, e) &&
           set_option(ctx, server, "exclude_default_group", "0", e) &&
           set_option(ctx, server, "use_proxy", proxy ? "1" : "0", e);
}

static bool dns_smartdns_require(struct uci_context *ctx, struct uci_package *network,
                                 struct api_error *e)
{
    bool dual = *wan2_port(ctx, network) != '\0';
    return (smartdns_installed(dual) && regular_config(R3G_SMARTDNS_CONFIG)) ||
           dns_unavailable(e, dual ? "With WAN2 enabled, SmartDNS requires the pinned package with set_mark support." :
                          "This DNS mode requires the pinned SmartDNS package and UCI configuration.");
}

/* A multi-WAN save stages dhcp and network together. Validate only the
 * local forwarding path and upstreams needed for provider-DNS exclusion. */
static bool dns_prepare_multiwan(struct uci_context *ctx, const struct changes *ch,
                                 struct api_error *e)
{
    struct uci_package *network = NULL, *dhcp = NULL;
    struct uci_section *dnsmasq;
    const char *primary, *secondary;
    char first[INET6_ADDRSTRLEN + 16], second[INET6_ADDRSTRLEN + 16];
    json_object *upstreams;
    bool native;
    bool multiwan = false;
    for (size_t i = 0; i < ch->count; i++) {
        struct uci_package *p = ch->packages[i];
        if (!strcmp(p->e.name, "mwan3")) multiwan = true;
        if (!strcmp(p->e.name, "network")) network = p;
        if (!strcmp(p->e.name, "dhcp")) dhcp = p;
    }
    if (!multiwan || !network || !dhcp) return true;
    dnsmasq = first_section(dhcp, "dnsmasq");
    if (!dnsmasq) return true;
    if (!strcmp(option(ctx, dnsmasq, "port", ""), "0")) {
        struct uci_package *sd = load_optional_package(ctx, "smartdns");
        struct uci_section *sm = sd ? smartdns_main_section(ctx, sd, e) : NULL;
        /* Unified DNS: neither per-upstream outlet ABI nor a 6053 forwarder is
         * a prerequisite for ordinary Multi-WAN DHCP/DNS configuration. */
        return (sm && !strcmp(option(ctx, sm, "enabled", ""), "1") &&
                !strcmp(option(ctx, sm, "port", ""), "53") &&
                !strcmp(option(ctx, sm, "auto_set_dnsmasq", ""), "0")) ||
               fail(e, 409, "dns_fixed_service_invariant", "Complete fixed SmartDNS53 settings before saving Multi-WAN.");
    }
    bool managed = uci_lookup_option(ctx, dnsmasq, "r3g_dns_enabled") != NULL;
    if (!managed && !uci_lookup_option(ctx, dnsmasq, "server")) return true;
    if (managed && !option_bool(ctx, dnsmasq, "r3g_dns_enabled", false) &&
        !list_has(ctx, dnsmasq, "server", "127.0.0.1#6053")) return true;
    if (!dnsmasq_main_section(dhcp, e)) return false;
    if (list_has(ctx, dnsmasq, "server", "127.0.0.1#6053")) {
        struct uci_package *smartdns;
        struct uci_section *main;
        struct uci_element *el;
        bool enabled, marked = false;
        if (!*wan2_port(ctx, network)) return true;
        struct uci_option *forward = uci_lookup_option(ctx, dnsmasq, "server");
        if (!option_bool(ctx, dnsmasq, "noresolv", false) || !forward ||
            (forward->type == UCI_TYPE_STRING ? strcmp(forward->v.string, "127.0.0.1#6053") != 0 :
             forward->type != UCI_TYPE_LIST || forward->v.list.next != forward->v.list.prev))
            return dns_unavailable(e, "Save SmartDNS with a single local forwarder before enabling WAN2.");
        if (!dns_smartdns_require(ctx, network, e)) return false;
        smartdns = load_optional_package(ctx, "smartdns");
        if (!smartdns) return dns_unavailable(e, "The SmartDNS UCI configuration cannot be loaded.");
        main = smartdns_main_section(ctx, smartdns, e);
        if (!main || !dns_option_bool(ctx, main, "enabled", false, &enabled, e)) return false;
        if (!enabled) return dns_unavailable(e, "Restore or disable the saved SmartDNS forwarding before enabling WAN2.");
        uci_foreach_element(&smartdns->sections, el) {
            struct uci_section *server = uci_to_section(el);
            if (strcmp(server->type, "server")) continue;
            if (!dns_option_bool(ctx, server, "enabled", true, &enabled, e)) return false;
            if (!enabled) continue;
            if (strcmp(option(ctx, server, "r3g_managed", ""), "1") ||
                strcmp(option(ctx, server, "set_mark", ""), DNS_UPSTREAM_MARK))
                return dns_unavailable(e, "Save the SmartDNS settings again or disable them before enabling WAN2.");
            marked = true;
        }
        return marked || dns_unavailable(e, "SmartDNS has no marked upstream; save or disable its settings before enabling WAN2.");
    }
    if (!managed) {
        /* Do not claim an external dnsmasq list or rewrite its noresolv. */
        return !*wan2_port(ctx, network) || dns_unavailable(e,
            "Review and save the existing DNS forwarding settings before enabling WAN2.");
    }
    upstreams = json_object_new_array();
    if (!upstreams) return fail(e, 500, "out_of_memory", "Cannot read dnsmasq upstream servers.");
    if (!dnsmasq_server_values(ctx, dnsmasq, &primary, &secondary, first, sizeof(first),
                               second, sizeof(second), upstreams, e)) {
        json_object_put(upstreams);
        return false;
    }
    native = *primary != '\0';
    json_object_put(upstreams);
    return !native || set_option(ctx, dnsmasq, "noresolv", *wan2_port(ctx, network) ? "1" : "0", e);
}

static bool prepare_dns(struct uci_context *ctx, json_object *body,
                        struct changes *ch, struct api_error *e)
{
    static const char *const keys[] = {
        "enabled", "primary", "secondary", "upstreams", "block_aaaa", "mode",
        "force_proxy", "serve_expired", "upstream_port", "cache_size", "rules",
        "overrides", "dualstack", "intercept", "blacklist_urls", "whitelist_urls",
        "blacklist_subscriptions", "whitelist_subscriptions", "blacklist_domains", "whitelist_domains", NULL
    };
    static const char *const rulekeys[] = { "domain", "mode", "target", "name", NULL };
    struct uci_package *network, *dhcp, *smartdns = NULL;
    struct uci_section *dnsmasq, *main = NULL;
    struct uci_element *el, *tmp;
    json_object *current, *rules = NULL, *overrides = NULL, *upstreams = NULL, *v;
    struct dns_override_value override_values[MAX_DNS_OVERRIDES];
    const char *upstream_values[MAX_DNS_UPSTREAMS];
    size_t override_count = 0;
    size_t upstream_count = 0;
    const char *primary, *secondary, *mode, *current_mode;
    const char *current_primary, *current_secondary;
    const char *lan_ip, *lan_mask;
    int64_t port = DNS_SMART_PORT, cache = DNS_DEFAULT_CACHE;
    bool enabled, block_aaaa, force_proxy, serve_expired, dualstack, intercept, filters;
    bool rules_present, overrides_present, advanced;
    bool upstreams_present, primary_present, secondary_present;
    char cache_value[32];
    size_t text_used = 0;

    if (!object_keys(body, keys, e) ||
        !(network = load_package(ctx, "network", e)) ||
        !lan_address(ctx, network, &lan_ip, &lan_mask, e) ||
        !(dhcp = load_package(ctx, "dhcp", e))) return false;
    (void)lan_mask;
    snprintf(ch->lan_ip, sizeof(ch->lan_ip), "%s", lan_ip);
    dnsmasq = first_section(dhcp, "dnsmasq");
    if (!dnsmasq)
        return dns_unavailable(e, "An existing dnsmasq configuration section is required.");
    current = get_dns(ctx, e);
    if (!current) return false;
    current_primary = jstr(current, "primary");
    current_secondary = jstr(current, "secondary");
    current_mode = jstr(current, "mode");
    primary_present = json_object_object_get_ex(body, "primary", &v);
    secondary_present = json_object_object_get_ex(body, "secondary", &v);
    upstreams_present = json_object_object_get_ex(body, "upstreams", &upstreams);
    if (!bool_field(body, "enabled", jbool(current, "enabled", false), &enabled, e) ||
        !string_field(body, "primary", current_primary, &primary, e) ||
        !string_field(body, "secondary", current_secondary, &secondary, e) ||
        !bool_field(body, "block_aaaa", jbool(current, "block_aaaa", false), &block_aaaa, e) ||
        !string_field(body, "mode", *current_mode ? current_mode : "udp", &mode, e) ||
        !bool_field(body, "force_proxy", jbool(current, "force_proxy", false), &force_proxy, e) ||
        !bool_field(body, "serve_expired", jbool(current, "serve_expired", false), &serve_expired, e) ||
        !bool_field(body, "dualstack", jbool(current, "dualstack", false), &dualstack, e) ||
        !bool_field(body, "intercept", jbool(current, "intercept", false), &intercept, e)) {
        json_object_put(current);
        return false;
    }
    if (upstreams_present &&
        (!upstreams || !json_object_is_type(upstreams, json_type_array) ||
         json_object_array_length(upstreams) > MAX_DNS_UPSTREAMS)) {
        json_object_put(current);
        return invalid(e, "At most four DNS upstreams may be submitted.");
    }
    if (json_object_object_get_ex(current, "cache_size", &v) &&
        json_object_is_type(v, json_type_int)) cache = json_object_get_int64(v);
    if (!int_field(body, "upstream_port", DNS_SMART_PORT, &port, e) ||
        !int_field(body, "cache_size", cache, &cache, e)) {
        json_object_put(current);
        return false;
    }
    rules_present = json_object_object_get_ex(body, "rules", &rules);
    if (rules_present && (!rules || !json_object_is_type(rules, json_type_array) ||
                          json_object_array_length(rules) > MAX_DNS_RULES)) {
        json_object_put(current);
        return invalid(e, "At most 32 SmartDNS domain rules are supported.");
    }
    if (!rules_present) rules = jget(current, "rules");
    overrides_present = json_object_object_get_ex(body, "overrides", &overrides);
    if (overrides_present &&
        !dns_overrides_prepare(ctx, dhcp, overrides, override_values, &override_count, e)) {
        json_object_put(current);
        return false;
    }
    if (strcmp(mode, "udp") && strcmp(mode, "doh") &&
        strcmp(mode, "multi") && strcmp(mode, "proxy")) {
        json_object_put(current);
        return invalid(e, "DNS mode must be udp, doh, multi or proxy.");
    }
    if (!enabled) {
        /* Disabled is always the native dnsmasq path. Do not leave a stale
         * form value installed as a custom dnsmasq server. */
        primary = secondary = "";
        mode = "udp";
        force_proxy = false;
        serve_expired = false;
    }
    if (upstreams_present) {
        size_t submitted_count = json_object_array_length(upstreams);
        for (size_t i = 0; i < submitted_count; i++) {
            const char *address;
            if (!string_value(json_object_array_get_idx(upstreams, i), &address, e)) {
                json_object_put(current);
                return false;
            }
            if (!*address) {
                json_object_put(current);
                return invalid(e, "DNS upstream entries must not be empty.");
            }
            for (size_t j = 0; j < upstream_count; j++)
                if (dns_upstream_equal(upstream_values[j], address,
                                       !strcmp(mode, "doh"))) {
                    json_object_put(current);
                    return invalid(e, "DNS upstream endpoints must be unique.");
                }
            upstream_values[upstream_count++] = address;
        }
        if (enabled && strcmp(mode, "multi") && strcmp(mode, "doh") &&
            upstream_count > 2) {
            json_object_put(current);
            return invalid(e, "UDP/native and proxy modes support at most two upstreams.");
        }
        if (enabled) {
            const char *array_primary = upstream_count ? upstream_values[0] : "";
            const char *array_secondary = upstream_count > 1 ? upstream_values[1] : "";
            if ((primary_present && strcmp(primary, array_primary)) ||
                (secondary_present && strcmp(secondary, array_secondary))) {
                json_object_put(current);
                return invalid(e, "Legacy primary/secondary fields must match the first two upstreams.");
            }
            primary = array_primary;
            secondary = array_secondary;
        } else {
            upstream_count = 0;
        }
    } else if (enabled) {
        json_object *current_upstreams = jget(current, "upstreams");
        if (current_upstreams && json_object_is_type(current_upstreams, json_type_array) &&
            json_object_array_length(current_upstreams) > 2) {
            json_object_put(current);
            return invalid(e, "Submit the upstreams array to preserve all configured SmartDNS servers.");
        }
        if (*primary) upstream_values[upstream_count++] = primary;
        if (*secondary) {
            if (upstream_count &&
                dns_upstream_equal(upstream_values[0], secondary,
                                   !strcmp(mode, "doh"))) {
                json_object_put(current);
                return invalid(e, "DNS upstream endpoints must be unique.");
            }
            upstream_values[upstream_count++] = secondary;
        }
    }
    advanced = enabled && strcmp(mode, "udp");
    if (port != DNS_SMART_PORT || cache < 0 || cache > 65535) {
        json_object_put(current);
        return invalid(e, "SmartDNS uses fixed port 6053 and cache size must be 0 to 65535.");
    }
    if (!advanced && intercept && json_object_object_get_ex(body, "intercept", &v)) {
        json_object_put(current);
        return dns_unavailable(e, "Forced client DNS requires an active SmartDNS mode.");
    }
    intercept = intercept && advanced;
    if (advanced && !dns_smartdns_require(ctx, network, e)) {
        json_object_put(current);
        return false;
    }
    if (advanced && (force_proxy != !strcmp(mode, "proxy")) && strcmp(mode, "doh")) {
        json_object_put(current);
        return invalid(e, "Proxy mode requires force_proxy; multi mode does not use a proxy.");
    }
    if (force_proxy && strcmp(mode, "doh") && strcmp(mode, "proxy")) {
        json_object_put(current);
        return dns_unavailable(e, "Proxy forwarding requires SmartDNS DoH or proxy mode.");
    }
    if ((!advanced || !strcmp(mode, "udp")) &&
        (force_proxy || serve_expired ||
         (enabled && rules_present && json_object_array_length(rules)))) {
        json_object_put(current);
        return dns_unavailable(e, "Proxy, stale-cache and domain rules require SmartDNS.");
    }
    if (advanced) {
        smartdns = load_optional_package(ctx, "smartdns");
        if (!smartdns) {
            json_object_put(current);
            return dns_unavailable(e, "The SmartDNS UCI configuration cannot be loaded.");
        }
        if (!(main = smartdns_main_section(ctx, smartdns, e))) {
            json_object_put(current);
            return false;
        }
        if (!smartdns_managed_contract(ctx, smartdns, main, e)) {
            json_object_put(current);
            return false;
        }
        uci_foreach_element(&smartdns->sections, el) {
            struct uci_section *server = uci_to_section(el);
            bool active;
            if (strcmp(server->type, "server")) continue;
            if (!dns_option_bool(ctx, server, "enabled", true, &active, e)) {
                json_object_put(current);
                return false;
            }
            if (!active || !strcmp(option(ctx, server, "r3g_managed", ""), "1")) continue;
            json_object_put(current);
            return dns_unavailable(e, "Unmanaged active SmartDNS upstreams prevent a safe managed configuration.");
        }
        if (force_proxy && !*option(ctx, main, "proxy_server", "")) {
            json_object_put(current);
            return dns_unavailable(e, "Proxy mode requires an existing SmartDNS proxy_server.");
        }
    } else if (path_exists(R3G_SMARTDNS_CONFIG)) {
        smartdns = load_optional_package(ctx, "smartdns");
        if (!smartdns) {
            json_object_put(current);
            return dns_unavailable(e, "SmartDNS cannot be disabled safely because its configuration cannot be loaded.");
        }
        main = smartdns_main_section(ctx, smartdns, e);
        if (!main) {
            json_object_put(current);
            return false;
        }
    }
    if (!dns_filter_prepare(ctx, main, body, current, &filters, e)) {
        json_object_put(current);
        return false;
    }
    /* A DNS save may delete subscriptions while SmartDNS is disabled or in
     * UDP mode. Reconcile an existing cache on list edits in those modes too.
     * There is nothing to prune on such a save when no cache exists. */
    ch->dns_filter_apply = advanced;
    if (!advanced && main && path_exists(DNS_FILTER_CONF)) {
        json_object *supplied;
        for (size_t i = 0; i < sizeof(dns_subscriptions) / sizeof(dns_subscriptions[0]); i++) {
            if (json_object_object_get_ex(body, dns_subscriptions[i].field, &supplied) ||
                json_object_object_get_ex(body, dns_subscriptions[i].legacy, &supplied))
                ch->dns_filter_apply = true;
        }
        for (size_t i = 0; i < sizeof(dns_filter_fields) / sizeof(dns_filter_fields[0]); i++) {
            if (json_object_object_get_ex(body, dns_filter_fields[i].field, &supplied))
                ch->dns_filter_apply = true;
        }
    }
    if (ch->dns_filter_apply && access(DNS_FILTER_SCRIPT, X_OK) != 0) {
        json_object_put(current);
        return dns_unavailable(e, "The fixed DNS filter updater is missing.");
    }
    if (intercept && access(DNS_INTERCEPT_SCRIPT, X_OK) != 0) {
        json_object_put(current);
        return dns_unavailable(e, "The fixed LAN DNS interception helper is missing.");
    }
    if (main && !set_option(ctx, main, "r3g_dualstack", dualstack ? "1" : "0", e)) {
        json_object_put(current);
        return false;
    }
    if (enabled && !upstream_count) {
        json_object_put(current);
        return invalid(e, "An enabled DNS configuration requires at least one upstream.");
    }
    for (size_t i = 0; i < upstream_count; i++) {
        bool valid = !strcmp(mode, "doh")
            ? dns_https_endpoint(upstream_values[i])
            : dns_unicast(upstream_values[i]);
        if (!valid) {
            json_object_put(current);
            return invalid(e, !strcmp(mode, "doh")
                ? "DoH upstreams must be valid HTTPS endpoint URLs."
                : "DNS upstreams must be unicast IPv4 or unscoped global/ULA IPv6 addresses.");
        }
    }
    if (advanced) {
        /* The init script emits a disabled directive but does not emit an
         * enabled one. Make the effective preference explicit in our file. */
        text_used = (size_t)snprintf(ch->dns_rules, sizeof(ch->dns_rules),
                                     "serve-expired %s\ndualstack-ip-selection %s\n%s",
                                     serve_expired ? "yes" : "no",
                                     dualstack && !block_aaaa ? "yes" : "no",
                                     filters ? DNS_FILTER_INCLUDE "\n" : "");
    }
    if (rules_present || advanced) {
        for (size_t i = 0; rules && i < json_object_array_length(rules); i++) {
            json_object *item = json_object_array_get_idx(rules, i);
            const char *domain, *rule_mode, *target;
            if (!object_keys(item, rulekeys, e) ||
                !string_field(item, "domain", "", &domain, e) ||
                !string_field(item, "mode", "forward", &rule_mode, e) ||
                !string_field(item, "target", "default", &target, e)) {
                json_object_put(current);
                return false;
            }
            if (!dns_rule_domain(domain) ||
                (strcmp(rule_mode, "forward") && strcmp(rule_mode, "proxy")) ||
                !v_identifier(target)) {
                json_object_put(current);
                return invalid(e, "SmartDNS domain rule fields are invalid.");
            }
            if (advanced && ((!strcmp(rule_mode, "proxy") && !force_proxy) ||
                             (force_proxy && strcmp(rule_mode, "proxy")))) {
                json_object_put(current);
                return dns_unavailable(e, "Domain proxy rules require proxy mode for every managed rule.");
            }
            if (strcmp(target, "default") && strcmp(target, "primary") && strcmp(target, "secondary")) {
                json_object_put(current);
                return dns_unavailable(e, "Managed domain rules support only default, primary and secondary upstream groups.");
            }
            if (advanced && !strcmp(target, "secondary") && !*secondary) {
                json_object_put(current);
                return invalid(e, "The secondary rule group requires a secondary DNS upstream.");
            }
            for (size_t j = 0; j < i; j++) {
                json_object *previous = json_object_array_get_idx(rules, j);
                if (!strcasecmp(domain, jstr(previous, "domain"))) {
                    json_object_put(current);
                    return invalid(e, "SmartDNS domain rules must not duplicate a domain.");
                }
            }
            if (text_used + strlen(domain) + strlen(target) + 48 >= sizeof(ch->dns_rules)) {
                json_object_put(current);
                return invalid(e, "SmartDNS domain rules exceed the bounded configuration size.");
            }
            text_used += (size_t)snprintf(ch->dns_rules + text_used,
                                          sizeof(ch->dns_rules) - text_used,
                                          "domain-rules /%s/ -nameserver %s%s\n",
                                          domain, target, !strcmp(rule_mode, "proxy") ? " # r3g-ui-proxy" : "");
        }
        if (advanced && !smartdns_conf_files_managed(ctx, main, e)) {
            json_object_put(current);
            return false;
        }
        if (rules_present && !dns_rule_names_prepare(ctx, main, rules, jget(current, "rules"), e)) {
            json_object_put(current);
            return false;
        }
        /* A deletion can be submitted while SmartDNS is stopped. Preserve
         * an omitted/unchanged file, including its generated directives. A
         * label-only edit or an old client's omitted names is not a rule edit. */
        ch->dns_rules_set = advanced || (rules_present &&
            !dns_rule_values_equal(rules, jget(current, "rules")));
        if (advanced && (!delete_option(ctx, main, "conf_files", e) ||
                        !add_list(ctx, main, "conf_files", R3G_SMARTDNS_RULES, e))) {
            json_object_put(current);
            return false;
        }
    }
    snprintf(cache_value, sizeof(cache_value), "%lld", (long long)cache);
    if (!set_option(ctx, dnsmasq, "cachesize", cache_value, e) ||
        !set_option(ctx, dnsmasq, "filter_aaaa", block_aaaa ? "1" : "0", e) ||
        !set_option(ctx, dnsmasq, "r3g_dns_intercept", intercept ? "1" : "0", e) ||
        !set_option(ctx, dnsmasq, "r3g_dns_enabled", enabled ? "1" : "0", e)) {
        json_object_put(current);
        return false;
    }
    if (advanced) {
        char local[32], port_value[8];
        snprintf(port_value, sizeof(port_value), "%d", DNS_SMART_PORT);
        snprintf(local, sizeof(local), "127.0.0.1#%d", DNS_SMART_PORT);
        if (!delete_option(ctx, dnsmasq, "server", e) ||
            !add_list(ctx, dnsmasq, "server", local, e) ||
            !set_option(ctx, dnsmasq, "noresolv", "1", e) ||
            !set_option(ctx, dnsmasq, "allservers", "0", e) ||
            !set_option(ctx, main, "enabled", "1", e) ||
            !set_option(ctx, main, "port", port_value, e) ||
            !set_option(ctx, main, "bind_device", "1", e) ||
            !set_option(ctx, main, "bind_device_name", "lo", e) ||
            !set_option(ctx, main, "ipv6_server", "0", e) ||
            !set_option(ctx, main, "tcp_server", "1", e) ||
            !set_option(ctx, main, "auto_set_dnsmasq", "0", e) ||
            !set_option(ctx, main, "old_auto_set_dnsmasq", "0", e) ||
            !set_option(ctx, main, "seconddns_enabled", "0", e) ||
            !set_option(ctx, main, "tls_server", "0", e) ||
            !set_option(ctx, main, "doh_server", "0", e) ||
            !set_option(ctx, main, "enable_auto_update", "0", e) ||
            !set_option(ctx, main, "ui", "0", e) ||
            !set_option(ctx, main, "serve_expired", serve_expired ? "1" : "0", e) ||
            !set_option(ctx, main, "cache_size", cache_value, e) ||
            !set_option(ctx, main, "force_aaaa_soa", block_aaaa ? "1" : "0", e) ||
            !set_option(ctx, main, "dualstack_ip_selection", dualstack && !block_aaaa ? "1" : "0", e) ||
            !set_option(ctx, main, "r3g_mode", mode, e)) {
            json_object_put(current);
            return false;
        }
        uci_foreach_element_safe(&smartdns->sections, tmp, el) {
            struct uci_section *server = uci_to_section(el);
            if (!strcmp(server->type, "server") &&
                !strcmp(option(ctx, server, "r3g_managed", ""), "1") &&
                !delete_section(ctx, server, e)) {
                json_object_put(current);
                return false;
            }
        }
        for (size_t i = 0; i < upstream_count; i++) {
            if (!smartdns_add_server(ctx, smartdns, upstream_values[i],
                                     !strcmp(mode, "doh") ? "https" : "udp",
                                     i ? "secondary" : "primary", force_proxy, e)) {
                json_object_put(current);
                return false;
            }
        }
        if (ch->count >= sizeof(ch->packages) / sizeof(ch->packages[0])) {
            json_object_put(current);
            return fail(e, 500, "uci_set_failed", "Too many DNS configuration packages.");
        }
        ch->packages[ch->count++] = smartdns;
    } else {
        if (!delete_option(ctx, dnsmasq, "server", e) ||
            (*primary && !add_list(ctx, dnsmasq, "server", primary, e)) ||
            (*secondary && !add_list(ctx, dnsmasq, "server", secondary, e)) ||
            !set_option(ctx, dnsmasq, "allservers", *secondary ? "1" : "0", e) ||
            !set_option(ctx, dnsmasq, "noresolv", enabled && *wan2_port(ctx, network) ? "1" : "0", e)) {
            json_object_put(current);
            return false;
        }
        if (main && (!set_option(ctx, main, "enabled", "0", e) ||
                     !set_option(ctx, main, "auto_set_dnsmasq", "0", e) ||
                     !set_option(ctx, main, "old_auto_set_dnsmasq", "0", e) ||
                     !set_option(ctx, main, "r3g_mode", "udp", e))) {
            json_object_put(current);
            return false;
        }
        if (main) {
            if (ch->count >= sizeof(ch->packages) / sizeof(ch->packages[0])) {
                json_object_put(current);
                return fail(e, 500, "uci_set_failed", "Too many DNS configuration packages.");
            }
            ch->packages[ch->count++] = smartdns;
        }
    }
    if (overrides_present &&
        !dns_overrides_replace(ctx, dhcp, override_values, override_count, e)) {
        json_object_put(current);
        return false;
    }
    ch->packages[ch->count++] = dhcp;
    json_object_put(current);
    return true;
}

static bool prepare_firewall(struct uci_context *ctx, json_object *body,
                             struct changes *ch, struct api_error *e)
{
    static const char *const keys[] = {
        "flow_offloading", "flow_offloading_hw", "mac_access", "connection_limits", NULL
    };
    struct uci_package *p;
    struct uci_section *s;
    json_object *mac_access, *connection_limits;
    bool software, hardware;
    if (!object_keys(body, keys, e)) return false;
    if (json_object_object_get_ex(body, "connection_limits", &connection_limits))
        return fail(e, 409, "connection_limits_unavailable",
                    "Use the connection.limits action to configure connection limits separately.");
    if (!(p = load_package(ctx, "firewall", e))) return false;
    s = first_section(p, "defaults");
    if (!s) return fail(e, 409, "unsupported_firewall", "An existing firewall defaults section is required.");
    if (!bool_field(body, "flow_offloading", option_bool(ctx, s, "flow_offloading", false), &software, e) ||
        !bool_field(body, "flow_offloading_hw", option_bool(ctx, s, "flow_offloading_hw", false), &hardware, e))
        return false;
    if (hardware && !software) return invalid(e, "Hardware flow offloading requires software offloading.");
    if (json_object_object_get_ex(body, "mac_access", &mac_access) &&
        !firewall_mac_access_prepare(ctx, p, mac_access, e)) return false;
    if (!set_option(ctx, s, "flow_offloading", software ? "1" : "0", e) ||
        !set_option(ctx, s, "flow_offloading_hw", hardware ? "1" : "0", e)) return false;
    ch->packages[ch->count++] = p;
    return true;
}

static bool zonename_valid(const char *s)
{
    if (!v_clean_string(s, 1, 80) || s[0] == '/' || strstr(s, "//")) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++)
        if (!((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') ||
              (*p >= '0' && *p <= '9') || strchr("/_+-", *p))) return false;
    if (s[strlen(s) - 1] == '/') return false;
    return true;
}

static bool prepare_system(struct uci_context *ctx, json_object *body,
                             struct changes *ch, struct api_error *e)
{
    static const char *const keys[] = { "hostname", "timezone", "zonename", "description", NULL };
    struct uci_package *p;
    struct uci_section *s;
    const char *hostname, *timezone_value, *zonename, *description;
    if (!object_keys(body, keys, e) || !(p = load_package(ctx, "system", e))) return false;
    s = first_section(p, "system");
    if (!s) return fail(e, 409, "unsupported_system", "An existing system section is required.");
    if (!string_field(body, "hostname", option(ctx, s, "hostname", "OpenWrt"), &hostname, e) ||
        !string_field(body, "timezone", option(ctx, s, "timezone", "UTC0"), &timezone_value, e) ||
        !string_field(body, "zonename", option(ctx, s, "zonename", "UTC"), &zonename, e) ||
        !string_field(body, "description", option(ctx, s, "description", ""), &description, e)) return false;
    if (!v_hostname(hostname) || !v_timezone(timezone_value) || !zonename_valid(zonename) ||
        !v_clean_string(description, 0, 128))
        return invalid(e, "Invalid hostname, timezone, zone name or description.");
    if (!set_option(ctx, s, "hostname", hostname, e) ||
        !set_option(ctx, s, "timezone", timezone_value, e) ||
        !set_option(ctx, s, "zonename", zonename, e) ||
        !set_option(ctx, s, "description", description, e)) return false;
    ch->packages[ch->count++] = p;
    return true;
}

static bool prepare_ntp(struct uci_context *ctx, json_object *body,
                        struct changes *ch, struct api_error *e)
{
    static const char *const keys[] = {
        "enabled", "use_dhcp", "servers", "enable_server",
        "interface", "dhcp_interface", NULL
    };
    struct uci_package *system, *network;
    struct uci_section *section;
    json_object *servers, *dhcp_interfaces, *value;
    const char *interface, *lan_ip, *lan_mask;
    char reason[256];
    bool enabled, use_dhcp, enable_server;

    if (!ntp_runtime_available(reason, sizeof(reason)))
        return fail(e, 409, "ntp_unavailable", reason);
    if (!object_keys(body, keys, e) || !json_object_object_length(body))
        return invalid(e, "No NTP fields were supplied.");
    if (!(system = load_package(ctx, "system", e)) ||
        !(section = named_section(ctx, system, "ntp", "timeserver")))
        return fail(e, 409, "ntp_unavailable",
                    "An existing system.timeserver ntp section is required.");
    if (!(network = load_package(ctx, "network", e)) ||
        !ntp_lan_ready(ctx, network, &lan_ip, &lan_mask, e)) return false;
    (void)lan_ip;
    (void)lan_mask;
    if (!nat_bool_option(ctx, section, "enabled", true, &enabled) ||
        !nat_bool_option(ctx, section, "use_dhcp", true, &use_dhcp) ||
        !nat_bool_option(ctx, section, "enable_server", false, &enable_server))
        return fail(e, 409, "ntp_unavailable",
                    "The system.timeserver ntp boolean options are malformed.");
    if (uci_lookup_option(ctx, section, "interface") &&
        uci_lookup_option(ctx, section, "interface")->type != UCI_TYPE_STRING)
        return fail(e, 409, "ntp_unavailable",
                    "The system.timeserver ntp interface option is malformed.");
    interface = option(ctx, section, "interface", "");
    servers = json_object_new_array();
    dhcp_interfaces = json_object_new_array();
    if (!ntp_uci_array(ctx, section, "server", servers, MAX_NTP_SERVERS, true, e) ||
        !ntp_uci_array(ctx, section, "dhcp_interface", dhcp_interfaces,
                       MAX_NTP_INTERFACES, false, e)) goto failed;
    if (json_object_object_get_ex(body, "enabled", &value) &&
        !bool_field(body, "enabled", enabled, &enabled, e)) goto failed;
    if (json_object_object_get_ex(body, "use_dhcp", &value) &&
        !bool_field(body, "use_dhcp", use_dhcp, &use_dhcp, e)) goto failed;
    if (json_object_object_get_ex(body, "enable_server", &value) &&
        !bool_field(body, "enable_server", enable_server, &enable_server, e)) goto failed;
    if (json_object_object_get_ex(body, "interface", &value) &&
        !string_field(body, "interface", interface, &interface, e)) goto failed;
    if (json_object_object_get_ex(body, "servers", &value)) {
        json_object *replacement = json_object_new_array();
        if (!ntp_json_array(value, replacement, MAX_NTP_SERVERS, true, e)) {
            json_object_put(replacement);
            goto failed;
        }
        json_object_put(servers);
        servers = replacement;
    }
    if (json_object_object_get_ex(body, "dhcp_interface", &value)) {
        json_object *replacement = json_object_new_array();
        if (!ntp_json_array(value, replacement, MAX_NTP_INTERFACES, false, e)) {
            json_object_put(replacement);
            goto failed;
        }
        json_object_put(dhcp_interfaces);
        dhcp_interfaces = replacement;
    }
    if (*interface &&
        !ntp_logical_interface_valid(ctx, network, interface, true, e)) goto failed;
    if (enable_server && strcmp(interface, "lan")) {
        fail(e, 409, "ntp_unavailable",
             "NTP server mode must be explicitly bound to the LAN management interface.");
        goto failed;
    }
    for (size_t i = 0; i < json_object_array_length(dhcp_interfaces); i++) {
        const char *name = json_object_get_string(json_object_array_get_idx(dhcp_interfaces, i));
        if (!ntp_logical_interface_valid(ctx, network, name, false, e)) goto failed;
    }
    if (ch->count >= sizeof(ch->packages) / sizeof(ch->packages[0])) {
        fail(e, 500, "uci_set_failed", "Too many NTP configuration packages.");
        goto failed;
    }
    if (!set_option(ctx, section, "enabled", enabled ? "1" : "0", e) ||
        !set_option(ctx, section, "use_dhcp", use_dhcp ? "1" : "0", e) ||
        !set_option(ctx, section, "enable_server", enable_server ? "1" : "0", e) ||
        !replace_list(ctx, section, "server", servers, e) ||
        !replace_list(ctx, section, "dhcp_interface", dhcp_interfaces, e) ||
        (*interface ? set_option(ctx, section, "interface", interface, e) :
                      delete_option(ctx, section, "interface", e))) goto failed;
    ch->packages[ch->count++] = system;
    json_object_put(servers);
    json_object_put(dhcp_interfaces);
    return true;
failed:
    json_object_put(servers);
    json_object_put(dhcp_interfaces);
    return false;
}

static void arp_capability_set(json_object *root, bool available, const char *reason)
{
    add_bool(root, "available", available);
    add_string(root, "reason", available ? "" :
               (reason && *reason ? reason : "Static ARP configuration is unavailable."));
}

static json_object *arp_vlan_port(json_object *ports, const char *id)
{
    if (!ports || !json_object_is_type(ports, json_type_array)) return NULL;
    for (size_t i = 0; i < json_object_array_length(ports); i++) {
        json_object *port = json_object_array_get_idx(ports, i);
        if (!strcmp(jstr(port, "id"), id)) return port;
    }
    return NULL;
}

static bool arp_vlan_port_values(struct uci_context *ctx, struct uci_package *network,
                                 json_object *port, const char *id,
                                 struct arp_interface_value *out,
                                 struct api_error *e)
{
    json_object *vid;
    struct uci_section *logical, *vlan, *bridge;
    bool ambiguous;
    char device[64], expected_device[32];
    size_t index = !strcmp(id, "lan1") && strcmp(wan2_port(ctx, network), "lan1") ? 0 : 1;
    if (!port || !jbool(port, "enabled", false) ||
        !v_lan_pair(jstr(port, "ipaddr"), jstr(port, "netmask")) ||
        !(vid = jget(port, "vid")) || !json_object_is_type(vid, json_type_int) ||
        json_object_get_int64(vid) < 1 || json_object_get_int64(vid) > 4094)
        return fail(e, 409, "arp_unavailable",
                     "An enabled ARP interface must have a verified static VLAN IPv4 subnet.");
    if (!strcmp(id, "lan1")) {
        logical = named_section(ctx, network, "lan", "interface");
        if (!logical || option_bool(ctx, logical, "disabled", false) ||
            strcmp(option(ctx, logical, "proto", ""), "static") ||
            !v_lan_pair(option(ctx, logical, "ipaddr", ""),
                         option(ctx, logical, "netmask", "")) ||
            strcmp(jstr(port, "ipaddr"), option(ctx, logical, "ipaddr", "")) ||
            strcmp(jstr(port, "netmask"), option(ctx, logical, "netmask", "")) ||
            !device_name(ctx, network, logical, device, sizeof(device), 0))
            return fail(e, 409, "arp_unavailable",
                        "The LAN1 ARP interface must match a verified static physical LAN subnet.");
    } else {
        logical = named_section(ctx, network, "r3g_lan2", "interface");
        if (!logical || option_bool(ctx, logical, "disabled", false) ||
            strcmp(option(ctx, logical, "proto", ""), "static") ||
            !v_lan_pair(option(ctx, logical, "ipaddr", ""),
                         option(ctx, logical, "netmask", "")) ||
            strcmp(jstr(port, "ipaddr"), option(ctx, logical, "ipaddr", "")) ||
            strcmp(jstr(port, "netmask"), option(ctx, logical, "netmask", "")) ||
            !device_name(ctx, network, logical, device, sizeof(device), 0))
            return fail(e, 409, "arp_unavailable",
                        "The LAN2 ARP interface must match a verified static routed VLAN subnet.");
    }
    snprintf(out->id, sizeof(out->id), "%s", !strcmp(id, "lan1") ? "lan" : "r3g_lan2");
    snprintf(out->ip, sizeof(out->ip), "%s", jstr(port, "ipaddr"));
    snprintf(out->mask, sizeof(out->mask), "%s", jstr(port, "netmask"));
    out->vid = json_object_get_int64(vid);
    vlan = vlan_for_port(ctx, network, physical_switch_port(index), &ambiguous);
    if (ambiguous || !vlan ||
        option_integer(ctx, vlan, "vlan", -1) != out->vid ||
        !list_has(ctx, vlan, "ports", "6t"))
        return fail(e, 409, "arp_unavailable",
                    "The ARP interface does not match a unique tagged R3G v1 switch VLAN.");
    snprintf(expected_device, sizeof(expected_device), "eth0.%lld", (long long)out->vid);
    if (!strcmp(id, "lan1")) {
        bridge = device_section(ctx, network, device, "bridge", &ambiguous);
        if (ambiguous || !bridge || !list_has(ctx, bridge, "ports", expected_device))
            return fail(e, 409, "arp_unavailable",
                        "The LAN1 bridge is not bound to its verified switch VLAN device.");
    } else if (strcmp(device, expected_device)) {
        return fail(e, 409, "arp_unavailable",
                    "The LAN2 logical interface is not bound to its verified switch VLAN device.");
    }
    return true;
}

static bool arp_vlan_interfaces(struct uci_context *ctx, struct uci_package *network,
                                struct arp_interface_value interfaces[MAX_ARP_INTERFACES],
                                size_t *count, struct api_error *e)
{
    {
        struct r3g_dsa_topology topology;
        *count = 0;
        if (!r3g_dsa_default(ctx, network, &topology) ||
            !v_lan_pair(option(ctx, topology.lan, "ipaddr", ""), option(ctx, topology.lan, "netmask", "")))
            return fail(e, 409, "arp_unavailable", "ARP requires the verified default DSA management LAN.");
        snprintf(interfaces[0].id, sizeof(interfaces[0].id), "%s", "lan");
        snprintf(interfaces[0].ip, sizeof(interfaces[0].ip), "%s", option(ctx, topology.lan, "ipaddr", ""));
        snprintf(interfaces[0].mask, sizeof(interfaces[0].mask), "%s", option(ctx, topology.lan, "netmask", ""));
        interfaces[0].vid = 0; /* No 802.1Q VID in the default unfiltered bridge. */
        *count = 1;
        return true;
    }
    struct api_error local = {0};
    json_object *vlan = NULL, *ports, *lan1, *lan2;
    struct uci_section *lan2_section;
    *count = 0;
    if (!network ||
        !(vlan = get_vlan(ctx, &local)) ||
        !(ports = jget(vlan, "ports")) ||
        !(lan1 = arp_vlan_port(ports, "lan1"))) {
        if (vlan) json_object_put(vlan);
        return fail(e, 409, "arp_unavailable",
                    local.message[0] ? local.message :
                    "The verified R3G v1 VLAN topology is unavailable.");
    }
    if (jbool(lan1, "wan2", false)) lan1 = arp_vlan_port(ports, "lan2");
    if (!arp_vlan_port_values(ctx, network, lan1, "lan1", &interfaces[(*count)++], e)) {
        json_object_put(vlan);
        return false;
    }
    lan2 = arp_vlan_port(ports, "lan2");
    if (lan2 && lan2 != lan1 && jbool(lan2, "enabled", false)) {
        json_object *lan1_vid = jget(lan1, "vid"), *lan2_vid = jget(lan2, "vid");
        if (!lan1_vid || !lan2_vid || !json_object_is_type(lan1_vid, json_type_int) ||
            !json_object_is_type(lan2_vid, json_type_int)) {
            json_object_put(vlan);
            return fail(e, 409, "arp_unavailable",
                        "The LAN1/LAN2 VLAN IDs are not verifiable.");
        }
        if (json_object_get_int64(lan2_vid) == json_object_get_int64(lan1_vid)) {
            /* LAN2 shares the management VLAN; it is not a separate ARP
             * interface.  A conflicting enabled logical LAN2 is rejected by
             * get_vlan before this point. */
            lan2_section = named_section(ctx, network, "r3g_lan2", "interface");
            if (lan2_section && !option_bool(ctx, lan2_section, "disabled", false)) {
                json_object_put(vlan);
                return fail(e, 409, "arp_unavailable",
                            "The shared LAN2 VLAN has an enabled conflicting logical interface.");
            }
        } else {
            if (*count >= MAX_ARP_INTERFACES ||
                 !arp_vlan_port_values(ctx, network, lan2, "lan2", &interfaces[(*count)++], e)) {
                json_object_put(vlan);
                return false;
            }
            lan2_section = named_section(ctx, network, "r3g_lan2", "interface");
            if (!lan2_section || option_bool(ctx, lan2_section, "disabled", false) ||
                strcmp(option(ctx, lan2_section, "proto", ""), "static") ||
                !v_lan_pair(option(ctx, lan2_section, "ipaddr", ""),
                             option(ctx, lan2_section, "netmask", "")) ||
                strcmp(interfaces[*count - 1].ip, option(ctx, lan2_section, "ipaddr", "")) ||
                strcmp(interfaces[*count - 1].mask, option(ctx, lan2_section, "netmask", ""))) {
                json_object_put(vlan);
                return fail(e, 409, "arp_unavailable",
                            "The dedicated LAN2 VLAN lacks a verified static r3g_lan2 subnet.");
            }
            if (ipv4_subnets_overlap(interfaces[0].ip, interfaces[0].mask,
                                     interfaces[*count - 1].ip, interfaces[*count - 1].mask)) {
                json_object_put(vlan);
                return fail(e, 409, "arp_unavailable",
                            "Independent LAN1 and LAN2 ARP interfaces must use non-overlapping IPv4 subnets.");
            }
        }
    }
    json_object_put(vlan);
    return true;
}

static const struct arp_interface_value *arp_interface_find(
    const struct arp_interface_value interfaces[MAX_ARP_INTERFACES],
    size_t count, const char *id)
{
    for (size_t i = 0; i < count; i++)
        if (!strcmp(interfaces[i].id, id)) return &interfaces[i];
    return NULL;
}

static bool arp_managed_options_safe(struct uci_context *ctx,
                                     struct uci_section *section,
                                     struct api_error *e)
{
    static const char *const allowed[] = {
        "r3g_managed", "r3g_enabled", "r3g_name", "r3g_mode", "r3g_mac",
        "interface", "ipaddr", "mac", NULL
    };
    struct uci_element *el;
    uci_foreach_element(&section->options, el) {
        struct uci_option *value = uci_to_option(el);
        size_t i;
        for (i = 0; allowed[i] && strcmp(allowed[i], el->name); i++) {}
        if (!allowed[i] || value->type != UCI_TYPE_STRING)
            return fail(e, 409, "arp_unavailable",
                        "A managed neighbor contains an unsupported option and will not be overwritten.");
    }
    (void)ctx;
    return true;
}

static bool arp_managed_entry(struct uci_context *ctx, struct uci_section *section,
                              const struct arp_interface_value interfaces[MAX_ARP_INTERFACES],
                              size_t interface_count,
                              struct arp_entry_value *entry, struct api_error *e)
{
    const char *name, *ip, *mac, *interface, *mode, *saved_mac, *enabled_value;
    const struct arp_interface_value *binding;
    struct uci_option *enabled_option, *native_mac_option;
    bool enabled = true;
    if ((strcmp(section->type, "neighbor") && strcmp(section->type, "r3g_arp")) ||
        !v_identifier(section->e.name) ||
        strcmp(option(ctx, section, "r3g_managed", ""), "1"))
        return fail(e, 409, "arp_unavailable",
                    "A managed ARP record has an unsupported UCI type, identifier or ownership marker.");
    if (!arp_managed_options_safe(ctx, section, e)) return false;
    enabled_option = uci_lookup_option(ctx, section, "r3g_enabled");
    native_mac_option = uci_lookup_option(ctx, section, "mac");
    enabled_value = enabled_option ? enabled_option->v.string : NULL;
    if (enabled_option) {
        if (!enabled_value)
            return fail(e, 409, "arp_unavailable",
                        "A managed neighbor has a malformed r3g_enabled value.");
        if (!strcmp(enabled_value, "1")) enabled = true;
        else if (!strcmp(enabled_value, "0")) enabled = false;
        else
            return fail(e, 409, "arp_unavailable",
                        "A managed neighbor has a malformed r3g_enabled value.");
    }
    if (!strcmp(section->type, "r3g_arp")) {
        if (!enabled_option || enabled ||
            (native_mac_option && native_mac_option->type == UCI_TYPE_STRING))
            return fail(e, 409, "arp_unavailable",
                        "A disabled ARP record must be stored outside netifd neighbor sections without a native MAC.");
    } else if (!enabled) {
        return fail(e, 409, "arp_unavailable",
                    "A disabled ARP record still exists as an active netifd neighbor.");
    }
    name = option(ctx, section, "r3g_name", "");
    ip = option(ctx, section, "ipaddr", "");
    saved_mac = option(ctx, section, "r3g_mac", "");
    mac = !strcmp(section->type, "r3g_arp") ? saved_mac :
          option(ctx, section, "mac", "");
    if (!strcmp(section->type, "neighbor") && *saved_mac &&
        strcasecmp(saved_mac, mac))
        return fail(e, 409, "arp_unavailable",
                    "The stored ARP MAC does not match the active native neighbor MAC.");
    if (!strcmp(section->type, "r3g_arp") && !*saved_mac)
        return fail(e, 409, "arp_unavailable",
                    "A disabled ARP record is missing its saved MAC address.");
    interface = option(ctx, section, "interface", "");
    mode = option(ctx, section, "r3g_mode", "");
    binding = arp_interface_find(interfaces, interface_count, interface);
    if (!v_clean_string(name, 1, 64) || !strcmp(name, "") ||
        !binding || !host_ip_valid(ip, binding->ip, binding->mask) ||
        !v_mac(mac) || (strcmp(mode, "unique") && strcmp(mode, "normal")))
        return fail(e, 409, "arp_unavailable",
                    "A managed neighbor is outside the verified VLAN static-neighbor format.");
    entry->id = section->e.name;
    entry->name = name;
    entry->ip = ip;
    entry->mac = mac;
    entry->interface = interface;
    entry->mode = mode;
    entry->enabled = enabled;
    entry->section = section;
    return true;
}

static bool arp_external_key(struct uci_context *ctx, struct uci_section *section,
                             const char **interface, const char **ip, const char **mac,
                             bool *ipv4, struct api_error *e)
{
    struct uci_option *interface_option, *ip_option, *mac_option;
    *ipv4 = false;
    *interface = *ip = *mac = "";
    interface_option = uci_lookup_option(ctx, section, "interface");
    ip_option = uci_lookup_option(ctx, section, "ipaddr");
    mac_option = uci_lookup_option(ctx, section, "mac");
    if (!interface_option || !ip_option) {
        if ((interface_option && interface_option->type != UCI_TYPE_STRING) ||
            (ip_option && ip_option->type != UCI_TYPE_STRING))
            return fail(e, 409, "arp_unavailable",
                        "An external neighbor has a malformed key type and cannot be checked for conflict.");
        return true;
    }
    if (interface_option->type != UCI_TYPE_STRING || ip_option->type != UCI_TYPE_STRING)
        return fail(e, 409, "arp_unavailable",
                    "An external neighbor has a malformed key type and cannot be checked for conflict.");
    *interface = interface_option->v.string;
    *ip = ip_option->v.string;
    if (!*interface || !*ip || !v_clean_string(*interface, 1, 63) ||
        !v_clean_string(*ip, 1, 64)) return true;
    if (!v_ipv4(*ip)) return true; /* IPv6 neighbor/ND entries are outside this ARP API. */
    if (!mac_option || mac_option->type != UCI_TYPE_STRING ||
        !v_mac(mac_option->v.string))
        return fail(e, 409, "arp_unavailable",
                    "An external IPv4 neighbor has an invalid MAC and cannot be checked for conflict.");
    *mac = mac_option->v.string;
    *ipv4 = true;
    return true;
}

static bool arp_external_conflicts(struct uci_context *ctx, struct uci_package *network,
                                   const struct arp_entry_value *entries, size_t count,
                                   struct api_error *e)
{
    struct uci_element *el;
    uci_foreach_element(&network->sections, el) {
        struct uci_section *section = uci_to_section(el);
        const char *interface, *ip, *mac;
        bool ipv4, managed;
        if (strcmp(section->type, "neighbor")) continue;
        managed = !strcmp(option(ctx, section, "r3g_managed", ""), "1") &&
                  v_identifier(section->e.name);
        if (managed) continue;
        if (!arp_external_key(ctx, section, &interface, &ip, &mac, &ipv4, e)) return false;
        (void)mac;
        if (!ipv4) continue;
        for (size_t i = 0; i < count; i++)
            if (!strcmp(interface, entries[i].interface) &&
                !strcmp(ip, entries[i].ip))
                return fail(e, 409, "arp_conflict",
                            "An external neighbor already owns a requested interface and IPv4 address.");
    }
    return true;
}

static bool arp_entries_valid(const struct arp_entry_value *entries, size_t count,
                              struct api_error *e)
{
    const char *mode = count ? entries[0].mode : "normal";
    for (size_t i = 0; i < count; i++) {
        if (strcmp(entries[i].mode, "unique") && strcmp(entries[i].mode, "normal"))
            return invalid(e, "ARP entries must use unique or normal mode.");
        if (strcmp(entries[i].mode, mode))
            return invalid(e, "ARP entries must use one consistent binding mode.");
        for (size_t j = 0; j < i; j++) {
            if (!strcmp(entries[i].id, entries[j].id) ||
                !strcmp(entries[i].name, entries[j].name) ||
                (!strcmp(entries[i].interface, entries[j].interface) &&
                 !strcmp(entries[i].ip, entries[j].ip)))
                return invalid(e, "ARP entry IDs, names and interface/IP pairs must be unique.");
            if (!strcmp(mode, "unique") && !strcasecmp(entries[i].mac, entries[j].mac))
                return invalid(e, "Unique ARP mode requires one-to-one IP and MAC bindings.");
        }
    }
    return true;
}

static bool arp_collect_entries(struct uci_context *ctx, struct uci_package *network,
                                const struct arp_interface_value interfaces[MAX_ARP_INTERFACES],
                                size_t interface_count,
                                struct arp_entry_value entries[MAX_ARP_ENTRIES],
                                size_t *count, struct api_error *e)
{
    struct uci_element *el;
    *count = 0;
    uci_foreach_element(&network->sections, el) {
        struct uci_section *section = uci_to_section(el);
        if ((strcmp(section->type, "neighbor") && strcmp(section->type, "r3g_arp")) ||
            strcmp(option(ctx, section, "r3g_managed", ""), "1")) continue;
        if (!v_identifier(section->e.name))
            return fail(e, 409, "arp_unavailable",
                        "A managed ARP record has an invalid UCI identifier.");
        if (*count >= MAX_ARP_ENTRIES)
            return fail(e, 409, "too_many_arp_entries", "At most 64 managed ARP entries are supported.");
        if (!arp_managed_entry(ctx, section, interfaces, interface_count,
                               &entries[(*count)++], e))
            return false;
    }
    if (!arp_entries_valid(entries, *count, e) ||
        !arp_external_conflicts(ctx, network, entries, *count, e)) return false;
    return true;
}

static json_object *get_arp(struct uci_context *ctx, struct api_error *e)
{
    struct uci_package *network;
    struct arp_interface_value bindings[MAX_ARP_INTERFACES];
    struct arp_entry_value entries[MAX_ARP_ENTRIES];
    struct api_error local = {0};
    json_object *root = json_object_new_object();
    json_object *interface_list = json_object_new_array();
    json_object *configured = json_object_new_array();
    size_t count, interface_count;
    arp_capability_set(root, false, "The verified R3G v1 VLAN topology is unavailable.");
    json_object_object_add(root, "interfaces", interface_list);
    json_object_object_add(root, "entries", configured);
    network = load_optional_package(ctx, "network");
    if (!network || !arp_vlan_interfaces(ctx, network, bindings, &interface_count, &local)) {
        arp_capability_set(root, false, local.message[0] ? local.message :
                           "The verified R3G v1 VLAN topology is unavailable.");
        (void)e;
        return root;
    }
    for (size_t i = 0; i < interface_count; i++)
        json_object_array_add(interface_list, json_object_new_string(bindings[i].id));
    if (!arp_collect_entries(ctx, network, bindings, interface_count, entries, &count, &local)) {
        arp_capability_set(root, false, local.message[0] ? local.message :
                           "The managed or external neighbor configuration is unsafe.");
        (void)e;
        return root;
    }
    for (size_t i = 0; i < count; i++) {
        json_object *item = json_object_new_object();
        add_string(item, "id", entries[i].id);
        add_string(item, "name", entries[i].name);
        add_string(item, "ip", entries[i].ip);
        add_string(item, "mac", entries[i].mac);
        add_string(item, "interface", entries[i].interface);
        add_string(item, "mode", entries[i].mode);
        add_bool(item, "enabled", entries[i].enabled);
        json_object_array_add(configured, item);
    }
    arp_capability_set(root, true, "");
    (void)e;
    return root;
}

static bool arp_required_string(json_object *object, const char *key,
                                const char **value, struct api_error *e)
{
    json_object *item;
    if (!json_object_object_get_ex(object, key, &item))
        return invalid(e, "Every ARP entry must contain all required fields.");
    return string_value(item, value, e);
}

static struct uci_section *arp_new_section(struct uci_context *ctx,
                                           struct uci_package *network,
                                           const char *id, const char *type,
                                           struct api_error *e)
{
    struct uci_section *section;
    struct uci_ptr ptr;
    if (uci_add_section(ctx, network, type, &section) != UCI_OK) {
        fail(e, 500, "uci_set_failed", "Cannot create a managed ARP entry.");
        return NULL;
    }
    ptr = option_ptr(ctx, section, NULL, id);
    if (uci_rename(ctx, &ptr) != UCI_OK) {
        fail(e, 500, "uci_set_failed", "Cannot name a managed ARP entry.");
        return NULL;
    }
    return section;
}

static bool prepare_arp(struct uci_context *ctx, json_object *body,
                        struct changes *ch, struct api_error *e)
{
    static const char *const topkeys[] = { "entries", NULL };
    static const char *const entrykeys[] = {
        "id", "name", "ip", "ipaddr", "mac", "interface", "mode", "enabled", NULL
    };
    struct uci_package *network;
    struct arp_interface_value bindings[MAX_ARP_INTERFACES];
    json_object *array, *item, *value;
    struct arp_entry_value current[MAX_ARP_ENTRIES], entries[MAX_ARP_ENTRIES];
    size_t current_count, count, interface_count;
    if (!object_keys(body, topkeys, e) ||
        !json_object_object_get_ex(body, "entries", &array) || !array ||
        !json_object_is_type(array, json_type_array) ||
        (count = json_object_array_length(array)) > MAX_ARP_ENTRIES)
        return invalid(e, "Supply a complete list of at most 64 ARP entries.");
    if (!(network = load_package(ctx, "network", e)) ||
        !arp_vlan_interfaces(ctx, network, bindings, &interface_count, e) ||
        !arp_collect_entries(ctx, network, bindings, interface_count,
                             current, &current_count, e))
        return false;
    (void)current_count;
    for (size_t i = 0; i < count; i++) {
        const char *id, *name, *ip, *mac, *interface, *mode;
        const struct arp_interface_value *binding;
        bool enabled;
        struct uci_section *existing;
        item = json_object_array_get_idx(array, i);
        if (!object_keys(item, entrykeys, e) ||
            !arp_required_string(item, "id", &id, e) ||
            !arp_required_string(item, "name", &name, e))
            return false;
        if (json_object_object_get_ex(item, "ip", &value)) {
            if (json_object_object_get_ex(item, "ipaddr", &value))
                return invalid(e, "Use exactly one ARP IPv4 field: ip.");
            if (!string_value(json_object_object_get(item, "ip"), &ip, e)) return false;
        } else if (!arp_required_string(item, "ipaddr", &ip, e)) return false;
        if (!arp_required_string(item, "mac", &mac, e) ||
            !arp_required_string(item, "interface", &interface, e) ||
            !arp_required_string(item, "mode", &mode, e) ||
            !bool_field(item, "enabled", false, &enabled, e)) return false;
        binding = arp_interface_find(bindings, interface_count, interface);
        if (!v_identifier(id) || !v_clean_string(name, 1, 64) ||
            !binding || !host_ip_valid(ip, binding->ip, binding->mask) ||
            !v_mac(mac) ||
            (strcmp(mode, "unique") && strcmp(mode, "normal")))
            return invalid(e, "ARP entries must be VLAN IPv4 bindings with bounded IDs, names, MACs and modes.");
        if (!json_object_object_get_ex(item, "enabled", &value))
            return invalid(e, "Every ARP entry must contain an enabled boolean.");
        existing = uci_lookup_section(ctx, network, id);
        if (existing && ((strcmp(existing->type, "neighbor") &&
                          strcmp(existing->type, "r3g_arp")) ||
                          strcmp(option(ctx, existing, "r3g_managed", ""), "1") ||
                          !v_identifier(existing->e.name)))
            return fail(e, 409, "arp_conflict",
                        "An existing external UCI section uses a requested ARP entry ID.");
        entries[i].id = id;
        entries[i].name = name;
        entries[i].ip = ip;
        entries[i].mac = mac;
        entries[i].interface = interface;
        entries[i].mode = mode;
        entries[i].enabled = enabled;
        entries[i].section = existing;
    }
    if (!arp_entries_valid(entries, count, e) ||
        !arp_external_conflicts(ctx, network, entries, count, e)) return false;
    if (ch->count >= sizeof(ch->packages) / sizeof(ch->packages[0]))
        return fail(e, 500, "uci_set_failed", "Too many ARP configuration packages.");
    {
        struct uci_element *el, *tmp;
        uci_foreach_element_safe(&network->sections, tmp, el) {
            struct uci_section *section = uci_to_section(el);
            bool keep = false;
            if ((strcmp(section->type, "neighbor") && strcmp(section->type, "r3g_arp")) ||
                strcmp(option(ctx, section, "r3g_managed", ""), "1") ||
                !v_identifier(section->e.name)) continue;
            for (size_t i = 0; i < count; i++)
                if (!strcmp(entries[i].id, section->e.name)) keep = true;
            if (!keep && !delete_section(ctx, section, e)) return false;
        }
    }
    for (size_t i = 0; i < count; i++) {
        struct uci_section *section = entries[i].section;
        const char *wanted_type = entries[i].enabled ? "neighbor" : "r3g_arp";
        if (section && strcmp(section->type, wanted_type)) {
            if (!delete_section(ctx, section, e)) return false;
            section = NULL;
        }
        if (!section &&
            !(section = arp_new_section(ctx, network, entries[i].id, wanted_type, e)))
            return false;
        if (!set_option(ctx, section, "r3g_managed", "1", e) ||
            !set_option(ctx, section, "r3g_enabled", entries[i].enabled ? "1" : "0", e) ||
            !set_option(ctx, section, "r3g_name", entries[i].name, e) ||
            !set_option(ctx, section, "r3g_mode", entries[i].mode, e) ||
            !set_option(ctx, section, "interface", entries[i].interface, e) ||
            !set_option(ctx, section, "ipaddr", entries[i].ip, e) ||
            !set_option(ctx, section, "r3g_mac", entries[i].mac, e)) return false;
        if (entries[i].enabled) {
            if (!set_option(ctx, section, "mac", entries[i].mac, e)) return false;
        } else if (!delete_option(ctx, section, "mac", e)) return false;
    }
    ch->packages[ch->count++] = network;
    return true;
}

static bool save_marker(const struct snapshot *snap)
{
    json_object *o = json_object_new_object(), *files = json_object_new_object();
    bool lists = !strcmp(snap->kind, DNS_LISTS_KIND) || !strcmp(snap->kind, DNS_PAGE_KIND);
    size_t file_count = lists ? sizeof(snapshot_files) / sizeof(snapshot_files[0]) : 8;
    bool ok;
    if (!o || !files) {
        if (o) json_object_put(o);
        if (files) json_object_put(files);
        return false;
    }
    add_int(o, "version", lists ? 5 : 4);
    add_int(o, "created", snap->created);
    add_string(o, "kind", snap->kind);
    add_bool(o, "confirmed", snap->confirmed);
    ok = json_object_is_type(json_object_object_get(o, "version"), json_type_int) &&
         json_object_is_type(json_object_object_get(o, "created"), json_type_int) &&
         json_object_is_type(json_object_object_get(o, "kind"), json_type_string) &&
         json_object_is_type(json_object_object_get(o, "confirmed"), json_type_boolean);
    for (size_t i = 0; ok && i < file_count; i++) {
        add_bool(files, snapshot_files[i].name, snap->present[i]);
        ok = json_object_is_type(json_object_object_get(files, snapshot_files[i].name), json_type_boolean);
    }
    if (!ok || json_object_object_add(o, "files", files) != 0) {
        json_object_put(files);
        ok = false;
    } else ok = save_json(SNAP_MARKER, R3G_ROLLBACK, o);
    json_object_put(o);
    return ok;
}

static bool load_marker(struct snapshot *snap)
{
    json_object *o = load_json(SNAP_MARKER), *v, *files;
    const char *kind;
    int version;
    size_t file_count;
    bool ok = false;
    memset(snap, 0, sizeof(*snap));
    if (!o) return false;
    if (!json_object_object_get_ex(o, "version", &v) ||
        !json_object_is_type(v, json_type_int) ||
        ((version = json_object_get_int(v)) != 1 && version != 2 && version != 3 && version != 4 && version != 5) ||
        !json_object_object_get_ex(o, "kind", &v) || !json_object_is_type(v, json_type_string)) goto done;
    kind = json_object_get_string(v);
    if ((version == 5 && strcmp(kind, DNS_LISTS_KIND) && strcmp(kind, DNS_PAGE_KIND)) ||
        (version < 5 && (!strcmp(kind, DNS_LISTS_KIND) || !strcmp(kind, DNS_PAGE_KIND)))) goto done;
    if (version < 5 && ((version == 1 && strcmp(kind, "network") && strcmp(kind, "wifi")) ||
        (version == 2 && !strcmp(kind, "dns")) ||
        (version >= 2 && strcmp(kind, "network") && strcmp(kind, "wifi") &&
         strcmp(kind, "vlan") && strcmp(kind, "ipv6") && strcmp(kind, "routes") &&
         strcmp(kind, "dhcp") && strcmp(kind, "dns") &&
         strcmp(kind, "nat") && (version < 4 || strcmp(kind, "multiwan"))))) goto done;
    snprintf(snap->kind, sizeof(snap->kind), "%s", kind);
    if (!json_object_object_get_ex(o, "created", &v) || !json_object_is_type(v, json_type_int) ||
        (snap->created = json_object_get_int64(v)) < 0) goto done;
    /* Existing version-1 markers predate the durable confirmation field. */
    if (json_object_object_get_ex(o, "confirmed", &v)) {
        if (!json_object_is_type(v, json_type_boolean)) goto done;
        snap->confirmed = json_object_get_boolean(v);
    }
    file_count = version == 1 ? 3 : version == 2 ? 5 : version == 3 ? 7 : version == 4 ? 8 :
                 sizeof(snapshot_files) / sizeof(snapshot_files[0]);
    if (!json_object_object_get_ex(o, "files", &files) || !json_object_is_type(files, json_type_object) ||
        json_object_object_length(files) != (int)file_count) goto done;
    for (size_t i = 0; i < file_count; i++) {
        if (!json_object_object_get_ex(files, snapshot_files[i].name, &v) ||
            !json_object_is_type(v, json_type_boolean)) goto done;
        snap->present[i] = json_object_get_boolean(v);
        if (version == 5 && snap->present[i] && !snapshot_included(kind, i)) goto done;
        if (!snap->confirmed && snap->present[i] && !snapshot_regular_config(i, snapshot_files[i].saved)) goto done;
    }
    for (size_t i = file_count; i < sizeof(snapshot_files) / sizeof(snapshot_files[0]); i++)
        snap->present[i] = false;
    ok = true;
    for (size_t i = 0; i < file_count; i++)
        if (snapshot_required(snap->kind, i) && !snap->present[i]) ok = false;
    if (version == 1 && strcmp(snap->kind, "network") && strcmp(snap->kind, "wifi")) ok = false;
done:
    json_object_put(o);
    return ok;
}

static bool confirm_snapshot(const struct pending *p)
{
    struct snapshot snap;
    if (!load_marker(&snap) || strcmp(snap.kind, p->kind) || snap.created != p->created) return false;
    snap.confirmed = true;
    /* A terminal decision must survive loss of /tmp, BEFORE cleanup starts. */
    return save_marker(&snap);
}

static bool save_pending(const struct pending *p)
{
    json_object *o = json_object_new_object();
    bool ok;
    if (!o) return false;
    add_int(o, "version", 1);
    add_string(o, "token", p->token);
    add_string(o, "owner", p->owner);
    add_string(o, "kind", p->kind);
    add_string(o, "phase", p->phase);
    add_string(o, "lan_ip", p->lan_ip);
    add_string(o, "error", p->error);
    add_int(o, "created", p->created);
    add_int(o, "deadline", p->deadline);
    add_int(o, "activate_at", p->activate_at);
    add_bool(o, "activated", p->activated);
    add_bool(o, "recovery", p->recovery);
    add_int(o, "worker", p->worker);
    add_int(o, "request_pid", p->request_pid);
    add_int(o, "worker_started", p->worker_started);
    ok = save_json(APPLY_FILE, R3G_RUNTIME, o);
    json_object_put(o);
    return ok;
}

static bool metadata_integer(json_object *o, const char *key, long long *out)
{
    json_object *v;
    if (!json_object_object_get_ex(o, key, &v) || !json_object_is_type(v, json_type_int)) return false;
    *out = json_object_get_int64(v);
    return *out >= 0;
}

static bool metadata_string(json_object *o, const char *key, char *out, size_t cap)
{
    json_object *v;
    const char *s;
    size_t n;
    if (!json_object_object_get_ex(o, key, &v) || !json_object_is_type(v, json_type_string)) return false;
    s = json_object_get_string(v);
    n = (size_t)json_object_get_string_len(v);
    if (n != strlen(s) || n >= cap) return false;
    memcpy(out, s, n + 1);
    return true;
}

static bool load_pending(struct pending *p)
{
    static const char *const phases[] = {
        "preparing", "waiting", "activating", "active", "restore_wait",
        "restoring", "rollback_failed", "confirming", "cleaning", NULL
    };
    json_object *o = load_json(APPLY_FILE), *v;
    long long worker, request_pid;
    bool ok = false, known_phase = false;
    memset(p, 0, sizeof(*p));
    if (!o) return false;
    if (!json_object_object_get_ex(o, "version", &v) || !json_object_is_type(v, json_type_int) ||
        json_object_get_int(v) != 1 ||
        !metadata_string(o, "token", p->token, sizeof(p->token)) || !hex_id(p->token) ||
        !metadata_string(o, "owner", p->owner, sizeof(p->owner)) || !hex_id(p->owner) ||
        !metadata_string(o, "kind", p->kind, sizeof(p->kind)) ||
        (strcmp(p->kind, "network") && strcmp(p->kind, "wifi") &&
         strcmp(p->kind, "vlan") && strcmp(p->kind, "ipv6") &&
         strcmp(p->kind, "routes") && strcmp(p->kind, "dhcp") &&
         strcmp(p->kind, "dns") && strcmp(p->kind, "nat") && strcmp(p->kind, "multiwan") &&
         strcmp(p->kind, DNS_LISTS_KIND) && strcmp(p->kind, DNS_PAGE_KIND)) ||
        !metadata_string(o, "phase", p->phase, sizeof(p->phase)) ||
        !metadata_string(o, "lan_ip", p->lan_ip, sizeof(p->lan_ip)) ||
        !metadata_string(o, "error", p->error, sizeof(p->error)) ||
        !metadata_integer(o, "created", &p->created) ||
        !metadata_integer(o, "deadline", &p->deadline) ||
        !metadata_integer(o, "activate_at", &p->activate_at) ||
        !metadata_integer(o, "worker", &worker) || worker > INT_MAX ||
        !metadata_integer(o, "request_pid", &request_pid) || request_pid > INT_MAX ||
        !metadata_integer(o, "worker_started", &p->worker_started)) goto done;
    for (size_t i = 0; phases[i]; i++) if (!strcmp(phases[i], p->phase)) known_phase = true;
    if (!known_phase || p->deadline < p->created || p->created > monotime()) goto done;
    if (!json_object_object_get_ex(o, "activated", &v) || !json_object_is_type(v, json_type_boolean)) goto done;
    p->activated = json_object_get_boolean(v);
    if (!json_object_object_get_ex(o, "recovery", &v) || !json_object_is_type(v, json_type_boolean)) goto done;
    p->recovery = json_object_get_boolean(v);
    if (!p->recovery && !v_ipv4(p->lan_ip)) goto done;
    p->worker = (pid_t)worker;
    p->request_pid = (pid_t)request_pid;
    ok = true;
done:
    json_object_put(o);
    return ok;
}

static bool restore_snapshot(void)
{
    struct snapshot snap;
    /* Validate the WHOLE set before changing any of the live files. */
    if (!load_marker(&snap) || snap.confirmed) return false;
    if (!dns_fixed_snapshot_compatible(&snap)) return false;
    if (snapshot_included(snap.kind, 0)) {
        /* A legacy journal must not restore a swconfig or unverified WAN2
         * topology before network START=20. Retain the marker on failure. */
        struct uci_context *check = uci_alloc_context();
        struct uci_package *saved = NULL;
        bool safe = check && snap.present[0] &&
            uci_load(check, snapshot_files[0].saved, &saved) == UCI_OK &&
            r3g_dsa_default(check, saved, NULL);
        if (check) uci_free_context(check);
        if (!safe) return false;
    }
    for (size_t i = 0; i < sizeof(snapshot_files) / sizeof(snapshot_files[0]); i++) {
        if (!snapshot_included(snap.kind, i)) continue;
        /* Older v5 dns-page markers predate DHCP writes. A false flag means
         * that file was not part of that transaction, never delete real DHCP. */
        if (!strcmp(snap.kind, DNS_PAGE_KIND) && i == 3 && !snap.present[i]) continue;
        if (snap.present[i]) {
            if (!(!strcmp(snap.kind, DNS_LISTS_KIND) || !strcmp(snap.kind, DNS_PAGE_KIND)
                  ? dns_lists_snapshot_copy(i, snapshot_files[i].saved, snapshot_files[i].live)
                  : copy_private(snapshot_files[i].saved, snapshot_files[i].live))) return false;
        } else if (!unlink_known(snapshot_files[i].live)) return false;
    }
    if (!sync_directory("/etc/config")) return false;
    if (!strcmp(snap.kind, DNS_LISTS_KIND) || !strcmp(snap.kind, DNS_PAGE_KIND))
        return sync_directory("/etc/smartdns") &&
               (!path_exists("/etc/smartdns/conf.d") || sync_directory("/etc/smartdns/conf.d"));
    return !strcmp(snap.kind, "dns") && path_exists("/etc/smartdns/conf.d")
        ? sync_directory("/etc/smartdns/conf.d") : true;
}

/* The marker is retired durably before any backup is removed. Thus a power
 * failure can never leave a live marker pointing at a partially removed set.
 * Only the fixed snapshot filenames are ever unlinked. */
static bool finish_snapshot(void)
{
    if (!unlink_known(SNAP_MARKER) || !sync_directory(R3G_ROLLBACK)) return false;
    for (size_t i = 0; i < sizeof(snapshot_files) / sizeof(snapshot_files[0]); i++)
        if (!unlink_known(snapshot_files[i].saved)) return false;
    if (!sync_directory(R3G_ROLLBACK) || !unlink_known(APPLY_FILE)) return false;
    return sync_directory(R3G_RUNTIME);
}

/* The remote baseline has no private outlet barrier to release. Keep its real
 * durable journal cleanup, including every error, for the frozen DNS includes. */
static bool finish_snapshot_dns(const char *kind)
{
    (void)kind;
    return finish_snapshot();
}

static bool finish_restored(struct pending *p)
{
    p->activated = false;
    p->worker = 0;
    snprintf(p->phase, sizeof(p->phase), "%s", "cleaning");
    return save_pending(p) && finish_snapshot();
}

/* Regenerate ephemeral fw4 input from committed UCI. A failed render must not
 * leave a stale capture rule active on the next firewall load. */
static bool prepare_dns_interception_bounded(bool *reload, unsigned timeout)
{
    const char *const render[] = { DNS_INTERCEPT_SCRIPT, NULL };
    bool active = false, ok = true;
    struct uci_context *ctx = uci_alloc_context();
    if (ctx) {
        struct uci_package *p = load_optional_package(ctx, "dhcp");
        struct uci_section *main = p ? first_section(p, "dnsmasq") : NULL;
        active = main && option_bool(ctx, main, "r3g_dns_intercept", false);
        ok = main != NULL;
        uci_free_context(ctx);
    } else ok = false;
    *reload = active || path_exists(DNS_INTERCEPT_RULES);
    if (!*reload) return ok;
    if (active && access(DNS_INTERCEPT_SCRIPT, X_OK) == 0 &&
        run_command(render, NULL, 0, timeout) == 0) return true;
    /* Losing the fragment does not remove a redirect already loaded in nft.
     * Keep evidence across a failed reload until an explicit DNS save succeeds. */
    if (!write_atomic(DNS_RELOAD_DUE, "1\n", 2, 0600)) ok = false;
    if (unlink(DNS_INTERCEPT_RULES) != 0 && errno != ENOENT) ok = false;
    return ok && !active;
}

static bool prepare_dns_interception(bool *reload)
{
    return prepare_dns_interception_bounded(reload, 8);
}

static bool reload_multiwan(void);

static bool reload_pending(const char *kind)
{
    const char *const network[] = { "/etc/init.d/network", "reload", NULL };
    const char *const wifi[] = { "/sbin/wifi", "reload", NULL };
    const char *const dhcp[] = { "/etc/init.d/dnsmasq", "reload", NULL };
    const char *const firewall[] = { "/etc/init.d/firewall", "reload", NULL };
    const char *const odhcpd[] = { "/etc/init.d/odhcpd", "reload", NULL };
    const char *const http[] = { "/etc/init.d/uhttpd", "restart", NULL };
    const char *const smartdns[] = { "/etc/init.d/smartdns", "reload", NULL };
    const char *const ddns[] = { "/etc/init.d/ddns", "reload", NULL };
    const char *const ntp[] = { "/etc/init.d/sysntpd", "reload", NULL };
    const char *const system[] = { "/etc/init.d/system", "reload", NULL };
    bool ok, intercept_reload;
    /* Fixed DNS list/page reloads never invoke the retired outlet helper. */
    if (!strcmp(kind, DNS_LISTS_KIND))
        return dns_lists_init_unhooked() &&
               run_command(smartdns, NULL, 0, DNS_OUTLET_TIMEOUT) == 0;
    if (!strcmp(kind, DNS_PAGE_KIND) || (!strcmp(kind, "dns") && dns_fixed_architecture())) {
        bool rendered = prepare_dns_interception(&intercept_reload);
        bool reloaded = dns_lists_init_unhooked() && run_command(smartdns, NULL, 0, DNS_OUTLET_TIMEOUT) == 0;
        if (intercept_reload || path_exists(DNS_RELOAD_DUE)) {
            if (run_command(firewall, NULL, 0, RELOAD_TIMEOUT) != 0) reloaded = false;
            else if (rendered && reloaded && !unlink_known(DNS_RELOAD_DUE)) reloaded = false;
        }
        return rendered && reloaded;
    }
    if (!strcmp(kind, "multiwan")) return reload_multiwan();
    if (!strcmp(kind, "ddns"))
        return run_command(ddns, NULL, 0, RELOAD_TIMEOUT) == 0;
    if (!strcmp(kind, "system"))
        return run_command(system, NULL, 0, RELOAD_TIMEOUT) == 0;
    if (!strcmp(kind, "firewall") || !strcmp(kind, "nat")) {
        ok = prepare_dns_interception(&intercept_reload);
        return (run_command(firewall, NULL, 0, RELOAD_TIMEOUT) == 0) && ok;
    }
    if (!strcmp(kind, "dns")) {
        ok = true;
        if (access("/etc/init.d/smartdns", X_OK) == 0 &&
            run_command(smartdns, NULL, 0, RELOAD_TIMEOUT) != 0) ok = false;
        if (run_command(dhcp, NULL, 0, RELOAD_TIMEOUT) != 0) ok = false;
        if (!prepare_dns_interception(&intercept_reload)) ok = false;
        if (intercept_reload || path_exists(DNS_RELOAD_DUE)) {
            if (run_command(firewall, NULL, 0, RELOAD_TIMEOUT) != 0 || !unlink_known(DNS_RELOAD_DUE)) ok = false;
        }
        return ok;
    }
    if (!strcmp(kind, "ntp"))
        return run_command(ntp, NULL, 0, RELOAD_TIMEOUT) == 0;
    if (!strcmp(kind, "arp"))
        return run_command(network, NULL, 0, RELOAD_TIMEOUT) == 0;
    if (!strcmp(kind, "wifi"))
        return run_command(wifi, NULL, 0, RELOAD_TIMEOUT) == 0;
    ok = run_command(network, NULL, 0, RELOAD_TIMEOUT) == 0;
    /* libuci commits do not emit procd's config.change event. Reload the LAN
     * pool explicitly instead of relying on an incidental hotplug notification. */
    if ((!strcmp(kind, "network") || !strcmp(kind, "dhcp") ||
         !strcmp(kind, "ipv6") || !strcmp(kind, "vlan")) &&
        run_command(dhcp, NULL, 0, RELOAD_TIMEOUT) != 0) ok = false;
    if (!strcmp(kind, "ipv6") && run_command(odhcpd, NULL, 0, RELOAD_TIMEOUT) != 0) ok = false;
    if (!prepare_dns_interception(&intercept_reload)) ok = false;
    if ((intercept_reload || !strcmp(kind, "dhcp") || !strcmp(kind, "vlan") || !strcmp(kind, "ipv6")) &&
        run_command(firewall, NULL, 0, RELOAD_TIMEOUT) != 0) ok = false;
    /* Always attempt the LAN-only HTTPS listener restart, even after a network
     * reload error. Its failure is not silently accepted either. */
    if (run_command(http, NULL, 0, RELOAD_TIMEOUT) != 0) ok = false;
    return ok;
}

static bool sync_committed_config(const char *path, const char *expected, size_t length)
{
    struct stat st;
    char buffer[2048];
    size_t pos = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    bool ok = false;
    if (fd < 0) return false;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (uint64_t)st.st_size != length) goto done;
    while (pos < length) {
        size_t take = length - pos < sizeof(buffer) ? length - pos : sizeof(buffer);
        ssize_t n = read(fd, buffer, take);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0 || memcmp(buffer, expected + pos, (size_t)n)) goto done;
        pos += (size_t)n;
    }
    ok = fsync(fd) == 0;
done:
    if (close(fd) != 0) ok = false;
    return ok;
}

/* Only a Multi-WAN transaction stages mwan3 together with network. Clear
 * the second schedule in that same export (and rollback) on detach or
 * protocol change so a later PPPoE profile cannot inherit an old timer. */
static bool clear_detached_redial(struct uci_context *ctx, const struct changes *ch, struct api_error *e)
{
    struct uci_package *network = NULL;
    bool multiwan = false;
    for (size_t i = 0; i < ch->count; i++) {
        if (!strcmp(ch->packages[i]->e.name, "network")) network = ch->packages[i];
        if (!strcmp(ch->packages[i]->e.name, "mwan3")) multiwan = true;
    }
    if (!multiwan || !network) return true;
    struct uci_section *second = named_section(ctx, network, "wan2", "interface");
    if (!strcmp(option(ctx, second, "proto", ""), "pppoe")) return true;
    struct uci_section *wan = named_section(ctx, network, "wan", "interface");
    if (!wan) return fail(e, 409, "unsupported_network", "Missing WAN for PPPoE schedule cleanup.");
    return delete_option(ctx, wan, "r3g_wan2_redial", e) && delete_option(ctx, wan, "r3g_wan2_redial_time", e);
}

static bool commit_changes(struct uci_context *ctx, struct changes *ch, struct api_error *e)
{
    if (ch->dns_lists_only &&
        (!ch->count || ch->count > 2 ||
         (strcmp(ch->packages[0]->e.name, "smartdns") && strcmp(ch->packages[0]->e.name, "dhcp")) ||
         (ch->count == 2 && (!ch->dns_page_settings ||
          (strcmp(ch->packages[1]->e.name, "smartdns") && strcmp(ch->packages[1]->e.name, "dhcp")) ||
          !strcmp(ch->packages[0]->e.name, ch->packages[1]->e.name))) ||
         (ch->dns_rules_set && !ch->dns_page_settings) || !ch->dns_filter_apply ||
         ch->dns_outlet_guard || ch->dns_outlet_suspended))
        return fail(e, 500, "dns_lists_internal", "The bounded DNS lists transaction is inconsistent.");
    if (!clear_detached_redial(ctx, ch, e)) return false;
    if (ch->dns_rules_set && !safe_fixed_directory("/etc/smartdns/conf.d"))
        return fail(e, 409, "unsupported_dns_rules",
                    "The fixed SmartDNS rules directory is not safe for writes.");
    for (size_t i = 0; i < ch->count; i++) {
        const char *path = config_path(ch->packages[i]->e.name);
        char *expected = NULL;
        size_t length = 0;
        FILE *stream = path ? open_memstream(&expected, &length) : NULL;
        bool ok;
        if (!stream)
            return fail(e, 500, "uci_commit_failed", "Cannot prepare a bounded configuration export.");
        ok = uci_export(ctx, stream, ch->packages[i], false) == UCI_OK && !ferror(stream);
        if (fclose(stream) != 0) ok = false;
        /* libuci's file backend does not propagate every fflush/fsync failure.
         * Check the complete persisted export, then explicitly sync the file as
         * well as its directory before starting service application. */
        ok = ok && length <= MAX_CONFIG_SIZE &&
             uci_commit(ctx, &ch->packages[i], true) == UCI_OK &&
             sync_committed_config(path, expected, length) && sync_directory("/etc/config");
        if (expected) { memset(expected, 0, length); free(expected); }
        if (!ok)
            return fail(e, 500, "uci_commit_failed",
                        "Configuration could not be durably committed; files may already be partially committed and services were not reloaded.");
    }
    if (ch->dns_filter_apply) {
        const char *const filter[] = { DNS_FILTER_SCRIPT, "apply", NULL };
        if (run_command(filter, NULL, 0, 8) != 0)
            return fail(e, 500, "reload_failed_committed",
                        "DNS configuration was committed, but DNS filter rules could not be prepared; services were not reloaded.");
    }
    if (ch->dns_rules_set) {
        size_t length = strlen(ch->dns_rules);
        if (!safe_fixed_directory("/etc/smartdns/conf.d") ||
            length > MAX_DNS_RULE_TEXT ||
            !write_atomic(R3G_SMARTDNS_RULES, ch->dns_rules, length, 0600) ||
            !sync_committed_config(R3G_SMARTDNS_RULES, ch->dns_rules, length) ||
            !sync_directory("/etc/smartdns/conf.d"))
            return fail(e, 500, "uci_commit_failed",
                        "SmartDNS rules could not be durably committed; configuration may already be partially committed and services were not reloaded.");
    }
    return true;
}

static bool same_transaction(const struct pending *a, const struct pending *b)
{
    return secure_equal(a->token, b->token);
}

static bool pending_authorized(const struct pending *p, const struct session *s)
{
    long long now = monotime();
    if (!s || !hex_id(s->id) || p->recovery) return false;
    if (secure_equal(p->owner, s->id)) return true;
    /* A host-only cookie cannot cross a LAN IPv4 change. Every authenticated
     * principal is root, but only a fresh post-transaction login may take over.
     * Existing sessions (possibly on another machine) do not learn the token. */
    return s->created >= p->created && s->created <= now && now - s->created <= 180;
}

static json_object *pending_description(const struct pending *p, const struct session *s)
{
    json_object *o = json_object_new_object();
    long long seconds = p->deadline - monotime();
    add_bool(o, "pending", true);
    add_int(o, "seconds", seconds > 0 ? seconds : 0);
    if (!pending_authorized(p, s)) {
        add_bool(o, "foreign", true);
        return o;
    }
    add_string(o, "token", p->token);
    add_string(o, "lan_ip", p->lan_ip);
    add_bool(o, "activated", p->activated);
    add_string(o, "phase", p->phase);
    if (*p->error) add_string(o, "error", p->error);
    return o;
}

bool apply_is_pending(void)
{
    /* Callers may already hold global_lock (password/reboot). This is an
     * intentionally non-locking, fail-closed existence check. Writers use the
     * same check again while holding the lock, eliminating the TOCTOU window. */
    return path_exists(SNAP_MARKER) || path_exists(APPLY_FILE);
}

#include "wan2_switch.inc"
#include "wan_mac.inc"
#include "multiwan.inc"
#include "multiwan_apply.inc"

/* Use the same switch ownership and mwan3 policy checks as Multi-WAN.
 * A missing/foreign second uplink must not prevent primary WAN edits. */
static bool wan2_redial_available(struct uci_context *ctx, struct uci_package *network)
{
    struct mw_profile m;
    struct api_error ignored = {0};
    struct uci_package *pkg;
    struct uci_section *second = named_section(ctx, network, "wan2", "interface");
    if (strcmp(option(ctx, second, "proto", ""), "pppoe")) return false;
    pkg = load_optional_package(ctx, "mwan3");
    return pkg && mw_read(ctx, network, pkg, &m, &ignored) && m.enabled;
}

#include "dns_fixed_lists.inc"

json_object *config_get(const char *action, struct api_error *e)
{
    struct uci_context *ctx;
    json_object *o = NULL;
    int lock = global_lock();
    if (lock < 0) {
        fail(e, 503, "busy", "Configuration is busy; retry shortly.");
        return NULL;
    }
    ctx = uci_alloc_context();
    if (!ctx) fail(e, 500, "out_of_memory", "Cannot allocate configuration context.");
    else {
        if (action && !strcmp(action, "network")) o = get_network(ctx, e);
        else if (action && !strcmp(action, "multiwan")) o = get_multiwan(ctx, e);
        else if (action && !strcmp(action, "wifi")) o = get_wifi(ctx, e);
        else if (action && !strcmp(action, "dhcp")) o = get_dhcp(ctx, e);
        else if (action && !strcmp(action, "firewall")) o = get_firewall(ctx, e);
        else if (action && !strcmp(action, "mac.access")) o = get_mac_access(e);
        else if (action && !strcmp(action, "system")) o = get_system(ctx, e);
        else if (action && !strcmp(action, "vlan")) o = get_vlan(ctx, e);
        else if (action && !strcmp(action, "ipv6")) o = get_ipv6(ctx, e);
        else if (action && !strcmp(action, "routes")) o = get_routes(ctx, e);
        else if (action && !strcmp(action, "dns")) {
            /* List readback must not depend on the retired 6053/900 probes. */
            o = dns_page_get(ctx, e);
        }
        else if (action && !strcmp(action, "nat")) o = get_nat(ctx, e);
        else if (action && !strcmp(action, "nat.policies")) o = get_nat_policies(ctx, e);
        else if (action && !strcmp(action, "ip.groups")) o = get_ip_groups(e);
        else if (action && !strcmp(action, "ipv6.groups")) o = read_ipv6_groups(e);
        else if (action && !strcmp(action, "mac.groups")) o = read_mac_groups(e);
        else if (action && !strcmp(action, "time.groups")) o = read_time_groups(e);
        else if (action && !strcmp(action, "connection.limits")) o = get_connection_limits(e);
        else if (action && !strncmp(action, "vpn.", 4)) o = get_vpn(action, e);
        else if (action && !strcmp(action, "upnp")) o = get_upnp(ctx, e);
        else if (action && !strcmp(action, "upnp.status")) o = get_upnp_status(e);
        else if (action && !strcmp(action, "ddns")) o = get_ddns(ctx, e);
        else if (action && !strcmp(action, "ntp")) o = get_ntp(ctx, e);
        else if (action && !strcmp(action, "arp")) o = get_arp(ctx, e);
        else fail(e, 404, "unknown_config", "Unknown configuration category.");
        /* Attach the choice list to the same locked snapshot as its consumers. */
        if (o && (!strcmp(action, "nat.policies") || !strcmp(action, "upnp") || !strcmp(action, "dhcp"))) {
            struct api_error time_error = {0};
            json_object *document = read_time_groups(&time_error), *groups = jget(document, "groups");
            if (groups && json_object_array_length(groups)) {
                json_object *names = json_object_new_array();
                for (size_t i = 0; i < json_object_array_length(groups); i++)
                    json_object_array_add(names, json_object_get(jget(json_object_array_get_idx(groups, i), "name")));
                json_object_object_add(o, "time_group_names", names);
            }
            json_object_put(document);
        }
        uci_free_context(ctx);
    }
    global_unlock(lock);
    if (o && !strcmp(action, "dns")) dns_subscriptions_status(o);
    return o;
}

json_object *config_set(const char *action, json_object *body,
                        const struct session *s, struct api_error *e)
{
    struct uci_context *ctx = NULL;
    struct changes ch;
    json_object *out = NULL;
    bool prepared = false;
    int lock;
    memset(&ch, 0, sizeof(ch));
    if (!s || !hex_id(s->id)) {
        fail(e, 401, "auth_required", "An authenticated root session is required.");
        return NULL;
    }
    if (!action) {
        fail(e, 404, "unknown_config", "Unknown configuration category.");
        return NULL;
    }
    lock = global_lock();
    if (lock < 0) {
        fail(e, 503, "busy", "Configuration is busy; retry shortly.");
        return NULL;
    }
    if (maintenance_is_pending()) {
        fail(e, 409, "maintenance_pending", "A maintenance operation is pending; configuration cannot be changed.");
        goto done;
    }
    if (apply_is_pending() || path_exists(R3G_RUNTIME "/reboot")) {
        fail(e, 409, "apply_pending", "Confirm or revert the pending change before writing configuration.");
        goto done;
    }
    ctx = uci_alloc_context();
    if (!ctx) {
        fail(e, 500, "out_of_memory", "Cannot allocate configuration context.");
        goto done;
    }
    if (!strcmp(action, "dns")) {
        out = set_dns_lists(ctx, body, e);
        goto done;
    }
    if (!strcmp(action, "setdns") || !strcmp(action, "dns_accel")) {
        fail(e, 409, "dns_fixed_service_read_only", "DNS service architecture is system-managed.");
        goto done;
    }
    if (!strcmp(action, "multiwan")) {
        out = set_multiwan(ctx, body, e);
        goto done;
    }
    if (!strcmp(action, "nat.policies")) {
        out = set_nat_policies(ctx, body, e);
        goto done;
    }
    if (!strcmp(action, "mac.access")) {
        out = set_mac_access(body, e);
        goto done;
    }
    if (!strcmp(action, "ip.groups")) {
        out = set_ip_groups(ctx, body, e);
        goto done;
    }
    if (!strcmp(action, "ipv6.groups")) {
        out = set_ipv6_groups(body, e);
        goto done;
    }
    if (!strcmp(action, "mac.groups")) {
        out = set_mac_groups(body, e);
        goto done;
    }
    if (!strcmp(action, "time.groups")) {
        out = set_time_groups(ctx, body, e);
        goto done;
    }
    if (!strcmp(action, "connection.limits")) {
        out = set_connection_limits(body, e);
        goto done;
    }
    if (!strncmp(action, "vpn.", 4)) {
        out = set_vpn(action, body, e);
        goto done;
    }
    if (!strcmp(action, "upnp")) {
        out = set_upnp(ctx, body, e);
        goto done;
    }
    if (!strcmp(action, "upnp.delete") || !strcmp(action, "upnp.cleanup")) {
        out = change_upnp_mapping(action, body, e);
        goto done;
    }
    if (!strcmp(action, "network")) prepared = prepare_network(ctx, body, &ch, e);
    else if (!strcmp(action, "wifi")) prepared = prepare_wifi(ctx, body, &ch, e);
    else if (!strcmp(action, "dhcp")) prepared = prepare_dhcp(ctx, body, &ch, e);
    else if (!strcmp(action, "firewall")) prepared = prepare_firewall(ctx, body, &ch, e);
    else if (!strcmp(action, "system")) prepared = prepare_system(ctx, body, &ch, e);
    else if (!strcmp(action, "vlan")) prepared = prepare_vlan(ctx, body, &ch, e);
    else if (!strcmp(action, "ipv6")) prepared = prepare_ipv6(ctx, body, &ch, e);
    else if (!strcmp(action, "routes")) prepared = prepare_routes(ctx, body, &ch, e);
    else if (!strcmp(action, "dns")) prepared = prepare_dns(ctx, body, &ch, e);
    else if (!strcmp(action, "nat")) prepared = prepare_nat(ctx, body, &ch, e);
    else if (!strcmp(action, "ddns")) prepared = prepare_ddns(ctx, body, &ch, e);
    else if (!strcmp(action, "ntp")) prepared = prepare_ntp(ctx, body, &ch, e);
    else if (!strcmp(action, "arp")) prepared = prepare_arp(ctx, body, &ch, e);
    else fail(e, 404, "unknown_config", "Unknown configuration category.");
    if (!prepared) goto done;
    if (!commit_changes(ctx, &ch, e)) {
        if (!e || !e->status)
            fail(e, 500, "commit_failed_may_be_applied",
                 "Configuration commit failed; configuration may already be partially committed.");
        goto done;
    }
    if (!reload_pending(action)) {
        fail(e, 500, "reload_failed_committed",
             "Configuration was committed, but a required service reload failed; configuration may already be active.");
        goto done;
    }
    out = json_object_new_object();
    add_bool(out, "applied", true);
done:
    if (ctx) uci_free_context(ctx);
    global_unlock(lock);
    return out;
}

json_object *dns_refresh(json_object *body, struct api_error *e)
{
    static const char *const keys[] = { "list", "url", NULL };
    const struct dns_subscription_fields *fields;
    struct uci_context *ctx;
    struct uci_package *smartdns;
    struct uci_section *main;
    struct uci_option *active;
    const char *category, *url;
    bool enabled = false, found = false;
    int lock, rc;
    if (!object_keys(body, keys, e) ||
        !string_field(body, "list", "", &category, e) ||
        !string_field(body, "url", "", &url, e)) return NULL;
    fields = dns_subscription_category(category);
    if (!fields || !dns_filter_value(url, true)) {
        invalid(e, "Select a blacklist or whitelist source with a valid HTTPS subscription URL.");
        return NULL;
    }

    lock = global_lock();
    if (lock < 0) {
        fail(e, 503, "busy", "Configuration is busy; retry shortly.");
        return NULL;
    }
    if (maintenance_is_pending()) {
        fail(e, 409, "maintenance_pending", "A maintenance operation is pending; DNS subscriptions cannot be refreshed.");
        global_unlock(lock);
        return NULL;
    }
    if (apply_is_pending() || path_exists(R3G_RUNTIME "/reboot")) {
        fail(e, 409, "apply_pending", "Confirm or revert the pending change before refreshing DNS subscriptions.");
        global_unlock(lock);
        return NULL;
    }
    ctx = uci_alloc_context();
    if (!ctx) fail(e, 500, "out_of_memory", "Cannot allocate configuration context.");
    /* Absolute-path UCI loading reads the committed file without CLI deltas. */
    else if (!(smartdns = load_optional_package(ctx, "smartdns")))
        fail(e, 409, "dns_refresh_unavailable", "The committed SmartDNS configuration is unavailable.");
    else if ((main = smartdns_main_section(ctx, smartdns, e)) &&
             dns_option_bool(ctx, main, "enabled", false, &enabled, e) && enabled &&
             (active = uci_lookup_option(ctx, main, fields->active)) && active->type == UCI_TYPE_LIST) {
        struct uci_element *el;
        size_t count = 0;
        uci_foreach_element(&active->v.list, el) {
            if (++count > MAX_DNS_SUBSCRIPTIONS) { found = false; break; }
            if (!strcmp(el->name, url)) found = true;
        }
    }
    if (ctx) uci_free_context(ctx);
    global_unlock(lock);
    if (!found) {
        if (!e || !e->status)
            fail(e, 409, "dns_refresh_unavailable", "The subscription is not enabled in the committed SmartDNS list.");
        return NULL;
    }

    /* The helper checks enabled membership again before fetching, and verifies
     * the committed settings at publication. No CGI lock is held while it runs. */
    const char *const argv[] = { DNS_FILTER_SCRIPT, "refresh-one", fields->category, url, NULL };
    rc = run_command(argv, NULL, 0, R3G_DNS_REFRESH_TIMEOUT);
    if (rc != 0) {
        if (rc == 3) fail(e, 503, "busy", "A DNS refresh or configuration update is already in progress.");
        else if (rc == 4) fail(e, 409, "dns_refresh_unavailable", "The requested subscription is no longer available.");
        else if (rc == 5) fail(e, 502, "dns_refresh_upstream_failed", "The subscription download or list validation failed.");
        else fail(e, 500, "dns_refresh_failed", "The DNS subscription refresh did not return success.");
        return NULL;
    }
    json_object *out = json_object_new_object();
    add_bool(out, "updated", true);
    return out;
}

json_object *ntp_sync(json_object *body, struct api_error *e)
{
    struct uci_context *ctx = NULL;
    struct uci_package *system, *network;
    struct uci_section *section;
    const char *interface, *lan_ip, *lan_mask;
    char reason[256];
    char servers[MAX_NTP_SERVERS][254] = {{0}};
    const char *argv[14];
    size_t count, argc = 0;
    bool enabled, use_dhcp, enable_server;
    json_object *out = NULL;
    int lock;

    if (!body || !json_object_is_type(body, json_type_object) ||
        json_object_object_length(body)) {
        invalid(e, "The one-shot NTP synchronization request does not accept fields.");
        return NULL;
    }
    lock = global_lock();
    if (lock < 0) {
        fail(e, 503, "busy", "Configuration is busy; retry shortly.");
        return NULL;
    }
    if (maintenance_is_pending()) {
        fail(e, 409, "maintenance_pending", "A maintenance operation is pending; time cannot be synchronized.");
        goto done;
    }
    if (apply_is_pending() || path_exists(R3G_RUNTIME "/reboot")) {
        fail(e, 409, "apply_pending", "Confirm or revert the pending change before synchronizing time.");
        goto done;
    }
    if (!ntp_runtime_available(reason, sizeof(reason))) {
        fail(e, 409, "ntp_unavailable", reason);
        goto done;
    }
    ctx = uci_alloc_context();
    if (!ctx) {
        fail(e, 500, "out_of_memory", "Cannot allocate configuration context.");
        goto done;
    }
    if (!(system = load_package(ctx, "system", e)) ||
        !(section = named_section(ctx, system, "ntp", "timeserver")) ||
        !(network = load_package(ctx, "network", e)) ||
        !ntp_lan_ready(ctx, network, &lan_ip, &lan_mask, e)) goto done;
    (void)lan_ip;
    (void)lan_mask;
    if (uci_lookup_option(ctx, section, "interface") &&
        uci_lookup_option(ctx, section, "interface")->type != UCI_TYPE_STRING) {
        fail(e, 409, "ntp_unavailable", "The system.timeserver ntp interface option is malformed.");
        goto done;
    }
    if (!nat_bool_option(ctx, section, "enabled", true, &enabled) ||
        !nat_bool_option(ctx, section, "use_dhcp", true, &use_dhcp)) {
        fail(e, 409, "ntp_unavailable", "The system.timeserver ntp boolean options are malformed.");
        goto done;
    }
    (void)enabled;
    (void)use_dhcp;
    interface = option(ctx, section, "interface", "");
    if (*interface && !ntp_logical_interface_valid(ctx, network, interface, true, e))
        goto done;
    if (!nat_bool_option(ctx, section, "enable_server", false, &enable_server)) {
        fail(e, 409, "ntp_unavailable", "The system.timeserver ntp enable_server option is malformed.");
        goto done;
    }
    if (enable_server && strcmp(interface, "lan")) {
        fail(e, 409, "ntp_unavailable",
             "NTP server mode must be explicitly bound to the LAN management interface.");
        goto done;
    }
    if (!ntp_servers_copy(ctx, section, servers, &count, e)) goto done;
    if (!count) {
        fail(e, 409, "ntp_no_servers", "At least one saved NTP server is required for an immediate synchronization.");
        goto done;
    }
    argv[argc++] = "/usr/sbin/ntpd";
    argv[argc++] = "-n";
    argv[argc++] = "-q";
    for (size_t i = 0; i < count; i++) {
        argv[argc++] = "-p";
        argv[argc++] = servers[i];
    }
    argv[argc] = NULL;
    if (run_command(argv, NULL, 0, RELOAD_TIMEOUT) != 0) {
        fail(e, 500, "ntp_sync_failed",
             "The one-shot NTP command did not return success; synchronization was not reported.");
        goto done;
    }
    out = json_object_new_object();
    add_bool(out, "synced", true);
    add_int(out, "server_count", (int64_t)count);
done:
    if (ctx) uci_free_context(ctx);
    global_unlock(lock);
    memset(servers, 0, sizeof(servers));
    return out;
}

json_object *apply_status(const struct session *s, struct api_error *e)
{
    struct pending p;
    json_object *o;
    int lock = global_lock();
    if (lock < 0) {
        fail(e, 503, "busy", "Configuration is busy; retry shortly.");
        return NULL;
    }
    if (!apply_is_pending()) {
        o = json_object_new_object();
        add_bool(o, "pending", false);
    } else if (load_pending(&p)) o = pending_description(&p, s);
    else {
        o = json_object_new_object();
        add_bool(o, "pending", true);
        add_bool(o, "foreign", true);
        add_bool(o, "recovering", true);
        add_int(o, "seconds", 0);
    }
    global_unlock(lock);
    memset(&p, 0, sizeof(p));
    return o;
}

static bool request_pending(json_object *body, const struct session *s,
                              struct pending *p, struct api_error *e)
{
    static const char *const keys[] = { "token", NULL };
    const char *token;
    if (!object_keys(body, keys, e) || !string_field(body, "token", "", &token, e)) return false;
    if (!apply_is_pending()) return fail(e, 409, "no_pending_apply", "There is no pending configuration change.");
    if (!load_pending(p)) return fail(e, 409, "apply_recovering", "Durable recovery is pending; confirmation is unavailable.");
    if (!pending_authorized(p, s) || !hex_id(token) || !secure_equal(p->token, token))
        return fail(e, 403, "apply_forbidden", "This session or confirmation token does not own the pending change.");
    return true;
}

json_object *apply_confirm(json_object *body, const struct session *s, struct api_error *e)
{
    struct pending p;
    json_object *o = NULL;
    int lock = global_lock();
    if (lock < 0) {
        fail(e, 503, "busy", "Configuration is busy; retry shortly.");
        return NULL;
    }
    if (!request_pending(body, s, &p, e)) goto done;
    if (monotime() >= p.deadline) {
        fail(e, 409, "apply_expired", "The confirmation deadline expired; rollback is required.");
        goto done;
    }
    if (!p.activated || strcmp(p.phase, "active")) {
        fail(e, 409, "apply_not_active", "Wait for successful activation before confirming the configuration.");
        goto done;
    }
    if (!confirm_snapshot(&p)) {
        fail(e, 500, "confirm_persist_failed", "The confirmation could not be persisted; recovery metadata has been retained.");
        goto done;
    }
    /* The persistent terminal marker now forbids rollback even if /tmp is
     * lost or snapshot cleanup is interrupted by a reboot. */
    snprintf(p.phase, sizeof(p.phase), "%s", "confirming");
    p.worker = 0;
    if (!save_pending(&p) || !finish_snapshot()) {
        fail(e, 500, "confirm_cleanup_failed", "Confirmation cleanup failed; the watchdog will retry safely.");
        goto done;
    }
    o = json_object_new_object();
    add_bool(o, "pending", false);
    add_bool(o, "confirmed", true);
done:
    global_unlock(lock);
    memset(&p, 0, sizeof(p));
    return o;
}

json_object *apply_revert(json_object *body, const struct session *s, struct api_error *e)
{
    struct pending p;
    json_object *o = NULL;
    int lock = global_lock();
    if (lock < 0) {
        fail(e, 503, "busy", "Configuration is busy; retry shortly.");
        return NULL;
    }
    if (!request_pending(body, s, &p, e)) goto done;
    if (!strcmp(p.phase, "activating") || !strcmp(p.phase, "restoring") ||
        !strcmp(p.phase, "preparing") || !strcmp(p.phase, "confirming") || !strcmp(p.phase, "cleaning")) {
        fail(e, 409, "apply_busy", "Activation or recovery is in progress; retry shortly.");
        goto done;
    }
    /* Do not restart the web server from its own CGI worker. Respond first,
     * then let the independent procd watchdog restore and restart services. */
    snprintf(p.phase, sizeof(p.phase), "%s", "restore_wait");
    p.activate_at = monotime() + 2;
    p.request_pid = getpid();
    p.worker = 0;
    if (!save_pending(&p)) {
        fail(e, 500, "metadata_failed", "Could not schedule rollback; the timeout recovery marker remains intact.");
        goto done;
    }
    o = pending_description(&p, s);
    add_bool(o, "reverting", true);
done:
    global_unlock(lock);
    memset(&p, 0, sizeof(p));
    return o;
}

static bool process_alive(pid_t pid)
{
    return pid > 1 && (kill(pid, 0) == 0 || errno == EPERM);
}

/* Takes ownership of lock and always releases it. Disk state transitions are
 * serialized, while potentially slow init scripts NEVER hold global_lock. */
static int watchdog_restore(struct pending *p, int lock)
{
    struct pending current;
    bool ok;
    snprintf(p->phase, sizeof(p->phase), "%s", "restoring");
    p->worker = getpid();
    p->worker_started = monotime();
    if (!save_pending(p)) {
        global_unlock(lock);
        syslog(LOG_ERR, "r3g-ui: cannot record rollback state; recovery marker retained");
        return 1;
    }
    if (!restore_snapshot()) {
        p->worker = 0;
        p->activate_at = monotime() + 5;
        snprintf(p->phase, sizeof(p->phase), "%s", "rollback_failed");
        snprintf(p->error, sizeof(p->error), "%s", "restore_failed");
        save_pending(p);
        global_unlock(lock);
        syslog(LOG_ERR, "r3g-ui: rollback file restoration failed; marker retained");
        return 1;
    }
    global_unlock(lock);
    ok = reload_pending(p->kind);
    lock = global_lock();
    if (lock < 0) return 1; /* Busy state is recovered on a later tick. */
    if (!load_pending(&current) || !same_transaction(p, &current)) {
        global_unlock(lock);
        syslog(LOG_ERR, "r3g-ui: rollback metadata changed unexpectedly; marker retained");
        return 1;
    }
    if (!ok) {
        current.worker = 0;
        current.activate_at = monotime() + 5;
        snprintf(current.phase, sizeof(current.phase), "%s", "rollback_failed");
        snprintf(current.error, sizeof(current.error), "%s", "rollback_reload_failed");
        save_pending(&current);
        global_unlock(lock);
        syslog(LOG_ERR, "r3g-ui: rollback service reload failed; retrying with marker intact");
        return 1;
    }
    ok = finish_restored(&current);
    global_unlock(lock);
    syslog(ok ? LOG_NOTICE : LOG_ERR, "r3g-ui: configuration rollback %s", ok ? "completed" : "cleanup pending");
    return ok ? 0 : 1;
}

static int watchdog_activate(struct pending *p, int lock)
{
    struct pending current;
    bool ok;
    snprintf(p->phase, sizeof(p->phase), "%s", "activating");
    p->worker = getpid();
    p->worker_started = monotime();
    if (!save_pending(p)) {
        snprintf(p->error, sizeof(p->error), "%s", "activation_metadata_failed");
        return watchdog_restore(p, lock);
    }
    global_unlock(lock);
    ok = reload_pending(p->kind);
    lock = global_lock();
    if (lock < 0) return 1;
    if (!load_pending(&current) || !same_transaction(p, &current)) {
        global_unlock(lock);
        syslog(LOG_ERR, "r3g-ui: activation metadata changed unexpectedly; recovery retained");
        return 1;
    }
    if (ok && monotime() < current.deadline) {
        current.activated = true;
        current.worker = 0;
        snprintf(current.phase, sizeof(current.phase), "%s", "active");
        if (save_pending(&current)) {
            global_unlock(lock);
            return 0; /* Reload success is deliberately NOT confirmation. */
        }
        snprintf(current.error, sizeof(current.error), "%s", "activation_metadata_failed");
    } else snprintf(current.error, sizeof(current.error), "%s", ok ? "apply_expired" : "activation_reload_failed");
    syslog(LOG_ERR, "r3g-ui: activation failed or expired; restoring configuration");
    return watchdog_restore(&current, lock);
}

/* One watchdog tick; main.c owns the procd-backed, once-per-second loop. */
int apply_watchdog(void)
{
    struct pending p;
    struct snapshot snap;
    long long now = monotime();
    bool marker, heartbeat;
    int lock = global_lock();
    if (lock < 0) return 1;
    if (!watchdog_lease_acquire()) {
        global_unlock(lock);
        syslog(LOG_ERR, "r3g-ui: watchdog lease unavailable; refusing transaction work");
        return 1;
    }
    marker = path_exists(SNAP_MARKER);
    if (!marker && !path_exists(APPLY_FILE)) {
        heartbeat = watchdog_heartbeat_write();
        global_unlock(lock);
        if (heartbeat) return 0;
        syslog(LOG_ERR, "r3g-ui: watchdog heartbeat could not be published; refusing transaction work");
        return 1;
    }
    /* Pending, inconsistent or unconfirmed transactions never advertise a
     * ready heartbeat. Config writers therefore cannot pass while recovery is
     * active, even when the watchdog process itself remains alive. */
    if (marker) {
        if (!load_marker(&snap)) {
            global_unlock(lock);
            syslog(LOG_ERR, "r3g-ui: incomplete durable snapshot; refusing activation and retaining recovery files");
            return 1;
        }
        if (snap.confirmed) {
            bool ok = finish_snapshot();
            global_unlock(lock);
            return ok ? 0 : 1;
        }
    }
    if (!load_pending(&p)) {
        if (!marker || !load_marker(&snap)) {
            global_unlock(lock);
            syslog(LOG_ERR, "r3g-ui: invalid rollback metadata; manual recovery required, files retained");
            return 1;
        }
        /* A crash between the durable marker and runtime metadata, or loss of
         * /tmp metadata, always chooses restoration, never new activation. */
        memset(&p, 0, sizeof(p));
        if (!runtime_directory() || !random_hex(p.token, 32)) {
            global_unlock(lock);
            return 1;
        }
        memset(p.owner, '0', 64);
        p.owner[64] = 0;
        p.created = now;
        p.deadline = now;
        p.activate_at = now;
        p.recovery = true;
        snprintf(p.kind, sizeof(p.kind), "%s", snap.kind);
        snprintf(p.error, sizeof(p.error), "%s", "interrupted_transaction");
        return watchdog_restore(&p, lock);
    }
    if (marker && (strcmp(p.kind, snap.kind) || (!p.recovery && p.created != snap.created))) {
        /* Runtime metadata is never authority to activate a different durable
         * transaction. Rebuild recovery metadata from the validated marker. */
        /* R04-01: retain this remote caller's direct retirement; a cancelled
         * DNS outlet hold must not block recovery of a valid durable marker. */
        if (!unlink_known(APPLY_FILE) || !sync_directory(R3G_RUNTIME)) {
            global_unlock(lock);
            return 1;
        }
        global_unlock(lock);
        syslog(LOG_ERR, "r3g-ui: mismatched runtime transaction retired; durable restoration pending");
        return 1;
    }
    if ((!marker && !strcmp(p.phase, "confirming")) || !strcmp(p.phase, "cleaning")) {
        bool ok = finish_snapshot();
        global_unlock(lock);
        return ok ? 0 : 1;
    }
    if (!marker) {
        global_unlock(lock);
        syslog(LOG_ERR, "r3g-ui: pending transaction has no durable marker; refusing writes");
        return 1;
    }
    if (!strcmp(p.phase, "confirming")) {
        /* An older interrupted confirmation without a persistent decision is
         * not sufficient evidence to discard the only recovery snapshot. */
        return watchdog_restore(&p, lock);
    }
    if (!strcmp(p.phase, "activating") || !strcmp(p.phase, "restoring")) {
        /* A live, bounded worker owns the operation. A crashed or timed-out
         * worker is never retried as activation: restoration is the safe path. */
        if (process_alive(p.worker) && now >= p.worker_started && now - p.worker_started < WORKER_GRACE) {
            global_unlock(lock);
            return 0;
        }
        snprintf(p.error, sizeof(p.error), "%s", "interrupted_worker");
        return watchdog_restore(&p, lock);
    }
    if (!strcmp(p.phase, "rollback_failed")) {
        if (now >= p.activate_at) return watchdog_restore(&p, lock);
        global_unlock(lock);
        return 0;
    }
    if (!strcmp(p.phase, "preparing") || p.recovery)
        return watchdog_restore(&p, lock);
    if (!strcmp(p.phase, "restore_wait")) {
        if (now >= p.activate_at && (!process_alive(p.request_pid) || now >= p.deadline ||
                                     now - p.activate_at > 35)) return watchdog_restore(&p, lock);
        global_unlock(lock);
        return 0;
    }
    if (now >= p.deadline) {
        snprintf(p.error, sizeof(p.error), "%s", "confirmation_timeout");
        return watchdog_restore(&p, lock);
    }
    if (!strcmp(p.phase, "waiting") && now >= p.activate_at && !process_alive(p.request_pid))
        return watchdog_activate(&p, lock);
    global_unlock(lock);
    return 0;
}

int apply_boot_restore(void)
{
    bool marker, intercept_reload, ok = false;
    bool lists_snapshot = false;
    struct pending p;
    struct snapshot snap;
    int lock = global_lock();
    if (lock < 0) return 1;
    if (!runtime_directory() || !rollback_directory()) goto done;
    marker = path_exists(SNAP_MARKER);
    if (marker) {
        /* Called at START=18, BEFORE network's START=20. Runtime activation
         * state, deadlines and sessions are irrelevant after a power loss. */
        if (!load_marker(&snap)) goto done;
        lists_snapshot = !strcmp(snap.kind, DNS_LISTS_KIND) || !strcmp(snap.kind, DNS_PAGE_KIND);
        if (!snap.confirmed && !restore_snapshot()) goto done;
        ok = finish_snapshot();
    } else {
        /* A retired marker or an interrupted pre-marker snapshot needs only
         * narrowly scoped cleanup. Do not discard an unexplained runtime txn. */
        if (path_exists(APPLY_FILE)) {
            if (!load_pending(&p) || (strcmp(p.phase, "confirming") && strcmp(p.phase, "cleaning"))) goto done;
            lists_snapshot = !strcmp(p.kind, DNS_LISTS_KIND) || !strcmp(p.kind, DNS_PAGE_KIND);
        }
        ok = finish_snapshot();
    }
done:
    if (ok && !lists_snapshot && !prepare_dns_interception(&intercept_reload))
        syslog(LOG_ERR, "r3g-ui: LAN DNS interception could not be prepared at boot");
    global_unlock(lock);
    if (!ok) syslog(LOG_ERR, "r3g-ui: boot recovery failed; rollback files and marker retained");
    return ok ? 0 : 1;
}

#include "schedule_tick.inc"
