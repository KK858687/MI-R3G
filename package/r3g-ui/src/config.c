/* SPDX-License-Identifier: GPL-2.0-only */
#include "r3g.h"
#include <uci.h>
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
#define MAX_DDNS_SERVICES 8
#define MAX_DNS_RULES 32
#define MAX_DNS_RULE_TEXT 12288U
#define MAX_RADIOS 8
#define MAX_WIFI_IFACES 64
#define RELOAD_TIMEOUT 4
#define WORKER_GRACE 40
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
    { "smartdns-rules", R3G_SMARTDNS_RULES, R3G_ROLLBACK "/smartdns-rules" }
};

struct snapshot {
    bool present[7];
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
    char generated_duid[64];
    bool dns_rules_set;
    char dns_rules[MAX_DNS_RULE_TEXT];
};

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
        "network", "wireless", "uhttpd", "dhcp", "firewall", "system", "smartdns", "ddns", NULL
    };
    static const char *const paths[] = {
        "/etc/config/network", "/etc/config/wireless", "/etc/config/uhttpd",
        "/etc/config/dhcp", "/etc/config/firewall", "/etc/config/system",
        R3G_SMARTDNS_CONFIG, DDNS_CONFIG_PATH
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

static int blacklist_append(json_object *array, const char *mac, bool disabled)
{
    for (size_t i = 0; i < json_object_array_length(array); i++)
        if (!strcasecmp(jstr(json_object_array_get_idx(array, i), "mac"), mac))
            return json_object_get_boolean(json_object_object_get(json_object_array_get_idx(array, i),
                                                                  "disabled")) == disabled ? 1 : -1;
    if (json_object_array_length(array) >= MAX_LEASES) return 0;
    json_object *item = json_object_new_object();
    if (!item) return 0;
    add_string(item, "mac", mac);
    add_bool(item, "disabled", disabled);
    json_object_array_add(array, item);
    return 1;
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

static bool ipv6_relay_master_present(struct uci_context *ctx, struct uci_package *dhcp)
{
    struct uci_element *el;
    uci_foreach_element(&dhcp->sections, el) {
        struct uci_section *section = uci_to_section(el);
        if (!strcmp(section->type, "dhcp") &&
            !strcmp(option(ctx, section, "r3g_ipv6_relay", ""), "1") &&
            !strcmp(option(ctx, section, "interface", ""), "wan6") &&
            option_bool(ctx, section, "master", false)) return true;
    }
    return false;
}

static json_object *get_ipv6(struct uci_context *ctx, struct api_error *e)
{
    struct uci_package *network = load_package(ctx, "network", e);
    struct uci_package *dhcp;
    struct uci_section *wan, *wan6, *lan, *dhcp_lan;
    json_object *root, *w, *l, *dns;
    const char *static_ip6;
    if (!network || !(dhcp = load_package(ctx, "dhcp", e))) return NULL;
    wan = named_section(ctx, network, "wan", "interface");
    wan6 = named_section(ctx, network, "wan6", "interface");
    lan = named_section(ctx, network, "lan", "interface");
    dhcp_lan = named_section(ctx, dhcp, "lan", "dhcp");
    if (!wan || !wan6 || !lan || !dhcp_lan) {
        fail(e, 409, "unsupported_ipv6", "Existing wan6, lan and dhcp.lan sections are required.");
        return NULL;
    }
    root = json_object_new_object(); w = json_object_new_object(); l = json_object_new_object();
    add_bool(w, "enabled", !option_bool(ctx, wan6, "disabled", false) &&
             strcmp(option(ctx, wan, "ipv6", "auto"), "0"));
    add_string(w, "interface", option(ctx, wan6, "network", "wan6"));
    add_string(w, "mode", !strcmp(option(ctx, wan6, "r3g_ipv6_saved_mode", ""),
                                  "static") ||
        !strcmp(option(ctx, wan6, "proto", "dhcpv6"), "static") ? "static" :
        (*option(ctx, wan6, "r3g_ipv6_saved_mode", "") &&
         !strcmp(option(ctx, wan6, "r3g_ipv6_saved_mode", ""), "relay")) ||
        ipv6_relay_master_present(ctx, dhcp) ||
        !strcmp(option(ctx, dhcp_lan, "dhcpv6", ""), "relay") ? "relay" : "dhcpv6");
    add_string(w, "prefix", !strcmp(option(ctx, wan6, "reqprefix", "auto"), "no")
        ? "auto" : option(ctx, wan6, "reqprefix", "auto"));
    add_string(w, "duid", *option(ctx, wan6, "clientid", "") ? "random" : "default");
    static_ip6 = option(ctx, wan6, "ip6addr", "");
    {
        const char *slash = strchr(static_ip6, '/');
        if (slash) {
            char address[INET6_ADDRSTRLEN], bits[4];
            size_t length = (size_t)(slash - static_ip6);
            if (length < sizeof(address)) {
                memcpy(address, static_ip6, length); address[length] = 0;
                add_string(w, "ipaddr", address);
            } else add_string(w, "ipaddr", "");
            snprintf(bits, sizeof(bits), "%s", slash + 1);
            add_string(w, "prefixlen", bits);
        } else {
            add_string(w, "ipaddr", static_ip6);
            add_string(w, "prefixlen", "");
        }
    }
    add_string(w, "gateway", option(ctx, wan6, "ip6gw", ""));
    dns = json_object_new_array(); option_array(ctx, wan6, "dns", dns);
    json_object_object_add(w, "dns", dns);
    {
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
    json_object_object_add(root, "wan", w);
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
        const char *family;
        json_object *route;
        if (strcmp(s->type, "route") && strcmp(s->type, "route6")) continue;
        if (strcmp(option(ctx, s, "r3g_managed", ""), "1")) continue;
        if (++count > MAX_ROUTES) {
            json_object_put(root);
            json_object_put(configured);
            fail(e, 409, "too_many_routes", "At most 32 managed static routes are supported.");
            return NULL;
        }
        family = !strcmp(s->type, "route6") ? "ipv6" : "ipv4";
        route = json_object_new_object();
        add_string(route, "id", s->e.name);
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
    add_string(w, "username", option(ctx, wan, "username", ""));
    add_bool(w, "password_set", *option(ctx, wan, "password", "") != 0);
    add_string(w, "ipaddr", option(ctx, wan, "ipaddr", ""));
    add_string(w, "netmask", option(ctx, wan, "netmask", ""));
    add_string(w, "gateway", option(ctx, wan, "gateway", ""));
    add_bool(w, "peerdns", option_bool(ctx, wan, "peerdns", true));
    if (device_name(ctx, p, wan, wan_device, sizeof(wan_device), 0))
        add_string(w, "macaddr", device_mac(ctx, p, wan_device));
    else add_string(w, "macaddr", "");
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

static bool dhcp_host_dns_get(struct uci_context *ctx, struct uci_package *dhcp,
                              struct uci_section *host, json_object *dns,
                              struct api_error *e)
{
    const char *tag_id = option(ctx, host, "r3g_dns_tag", "");
    struct uci_section *tag;
    struct uci_option *options;
    struct uci_element *entry;
    bool found = false;
    if (!*tag_id) return true;
    tag = named_section(ctx, dhcp, tag_id, "tag");
    if (!tag || strcmp(option(ctx, tag, "r3g_lease_dns", ""), "1") ||
        strcmp(option(ctx, tag, "r3g_host", ""), host->e.name))
        return fail(e, 409, "unsupported_dhcp_host_dns",
                    "A static lease DNS override has a missing or unrelated dnsmasq tag.");
    options = uci_lookup_option(ctx, tag, "dhcp_option");
    if (!options) return fail(e, 409, "unsupported_dhcp_host_dns",
                              "A static lease DNS override is missing its DHCP option.");
    if (options->type == UCI_TYPE_STRING) {
        const char *raw = options->v.string;
        if (strncmp(raw, "6,", 2))
            return fail(e, 409, "unsupported_dhcp_host_dns", "A static lease DNS tag contains an unsupported DHCP option.");
        raw += 2;
        while (*raw) {
            const char *end = strchr(raw, ',');
            size_t length = end ? (size_t)(end - raw) : strlen(raw);
            char address[INET6_ADDRSTRLEN];
            if (!length || length >= sizeof(address) || json_object_array_length(dns) >= 3)
                return fail(e, 409, "unsupported_dhcp_host_dns", "A static lease DNS override is malformed.");
            memcpy(address, raw, length); address[length] = 0;
            if (!ipv4_unicast(address))
                return fail(e, 409, "unsupported_dhcp_host_dns", "A static lease DNS override contains an invalid address.");
            for (size_t i = 0; i < json_object_array_length(dns); i++)
                if (!strcasecmp(json_object_get_string(json_object_array_get_idx(dns, i)), address))
                    return fail(e, 409, "unsupported_dhcp_host_dns", "A static lease DNS override contains duplicate addresses.");
            json_object_array_add(dns, json_object_new_string(address));
            if (!end) break;
            raw = end + 1;
        }
        found = true;
    } else {
        uci_foreach_element(&options->v.list, entry) {
            const char *raw = entry->name;
            if (strncmp(raw, "6,", 2)) continue;
            if (found) return fail(e, 409, "unsupported_dhcp_host_dns",
                                   "A static lease DNS tag contains multiple DNS overrides.");
            raw += 2;
            while (*raw) {
                const char *end = strchr(raw, ',');
                size_t length = end ? (size_t)(end - raw) : strlen(raw);
                char address[INET6_ADDRSTRLEN];
                if (!length || length >= sizeof(address) || json_object_array_length(dns) >= 3)
                    return fail(e, 409, "unsupported_dhcp_host_dns", "A static lease DNS override is malformed.");
                memcpy(address, raw, length); address[length] = 0;
                if (!ipv4_unicast(address))
                    return fail(e, 409, "unsupported_dhcp_host_dns", "A static lease DNS override contains an invalid address.");
                for (size_t i = 0; i < json_object_array_length(dns); i++)
                    if (!strcasecmp(json_object_get_string(json_object_array_get_idx(dns, i)), address))
                        return fail(e, 409, "unsupported_dhcp_host_dns", "A static lease DNS override contains duplicate addresses.");
                json_object_array_add(dns, json_object_new_string(address));
                if (!end) break;
                raw = end + 1;
            }
            found = true;
        }
    }
    return found || fail(e, 409, "unsupported_dhcp_host_dns",
                         "A static lease DNS tag has no DHCP option 6 value.");
}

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
    struct uci_package *p = load_package(ctx, "network", e);
    json_object *root, *ports;
    struct uci_section *lan1_vlan, *lan2_vlan;
    struct uci_section *lan_iface;
    bool ambiguous, lan1_ambiguous, lan2_ambiguous;
    if (!p) return NULL;
    if (!vlan_layout_unique(ctx, p, e)) return NULL;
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
        snprintf(id, sizeof(id), "%s", i == 0 ? "lan" : i == 1 ? "r3g_lan2" : "wan");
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
        add_bool(port, "enabled", sw != NULL && display_iface &&
                 !option_bool(ctx, display_iface, "disabled", false));
        add_int(port, "vid", option_integer(ctx, sw, "vlan", (int64_t)fallback_vid));
        add_string(port, "ipaddr", option(ctx, display_iface, "ipaddr", ""));
        add_string(port, "netmask", option(ctx, display_iface, "netmask", ""));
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
    json_object *root, *radios;
    size_t nr = 0, ni = 0;
    if (!p) return NULL;
    root = json_object_new_object();
    radios = json_object_new_array();
    json_object_object_add(root, "radios", radios);
    uci_foreach_element(&p->sections, el) {
        struct uci_section *radio = uci_to_section(el);
        json_object *r, *interfaces;
        if (strcmp(radio->type, "wifi-device") || !v_identifier(radio->e.name)) continue;
        if (++nr > MAX_RADIOS) goto too_many;
        r = json_object_new_object();
        interfaces = json_object_new_array();
        add_string(r, "id", radio->e.name);
        add_string(r, "band", radio_band(ctx, radio));
        add_string(r, "channel", option(ctx, radio, "channel", "auto"));
        add_string(r, "htmode", option(ctx, radio, "htmode", ""));
        add_string(r, "country", option(ctx, radio, "country", "00"));
        add_bool(r, "disabled", option_bool(ctx, radio, "disabled", false));
        json_object_object_add(r, "interfaces", interfaces);
        json_object_array_add(radios, r);
        uci_foreach_element(&p->sections, ie) {
            struct uci_section *iface = uci_to_section(ie);
            json_object *i;
            if (!lan_ap(ctx, iface, radio->e.name)) continue;
            if (++ni > MAX_WIFI_IFACES) goto too_many;
            i = json_object_new_object();
            add_string(i, "id", iface->e.name);
            add_string(i, "ssid", option(ctx, iface, "ssid", ""));
            add_string(i, "encryption", option(ctx, iface, "encryption", "none"));
            add_bool(i, "key_set", *option(ctx, iface, "key", "") != 0);
            add_bool(i, "disabled", option_bool(ctx, iface, "disabled", false));
            json_object_array_add(interfaces, i);
        }
    }
    return root;
too_many:
    json_object_put(root);
    fail(e, 409, "unsupported_wifi", "Too many wireless devices or interfaces.");
    return NULL;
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
        server = json_object_new_object();
        add_string(server, "id", pool->e.name);
        add_string(server, "interface", binding);
        add_string(server, "ipaddr", option(ctx, iface, "ipaddr", ""));
        add_string(server, "netmask", option(ctx, iface, "netmask", ""));
        add_string(server, "gateway", option(ctx, pool, "r3g_gateway", option(ctx, iface, "ipaddr", "")));
        dns = json_object_new_array();
        option_array(ctx, pool, "r3g_dns", dns);
        json_object_object_add(server, "dns", dns);
        add_int(server, "start", option_integer(ctx, pool, "start", 100));
        add_int(server, "limit", option_integer(ctx, pool, "limit", 150));
        add_string(server, "leasetime", option(ctx, pool, "leasetime", "12h"));
        add_bool(server, "disabled", option_bool(ctx, pool, "ignore", false));
        json_object_array_add(servers, server);
    }
    uci_foreach_element(&firewall->sections, el) {
        struct uci_section *rule = uci_to_section(el);
        struct uci_option *mac;
        const char *kind;
        bool disabled;
        if (strcmp(rule->type, "rule") || strcmp(option(ctx, rule, "r3g_managed", ""), "1")) continue;
        kind = option(ctx, rule, "r3g_kind", "");
        if (strcmp(kind, "dhcp4-blacklist") && strcmp(kind, "dhcp6-blacklist")) continue;
        mac = uci_lookup_option(ctx, rule, "src_mac");
        if (!mac) continue;
        disabled = !option_bool(ctx, rule, "enabled", true);
        if (mac->type == UCI_TYPE_STRING) {
            int appended;
            if (!v_mac(mac->v.string)) continue;
            appended = blacklist_append(!strcmp(kind, "dhcp4-blacklist") ? v4 : v6,
                                        mac->v.string, disabled);
            if (appended <= 0) {
                json_object_put(root);
                fail(e, 409, appended ? "blacklist_state_conflict" : "too_many_blacklist_entries",
                     appended ? "A DHCP blacklist MAC has conflicting enable states across firewall zones." :
                     "At most 64 distinct MAC addresses per DHCP family can be managed.");
                return NULL;
            }
        } else {
            struct uci_element *entry;
            uci_foreach_element(&mac->v.list, entry) {
                int appended;
                if (!v_mac(entry->name)) continue;
                appended = blacklist_append(!strcmp(kind, "dhcp4-blacklist") ? v4 : v6,
                                            entry->name, disabled);
                if (appended <= 0) {
                    json_object_put(root);
                    fail(e, 409, appended ? "blacklist_state_conflict" : "too_many_blacklist_entries",
                         appended ? "A DHCP blacklist MAC has conflicting enable states across firewall zones." :
                         "At most 64 distinct MAC addresses per DHCP family can be managed.");
                    return NULL;
                }
            }
        }
    }
    uci_foreach_element(&p->sections, el) {
        struct uci_section *host = uci_to_section(el);
        json_object *h, *host_dns;
        if (!host_visible(ctx, host, ip, mask)) continue;
        if (++n > MAX_LEASES) {
            json_object_put(root);
            fail(e, 409, "too_many_leases", "At most 64 LAN reservations can be managed.");
            return NULL;
        }
        h = json_object_new_object();
        host_dns = json_object_new_array();
        add_string(h, "id", host->e.name);
        add_string(h, "name", option(ctx, host, "name", ""));
        add_string(h, "mac", option(ctx, host, "mac", ""));
        add_string(h, "ip", option(ctx, host, "ip", ""));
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

static bool smartdns_installed(void)
{
    /* The pinned 47.1 init translates this UCI contract. An unrelated binary
     * or init script must never turn an unsupported mode into a false success. */
    static const char *const contract[] = {
        "config_get_bool enabled \"$section\" \"enabled\"",
        "config_get port \"$section\" \"port\"",
        "config_get serve_expired \"$section\" \"serve_expired\"",
        "config_get cache_size \"$section\" \"cache_size\"",
        "config_get force_aaaa_soa \"$section\" \"force_aaaa_soa\"",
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
    return true;
}

static bool dns_https_endpoint(const char *value);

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
                                  char *second, size_t second_cap, struct api_error *e)
{
    struct uci_option *o = uci_lookup_option(ctx, dnsmasq, "server");
    struct uci_element *el;
    const char *values[2] = { NULL, NULL };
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
                if (dns_endpoint_value(item, target, cap))
                    values[count++] = target;
                else goto unsupported;
            } else goto unsupported;
        }
    } else {
        uci_foreach_element(&o->v.list, el) {
            char *target = count ? second : first;
            size_t cap = count ? second_cap : first_cap;
            if (count >= 2 || strlen(el->name) >= INET6_ADDRSTRLEN + 16 ||
                !dns_endpoint_value(el->name, target, cap)) goto unsupported;
            values[count++] = target;
        }
    }
done:
    *primary = values[0] ? values[0] : "";
    *secondary = values[1] ? values[1] : "";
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

static bool dns_rules_get(json_object *array, bool proxy, struct api_error *e)
{
    char text[MAX_DNS_RULE_TEXT];
    const char *prefix = "domain-rules /";
    size_t prefix_len = strlen(prefix), used, count = 0;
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
        if (end == pos || text[pos] == '#' ||
            (end - pos == 16 && !memcmp(text + pos, "serve-expired no", 16)) ||
            (end - pos == 17 && !memcmp(text + pos, "serve-expired yes", 17))) goto next;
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
    return true;
bad:
    return fail(e, 409, "unsupported_dns_rules", "Unrecognized managed SmartDNS rules cannot be replaced by this page.");
}

static json_object *get_dns(struct uci_context *ctx, struct api_error *e)
{
    struct uci_package *dhcp = load_package(ctx, "dhcp", e);
    struct uci_package *smartdns = NULL;
    struct uci_section *dnsmasq, *main = NULL;
    struct uci_element *el;
    json_object *root, *rules;
    const char *primary = "", *secondary = "";
    char first[INET6_ADDRSTRLEN + 16] = "", second[INET6_ADDRSTRLEN + 16] = "";
    bool smart_enabled = false, proxy = false, https = false, rules_proxy = false;
    size_t servers = 0;
    if (!dhcp) return NULL;
    dnsmasq = dnsmasq_main_section(dhcp, e);
    if (!dnsmasq) return NULL;
    if (regular_config(R3G_SMARTDNS_CONFIG) && smartdns_installed()) {
        smartdns = load_optional_package(ctx, "smartdns");
        if (!smartdns) {
            fail(e, 409, "dns_acceleration_unavailable",
                 "The SmartDNS configuration exists but cannot be loaded safely.");
            return NULL;
        }
        main = smartdns_main_section(ctx, smartdns, e);
        if (!main) return NULL;
        smart_enabled = option_bool(ctx, main, "enabled", false);
        uci_foreach_element(&smartdns->sections, el) {
            struct uci_section *server = uci_to_section(el);
            if (!strcmp(server->type, "server") &&
                !strcmp(option(ctx, server, "r3g_managed", ""), "1") &&
                option_bool(ctx, server, "use_proxy", false)) rules_proxy = true;
        }
    }
    if (!smart_enabled &&
        !dnsmasq_server_values(ctx, dnsmasq, &primary, &secondary, first, sizeof(first),
                               second, sizeof(second), e)) return NULL;
    if (smart_enabled) {
        primary = secondary = "";
        uci_foreach_element(&smartdns->sections, el) {
            struct uci_section *server = uci_to_section(el);
            const char *ip;
            const char *type;
            if (strcmp(server->type, "server") ||
                option_bool(ctx, server, "enabled", true) == false) continue;
            ip = option(ctx, server, "ip", "");
            if (!*ip || servers >= 2) continue;
            type = option(ctx, server, "type", "udp");
            if ((!strcmp(type, "https") && !dns_https_endpoint(ip)) ||
                (strcmp(type, "https") && !dns_unicast(ip))) {
                fail(e, 409, "unsupported_dns", "An active SmartDNS upstream is not a supported unicast endpoint.");
                return NULL;
            }
            if (servers && https != !strcmp(type, "https")) {
                fail(e, 409, "dns_acceleration_unavailable", "Mixed SmartDNS upstream transports are not supported by this page.");
                return NULL;
            }
            https = !strcmp(type, "https");
            if (!servers++) primary = ip;
            else secondary = ip;
            if (option_bool(ctx, server, "use_proxy", false)) proxy = true;
        }
    }
    root = json_object_new_object();
    add_bool(root, "enabled", smart_enabled ||
             option_bool(ctx, dnsmasq, "r3g_dns_enabled",
                         *primary || *secondary || option_bool(ctx, dnsmasq, "filter_aaaa", false)));
    add_string(root, "primary", primary);
    add_string(root, "secondary", secondary);
    add_bool(root, "block_aaaa", option_bool(ctx, dnsmasq, "filter_aaaa", false) ||
             (smart_enabled && option_bool(ctx, main, "force_aaaa_soa", false)));
    add_string(root, "mode", !smart_enabled ? "udp" :
               https ? "doh" : proxy ? "proxy" : "multi");
    add_bool(root, "force_proxy", proxy);
    add_bool(root, "serve_expired", smart_enabled &&
             option_bool(ctx, main, "serve_expired", false));
    add_int(root, "upstream_port", smart_enabled ?
            option_integer(ctx, main, "port", 6053) : 6053);
    add_int(root, "cache_size", smart_enabled ?
            option_integer(ctx, main, "cache_size",
                          option_integer(ctx, dnsmasq, "cachesize", 150)) :
            option_integer(ctx, dnsmasq, "cachesize", 150));
    rules = json_object_new_array();
    if (!dns_rules_get(rules, rules_proxy, e)) {
        json_object_put(root); json_object_put(rules); return NULL;
    }
    json_object_object_add(root, "rules", rules);
    return root;
}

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

static json_object *get_firewall(struct uci_context *ctx, struct api_error *e)
{
    const char *const argv[] = { "/etc/init.d/firewall", "enabled", NULL };
    struct uci_package *p = load_package(ctx, "firewall", e);
    struct uci_section *defaults;
    struct uci_element *el;
    json_object *root, *zones;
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
    return root;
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
                                  struct api_error *e)
{
    json_object *status = ubus_call("network.interface.wan", "status"), *addresses, *up;
    bool valid = false, overlap = false;
    uint32_t lan = ipv4_number(lan_ip), mask = ipv4_number(lan_mask);
    if (!status || !json_object_is_type(status, json_type_object) ||
        !json_object_object_get_ex(status, "up", &up) ||
        !json_object_is_type(up, json_type_boolean) || !json_object_get_boolean(up) ||
        !json_object_object_get_ex(status, "ipv4-address", &addresses) ||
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
        if (id && !strcmp(id, "lan1") && jbool(port, "enabled", false)) {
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
        if (!nat_runtime_wan_safe(*lan_ip, *lan_mask, e)) return false;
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

static bool nat_managed_dmz(struct uci_context *ctx, struct uci_section *section)
{
    return section && !strcmp(section->type, "redirect") &&
           !strcmp(option(ctx, section, "r3g_managed", ""), "1") &&
           !strcmp(option(ctx, section, "r3g_kind", ""), "dmz");
}

static bool nat_add_rule_json(struct uci_context *ctx, struct uci_section *section,
                              const char *lan_ip, const char *lan_mask,
                              json_object *rules, struct api_error *e)
{
    const char *name, *src_zone, *src_port, *dest_zone, *dest_ip, *dest_port;
    const char *family, *target;
    char protocol[8];
    bool enabled, reflection;
    json_object *rule = json_object_new_object();
    if (!v_identifier(section->e.name) ||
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
                         const char *lan_ip, const char *lan_mask,
                         struct nat_dmz_state *state, struct api_error *e)
{
    const char *src, *src_port, *dest, *dest_ip, *dest_port, *family, *target;
    char protocol[8];
    bool enabled, reflection;
    if (!nat_string_option(ctx, section, "src", &src) ||
        !nat_string_option(ctx, section, "src_dport", &src_port) ||
        !nat_string_option(ctx, section, "dest", &dest) ||
        !nat_string_option(ctx, section, "dest_ip", &dest_ip) ||
        !nat_string_option(ctx, section, "dest_port", &dest_port) ||
        !nat_protocol_option(ctx, section, protocol) ||
        !nat_bool_option(ctx, section, "enabled", true, &enabled) ||
        !nat_bool_option(ctx, section, "reflection", false, &reflection)) return fail(
            e, 409, "unsupported_nat", "A managed DMZ redirect contains an invalid option.");
    (void)reflection;
    if (!nat_optional_string(ctx, section, "family", "", &family) ||
        !nat_optional_string(ctx, section, "target", "DNAT", &target) ||
        strcmp(src, "wan") || strcmp(dest, "lan") || strcmp(target, "DNAT") ||
        (*family && strcmp(family, "ipv4")) || !nat_all_ports(src_port) ||
        !nat_all_ports(dest_port) || !host_ip_valid(dest_ip, lan_ip, lan_mask))
        return fail(e, 409, "unsupported_nat", "A managed DMZ redirect is outside the supported WAN-to-LAN IPv4 scope.");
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
    const char *lan_ip, *lan_mask;
    struct uci_element *element;
    struct nat_dmz_state dmz = {0};
    json_object *root, *rules, *dmz_json, *upnp;
    size_t count = 0;
    if (!firewall || !nat_validate_base(ctx, firewall, &lan_ip, &lan_mask, e)) return NULL;
    root = json_object_new_object();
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
            if (!nat_add_rule_json(ctx, section, lan_ip, lan_mask, rules, e)) {
                json_object_put(root);
                json_object_put(rules);
                return NULL;
            }
        } else if (nat_managed_dmz(ctx, section) &&
                   !nat_read_dmz(ctx, section, lan_ip, lan_mask, &dmz, e)) {
            json_object_put(root);
            json_object_put(rules);
            return NULL;
        }
    }
    if (dmz.present && (!dmz.tcp || !dmz.udp)) {
        json_object_put(root);
        json_object_put(rules);
        fail(e, 409, "unsupported_nat", "Managed DMZ requires both TCP and UDP redirects.");
        return NULL;
    }
    dmz_json = json_object_new_object();
    add_bool(dmz_json, "enabled", dmz.present && dmz.enabled);
    add_string(dmz_json, "host", dmz.present ? dmz.host : "");
    upnp = json_object_new_object();
    add_bool(upnp, "supported", false);
    add_bool(upnp, "installed", false);
    add_string(upnp, "status", "unsupported");
    add_string(upnp, "reason", "miniupnpd-nftables is not included in this build.");
    json_object_object_add(root, "rules", rules);
    json_object_object_add(root, "dmz", dmz_json);
    json_object_object_add(root, "upnp", upnp);
    return root;
}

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
      "Custom HTTPS updates require the pinned ddns-scripts core, curl and CA bundle.", true }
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
                                 const char *value)
{
    static const char *const allowed[] = { "wan", "wan6", NULL };
    struct uci_section *iface;
    char device[64];
    bool known = false;
    if (!*value) return false;
    for (size_t i = 0; allowed[i]; i++)
        if (!strcmp(value, allowed[i])) known = true;
    if (!known) return false;
    iface = named_section(ctx, network, value, "interface");
    return iface && strcmp(value, "loopback") &&
           !option_bool(ctx, iface, "disabled", false) &&
           device_name(ctx, network, iface, device, sizeof(device), 0);
}

static bool ddns_add_interfaces(struct uci_context *ctx, struct uci_package *network,
                                json_object *array)
{
    static const char *const allowed[] = { "wan", "wan6", NULL };
    struct uci_element *el;
    uci_foreach_element(&network->sections, el) {
        struct uci_section *iface = uci_to_section(el);
        char device[64];
        if (strcmp(iface->type, "interface") || !v_identifier(iface->e.name) ||
            !strcmp(iface->e.name, "loopback") ||
            option_bool(ctx, iface, "disabled", false) ||
            !device_name(ctx, network, iface, device, sizeof(device), 0)) continue;
        bool known = false;
        for (size_t i = 0; allowed[i]; i++)
            if (!strcmp(iface->e.name, allowed[i])) known = true;
        if (!known) continue;
        json_object_array_add(array, json_object_new_string(iface->e.name));
    }
    return true;
}

static bool ddns_service_string(struct uci_context *ctx, struct uci_section *section,
                                const char *key, const char *fallback,
                                const char **value, size_t max, struct api_error *e)
{
    const char *raw = option(ctx, section, key, fallback);
    if (strlen(raw) > max || (strlen(raw) && !v_clean_string(raw, 1, max)))
        return invalid(e, "A DDNS configuration string exceeds its bounded format.");
    *value = raw;
    return true;
}

static bool ddns_domain_host(const char *domain, bool zone_format,
                              char host[254])
{
    const char *at;
    char record[254];
    size_t length;
    if (!domain || strlen(domain) > 253) return false;
    if (!zone_format) {
        if (!strchr(domain, '.') || !dns_rule_domain(domain)) return false;
        snprintf(host, 254, "%s", domain);
        return true;
    }
    at = strchr(domain, '@');
    if (!at || strchr(at + 1, '@') || !strchr(at + 1, '.') ||
        !dns_rule_domain(at + 1)) return false;
    length = (size_t)(at - domain);
    if (length >= sizeof(record)) return false;
    memcpy(record, domain, length); record[length] = 0;
    if (length && !dns_rule_domain(record)) return false;
    if (length + (length ? 1U : 0U) + strlen(at + 1) > 253) return false;
    snprintf(host, 254, "%s%s%s", record, length ? "." : "", at + 1);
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
    const char *name, *lookup_host;
    char host[254];
    int provider;
    json_object *item;
    if (!v_identifier(section->e.name) ||
        !ddns_service_string(ctx, section, "service_name", "", &service, 64, e) ||
        !ddns_service_string(ctx, section, "domain", "", &domain, 253, e) ||
        !ddns_service_string(ctx, section, "interface", "", &interface, 63, e) ||
        !ddns_service_string(ctx, section, "ip_network", interface, &network_name, 63, e) ||
        !ddns_service_string(ctx, section, "ip_source", "network", &ip_source, 16, e) ||
        !ddns_service_string(ctx, section, "lookup_host", "", &lookup_host, 253, e) ||
        !ddns_service_string(ctx, section, "r3g_name", section->e.name, &name, 64, e))
        return false;
    provider = ddns_provider_index(option(ctx, section, "r3g_provider", ""));
    if (provider < 0) provider = ddns_provider_for_service(service);
    if (provider < 0 || strcmp(service, ddns_provider_caps[provider].service) ||
        !ddns_domain_host(domain, !strcmp(ddns_provider_caps[provider].id, "cloudflare") ||
                                  !strcmp(ddns_provider_caps[provider].id, "dnspod"), host) ||
        !ddns_interface_valid(ctx, network, interface) ||
        strcmp(interface, network_name) ||
        (*lookup_host && !dns_rule_domain(lookup_host)) ||
        strcmp(ip_source, "network"))
        return fail(e, 409, "ddns_invalid_service",
                    "A DDNS service contains an invalid provider, domain, interface or address source.");
    item = json_object_new_object();
    if (!item) return fail(e, 500, "out_of_memory", "Cannot build DDNS status.");
    add_string(item, "id", section->e.name);
    add_string(item, "name", name);
    add_string(item, "provider", ddns_provider_caps[provider].id);
    add_string(item, "domain", domain);
    add_string(item, "ip_source", ip_source);
    add_string(item, "interface", interface);
    add_string(item, "ip_network", network_name);
    add_bool(item, "use_ipv6", option_bool(ctx, section, "use_ipv6", false));
    add_bool(item, "enabled", option_bool(ctx, section, "enabled", false));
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
        "use_syslog", NULL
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
        const char *update_url = "";
        bool enabled, use_ipv6, clear_user, clear_password, clear_token, clear_url;
        bool user_present, password_present, token_present, url_present;
        char user[257], secret[257], url[256], host[254];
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
            !ddns_interface_valid(ctx, network, interface) || strcmp(binding, interface) ||
            (use_ipv6 ? strcmp(binding, "wan6") : strcmp(binding, "wan")) ||
            !ddns_domain_host(domain, !strcmp(provider_id, "cloudflare") ||
                                      !strcmp(provider_id, "dnspod"), host) ||
            (*lookup && (!strchr(lookup, '.') || !dns_rule_domain(lookup))))
            return invalid(e, "DDNS requires a valid domain and the matching configured WAN/WAN6 network source.");
        if (!*lookup) lookup = host;
        if (*id) {
            section = named_section(ctx, package, id, "service");
            if (!v_identifier(id) || !section ||
                strcmp(option(ctx, section, "r3g_managed", ""), "1"))
                return invalid(e, "Only an existing R3G-managed DDNS service may supply an identifier.");
        }
        for (size_t j = 0; j < i; j++) {
            json_object *prior = json_object_array_get_idx(services, j);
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
        url_present = json_object_object_get_ex(item, "update_url", &value);
        if (url_present && !string_value(value, &update_url, e)) return false;
        if (!ddns_credential_valid(username) || !ddns_credential_valid(password) ||
            !ddns_credential_valid(token) || strlen(update_url) > 255 ||
            (password_present && token_present) ||
            (token_present && strcmp(provider_id, "cloudflare")) ||
            (clear_user && user_present && *username) ||
            ((clear_password || clear_token) && (*password || *token)) ||
            (clear_url && *update_url))
            return invalid(e, "DDNS credentials contain unsupported characters, conflicting aliases or set/clear flags.");
        snprintf(user, sizeof(user), "%s", clear_user ? "" :
                 user_present && *username ? username : option(ctx, section, "username", ""));
        snprintf(secret, sizeof(secret), "%s", clear_password || clear_token ? "" :
                 token_present && *token ? token :
                 password_present && *password ? password : option(ctx, section, "password", ""));
        if (token_present && *token) snprintf(user, sizeof(user), "%s", "Bearer");
        snprintf(url, sizeof(url), "%s", clear_url ? "" :
                 url_present && *update_url ? update_url : option(ctx, section, "update_url", ""));
        if (!ddns_credential_valid(user) || !ddns_credential_valid(secret) ||
            (enabled && strcmp(provider_id, "custom") && (!*user || !*secret)))
            return invalid(e, "Enabled provider DDNS requires safe stored credentials; omitted or empty credentials are preserved.");
        if (!strcmp(provider_id, "custom")) {
            if ((*url && !ddns_https_update_url(url)) || (enabled && !*url))
                return invalid(e, "Custom DDNS requires an HTTPS URL using only [DOMAIN], [USERNAME], [PASSWORD], [IP], [PARAMENC] and [PARAMOPT] substitutions.");
        } else if (url_present && *update_url) {
            return invalid(e, "Only custom DDNS accepts an update URL.");
        }
        if (!section && !(section = ddns_new_service(ctx, package, e))) return false;
        seen[i] = section;
        if (!set_option(ctx, section, "r3g_managed", "1", e) ||
            !set_option(ctx, section, "r3g_name", name, e) ||
            !set_option(ctx, section, "r3g_provider", provider_id, e) ||
            !set_option(ctx, section, "domain", domain, e) ||
            !set_option(ctx, section, "lookup_host", lookup, e) ||
            !set_option(ctx, section, "interface", interface, e) ||
            !set_option(ctx, section, "ip_source", "network", e) ||
            !set_option(ctx, section, "ip_network", binding, e) ||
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
        if (!strcmp(provider_id, "custom")) {
            if (!delete_option(ctx, section, "service_name", e) ||
                (*url ? !set_option(ctx, section, "update_url", url, e) :
                        !delete_option(ctx, section, "update_url", e))) return false;
        } else if (!set_option(ctx, section, "service_name", ddns_provider_caps[provider].service, e) ||
                   !delete_option(ctx, section, "update_url", e)) return false;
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

static bool check_lan_pool(struct uci_context *ctx, const char *ip, const char *mask,
                            const char *old_ip, const char *old_mask, struct api_error *e)
{
    struct uci_package *p = load_package(ctx, "dhcp", e);
    struct uci_section *lan;
    struct uci_element *el;
    if (!p) return false;
    lan = named_section(ctx, p, "lan", "dhcp");
    if (!lan || strcmp(option(ctx, lan, "interface", ""), "lan"))
        return fail(e, 409, "unsupported_dhcp", "An existing LAN DHCP section is required.");
    if (!pool_valid(ip, mask, option_integer(ctx, lan, "start", 100),
                    option_integer(ctx, lan, "limit", 150)))
        return invalid(e, "The LAN address would invalidate the DHCP pool or place the router in it.");
    uci_foreach_element(&p->sections, el) {
        struct uci_section *host = uci_to_section(el);
        /* Select reservations from either side of the move, then validate
         * every selected address against the candidate subnet.  Looking only
         * through the old subnet can hide a managed/new-subnet lease. */
        if ((host_visible(ctx, host, old_ip, old_mask) ||
             host_visible(ctx, host, ip, mask)) &&
            !host_ip_valid(option(ctx, host, "ip", ""), ip, mask))
            return invalid(e, "Update LAN reservations before moving their subnet or assigning a reserved router address.");
    }
    return true;
}

static bool prepare_network(struct uci_context *ctx, json_object *body,
                               struct changes *ch, struct api_error *e)
{
    static const char *const topkeys[] = { "wan", "lan", NULL };
    static const char *const wankeys[] = {
        "proto", "username", "password", "password_clear", "ipaddr", "netmask",
        "gateway", "dns", "peerdns", "macaddr", NULL
    };
    static const char *const lankeys[] = { "ipaddr", "netmask", "macaddr", NULL };
    struct uci_package *p;
    struct uci_section *wan, *lan;
    json_object *w = NULL, *l = NULL, *dns = NULL;
    const char *proto, *username, *password = "", *ip, *mask, *gateway;
    const char *lan_ip, *lan_mask;
    const char *wan_mac = "", *lan_mac = "";
    bool clear = false, peerdns, pppoe, is_static, lan_changed;
    if (!object_keys(body, topkeys, e) || !json_object_object_length(body))
        return invalid(e, "No network fields were supplied.");
    if (!(p = load_package(ctx, "network", e))) return false;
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
        if (!v_clean_string(username, 0, 128) || !v_clean_string(password, 0, 128))
            return invalid(e, "PPP credentials must be at most 128 bytes without control characters.");
        if (clear && *password)
            return invalid(e, "Do not set and clear the PPP password in the same request.");
        if (json_object_object_get_ex(w, "dns", &dns)) {
            if (!dns || !json_object_is_type(dns, json_type_array) ||
                json_object_array_length(dns) > 3)
                return invalid(e, "At most three DNS addresses are allowed.");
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
    lan_changed = strcmp(lan_ip, option(ctx, lan, "ipaddr", "")) ||
                  strcmp(lan_mask, option(ctx, lan, "netmask", ""));
    if (lan_changed && !check_lan_pool(ctx, lan_ip, lan_mask,
                                     option(ctx, lan, "ipaddr", ""),
                                     option(ctx, lan, "netmask", ""), e)) return false;
    snprintf(ch->lan_ip, sizeof(ch->lan_ip), "%s", lan_ip);
    if (w) {
        if (!set_option(ctx, wan, "proto", proto, e) ||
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

static bool json_dns_valid(json_object *array, struct api_error *e)
{
    if (!array || !json_object_is_type(array, json_type_array) ||
        json_object_array_length(array) > 3) return invalid(e, "At most three IPv4 or IPv6 DNS addresses are allowed.");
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
    if (!json_dns_valid(array, e)) return false;
    for (size_t i = 0; i < json_object_array_length(array); i++)
        if (!ipv6_unicast(json_object_get_string(json_object_array_get_idx(array, i))))
            return invalid(e, "IPv6 DNS entries must be usable unicast IPv6 addresses.");
    return true;
}

static bool json_ipv4_dns_valid(json_object *array, struct api_error *e)
{
    if (!json_dns_valid(array, e)) return false;
    for (size_t i = 0; i < json_object_array_length(array); i++)
        if (!ipv4_unicast(json_object_get_string(json_object_array_get_idx(array, i))))
            return invalid(e, "DHCPv4 DNS entries must be usable unicast IPv4 addresses.");
    return true;
}

static bool ipv6_relay_master(struct uci_context *ctx, struct uci_package *dhcp,
                              bool enabled, struct api_error *e)
{
    struct uci_element *el, *tmp;
    struct uci_section *master = NULL;
    if (enabled) {
        uci_foreach_element(&dhcp->sections, el) {
            struct uci_section *section = uci_to_section(el);
            if (!strcmp(section->type, "dhcp") &&
                !strcmp(option(ctx, section, "interface", ""), "wan6") &&
                option_bool(ctx, section, "master", false) &&
                strcmp(option(ctx, section, "r3g_ipv6_relay", ""), "1"))
                return fail(e, 409, "unsupported_ipv6_relay",
                            "An external DHCPv6 relay master already owns wan6.");
        }
    }
    uci_foreach_element(&dhcp->sections, el) {
        struct uci_section *section = uci_to_section(el);
        if (!strcmp(option(ctx, section, "r3g_ipv6_relay", ""), "1")) {
            if (strcmp(section->type, "dhcp") || master)
                return fail(e, 409, "unsupported_ipv6_relay",
                            "The managed DHCPv6 relay master configuration is ambiguous.");
            master = section;
        }
    }
    if (!enabled) {
        if (master && !delete_section(ctx, master, e)) return false;
        return true;
    }
    if (!master) {
        if (named_section(ctx, dhcp, "wan6", "dhcp") ||
            uci_lookup_section(ctx, dhcp, "wan6"))
            return fail(e, 409, "unsupported_ipv6_relay",
                        "A pre-existing dhcp.wan6 section is not owned by R3G Lite and will not be overwritten.");
        if (uci_add_section(ctx, dhcp, "dhcp", &master) != UCI_OK)
            return fail(e, 500, "uci_set_failed", "Cannot create the DHCPv6 relay master section.");
    }
    if (!set_option(ctx, master, "r3g_ipv6_relay", "1", e) ||
        !set_option(ctx, master, "interface", "wan6", e) ||
        !set_option(ctx, master, "master", "1", e) ||
        !set_option(ctx, master, "ra", "relay", e) ||
        !set_option(ctx, master, "dhcpv6", "relay", e) ||
        !set_option(ctx, master, "ndp", "relay", e)) return false;
    uci_foreach_element_safe(&dhcp->sections, tmp, el) {
        struct uci_section *section = uci_to_section(el);
        if (section != master && !strcmp(section->type, "dhcp") &&
            !strcmp(option(ctx, section, "interface", ""), "wan6") &&
            !option_bool(ctx, section, "master", false))
            return fail(e, 409, "unsupported_ipv6_relay",
                        "Another DHCP section already uses wan6 without relay-master mode.");
    }
    return true;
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

static bool prepare_ipv6(struct uci_context *ctx, json_object *body,
                         struct changes *ch, struct api_error *e)
{
    static const char *const topkeys[] = { "wan", "lan", NULL };
    static const char *const wankeys[] = {
        "enabled", "interface", "mode", "prefix", "duid", "ipaddr", "prefixlen", "gateway", "dns", NULL
    };
    static const char *const lankeys[] = {
        "enabled", "mode", "type", "interface", "prefix", "ra_bind", "dns", "ipaddr", NULL
    };
    struct uci_package *network, *dhcp;
    struct uci_section *wan, *wan6, *lan, *dhcp_lan;
    const char *lan_ip, *lan_mask;
    json_object *w, *l, *dns;
    json_object *wan_enabled_value, *lan_enabled_value;
    const char *interface, *mode, *prefix, *duid, *ipaddr, *prefixlen, *gateway;
    const char *lan_mode, *lan_type, *lan_interface, *lan_prefix, *lan_ip6;
    const char *ra_bind;
    bool wan_enabled, lan_enabled;
    if (!object_keys(body, topkeys, e) || json_object_object_length(body) != 2 ||
        !json_object_object_get_ex(body, "wan", &w) ||
        !json_object_object_get_ex(body, "lan", &l) ||
        !object_keys(w, wankeys, e) || !object_keys(l, lankeys, e) ||
        !json_object_object_get_ex(w, "enabled", &wan_enabled_value) ||
        !json_object_object_get_ex(l, "enabled", &lan_enabled_value))
        return invalid(e, "IPv6 WAN and LAN objects are required.");
    if (!(network = load_package(ctx, "network", e)) ||
        !(dhcp = load_package(ctx, "dhcp", e)) ||
        !lan_address(ctx, network, &lan_ip, &lan_mask, e)) return false;
    (void)lan_mask;
    snprintf(ch->lan_ip, sizeof(ch->lan_ip), "%s", lan_ip);
    wan = named_section(ctx, network, "wan", "interface");
    wan6 = named_section(ctx, network, "wan6", "interface");
    lan = named_section(ctx, network, "lan", "interface");
    dhcp_lan = named_section(ctx, dhcp, "lan", "dhcp");
    if (!wan || !wan6 || !lan || !dhcp_lan)
        return fail(e, 409, "unsupported_ipv6", "Existing wan, wan6, lan and dhcp.lan sections are required.");
    if (!bool_field(w, "enabled", true, &wan_enabled, e) ||
        !bool_field(l, "enabled", true, &lan_enabled, e) ||
        !string_field(w, "interface", "wan6", &interface, e) ||
        !string_field(w, "mode", "dhcpv6", &mode, e) ||
        !string_field(w, "prefix", "auto", &prefix, e) ||
        !string_field(w, "duid", "default", &duid, e) ||
        !string_field(w, "ipaddr", "", &ipaddr, e) ||
        !string_field(w, "prefixlen", "", &prefixlen, e) ||
        !string_field(w, "gateway", "", &gateway, e) ||
        !string_field(l, "mode", "both", &lan_mode, e) ||
        !string_field(l, "type", "auto", &lan_type, e) ||
        !string_field(l, "interface", "lan", &lan_interface, e) ||
        !string_field(l, "prefix", "auto", &lan_prefix, e) ||
        !string_field(l, "ipaddr", "", &lan_ip6, e) ||
        !string_field(l, "ra_bind", lan_interface, &ra_bind, e)) return false;
    if (strcmp(interface, "wan6") || strcmp(lan_interface, "lan"))
        return invalid(e, "Only the existing wan6 uplink and LAN interface are supported by this R3G v1 build.");
    if (*ra_bind && (!v_identifier(ra_bind) || strcmp(ra_bind, lan_interface)))
        return invalid(e, "RA advertisements can only bind to the same LAN interface as this DHCPv6 configuration.");
    if (wan_enabled && strcmp(mode, "dhcpv6") && strcmp(mode, "static") && strcmp(mode, "relay"))
        return invalid(e, "IPv6 WAN access must be dhcpv6, relay or static.");
    if (lan_enabled && strcmp(lan_mode, "stateful") && strcmp(lan_mode, "stateless") && strcmp(lan_mode, "both"))
        return invalid(e, "LAN DHCPv6 mode must be stateful, stateless or both.");
    if (lan_enabled && strcmp(lan_type, "auto") && strcmp(lan_type, "static") && strcmp(lan_type, "relay"))
        return invalid(e, "LAN IPv6 configuration type must be auto, static or relay.");
    if (lan_enabled && wan_enabled && ((!strcmp(mode, "relay") && strcmp(lan_type, "relay")) ||
        (strcmp(mode, "relay") && !strcmp(lan_type, "relay"))))
        return invalid(e, "WAN relay mode and LAN relay type must be selected together.");
    if (lan_enabled && !strcmp(lan_type, "relay") && (!wan_enabled || strcmp(mode, "relay")))
        return invalid(e, "LAN relay requires an enabled WAN relay master.");
    if (lan_enabled && !strcmp(lan_type, "relay") && !*ra_bind)
        return invalid(e, "IPv6 relay mode requires RA relay to be bound to LAN.");
    if (wan_enabled && strcmp(prefix, "auto") && strcmp(prefix, "60") && strcmp(prefix, "62") && strcmp(prefix, "64"))
        return invalid(e, "Requested IPv6 prefix length must be automatic, 60, 62 or 64.");
    if (wan_enabled && strcmp(duid, "default") && strcmp(duid, "random"))
        return invalid(e, "IPv6 client DUID must be default or random.");
    if (lan_enabled && strcmp(lan_prefix, "auto") && strcmp(lan_prefix, "60") &&
        strcmp(lan_prefix, "62") && strcmp(lan_prefix, "64"))
        return invalid(e, "LAN IPv6 prefix length must be automatic, 60, 62 or 64.");
    if (wan_enabled && json_object_object_get_ex(w, "dns", &dns) && !json_ipv6_dns_valid(dns, e)) return false;
    if (lan_enabled && json_object_object_get_ex(l, "dns", &dns) && !json_ipv6_dns_valid(dns, e)) return false;
    if (wan_enabled && !strcmp(mode, "static")) {
        uint64_t bits;
        if (!ipv6_unicast(ipaddr) || !decimal(prefixlen, 128, &bits) || !bits ||
            (*gateway && !ipv6_unicast(gateway)))
            return invalid(e, "Static IPv6 WAN requires an address, prefix length and valid optional gateway.");
    }
    if (lan_enabled && !strcmp(lan_type, "static") &&
        (!ipv6_unicast(lan_ip6) || (strcmp(lan_prefix, "60") && strcmp(lan_prefix, "62") &&
                             strcmp(lan_prefix, "64"))))
        return invalid(e, "Static LAN IPv6 requires a valid unicast address and prefix length 60, 62 or 64.");
    if (lan_enabled && !strcmp(lan_type, "auto") && *lan_ip6)
        return invalid(e, "Automatic LAN IPv6 mode must not include a static address.");
    if (wan_enabled && !strcmp(duid, "random")) {
        char random[33];
        if (!random_hex(random, 16)) return fail(e, 500, "random_failed", "Cannot create a random DHCPv6 DUID.");
        snprintf(ch->generated_duid, sizeof(ch->generated_duid), "0004%s", random);
    }
    if (wan_enabled) {
        if (!set_option(ctx, wan6, "disabled", "0", e) ||
            !set_option(ctx, wan, "ipv6", "auto", e) ||
            !delete_option(ctx, wan6, "r3g_ipv6_saved_mode", e)) return false;
        if (!strcmp(mode, "dhcpv6") || !strcmp(mode, "relay")) {
            if (!set_option(ctx, wan6, "proto", "dhcpv6", e) ||
                !set_option(ctx, wan6, "reqprefix", !strcmp(mode, "relay") ? "no" : prefix, e) ||
                !delete_option(ctx, wan6, "ip6addr", e) ||
                !delete_option(ctx, wan6, "ip6gw", e)) return false;
            if (!strcmp(duid, "random")) {
                if (!set_option(ctx, wan6, "clientid", ch->generated_duid, e)) return false;
            } else if (!delete_option(ctx, wan6, "clientid", e)) return false;
        } else {
            char value[INET6_ADDRSTRLEN + 6];
            snprintf(value, sizeof(value), "%s/%s", ipaddr, prefixlen);
            if (!set_option(ctx, wan6, "proto", "static", e) ||
                !set_option(ctx, wan6, "ip6addr", value, e) ||
                !set_option(ctx, wan6, "reqprefix", "no", e)) return false;
            if (*gateway) {
                if (!set_option(ctx, wan6, "ip6gw", gateway, e)) return false;
            } else if (!delete_option(ctx, wan6, "ip6gw", e)) return false;
            if (!delete_option(ctx, wan6, "clientid", e)) return false;
        }
        if (json_object_object_get_ex(w, "dns", &dns) && !replace_list(ctx, wan6, "dns", dns, e))
            return false;
    } else {
        if (!set_option(ctx, wan6, "disabled", "1", e) ||
            !set_option(ctx, wan, "ipv6", "0", e) ||
            !set_option(ctx, wan6, "r3g_ipv6_saved_mode", mode, e)) return false;
    }
    if (lan_enabled) {
        if (!set_option(ctx, lan, "ipv6", "auto", e) ||
            !delete_option(ctx, lan, "r3g_ipv6_lan_disabled", e)) return false;
        if (!strcmp(lan_type, "auto")) {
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
                "r3g_ipv6_saved_ra_slaac", "r3g_ipv6_saved_ra_flags", NULL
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
    if (!ipv6_relay_master(ctx, dhcp, wan_enabled && !strcmp(mode, "relay"), e)) return false;
    ch->packages[ch->count++] = network;
    ch->packages[ch->count++] = dhcp;
    return true;
}

static bool switch_ports_replace(struct uci_context *ctx, struct uci_section *s,
                                 const char *remove, struct api_error *e)
{
    struct uci_option *o = uci_lookup_option(ctx, s, "ports");
    char entries[32][32];
    size_t count = 0;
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
                    return fail(e, 409, "unsupported_vlan", "A switch VLAN port list is outside the supported size.");
                memcpy(entries[count], start, n); entries[count++][n] = 0;
            }
        } else {
            struct uci_element *el;
            uci_foreach_element(&o->v.list, el) {
                if (strlen(el->name) >= sizeof(entries[0]) || count == 32)
                    return fail(e, 409, "unsupported_vlan", "A switch VLAN port list is outside the supported size.");
                snprintf(entries[count++], sizeof(entries[0]), "%s", el->name);
            }
        }
    }
    if (!delete_option(ctx, s, "ports", e)) return false;
    for (size_t i = 0; i < count; i++) {
        size_t n = strlen(remove);
        bool same = !strcmp(entries[i], remove) ||
            (strlen(entries[i]) == n + 1 && !strncmp(entries[i], remove, n) &&
             (entries[i][n] == 't' || entries[i][n] == '*'));
        if (!same && !add_list(ctx, s, "ports", entries[i], e)) return false;
    }
    return true;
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
    struct uci_section *vlan_sections[3] = { NULL, NULL, NULL };
    struct uci_element *el, *tmp;
    json_object *array;
    const char *old_lan_ip, *old_lan_mask;
    size_t count;
    bool lan_changed, ambiguous, lan1_ambiguous, lan2_ambiguous, wan_ambiguous;
    bool shared_lan2, separate_lan2;
    char old_lan_device[64], new_lan_device[32];
    if (!object_keys(body, topkeys, e) ||
        !json_object_object_get_ex(body, "ports", &array) || !array ||
        !json_object_is_type(array, json_type_array) ||
        (count = json_object_array_length(array)) != 3)
        return invalid(e, "Supply exactly the three R3G v1 ports: lan1, lan2 and wan.");
    if (!(network = load_package(ctx, "network", e)) ||
        !lan_address(ctx, network, &old_lan_ip, &old_lan_mask, e)) return false;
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
    if (!(dhcp = load_package(ctx, "dhcp", e)) ||
        !(firewall = load_package(ctx, "firewall", e)) ||
        !vlan_dhcp_binding_safe(ctx, network, dhcp, separate_lan2,
                                entries[1].ip, entries[1].mask, e) ||
        !vlan_firewall_binding(ctx, firewall, separate_lan2, e)) return false;
    /* Remove all three untagged ports from their old shared VLANs before
     * assigning one tagged CPU uplink plus one physical access port each. */
    uci_foreach_element_safe(&network->sections, tmp, el) {
        struct uci_section *s = uci_to_section(el);
        if (strcmp(s->type, "switch_vlan") || strcmp(option(ctx, s, "device", ""), "switch0"))
            continue;
        for (size_t i = 0; i < 3; i++)
            if (!switch_ports_replace(ctx, s, physical_switch_port(i), e)) return false;
        if (!uci_lookup_option(ctx, s, "ports") &&
            !delete_section(ctx, s, e)) return false;
    }
    for (size_t i = 0; i < 3; i++) {
        struct uci_section *vlan = NULL;
        char value[16], device[32], interface_name[32];
        snprintf(interface_name, sizeof(interface_name),
                 "%s", i == 0 ? "lan" : i == 1 ? "r3g_lan2" : "wan");
        if (!entries[i].enabled) {
            iface = named_section(ctx, network, interface_name, "interface");
            if (iface && !set_option(ctx, iface, "disabled", "1", e)) return false;
            continue;
        }
        if (i == 1 && shared_lan2) {
            if (!vlan_sections[0] ||
                !add_list(ctx, vlan_sections[0], "ports", physical_switch_port(i), e))
                return false;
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
        if (vlan) {
            struct uci_option *ports = uci_lookup_option(ctx, vlan, "ports");
            struct uci_element *entry;
            if (ports && ports->type == UCI_TYPE_STRING) {
                const char *raw = ports->v.string;
                while (*raw) {
                    const char *start;
                    size_t length;
                    while (isspace((unsigned char)*raw)) raw++;
                    start = raw;
                    while (*raw && !isspace((unsigned char)*raw)) raw++;
                    length = (size_t)(raw - start);
                    if (length && !(length == 2 && !strncmp(start, "6t", 2)))
                        return invalid(e, "Requested VLAN ID is still used by an unmanaged switch port.");
                }
            } else if (ports) {
                uci_foreach_element(&ports->v.list, entry)
                    if (strcmp(entry->name, "6t"))
                        return invalid(e, "Requested VLAN ID is still used by an unmanaged switch port.");
            }
        }
        snprintf(value, sizeof(value), "%lld", (long long)entries[i].vid);
        snprintf(device, sizeof(device), "eth0.%lld", (long long)entries[i].vid);
        if (!set_option(ctx, vlan, "device", "switch0", e) ||
            !set_option(ctx, vlan, "vlan", value, e) ||
            !delete_option(ctx, vlan, "ports", e) ||
            !add_list(ctx, vlan, "ports", "6t", e) ||
            !add_list(ctx, vlan, "ports", physical_switch_port(i), e)) return false;
        vlan_sections[i] = vlan;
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
        } else if (!set_option(ctx, iface, "device", device, e)) return false;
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
    ch->packages[ch->count++] = firewall;
    {
        struct uci_section *lan = named_section(ctx, network, "lan", "interface");
        if (!lan || !entries[0].enabled)
            return invalid(e, "The lan1 VLAN must remain enabled as the management LAN.");
        if (strcmp(old_lan_ip, entries[0].ip) || strcmp(old_lan_mask, entries[0].mask)) {
            if (!check_lan_pool(ctx, entries[0].ip, entries[0].mask, old_lan_ip, old_lan_mask, e))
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

static bool prepare_wifi(struct uci_context *ctx, json_object *body,
                           struct changes *ch, struct api_error *e)
{
    static const char *const topkeys[] = { "radios", NULL };
    static const char *const radiokeys[] = { "id", "channel", "country", "disabled", "interfaces", NULL };
    static const char *const ifacekeys[] = { "id", "ssid", "encryption", "key", "disabled", NULL };
    struct uci_package *p;
    struct uci_package *network;
    struct uci_section *seen_radios[MAX_RADIOS], *seen_ifaces[MAX_WIFI_IFACES];
    size_t nr = 0, ni = 0;
    const char *lan_ip, *lan_mask;
    json_object *radios;
    if (!object_keys(body, topkeys, e)) return false;
    if (!json_object_object_get_ex(body, "radios", &radios) || !radios ||
        !json_object_is_type(radios, json_type_array) ||
        !json_object_array_length(radios) || json_object_array_length(radios) > MAX_RADIOS)
        return invalid(e, "Supply between one and eight existing radios.");
    if (!(p = load_package(ctx, "wireless", e)) ||
        !(network = load_package(ctx, "network", e)) ||
        !lan_address(ctx, network, &lan_ip, &lan_mask, e)) return false;
    (void)lan_mask;
    snprintf(ch->lan_ip, sizeof(ch->lan_ip), "%s", lan_ip);
    for (size_t ri = 0; ri < json_object_array_length(radios); ri++) {
        json_object *r = json_object_array_get_idx(radios, ri), *interfaces = NULL;
        struct uci_section *radio;
        const char *id, *channel, *country;
        bool disabled;
        if (!object_keys(r, radiokeys, e) || !string_field(r, "id", "", &id, e)) return false;
        radio = named_section(ctx, p, id, "wifi-device");
        if (!radio) return invalid(e, "Unknown wireless device identifier.");
        for (size_t j = 0; j < nr; j++)
            if (seen_radios[j] == radio) return invalid(e, "Duplicate wireless device identifier.");
        seen_radios[nr++] = radio;
        if (!string_field(r, "channel", option(ctx, radio, "channel", "auto"), &channel, e) ||
            !string_field(r, "country", option(ctx, radio, "country", "00"), &country, e) ||
            !bool_field(r, "disabled", option_bool(ctx, radio, "disabled", false), &disabled, e)) return false;
        if (!channel_valid(channel, radio_band(ctx, radio)))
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
                bool off;
                if (!object_keys(i, ifacekeys, e) || !string_field(i, "id", "", &iid, e)) return false;
                iface = named_section(ctx, p, iid, "wifi-iface");
                if (!iface || !lan_ap(ctx, iface, id))
                    return invalid(e, "Only existing LAN AP interfaces on the specified radio may be changed.");
                for (size_t j = 0; j < ni; j++)
                    if (seen_ifaces[j] == iface) return invalid(e, "Duplicate wireless interface identifier.");
                seen_ifaces[ni++] = iface;
                if (!string_field(i, "ssid", option(ctx, iface, "ssid", ""), &ssid, e) ||
                    !string_field(i, "encryption", option(ctx, iface, "encryption", "none"), &enc, e) ||
                    !string_field(i, "key", "", &key, e) ||
                    !bool_field(i, "disabled", option_bool(ctx, iface, "disabled", false), &off, e)) return false;
                if (!v_ssid(ssid)) return invalid(e, "SSID must contain 1 to 32 bytes without control characters.");
                if (strcmp(enc, "psk2") && strcmp(enc, "sae-mixed") && strcmp(enc, "none"))
                    return invalid(e, "Only psk2, sae-mixed and none encryption are supported.");
                effective_key = *key ? key : option(ctx, iface, "key", "");
                if (!strcmp(enc, "none")) {
                    if (*key) return invalid(e, "An open wireless network must not include a key.");
                } else if (!v_wifi_key(effective_key, enc))
                    return invalid(e, "The new or retained key is not valid for the selected encryption.");
                if (!set_option(ctx, iface, "ssid", ssid, e) ||
                    !set_option(ctx, iface, "encryption", enc, e) ||
                    !set_option(ctx, iface, "disabled", off ? "1" : "0", e)) return false;
                if (!strcmp(enc, "none")) {
                    if (!delete_option(ctx, iface, "key", e)) return false;
                } else if (*key && !set_option(ctx, iface, "key", key, e)) return false;
            }
        }
        if (!set_option(ctx, radio, "channel", channel, e) ||
            !set_option(ctx, radio, "country", country, e) ||
            !set_option(ctx, radio, "disabled", disabled ? "1" : "0", e)) return false;
    }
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
    bool wan;
    bool lan1;
    bool lan2;
};

static bool route_vlan_state_get(struct uci_context *ctx, struct uci_package *network,
                                 struct route_vlan_state *state, struct api_error *e)
{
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
    state->lan1 = enabled[1];
    state->lan2 = enabled[2] && vids[1] != vids[2];
    return true;
}

static bool route_interface_active(struct uci_context *ctx, struct uci_package *network,
                                   const char *wanted, const struct route_vlan_state *state,
                                   struct api_error *e)
{
    (void)ctx;
    (void)network;
    if (!state || !wanted)
        return fail(e, 409, "unsupported_vlan", "The configured route interface cannot be verified.");
    if (!strcmp(wanted, "wan")) return state->wan;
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
                                       struct uci_package *dhcp, json_object *servers,
                                       char names[MAX_DHCP_SERVERS][64],
                                       size_t *zone_count, struct api_error *e)
{
    struct uci_element *el;
    *zone_count = 0;
    if (servers) {
        for (size_t i = 0; i < json_object_array_length(servers); i++) {
            json_object *server = json_object_array_get_idx(servers, i);
            if (!firewall_zones_for_binding(ctx, firewall, jstr(server, "interface"),
                                            names, zone_count, e))
                return fail(e, 409, "blacklist_zone_missing",
                            "A DHCP server interface must belong to a firewall zone before its MAC blacklist can be enforced.");
        }
    } else {
        /* A blacklist-only POST does not carry the DHCP server list. Resolve
         * all currently active managed pools, including an independent LAN2,
         * rather than silently dropping an existing enforcement zone. */
        if (!dhcp)
            return fail(e, 409, "blacklist_zone_missing",
                        "The DHCP configuration cannot be read to preserve blacklist enforcement.");
        uci_foreach_element(&dhcp->sections, el) {
            struct uci_section *pool = uci_to_section(el);
            const char *binding;
            if (strcmp(pool->type, "dhcp") || option_bool(ctx, pool, "ignore", false))
                continue;
            binding = option(ctx, pool, "interface", "");
            if (strcmp(binding, "lan") && strcmp(binding, "r3g_lan2") &&
                strcmp(binding, "lan2") && strcmp(pool->e.name, "lan") &&
                strcmp(option(ctx, pool, "r3g_managed", ""), "1"))
                continue;
            if (!firewall_zones_for_binding(ctx, firewall, binding, names, zone_count, e))
                return fail(e, 409, "blacklist_zone_missing",
                            "An active DHCP server interface must belong to a firewall zone before its MAC blacklist can be enforced.");
        }
    }
    if (!*zone_count)
        return fail(e, 409, "blacklist_zone_missing",
                    "No active DHCP server firewall zone is available for blacklist enforcement.");
    return true;
}

static bool replace_exact_option(struct uci_context *ctx, struct uci_section *s,
                                 const char *key, const char *remove_a, const char *remove_b,
                                 const char *add_a, const char *add_b, struct api_error *e)
{
    struct uci_option *old = uci_lookup_option(ctx, s, key);
    char retained[32][128];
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

static bool dhcp_option_value_safe(const char *value, const char *old1,
                                  const char *old3, const char *old6)
{
    const char *comma = strchr(value, ',');
    char code[4];
    size_t n;
    if (!comma || comma == value || (n = (size_t)(comma - value)) >= sizeof(code)) return true;
    memcpy(code, value, n); code[n] = 0;
    if (!strcmp(code, "1")) return old1 && !strcmp(value, old1);
    if (!strcmp(code, "3")) return old3 && !strcmp(value, old3);
    if (!strcmp(code, "6")) return old6 && !strcmp(value, old6);
    return true;
}

static bool dhcp_options_safe(struct uci_context *ctx, struct uci_section *s,
                              const char *old1, const char *old3, const char *old6)
{
    struct uci_option *o = uci_lookup_option(ctx, s, "dhcp_option");
    struct uci_element *el;
    if (!o) return true;
    if (o->type == UCI_TYPE_STRING) {
        const char *p = o->v.string;
        while (*p) {
            const char *start;
            size_t n;
            char item[128];
            while (isspace((unsigned char)*p)) p++;
            start = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            n = (size_t)(p - start);
            if (!n) continue;
            if (n >= sizeof(item)) return false;
            memcpy(item, start, n); item[n] = 0;
            if (!dhcp_option_value_safe(item, old1, old3, old6)) return false;
        }
        return true;
    }
    uci_foreach_element(&o->v.list, el)
        if (!dhcp_option_value_safe(el->name, old1, old3, old6)) return false;
    return true;
}

static struct uci_section *lease_dns_tag(struct uci_context *ctx, struct uci_package *dhcp,
                                         struct uci_section *host, const char **tag_id,
                                         struct api_error *e)
{
    struct uci_section *tag;
    *tag_id = option(ctx, host, "r3g_dns_tag", "");
    if (!**tag_id) return NULL;
    tag = named_section(ctx, dhcp, *tag_id, "tag");
    if (!tag || strcmp(option(ctx, tag, "r3g_lease_dns", ""), "1") ||
        strcmp(option(ctx, tag, "r3g_host", ""), host->e.name)) {
        fail(e, 409, "unsupported_dhcp_host_dns",
             "A static lease DNS override has a missing or unrelated dnsmasq tag.");
        return NULL;
    }
    return tag;
}

static bool dhcp_option_is_dns(const char *value)
{
    return !strncmp(value, "6,", 2) || !strncmp(value, "option:dns-server,", 18);
}

static bool dhcp_tag_option_is_dns(struct uci_context *ctx, struct uci_section *tag)
{
    struct uci_option *options = uci_lookup_option(ctx, tag, "dhcp_option");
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
            if (tag && dhcp_tag_option_is_dns(ctx, tag))
                return fail(e, 409, "dhcp_host_dns_conflict",
                            "A static lease already has another tag-specific DNS option; remove that option before setting a per-lease DNS override.");
        }
        return true;
    }
    uci_foreach_element(&tags->v.list, el) {
        struct uci_section *tag;
        if (!strcmp(el->name, managed)) continue;
        tag = named_section(ctx, dhcp, el->name, "tag");
        if (tag && dhcp_tag_option_is_dns(ctx, tag))
            return fail(e, 409, "dhcp_host_dns_conflict",
                        "A static lease already has another tag-specific DNS option; remove that option before setting a per-lease DNS override.");
    }
    return true;
}

static bool lease_dns_clear(struct uci_context *ctx, struct uci_package *dhcp,
                            struct uci_section *host, struct api_error *e)
{
    const char *tag_id;
    struct uci_section *tag;
    if (!*option(ctx, host, "r3g_dns_tag", "")) return true;
    tag = lease_dns_tag(ctx, dhcp, host, &tag_id, e);
    if (!tag) return false;
    if (!replace_exact_option(ctx, host, "tag", tag_id, NULL, NULL, NULL, e) ||
        !delete_option(ctx, host, "r3g_dns_tag", e) ||
        !delete_section(ctx, tag, e)) return false;
    return true;
}

static bool lease_dns_set(struct uci_context *ctx, struct uci_package *dhcp,
                          struct uci_section *host, json_object *dns,
                          struct api_error *e)
{
    const char *old_id;
    struct uci_section *tag = NULL;
    char option_value[160];
    size_t used;
    old_id = option(ctx, host, "r3g_dns_tag", "");
    if (*old_id) {
        tag = lease_dns_tag(ctx, dhcp, host, &old_id, e);
        if (!tag) return false;
    }
    if (!json_object_array_length(dns)) return lease_dns_clear(ctx, dhcp, host, e);
    if (!lease_dns_tags_safe(ctx, dhcp, host, e)) return false;
    if (!tag) {
        if (uci_add_section(ctx, dhcp, "tag", &tag) != UCI_OK)
            return fail(e, 500, "uci_set_failed", "Cannot create a per-lease DNS tag.");
    }
    used = (size_t)snprintf(option_value, sizeof(option_value), "6");
    for (size_t i = 0; i < json_object_array_length(dns); i++) {
        const char *address = json_object_get_string(json_object_array_get_idx(dns, i));
        int written = snprintf(option_value + used, sizeof(option_value) - used,
                               "%s%s", i ? "," : ",", address);
        if (written < 0 || (size_t)written >= sizeof(option_value) - used)
            return invalid(e, "A static lease DNS override is too long.");
        used += (size_t)written;
    }
    if (!set_option(ctx, tag, "r3g_lease_dns", "1", e) ||
        !set_option(ctx, tag, "r3g_host", host->e.name, e) ||
        !delete_option(ctx, tag, "dhcp_option", e) ||
        !add_list(ctx, tag, "dhcp_option", option_value, e) ||
        !replace_exact_option(ctx, host, "tag", old_id, NULL, tag->e.name, NULL, e) ||
        !set_option(ctx, host, "r3g_dns_tag", tag->e.name, e))
        return false;
    return true;
}

static bool mac_array_validate(json_object *array, struct api_error *e)
{
    static const char *const mac_keys[] = { "mac", "disabled", NULL };
    if (!array || !json_object_is_type(array, json_type_array) ||
        json_object_array_length(array) > MAX_LEASES)
        return invalid(e, "Each DHCP blacklist supports at most 64 MAC addresses.");
    for (size_t i = 0; i < json_object_array_length(array); i++) {
        json_object *item = json_object_array_get_idx(array, i);
        json_object *disabled_value;
        const char *mac;
        bool disabled;
        if (!object_keys(item, mac_keys, e) ||
            !json_object_object_get_ex(item, "disabled", &disabled_value) ||
            !string_field(item, "mac", "", &mac, e) ||
            !bool_field(item, "disabled", false, &disabled, e) || !v_mac(mac))
            return invalid(e, "DHCP blacklist entries require a valid unicast MAC address.");
        for (size_t j = 0; j < i; j++) {
            const char *prior = jstr(json_object_array_get_idx(array, j), "mac");
            if (!strcasecmp(mac, prior)) return invalid(e, "Duplicate MAC addresses are not allowed in a DHCP blacklist.");
        }
    }
    return true;
}

static bool update_blacklist_kind(struct uci_context *ctx, struct uci_package *firewall,
                                  json_object *array, const char *kind,
                                  const char zones[MAX_DHCP_SERVERS][64], size_t zone_count,
                                  const char *family, const char *port,
                                  struct api_error *e)
{
    struct uci_element *el, *tmp;
    for (size_t i = 0; i < json_object_array_length(array); i++) {
        json_object *item = json_object_array_get_idx(array, i);
        const char *mac = jstr(item, "mac");
        bool disabled = json_object_get_boolean(json_object_object_get(item, "disabled"));
        char compact[13];
        size_t n = 0;
        for (size_t j = 0; mac[j]; j++) if (mac[j] != ':') compact[n++] = (char)tolower((unsigned char)mac[j]);
        compact[n] = 0;
        for (size_t zi = 0; zi < zone_count; zi++) {
            char id[32];
            struct uci_section *rule;
            struct uci_element *existing;
            struct uci_ptr rename;
            snprintf(id, sizeof(id), "r3g%s_%s_%lu",
                     !strcmp(kind, "dhcp4-blacklist") ? "4" : "6", compact, (unsigned long)zi);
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
                !set_option(ctx, rule, "r3g_managed", "1", e) ||
                !set_option(ctx, rule, "r3g_kind", kind, e) ||
                !set_option(ctx, rule, "r3g_zone", zones[zi], e) ||
                !set_option(ctx, rule, "src", zones[zi], e) ||
                !set_option(ctx, rule, "family", family, e) ||
                !set_option(ctx, rule, "proto", "udp", e) ||
                !set_option(ctx, rule, "dest_port", port, e) ||
                !set_option(ctx, rule, "target", "REJECT", e) ||
                !set_option(ctx, rule, "enabled", disabled ? "0" : "1", e) ||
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
        for (size_t zi = 0; zi < zone_count && !keep; zi++) {
            for (size_t i = 0; i < json_object_array_length(array); i++) {
                char id[32];
                const char *mac = jstr(json_object_array_get_idx(array, i), "mac");
                char compact[13];
                size_t n = 0;
                for (size_t j = 0; mac[j]; j++)
                    if (mac[j] != ':') compact[n++] = (char)tolower((unsigned char)mac[j]);
                compact[n] = 0;
                snprintf(id, sizeof(id), "r3g%s_%s_%lu",
                         !strcmp(kind, "dhcp4-blacklist") ? "4" : "6", compact,
                         (unsigned long)zi);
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
        "id", "family", "target", "mask", "gateway", "metric", "interface", "enabled", NULL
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
        const char *id, *family, *target, *mask, *gateway, *iface;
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
            !bool_field(item, "enabled", true, &enabled, e)) return false;
        if ((strcmp(family, "ipv4") && strcmp(family, "ipv6")) || !*target ||
            !v_identifier(iface) || metric < 0 || metric > 65535 ||
            !named_section(ctx, network, iface, "interface"))
            return invalid(e, "Route family, interface or metric is invalid.");
        if ((enabled || !*id) && !route_interface_active(ctx, network, iface, &vlan_state, e))
            return fail(e, 409, "unsupported_route_interface",
                        "Enabled static routes and new routes must use an enabled R3G v1 WAN, LAN1 or separate LAN2 VLAN interface.");
        if (!strcmp(family, "ipv4")) {
            if (!route_ipv4_target_valid(target, mask) ||
                (*gateway && !ipv4_unicast(gateway)))
                return invalid(e, "IPv4 routes require a canonical destination and an optional unicast gateway.");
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
        } else if (uci_add_section(ctx, network, !strcmp(family, "ipv4") ? "route" : "route6", &route) != UCI_OK)
            return fail(e, 500, "uci_set_failed", "Cannot create a static route.");
        seen[i] = route;
        seen_target[i] = target; seen_mask[i] = mask; seen_iface[i] = iface; seen_family[i] = family;
        snprintf(metric_text, sizeof(metric_text), "%lld", (long long)metric);
        if (!set_option(ctx, route, "r3g_managed", "1", e) ||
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
    static const char *const hostkeys[] = { "id", "name", "mac", "ip", "dns", "disabled", NULL };
    static const char *const serverkeys[] = {
        "id", "interface", "ipaddr", "netmask", "gateway", "dns", "start", "limit", "leasetime", "disabled", NULL
    };
    static const char *const blacklistkeys[] = { "ipv4", "ipv6", NULL };
    struct reservation {
        struct uci_section *section;
        const char *name, *mac, *ip;
        bool disabled;
        json_object *dns;
        bool dns_present;
    } reservations[MAX_LEASES];
    struct uci_package *p, *network, *firewall = NULL, *http = NULL;
    struct uci_section *lan, *whitelist[MAX_LEASES];
    struct uci_element *el, *tmp;
    const char *lan_ip, *mask, *leasetime;
    char original_lan_ip[INET_ADDRSTRLEN], original_lan_mask[INET_ADDRSTRLEN];
    int64_t start, limit;
    bool disabled, lan_changed = false;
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
            !json_object_object_get_ex(blacklist, "ipv6", &v6_blacklist) ||
            !mac_array_validate(v4_blacklist, e) || !mac_array_validate(v6_blacklist, e))
            return invalid(e, "IPv4 and IPv6 DHCP blacklist arrays are required.");
    }
    if (!(p = load_package(ctx, "dhcp", e)) || !(network = load_package(ctx, "network", e)) ||
        !dhcp_servers_topology(ctx, network, servers, e) ||
        !lan_address(ctx, network, &lan_ip, &mask, e)) return false;
    snprintf(original_lan_ip, sizeof(original_lan_ip), "%s", lan_ip);
    snprintf(original_lan_mask, sizeof(original_lan_mask), "%s", mask);
    snprintf(ch->lan_ip, sizeof(ch->lan_ip), "%s", lan_ip);
    if (blacklist && !(firewall = load_package(ctx, "firewall", e))) return false;
    lan = named_section(ctx, p, "lan", "dhcp");
    if (!lan || strcmp(option(ctx, lan, "interface", ""), "lan"))
        return fail(e, 409, "unsupported_dhcp", "An existing dhcp.lan bound to lan is required.");
    if (!int_field(body, "start", option_integer(ctx, lan, "start", 100), &start, e) ||
        !int_field(body, "limit", option_integer(ctx, lan, "limit", 150), &limit, e) ||
        !string_field(body, "leasetime", option(ctx, lan, "leasetime", "12h"), &leasetime, e) ||
        !bool_field(body, "disabled", option_bool(ctx, lan, "ignore", false), &disabled, e)) return false;
    if (!pool_valid(lan_ip, mask, start, limit))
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
            const char *id;
            struct reservation *r = &reservations[i];
            r->section = NULL;
            r->dns = NULL;
            r->dns_present = false;
            if (!object_keys(h, hostkeys, e) || !string_field(h, "id", "", &id, e) ||
                !string_field(h, "name", "", &r->name, e) ||
                !string_field(h, "mac", "", &r->mac, e) ||
                !string_field(h, "ip", "", &r->ip, e)) return false;
            if (*id) {
                if (!v_identifier(id)) return invalid(e, "Invalid reservation identifier.");
                for (size_t j = 0; j < nw; j++)
                    if (!strcmp(whitelist[j]->e.name, id)) r->section = whitelist[j];
                if (!r->section) return invalid(e, "Reservation identifier is not an existing LAN host.");
            }
            if (!bool_field(h, "disabled",
                            r->section ? !option_bool(ctx, r->section, "enable", true) : false,
                            &r->disabled, e)) return false;
            r->dns_present = json_object_object_get_ex(h, "dns", &r->dns);
            if (r->dns_present && !json_ipv4_dns_valid(r->dns, e)) return false;
            if (*r->name && !v_hostname(r->name))
                return invalid(e, "Reservation name must be empty or an ASCII hostname of 1-63 bytes (letters, digits, internal hyphens).");
            if (!v_mac(r->mac) || !host_ip_valid(r->ip, lan_ip, mask))
                return invalid(e, "Reservations require a unicast MAC and a usable LAN address, excluding router/network/broadcast.");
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
        /* Replace only the narrowly defined host whitelist exposed by GET:
         * managed LAN hosts, or existing valid hosts in this LAN. Hidden,
         * malformed and explicitly other-network sections are never removed. */
        uci_foreach_element_safe(&p->sections, tmp, el) {
            struct uci_section *host = uci_to_section(el);
            bool keep = false, allowed = false;
            if (strcmp(host->type, "host")) continue;
            for (size_t j = 0; j < nw; j++) if (whitelist[j] == host) allowed = true;
            for (size_t j = 0; j < nr; j++) if (reservations[j].section == host) keep = true;
            if (allowed && !keep &&
                (!lease_dns_clear(ctx, p, host, e) || !delete_section(ctx, host, e))) return false;
        }
        for (size_t i = 0; i < nr; i++) {
            struct reservation *r = &reservations[i];
            if (!r->section && uci_add_section(ctx, p, "host", &r->section) != UCI_OK)
                return fail(e, 500, "uci_set_failed", "Cannot create DHCP reservation.");
            if (!set_option(ctx, r->section, "name", r->name, e) ||
                !set_option(ctx, r->section, "mac", r->mac, e) ||
                !set_option(ctx, r->section, "ip", r->ip, e) ||
                !set_option(ctx, r->section, "r3g_managed", "1", e) ||
                !set_option(ctx, r->section, "enable", r->disabled ? "0" : "1", e)) return false;
            if (r->dns_present && !lease_dns_set(ctx, p, r->section, r->dns, e)) return false;
        }
    }
    snprintf(value, sizeof(value), "%lld", (long long)start);
    if (!set_option(ctx, lan, "start", value, e)) return false;
    snprintf(value, sizeof(value), "%lld", (long long)limit);
    if (!set_option(ctx, lan, "limit", value, e) ||
        !set_option(ctx, lan, "leasetime", leasetime, e) ||
        !set_option(ctx, lan, "ignore", disabled ? "1" : "0", e)) return false;
    if (servers) {
        struct uci_section *seen_servers[MAX_DHCP_SERVERS];
        const char *seen_interfaces[MAX_DHCP_SERVERS];
        size_t nservers = json_object_array_length(servers);
        bool has_lan = false;
        for (size_t i = 0; i < nservers; i++) {
            json_object *item = json_object_array_get_idx(servers, i), *dns = NULL;
            struct uci_section *netif, *pool = NULL;
            const char *id, *binding, *server_ip, *server_mask, *server_gateway, *server_lease;
            int64_t server_start, server_limit;
            bool server_disabled;
            char opt1[64], opt3[64], opt6[192], old1[64], old3[64], old6[192], num[16];
            if (!object_keys(item, serverkeys, e) ||
                !string_field(item, "id", "", &id, e) ||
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
            if (json_object_object_get_ex(item, "dns", &dns) &&
                !json_ipv4_dns_valid(dns, e)) return false;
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
            if (!pool && uci_add_section(ctx, p, "dhcp", &pool) != UCI_OK)
                return fail(e, 500, "uci_set_failed", "Cannot create a DHCP server section.");
            seen_servers[i] = pool; seen_interfaces[i] = binding;
            if (!strcmp(binding, "lan") &&
                (strcmp(server_ip, original_lan_ip) || strcmp(server_mask, original_lan_mask))) {
                if (!check_lan_pool(ctx, server_ip, server_mask, original_lan_ip, original_lan_mask, e))
                    return false;
                lan_changed = true;
                snprintf(ch->lan_ip, sizeof(ch->lan_ip), "%s", server_ip);
            }
            old1[0] = old3[0] = old6[0] = opt6[0] = 0;
            if (*option(ctx, pool, "r3g_netmask", "")) snprintf(old1, sizeof(old1), "1,%s", option(ctx, pool, "r3g_netmask", ""));
            if (*option(ctx, pool, "r3g_gateway", "")) snprintf(old3, sizeof(old3), "3,%s", option(ctx, pool, "r3g_gateway", ""));
            {
                struct uci_option *old_dns = uci_lookup_option(ctx, pool, "r3g_dns");
                struct uci_element *entry;
                if (old_dns && old_dns->type == UCI_TYPE_LIST)
                    uci_foreach_element(&old_dns->v.list, entry) {
                        size_t used = strlen(old6);
                        if (!ipv4_unicast(entry->name))
                            return invalid(e, "Existing DHCPv4 DNS options must contain only usable unicast IPv4 addresses.");
                        snprintf(old6 + used, sizeof(old6) - used, "%s%s", used ? "," : "6,", entry->name);
                    }
                else if (old_dns && old_dns->type == UCI_TYPE_STRING && *old_dns->v.string) {
                    if (!ipv4_unicast(old_dns->v.string))
                        return invalid(e, "Existing DHCPv4 DNS options must contain only usable unicast IPv4 addresses.");
                    snprintf(old6, sizeof(old6), "6,%s", old_dns->v.string);
                }
            }
            for (size_t j = 0; dns && j < json_object_array_length(dns); j++) {
                const char *d = json_object_get_string(json_object_array_get_idx(dns, j));
                size_t used = strlen(opt6);
                snprintf(opt6 + used, sizeof(opt6) - used, "%s%s", used ? "," : "6,", d);
            }
            if (!dhcp_options_safe(ctx, pool, old1, old3, old6))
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
            if (json_object_object_get_ex(item, "dns", &dns)) {
                if (!replace_list(ctx, pool, "r3g_dns", dns, e)) return false;
            } else if (!delete_option(ctx, pool, "r3g_dns", e)) return false;
            if (!replace_exact_option(ctx, pool, "dhcp_option", old1, old3, opt1, opt3, e) ||
                !replace_exact_option(ctx, pool, "dhcp_option", old6, NULL, *opt6 ? opt6 : NULL, NULL, e))
                return false;
        }
        if (!has_lan) return invalid(e, "Keep an explicit DHCP server bound to the LAN interface; disable it instead of removing it.");
        uci_foreach_element_safe(&p->sections, tmp, el) {
            struct uci_section *pool = uci_to_section(el);
            bool keep = false;
            if (strcmp(pool->type, "dhcp") || strcmp(option(ctx, pool, "r3g_managed", ""), "1")) continue;
            for (size_t i = 0; i < nservers; i++) if (pool == seen_servers[i]) keep = true;
            if (!keep && !delete_section(ctx, pool, e)) return false;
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
    if (blacklist) {
        if ((json_object_array_length(v4_blacklist) || json_object_array_length(v6_blacklist)) &&
            !firewall_zones_for_servers(ctx, firewall, p, servers, blacklist_zones,
                                        &blacklist_zone_count, e)) return false;
        if (!update_blacklist_kind(ctx, firewall, v4_blacklist, "dhcp4-blacklist",
                                   blacklist_zones, blacklist_zone_count,
                                   "ipv4", "67", e) ||
            !update_blacklist_kind(ctx, firewall, v6_blacklist, "dhcp6-blacklist",
                                   blacklist_zones, blacklist_zone_count,
                                   "ipv6", "547", e))
            return false;
        ch->packages[ch->count++] = firewall;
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
    const char *src_port;
    const char *dest_zone;
    const char *dest_ip;
    const char *dest_port;
    bool enabled;
    bool reflection;
    struct uci_section *section;
};

static bool nat_read_rule_spec(struct uci_context *ctx, struct uci_package *firewall,
                               json_object *item, const char *lan_ip,
                               const char *lan_mask, struct nat_rule_spec *spec,
                               struct api_error *e)
{
    static const char *const keys[] = {
        "id", "name", "enabled", "protocol", "src_zone", "src_port",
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
    if (!v_clean_string(spec->name, 1, 80) ||
        (strcmp(spec->protocol, "tcp") && strcmp(spec->protocol, "udp") &&
         strcmp(spec->protocol, "tcpudp")) ||
        strcmp(spec->src_zone, "wan") || strcmp(spec->dest_zone, "lan") ||
        !nat_port_range(spec->src_port, NULL, NULL) ||
        !nat_port_range(spec->dest_port, NULL, NULL) ||
        !host_ip_valid(spec->dest_ip, lan_ip, lan_mask))
        return invalid(e, "Invalid NAT rule name, protocol, zone, port or destination address.");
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
                                 const char *host, struct api_error *e)
{
    return nat_set_redirect(ctx, section, name, protocol, enabled,
                            "1-65535", host, "1-65535", false, e) &&
           set_option(ctx, section, "r3g_kind", "dmz", e);
}

static bool nat_apply_dmz(struct uci_context *ctx, struct uci_package *firewall,
                          bool enabled, const char *host, struct api_error *e)
{
    struct uci_section *tcp, *udp;
    struct uci_element *element, *temporary;
    struct uci_section *managed[4];
    size_t managed_count = 0;
    bool keep;
    tcp = named_section(ctx, firewall, "r3g_dmz_tcp", "redirect");
    udp = named_section(ctx, firewall, "r3g_dmz_udp", "redirect");
    if ((uci_lookup_section(ctx, firewall, "r3g_dmz_tcp") &&
         (!tcp || !nat_managed_dmz(ctx, tcp))) ||
        (uci_lookup_section(ctx, firewall, "r3g_dmz_udp") &&
         (!udp || !nat_managed_dmz(ctx, udp))))
        return fail(e, 409, "nat_identifier_conflict",
                    "A non-managed firewall section already uses the DMZ identifier.");
    uci_foreach_element(&firewall->sections, element) {
        struct uci_section *section = uci_to_section(element);
        if (!nat_managed_dmz(ctx, section)) continue;
        if (managed_count == sizeof(managed) / sizeof(managed[0]))
            return fail(e, 409, "unsupported_nat", "Too many managed DMZ redirects exist.");
        managed[managed_count++] = section;
    }
    if (!*host) {
        uci_foreach_element_safe(&firewall->sections, temporary, element) {
            struct uci_section *section = uci_to_section(element);
            if (nat_managed_dmz(ctx, section) && !delete_section(ctx, section, e)) return false;
        }
        return true;
    }
    if (!tcp) {
        tcp = nat_new_section(ctx, firewall, e);
        if (!tcp || !nat_rename_section(ctx, tcp, "r3g_dmz_tcp", e)) return false;
    }
    if (!udp) {
        udp = nat_new_section(ctx, firewall, e);
        if (!udp || !nat_rename_section(ctx, udp, "r3g_dmz_udp", e)) return false;
    }
    if (!nat_set_dmz_redirect(ctx, tcp, "DMZ TCP", "tcp", enabled, host, e) ||
        !nat_set_dmz_redirect(ctx, udp, "DMZ UDP", "udp", enabled, host, e)) return false;
    uci_foreach_element_safe(&firewall->sections, temporary, element) {
        struct uci_section *section = uci_to_section(element);
        keep = section == tcp || section == udp;
        if (nat_managed_dmz(ctx, section) && !keep &&
            !delete_section(ctx, section, e)) return false;
    }
    return true;
}

static bool prepare_nat(struct uci_context *ctx, json_object *body,
                        struct changes *ch, struct api_error *e)
{
    static const char *const topkeys[] = { "rules", "dmz", "upnp", NULL };
    static const char *const dmzkeys[] = { "enabled", "host", NULL };
    struct uci_package *firewall;
    struct uci_element *element, *temporary;
    struct nat_rule_spec specs[MAX_NAT_RULES];
    struct uci_section *seen[MAX_NAT_RULES];
    json_object *rules = NULL, *dmz = NULL, *upnp = NULL;
    const char *lan_ip, *lan_mask, *host;
    bool dmz_enabled, has_rules, has_dmz;
    size_t count = 0;
    if (!object_keys(body, topkeys, e)) return false;
    if (json_object_object_get_ex(body, "upnp", &upnp))
        return fail(e, 409, "upnp_not_installed",
                    "UPnP is unavailable because miniupnpd-nftables is not installed in this build.");
    has_rules = json_object_object_get_ex(body, "rules", &rules);
    has_dmz = json_object_object_get_ex(body, "dmz", &dmz);
    if (!has_rules && !has_dmz)
        return invalid(e, "Supply NAT rules or a DMZ configuration.");
    if (!(firewall = load_package(ctx, "firewall", e)) ||
        !nat_validate_base(ctx, firewall, &lan_ip, &lan_mask, e)) return false;
    snprintf(ch->lan_ip, sizeof(ch->lan_ip), "%s", lan_ip);
    memset(specs, 0, sizeof(specs));
    if (rules) {
        if (!json_object_is_type(rules, json_type_array) ||
            (count = json_object_array_length(rules)) > MAX_NAT_RULES)
            return invalid(e, "At most 32 managed NAT rules are allowed.");
        for (size_t i = 0; i < count; i++) {
            if (!nat_read_rule_spec(ctx, firewall, json_object_array_get_idx(rules, i),
                                    lan_ip, lan_mask, &specs[i], e)) return false;
            for (size_t j = 0; j < i; j++) {
                if ((specs[i].section && specs[i].section == specs[j].section) ||
                    (*specs[i].id && *specs[i].id && !strcmp(specs[i].id, specs[j].id)) ||
                    (!strcmp(specs[i].protocol, specs[j].protocol) &&
                     !strcmp(specs[i].src_port, specs[j].src_port) &&
                     !strcmp(specs[i].dest_ip, specs[j].dest_ip) &&
                     !strcmp(specs[i].dest_port, specs[j].dest_port)))
                    return invalid(e, "NAT rule identifiers and exact forwarding tuples must be unique.");
            }
        }
        for (size_t i = 0; i < count; i++) {
            if (!specs[i].section && !(specs[i].section = nat_new_section(ctx, firewall, e)))
                return false;
            if (!nat_set_redirect(ctx, specs[i].section, specs[i].name, specs[i].protocol,
                                  specs[i].enabled, specs[i].src_port, specs[i].dest_ip,
                                  specs[i].dest_port, specs[i].reflection, e)) return false;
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
    if (dmz) {
        if (!object_keys(dmz, dmzkeys, e) ||
            !string_field(dmz, "host", "", &host, e) ||
            !bool_field(dmz, "enabled", false, &dmz_enabled, e)) return false;
        if (*host && !host_ip_valid(host, lan_ip, lan_mask))
            return invalid(e, "The DMZ host must be a usable IPv4 address in the existing LAN subnet.");
        if (dmz_enabled && !*host)
            return invalid(e, "An enabled DMZ requires a usable IPv4 host in the existing LAN subnet.");
        if (!nat_apply_dmz(ctx, firewall, dmz_enabled, host, e)) return false;
    }
    ch->packages[ch->count++] = firewall;
    return true;
}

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
        } else if (option_bool(ctx, s, "enabled", false)) {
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
           set_option(ctx, server, "server_group", group, e) &&
           set_option(ctx, server, "exclude_default_group", "0", e) &&
           set_option(ctx, server, "use_proxy", proxy ? "1" : "0", e);
}

static bool prepare_dns(struct uci_context *ctx, json_object *body,
                        struct changes *ch, struct api_error *e)
{
    static const char *const keys[] = {
        "enabled", "primary", "secondary", "block_aaaa", "mode",
        "force_proxy", "serve_expired", "upstream_port", "cache_size", "rules", NULL
    };
    static const char *const rulekeys[] = { "domain", "mode", "target", NULL };
    struct uci_package *network, *dhcp, *smartdns = NULL;
    struct uci_section *dnsmasq, *main = NULL;
    struct uci_element *el, *tmp;
    json_object *current, *rules = NULL, *v;
    const char *primary, *secondary, *mode, *current_mode;
    const char *current_primary, *current_secondary;
    const char *lan_ip, *lan_mask;
    int64_t port = 6053, cache = 150;
    bool enabled, block_aaaa, force_proxy, serve_expired;
    bool rules_present, advanced;
    char cache_value[32], port_value[32];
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
    if (!bool_field(body, "enabled", jbool(current, "enabled", false), &enabled, e) ||
        !string_field(body, "primary", current_primary, &primary, e) ||
        !string_field(body, "secondary", current_secondary, &secondary, e) ||
        !bool_field(body, "block_aaaa", jbool(current, "block_aaaa", false), &block_aaaa, e) ||
        !string_field(body, "mode", *current_mode ? current_mode : "udp", &mode, e) ||
        !bool_field(body, "force_proxy", jbool(current, "force_proxy", false), &force_proxy, e) ||
        !bool_field(body, "serve_expired", jbool(current, "serve_expired", false), &serve_expired, e)) {
        json_object_put(current);
        return false;
    }
    if (json_object_object_get_ex(current, "upstream_port", &v) &&
        json_object_is_type(v, json_type_int)) port = json_object_get_int64(v);
    if (json_object_object_get_ex(current, "cache_size", &v) &&
        json_object_is_type(v, json_type_int)) cache = json_object_get_int64(v);
    if (!int_field(body, "upstream_port", port, &port, e) ||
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
    advanced = enabled && strcmp(mode, "udp");
    if (port < 1024 || port > 65535 || cache < 0 || cache > 65535) {
        json_object_put(current);
        return invalid(e, "SmartDNS port or cache size is outside the supported range.");
    }
    if (advanced &&
        (!smartdns_installed() || !regular_config(R3G_SMARTDNS_CONFIG))) {
        json_object_put(current);
        return dns_unavailable(e, "This DNS mode requires the pinned SmartDNS package and UCI configuration.");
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
            if (strcmp(server->type, "server") ||
                !option_bool(ctx, server, "enabled", true) ||
                !strcmp(option(ctx, server, "r3g_managed", ""), "1")) continue;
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
    if (enabled && !*primary) {
        json_object_put(current);
        return invalid(e, "An enabled DNS configuration requires a primary upstream.");
    }
    if (!strcmp(mode, "doh")) {
        if (!*primary || !dns_https_endpoint(primary) ||
            (*secondary && !dns_https_endpoint(secondary))) {
            json_object_put(current);
            return invalid(e, "DoH upstreams must be valid HTTPS endpoint URLs.");
        }
    } else if ((*primary && !dns_unicast(primary)) || (*secondary && !dns_unicast(secondary))) {
        json_object_put(current);
        return invalid(e, "DNS upstreams must be unicast IPv4 or unscoped global/ULA IPv6 addresses.");
    }
    if (*primary && *secondary && !strcasecmp(primary, secondary)) {
        json_object_put(current);
        return invalid(e, "Primary and secondary DNS upstreams must differ.");
    }
    if (advanced) {
        text_used = (size_t)snprintf(ch->dns_rules, sizeof(ch->dns_rules),
                                     "serve-expired %s\n", serve_expired ? "yes" : "no");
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
        ch->dns_rules_set = advanced;
        if (advanced && (!delete_option(ctx, main, "conf_files", e) ||
                        !add_list(ctx, main, "conf_files", R3G_SMARTDNS_RULES, e))) {
            json_object_put(current);
            return false;
        }
    }
    snprintf(cache_value, sizeof(cache_value), "%lld", (long long)cache);
    if (!set_option(ctx, dnsmasq, "cachesize", cache_value, e) ||
        !set_option(ctx, dnsmasq, "filter_aaaa", block_aaaa ? "1" : "0", e) ||
        !set_option(ctx, dnsmasq, "r3g_dns_enabled", enabled ? "1" : "0", e)) {
        json_object_put(current);
        return false;
    }
    if (advanced) {
        char local[32];
        snprintf(port_value, sizeof(port_value), "%lld", (long long)port);
        snprintf(local, sizeof(local), "127.0.0.1#%lld", (long long)port);
        if (!delete_option(ctx, dnsmasq, "server", e) ||
            !add_list(ctx, dnsmasq, "server", local, e) ||
            !set_option(ctx, dnsmasq, "noresolv", "1", e) ||
            !set_option(ctx, dnsmasq, "allservers", "0", e) ||
            !set_option(ctx, main, "enabled", "1", e) ||
            !set_option(ctx, main, "port", port_value, e) ||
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
        if (!smartdns_add_server(ctx, smartdns, primary,
                                 !strcmp(mode, "doh") ? "https" : "udp",
                                 "primary", force_proxy, e) ||
            (*secondary && !smartdns_add_server(ctx, smartdns, secondary,
                                                !strcmp(mode, "doh") ? "https" : "udp",
                                                "secondary", force_proxy, e))) {
            json_object_put(current);
            return false;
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
             !set_option(ctx, dnsmasq, "noresolv", "0", e)) {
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
    ch->packages[ch->count++] = dhcp;
    json_object_put(current);
    return true;
}

static bool prepare_firewall(struct uci_context *ctx, json_object *body,
                             struct changes *ch, struct api_error *e)
{
    static const char *const keys[] = { "flow_offloading", "flow_offloading_hw", NULL };
    struct uci_package *p;
    struct uci_section *s;
    bool software, hardware;
    if (!object_keys(body, keys, e) || !(p = load_package(ctx, "firewall", e))) return false;
    s = first_section(p, "defaults");
    if (!s) return fail(e, 409, "unsupported_firewall", "An existing firewall defaults section is required.");
    if (!bool_field(body, "flow_offloading", option_bool(ctx, s, "flow_offloading", false), &software, e) ||
        !bool_field(body, "flow_offloading_hw", option_bool(ctx, s, "flow_offloading_hw", false), &hardware, e))
        return false;
    if (hardware && !software) return invalid(e, "Hardware flow offloading requires software offloading.");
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

static bool save_marker(const struct snapshot *snap)
{
    json_object *o = json_object_new_object(), *files = json_object_new_object();
    bool ok;
    if (!o || !files) {
        if (o) json_object_put(o);
        if (files) json_object_put(files);
        return false;
    }
    add_int(o, "version", 3);
    add_int(o, "created", snap->created);
    add_string(o, "kind", snap->kind);
    add_bool(o, "confirmed", snap->confirmed);
    for (size_t i = 0; i < sizeof(snapshot_files) / sizeof(snapshot_files[0]); i++)
        add_bool(files, snapshot_files[i].name, snap->present[i]);
    json_object_object_add(o, "files", files);
    ok = save_json(SNAP_MARKER, R3G_ROLLBACK, o);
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
        ((version = json_object_get_int(v)) != 1 && version != 2 && version != 3) ||
        !json_object_object_get_ex(o, "kind", &v) || !json_object_is_type(v, json_type_string)) goto done;
    kind = json_object_get_string(v);
    if ((version == 1 && strcmp(kind, "network") && strcmp(kind, "wifi")) ||
        (version == 2 && !strcmp(kind, "dns")) ||
        (version >= 2 && strcmp(kind, "network") && strcmp(kind, "wifi") &&
         strcmp(kind, "vlan") && strcmp(kind, "ipv6") && strcmp(kind, "routes") &&
         strcmp(kind, "dhcp") && strcmp(kind, "dns") &&
         strcmp(kind, "nat"))) goto done;
    snprintf(snap->kind, sizeof(snap->kind), "%s", kind);
    if (!json_object_object_get_ex(o, "created", &v) || !json_object_is_type(v, json_type_int) ||
        (snap->created = json_object_get_int64(v)) < 0) goto done;
    /* Existing version-1 markers predate the durable confirmation field. */
    if (json_object_object_get_ex(o, "confirmed", &v)) {
        if (!json_object_is_type(v, json_type_boolean)) goto done;
        snap->confirmed = json_object_get_boolean(v);
    }
    file_count = version == 1 ? 3 : version == 2 ? 5 :
                 sizeof(snapshot_files) / sizeof(snapshot_files[0]);
    if (!json_object_object_get_ex(o, "files", &files) || !json_object_is_type(files, json_type_object) ||
        json_object_object_length(files) != (int)file_count) goto done;
    for (size_t i = 0; i < file_count; i++) {
        if (!json_object_object_get_ex(files, snapshot_files[i].name, &v) ||
            !json_object_is_type(v, json_type_boolean)) goto done;
        snap->present[i] = json_object_get_boolean(v);
        if (!snap->confirmed && snap->present[i] && !regular_config(snapshot_files[i].saved)) goto done;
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
         strcmp(p->kind, "dns") && strcmp(p->kind, "nat")) ||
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
    for (size_t i = 0; i < sizeof(snapshot_files) / sizeof(snapshot_files[0]); i++) {
        if (!snapshot_included(snap.kind, i)) continue;
        if (snap.present[i]) {
            if (!copy_private(snapshot_files[i].saved, snapshot_files[i].live)) return false;
        } else if (!unlink_known(snapshot_files[i].live)) return false;
    }
    if (!sync_directory("/etc/config")) return false;
    return !strcmp(snap.kind, "dns") && path_exists("/etc/smartdns/conf.d")
        ? sync_directory("/etc/smartdns/conf.d") : true;
}

/* The marker is retired durably before any backup is removed. Thus a power
 * failure can never leave a live marker pointing at a partially removed set.
 * Only these four known snapshot filenames are ever unlinked. */
static bool finish_snapshot(void)
{
    if (!unlink_known(SNAP_MARKER) || !sync_directory(R3G_ROLLBACK)) return false;
    for (size_t i = 0; i < sizeof(snapshot_files) / sizeof(snapshot_files[0]); i++)
        if (!unlink_known(snapshot_files[i].saved)) return false;
    if (!sync_directory(R3G_ROLLBACK) || !unlink_known(APPLY_FILE)) return false;
    return sync_directory(R3G_RUNTIME);
}

static bool finish_restored(struct pending *p)
{
    p->activated = false;
    p->worker = 0;
    snprintf(p->phase, sizeof(p->phase), "%s", "cleaning");
    return save_pending(p) && finish_snapshot();
}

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
    const char *const system[] = { "/etc/init.d/system", "reload", NULL };
    bool ok;
    if (!strcmp(kind, "ddns"))
        return run_command(ddns, NULL, 0, RELOAD_TIMEOUT) == 0;
    if (!strcmp(kind, "system"))
        return run_command(system, NULL, 0, RELOAD_TIMEOUT) == 0;
    if (!strcmp(kind, "firewall"))
        return run_command(firewall, NULL, 0, RELOAD_TIMEOUT) == 0;
    if (!strcmp(kind, "dns")) {
        ok = true;
        if (access("/etc/init.d/smartdns", X_OK) == 0 &&
            run_command(smartdns, NULL, 0, RELOAD_TIMEOUT) != 0) ok = false;
        if (run_command(dhcp, NULL, 0, RELOAD_TIMEOUT) != 0) ok = false;
        return ok;
    }
    if (!strcmp(kind, "nat")) {
        /* NAT only changes firewall4 redirects. miniupnpd is deliberately not
         * part of this pinned image, so there is no second service to reload. */
        return run_command(firewall, NULL, 0, RELOAD_TIMEOUT) == 0;
    }
    ok = run_command(!strcmp(kind, "wifi") ? wifi : network, NULL, 0, RELOAD_TIMEOUT) == 0;
    /* libuci commits do not emit procd's config.change event. Reload the LAN
     * pool explicitly instead of relying on an incidental hotplug notification. */
    if ((!strcmp(kind, "network") || !strcmp(kind, "dhcp") ||
         !strcmp(kind, "ipv6") || !strcmp(kind, "vlan")) &&
        run_command(dhcp, NULL, 0, RELOAD_TIMEOUT) != 0) ok = false;
    if (!strcmp(kind, "ipv6") && run_command(odhcpd, NULL, 0, RELOAD_TIMEOUT) != 0) ok = false;
    if ((!strcmp(kind, "dhcp") || !strcmp(kind, "vlan")) &&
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

static bool commit_changes(struct uci_context *ctx, struct changes *ch, struct api_error *e)
{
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
        else if (action && !strcmp(action, "wifi")) o = get_wifi(ctx, e);
        else if (action && !strcmp(action, "dhcp")) o = get_dhcp(ctx, e);
        else if (action && !strcmp(action, "firewall")) o = get_firewall(ctx, e);
        else if (action && !strcmp(action, "system")) o = get_system(ctx, e);
        else if (action && !strcmp(action, "vlan")) o = get_vlan(ctx, e);
        else if (action && !strcmp(action, "ipv6")) o = get_ipv6(ctx, e);
        else if (action && !strcmp(action, "routes")) o = get_routes(ctx, e);
        else if (action && !strcmp(action, "dns")) o = get_dns(ctx, e);
        else if (action && !strcmp(action, "nat")) o = get_nat(ctx, e);
        else if (action && !strcmp(action, "ddns")) o = get_ddns(ctx, e);
        else fail(e, 404, "unknown_config", "Unknown configuration category.");
        uci_free_context(ctx);
    }
    global_unlock(lock);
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
    if (apply_is_pending() || path_exists(R3G_RUNTIME "/reboot")) {
        fail(e, 409, "apply_pending", "Confirm or revert the pending change before writing configuration.");
        goto done;
    }
    ctx = uci_alloc_context();
    if (!ctx) {
        fail(e, 500, "out_of_memory", "Cannot allocate configuration context.");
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
    bool marker, ok = false;
    struct pending p;
    struct snapshot snap;
    int lock = global_lock();
    if (lock < 0) return 1;
    if (!runtime_directory() || !rollback_directory()) goto done;
    marker = path_exists(SNAP_MARKER);
    if (marker) {
        /* Called at START=18, BEFORE network's START=20. Runtime activation
         * state, deadlines and sessions are irrelevant after a power loss. */
        if (!load_marker(&snap) || (!snap.confirmed && !restore_snapshot())) goto done;
        ok = finish_snapshot();
    } else {
        /* A retired marker or an interrupted pre-marker snapshot needs only
         * narrowly scoped cleanup. Do not discard an unexplained runtime txn. */
        if (path_exists(APPLY_FILE) && (!load_pending(&p) ||
            (strcmp(p.phase, "confirming") && strcmp(p.phase, "cleaning")))) goto done;
        ok = finish_snapshot();
    }
done:
    global_unlock(lock);
    if (!ok) syslog(LOG_ERR, "r3g-ui: boot recovery failed; rollback files and marker retained");
    return ok ? 0 : 1;
}
