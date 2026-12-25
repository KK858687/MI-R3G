/* SPDX-License-Identifier: GPL-2.0-only */
#include "r3g.h"
#include <uci.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int64_t sys_number(const char *path)
{
    char buf[80], *end;
    long long value;
    if (!read_text(path, buf, sizeof(buf))) return 0;
    errno = 0;
    value = strtoll(buf, &end, 10);
    if (errno || end == buf || value < 0) return 0;
    while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n') end++;
    return *end ? 0 : value;
}

static json_object *addresses(json_object *status, const char *key)
{
    json_object *out = json_object_new_array();
    json_object *source = jget(status, key);
    if (!source || !json_object_is_type(source, json_type_array)) return out;
    size_t count = json_object_array_length(source);
    for (size_t i = 0; i < count && i < 16; i++) {
        const char *a = jstr(json_object_array_get_idx(source, i), "address");
        if (*a) json_object_array_add(out, json_object_new_string(a));
    }
    return out;
}

static json_object *interface_info(const char *name)
{
    json_object *out = json_object_new_object();
    char object[80];
    snprintf(object, sizeof(object), "network.interface.%s", name);
    json_object *s = ubus_call(object, "status");
    add_bool(out, "up", jbool(s, "up", false));
    add_string(out, "proto", jstr(s, "proto"));
    add_string(out, "device", *jstr(s, "l3_device") ? jstr(s, "l3_device") : jstr(s, "device"));
    add_int(out, "uptime", json_object_get_int64(jget(s, "uptime")));
    json_object_object_add(out, "ipv4", addresses(s, "ipv4-address"));
    json_object_object_add(out, "ipv6", addresses(s, "ipv6-address"));
    if (s) json_object_put(s);
    return out;
}

static json_object *traffic(void)
{
    json_object *out = json_object_new_array();
    DIR *d = opendir("/sys/class/net");
    struct dirent *entry;
    unsigned count = 0;
    if (!d) return out;
    while ((entry = readdir(d)) && count < 24) {
        const char *name = entry->d_name;
        char path[256];
        if (*name == '.' || !strcmp(name, "lo") || strlen(name) > 31 || strchr(name, '/')) continue;
        json_object *item = json_object_new_object();
        add_string(item, "name", name);
        snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/rx_bytes", name);
        add_int(item, "rx_bytes", sys_number(path));
        snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/tx_bytes", name);
        add_int(item, "tx_bytes", sys_number(path));
        json_object_array_add(out, item);
        count++;
    }
    closedir(d);
    return out;
}

enum {
    MAX_CLIENT_CONFIG_BYTES = 256 * 1024,
    MAX_CLIENT_CONFIG_SECTIONS = 4096,
    MAX_CLIENT_SERVERS = 32,
    MAX_CLIENT_RESERVATIONS = 256
};

struct client_server {
    const char *interface;
    uint32_t address, mask;
};

struct client_reservation {
    const char *mac, *ip, *name;
    bool present;
};

struct client_config {
    struct uci_context *ctx;
    struct client_server servers[MAX_CLIENT_SERVERS];
    struct client_reservation reservations[MAX_CLIENT_RESERVATIONS];
    size_t server_count, reservation_count;
};

static bool client_config_same(const struct stat *before, const struct stat *after)
{
    return S_ISREG(after->st_mode) && before->st_dev == after->st_dev &&
           before->st_ino == after->st_ino && before->st_size == after->st_size &&
           before->st_mtim.tv_sec == after->st_mtim.tv_sec &&
           before->st_mtim.tv_nsec == after->st_mtim.tv_nsec &&
           before->st_ctim.tv_sec == after->st_ctim.tv_sec &&
           before->st_ctim.tv_nsec == after->st_ctim.tv_nsec;
}

static bool client_config_unchanged(const char *path, const struct stat *before)
{
    struct stat after;
    return lstat(path, &after) == 0 && client_config_same(before, &after);
}

static bool client_config_read(const char *path, char **text, struct stat *image)
{
    struct stat after;
    size_t size, used = 0;
    char *buffer = NULL, extra;
    bool ok = false;
    ssize_t n;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    *text = NULL;
    if (fd < 0) return false;
    if (fstat(fd, image) || !S_ISREG(image->st_mode) || image->st_size <= 0 ||
        image->st_size > MAX_CLIENT_CONFIG_BYTES) goto done;
    size = (size_t)image->st_size;
    buffer = malloc(size + 1);
    if (!buffer) goto done;
    while (used < size) {
        n = read(fd, buffer + used, size - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) goto done;
        used += (size_t)n;
    }
    do { n = read(fd, &extra, 1); } while (n < 0 && errno == EINTR);
    if (n || memchr(buffer, '\0', size) || fstat(fd, &after) ||
        !client_config_same(image, &after) || !client_config_unchanged(path, image))
        goto done;
    buffer[size] = 0;
    ok = true;
done:
    if (close(fd)) ok = false;
    if (!ok) { free(buffer); return false; }
    *text = buffer;
    return true;
}

static bool client_config_import(struct uci_context *ctx, char *text,
                                 const char *name, struct uci_package **package)
{
    FILE *stream = fmemopen(text, strlen(text), "r");
    bool ok;
    if (!stream) return false;
    ok = uci_import(ctx, stream, name, package, true) == UCI_OK;
    if (fclose(stream)) ok = false;
    return ok;
}

static const char *client_option(struct uci_context *ctx, struct uci_section *section,
                                 const char *key, const char *fallback)
{
    struct uci_option *value = uci_lookup_option(ctx, section, key);
    return !value ? fallback : value->type == UCI_TYPE_STRING ? value->v.string : NULL;
}

static bool client_option_bool(struct uci_context *ctx, struct uci_section *section,
                               const char *key, bool fallback, bool *out)
{
    const char *value = client_option(ctx, section, key, NULL);
    if (!value) {
        if (uci_lookup_option(ctx, section, key)) return false;
        *out = fallback;
        return true;
    }
    if (!strcmp(value, "1") || !strcmp(value, "true") ||
        !strcmp(value, "yes") || !strcmp(value, "on")) *out = true;
    else if (!strcmp(value, "0") || !strcmp(value, "false") ||
             !strcmp(value, "no") || !strcmp(value, "off")) *out = false;
    else return false;
    return true;
}

static uint32_t client_ipv4_number(const char *ip)
{
    struct in_addr address;
    return inet_pton(AF_INET, ip, &address) == 1 ? ntohl(address.s_addr) : 0;
}

static bool client_config_bounded(struct uci_package *package)
{
    struct uci_element *element;
    size_t count = 0;
    uci_foreach_element(&package->sections, element)
        if (++count > MAX_CLIENT_CONFIG_SECTIONS) return false;
    return true;
}

static bool client_servers(struct client_config *config, struct uci_package *dhcp,
                            struct uci_package *network)
{
    struct uci_context *ctx = config->ctx;
    struct uci_element *element;
    uci_foreach_element(&dhcp->sections, element) {
        struct uci_section *pool = uci_to_section(element), *interface;
        const char *binding, *proto, *ip, *mask, *dhcpv4;
        bool ignored, disabled;
        if (strcmp(pool->type, "dhcp") ||
            !client_option_bool(ctx, pool, "ignore", false, &ignored) || ignored ||
            !client_option_bool(ctx, pool, "disabled", false, &disabled) || disabled)
            continue;
        dhcpv4 = client_option(ctx, pool, "dhcpv4", "");
        binding = client_option(ctx, pool, "interface", "");
        if (!dhcpv4 || (*dhcpv4 && strcmp(dhcpv4, "server")) ||
            !binding || !v_identifier(binding) ||
            !(interface = uci_lookup_section(ctx, network, binding)) ||
            strcmp(interface->type, "interface") ||
            !client_option_bool(ctx, interface, "disabled", false, &disabled) || disabled)
            continue;
        proto = client_option(ctx, interface, "proto", "");
        ip = client_option(ctx, interface, "ipaddr", "");
        mask = client_option(ctx, interface, "netmask", "");
        if (!proto || strcmp(proto, "static") || !v_lan_pair(ip, mask)) continue;
        if (config->server_count >= MAX_CLIENT_SERVERS) return false;
        struct client_server *server = &config->servers[config->server_count++];
        server->interface = binding;
        server->address = client_ipv4_number(ip);
        server->mask = client_ipv4_number(mask);
    }
    return true;
}

static const char *client_interface(const struct client_config *config, const char *ip)
{
    const char *found = "";
    uint32_t address = client_ipv4_number(ip);
    for (size_t i = 0; i < config->server_count; i++) {
        const struct client_server *server = &config->servers[i];
        if ((address & server->mask) != (server->address & server->mask)) continue;
        /* Overlapping servers on different interfaces are not an attribution. */
        if (*found && strcmp(found, server->interface)) return "";
        found = server->interface;
    }
    return found;
}

static bool client_reservation_add(struct client_config *config, const char *mac,
                                   const char *ip, const char *name)
{
    if (!v_mac(mac)) return true;
    for (size_t i = 0; i < config->reservation_count; i++) {
        const struct client_reservation *host = &config->reservations[i];
        if (!strcasecmp(host->mac, mac) && !strcmp(host->ip, ip)) return true;
    }
    if (config->reservation_count >= MAX_CLIENT_RESERVATIONS) return false;
    struct client_reservation *host = &config->reservations[config->reservation_count++];
    host->mac = mac;
    host->ip = ip;
    host->name = name;
    return true;
}

static bool client_reservations(struct client_config *config, struct uci_package *dhcp)
{
    struct uci_context *ctx = config->ctx;
    struct uci_element *element;
    uci_foreach_element(&dhcp->sections, element) {
        struct uci_section *section = uci_to_section(element);
        struct uci_option *mac;
        const char *ip, *name;
        uint32_t address;
        bool enabled, usable = true;
        if (strcmp(section->type, "host") ||
            !client_option_bool(ctx, section, "enable", true, &enabled) || !enabled)
            continue;
        ip = client_option(ctx, section, "ip", "");
        name = client_option(ctx, section, "name", "");
        mac = uci_lookup_option(ctx, section, "mac");
        if (!v_ipv4(ip) || !v_clean_string(name, 0, 255) || !mac) continue;
        address = client_ipv4_number(ip);
        if (!(address >> 24) || (address >> 24) == 127 || (address >> 24) >= 224)
            continue;
        for (size_t i = 0; i < config->server_count; i++) {
            const struct client_server *server = &config->servers[i];
            uint32_t network = server->address & server->mask;
            if ((address & server->mask) == network &&
                (address == network || address == (network | ~server->mask) ||
                 address == server->address)) usable = false;
        }
        if (!usable) continue;
        if (mac->type == UCI_TYPE_STRING) {
            if (!client_reservation_add(config, mac->v.string, ip, name)) return false;
        } else if (mac->type == UCI_TYPE_LIST) {
            struct uci_element *entry;
            uci_foreach_element(&mac->v.list, entry)
                if (!client_reservation_add(config, entry->name, ip, name)) return false;
        }
    }
    return true;
}

static struct client_config *client_config_load(void)
{
    char *dhcp_text = NULL, *network_text = NULL;
    struct stat dhcp_image, network_image;
    struct client_config *config = NULL;
    struct uci_package *dhcp = NULL, *network = NULL;
    int lock = global_lock();
    bool ok;
    if (lock < 0) return NULL;
    /* Snapshot committed, fixed files while writers are excluded. Parsing is
     * outside the lock; libuci never reopens paths or imports pending deltas. */
    ok = client_config_read("/etc/config/dhcp", &dhcp_text, &dhcp_image) &&
         client_config_read("/etc/config/network", &network_text, &network_image) &&
         client_config_unchanged("/etc/config/dhcp", &dhcp_image) &&
         client_config_unchanged("/etc/config/network", &network_image);
    global_unlock(lock);
    if (!ok || !(config = calloc(1, sizeof(*config))) ||
        !(config->ctx = uci_alloc_context())) goto fail;
    config->ctx->flags |= UCI_FLAG_STRICT;
    if (!client_config_import(config->ctx, dhcp_text, "dhcp", &dhcp) ||
        !client_config_import(config->ctx, network_text, "network", &network) ||
        !client_config_bounded(dhcp) || !client_config_bounded(network) ||
        !client_servers(config, dhcp, network) || !client_reservations(config, dhcp))
        goto fail;
    free(dhcp_text);
    free(network_text);
    return config;
fail:
    free(dhcp_text);
    free(network_text);
    if (config) {
        if (config->ctx) uci_free_context(config->ctx);
        free(config);
    }
    return NULL;
}

static bool client_pair_present(json_object *rows, const char *mac, const char *ip)
{
    for (size_t i = 0; i < json_object_array_length(rows); i++) {
        json_object *row = json_object_array_get_idx(rows, i);
        if (!strcasecmp(jstr(row, "mac"), mac) && !strcmp(jstr(row, "ip"), ip))
            return true;
    }
    return false;
}

static void clients_enrich(json_object *rows)
{
    struct client_config *config = client_config_load();
    if (!config) return;
    for (size_t i = 0; i < json_object_array_length(rows); i++) {
        json_object *row = json_object_array_get_idx(rows, i);
        const char *mac = jstr(row, "mac"), *ip = jstr(row, "ip");
        add_string(row, "interface", client_interface(config, ip));
        for (size_t j = 0; j < config->reservation_count; j++) {
            struct client_reservation *host = &config->reservations[j];
            if (strcasecmp(mac, host->mac) || strcmp(ip, host->ip)) continue;
            host->present = true;
            add_string(row, "status", "static");
        }
        /* A reservation is a lease kind, not evidence of permanence or reachability.
         * In particular, preserve the runtime file's absolute expiry unchanged. */
    }
    for (size_t i = 0; i < config->reservation_count &&
         json_object_array_length(rows) < 256; i++) {
        const struct client_reservation *host = &config->reservations[i];
        json_object *row;
        if (host->present) continue;
        row = json_object_new_object();
        if (!row) break;
        add_string(row, "mac", host->mac);
        add_string(row, "ip", host->ip);
        add_string(row, "name", host->name);
        add_string(row, "interface", client_interface(config, host->ip));
        add_string(row, "status", "static");
        /* No runtime lease means its expiry is unknown, not infinite. */
        json_object_object_add(row, "expires", NULL);
        json_object_array_add(rows, row);
    }
    uci_free_context(config->ctx);
    free(config);
}

static json_object *clients(void)
{
    enum { MAX_LEASE_BYTES = 256 * 1024, MAX_LEASE_LINES = 4096 };
    char line[512];
    struct stat st;
    json_object *out = json_object_new_array();
    int fd = open("/tmp/dhcp.leases", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    FILE *f;
    size_t bytes = 0;
    unsigned count = 0, scanned = 0;
    if (fd < 0) goto enrich;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        st.st_size > MAX_LEASE_BYTES) { close(fd); goto enrich; }
    f = fdopen(fd, "r");
    if (!f) { close(fd); goto enrich; }
    while (count < 256 && scanned++ < MAX_LEASE_LINES &&
           bytes < MAX_LEASE_BYTES && fgets(line, sizeof(line), f)) {
        char expiry[32], mac[32], ip[64], name[256], *end;
        size_t length = strlen(line);
        long long expires;
        bytes += length;
        if (bytes > MAX_LEASE_BYTES) break;
        /* Never interpret a tail fragment of an overlong lease as a new row. */
        if (!strchr(line, '\n') && !feof(f)) {
            int ch;
            while (bytes < MAX_LEASE_BYTES && (ch = fgetc(f)) != EOF) {
                bytes++;
                if (ch == '\n') break;
            }
            continue;
        }
        if (sscanf(line, "%31s %31s %63s %255s", expiry, mac, ip, name) != 4 ||
            !v_mac(mac) || !v_ipv4(ip)) continue;
        errno = 0;
        expires = strtoll(expiry, &end, 10);
        if (errno || end == expiry || *end || expires < 0) continue;
        if (client_pair_present(out, mac, ip)) continue;
        json_object *item = json_object_new_object();
        if (!item) break;
        add_string(item, "mac", mac);
        add_string(item, "ip", ip);
        add_string(item, "name", strcmp(name, "*") ? name : "");
        add_int(item, "expires", expires);
        add_string(item, "interface", "");
        add_string(item, "status", "dynamic");
        json_object_array_add(out, item);
        count++;
    }
    fclose(f);
enrich:
    clients_enrich(out);
    return out;
}

json_object *status_get(struct api_error *e)
{
    json_object *sys = ubus_call("system", "info");
    json_object *board = ubus_call("system", "board");
    if (!sys || !board) {
        if (sys) json_object_put(sys);
        if (board) json_object_put(board);
        set_error(e, 503, "STATUS_UNAVAILABLE", "设备状态服务暂不可用，请检查 ubus/netifd。");
        return NULL;
    }
    json_object *out = json_object_new_object();
    add_string(out, "hostname", jstr(board, "hostname"));
    add_string(out, "model", jstr(board, "model"));
    add_string(out, "board", jstr(board, "board_name"));
    add_string(out, "firmware", jstr(jget(board, "release"), "description"));
    add_string(out, "kernel", jstr(board, "kernel"));
    add_int(out, "uptime", json_object_get_int64(jget(sys, "uptime")));
    add_int(out, "localtime", json_object_get_int64(jget(sys, "localtime")));
    json_object *loads = json_object_new_array(), *raw = jget(sys, "load");
    for (size_t i = 0; i < 3; i++) {
        double value = raw && json_object_is_type(raw, json_type_array) ?
            json_object_get_double(json_object_array_get_idx(raw, i)) / 65536.0 : 0;
        json_object_array_add(loads, json_object_new_double(value));
    }
    json_object_object_add(out, "load", loads);
    json_object *mem = json_object_new_object();
    add_int(mem, "total", json_object_get_int64(jget(jget(sys, "memory"), "total")));
    add_int(mem, "free", json_object_get_int64(jget(jget(sys, "memory"), "free")));
    char meminfo[8192];
    int64_t available = 0;
    if (read_text("/proc/meminfo", meminfo, sizeof(meminfo))) {
        const char *p = strstr(meminfo, "MemAvailable:");
        if (p) {
            char *end;
            long long kb;
            errno = 0;
            kb = strtoll(p + strlen("MemAvailable:"), &end, 10);
            if (!errno && kb >= 0 && kb <= INT64_MAX / 1024 &&
                !strncmp(end, " kB", 3)) available = kb * 1024;
        }
    }
    add_int(mem, "available", available);
    json_object_object_add(out, "memory", mem);
    json_object *wan = interface_info("wan"), *wan6 = interface_info("wan6");
    json_object *v6 = jget(wan6, "ipv6");
    if (v6 && json_object_array_length(v6))
        json_object_object_add(wan, "ipv6", json_object_get(v6));
    json_object_object_add(out, "wan", wan);
    json_object_put(wan6);
    json_object_object_add(out, "lan", interface_info("lan"));
    json_object_object_add(out, "clients", clients());
    json_object_object_add(out, "interfaces", traffic());
    json_object *ct = json_object_new_object();
    add_int(ct, "count", sys_number("/proc/sys/net/netfilter/nf_conntrack_count"));
    add_int(ct, "max", sys_number("/proc/sys/net/netfilter/nf_conntrack_max"));
    json_object_object_add(out, "conntrack", ct);
    json_object_put(sys);
    json_object_put(board);
    return out;
}

json_object *logs_get(struct api_error *e)
{
    char *buffer = calloc(1, 32768);
    if (!buffer) { set_error(e, 503, "MEMORY", "内存不足。"); return NULL; }
    const char *args[] = { "/sbin/logread", "-l", "150", NULL };
    int result = run_command(args, buffer, 32768, 3);
    if (result && result != -2) {
        free(buffer);
        set_error(e, 503, "LOG_UNAVAILABLE", "无法读取系统日志。");
        return NULL;
    }
    if (result == -2) {
        char *last = strrchr(buffer, '\n');
        if (last) last[1] = 0;
        else buffer[0] = 0;
    }
    json_object *out = json_object_new_object(), *lines = json_object_new_array();
    char *save = NULL;
    unsigned count = 0;
    for (char *line = strtok_r(buffer, "\n", &save); line && count < 150; line = strtok_r(NULL, "\n", &save)) {
        if (strlen(line) > 2048) line[2048] = 0;
        json_object_array_add(lines, json_object_new_string(line));
        count++;
    }
    json_object_object_add(out, "lines", lines);
    add_bool(out, "truncated", result == -2);
    free(buffer);
    return out;
}

json_object *clone_mac_get(const char *remote, struct api_error *e)
{
    char arp[8192], line[256], found[18] = "";
    const char *cursor;
    if (!v_ipv4(remote) || !read_text("/proc/net/arp", arp, sizeof(arp))) {
        set_error(e, 409, "mac_clone_unavailable",
                  "当前管理连接没有可读取的 IPv4 邻居记录。");
        return NULL;
    }
    cursor = strchr(arp, '\n');
    if (!cursor) {
        set_error(e, 503, "mac_clone_unavailable", "无法读取局域网邻居表。");
        return NULL;
    }
    cursor++;
    while (*cursor) {
        size_t n = 0;
        char address[INET_ADDRSTRLEN], hardware_type[16], flags_text[16];
        char mac[18], mask[16], device[32], *end;
        unsigned long flags;
        while (cursor[n] && cursor[n] != '\n' && n < sizeof(line) - 1) n++;
        if (n == sizeof(line) - 1 && cursor[n] && cursor[n] != '\n') {
            set_error(e, 503, "mac_clone_unavailable", "邻居表包含超长记录。");
            return NULL;
        }
        memcpy(line, cursor, n);
        line[n] = 0;
        cursor += n + (cursor[n] == '\n');
        if (sscanf(line, "%15s %15s %15s %17s %15s %31s",
                   address, hardware_type, flags_text, mac, mask, device) != 6 ||
            strcmp(address, remote)) continue;
        errno = 0;
        flags = strtoul(flags_text, &end, 16);
        if (errno || end == flags_text || *end || (flags & 0x2) == 0 || !v_mac(mac))
            continue;
        if (*found && strcasecmp(found, mac)) {
            set_error(e, 409, "mac_clone_ambiguous",
                      "当前 IPv4 地址对应多个邻居 MAC，请手动填写。");
            return NULL;
        }
        snprintf(found, sizeof(found), "%s", mac);
    }
    if (!*found) {
        set_error(e, 409, "mac_clone_unavailable",
                  "当前管理客户端尚无完整的 IPv4 邻居 MAC 记录。");
        return NULL;
    }
    for (size_t i = 0; found[i]; i++)
        found[i] = (char)toupper((unsigned char)found[i]);
    json_object *out = json_object_new_object();
    if (!out) {
        set_error(e, 500, "out_of_memory", "无法创建 MAC 克隆响应。");
        return NULL;
    }
    add_string(out, "mac", found);
    return out;
}

static bool hex_byte(const char *s, unsigned char *out)
{
    unsigned value = 0;
    for (unsigned i = 0; i < 2; i++) {
        unsigned char c = (unsigned char)s[i];
        unsigned digit;
        if (c >= '0' && c <= '9') digit = c - '0';
        else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
        else return false;
        value = value * 16 + digit;
    }
    *out = (unsigned char)value;
    return true;
}

json_object *route_table_get(struct api_error *e)
{
    enum { MAX_ROUTE_TEXT = 65536, MAX_ROUTE_ROWS = 256 };
    char *v4 = calloc(1, MAX_ROUTE_TEXT), *v6 = calloc(1, MAX_ROUTE_TEXT);
    json_object *root = NULL, *ipv4 = NULL, *ipv6 = NULL;
    unsigned count4 = 0, count6 = 0;
    if (!v4 || !v6) goto memory;
    if (!read_text("/proc/net/route", v4, MAX_ROUTE_TEXT) ||
        !read_text("/proc/net/ipv6_route", v6, MAX_ROUTE_TEXT)) {
        set_error(e, 503, "route_table_unavailable", "无法读取内核 IPv4/IPv6 路由表。");
        goto done;
    }
    root = json_object_new_object();
    ipv4 = json_object_new_array();
    ipv6 = json_object_new_array();
    if (!root || !ipv4 || !ipv6) goto memory;
    for (char *save = NULL, *line = strtok_r(v4, "\n", &save);
         line; line = strtok_r(NULL, "\n", &save)) {
        char iface[32], dst[9], gateway[9], flags[9], mask[9];
        unsigned ref, use, metric, mtu, window, irtt;
        unsigned long destination, next_hop, netmask;
        unsigned char bytes[4];
        char target_text[INET_ADDRSTRLEN], mask_text[INET_ADDRSTRLEN], gateway_text[INET_ADDRSTRLEN];
        json_object *item;
        if (sscanf(line, "%31s %8s %8s %8s %u %u %u %8s %u %u %u",
                   iface, dst, gateway, flags, &ref, &use, &metric, mask, &mtu, &window, &irtt) != 11 ||
            sscanf(dst, "%lx", &destination) != 1 ||
            sscanf(gateway, "%lx", &next_hop) != 1 ||
            sscanf(mask, "%lx", &netmask) != 1 || count4 >= MAX_ROUTE_ROWS) continue;
        (void)ref; (void)use; (void)mtu; (void)window; (void)irtt;
        if (strlen(dst) != 8 || strlen(gateway) != 8 || strlen(mask) != 8) continue;
        bytes[0] = destination & 0xff; bytes[1] = (destination >> 8) & 0xff;
        bytes[2] = (destination >> 16) & 0xff; bytes[3] = (destination >> 24) & 0xff;
        if (!inet_ntop(AF_INET, bytes, target_text, sizeof(target_text))) continue;
        bytes[0] = netmask & 0xff; bytes[1] = (netmask >> 8) & 0xff;
        bytes[2] = (netmask >> 16) & 0xff; bytes[3] = (netmask >> 24) & 0xff;
        if (!inet_ntop(AF_INET, bytes, mask_text, sizeof(mask_text))) continue;
        bytes[0] = next_hop & 0xff; bytes[1] = (next_hop >> 8) & 0xff;
        bytes[2] = (next_hop >> 16) & 0xff; bytes[3] = (next_hop >> 24) & 0xff;
        if (!inet_ntop(AF_INET, bytes, gateway_text, sizeof(gateway_text))) continue;
        item = json_object_new_object();
        add_string(item, "protocol", "kernel");
        add_string(item, "target", target_text);
        add_string(item, "mask", mask_text);
        add_string(item, "distance", "—");
        add_int(item, "metric", metric);
        add_string(item, "gateway", gateway_text);
        add_string(item, "interface", iface);
        json_object_array_add(ipv4, item);
        count4++;
    }
    for (char *save = NULL, *line = strtok_r(v6, "\n", &save);
         line; line = strtok_r(NULL, "\n", &save)) {
        char dst[33], prefix[3], source[33], source_prefix[3], next_hop[33], metric[9], ref[9], use[9], flags[9], iface[32];
        unsigned char bytes[16];
        char target_text[INET6_ADDRSTRLEN], gateway_text[INET6_ADDRSTRLEN];
        unsigned long metric_value;
        unsigned prefix_value;
        char prefix_text[4];
        json_object *item;
        if (sscanf(line, "%32s %2s %32s %2s %32s %8s %8s %8s %8s %31s",
                   dst, prefix, source, source_prefix, next_hop, metric, ref, use, flags, iface) != 10 ||
            strlen(dst) != 32 || strlen(next_hop) != 32 || count6 >= MAX_ROUTE_ROWS) continue;
        (void)source; (void)source_prefix; (void)ref; (void)use; (void)flags;
        if (sscanf(metric, "%lx", &metric_value) != 1 ||
            sscanf(prefix, "%x", &prefix_value) != 1 || prefix_value > 128) continue;
        bool valid = true;
        for (size_t i = 0; i < 16; i++) if (!hex_byte(dst + i * 2, &bytes[i])) valid = false;
        if (!valid || !inet_ntop(AF_INET6, bytes, target_text, sizeof(target_text))) continue;
        valid = true;
        for (size_t i = 0; i < 16; i++) if (!hex_byte(next_hop + i * 2, &bytes[i])) valid = false;
        if (!valid || !inet_ntop(AF_INET6, bytes, gateway_text, sizeof(gateway_text))) continue;
        item = json_object_new_object();
        add_string(item, "protocol", "kernel");
        add_string(item, "target", target_text);
        snprintf(prefix_text, sizeof(prefix_text), "%u", prefix_value);
        add_string(item, "mask", prefix_text);
        add_string(item, "distance", "—");
        add_int(item, "metric", metric_value);
        add_string(item, "gateway", gateway_text);
        add_string(item, "interface", iface);
        json_object_array_add(ipv6, item);
        count6++;
    }
    json_object_object_add(root, "ipv4", ipv4);
    json_object_object_add(root, "ipv6", ipv6);
    ipv4 = ipv6 = NULL;
    goto done;
memory:
    if (e && !e->status) set_error(e, 503, "memory", "内存不足，无法读取路由表。");
done:
    if (ipv4) json_object_put(ipv4);
    if (ipv6) json_object_put(ipv6);
    free(v4); free(v6);
    if (e && e->status && root) { json_object_put(root); root = NULL; }
    return root;
}
