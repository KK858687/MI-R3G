/* SPDX-License-Identifier: GPL-2.0-only */
/* Included after the NAT policy and shared IP group readers in config.c. */
#include <net/if.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>

#define UPNP_CONFIG "/etc/config/upnpd"
#define UPNP_INIT "/etc/init.d/miniupnpd"
#define UPNP_HTTP_PORT 5000
#define UPNP_FIRST_DYNAMIC_PORT 1024
#define UPNP_TEXT_IMPL(n) #n
#define UPNP_TEXT(n) UPNP_TEXT_IMPL(n)
#define UPNP_LEASE "/var/run/miniupnpd.leases"
#define UPNP_SOCKET "/var/run/r3g-upnp.sock"
#define UPNP_GRANTS R3G_RUNTIME "/upnp-grants"
#define UPNP_MAX_MAPPINGS 128
#define UPNP_MAX_POLICIES 16
#define UPNP_MAX_RANGES 16
#define UPNP_MAX_ACL 1024
#define UPNP_ACL_PACKET_MAX 65535U
#define UPNP_ACL_TTL 25
#define UPNP_CLOCK_MIN 1704067200
#define UPNP_CONFIG_CAPACITY (128U * 1024U)
#define UPNP_ALL_START "0.0.0.0"
#define UPNP_ALL_END "255.255.255.255"

struct upnp_range { uint32_t first, last; };
struct upnp_hosts {
    struct upnp_range ranges[UPNP_MAX_POLICIES * MAX_NAT_POLICY_ADDRESSES * 4];
    size_t count;
};
static const char *const upnp_keys[] = {
    "enabled", "excluded_ports", "allowed_start", "allowed_end", "default_line",
    "line_detection", "scheduled_restart", "restart_day",
    "restart_time", "policies", NULL
};

static bool upnp_installed(void)
{
    return access("/usr/sbin/miniupnpd", X_OK) == 0 && access(UPNP_INIT, X_OK) == 0 &&
           access("/usr/share/miniupnpd/firewall4.include", X_OK) == 0 &&
           access("/usr/share/nftables.d/table-post/20-miniupnpd.nft", R_OK) == 0;
}

static int upnp_service(const char *operation)
{
    const char *const argv[] = { UPNP_INIT, operation, NULL };
    return run_command(argv, NULL, 0, !strcmp(operation, "running") ? 3 : 15);
}

static json_object *get_upnp_capability(void)
{
    bool installed = upnp_installed();
    json_object *out = json_object_new_object();
    add_bool(out, "supported", installed);
    add_bool(out, "installed", installed);
    add_string(out, "status", installed ? "installed" : "unsupported");
    return out;
}

static bool upnp_port_range(const char *s, struct upnp_range *range)
{
    unsigned values[2] = {0, 0};
    unsigned parts = 0, digits = 0;
    if (!s || *s < '1' || *s > '9') return false;
    for (; *s; s++) {
        if (*s == '-' && !parts && digits && s[1] >= '1' && s[1] <= '9') {
            parts = 1;
            digits = 0;
        } else if (*s >= '0' && *s <= '9' && ++digits <= 5) {
            values[parts] = values[parts] * 10 + (unsigned)(*s - '0');
        } else return false;
    }
    if (!parts) values[1] = values[0];
    if (values[1] > 65535 || values[1] < values[0] || (parts && values[1] == values[0])) return false;
    *range = (struct upnp_range){ values[0], values[1] };
    return true;
}

static bool upnp_ranges_cover(const struct upnp_range *ranges, size_t count, uint32_t low, uint32_t high)
{
    /* Each pass crosses at least one range, regardless of its port count. */
    while (low <= high) {
        uint32_t next = low;
        for (size_t i = 0; i < count; i++)
            if (ranges[i].first <= low && ranges[i].last >= next) next = ranges[i].last + 1;
        if (next == low) return false;
        low = next;
    }
    return true;
}

static bool upnp_ports_excluded(json_object *settings, uint32_t low, uint32_t high)
{
    json_object *ports = jget(settings, "excluded_ports");
    struct upnp_range ranges[UPNP_MAX_RANGES];
    size_t count = json_object_array_length(ports);
    if (count > UPNP_MAX_RANGES) return false;
    for (size_t i = 0; i < count; i++)
        if (!upnp_port_range(json_object_get_string(json_object_array_get_idx(ports, i)), &ranges[i])) return false;
    return upnp_ranges_cover(ranges, count, low, high);
}

static bool upnp_port_excluded(json_object *settings, unsigned port)
{
    /* The generated permits start at 1024. */
    return port < UPNP_FIRST_DYNAMIC_PORT || upnp_ports_excluded(settings, port, port);
}

/* The saved ACL may differ from the metadata. Leading unconditional denies
 * must cover the range before any entry that could permit a port in it. */
static bool upnp_native_ports_excluded(struct uci_context *ctx, uint32_t low, uint32_t high)
{
    struct uci_package *pkg = uci_lookup_package(ctx, "upnpd");
    struct uci_element *el;
    struct upnp_range ranges[UPNP_MAX_RANGES + 1];
    size_t count = 0;
    if (!pkg) return false;
    uci_foreach_element(&pkg->sections, el) {
        struct uci_section *section = uci_to_section(el);
        if (strcmp(section->type, "perm_rule")) continue;
        const char *ports = option(ctx, section, "ext_ports", "");
        uint64_t first = 0, last = 65535;
        char canonical[12];
        if (strcmp(ports, "0-65535") && !nat_port_range(ports, &first, &last)) break;
        /* The generated ACL uses n-n even for a single-port exclusion. */
        snprintf(canonical, sizeof(canonical), "%hu-%hu", (unsigned short)first, (unsigned short)last);
        if (strcmp(ports, canonical)) break;
        if (first > high || last < low) continue;
        if (count == sizeof(ranges) / sizeof(*ranges) ||
            strcmp(option(ctx, section, "action", ""), "deny") ||
            strcmp(option(ctx, section, "int_addr", ""), "0.0.0.0/0") ||
            strcmp(option(ctx, section, "int_ports", ""), "0-65535")) break;
        ranges[count++] = (struct upnp_range){(uint32_t)first, (uint32_t)last};
        if (first <= low && last >= high) return true;
    }
    return upnp_ranges_cover(ranges, count, low, high);
}

static bool upnp_ipv4_range(const char *s, struct upnp_range *range)
{
    char canonical[19], address[19], *slash;
    unsigned prefix = 32;
    if (s && strchr(s, '-')) {
        if (!nat_policy_group_range(s, &range->first, &range->last)) return false;
        unsigned first = range->first >> 24, last = range->last >> 24;
        return first && first != 127 && last != 127 && last < 224 && range->first < range->last;
    }
    if (!s || !nat_policy_cidr(s, canonical) || strcmp(s, canonical)) return false;
    memcpy(address, canonical, strlen(canonical) + 1);
    slash = strchr(address, '/');
    if (slash) {
        *slash++ = '\0';
        prefix = (unsigned)atoi(slash);
    }
    if (!prefix || !ipv4_unicast(address)) return false;
    range->first = ipv4_number(address);
    range->last = prefix == 32 ? range->first : range->first | (UINT32_MAX >> prefix);
    return true;
}

struct upnp_mapping {
    char line[5];
    char protocol[4], remote[INET_ADDRSTRLEN], internal[INET_ADDRSTRLEN];
    unsigned external_port, internal_port;
    long long created;
    char description[257];
};

struct upnp_socket {
    int fd;
    char local[sizeof(((struct sockaddr_un *)0)->sun_path)];
};

static int upnp_hex_digit(unsigned char c);

static void upnp_socket_close(struct upnp_socket *sock)
{
    if (sock->fd < 0) return;
    close(sock->fd);
    if (sock->local[0]) unlink(sock->local);
    sock->fd = -1;
}

static bool upnp_socket_open(struct upnp_socket *sock)
{
    struct sockaddr_un local = { .sun_family = AF_UNIX }, server = { .sun_family = AF_UNIX };
    struct stat st;
    char random[25];
    const int credentials = 1;
    mode_t oldmask;
    int bound;
    if (lstat(UPNP_SOCKET, &st) || !S_ISSOCK(st.st_mode) || st.st_uid != 0 ||
        (st.st_mode & 0777) != 0600 || !runtime_directory() || !random_hex(random, 12)) return false;
    snprintf(local.sun_path, sizeof(local.sun_path), R3G_RUNTIME "/upnp-%s", random);
    snprintf(server.sun_path, sizeof(server.sun_path), "%s", UPNP_SOCKET);
    sock->fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (sock->fd < 0) return false;
    oldmask = umask(0177);
    bound = bind(sock->fd, (struct sockaddr *)&local, sizeof(local));
    umask(oldmask);
    if (bound) goto failure;
    snprintf(sock->local, sizeof(sock->local), "%s", local.sun_path);
    if (setsockopt(sock->fd, SOL_SOCKET, SO_PASSCRED, &credentials, sizeof(credentials)) ||
        connect(sock->fd, (struct sockaddr *)&server, sizeof(server))) goto failure;
    return true;
failure:
    upnp_socket_close(sock);
    return false;
}

static bool upnp_request(struct upnp_socket *sock, const char *request, char *response,
                         size_t capacity, long long deadline)
{
    size_t len = strlen(request);
    long long remaining;
    struct pollfd pfd = { .fd = sock->fd, .events = POLLIN };
    struct iovec data = { .iov_base = response, .iov_len = capacity - 1 };
    union { struct cmsghdr aligned; char bytes[CMSG_SPACE(sizeof(struct ucred))]; } cred;
    struct msghdr msg = { .msg_iov = &data, .msg_iovlen = 1, .msg_control = cred.bytes,
                          .msg_controllen = sizeof(cred.bytes) };
    if (monotime_ms() >= deadline || send(sock->fd, request, len, MSG_NOSIGNAL) != (ssize_t)len) return false;
    remaining = deadline - monotime_ms();
    if (remaining <= 0 || poll(&pfd, 1, (int)remaining) != 1 || !(pfd.revents & POLLIN)) return false;
    ssize_t n = recvmsg(sock->fd, &msg, 0);
    if (n < 2 || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) || response[n - 1] != '\n' ||
        memchr(response, '\0', (size_t)n) || memchr(response, '\n', (size_t)n - 1)) return false;
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    if (c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS && c->cmsg_len == CMSG_LEN(sizeof(struct ucred))) {
        struct ucred peer;
        memcpy(&peer, CMSG_DATA(c), sizeof(peer));
        if (peer.uid == 0) {
            response[n - 1] = '\0';
            return true;
        }
    }
    return false;
}

static bool upnp_decode_description(const char *hex, char *out, size_t capacity)
{
    unsigned char raw[256];
    size_t length = strlen(hex), used = 0;
    if (!strcmp(hex, "-")) length = 0;
    if (length % 2 || length / 2 > sizeof(raw)) return false;
    for (size_t i = 0; i < length / 2; i++) {
        int a = upnp_hex_digit((unsigned char)hex[i * 2]), b = upnp_hex_digit((unsigned char)hex[i * 2 + 1]);
        if (a < 0 || b < 0) return false;
        raw[i] = (unsigned char)(16 * a + b);
    }
    length /= 2;
    for (size_t i = 0; i < length;) {
        unsigned char c = raw[i];
        size_t seq = c >= 0xc2 && c <= 0xdf ? 2 : c >= 0xe0 && c <= 0xef ? 3 : c >= 0xf0 && c <= 0xf4 ? 4 : 0;
        bool valid = seq && length - i >= seq;
        if (valid) {
            for (size_t n = 1; n < seq; n++) if ((raw[i + n] & 0xc0) != 0x80) valid = false;
            if ((c == 0xc2 && raw[i + 1] < 0xa0) || (c == 0xe0 && raw[i + 1] < 0xa0) ||
                (c == 0xed && raw[i + 1] >= 0xa0) || (c == 0xf0 && raw[i + 1] < 0x90) ||
                (c == 0xf4 && raw[i + 1] >= 0x90)) valid = false;
        }
        if (valid) {
            if (used + seq >= capacity) break;
            memcpy(out + used, raw + i, seq);
            used += seq;
            i += seq;
        } else {
            if (used + 1 >= capacity) break;
            out[used++] = c >= 32 && c < 127 ? (char)c : ' ';
            i++;
        }
    }
    out[used] = '\0';
    return true;
}

static bool upnp_mapping_fields(const struct upnp_mapping *m)
{
    return (!strcmp(m->protocol, "TCP") || !strcmp(m->protocol, "UDP")) &&
           m->external_port >= 1 && m->external_port <= 65535 &&
           m->internal_port >= 1 && m->internal_port <= 65535 && ipv4_unicast(m->internal) &&
           (!*m->remote || ipv4_unicast(m->remote));
}

static bool upnp_number(const char *s, uint64_t limit, uint64_t *out)
{
    uint64_t n = 0;
    if (!s || !*s) return false;
    for (; *s; s++) {
        unsigned digit = (unsigned)(*s - '0');
        if (digit > 9 || n > (limit - digit) / 10) return false;
        n = 10 * n + digit;
    }
    *out = n;
    return true;
}

static bool upnp_parse_mapping(char *response, struct upnp_mapping *out)
{
    char *fields[9], *cursor = response;
    size_t shift = !strncmp(response, "MAPPING2 ", 9) ? 1 : 0;
    uint64_t eport, iport, created;
    for (size_t i = 0; i < 8 + shift; i++)
        if (!(fields[i] = strsep(&cursor, " ")) || !*fields[i]) return false;
    const char *line = shift ? fields[1] : "wan";
    if (cursor || strcmp(fields[0], shift ? "MAPPING2" : "MAPPING") ||
        (strcmp(line, "wan") && strcmp(line, "wan2")) || strlen(fields[1 + shift]) >= sizeof(out->protocol) ||
        strlen(fields[3 + shift]) >= sizeof(out->remote) || strlen(fields[4 + shift]) >= sizeof(out->internal) ||
        !upnp_number(fields[2 + shift], 65535, &eport) || !upnp_number(fields[5 + shift], 65535, &iport) ||
        !upnp_number(fields[6 + shift], INT64_MAX, &created)) return false;
    snprintf(out->line, sizeof(out->line), "%s", line);
    snprintf(out->protocol, sizeof(out->protocol), "%s", fields[1 + shift]);
    snprintf(out->remote, sizeof(out->remote), "%s", strcmp(fields[3 + shift], "-") ? fields[3 + shift] : "");
    snprintf(out->internal, sizeof(out->internal), "%s", fields[4 + shift]);
    out->external_port = (unsigned)eport;
    out->internal_port = (unsigned)iport;
    out->created = (long long)created;
    return upnp_mapping_fields(out) && upnp_decode_description(fields[7 + shift], out->description, sizeof(out->description));
}

static bool upnp_list(struct upnp_socket *sock, struct upnp_mapping *mappings, size_t *count, bool *capped)
{
    long long deadline = monotime_ms() + 1200;
    char version[32];
    if (!upnp_request(sock, "PING\n", version, sizeof(version), deadline)) return false;
    bool legacy = !strcmp(version, "UPNP25");
    if (!legacy && strcmp(version, "UPNP28")) return false;
    for (size_t i = 0; i <= UPNP_MAX_MAPPINGS; i++) {
        char request[24], response[768];
        snprintf(request, sizeof(request), "%s %zu\n", legacy ? "LIST" : "LIST2", i);
        if (!upnp_request(sock, request, response, sizeof(response), deadline)) return false;
        if (!strcmp(response, "END")) { *count = i; *capped = false; return true; }
        if (i == UPNP_MAX_MAPPINGS) {
            struct upnp_mapping extra;
            if (!upnp_parse_mapping(response, &extra)) return false;
            *count = i;
            *capped = true;
            return true;
        }
        if (!upnp_parse_mapping(response, &mappings[i])) return false;
    }
    return false;
}

/* One IPv4 neighbor snapshot, restricted to the current primary LAN device.
 * A missing entry, STALE, DELAY, and an incomplete dump all mean unknown. */
static bool upnp_neighbors(const struct upnp_mapping *mappings, size_t count, int *states)
{
    struct { struct nlmsghdr hdr; struct ndmsg msg; } query = {0};
    struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
    json_object *lan = ubus_call("network.interface.lan", "status");
    const char *device = jstr(lan, "l3_device");
    unsigned index = device && *device && jbool(lan, "up", false) ? if_nametoindex(device) : 0;
    int fd;
    bool complete = false;
    long long deadline = monotime_ms() + 300;
    if (lan) json_object_put(lan);
    for (size_t i = 0; i < count; i++) states[i] = -1;
    if (!index || !count) return false;
    fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) return false;
    query.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(query.msg));
    query.hdr.nlmsg_type = RTM_GETNEIGH;
    query.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    query.hdr.nlmsg_seq = 1;
    query.msg.ndm_family = AF_INET;
    if (sendto(fd, &query, query.hdr.nlmsg_len, 0, (struct sockaddr *)&kernel, sizeof(kernel)) < 0) goto done;
    while (monotime_ms() < deadline) {
        union { struct nlmsghdr aligned; char bytes[16384]; } buffer;
        struct sockaddr_nl source = {0};
        struct iovec data = { .iov_base = buffer.bytes, .iov_len = sizeof(buffer.bytes) };
        struct msghdr packet = { .msg_name = &source, .msg_namelen = sizeof(source), .msg_iov = &data, .msg_iovlen = 1 };
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        long long left = deadline - monotime_ms();
        if (left <= 0 || poll(&pfd, 1, (int)left) != 1 || !(pfd.revents & POLLIN)) break;
        ssize_t size = recvmsg(fd, &packet, 0);
        if (source.nl_pid || size <= 0 || (packet.msg_flags & MSG_TRUNC)) break;
        int remaining = (int)size;
        for (struct nlmsghdr *hdr = &buffer.aligned;
             remaining >= (int)sizeof(*hdr) && NLMSG_OK(hdr, (unsigned)remaining) &&
             NLMSG_ALIGN(hdr->nlmsg_len) <= (unsigned)remaining; hdr = NLMSG_NEXT(hdr, remaining)) {
            if (hdr->nlmsg_seq != 1 || (hdr->nlmsg_flags & NLM_F_DUMP_INTR) || hdr->nlmsg_type == NLMSG_ERROR) goto done;
            if (hdr->nlmsg_type == NLMSG_DONE) {
                int result = 0;
                if (hdr->nlmsg_len >= NLMSG_LENGTH(sizeof(result))) memcpy(&result, NLMSG_DATA(hdr), sizeof(result));
                else if (hdr->nlmsg_len != NLMSG_LENGTH(0)) goto done;
                complete = result == 0;
                goto done;
            }
            if (hdr->nlmsg_type != RTM_NEWNEIGH || hdr->nlmsg_len < NLMSG_LENGTH(sizeof(struct ndmsg))) continue;
            const struct ndmsg *neighbor = NLMSG_DATA(hdr);
            int length = (int)hdr->nlmsg_len - (int)NLMSG_LENGTH(sizeof(*neighbor));
            if (neighbor->ndm_family != AF_INET || neighbor->ndm_ifindex != (int)index ||
                (neighbor->ndm_flags & NTF_PROXY) || neighbor->ndm_type != RTN_UNICAST) continue;
            const struct rtattr *attr = (const struct rtattr *)((const char *)neighbor + NLMSG_ALIGN(sizeof(*neighbor)));
            for (; RTA_OK(attr, length); attr = RTA_NEXT(attr, length)) {
                struct in_addr address;
                char text[INET_ADDRSTRLEN];
                if (attr->rta_type != NDA_DST || RTA_PAYLOAD(attr) != sizeof(address)) continue;
                memcpy(&address, RTA_DATA(attr), sizeof(address));
                if (!inet_ntop(AF_INET, &address, text, sizeof(text))) continue;
                for (size_t i = 0; i < count; i++) if (!strcmp(text, mappings[i].internal))
                    states[i] = neighbor->ndm_state == NUD_FAILED ? 1 : neighbor->ndm_state == NUD_REACHABLE ? 0 : -1;
            }
        }
        if (remaining) break;
    }
done:
    close(fd);
    if (!complete) for (size_t i = 0; i < count; i++) states[i] = -1;
    return complete;
}

static json_object *get_upnp_status(struct api_error *e)
{
    bool available = upnp_installed(), running = false, listed = false, can_cleanup = false, capped = false;
    const char *reason = "";
    struct upnp_socket sock = { .fd = -1 };
    struct upnp_mapping *mappings = NULL;
    size_t count = 0;
    int states[UPNP_MAX_MAPPINGS];
    json_object *out = json_object_new_object(), *rows = json_object_new_array();
    (void)e;
    if (!available) reason = "此固件未安装 miniupnpd-nftables。";
    else if (!(running = upnp_service("running") == 0)) reason = "UPnP 服务未运行。";
    else if (!upnp_socket_open(&sock)) reason = "UPnP 服务的本地状态接口不可用。";
    else if (!(mappings = calloc(UPNP_MAX_MAPPINGS, sizeof(*mappings))) ||
             !(listed = upnp_list(&sock, mappings, &count, &capped))) reason = "暂时无法读取 UPnP 映射。";
    if (listed && count) {
        can_cleanup = upnp_neighbors(mappings, count, states) && !capped;
        if (capped) reason = "仅显示前 128 条映射；请单独删除。";
        for (size_t i = 0; i < count; i++) {
            struct upnp_mapping *m = &mappings[i];
            json_object *row = json_object_new_object();
            add_string(row, "protocol", m->protocol);
            add_string(row, "line", m->line);
            add_int(row, "external_port", m->external_port);
            add_string(row, "remote_address", m->remote);
            add_string(row, "internal_address", m->internal);
            add_int(row, "internal_port", m->internal_port);
            json_object_object_add(row, "created", m->created > 0 ? json_object_new_int64(m->created) : NULL);
            add_string(row, "description", m->description);
            json_object_object_add(row, "offline", states[i] < 0 ? NULL : json_object_new_boolean(states[i] > 0));
            json_object_array_add(rows, row);
        }
    }
    upnp_socket_close(&sock);
    free(mappings);
    add_bool(out, "available", available);
    add_string(out, "reason", reason);
    add_bool(out, "running", running);
    json_object_object_add(out, "mappings", rows);
    add_bool(out, "can_delete", listed);
    add_bool(out, "can_cleanup", can_cleanup);
    return out;
}

static int upnp_remove_mapping(struct upnp_socket *sock, const struct upnp_mapping *m, long long deadline)
{
    char request[96], response[16];
    if (!strcmp(m->line, "wan2"))
        snprintf(request, sizeof(request), "DEL2 wan2 %s %u %s %s %u\n", m->protocol, m->external_port,
                 *m->remote ? m->remote : "-", m->internal, m->internal_port);
    else snprintf(request, sizeof(request), "DEL %s %u %s %s %u\n", m->protocol, m->external_port,
                  *m->remote ? m->remote : "-", m->internal, m->internal_port);
    if (!upnp_request(sock, request, response, sizeof(response), deadline)) return -1;
    if (!strcmp(response, "OK")) return 1;
    if (!strcmp(response, "STALE")) return 0;
    return -1;
}

static json_object *change_upnp_mapping(const char *action, json_object *body, struct api_error *e)
{
    static const char *const delete_keys[] = {"line", "protocol", "external_port", "remote_address", "internal_address", "internal_port", NULL};
    static const char *const cleanup_keys[] = {NULL};
    bool cleanup = !strcmp(action, "upnp.cleanup"), capped;
    size_t count = 0, removed = 0;
    struct upnp_mapping single = {0}, *mappings = NULL;
    struct upnp_socket sock = { .fd = -1 };
    json_object *out = NULL;
    int states[UPNP_MAX_MAPPINGS];
    if (!object_keys(body, cleanup ? cleanup_keys : delete_keys, e)) return NULL;
    if (!cleanup) {
        const char *line;
        if (!string_field(body, "line", "", &line, e) || (*line && strcmp(line, "wan") && strcmp(line, "wan2"))) {
            invalid(e, "Invalid UPnP service identity."); return NULL;
        }
        snprintf(single.line, sizeof(single.line), "%s", line);
        const char *protocol, *remote, *internal;
        int64_t external_port, internal_port;
        if (!string_field(body, "protocol", "", &protocol, e) || !string_field(body, "remote_address", "", &remote, e) ||
            !string_field(body, "internal_address", "", &internal, e) ||
            !int_field(body, "external_port", 0, &external_port, e) || !int_field(body, "internal_port", 0, &internal_port, e)) return NULL;
        if (strlen(protocol) >= sizeof(single.protocol) || strlen(remote) >= sizeof(single.remote) ||
            strlen(internal) >= sizeof(single.internal) || external_port < 1 || external_port > 65535 || internal_port < 1 || internal_port > 65535) {
            invalid(e, "Invalid UPnP mapping identity.");
            return NULL;
        }
        snprintf(single.protocol, sizeof(single.protocol), "%s", protocol);
        snprintf(single.remote, sizeof(single.remote), "%s", remote);
        snprintf(single.internal, sizeof(single.internal), "%s", internal);
        single.external_port = (unsigned)external_port;
        single.internal_port = (unsigned)internal_port;
        if (!upnp_mapping_fields(&single)) { invalid(e, "Invalid UPnP mapping identity."); return NULL; }
    }
    if (!upnp_installed() || !upnp_socket_open(&sock)) {
        fail(e, 409, "upnp_status_unavailable", "UPnP mapping management is unavailable.");
        return NULL;
    }
    if (cleanup) {
        mappings = calloc(UPNP_MAX_MAPPINGS, sizeof(*mappings));
        if (!mappings || !upnp_list(&sock, mappings, &count, &capped) || capped ||
            (count && !upnp_neighbors(mappings, count, states))) {
            fail(e, 409, "upnp_offline_unknown", "Could not verify which LAN hosts are offline; no mappings were deleted.");
            goto done;
        }
    } else {
        /* Legacy UI bodies lack a service field. Resolve the complete supplied
         * tuple only when exactly one service owns it; never guess a WAN. */
        if (!*single.line) {
            struct upnp_mapping *rows = calloc(UPNP_MAX_MAPPINGS, sizeof(*rows));
            size_t n = 0, matches = 0;
            bool more;
            if (!rows || !upnp_list(&sock, rows, &n, &more) || more) {
                free(rows); fail(e, 409, "upnp_status_unavailable", "Cannot resolve the legacy mapping's WAN service."); goto done;
            }
            for (size_t i = 0; i < n; ++i)
                if (!strcmp(rows[i].protocol, single.protocol) && rows[i].external_port == single.external_port &&
                    !strcmp(rows[i].remote, single.remote) && !strcmp(rows[i].internal, single.internal) &&
                    rows[i].internal_port == single.internal_port) {
                    ++matches; snprintf(single.line, sizeof(single.line), "%s", rows[i].line);
                }
            free(rows);
            if (matches != 1) { fail(e, 409, "upnp_mapping_ambiguous", "Refresh and select an explicit WAN service; no mapping was deleted."); goto done; }
        }
        mappings = &single;
        count = 1;
        states[0] = 1;
    }
    long long deadline = monotime_ms() + 1800;
    for (size_t i = 0; i < count; i++) if (states[i] == 1) {
        int result = upnp_remove_mapping(&sock, &mappings[i], deadline);
        if (result < 0) {
            fail(e, 500, "upnp_delete_unconfirmed", "A deletion could not be confirmed. Refresh the list before trying again.");
            goto done;
        }
        if (result == 0 && !cleanup) {
            fail(e, 409, "upnp_mapping_changed", "This mapping has changed. Refresh the list.");
            goto done;
        }
        if (result > 0) removed++;
    }
    out = json_object_new_object();
    add_bool(out, "applied", true);
    add_int(out, "removed", (int64_t)removed);
done:
    upnp_socket_close(&sock);
    if (cleanup) free(mappings);
    return out;
}

static bool upnp_time_valid(const char *s)
{
    if (!s || strlen(s) != 5 || s[2] != ':') return false;
    for (size_t i = 0; i < 5; i++)
        if (i != 2 && (s[i] < '0' || s[i] > '9')) return false;
    return (s[0] - '0') * 10 + s[1] - '0' < 24 && s[3] <= '5';
}

static bool upnp_remark(const char *text)
{
    const unsigned char *s = (const unsigned char *)text;
    unsigned characters = 0;
    if (!s) return false;
    for (; *s; s++) {
        if (*s < 32 || *s == 127 || (*s == 0xc2 && s[1] >= 0x80 && s[1] <= 0x9f)) return false;
        if ((*s & 0xc0) != 0x80 && ++characters > 64) return false;
    }
    return true; /* parse_json_request already validates UTF-8 and NULs. */
}

static bool upnp_all_lan(const char *first, const char *last)
{
    return first && last && !strcmp(first, UPNP_ALL_START) && !strcmp(last, UPNP_ALL_END);
}

static void upnp_default_lan_range(json_object *settings)
{
    add_string(settings, "allowed_start", UPNP_ALL_START);
    add_string(settings, "allowed_end", UPNP_ALL_END);
}

/* Keep the persisted one-day format compatible: one digit per weekday, Sunday = 0. */
static bool upnp_restart_days_valid(const char *days)
{
    if (!days || !*days) return false;
    for (const char *p = days; *p; p++)
        if (*p < '0' || *p > '6' || strchr(p + 1, *p)) return false;
    return true;
}

static bool upnp_validate(json_object *body, bool stored, struct api_error *e)
{
    static const char *const policy_keys[] = {"name", "addresses", "group", "line", "remark", "time_group", NULL};
    const char *first, *last, *line, *day, *clock;
    bool enabled, ignored;
    struct upnp_range range;
    json_object *ports = jget(body, "excluded_ports"), *policies = jget(body, "policies");
    if (!object_keys(body, upnp_keys, e)) return false;
    for (size_t i = 0; upnp_keys[i]; i++)
        if (!has_key(body, upnp_keys[i])) return invalid(e, "Missing UPnP setting.");
    if (!bool_field(body, "enabled", false, &enabled, e) ||
        !bool_field(body, "line_detection", false, &ignored, e) ||
        !bool_field(body, "scheduled_restart", false, &ignored, e) ||
        !string_field(body, "allowed_start", NULL, &first, e) ||
        !string_field(body, "allowed_end", NULL, &last, e) ||
        !string_field(body, "default_line", NULL, &line, e) ||
        !string_field(body, "restart_day", NULL, &day, e) ||
        !string_field(body, "restart_time", NULL, &clock, e)) return false;
    if (strcmp(line, "wan") ||
        !upnp_restart_days_valid(day) || !upnp_time_valid(clock) ||
        !nat_policy_array(ports, UPNP_MAX_RANGES) || !nat_policy_array(policies, UPNP_MAX_POLICIES))
        return invalid(e, "Invalid UPnP interface, schedule or list size.");
    if (!upnp_all_lan(first, last) && (enabled || *first || *last)) {
        if (!ipv4_unicast(first) || !ipv4_unicast(last) || ipv4_number(first) > ipv4_number(last))
            return invalid(e, "Enter an ordered range of IPv4 LAN hosts.");
    }
    for (size_t i = 0; i < json_object_array_length(ports); i++) {
        const char *value;
        if (!string_value(json_object_array_get_idx(ports, i), &value, e)) return false;
        if (!upnp_port_range(value, &range)) return invalid(e, "Invalid excluded external port range.");
        for (size_t j = 0; j < i; j++)
            if (!strcmp(value, json_object_get_string(json_object_array_get_idx(ports, j))))
                return invalid(e, "Duplicate UPnP port exclusion.");
    }
    for (size_t i = 0; i < json_object_array_length(policies); i++) {
        json_object *policy = json_object_array_get_idx(policies, i), *addresses = jget(policy, "addresses");
        const char *name, *group, *remark, *schedule;
        if (!object_keys(policy, policy_keys, e) || !string_field(policy, "name", NULL, &name, e) ||
            !string_field(policy, "group", NULL, &group, e) || !string_field(policy, "line", NULL, &line, e) ||
            !string_field(policy, "remark", NULL, &remark, e) ||
            !string_field(policy, "time_group", "", &schedule, e)) return false;
        if (!nat_policy_name(name) || nat_policy_name_index(policies, name) != (int)i ||
            !line || (strcmp(line, "wan") && strcmp(line, "wan2")) || !group || (*group && !nat_policy_name(group)) ||
            (*schedule && !nat_policy_name(schedule)) ||
            !upnp_remark(remark) || !nat_policy_array(addresses, stored ? MAX_NAT_POLICY_ADDRESSES : 1) ||
            (!*group && !json_object_array_length(addresses)))
            return invalid(e, "Invalid UPnP policy name, interface, group, addresses, or comment.");
        if (!strcmp(line, "wan2") && *schedule)
            return invalid(e, "Scheduled WAN2 selection is not implemented; use a static WAN2 mapping policy and its WAN2 UPnP service.");
        for (size_t j = 0; j < json_object_array_length(addresses); j++) {
            const char *value;
            if (!string_value(json_object_array_get_idx(addresses, j), &value, e)) return false;
            if (!upnp_ipv4_range(value, &range)) return invalid(e, "Invalid UPnP policy IPv4 address, CIDR or range.");
            for (size_t k = 0; k < j; k++)
                if (!strcmp(value, json_object_get_string(json_object_array_get_idx(addresses, k))))
                    return invalid(e, "Duplicate UPnP policy address.");
        }
    }
    return true;
}

static json_object *upnp_defaults(void)
{
    json_object *out = json_object_new_object();
    add_bool(out, "enabled", false);
    json_object_object_add(out, "excluded_ports", json_object_new_array());
    upnp_default_lan_range(out);
    add_string(out, "default_line", "wan");
    add_bool(out, "line_detection", false);
    add_bool(out, "scheduled_restart", false);
    add_string(out, "restart_day", "1234560");
    add_string(out, "restart_time", "00:00");
    json_object_object_add(out, "policies", json_object_new_array());
    return out;
}

static int upnp_hex_digit(unsigned char c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

static json_object *upnp_read_settings(struct uci_context *ctx, struct api_error *e)
{
    struct uci_package *pkg = load_package(ctx, "upnpd", e);
    struct uci_section *config, *owner;
    json_object *out = NULL;
    struct api_error validation = {0};
    const char *encoded;
    size_t length;
    char decoded[R3G_MAX_BODY + 1];
    if (!pkg) return NULL;
    config = uci_lookup_section(ctx, pkg, "config");
    owner = uci_lookup_section(ctx, pkg, "r3g_management");
    if (config && !strcmp(config->type, "upnpd") && !owner &&
        !strcmp(option(ctx, config, "enabled", ""), "0")) return upnp_defaults();
    /* The pinned init script can substitute config_file or auto-discover the
     * WAN when external_iface is absent. Do not apply WAN-only timers or ACLs
     * to an instance whose native bindings disagree with our settings. */
    if (!config || strcmp(config->type, "upnpd") || !owner || strcmp(owner->type, "r3g_metadata") ||
        uci_lookup_option(ctx, config, "config_file") ||
        strcmp(option(ctx, config, "external_iface", ""), "wan") ||
        strcmp(option(ctx, config, "internal_iface", ""), "lan")) {
        fail(e, 409, "upnp_unmanaged", "The existing UPnP configuration is managed outside VenCI.");
        return NULL;
    }
    encoded = option(ctx, owner, "settings_hex", "");
    length = strlen(encoded);
    if (length && !(length % 2) && length / 2 <= R3G_MAX_BODY) {
        for (size_t i = 0; i < length; i += 2) {
            int a = upnp_hex_digit((unsigned char)encoded[i]);
            int b = upnp_hex_digit((unsigned char)encoded[i + 1]);
            if (a < 0 || b < 0 || !(a || b)) goto invalid_file;
            decoded[i / 2] = (char)(a * 16 + b);
        }
        decoded[length / 2] = '\0';
        out = parse_json_request(decoded, length / 2);
        /* Only persisted settings may contain the retired interval option. */
        if (out && json_object_is_type(out, json_type_object)) json_object_object_del(out, "line_interval");
        if (out && upnp_validate(out, true, &validation) &&
            !strcmp(option(ctx, config, "enabled", ""), jbool(out, "enabled", false) ? "1" : "0")) {
            if (!*jstr(out, "allowed_start") && !*jstr(out, "allowed_end")) upnp_default_lan_range(out);
            return out;
        }
    }
invalid_file:
    if (out) json_object_put(out);
    fail(e, 500, "upnp_invalid_config", "The managed UPnP settings are invalid.");
    return NULL;
}

static json_object *get_upnp(struct uci_context *ctx, struct api_error *e)
{
    bool installed = upnp_installed();
    json_object *settings = installed ? upnp_read_settings(ctx, e) : NULL;
    json_object *out, *lines;
    if (installed && !settings) return NULL;
    out = json_object_new_object();
    lines = json_object_new_array();
    if (installed) json_object_array_add(lines, json_object_new_string("wan"));
    if (installed) json_object_array_add(lines, json_object_new_string("wan2"));
    add_string(out, "wan2_scope", "Static mapping policies only; clients must select the WAN2 service. Mismatched service requests are refused, never transparently moved.");
    add_bool(out, "available", installed);
    add_string(out, "reason", installed ? "" : "此固件未安装 miniupnpd-nftables。");
    json_object_object_add(out, "interfaces", lines);
    json_object_object_add(out, "settings", settings);
    return out;
}

static bool upnp_check_refs(json_object *body, json_object *groups, json_object *previous,
                            struct api_error *e)
{
    json_object *policies = jget(body, "policies");
    if (!policies) return true;
    for (size_t i = 0; i < json_object_array_length(policies); i++) {
        const char *name = jstr(json_object_array_get_idx(policies, i), "group");
        int index, old;
        json_object *addresses;
        if (!*name) continue;
        index = nat_policy_name_index(groups, name);
        addresses = index < 0 ? NULL : jget(json_object_array_get_idx(groups, (size_t)index), "addresses");
        if (!addresses || !json_object_array_length(addresses))
            return fail(e, 409, "upnp_group_in_use", "UPnP policies require an existing nonempty IP group.");
        if (previous && jbool(body, "enabled", false)) {
            old = nat_policy_name_index(previous, name);
            if (old < 0 || !json_object_equal(addresses,
                    jget(json_object_array_get_idx(previous, (size_t)old), "addresses")))
                return fail(e, 409, "upnp_group_in_use", "Disable UPnP before changing addresses in a referenced IP group.");
        }
    }
    return true;
}

static bool upnp_has_group_refs(json_object *body)
{
    json_object *policies = jget(body, "policies");
    if (!policies) return false;
    for (size_t i = 0; i < json_object_array_length(policies); i++)
        if (*jstr(json_object_array_get_idx(policies, i), "group")) return true;
    return false;
}

static uint32_t upnp_timed_policies(json_object *policies)
{
    uint32_t timed = 0;
    for (size_t i = 0; i < json_object_array_length(policies); i++)
        if (*jstr(json_object_array_get_idx(policies, i), "time_group")) timed |= UINT32_C(1) << i;
    return timed;
}

static bool upnp_check_time_refs(json_object *policies, struct api_error *e)
{
    for (size_t i = 0; i < json_object_array_length(policies); i++)
        if (!time_group_ref_valid(json_object_array_get_idx(policies, i), e)) return false;
    return true;
}

static bool upnp_groups_valid(json_object *groups, json_object *previous, struct api_error *e)
{
    struct uci_context *ctx;
    json_object *settings;
    bool valid;
    if (!upnp_installed()) return true;
    ctx = uci_alloc_context();
    if (!ctx) return fail(e, 500, "out_of_memory", "Cannot read UPnP settings.");
    settings = upnp_read_settings(ctx, e);
    uci_free_context(ctx);
    if (!settings) return false;
    if (!previous && jbool(settings, "enabled", false) && upnp_has_group_refs(settings))
        valid = fail(e, 409, "upnp_group_in_use", "Disable UPnP and keep any saved IP group references valid when replacing unreadable NAT policies.");
    else
        valid = upnp_check_refs(settings, groups, previous, e);
    json_object_put(settings);
    return valid;
}

static int upnp_compare_ranges(const void *a, const void *b)
{
    const struct upnp_range *x = a, *y = b;
    return x->first < y->first ? -1 : x->first > y->first ? 1 : 0;
}

static bool upnp_write_acl(FILE *out, bool native, bool allow, const char *ports, const char *addr, unsigned prefix)
{
    if (native) return fprintf(out, "%s %s %s/%u 0-65535\n", allow ? "allow" : "deny", ports, addr, prefix) >= 0;
    return fprintf(out, "\nconfig perm_rule\n\toption action '%s'\n\toption ext_ports '%s'\n"
                   "\toption int_addr '%s/%u'\n\toption int_ports '0-65535'\n",
                   allow ? "allow" : "deny", ports, addr, prefix) >= 0;
}

static void upnp_merge_hosts(struct upnp_hosts *hosts)
{
    struct upnp_range *ranges = hosts->ranges;
    size_t merged = 0;
    qsort(ranges, hosts->count, sizeof(*ranges), upnp_compare_ranges);
    for (size_t i = 0; i < hosts->count; i++) {
        if (merged && ranges[i].first <= (uint64_t)ranges[merged - 1].last + 1) {
            if (ranges[i].last > ranges[merged - 1].last) ranges[merged - 1].last = ranges[i].last;
        } else {
            ranges[merged++] = ranges[i];
        }
    }
    hosts->count = merged;
}

static bool upnp_write_subnets(FILE *out, const struct upnp_hosts *hosts, bool native, size_t *budget)
{
    for (size_t i = 0; i < hosts->count; i++) {
        uint64_t first = hosts->ranges[i].first, last = hosts->ranges[i].last;
        while (first <= last) {
            uint64_t size = 1;
            unsigned prefix = 32;
            struct in_addr address;
            char text[INET_ADDRSTRLEN];
            address.s_addr = htonl((uint32_t)first);
            while (first % (2 * size) == 0 && size * 2 <= last - first + 1) {
                size *= 2;
                prefix--;
            }
            if (!*budget) return false;
            (*budget)--;
            if (out && (!inet_ntop(AF_INET, &address, text, sizeof(text)) ||
                         !upnp_write_acl(out, native, true, UPNP_TEXT(UPNP_FIRST_DYNAMIC_PORT) "-65535", text, prefix))) return false;
            first += size;
        }
    }
    return true;
}

static bool upnp_lan_bounds(const char *first, const char *last, const char *lan_ip, const char *netmask,
                            struct upnp_range *bounds, size_t *count, struct api_error *e)
{
    uint32_t router = ipv4_number(lan_ip), mask = ipv4_number(netmask);
    if (upnp_all_lan(first, last)) {
        uint32_t network = router & mask, broadcast = router | ~mask;
        *count = 0;
        if (router - network > 1) bounds[(*count)++] = (struct upnp_range){ network + 1, router - 1 };
        if (broadcast - router > 1) bounds[(*count)++] = (struct upnp_range){ router + 1, broadcast - 1 };
        if (!*count) return invalid(e, "The primary LAN has no usable hosts for UPnP.");
    } else {
        uint32_t start = ipv4_number(first), end = ipv4_number(last);
        if (!host_ip_valid(first, lan_ip, netmask) || !host_ip_valid(last, lan_ip, netmask) ||
            (start <= router && router <= end))
            return invalid(e, "The allowed range must be on the primary LAN and exclude the router address.");
        bounds[0] = (struct upnp_range){ start, end };
        *count = 1;
    }
    return true;
}

static bool upnp_collect_hosts(struct upnp_hosts *hosts, json_object *policies, json_object *groups,
                               const struct upnp_range *bounds, size_t bound_count, uint32_t included)
{
    hosts->count = 0;
    /* The default LAN range applies only to an empty policy list. A nonempty
     * list with no active policies must reach the terminal deny with no allows. */
    if (!json_object_array_length(policies)) {
        for (size_t b = 0; b < bound_count; b++) hosts->ranges[hosts->count++] = bounds[b];
    }
    for (size_t i = 0; i < json_object_array_length(policies); i++) {
        if (!(included & (UINT32_C(1) << i))) continue;
        json_object *entry = json_object_array_get_idx(policies, i);
        const char *group = jstr(entry, "group");
        json_object *lists[2] = { jget(entry, "addresses"), NULL };
        if (*group) {
            int index = nat_policy_name_index(groups, group);
            if (index < 0) return false;
            lists[1] = jget(json_object_array_get_idx(groups, (size_t)index), "addresses");
        }
        for (size_t l = 0; l < 2 && lists[l]; l++) {
            for (size_t j = 0; j < json_object_array_length(lists[l]); j++) {
                struct upnp_range range;
                char normalized[19];
                const char *value = json_object_get_string(json_object_array_get_idx(lists[l], j));
                if (!nat_policy_group_range(value, &range.first, &range.last)) {
                    if (!nat_policy_cidr(value, normalized)) return false;
                    if (!strcmp(normalized, "0.0.0.0/0") && l == 1) range = (struct upnp_range){ 0, UINT32_MAX };
                    else if (!upnp_ipv4_range(normalized, &range)) continue;
                }
                for (size_t b = 0; b < bound_count; b++) {
                    struct upnp_range effective = {
                        range.first > bounds[b].first ? range.first : bounds[b].first,
                        range.last < bounds[b].last ? range.last : bounds[b].last
                    };
                    if (effective.first <= effective.last) {
                        if (hosts->count == sizeof(hosts->ranges) / sizeof(*hosts->ranges)) return false;
                        hosts->ranges[hosts->count++] = effective;
                    }
                }
            }
        }
    }
    upnp_merge_hosts(hosts);
    return true;
}

static bool upnp_build_acl(FILE *out, bool native, json_object *body,
                           const struct upnp_hosts *hosts, struct api_error *e)
{
    json_object *ports = jget(body, "excluded_ports");
    size_t budget = UPNP_MAX_ACL;
    if (jbool(body, "enabled", false)) {
        for (size_t i = 0; i < json_object_array_length(ports); i++) {
            struct upnp_range range;
            char port_range[12];
            if (!upnp_port_range(json_object_get_string(json_object_array_get_idx(ports, i)), &range)) return false;
            snprintf(port_range, sizeof(port_range), "%hu-%hu", (unsigned short)range.first, (unsigned short)range.last);
            if (!upnp_write_acl(out, native, false, port_range, "0.0.0.0", 0)) return false;
        }
        if (!upnp_write_subnets(out, hosts, native, &budget)) return invalid(e, "The effective UPnP address list is too large.");
    }
    return upnp_write_acl(out, native, false, "0-65535", "0.0.0.0", 0);
}

/* Selection is separate from the existing ACL union. It selects only a newly
 * admitted mapping's application tuple, never all traffic from a policy host. */
static bool upnp_wan28_hosts(struct upnp_hosts *wan2, json_object *settings, json_object *groups,
                            const struct upnp_range *bounds, size_t count, struct api_error *e)
{
    json_object *policies = jget(settings, "policies");
    struct upnp_hosts wan1 = { .count = 0 };
    uint32_t one = 0, two = 0;
    wan2->count = 0;
    for (size_t i = 0; i < json_object_array_length(policies); ++i) {
        json_object *p = json_object_array_get_idx(policies, i);
        if (!strcmp(jstr(p, "line"), "wan2")) {
            if (*jstr(p, "time_group")) return invalid(e, "Scheduled WAN2 service selection is not implemented.");
            two |= UINT32_C(1) << i;
        } else one |= UINT32_C(1) << i;
    }
    if (!two) return true;
    if (!upnp_collect_hosts(wan2, policies, groups, bounds, count, two) ||
        !upnp_collect_hosts(&wan1, policies, groups, bounds, count, one)) return false;
    if (!wan2->count || wan2->count > 128) return invalid(e, "The WAN2 policy must match 1..128 bounded LAN ranges.");
    for (size_t i = 0; i < wan2->count; ++i) for (size_t j = 0; j < wan1.count; ++j)
        if (wan2->ranges[i].first <= wan1.ranges[j].last && wan1.ranges[j].first <= wan2->ranges[i].last)
            return invalid(e, "Overlapping WAN1/WAN2 mapping policies are ambiguous and are not supported.");
    return true;
}

static bool upnp_build_config(FILE *out, json_object *body, json_object *groups,
                              const struct upnp_range *bounds, size_t bound_count,
                              const char *lan_ip, const char *lan_mask, uint32_t timed, struct api_error *e)
{
    bool enabled = jbool(body, "enabled", false);
    struct upnp_hosts hosts = { .count = 0 };
    json_object *policies = jget(body, "policies");
    const char *settings = json_object_to_json_string_ext(body, JSON_C_TO_STRING_PLAIN);
    if (!settings || strlen(settings) > R3G_MAX_BODY) return invalid(e, "UPnP settings exceed the storage limit.");
    if (enabled) {
        struct upnp_hosts selected;
        if (!upnp_wan28_hosts(&selected, body, groups, bounds, bound_count, e)) return false;
        if (!upnp_collect_hosts(&hosts, policies, groups, bounds, bound_count, UINT32_MAX)) return false;
        if (!hosts.count) return invalid(e, "The policies do not match the configured LAN address range.");
        if (timed) {
            /* Budget each independent time group separately. Unions can only
             * reduce this CIDR count, even if the group times change later. */
            size_t budget = UPNP_MAX_ACL;
            uint32_t remaining = timed;
            for (size_t i = 0; i < json_object_array_length(policies); i++) {
                if (!(remaining & (UINT32_C(1) << i))) continue;
                const char *name = jstr(json_object_array_get_idx(policies, i), "time_group");
                uint32_t same = 0;
                for (size_t j = i; j < json_object_array_length(policies); j++)
                    if (!strcmp(name, jstr(json_object_array_get_idx(policies, j), "time_group")))
                        same |= UINT32_C(1) << j;
                remaining &= ~same;
                if (!upnp_collect_hosts(&hosts, policies, groups, bounds, bound_count, same) ||
                    !upnp_write_subnets(NULL, &hosts, true, &budget))
                    return invalid(e, "The scheduled UPnP address list is too large.");
            }
            if (!upnp_collect_hosts(&hosts, policies, groups, bounds, bound_count, ~timed) ||
                !upnp_write_subnets(NULL, &hosts, true, &budget))
                return invalid(e, "The scheduled UPnP address list is too large.");
        }
    }
    if (fprintf(out, "config upnpd 'config'\n\toption enabled '%d'\n\toption enable_upnp '1'\n"
                "\toption secure_mode '1'\n\toption enable_natpmp '0'\n\toption ipv6_disable '1'\n"
                "\toption external_iface 'wan'\n\toption internal_iface 'lan'\n\toption igdv1 '1'\n"
                "\toption port '%d'\n\toption upnp_lease_file '" UPNP_LEASE "'\n"
                "\nconfig r3g_metadata 'r3g_management'\n\toption settings_hex '", enabled, UPNP_HTTP_PORT) < 0) return false;
    for (const unsigned char *p = (const unsigned char *)settings; *p; p++)
        if (fprintf(out, "%02x", (unsigned)*p) != 2) return false;
    if (fputs("'\n", out) == EOF) return false;
    if (enabled && timed && fprintf(out, "\toption lan_ip '%s'\n\toption lan_mask '%s'\n", lan_ip, lan_mask) < 0)
        return false;
    /* The daemon can always boot with this ACL. Timed grants only live in memory. */
    return upnp_build_acl(out, false, body, &hosts, e);
}

/* 25: no service-running boolean or elapsed cooldown proves cleanup. Require
 * the lifetime guard, no dirty marker and exact empty dedicated chains. */
static bool upnp_clear_orphans(void)
{
    /* 25 never flushes chains merely because the service reports stopped. */
    return upnp25_command("--upnp25-stopped") == 0 && unlink_known(UPNP_GRANTS);
}

static bool vpn_check_upnp_settings(json_object *settings, struct api_error *e);

static bool upnp_nat_port_conflict(uint32_t low, uint32_t high, struct api_error *e)
{
    char msg[160], ports[12];
    if (low == high) snprintf(ports, sizeof(ports), "%u", (unsigned)(uint16_t)low);
    else snprintf(ports, sizeof(ports), "%u-%u", (unsigned)(uint16_t)low, (unsigned)(uint16_t)high);
    snprintf(msg, sizeof(msg), "Add %s to the UPnP excluded ports to reserve the full external range of this primary WAN mapping.", ports);
    return fail(e, 409, "upnp_nat_port_conflict", msg);
}

/* A NAT edit may clean up legacy conflicts. Check only active, changed
 * primary WAN mappings before touching the firewall package. */
static bool upnp_check_nat_rules(const struct nat_rule_spec *specs, size_t count, struct api_error *e)
{
    size_t first = 0;
    while (first < count && (!specs[first].changed || strcmp(specs[first].inlet, "wan"))) first++;
    if (first == count || !upnp_installed()) return true;
    struct uci_context *ctx = uci_alloc_context();
    if (!ctx) return fail(e, 500, "out_of_memory", "Cannot allocate configuration context.");
    json_object *settings = upnp_read_settings(ctx, e);
    bool ok = settings != NULL;
    if (jbool(settings, "enabled", false)) {
        for (size_t i = first; i < count; i++) {
            const struct nat_rule_spec *s = &specs[i];
            if (!s->changed || strcmp(s->inlet, "wan")) continue;
            uint32_t low = (uint32_t)s->low, high = (uint32_t)s->high;
            if (!upnp_ports_excluded(settings, low, high) || !upnp_native_ports_excluded(ctx, low, high)) {
                ok = upnp_nat_port_conflict(low, high, e);
                break;
            }
        }
    }
    json_object_put(settings);
    uci_free_context(ctx);
    return ok;
}

/* The same exclusions apply to both protocols. They are written before any
 * permits in both the persistent ACL and the scheduled snapshots. */
static bool upnp_check_saved_nat(struct uci_context *ctx, json_object *settings, struct api_error *e)
{
    struct uci_package *firewall = load_package(ctx, "firewall", e);
    struct uci_element *el;
    if (!firewall) return false;
    uci_foreach_element(&firewall->sections, el) {
        struct uci_section *section = uci_to_section(el);
        const char *inlet;
        bool enabled;
        uint64_t low, high;
        if (!nat_managed_rule(ctx, section)) continue;
        if (!nat_bool_option(ctx, section, "enabled", true, &enabled)) goto invalid_mapping;
        if (!enabled) continue;
        if (!nat_optional_string(ctx, section, "r3g_inlet", "wan", &inlet) ||
            !nat_inlet_valid(inlet, true)) goto invalid_mapping;
        if (strcmp(inlet, "wan")) continue;
        if (!nat_port_range(option(ctx, section, "src_dport", ""), &low, &high)) goto invalid_mapping;
        if (!upnp_ports_excluded(settings, (uint32_t)low, (uint32_t)high))
            return upnp_nat_port_conflict((uint32_t)low, (uint32_t)high, e);
    }
    return true;
invalid_mapping:
    return fail(e, 409, "unsupported_nat", "Cannot verify a managed port mapping.");
}

/* A stop must remain possible while the saved ACL's dependencies are
 * unavailable. Require all other settings to equal the verified readback. */
static bool upnp_stop_only(json_object *body, json_object *current)
{
    json_object *enabled = jget(body, "enabled");
    if (!json_object_is_type(enabled, json_type_boolean) || json_object_get_boolean(enabled) ||
        !jbool(current, "enabled", false) || !json_object_is_type(body, json_type_object) ||
        json_object_object_length(body) != json_object_object_length(current)) return false;
    json_object_object_foreach(body, key, value) {
        json_object *old;
        if (strcmp(key, "enabled") && (!json_object_object_get_ex(current, key, &old) ||
                                      !json_object_equal(value, old))) return false;
    }
    return true;
}

static json_object *set_upnp(struct uci_context *ctx, json_object *body, struct api_error *e)
{
    json_object *current = NULL, *nat = NULL, *result = NULL;
    const char *ip = NULL, *mask = NULL, *first, *last;
    uint32_t timed;
    char *data = NULL;
    struct upnp_range bounds[2];
    size_t length = 0, bound_count = 0;
    FILE *file;
    bool enabled, ok, stop_only;
    if (!upnp_installed()) {
        fail(e, 409, "upnp_not_installed", "The miniupnpd-nftables package is missing.");
        return NULL;
    }
    current = upnp_read_settings(ctx, e);
    if (!current) goto done;
    stop_only = upnp_stop_only(body, current);
    if (!stop_only && (!upnp_validate(body, false, e) ||
                       !upnp_check_time_refs(jget(body, "policies"), e))) goto done;
    enabled = jbool(body, "enabled", false);
    timed = enabled ? upnp_timed_policies(jget(body, "policies")) : 0;
    /* A disabled configuration without group references can be saved even
     * when the NAT document is corrupt, so its active ACL can be stopped. */
    if (enabled || (!stop_only && upnp_has_group_refs(body))) {
        nat = read_nat_policies(e);
        if (!nat || !upnp_check_refs(body, jget(nat, "groups"), NULL, e)) goto done;
    }
    if (enabled && (!vpn_check_upnp_settings(body, e) || !upnp_check_saved_nat(ctx, body, e))) goto done;
    first = jstr(body, "allowed_start");
    last = jstr(body, "allowed_end");
    if (!*first && !*last) {
        upnp_default_lan_range(body); /* Accept older clients when saving disabled settings. */
        first = jstr(body, "allowed_start");
        last = jstr(body, "allowed_end");
    }
    if (enabled) {
        struct uci_package *network = load_package(ctx, "network", e);
        if (!network || !lan_address(ctx, network, &ip, &mask, e) ||
            !upnp_lan_bounds(first, last, ip, mask, bounds, &bound_count, e)) goto done;
    }
    file = open_memstream(&data, &length);
    if (!file) goto write_failed;
    ok = upnp_build_config(file, body, jget(nat, "groups"), bounds, bound_count, ip, mask, timed, e);
    if (fclose(file) || !ok || !length || length > UPNP_CONFIG_CAPACITY) goto write_failed;
    /* Stop the old instance and discard leases before changing admission policy.
     * No old mapping is carried into newly authorized settings. */
    if (upnp_service("running") == 0 && upnp_service("stop") != 0) {
        fail(e, 500, "upnp_stop_failed", "Could not stop UPnP; the saved settings were not changed.");
        goto done;
    }
    if (upnp_service("running") != 1 ||
        ((jbool(current, "enabled", false) || path_exists(UPNP_GRANTS)) &&
         (!runtime_directory() || !upnp_clear_orphans())) ||
        (unlink(UPNP_LEASE) && errno != ENOENT) ||
        !write_atomic(UPNP_CONFIG, data, length, 0600)) goto write_failed;
    if (enabled && (upnp_service("enable") != 0 || upnp_service("start") != 0 || upnp_service("running") != 0)) {
        fail(e, 500, "upnp_reload_failed_committed", "Settings were saved, but UPnP startup could not be confirmed.");
        goto done;
    }
    result = json_object_new_object();
    add_bool(result, "applied", true);
    goto done;
write_failed:
    if (!e->status) fail(e, 500, "upnp_write_failed", "Could not write UPnP settings; the service may be stopped.");
done:
    free(data);
    if (current) json_object_put(current);
    if (nat) json_object_put(nat);
    return result;
}

static bool upnp_worker_due(const char *leaf, const char *value, bool *fresh)
{
    char path[96], previous[96];
    int written = snprintf(path, sizeof(path), R3G_RUNTIME "/upnp-%s", leaf);
    if (written < 0 || (size_t)written >= sizeof(path)) return false;
    *fresh = !read_text(path, previous, sizeof(previous)) || strcmp(previous, value) != 0;
    return !*fresh || write_atomic(path, value, strlen(value), 0600);
}

/* Both lists are sorted and adjacent ranges are merged. A pure opening (or
 * overlapping handoff) does not require revoking grants already in use. */
static bool upnp_covers(const struct upnp_hosts *next, const struct upnp_hosts *current)
{
    size_t n = 0;
    for (size_t i = 0; i < current->count; i++) {
        while (n < next->count && next->ranges[n].last < current->ranges[i].first) n++;
        if (n == next->count || next->ranges[n].first > current->ranges[i].first ||
            next->ranges[n].last < current->ranges[i].last) return false;
    }
    return true;
}

static uint32_t upnp_active_policies(json_object *policies, json_object *document, const struct tm *local)
{
    uint32_t active = 0;
    for (size_t i = 0; i < json_object_array_length(policies); i++) {
        const char *name = jstr(json_object_array_get_idx(policies, i), "time_group");
        if (!*name || (document && local && time_group_active(document, name, local))) active |= UINT32_C(1) << i;
    }
    return active;
}

/* NULL always means restore the UCI-only ACL, never an empty permission list.
 * The daemon enforces this absolute deadline and its own monotonic timeout. */
static char *upnp_acl_snapshot(json_object *settings, json_object *groups, json_object *document,
                              const struct upnp_range *bounds, size_t bound_count, time_t now,
                              struct api_error *e)
{
    json_object *policies = jget(settings, "policies");
    struct upnp_hosts hosts, next;
    struct tm local;
    uint32_t timed = upnp_timed_policies(policies), active;
    int64_t deadline;
    char *data = NULL;
    size_t length = 0;
    bool ok;
    FILE *out;
    if (!timed || !document || now < UPNP_CLOCK_MIN || (uint64_t)now > UINT32_MAX - UPNP_ACL_TTL ||
        !localtime_r(&now, &local) || local.tm_sec < 0 || local.tm_sec >= 60) return NULL;
    active = upnp_active_policies(policies, document, &local);
    if (!(active & timed) || !upnp_collect_hosts(&hosts, policies, groups, bounds, bound_count, active) ||
        !upnp_collect_hosts(&next, policies, groups, bounds, bound_count, ~timed) ||
        upnp_covers(&next, &hosts)) return NULL;
    deadline = (int64_t)now + UPNP_ACL_TTL;
    /* Windows have minute resolution. At most one boundary fits in 25s;
     * re-evaluate its actual local date, including overnight and DST changes. */
    if (60 - local.tm_sec < UPNP_ACL_TTL) {
        time_t boundary = (time_t)((int64_t)now + (60 - local.tm_sec));
        if (boundary <= now || !localtime_r(&boundary, &local)) return NULL;
        uint32_t after = upnp_active_policies(policies, document, &local);
        if ((active & ~after) && (!upnp_collect_hosts(&next, policies, groups, bounds, bound_count, after) ||
                                  !upnp_covers(&next, &hosts))) deadline = (int64_t)boundary;
    }
    out = open_memstream(&data, &length);
    if (!out) return NULL;
    ok = fprintf(out, "ACL %lld\n", (long long)deadline) > 0 && upnp_build_acl(out, true, settings, &hosts, e);
    if (fclose(out) || !ok || !length || length > UPNP_ACL_PACKET_MAX || strlen(data) != length) {
        free(data);
        return NULL;
    }
    return data;
}

/* Heartbeats are per-daemon, not persistent flags: a new daemon always starts
 * with the base ACL. Identical native rules only refresh its deadline. */
static void upnp_refresh_acl(struct uci_context *ctx, json_object *settings)
{
    struct upnp_socket sock = { .fd = -1 };
    struct api_error error = {0};
    struct upnp_range bounds[2];
    size_t bound_count;
    const char *ip, *mask;
    json_object *nat = NULL, *document = NULL;
    char response[16], *snapshot = NULL;
    if (!upnp_socket_open(&sock)) {
        if (path_exists(UPNP_GRANTS) && upnp_service("running") == 1 && !upnp_clear_orphans())
            syslog(LOG_ERR, "r3g-ui: could not clear inactive UPnP mappings");
        return; /* WAN down, crashed daemon or service restarting. */
    }
    struct uci_package *network = load_package(ctx, "network", &error);
    struct uci_section *owner = named_section(ctx, uci_lookup_package(ctx, "upnpd"), "r3g_management", "r3g_metadata");
    /* A changed LAN must not automatically widen a saved policy. Require
     * the same primary LAN that was used for the durable ACL. */
    if (network && owner && lan_address(ctx, network, &ip, &mask, &error) &&
        !strcmp(ip, option(ctx, owner, "lan_ip", "")) && !strcmp(mask, option(ctx, owner, "lan_mask", "")) &&
        upnp_lan_bounds(jstr(settings, "allowed_start"), jstr(settings, "allowed_end"), ip, mask,
                        bounds, &bound_count, &error) &&
        (document = read_time_groups(&error)) && (nat = read_nat_policies(&error)) &&
        upnp_check_refs(settings, jget(nat, "groups"), NULL, &error))
        snapshot = upnp_acl_snapshot(settings, jget(nat, "groups"), document, bounds, bound_count, time(NULL), &error);
    /* Set the marker before sending a grant, including when its ACK could
     * be lost. Do not touch it again until a confirmed return to baseline. */
    bool marked = regular_config(UPNP_GRANTS);
    if (snapshot && !marked && !write_atomic(UPNP_GRANTS, "1\n", 2, 0600)) {
        free(snapshot);
        snapshot = NULL;
        syslog(LOG_ERR, "r3g-ui: could not track UPnP grants; restoring base ACL");
    }
    if (!upnp_request(&sock, snapshot ? snapshot : "ACL 0\n", response, sizeof(response), monotime_ms() + 1200) ||
        strcmp(response, "OK")) syslog(LOG_ERR, "r3g-ui: UPnP schedule update was not confirmed");
    else if (!snapshot && marked && !unlink_known(UPNP_GRANTS))
        syslog(LOG_ERR, "r3g-ui: could not clear UPnP schedule marker");
    upnp_socket_close(&sock);
    free(snapshot);
    if (nat) json_object_put(nat);
    if (document) json_object_put(document);
}

/* Called by a separate procd worker; service operations stay out of the
 * recovery watchdog. Only configured schedules or observed WAN transitions
 * trigger an attempt. Never repeat a failed scheduled restart in its minute. */
int upnp_tick(void)
{
    struct api_error error = {0};
    struct uci_context *ctx = NULL;
    json_object *settings = NULL, *wan = NULL;
    bool scheduled = false, detection = false, down = false, fresh;
    int lock;
    time_t now;
    struct tm local;
    if (!upnp_installed()) return 0;
    lock = global_lock();
    if (lock < 0) return 0;
    if (maintenance_is_pending() || apply_is_pending() || path_exists(R3G_RUNTIME "/reboot")) goto done;
    ctx = uci_alloc_context();
    if (!ctx || !(settings = upnp_read_settings(ctx, &error)) || !jbool(settings, "enabled", false)) goto done;
    detection = jbool(settings, "line_detection", false);
    bool timed = upnp_timed_policies(jget(settings, "policies")) != 0;
    if (!timed && !detection && !jbool(settings, "scheduled_restart", false)) goto done;
    if (!runtime_directory()) goto done;
    now = time(NULL);
    if (jbool(settings, "scheduled_restart", false) && now >= UPNP_CLOCK_MIN && localtime_r(&now, &local)) {
        char clock[8], slot[32];
        if (strftime(clock, sizeof(clock), "%H:%M", &local) &&
            !strcmp(clock, jstr(settings, "restart_time")) && strchr(jstr(settings, "restart_day"), '0' + local.tm_wday) &&
            strftime(slot, sizeof(slot), "%Y-%m-%dT%H:%M", &local) &&
            upnp_worker_due("schedule", slot, &fresh)) scheduled = fresh;
    }
    if (detection) {
        char tick[32], old[16];
        const long long span = 5 * 60000LL;
        snprintf(tick, sizeof(tick), "%lld:%lld", span, monotime_ms() / span);
        if (upnp_worker_due("interval", tick, &fresh) && fresh) {
            wan = ubus_call("network.interface.wan", "status");
            json_object *up = jget(wan, "up");
            if (up && json_object_is_type(up, json_type_boolean)) {
                down = !json_object_get_boolean(up);
                bool was_down = read_text(R3G_RUNTIME "/upnp-wan", old, sizeof(old)) && !strcmp(old, "down");
                if (upnp_worker_due("wan", down ? "down" : "up", &fresh) && fresh) {
                    if (down && upnp_service("running") == 0 && upnp_service("stop") != 0)
                        syslog(LOG_ERR, "r3g-ui: could not stop UPnP after WAN went down");
                    if (!down && was_down) scheduled = true;
                }
            }
        }
    }
    if (scheduled && !down) {
        if (!wan) wan = ubus_call("network.interface.wan", "status");
        if (wan && jbool(wan, "up", false) && upnp_service("restart") != 0)
            syslog(LOG_ERR, "r3g-ui: UPnP restart failed");
    }
    if (timed) upnp_refresh_acl(ctx, settings);
done:
    if (wan) json_object_put(wan);
    if (settings) json_object_put(settings);
    if (ctx) uci_free_context(ctx);
    global_unlock(lock);
    return 0;
}

#include "upnp25_lifecycle.inc"
