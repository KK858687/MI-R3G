/* SPDX-License-Identifier: GPL-2.0-only
 * Included last in upnp.inc. Only this supervisor forks the one daemon.
 * WAN1 default plus an explicitly selected WAN2 service; no automatic failover. */
#include <sys/file.h>
#include <sys/wait.h>
#include <signal.h>
#include <fcntl.h>
#include <limits.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <sys/prctl.h>

#define U25_GUARD "/var/run/r3g-upnp25.guard"
#define U25_DIRTY "/var/run/r3g-upnp25.dirty"
#define U25_PROFILE "/var/run/r3g-upnp25.profile"
#define U25_NATIVE "/var/run/r3g-upnp25.conf"
#define U28_POLICY "/var/run/r3g-upnp28.policy"
#define U29_GATE "/var/run/r3g-upnp29.rebuild.lock"
static volatile sig_atomic_t u25_stopping;
static void u25_signal(int signo) { (void)signo; u25_stopping = 1; }

static int u25_guard(void)
{
    struct stat st;
    int fd = open(U25_GUARD, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid || st.st_nlink != 1 || (st.st_mode & 077) ||
        flock(fd, LOCK_EX | LOCK_NB)) { close(fd); return -1; }
    return fd;
}

static bool u25_name(const char *s)
{
    return s && *s && strlen(s) < IFNAMSIZ && strcmp(s, ".") && strcmp(s, "..") &&
        strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") == strlen(s);
}

/* Shared only through prepare/fork. Real rebuild callers take EX, latch blocked,
 * and wait for the old lifetime guard before touching kernel routing/hooks. */
static int u29_admission(void)
{
    struct stat st;
    int fd = open(U29_GATE, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    if (flock(fd, LOCK_SH | LOCK_NB) || fstat(fd, &st) || !S_ISREG(st.st_mode) ||
        st.st_uid || st.st_nlink != 1 || (st.st_mode & 077) || st.st_size) { close(fd); return -1; }
    return fd;
}

/* Bounded kernel readback of the named chain and its required jump. This is
 * hook wiring, not a claim that every surrounding packet expression is audited. */
static bool u29_jump(const char *table, const char *chain, const char *target, const char *hook, const char *type)
{
    const char *const argv[] = {"/usr/sbin/nft", "-j", "list", "chain", "inet", table, chain, NULL};
    char data[65536];
    bool found = false, ok = false;
    size_t jumps = 0;
    if (run_command(argv, data, sizeof(data), 2)) return false;
    json_object *all = parse_json_request_limit(data, strlen(data), sizeof(data) - 1);
    json_object *rows = jget(all, "nftables");
    if (!json_object_is_type(rows, json_type_array) || json_object_array_length(rows) > 512) goto done;
    for (size_t i = 0; i < json_object_array_length(rows); ++i) {
        json_object *row = json_object_array_get_idx(rows, i), *c = jget(row, "chain"), *r = jget(row, "rule");
        if (c) {
            if (found || strcmp(jstr(c,"family"),"inet") || strcmp(jstr(c,"table"),table) ||
                strcmp(jstr(c,"name"),chain) || (hook && (strcmp(jstr(c,"hook"),hook) || strcmp(jstr(c,"type"),type)))) goto done;
            found = true;
        } else if (r) {
            json_object *expr = jget(r,"expr");
            if (strcmp(jstr(r,"family"),"inet") || strcmp(jstr(r,"table"),table) || strcmp(jstr(r,"chain"),chain) ||
                !json_object_is_type(expr,json_type_array) || json_object_array_length(expr) > 64) goto done;
            for (size_t j = 0; j < json_object_array_length(expr); ++j)
                if (!strcmp(jstr(jget(json_object_array_get_idx(expr,j),"jump"),"target"),target)) ++jumps;
        } else if (!jget(row,"metainfo")) goto done;
    }
    ok = found && jumps == 1;
done:
    if (all) json_object_put(all);
    return ok;
}

static bool u29_hooks(bool wan2)
{
    /* Each real private path must exist. Never certify the old WAN2-return
     * helper or an unreferenced name as a working DNAT path. */
    if (!u29_jump("fw4","dstnat","r3g_upnp30_dnat1","prerouting","nat") ||
        !u29_jump("fw4","r3g_upnp30_dnat1","r3g_upnp30_dnat",NULL,NULL) ||
        !u29_jump("fw4","r3g_upnp30_dnat","r3g_upnp30_map",NULL,NULL)) return false;
    if (wan2 && (!u29_jump("fw4","dstnat","r3g_upnp30_dnat2","prerouting","nat") ||
        !u29_jump("fw4","r3g_upnp30_dnat2","r3g_upnp30_dnat",NULL,NULL))) return false;
    return u29_jump("fw4","forward","r3g_upnp30_filter","forward","filter") &&
        u29_jump("mwan3","mwan3_prerouting","r3g_upnp25_route","prerouting","filter");
}

static bool u25_number(json_object *value, unsigned int *out)
{
    char *end;
    unsigned long n;
    if (!value) return false;
    if (json_object_is_type(value, json_type_int)) {
        int64_t v = json_object_get_int64(value);
        if (v < 0 || v > UINT_MAX) return false;
        *out = (unsigned int)v; return true;
    }
    const char *s = json_object_is_type(value, json_type_string) ? json_object_get_string(value) : "";
    if (!*s || *s == '-' || *s == '+') return false;
    errno = 0; n = strtoul(s, &end, 0);
    if (errno || *end || n > UINT_MAX) return false;
    *out = (unsigned int)n; return true;
}

static bool u25_empty_chain(const char *table, const char *chain)
{
    const char *const argv[] = {"/usr/sbin/nft", "-j", "list", "chain", "inet", table, chain, NULL};
    char data[32768];
    bool ok = false, found = false;
    if (run_command(argv, data, sizeof(data), 2)) return false;
    json_object *all = parse_json_request_limit(data, strlen(data), sizeof(data) - 1);
    json_object *rows = jget(all, "nftables");
    if (!json_object_is_type(rows, json_type_array)) goto done;
    for (size_t i = 0; i < json_object_array_length(rows); ++i) {
        json_object *row = json_object_array_get_idx(rows, i), *c = jget(row, "chain");
        if (jget(row, "rule")) goto done;
        if (c) {
            if (found || strcmp(jstr(c, "family"), "inet") || strcmp(jstr(c, "table"), table) ||
                strcmp(jstr(c, "name"), chain)) goto done;
            found = true;
        } else if (!jget(row, "metainfo")) goto done;
    }
    ok = found;
done:
    if (all) json_object_put(all);
    return ok;
}

/* Reuse the actual mwan3 interface ordinal/0x3f00 allocation, and require
 * both the concrete installed fwmark rule and a single-WAN default route.
 * This is NOT a default-route-name guess and never installs global routes. */
static bool u25_routing(struct uci_context *ctx, unsigned int *table, const char *logical, const char *wan)
{
    struct uci_package *pkg = load_optional_package(ctx, "mwan3");
    struct uci_section *g = pkg ? uci_lookup_section(ctx, pkg, "globals") : NULL;
    struct uci_element *el;
    unsigned int id = 0, mark, mask, tid, pref;
    bool rule_ok = false, route_ok = false, member = false;
    char data[32768], name[16];
    if (!g || strcmp(option(ctx, g, "enabled", ""), "1") ||
        strcmp(option(ctx, g, "r3g_managed", ""), "1") ||
        (strcmp(option(ctx, g, "mmx_mask", ""), "0x3F00") && strcmp(option(ctx, g, "mmx_mask", ""), "0x3f00")) ||
        uci_lookup_option(ctx, g, "fwmark_rule_base")) return false;
    *table = 0;
    uci_foreach_element(&pkg->sections, el) {
        struct uci_section *s = uci_to_section(el);
        if (!strcmp(s->type, "member") && !strcmp(option(ctx, s, "interface", ""), logical)) member = true;
        if (strcmp(s->type, "interface")) continue;
        ++id;
        if (!strcmp(s->e.name, logical)) {
            if (strcmp(option(ctx, s, "enabled", ""), "1") || strcmp(option(ctx, s, "family", ""), "ipv4")) return false;
            *table = id;
        }
    }
    if (!member || !*table || *table > 60) return false;
    const char *const rules[] = {"/sbin/ip", "-4", "-j", "rule", "show", NULL};
    if (run_command(rules, data, sizeof(data), 2)) return false;
    json_object *rows = parse_json_request_limit(data, strlen(data), sizeof(data) - 1);
    if (!json_object_is_type(rows, json_type_array)) { if (rows) json_object_put(rows); return false; }
    for (size_t i = 0; i < json_object_array_length(rows); ++i) {
        json_object *r = json_object_array_get_idx(rows, i);
        if (u25_number(jget(r, "fwmark"), &mark) && u25_number(jget(r, "fwmask"), &mask) &&
            u25_number(jget(r, "table"), &tid) && u25_number(jget(r, "priority"), &pref) &&
            mark == *table * 256U && mask == 0x3f00 && tid == *table && pref == 2000U + *table) rule_ok = true;
    }
    json_object_put(rows);
    snprintf(name, sizeof(name), "%u", *table);
    const char *const routes[] = {"/sbin/ip", "-4", "-j", "route", "show", "table", name, NULL};
    if (!rule_ok || run_command(routes, data, sizeof(data), 2)) return false;
    rows = parse_json_request_limit(data, strlen(data), sizeof(data) - 1);
    if (!json_object_is_type(rows, json_type_array)) { if (rows) json_object_put(rows); return false; }
    for (size_t i = 0; i < json_object_array_length(rows); ++i) {
        json_object *r = json_object_array_get_idx(rows, i);
        if (strcmp(jstr(r, "dst"), "default")) continue;
        if (route_ok || strcmp(jstr(r, "dev"), wan) || jget(r, "multipath") || jget(r, "nhid") ||
            (*jstr(r, "type") && strcmp(jstr(r, "type"), "unicast"))) { route_ok = false; break; }
        route_ok = true;
    }
    json_object_put(rows);
    return route_ok;
}

static bool u25_prepare(void)
{
    struct uci_context *ctx = uci_alloc_context();
    struct api_error error = {0};
    json_object *settings = NULL, *nat = NULL, *wan = NULL, *wan2 = NULL, *lan = NULL;
    struct uci_package *network;
    const char *ip, *mask;
    struct upnp_range bounds[2];
    struct upnp_hosts hosts = { .count = 0 };
    struct upnp_hosts selected = { .count = 0 };
    size_t count = 0, length = 0, policy_length = 0;
    unsigned int table, table2 = 0;
    char profile[192], *native = NULL, *policy = NULL;
    FILE *out = NULL, *pout = NULL;
    bool ok = false;
    if (!ctx || !(settings = upnp_read_settings(ctx, &error)) || !jbool(settings, "enabled", false) ||
        strcmp(jstr(settings, "default_line"), "wan") ||
        !(network = load_package(ctx, "network", &error)) || !lan_address(ctx, network, &ip, &mask, &error) ||
        !upnp_lan_bounds(jstr(settings, "allowed_start"), jstr(settings, "allowed_end"), ip, mask, bounds, &count, &error)) goto done;
    wan = ubus_call("network.interface.wan", "status");
    lan = ubus_call("network.interface.lan", "status");
    json_object *addresses = jget(wan, "ipv4-address");
    const char *wdev = jstr(wan, "l3_device"), *ldev = jstr(lan, "l3_device");
    if (!jbool(wan, "up", false) || jbool(wan, "pending", true) || !jbool(lan, "up", false) ||
        !u25_name(wdev) || !u25_name(ldev) || !strcmp(wdev, ldev) ||
        !if_nametoindex(wdev) || !if_nametoindex(ldev) ||
        !json_object_is_type(addresses, json_type_array) || json_object_array_length(addresses) != 1) goto done;
    const char *address = jstr(json_object_array_get_idx(addresses, 0), "address");
    if (!v_ipv4(address) || !u25_routing(ctx, &table, "wan", wdev) ||
        !u25_empty_chain("mwan3", "r3g_upnp25_route") ||
        !u25_empty_chain("fw4", "r3g_upnp30_map") || !u25_empty_chain("fw4", "r3g_upnp30_filter")) goto done;
    nat = read_nat_policies(&error);
    uint32_t timed = upnp_timed_policies(jget(settings, "policies"));
    if (!nat || !upnp_check_refs(settings, jget(nat, "groups"), NULL, &error) ||
        !upnp_check_saved_nat(ctx, settings, &error) || !vpn_check_upnp_settings(settings, &error) ||
        !upnp_collect_hosts(&hosts, jget(settings, "policies"), jget(nat, "groups"), bounds, count, ~timed) ||
        !upnp_wan28_hosts(&selected, settings, jget(nat, "groups"), bounds, count, &error)) goto done;
    pout = open_memstream(&policy, &policy_length);
    if (!pout) goto done;
    if (!selected.count) {
        if (fprintf(pout, "off\n") < 0) goto done;
    } else {
        wan2 = ubus_call("network.interface.wan2", "status");
        json_object *a2 = jget(wan2, "ipv4-address");
        const char *dev2 = jstr(wan2, "l3_device");
        unsigned int idx2 = u25_name(dev2) ? if_nametoindex(dev2) : 0;
        if (!jbool(wan2, "up", false) || jbool(wan2, "pending", true) || !idx2 ||
            !strcmp(dev2, wdev) || !strcmp(dev2, ldev) ||
            !json_object_is_type(a2, json_type_array) || json_object_array_length(a2) != 1) goto done;
        const char *ip2 = jstr(json_object_array_get_idx(a2, 0), "address");
        if (!v_ipv4(ip2) || !strcmp(ip2, address) || !u25_routing(ctx, &table2, "wan2", dev2) || table2 == table ||
            fprintf(pout, "v2 %s %s %x %x %u %u\n", dev2, ip2, table2 * 256U, 0x3f00U, table2, idx2) < 0) goto done;
        for (size_t i = 0; i < selected.count; ++i) {
            char first[INET_ADDRSTRLEN], last[INET_ADDRSTRLEN];
            struct in_addr a = { .s_addr = htonl(selected.ranges[i].first) };
            struct in_addr z = { .s_addr = htonl(selected.ranges[i].last) };
            if (!inet_ntop(AF_INET, &a, first, sizeof(first)) || !inet_ntop(AF_INET, &z, last, sizeof(last)) ||
                fprintf(pout, "allow %s %s\n", first, last) < 0) goto done;
        }
    }
    if (fclose(pout)) { pout = NULL; goto done; } pout = NULL;
    if (!policy_length || policy_length > 8192) goto done;
    if (!u29_hooks(selected.count != 0)) goto done;
    out = open_memstream(&native, &length);
    if (!out) goto done;
    if (fprintf(out, "ext_ifname=%s\nlistening_ip=%s\nport=5000\nsecure_mode=yes\n"
        "enable_upnp=yes\nenable_natpmp=no\nipv6_disable=yes\n"
        "upnp_table_name=fw4\nupnp_nat_table_name=fw4\nupnp_forward_chain=r3g_upnp30_filter\n"
        "upnp_nat_chain=r3g_upnp30_map\nupnp_nat_postrouting_chain=r3g_upnp30_post\n"
        "lease_file=/var/run/miniupnpd.leases\n", wdev, ldev) < 0 ||
        !upnp_build_acl(out, true, settings, &hosts, &error)) goto done;
    if (fclose(out)) { out = NULL; goto done; } out = NULL;
    int n = snprintf(profile, sizeof(profile), "v1 %s %s %s %x %x %u\n", wdev, ldev, address, table * 256U, 0x3f00U, table);
    if (n <= 0 || (size_t)n >= sizeof(profile)) goto done;
    ok = write_atomic(U25_NATIVE, native, length, 0600) &&
         write_atomic(U25_PROFILE, profile, (size_t)n, 0600) &&
         write_atomic(U28_POLICY, policy, policy_length, 0600);
done:
    if (out) fclose(out);
    if (pout) fclose(pout);
    free(native);
    free(policy);
    if (settings) json_object_put(settings);
    if (nat) json_object_put(nat);
    if (wan) json_object_put(wan);
    if (wan2) json_object_put(wan2);
    if (lan) json_object_put(lan);
    if (ctx) uci_free_context(ctx);
    return ok;
}

static bool u25_ready(void)
{
    struct upnp_socket sock = { .fd = -1 };
    char reply[32];
    bool ready = upnp_socket_open(&sock) && upnp_request(&sock, "PING\n", reply, sizeof(reply), monotime_ms() + 250) &&
        !strcmp(reply, "UPNP28");
    upnp_socket_close(&sock);
    return ready;
}

static int u25_supervise(void)
{
    int gate = u29_admission(), fd, status = 0;
    pid_t child, result, parent = getpid();
    long long deadline = 0;
    struct sigaction sa = { .sa_handler = u25_signal };
    struct timespec tick = {0, 100000000};
    if (gate < 0) return 1;
    fd = u25_guard();
    if (fd < 0) { close(gate); return 1; }
    if (path_exists(U25_DIRTY) || path_exists(UPNP_SOCKET) || !u25_prepare()) { close(gate); close(fd); return 1; }
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGTERM, &sa, NULL) || sigaction(SIGINT, &sa, NULL)) { close(gate); close(fd); return 1; }
    child = fork();
    if (child < 0) { close(gate); close(fd); return 1; }
    if (!child) {
        close(gate);
        /* Inherited OFD keeps the lifetime guard even if the supervisor dies.
         * Only this child is signalled; no killall or unrelated process group. */
        if ((fd != 9 && dup2(fd, 9) < 0) || fcntl(9, F_SETFD, 0)) _exit(126);
        if (fd != 9) close(fd);
        signal(SIGTERM, SIG_DFL); signal(SIGINT, SIG_DFL);
        if (prctl(PR_SET_PDEATHSIG, SIGTERM) || getppid() != parent) _exit(126);
        execl("/usr/sbin/miniupnpd", "miniupnpd", "-d", "-f", U25_NATIVE, (char *)NULL);
        _exit(127);
    }
    close(gate); /* No rebuild SH lock leaks for the daemon lifetime. */
    for (;;) {
        result = waitpid(child, &status, WNOHANG);
        if (result == child) break;
        if (result < 0 && errno != EINTR) { close(fd); return 1; }
        if (u25_stopping && !deadline) { kill(child, SIGTERM); deadline = monotime_ms() + 8000; }
        if (deadline && monotime_ms() >= deadline) {
            kill(child, SIGKILL);
            do { result = waitpid(child, &status, 0); } while (result < 0 && errno == EINTR);
            if (result != child) { close(fd); return 1; }
            break;
        }
        nanosleep(&tick, NULL);
    }
    /* Exact child wait has finished BEFORE the guard is released. Dirty is
     * removed only by successful daemon-owned cleanup, never by this helper. */
    bool clean = WIFEXITED(status) && WEXITSTATUS(status) == 0 && !path_exists(U25_DIRTY);
    close(fd);
    return clean ? 0 : 1;
}

int upnp25_command(const char *operation)
{
    if (geteuid()) return 1;
    if (!strcmp(operation, "--upnp25-supervise")) return u25_supervise();
    if (!strcmp(operation, "--upnp25-ready")) return u25_ready() ? 0 : 1;
    bool stopped = !strcmp(operation, "--upnp25-stopped");
    if (!stopped && strcmp(operation, "--upnp25-waitready")) return 2;
    struct timespec tick = {0, 100000000};
    long long until = monotime_ms() + (stopped ? 12000 : 8000);
    while (monotime_ms() < until) {
        if (stopped) {
            int fd = u25_guard();
            if (fd >= 0) {
                /* Works before the first fw4/mwan boot too: their tables may
                 * not exist yet. The daemon alone clears dirty after cleanup;
                 * new startup separately requires empty owner chains/hooks. */
                bool clean = !path_exists(U25_DIRTY) && !path_exists(UPNP_SOCKET);
                close(fd); return clean ? 0 : 1;
            }
        } else if (u25_ready()) return 0;
        nanosleep(&tick, NULL);
    }
    return 1;
}
