/* SPDX-License-Identifier: GPL-2.0-only */
#include "r3g.h"
#include "maintenance.h"
#include "reboot_schedule.h"
#include "vpn_accounts.h"
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char *env(const char *name)
{ const char *value = getenv(name); return value ? value : ""; }

static const char *reason(int code)
{
    switch (code) {
    case 200: return "OK";
    case 202: return "Accepted";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 409: return "Conflict";
    case 413: return "Content Too Large";
    case 415: return "Unsupported Media Type";
    case 429: return "Too Many Requests";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    default: return "Internal Server Error";
    }
}

static void reply(json_object *data, struct api_error *e, struct session *s, int cookie)
{
    json_object *out = json_object_new_object();
    int status = e->status ? e->status : 200;
    if (!data && !e->status) {
        set_error(e, 500, "INTERNAL", "服务器内部错误。");
        status = 500;
    }
    add_bool(out, "ok", !e->status);
    if (e->status) {
        json_object *detail = json_object_new_object();
        add_string(detail, "code", e->code);
        add_string(detail, "message", e->message);
        json_object_object_add(out, "error", detail);
        if (data) json_object_put(data);
    } else json_object_object_add(out, "data", data);
    printf("Status: %d %s\r\n", status, reason(status));
    if (cookie) auth_cookie(s, cookie < 0);
    printf("Content-Type: application/json; charset=utf-8\r\n"
           "Cache-Control: no-store\r\n"
           "Pragma: no-cache\r\n"
           "X-Content-Type-Options: nosniff\r\n"
           "X-Frame-Options: DENY\r\n"
           "Referrer-Policy: no-referrer\r\n"
           "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n");
    if (status == 405) printf("Allow: GET, POST\r\n");
    printf("\r\n%s\n", json_object_to_json_string_ext(out, JSON_C_TO_STRING_PLAIN));
    json_object_put(out);
}

static bool get_action(char *out, size_t size)
{
    const char *q = env("QUERY_STRING");
    if (strncmp(q, "action=", 7)) return false;
    q += 7;
    size_t n = strlen(q);
    if (!n || n >= size) return false;
    for (size_t i = 0; i < n; i++)
        if ((q[i] < 'a' || q[i] > 'z') && (q[i] < '0' || q[i] > '9') &&
            q[i] != '.') return false;
    memcpy(out, q, n + 1);
    return true;
}

static json_object *read_body(const char *action, struct api_error *e)
{
    size_t limit = !strcmp(action, "connection.limits") ? R3G_MAX_CONNECTION_LIMIT_BODY :
                   !strcmp(action, "dns") ? R3G_MAX_DNS_BODY : R3G_MAX_BODY;
    const char *length = env("CONTENT_LENGTH"), *type = env("CONTENT_TYPE");
    if (strcmp(env("HTTP_X_R3G_REQUEST"), "1")) {
        set_error(e, 403, "REQUEST_HEADER", "缺少管理请求标记。"); return NULL;
    }
    if (strcmp(type, "application/json") && strcmp(type, "application/json; charset=utf-8")) {
        set_error(e, 415, "CONTENT_TYPE", "仅接受 application/json。"); return NULL;
    }
    if (!*length) { set_error(e, 400, "CONTENT_LENGTH", "缺少请求长度。"); return NULL; }
    for (const char *p = length; *p; p++)
        if (*p < '0' || *p > '9') {
            set_error(e, 400, "CONTENT_LENGTH", "请求长度无效。"); return NULL;
        }
    errno = 0;
    char *end;
    unsigned long n = strtoul(length, &end, 10);
    if (errno || *end || n > limit) {
        set_error(e, 413, "BODY_LIMIT", "请求超过此操作允许的大小。"); return NULL;
    }
    if (!n) { set_error(e, 400, "JSON", "请求不能为空。"); return NULL; }
    char body[R3G_MAX_CONNECTION_LIMIT_BODY + 1];
    size_t used = 0;
    while (used < n) {
        ssize_t got = read(STDIN_FILENO, body + used, n - used);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) { set_error(e, 400, "BODY", "请求体不完整。"); return NULL; }
        used += (size_t)got;
    }
    body[n] = 0;
    json_object *result = parse_json_request_limit(body, n, limit);
    /* Do not leave a second password copy in this stack buffer. */
    volatile char *p = body;
    for (size_t i = 0; i <= n; i++) p[i] = 0;
    if (!result) set_error(e, 400, "JSON", "JSON 无效、重复字段、层级过深或包含 NUL。");
    return result;
}

static bool upnp_mapping_action(const char *s)
{
    return !strcmp(s, "upnp.delete") || !strcmp(s, "upnp.cleanup");
}

static bool config_action(const char *s)
{
    return !strcmp(s, "network") || !strcmp(s, "wifi") || !strcmp(s, "dhcp") ||
           !strcmp(s, "firewall") || !strcmp(s, "mac.access") || !strcmp(s, "system") ||
           !strcmp(s, "vlan") || !strcmp(s, "multiwan") || !strcmp(s, "ipv6") || !strcmp(s, "routes") ||
           !strcmp(s, "dns") || !strcmp(s, "nat") || !strcmp(s, "nat.policies") ||
           !strcmp(s, "ip.groups") || !strcmp(s, "ipv6.groups") || !strcmp(s, "mac.groups") ||
           !strcmp(s, "time.groups") || !strcmp(s, "connection.limits") ||
           !strcmp(s, "vpn.frp") || !strcmp(s, "vpn.pptp") || !strcmp(s, "vpn.l2tp") || !strcmp(s, "vpn.ikev2") ||
           !strcmp(s, "vpn.wireguard") || !strcmp(s, "vpn.ipsec") ||
           !strcmp(s, "upnp") || !strcmp(s, "upnp.status") || upnp_mapping_action(s) ||
           !strcmp(s, "ddns") || !strcmp(s, "ntp") || !strcmp(s, "arp");
}

static bool keys_only(json_object *body, const char *const allowed[], struct api_error *e)
{
    json_object_object_foreach(body, key, value) {
        (void)value;
        bool found = false;
        for (size_t i = 0; allowed[i]; i++) if (!strcmp(key, allowed[i])) found = true;
        if (!found) {
            set_error(e, 400, "UNKNOWN_FIELD", "请求含有不支持的字段。");
            return false;
        }
    }
    return true;
}

static json_object *queue_reboot(struct api_error *e)
{
    int lock = global_lock();
    if (lock < 0) { set_error(e, 503, "BUSY", "系统正忙。"); return NULL; }
    if (apply_is_pending() || maintenance_is_pending()) {
        global_unlock(lock);
        set_error(e, 409, "APPLY_PENDING", "请先确认或撤销待应用设置。"); return NULL;
    }
    if (access(R3G_RUNTIME "/reboot", F_OK) == 0 ||
        !write_atomic(R3G_RUNTIME "/reboot", "1\n", 2, 0600)) {
        global_unlock(lock);
        set_error(e, 409, "REBOOT_PENDING", "设备已在等待重启或无法创建重启任务。"); return NULL;
    }
    global_unlock(lock);
    json_object *out = json_object_new_object();
    add_bool(out, "rebooting", true);
    add_int(out, "delay", 3);
    return out;
}

static volatile sig_atomic_t stopping;
static void stop_watchdog(int signo) { (void)signo; stopping = 1; }

static void watchdog_cycle(long long *reboot_at)
{
    /* Health checks acquire/release their own global lock and retain the POSIX
     * watchdog lease. Maintenance may have taken time: recheck before either
     * timer publication or the old manual-reboot marker can be consumed. */
    if (apply_watchdog() != 0) { *reboot_at = 0; return; }
    maintenance_watchdog();
    if (apply_watchdog() != 0) { *reboot_at = 0; return; }
    reboot_schedule_tick(); /* Internal lock; only queues, never reboots. */
    if (apply_watchdog() != 0) { *reboot_at = 0; return; }
    if (access(R3G_RUNTIME "/reboot", F_OK) != 0) { *reboot_at = 0; return; }
    if (apply_is_pending() || maintenance_is_pending()) { *reboot_at = 0; return; }
    long long now = monotime();
    if (now <= 0) { *reboot_at = 0; return; }
    if (!*reboot_at) *reboot_at = now + 3;
    if (now >= *reboot_at) {
        const char *args[] = { "/sbin/reboot", NULL };
        if (run_command(args, NULL, 0, 5)) {
            const char *log[] = { "/usr/bin/logger", "-t", "r3g-ui", "Reboot request failed", NULL };
            run_command(log, NULL, 0, 2);
        }
        unlink(R3G_RUNTIME "/reboot");
        *reboot_at = 0;
    }
}

static int watchdog_loop(void)
{
    signal(SIGTERM, stop_watchdog);
    signal(SIGINT, stop_watchdog);
    long long reboot_at = 0;
    while (!stopping) {
        watchdog_cycle(&reboot_at);
        struct timespec wait = {1, 0};
        nanosleep(&wait, NULL);
    }
    return 0;
}

int main(int argc, char **argv)
{
    umask(0077);
    signal(SIGPIPE, SIG_IGN);
    if (argc == 2 && !strcmp(argv[1], "--version")) { puts(R3G_VERSION); return 0; }
    if (!ensure_private_dir(R3G_RUNTIME) || !ensure_private_dir(R3G_SESSIONS)) return 1;
    if (argc == 2 && !strcmp(argv[1], "--recover")) return apply_boot_restore();
    if (argc == 2 && !strcmp(argv[1], "--watchdog")) return watchdog_loop();
    if (argc == 2 && !strcmp(argv[1], "--upnp-tick")) return upnp_tick();
    if (argc == 2 && !strncmp(argv[1], "--upnp25-", 9)) return upnp25_command(argv[1]);
    if (argc == 2 && !strcmp(argv[1], "--schedule-tick")) return schedule_tick();
    if (argc != 1) return 2;
    alarm(30);
    struct api_error error = {0};
    struct session session = {0};
    json_object *data = NULL, *body = NULL;
    char action[40];
    bool post = !strcmp(env("REQUEST_METHOD"), "POST");
    int cookie = 0;
    if (!auth_request_allowed(&error)) goto done;
    if (strcmp(env("REQUEST_METHOD"), "GET") && !post) {
        set_error(&error, 405, "METHOD", "仅支持 GET / POST。"); goto done;
    }
    if (!get_action(action, sizeof(action))) {
        set_error(&error, 400, "ACTION", "无效的 API 操作。"); goto done;
    }
    bool upload = post && !strcmp(action, "maintenance.upload");
    bool accounts = !strcmp(action, "vpn.accounts") || !strcmp(action, "vpn.accounts.reveal");
    bool reboot_schedule = !strcmp(action, "reboot.schedule");
    bool maintenance = !strncmp(action, "maintenance", 11);
    if (post && !upload && !(body = read_body(action, &error))) goto done;
    if (post && !config_action(action) && strcmp(action, "dns.refresh") && !accounts && !maintenance && !reboot_schedule) {
        const char *const *allowed;
        const char *none[] = {NULL};
        const char *login[] = {"password", NULL};
        const char *setup[] = {"password", "confirm", NULL};
        const char *password[] = {"current", "password", "confirm", NULL};
        const char *token[] = {"token", NULL};
        const char *wol[] = {"mac", NULL};
        if (!strcmp(action, "login")) allowed = login;
        else if (!strcmp(action, "setup")) allowed = setup;
        else if (!strcmp(action, "password")) allowed = password;
        else if (!strcmp(action, "apply.confirm") || !strcmp(action, "apply.revert")) allowed = token;
        else if (!strcmp(action, "wol")) allowed = wol;
        else if (!strcmp(action, "ntp.sync")) allowed = none;
        else allowed = none;
        if (!keys_only(body, allowed, &error)) goto done;
    }
    int authenticated = auth_load(&session, &error);
    if (authenticated < 0) goto done;
    if (!post && !strcmp(action, "session")) {
        data = auth_describe(&session, authenticated == 1); goto done;
    }
    if (post && (!strcmp(action, "login") || !strcmp(action, "setup"))) {
        data = !strcmp(action, "login") ? auth_login(body, &session, &error) : auth_setup(body, &session, &error);
        if (data) cookie = 1;
        goto done;
    }
    if (!authenticated) {
        set_error(&error, 401, "AUTH_REQUIRED", "请登录后操作。"); cookie = -1; goto done;
    }
    if (post && !secure_equal(session.csrf, env("HTTP_X_CSRF_TOKEN"))) {
        set_error(&error, 403, "CSRF", "会话校验失败，请刷新页面后重试。"); goto done;
    }
    if (upload && strcmp(env("HTTP_X_R3G_REQUEST"), "1")) {
        set_error(&error, 403, "REQUEST_HEADER", "缺少管理请求标记。"); goto done;
    }
    if (post && maintenance_is_pending() && strcmp(action, "logout") &&
        strcmp(action, "maintenance.cancel")) {
        set_error(&error, 409, "MAINTENANCE_PENDING", "设备维护已排队，请先核对维护状态。"); goto done;
    }
    if (post && !strcmp(action, "logout")) {
        cookie = -1;
        if (!auth_logout(&session)) set_error(&error, 503, "LOGOUT_FAILED", "无法撤销服务器会话，请重试退出。");
        else data = json_object_new_object();
        goto done;
    }
    if (!strcmp(action, "vpn.accounts"))
        data = post ? vpn_accounts_set(body, &session, &error) : vpn_accounts_get(&error);
    else if (post && !strcmp(action, "vpn.accounts.reveal")) data = vpn_accounts_reveal(body, &session, &error);
    else if (!post && !strcmp(action, "maintenance")) data = maintenance_get(&session, &error);
    else if (post && !strcmp(action, "maintenance.backup")) {
        const char *none[] = {NULL};
        if (keys_only(body, none, &error)) { alarm(100); data = maintenance_backup(&session, &error); }
    }
    else if (upload) { alarm(115); data = maintenance_upload(&session, &error); }
    else if (post && !strcmp(action, "maintenance.commit")) { alarm(115); data = maintenance_commit(body, &session, &error); }
    else if (post && !strcmp(action, "maintenance.cancel")) data = maintenance_cancel(body, &session, &error);
    else if (!post && !strcmp(action, "mac.clone")) data = clone_mac_get(env("REMOTE_ADDR"), &error);
    else if (!post && !strcmp(action, "status")) data = status_get(&error);
    else if (!post && !strcmp(action, "logs")) data = logs_get(&error);
    else if (!post && !strcmp(action, "apply.status")) data = apply_status(&session, &error);
    else if (post && !strcmp(action, "apply.confirm")) data = apply_confirm(body, &session, &error);
    else if (post && !strcmp(action, "apply.revert")) data = apply_revert(body, &session, &error);
    else if (post && !strcmp(action, "password")) {
        data = auth_change_password(body, &session, &error);
        if (data) cookie = 1;
    }
    else if (post && !strcmp(action, "reboot")) data = queue_reboot(&error);
    else if (reboot_schedule) data = post ? reboot_schedule_set(body, &error) : reboot_schedule_get(&error);
    else if (!post && !strcmp(action, "wol")) data = wol_get(&error);
    else if (post && !strcmp(action, "wol")) data = wol_wake(body, &error);
    else if (post && !strcmp(action, "dns.refresh")) {
        /* 75 s for the helper, 10 s for validation, locking and the reply.
         * With up to 30 s before authentication, keep this below uhttpd's
         * 120 s script timeout. Other actions retain their normal alarms. */
        alarm(R3G_DNS_REFRESH_TIMEOUT + 10);
        data = dns_refresh(body, &error);
    }
    else if (post && !strcmp(action, "ntp.sync")) {
        if (json_object_object_length(body) != 0)
            set_error(&error, 400, "NTP_SYNC_BODY", "立即对时不接受请求字段。");
        else
            data = ntp_sync(body, &error);
    }
    else if (config_action(action)) {
        bool upnp_status = !strcmp(action, "upnp.status");
        bool upnp_mapping = upnp_mapping_action(action);
        if ((post && upnp_status) || (!post && upnp_mapping)) {
            set_error(&error, 405, "METHOD", "此操作不支持该请求方法。");
            goto done;
        }
        /* Leave time for the global lock, service checks and reloads. DNS
         * additionally applies filtering and interception before reloading. */
        if (post && (!strcmp(action, "dns") || !strcmp(action, "nat.policies") ||
                     !strcmp(action, "ip.groups") || !strcmp(action, "time.groups"))) alarm(50);
        if (post && (!strcmp(action, "mac.access") || !strcmp(action, "connection.limits") || !strcmp(action, "mac.groups"))) alarm(50);
        if (post && (!strcmp(action, "ipv6.groups") || !strcmp(action, "network") ||
                     !strcmp(action, "ipv6") || !strcmp(action, "vlan") || !strcmp(action, "dhcp"))) alarm(50);
        if (upnp_status || upnp_mapping || !strcmp(action, "upnp")) alarm(50);
        if (post && !strncmp(action, "vpn.", 4)) alarm(50);
        if (post && !strcmp(action, "multiwan")) alarm(116);
        data = post ? config_set(action, body, &session, &error) : config_get(action, &error);
    }
    else set_error(&error, 404, "NOT_FOUND", "操作不存在或不支持此方法。");
done:
    reply(data, &error, &session, cookie);
    if (body) json_object_put(body);
    memset(&session, 0, sizeof(session));
    return 0;
}
