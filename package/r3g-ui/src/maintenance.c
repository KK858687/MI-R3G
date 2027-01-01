/* SPDX-License-Identifier: GPL-2.0-only */
#include "maintenance.h"
#include <uci.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define M_DIR R3G_RUNTIME "/maintenance"
#define M_STATE M_DIR "/state.json"
#define M_UPLOAD M_DIR "/upload"
#define M_BOARD "xiaomi,mi-router-3g"
#define M_PROFILE "xiaomi_mi-router-3g"
#define M_TAR_PREFIX "sysupgrade-" M_PROFILE
#define M_FORMAT "r3g-lite-settings-v1"
#define M_FILE_MAX (256U * 1024U)
#define M_BACKUP_MAX (2U * 1024U * 1024U)
#define M_FIRMWARE_MAX (64U * 1024U * 1024U)
#define M_RESERVE (16U * 1024U * 1024U)
#define M_TTL 900
#define M_DEPTH 32
#define M_KEYS 32768U

struct m_file { const char *path, *uci; bool required; };
/* Never add credential databases, executable files, certs, calibration or flash
 * devices here. Optional absence is explicitly represented by a null value. */
static const struct m_file m_files[] = {
    {"/etc/config/network", "network", true},
    {"/etc/config/wireless", "wireless", true},
    {"/etc/config/system", "system", true},
    {"/etc/config/dhcp", "dhcp", true},
    {"/etc/config/firewall", "firewall", true},
    {"/etc/config/smartdns", "smartdns", false},
    {"/etc/config/ddns", "ddns", false},
    {"/etc/config/upnpd", "upnpd", false},
    {"/etc/config/mwan3", "mwan3", false},
    {"/etc/r3g-ui/nat-policies.json", NULL, false},
    {"/etc/r3g-ui/mac-groups.json", NULL, false},
    {"/etc/r3g-ui/ipv6-groups.json", NULL, false},
    {"/etc/r3g-ui/time-groups.json", NULL, false},
    {"/etc/r3g-ui/connection-limits.json", NULL, false},
    {"/etc/r3g-ui/mac-access.json", NULL, false},
    {"/etc/r3g-ui/vpn-frp-server.json", NULL, false},
    {"/etc/r3g-ui/vpn-frp-client.json", NULL, false},
    {"/etc/r3g-ui/vpn-pptp-server.json", NULL, false},
    {"/etc/r3g-ui/vpn-pptp-client.json", NULL, false},
    {"/etc/r3g-ui/vpn-l2tp-server.json", NULL, false},
    {"/etc/r3g-ui/vpn-l2tp-client.json", NULL, false},
    {"/etc/r3g-ui/vpn-ikev2-server.json", NULL, false},
    {"/etc/r3g-ui/vpn-ikev2-client.json", NULL, false},
    {"/etc/r3g-ui/vpn-ipsec-server.json", NULL, false},
    {"/etc/r3g-ui/vpn-ipsec-client.json", NULL, false},
    {"/etc/r3g-ui/vpn-wireguard-server.json", NULL, false},
    {"/etc/r3g-ui/vpn-wireguard-client.json", NULL, false},
    {"/etc/r3g-ui/vpn-accounts.json", NULL, false},
    {R3G_REBOOT_SCHEDULE_CONFIG, NULL, false},
    {R3G_REBOOT_SCHEDULE_STATE, NULL, false}
};
#define M_COUNT (sizeof(m_files) / sizeof(m_files[0]))
#define M_REBOOT_CONFIG (M_COUNT - 2)
#define M_REBOOT_STATE (M_COUNT - 1)
#define M_REBOOT_MAX 4096U
#define M_REBOOT_MIN_SLOT 1703980800LL
#define M_REBOOT_MAX_EPOCH 4102531199LL

struct m_record {
    char session[65], token[65], hash[65], kind[9], state[17], code[49];
    long long created, queued_at;
    size_t size;
    bool keep, allow_backup;
};

/* Restore is not a power-loss transaction. Only the same watchdog that saw a
 * fully successful restore may arm its delayed reboot. A failed state fsync
 * can leave a renamed reboot_queued record: it must NEVER reboot after the
 * ensuing rollback, or after an interrupted/restarted watchdog lost certainty. */
static char m_reboot_armed[65];

static bool m_fail(struct api_error *e, int status, const char *code, const char *message)
{ set_error(e, status, code, message); return false; }

static bool m_hex(const char *s, size_t length)
{
    if (!s || strlen(s) != length) return false;
    for (size_t i = 0; i < length; i++)
        if ((s[i] < '0' || s[i] > '9') && (s[i] < 'a' || s[i] > 'f')) return false;
    return true;
}

/* Large backup JSON needs its own bounded parser; the normal 16 KiB request
 * parser must NOT be relaxed. Preflight rejects duplicate decoded keys, bad
 * UTF-8, json-c extensions, embedded NUL and integer overflow before decoding. */
struct m_scan { const char *p, *end; unsigned keys; };
static bool m_utf8(const char *text, size_t length)
{
    const unsigned char *p = (const unsigned char *)text, *end = p + length;
    while (p < end) {
        uint32_t cp;
        unsigned extra;
        unsigned char c = *p++;
        if (c < 0x80) continue;
        if (c >= 0xc2 && c <= 0xdf) { extra = 1; cp = c & 31; }
        else if (c >= 0xe0 && c <= 0xef) { extra = 2; cp = c & 15; }
        else if (c >= 0xf0 && c <= 0xf4) { extra = 3; cp = c & 7; }
        else return false;
        if ((size_t)(end - p) < extra) return false;
        for (unsigned i = 0; i < extra; i++) {
            if ((*p & 0xc0) != 0x80) return false;
            cp = (cp << 6) | (*p++ & 63);
        }
        if ((extra == 1 && cp < 0x80) || (extra == 2 && cp < 0x800) ||
            (extra == 3 && cp < 0x10000) || cp > 0x10ffff ||
            (cp >= 0xd800 && cp <= 0xdfff) || (cp >= 0x80 && cp <= 0x9f)) return false;
    }
    return true;
}

static bool m_text(const char *text, size_t length)
{
    if (!text || !m_utf8(text, length)) return false;
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char)text[i];
        if ((c < 32 && c != '\n' && c != '\r' && c != '\t') || c == 127) return false;
    }
    return true;
}

static void m_ws(struct m_scan *s)
{ while (s->p < s->end && strchr(" \t\r\n", *s->p)) s->p++; }

static int m_hex4(struct m_scan *s)
{
    int value = 0;
    for (unsigned i = 0; i < 4; i++) {
        unsigned c;
        if (s->p == s->end) return -1;
        c = (unsigned char)*s->p++;
        if (c >= '0' && c <= '9') c -= '0';
        else if ((c | 32) >= 'a' && (c | 32) <= 'f') c = (c | 32) - 'a' + 10;
        else return -1;
        value = value * 16 + (int)c;
    }
    return value;
}

static json_object *m_string(struct m_scan *s)
{
    const char *start = s->p;
    bool closed = false;
    if (s->p == s->end || *s->p++ != '"') return NULL;
    while (s->p < s->end) {
        unsigned char c = (unsigned char)*s->p++;
        if (c == '"') { closed = true; break; }
        if (c < 32 || c == 127) return NULL;
        if (c != '\\') continue;
        if (s->p == s->end) return NULL;
        c = (unsigned char)*s->p++;
        if (c == 'u') {
            int cp = m_hex4(s);
            if (cp <= 0 || (cp >= 127 && cp <= 159) || (cp < 32 && cp != 9 && cp != 10 && cp != 13) ||
                (cp >= 0xdc00 && cp <= 0xdfff)) return NULL;
            if (cp >= 0xd800 && cp <= 0xdbff) {
                if (s->end - s->p < 6 || s->p[0] != '\\' || s->p[1] != 'u') return NULL;
                s->p += 2;
                int low = m_hex4(s);
                if (low < 0xdc00 || low > 0xdfff) return NULL;
            }
        } else if (!strchr("\"\\/nrt", c)) return NULL;
    }
    if (!closed) return NULL;
    size_t length = (size_t)(s->p - start);
    char *copy = malloc(length + 1);
    json_object *value;
    if (!copy) return NULL;
    memcpy(copy, start, length);
    copy[length] = 0;
    value = json_tokener_parse(copy);
    memset(copy, 0, length);
    free(copy);
    if (!value || !json_object_is_type(value, json_type_string) ||
        strlen(json_object_get_string(value)) != (size_t)json_object_get_string_len(value)) {
        if (value) json_object_put(value);
        return NULL;
    }
    return value;
}

static bool m_scalar(struct m_scan *s)
{
    const char *start = s->p, *p, *end;
    bool negative = false, floating = false;
    while (s->p < s->end && !strchr(",]} \t\r\n", *s->p)) s->p++;
    size_t length = (size_t)(s->p - start);
    if ((length == 4 && (!memcmp(start, "true", 4) || !memcmp(start, "null", 4))) ||
        (length == 5 && !memcmp(start, "false", 5))) return true;
    p = start; end = s->p;
    if (p < end && *p == '-') { p++; negative = true; }
    if (p == end) return false;
    if (*p == '0') p++;
    else {
        if (*p < '1' || *p > '9') return false;
        while (p < end && *p >= '0' && *p <= '9') p++;
    }
    if (p < end && *p == '.') {
        const char *fraction = ++p;
        floating = true;
        while (p < end && *p >= '0' && *p <= '9') p++;
        if (p == fraction) return false;
    }
    if (p < end && (*p == 'e' || *p == 'E')) {
        const char *exponent;
        floating = true; p++;
        if (p < end && (*p == '+' || *p == '-')) p++;
        exponent = p;
        while (p < end && *p >= '0' && *p <= '9') p++;
        if (p == exponent) return false;
    }
    if (p != end) return false;
    if (floating) {
        char *parsed;
        double value = strtod(start, &parsed);
        return parsed == end && isfinite(value);
    }
    uint64_t value = 0, limit = negative ? (uint64_t)INT64_MAX + 1 : UINT64_MAX;
    for (p = start + (negative ? 1 : 0); p < end; p++) {
        unsigned digit = (unsigned)(*p - '0');
        if (value > (limit - digit) / 10) return false;
        value = value * 10 + digit;
    }
    return true;
}

static bool m_value(struct m_scan *s, unsigned depth)
{
    json_object *keys = NULL;
    bool ok = false;
    char open, close;
    if (depth >= M_DEPTH) return false;
    m_ws(s);
    if (s->p == s->end) return false;
    open = *s->p;
    if (open == '"') {
        json_object *v = m_string(s);
        if (!v) return false;
        json_object_put(v); return true;
    }
    if (open != '{' && open != '[') return m_scalar(s);
    close = open == '{' ? '}' : ']'; s->p++; m_ws(s);
    if (s->p < s->end && *s->p == close) { s->p++; return true; }
    if (open == '{' && !(keys = json_object_new_object())) return false;
    while (s->p < s->end) {
        if (keys) {
            json_object *key = m_string(s), *unused;
            if (!key) break;
            const char *name = json_object_get_string(key);
            bool duplicate = json_object_object_get_ex(keys, name, &unused);
            if (duplicate || ++s->keys > M_KEYS || json_object_object_add(keys, name, NULL) < 0) {
                json_object_put(key); break;
            }
            json_object_put(key); m_ws(s);
            if (s->p == s->end || *s->p++ != ':') break;
        }
        if (!m_value(s, depth + 1)) break;
        m_ws(s);
        if (s->p == s->end) break;
        if (*s->p == close) { s->p++; ok = true; break; }
        if (*s->p++ != ',') break;
        m_ws(s);
    }
    if (keys) json_object_put(keys);
    return ok;
}

static json_object *m_parse(const char *text, size_t length)
{
    if (!text || !length || length > M_BACKUP_MAX || !m_text(text, length)) return NULL;
    struct m_scan scan = {text, text + length, 0};
    struct json_tokener *tok;
    json_object *o;
    size_t end;
    m_ws(&scan);
    if (scan.p == scan.end || *scan.p != '{' || !m_value(&scan, 0)) return NULL;
    m_ws(&scan);
    if (scan.p != scan.end || !(tok = json_tokener_new_ex(M_DEPTH))) return NULL;
    /* json-c STRICT mishandles high-bit bytes on some signed-char builds.
     * The independent grammar/Unicode preflight above is mandatory. */
    json_tokener_set_flags(tok, 0);
    o = json_tokener_parse_ex(tok, text, (int)length);
    end = json_tokener_get_parse_end(tok);
    while (end < length && strchr(" \t\r\n", text[end])) end++;
    if (json_tokener_get_error(tok) != json_tokener_success || end != length ||
        !o || !json_object_is_type(o, json_type_object)) {
        if (o) json_object_put(o);
        o = NULL;
    }
    json_tokener_free(tok);
    return o;
}

static bool m_keys(json_object *o, const char *const allowed[], size_t count)
{
    if (!o || !json_object_is_type(o, json_type_object) ||
        (size_t)json_object_object_length(o) != count) return false;
    json_object_object_foreach(o, key, value) {
        bool found = false;
        (void)value;
        for (size_t i = 0; i < count; i++) if (!strcmp(key, allowed[i])) found = true;
        if (!found) return false;
    }
    return true;
}

static bool m_equal_string(json_object *o, const char *key, const char *value)
{
    json_object *v;
    return o && json_object_is_type(o, json_type_object) && json_object_object_get_ex(o, key, &v) && v &&
           json_object_is_type(v, json_type_string) &&
           (size_t)json_object_get_string_len(v) == strlen(value) &&
           !strcmp(json_object_get_string(v), value);
}

/* Backup validation is pure: never call the schedule API while holding the
 * maintenance lock. Keep this schema aligned with reboot_schedule.c; tests
 * compare both production parsers, including every supported calendar day. */
static bool m_reboot_path(const char *path)
{ return !strcmp(path, R3G_REBOOT_SCHEDULE_CONFIG) || !strcmp(path, R3G_REBOOT_SCHEDULE_STATE); }

static bool m_reboot_number(json_object *o, const char *key, int64_t min, int64_t max)
{
    json_object *v = jget(o, key);
    return v && json_object_is_type(v, json_type_int) && json_object_get_int64(v) >= min &&
           json_object_get_uint64(v) <= (uint64_t)max;
}

static bool m_reboot_string(json_object *o, const char *key)
{
    json_object *v = jget(o, key);
    return v && json_object_is_type(v, json_type_string) &&
           strlen(json_object_get_string(v)) == (size_t)json_object_get_string_len(v);
}

static int m_reboot_digits(const char *s, size_t length)
{
    int value = 0;
    for (size_t i = 0; i < length; i++) {
        if (s[i] < '0' || s[i] > '9') return -1;
        value = value * 10 + s[i] - '0';
    }
    return value;
}

static bool m_reboot_date(const char *s)
{
    static const int days[] = {31,28,31,30,31,30,31,31,30,31,30,31};
    if (strlen(s) != 10 || s[4] != '-' || s[7] != '-') return false;
    int year = m_reboot_digits(s, 4), month = m_reboot_digits(s + 5, 2), day = m_reboot_digits(s + 8, 2);
    return year >= 2024 && year <= 2099 && month >= 1 && month <= 12 && day >= 1 &&
           day <= days[month - 1] + (month == 2 && year % 4 == 0 && (year % 100 != 0 || year % 400 == 0));
}

static bool m_reboot_time(const char *s)
{
    if (strlen(s) != 5 || s[2] != ':') return false;
    int hour = m_reboot_digits(s, 2), minute = m_reboot_digits(s + 3, 2);
    return hour >= 0 && hour <= 23 && minute >= 0 && minute <= 59;
}

static bool m_reboot_config(json_object *o, unsigned *weekdays)
{
    const char *const keys[] = {"enabled", "mode", "time", "date", "weekdays"};
    json_object *days = jget(o, "weekdays");
    unsigned seen = 0;
    if (!m_keys(o, keys, 5) || !json_object_is_type(jget(o, "enabled"), json_type_boolean) ||
        !m_reboot_string(o, "mode") || !m_reboot_string(o, "time") || !m_reboot_string(o, "date") ||
        !m_reboot_time(jstr(o, "time")) || !days || !json_object_is_type(days, json_type_array) ||
        json_object_array_length(days) > 7) return false;
    const char *mode = jstr(o, "mode"), *date = jstr(o, "date");
    if (strcmp(mode, "once") && strcmp(mode, "weekly") && strcmp(mode, "daily")) return false;
    if (!strcmp(mode, "once") ? !m_reboot_date(date) : *date != '\0') return false;
    for (size_t i = 0; i < json_object_array_length(days); i++) {
        json_object *v = json_object_array_get_idx(days, i);
        if (!v || !json_object_is_type(v, json_type_int) || json_object_get_int64(v) < 0 || json_object_get_uint64(v) > 6) return false;
        unsigned bit = 1U << (unsigned)json_object_get_int(v);
        if (seen & bit) return false;
        seen |= bit;
    }
    if (!strcmp(mode, "weekly") ? !seen : seen != 0) return false;
    if (weekdays) *weekdays = seen;
    return true;
}

static bool m_reboot_pair(const char *config_text, const char *state_text, json_object **record)
{
    const char *const keys[] = {"version", "generation", "config", "saved_at", "consumed_at", "consumed_civil"};
    json_object *config = NULL, *state = NULL, *binding;
    unsigned config_days, binding_days;
    bool ok = false;
    if (record) *record = NULL;
    if (!config_text && !state_text) return true;
    if (!config_text || !state_text || strlen(config_text) > M_REBOOT_MAX || strlen(state_text) > M_REBOOT_MAX) return false;
    config = m_parse(config_text, strlen(config_text)); state = m_parse(state_text, strlen(state_text));
    binding = jget(state, "config");
    if (!m_reboot_config(config, &config_days) || !m_keys(state, keys, 6) ||
        !m_reboot_number(state, "version", 1, 1) || !m_reboot_number(state, "generation", 1, INT64_MAX - 1) ||
        !m_reboot_number(state, "saved_at", 0, M_REBOOT_MAX_EPOCH) ||
        !m_reboot_number(state, "consumed_at", 0, M_REBOOT_MAX_EPOCH) || !m_reboot_string(state, "consumed_civil") ||
        !m_reboot_config(binding, &binding_days) || config_days != binding_days ||
        json_object_get_boolean(jget(config, "enabled")) != json_object_get_boolean(jget(binding, "enabled")) ||
        strcmp(jstr(config, "mode"), jstr(binding, "mode")) || strcmp(jstr(config, "time"), jstr(binding, "time")) ||
        strcmp(jstr(config, "date"), jstr(binding, "date"))) goto done;
    const char *civil = jstr(state, "consumed_civil");
    int64_t consumed = json_object_get_int64(jget(state, "consumed_at"));
    if (!consumed ? *civil != '\0' : (consumed < M_REBOOT_MIN_SLOT || strlen(civil) != 16 || civil[10] != 'T')) goto done;
    if (consumed) {
        char date[11]; memcpy(date, civil, 10); date[10] = 0;
        if (!m_reboot_date(date) || !m_reboot_time(civil + 11)) goto done;
    }
    ok = true;
    if (record) { *record = state; state = NULL; }
done:
    json_object_put(config); json_object_put(state); return ok;
}

/* A missing OPTIONAL application directory is absence, not a reason to create
 * it during a backup. Creation is used ONLY after explicit restore commit.
 * Existing unsafe directories are never chmod'ed or repaired. */
static int m_reboot_parent(bool create, bool *absent)
{
    const char *const parts[] = {"etc", "r3g-ui", "reboot-schedule"};
    struct stat st, named;
    int fd = -1, child = -1, error = EACCES;
    *absent = false;
    if (geteuid() != 0) goto fail;
    fd = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0 || fstat(fd, &st) < 0 || !S_ISDIR(st.st_mode) || st.st_uid != 0 || (st.st_mode & 0022)) goto fail;
    for (unsigned i = 0; i < 3; i++) {
        child = openat(fd, parts[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (child < 0 && errno == ENOENT && i > 0) {
            if (!create) { *absent = true; error = ENOENT; goto fail; }
            if (mkdirat(fd, parts[i], 0700) < 0 || fsync(fd) < 0) goto fail;
            child = openat(fd, parts[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (child < 0 || fsync(child) < 0) goto fail;
        }
        if (child < 0 || fstat(child, &st) < 0 || !S_ISDIR(st.st_mode) || st.st_uid != 0 ||
            (i ? (st.st_mode & 07777) != 0700 : (st.st_mode & 0022) != 0) ||
            fstatat(fd, parts[i], &named, AT_SYMLINK_NOFOLLOW) < 0 ||
            st.st_dev != named.st_dev || st.st_ino != named.st_ino) goto fail;
        if (close(fd) < 0) { fd = -1; goto fail; }
        fd = child; child = -1;
    }
    return fd;
fail:
    if (child >= 0 && close(child) < 0) { *absent = false; error = EACCES; }
    if (fd >= 0 && close(fd) < 0) { *absent = false; error = EACCES; }
    errno = error; return -1;
}

static bool m_directory(int fd)
{
    struct stat st;
    if (fstat(fd, &st) || !S_ISDIR(st.st_mode) ||
        (st.st_uid != 0 && st.st_uid != geteuid())) return false;
    return !(st.st_mode & 0022) || (st.st_uid == 0 && (st.st_mode & S_ISVTX));
}

/* Resolve every ancestor without following links, retaining the final parent
 * fd for reads/deletion. Fixed paths are never supplied by the client. */
static int m_parent(const char *path, char leaf[128])
{
    char copy[512], *part, *next, *last;
    int fd = -1, child;
    size_t length = strlen(path);
    if (path[0] != '/' || path[1] == '/' || length >= sizeof(copy)) return -1;
    memcpy(copy, path, length + 1);
    last = strrchr(copy, '/');
    if (!last || !last[1] || strlen(last + 1) >= 128 ||
        !strcmp(last + 1, ".") || !strcmp(last + 1, "..")) return -1;
    strcpy(leaf, last + 1); *last = 0;
    fd = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0 || !m_directory(fd)) goto fail;
    part = copy + 1;
    while (part < last && *part) {
        next = strchr(part, '/');
        if (next) *next = 0;
        if (!strcmp(part, ".") || !strcmp(part, "..") || !*part) goto fail;
        child = openat(fd, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (child < 0) goto fail;
        if (!m_directory(child)) { close(child); goto fail; }
        close(fd); fd = child;
        if (!next) break;
        part = next + 1;
    }
    return fd;
fail:
    if (fd >= 0) close(fd);
    return -1;
}

static bool m_private(const struct stat *st)
{
    return S_ISREG(st->st_mode) && st->st_uid == geteuid() && st->st_nlink == 1 &&
           (st->st_mode & 07777) == 0600;
}

static bool m_same(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

static int m_open(const char *path, size_t maximum, bool secret, struct stat *st)
{
    char leaf[128];
    bool schedule = m_reboot_path(path), absent;
    int parent, fd;
    if (schedule) {
        parent = m_reboot_parent(false, &absent);
        strcpy(leaf, !strcmp(path, R3G_REBOOT_SCHEDULE_CONFIG) ? "config.json" : "state.json");
    } else parent = m_parent(path, leaf);
    if (parent < 0) { if (!schedule) errno = EACCES; return -1; }
    fd = openat(parent, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int error = errno;
    close(parent); errno = error;
    if (fd < 0) return -1;
    if (fstat(fd, st) || !S_ISREG(st->st_mode) || st->st_nlink != 1 ||
        (st->st_uid != 0 && st->st_uid != geteuid()) || (st->st_mode & 0022) ||
        st->st_size < 0 || (uint64_t)st->st_size > maximum || ((secret || schedule) && !m_private(st)) ||
        (schedule && (st->st_uid != 0 || st->st_size < 1 || (uint64_t)st->st_size > M_REBOOT_MAX))) {
        close(fd); errno = EACCES; return -1;
    }
    return fd;
}

static char *m_read(const char *path, size_t maximum, bool secret, bool *absent)
{
    struct stat st, after;
    char *data = NULL, extra;
    size_t used = 0;
    int fd = m_open(path, maximum, secret, &st);
    *absent = false;
    if (fd < 0) { *absent = errno == ENOENT; return NULL; }
    data = malloc((size_t)st.st_size + 1);
    if (!data) goto fail;
    while (used < (size_t)st.st_size) {
        ssize_t n = read(fd, data + used, (size_t)st.st_size - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) goto fail;
        used += (size_t)n;
    }
    ssize_t n;
    do { n = read(fd, &extra, 1); } while (n < 0 && errno == EINTR);
    if (n != 0 || fstat(fd, &after) || !m_same(&st, &after) || !m_text(data, used)) goto fail;
    if (m_reboot_path(path)) {
        struct stat named;
        int check = m_open(path, maximum, true, &named);
        bool unchanged = check >= 0 && m_same(&st, &named);
        if (check >= 0 && close(check) < 0) unchanged = false;
        if (!unchanged) goto fail;
    }
    data[used] = 0;
    if (close(fd)) { fd = -1; goto fail; }
    return data;
fail:
    if (fd >= 0) close(fd);
    if (data) { memset(data, 0, (size_t)st.st_size); free(data); }
    return NULL;
}

static bool m_remove(const char *path, bool secret)
{
    char leaf[128];
    struct stat st;
    int parent = m_parent(path, leaf);
    bool ok = false;
    if (parent < 0) return false;
    if (fstatat(parent, leaf, &st, AT_SYMLINK_NOFOLLOW)) ok = errno == ENOENT;
    else if (S_ISREG(st.st_mode) && st.st_nlink == 1 &&
             (st.st_uid == 0 || st.st_uid == geteuid()) && (!secret || m_private(&st)))
        ok = unlinkat(parent, leaf, 0) == 0 && fsync(parent) == 0;
    if (close(parent)) ok = false;
    return ok;
}

static bool m_runtime(void)
{
    char leaf[128];
    int parent;
    if (!ensure_private_dir(R3G_RUNTIME) || !ensure_private_dir(M_DIR)) return false;
    parent = m_parent(M_STATE, leaf);
    if (parent < 0) return false;
    struct stat st;
    bool ok = fstat(parent, &st) == 0 && st.st_uid == geteuid() && (st.st_mode & 07777) == 0700;
    if (close(parent)) ok = false;
    return ok;
}

static bool m_pending_record(const struct m_record *r)
{
    return !strcmp(r->state, "queued") || !strcmp(r->state, "executing") ||
           !strcmp(r->state, "reboot_queued");
}

static bool m_kind(const char *kind)
{ return !strcmp(kind, "firmware") || !strcmp(kind, "backup"); }

static bool m_record_parse(json_object *o, struct m_record *r)
{
    const char *const keys[] = {"version", "session", "token", "sha256", "kind", "state",
        "code", "created", "queued_at", "size", "keep", "allow_backup"};
    json_object *v;
    memset(r, 0, sizeof(*r));
    if (!m_keys(o, keys, sizeof(keys) / sizeof(keys[0])) ||
        !json_object_is_type(jget(o, "version"), json_type_int) ||
        json_object_get_int64(jget(o, "version")) != 1) return false;
    const char *const strings[] = {"session", "token", "sha256", "kind", "state", "code"};
    for (size_t i = 0; i < sizeof(strings) / sizeof(strings[0]); i++)
        if (!json_object_is_type(jget(o, strings[i]), json_type_string)) return false;
    if (!m_hex(jstr(o, "session"), 64) || !m_hex(jstr(o, "token"), 64) ||
        (*jstr(o, "sha256") && !m_hex(jstr(o, "sha256"), 64)) || !m_kind(jstr(o, "kind"))) return false;
    const char *state = jstr(o, "state");
    if (strcmp(state, "staged") && strcmp(state, "uploading") && strcmp(state, "queued") &&
        strcmp(state, "executing") && strcmp(state, "reboot_queued") && strcmp(state, "failed")) return false;
    if (strlen(jstr(o, "code")) > 48) return false;
    for (const char *p = jstr(o, "code"); *p; p++)
        if ((*p < 'A' || *p > 'Z') && *p != '_') return false;
    const char *const numbers[] = {"created", "queued_at", "size"};
    for (size_t i = 0; i < sizeof(numbers) / sizeof(numbers[0]); i++) {
        v = jget(o, numbers[i]);
        if (!json_object_is_type(v, json_type_int) || json_object_get_int64(v) < 0 ||
            json_object_get_uint64(v) > (uint64_t)LLONG_MAX) return false;
    }
    if (!json_object_is_type(jget(o, "keep"), json_type_boolean) ||
        !json_object_is_type(jget(o, "allow_backup"), json_type_boolean)) return false;
    strcpy(r->session, jstr(o, "session")); strcpy(r->token, jstr(o, "token"));
    strcpy(r->hash, jstr(o, "sha256")); strcpy(r->kind, jstr(o, "kind"));
    strcpy(r->state, state); strcpy(r->code, jstr(o, "code"));
    r->created = json_object_get_int64(jget(o, "created"));
    r->queued_at = json_object_get_int64(jget(o, "queued_at"));
    uint64_t size = json_object_get_uint64(jget(o, "size"));
    if (!r->created || size > (!strcmp(r->kind, "firmware") ? M_FIRMWARE_MAX : M_BACKUP_MAX)) return false;
    r->size = (size_t)size;
    r->keep = json_object_get_boolean(jget(o, "keep"));
    r->allow_backup = json_object_get_boolean(jget(o, "allow_backup"));
    if ((!strcmp(state, "staged") || m_pending_record(r)) && (!*r->hash || !r->size)) return false;
    if (m_pending_record(r) && (r->queued_at < r->created || r->queued_at - r->created > M_TTL)) return false;
    return true;
}

/* 1 valid, 0 missing, -1 unsafe/corrupt: never silently discard a bad queue. */
static int m_load(struct m_record *r)
{
    bool absent;
    char *text = m_read(M_STATE, 4096, true, &absent);
    json_object *o;
    bool ok;
    memset(r, 0, sizeof(*r));
    if (!text) return absent ? 0 : -1;
    o = m_parse(text, strlen(text));
    memset(text, 0, strlen(text)); free(text);
    ok = o && m_record_parse(o, r);
    if (o) json_object_put(o);
    return ok ? 1 : -1;
}

static bool m_save(const struct m_record *r)
{
    json_object *o = json_object_new_object();
    if (!o) return false;
    add_int(o, "version", 1); add_string(o, "session", r->session);
    add_string(o, "token", r->token); add_string(o, "sha256", r->hash);
    add_string(o, "kind", r->kind); add_string(o, "state", r->state); add_string(o, "code", r->code);
    add_int(o, "created", r->created); add_int(o, "queued_at", r->queued_at);
    add_int(o, "size", (int64_t)r->size); add_bool(o, "keep", r->keep); add_bool(o, "allow_backup", r->allow_backup);
    const char *text = json_object_to_json_string_ext(o, JSON_C_TO_STRING_PLAIN);
    bool ok = text && write_atomic(M_STATE, text, strlen(text), 0600);
    json_object_put(o); return ok;
}

static bool m_failed(struct m_record *r, const char *code)
{
    strcpy(r->state, "failed");
    snprintf(r->code, sizeof(r->code), "%s", code);
    return m_save(r);
}

static bool m_owner(const struct m_record *r, const struct session *s)
{ return s && m_hex(s->id, 64) && secure_equal(r->session, s->id); }

static bool m_expired(const struct m_record *r, long long now)
{ return now <= 0 || now < r->created || now - r->created >= M_TTL; }

static bool m_reboot_pending(void)
{
    struct stat st;
    if (!lstat(R3G_RUNTIME "/reboot", &st)) return true;
    return errno != ENOENT;
}

static bool m_board(void)
{
    json_object *o = ubus_call("system", "board");
    bool ok = o && m_equal_string(o, "board_name", M_BOARD);
    if (o) json_object_put(o);
    return ok;
}

static bool m_tools(void)
{
    return access("/sbin/sysupgrade", X_OK) == 0 &&
           access("/usr/libexec/validate_firmware_image", X_OK) == 0 &&
           access("/usr/bin/fwtool", X_OK) == 0 && access("/usr/bin/sha256sum", X_OK) == 0;
}

/* The apply daemon's private heartbeat and POSIX lease must agree. A mere
 * heartbeat filename (or a recently exited daemon) cannot authorize a queue. */
static bool m_watchdog_ready(void)
{
    struct stat st;
    struct flock lease;
    struct timespec now;
    bool absent, ok = false;
    int fd = m_open(R3G_WATCHDOG_LOCK, 0, true, &st);
    char *text = NULL;
    json_object *o = NULL;
    if (fd < 0) return false;
    memset(&lease, 0, sizeof(lease)); lease.l_type = F_WRLCK; lease.l_whence = SEEK_SET;
    if (fcntl(fd, F_GETLK, &lease) || lease.l_type != F_WRLCK || lease.l_pid <= 0) goto done;
    text = m_read(R3G_WATCHDOG_HEARTBEAT, 2048, true, &absent);
    if (!text || !(o = m_parse(text, strlen(text))) || clock_gettime(CLOCK_MONOTONIC, &now)) goto done;
    const char *const keys[] = {"version", "pid", "instance", "sequence", "updated_ms"};
    if (!m_keys(o, keys, sizeof(keys) / sizeof(keys[0])) || !m_hex(jstr(o, "instance"), 64)) goto done;
    const char *const ints[] = {"version", "pid", "sequence", "updated_ms"};
    for (size_t i = 0; i < sizeof(ints) / sizeof(ints[0]); i++)
        if (!json_object_is_type(jget(o, ints[i]), json_type_int)) goto done;
    long long updated = json_object_get_int64(jget(o, "updated_ms"));
    long long current = (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
    ok = json_object_get_int64(jget(o, "version")) == 1 &&
         json_object_get_int64(jget(o, "pid")) == lease.l_pid &&
         json_object_get_int64(jget(o, "sequence")) > 0 && updated > 0 && updated <= current &&
         current - updated <= R3G_WATCHDOG_MAX_AGE_MS;
done:
    if (o) json_object_put(o);
    if (text) free(text);
    close(fd); return ok;
}

static bool m_uci(const char *text, size_t length, const char *name)
{
    struct uci_context *ctx = uci_alloc_context();
    struct uci_package *package = NULL;
    FILE *stream;
    bool ok = false;
    if (!ctx) return false;
    ctx->flags |= UCI_FLAG_STRICT;
    ctx->flags &= ~UCI_FLAG_PERROR; /* Parse errors can contain secrets. */
    stream = fmemopen((void *)text, length, "r");
    if (stream) {
        ok = uci_import(ctx, stream, name, &package, true) == UCI_OK &&
             !ferror(stream) && package && !strcmp(package->e.name, name);
        if (fclose(stream)) ok = false;
    }
    /* Deliberately no uci_load/save/commit: syntax checking is memory only. */
    uci_free_context(ctx); return ok;
}

static bool m_file_valid(size_t index, const char *text, size_t length)
{
    if (length > M_FILE_MAX || !m_text(text, length)) return false;
    if (m_files[index].uci) return m_uci(text, length, m_files[index].uci);
    json_object *o = m_parse(text, length);
    if (!o) return false;
    json_object_put(o); return true;
}

static bool m_backup_valid(json_object *root, struct api_error *e)
{
    const char *const outer[] = {"backup"}, *const keys[] = {"format", "board", "files"};
    json_object *backup, *files;
    size_t total = 0;
    if (!m_keys(root, outer, 1) || !(backup = jget(root, "backup")) ||
        !m_keys(backup, keys, 3) || !m_equal_string(backup, "format", M_FORMAT) ||
        !m_equal_string(backup, "board", M_BOARD) || !(files = jget(backup, "files")) ||
        !json_object_is_type(files, json_type_object) ||
        ((size_t)json_object_object_length(files) != M_COUNT &&
         (size_t)json_object_object_length(files) != M_COUNT - 2))
        return m_fail(e, 400, "BACKUP_FORMAT", "仅接受本界面导出的完整 R3G v1 JSON 备份。");
    bool legacy = (size_t)json_object_object_length(files) == M_COUNT - 2;
    if (legacy && (has_key(files, R3G_REBOOT_SCHEDULE_CONFIG) || has_key(files, R3G_REBOOT_SCHEDULE_STATE)))
        return m_fail(e, 400, "BACKUP_FILES", "旧备份必须完整保留原白名单，不接受单份重启计划文件。");
    for (size_t i = 0; i < M_COUNT; i++) {
        if (legacy && i >= M_REBOOT_CONFIG) continue;
        json_object *v;
        if (!json_object_object_get_ex(files, m_files[i].path, &v) || (!v && m_files[i].required))
            return m_fail(e, 400, "BACKUP_FILES", "备份缺少固定白名单文件或必需配置。");
        if (!v) continue;
        if (!json_object_is_type(v, json_type_string))
            return m_fail(e, 400, "BACKUP_FILES", "备份配置必须为文本，可选缺省文件必须为 null。");
        const char *text = json_object_get_string(v);
        size_t length = (size_t)json_object_get_string_len(v);
        if (strlen(text) != length || length > M_FILE_MAX || total > M_BACKUP_MAX - length ||
            !m_file_valid(i, text, length))
            return m_fail(e, 400, "BACKUP_CONFIG", "备份含有过大、重复 JSON 字段或语法无效的配置。");
        total += length;
    }
    if (!m_reboot_pair(legacy ? NULL : json_object_get_string(jget(files, R3G_REBOOT_SCHEDULE_CONFIG)),
                       legacy ? NULL : json_object_get_string(jget(files, R3G_REBOOT_SCHEDULE_STATE)), NULL))
        return m_fail(e, 400, "BACKUP_REBOOT_SCHEDULE", "重启计划必须包含成对且语义一致的配置和持久消费账本。");
    return true;
}

static bool m_lan_addresses(const char *text, char addresses[2][64])
{
    const char *const names[] = {"lan", "r3g_lan2"};
    struct uci_context *ctx = uci_alloc_context();
    struct uci_package *package = NULL;
    FILE *stream;
    bool ok = false;
    if (!ctx) return false;
    memset(addresses, 0, 2 * 64);
    ctx->flags |= UCI_FLAG_STRICT; ctx->flags &= ~UCI_FLAG_PERROR;
    stream = fmemopen((void *)text, strlen(text), "r");
    if (!stream) goto done;
    int result = uci_import(ctx, stream, "network", &package, true);
    bool readable = !ferror(stream);
    if (fclose(stream)) readable = false;
    if (result != UCI_OK || !readable || !package) goto done;
    for (size_t i = 0; i < 2; i++) {
        struct uci_section *section = uci_lookup_section(ctx, package, names[i]);
        if (!section) { if (i == 0) goto done; continue; }
        if (strcmp(section->type, "interface")) goto done;
        struct uci_option *ip = uci_lookup_option(ctx, section, "ipaddr");
        if (!ip && i == 1) continue;
        if (!ip || ip->type != UCI_TYPE_STRING || strlen(ip->v.string) >= 64 || !v_ipv4(ip->v.string) ||
            !uci_lookup_option_string(ctx, section, "proto") ||
            strcmp(uci_lookup_option_string(ctx, section, "proto"), "static")) goto done;
        strcpy(addresses[i], ip->v.string);
    }
    ok = true;
done:
    uci_free_context(ctx); return ok;
}

/* The authorized whitelist deliberately excludes uhttpd and certificates.
 * Existing UI installations bind HTTPS to the saved LAN IPv4 addresses, NOT
 * to wildcard/WAN addresses. Until the integrator explicitly authorizes a
 * derived, rollback-protected listener migration, reject rather than claim a
 * different-address restore that would strand management after reboot. */
static bool m_restore_lans(json_object *root, struct api_error *e)
{
    json_object *network = jget(jget(jget(root, "backup"), "files"), "/etc/config/network");
    char before[2][64], after[2][64];
    bool absent;
    char *current = m_read("/etc/config/network", M_FILE_MAX, false, &absent);
    bool ok = current && network && json_object_is_type(network, json_type_string) &&
              m_lan_addresses(current, before) && m_lan_addresses(json_object_get_string(network), after) &&
              !strcmp(before[0], after[0]) && !strcmp(before[1], after[1]);
    if (current) { memset(current, 0, strlen(current)); free(current); }
    if (!ok) return m_fail(e, 409, "RESTORE_MANAGEMENT_ADDRESS", "备份与当前管理 LAN 地址不同或无法确认；HTTPS 监听不在备份白名单中，为避免失联拒绝恢复。");
    return true;
}

static json_object *m_backup_read(struct api_error *e)
{
    bool absent;
    char *text = m_read(M_UPLOAD, M_BACKUP_MAX, true, &absent);
    json_object *o = text ? m_parse(text, strlen(text)) : NULL;
    if (text) { memset(text, 0, strlen(text)); free(text); }
    if (!o || !m_backup_valid(o, e) || !m_restore_lans(o, e)) {
        if (o) json_object_put(o);
        if (!e->status) m_fail(e, 400, "BACKUP_JSON", "备份 JSON 不完整、含重复字段或无效字符。");
        return NULL;
    }
    return o;
}

static bool m_hash(char out[65])
{
    const char *args[] = {"/usr/bin/sha256sum", M_UPLOAD, NULL};
    char output[sizeof(M_UPLOAD) + 80];
    if (run_command(args, output, sizeof(output), 15)) return false;
    size_t expected = 64 + 2 + strlen(M_UPLOAD) + 1;
    if (strlen(output) != expected || strncmp(output + 64, "  " M_UPLOAD "\n", expected - 64)) return false;
    memcpy(out, output, 64); out[64] = 0;
    return m_hex(out, 64);
}

static bool m_pread(int fd, void *data, size_t length, off_t offset)
{
    size_t used = 0;
    while (used < length) {
        ssize_t n = pread(fd, (char *)data + used, length - used, offset + (off_t)used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        used += (size_t)n;
    }
    return true;
}

static uint32_t m_be32(const unsigned char *p)
{ return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }

/* fwtool verifies the actual CRC/container. This only locates its bounded tail
 * so a tar member can never overlap metadata; no local crypto implementation. */
static bool m_tar_end(int fd, size_t length, size_t *end)
{
    unsigned char trailer[16], header[8];
    size_t pos = length;
    for (unsigned index = 0; index < 2; index++) {
        if (pos < 16 || !m_pread(fd, trailer, 16, (off_t)(pos - 16)) ||
            memcmp(trailer, "FWx0", 4) || trailer[9] || trailer[10] || trailer[11]) return false;
        size_t size = m_be32(trailer + 12);
        unsigned kind = trailer[8];
        size_t max = kind == 0 ? 1024 : 30 * 1024 + 8;
        if (size <= 16 || size > max + 16 || size > pos) return false;
        pos -= size;
        if (kind == 0 && index == 0) continue;
        if (kind != 1 || size < 24 || !m_pread(fd, header, 8, (off_t)pos)) return false;
        for (unsigned i = 0; i < 8; i++) if (header[i]) return false;
        *end = pos;
        return pos >= 1024 && pos % 512 == 0;
    }
    return false;
}

static bool m_octal(const unsigned char *p, size_t length, size_t *value)
{
    size_t i = 0, n = 0;
    bool digit = false;
    while (i < length && p[i] == ' ') i++;
    while (i < length && p[i] >= '0' && p[i] <= '7') {
        if (n > (SIZE_MAX - (p[i] - '0')) / 8) return false;
        n = n * 8 + (p[i++] - '0'); digit = true;
    }
    while (i < length && (p[i] == 0 || p[i] == ' ')) i++;
    if (!digit || i != length) return false;
    *value = n; return true;
}

static bool m_tar(int fd, size_t length)
{
    const char *const names[] = {M_TAR_PREFIX "/", M_TAR_PREFIX "/CONTROL", M_TAR_PREFIX "/kernel", M_TAR_PREFIX "/root"};
    unsigned seen = 0, zeroes = 0;
    size_t end, offset = 0;
    if (!m_tar_end(fd, length, &end)) return false;
    while (offset < end) {
        unsigned char block[512];
        size_t size, sum = 0, checksum;
        if (end - offset < 512 || !m_pread(fd, block, 512, (off_t)offset)) return false;
        bool zero = true;
        for (size_t i = 0; i < 512; i++) if (block[i]) zero = false;
        if (zero) { zeroes++; offset += 512; continue; }
        if (zeroes || memcmp(block + 257, "ustar", 5) || block[345] || block[157] ||
            !memchr(block, 0, 100) || !m_octal(block + 124, 12, &size) ||
            !m_octal(block + 148, 8, &checksum)) return false;
        for (size_t i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 32 : block[i];
        if (sum != checksum) return false;
        unsigned index;
        for (index = 0; index < 4; index++) if (!strcmp((const char *)block, names[index])) break;
        if (index == 4 || (seen & (1U << index))) return false;
        seen |= 1U << index;
        if (index == 0 ? (block[156] != '5' || size) : (block[156] != '0' && block[156] != 0)) return false;
        if (size > end - offset - 512 || size > M_FIRMWARE_MAX) return false;
        size_t data_offset = offset + 512, padded = (size + 511) & ~(size_t)511;
        if (padded > end - data_offset) return false;
        if (index == 1) {
            static const char control[] = "BOARD=" M_PROFILE "\n";
            char data[sizeof(control)];
            if (size != sizeof(control) - 1 || !m_pread(fd, data, size, (off_t)data_offset) ||
                memcmp(data, control, size)) return false;
        } else if (index == 2) {
            unsigned char image[64];
            if (size <= 64 || size > 4U * 1024U * 1024U ||
                !m_pread(fd, image, 64, (off_t)data_offset) || m_be32(image) != 0x27051956U ||
                m_be32(image + 12) != size - 64 || image[28] != 5 || image[29] != 5 || image[30] != 2 || image[31] != 0)
                return false; /* Linux/MIPS kernel in a complete, separate-root sysupgrade tar. */
        } else if (index == 3) {
            unsigned char magic[4];
            if (size < 96 || !m_pread(fd, magic, 4, (off_t)data_offset) || memcmp(magic, "hsqs", 4)) return false;
        }
        offset = data_offset + padded;
    }
    return seen == 15 && zeroes >= 2;
}

static bool m_single_board(json_object *array)
{
    /* Exact pinned R3G v1 aliases (target/linux/ramips/image/mt7621.mk).
     * These four names describe ONE hardware profile, never four boards. */
    const char *const allowed[] = {M_BOARD, "R3G", "mir3g", "xiaomi,mir3g"};
    unsigned seen = 0;
    if (!array || !json_object_is_type(array, json_type_array) ||
        !json_object_array_length(array) || json_object_array_length(array) > 4) return false;
    for (size_t i = 0; i < json_object_array_length(array); i++) {
        json_object *v = json_object_array_get_idx(array, i);
        if (!json_object_is_type(v, json_type_string)) return false;
        unsigned index;
        for (index = 0; index < 4; index++) if (!strcmp(json_object_get_string(v), allowed[index])) break;
        if (index == 4 || (seen & (1U << index))) return false;
        seen |= 1U << index;
    }
    return (seen & 1U) != 0;
}

static bool m_metadata(json_object *o)
{
    json_object *version = jget(o, "version");
    if (!m_equal_string(o, "metadata_version", "1.1") ||
        !m_equal_string(version, "target", "ramips/mt7621") || !m_equal_string(version, "board", M_PROFILE)) return false;
    /* The pinned R3G v1 uses compat 1.1 and the new list. Accept the original
     * 1.0 representation too, but never unknown aliases, v2 or other profiles. */
    if (m_equal_string(o, "compat_version", "1.1")) return m_single_board(jget(o, "new_supported_devices"));
    return m_equal_string(o, "compat_version", "1.0") && m_single_board(jget(o, "supported_devices")) &&
           (!has_key(o, "new_supported_devices") || m_single_board(jget(o, "new_supported_devices")));
}

static bool m_validation(json_object *o, bool *allow_backup)
{
    const char *const keys[] = {"tests", "valid", "forceable", "allow_backup"};
    json_object *tests = jget(o, "tests"), *v = jget(o, "valid"), *a = jget(o, "allow_backup");
    if (!m_keys(o, keys, 4) || !json_object_is_type(jget(o, "forceable"), json_type_boolean) ||
        !json_object_is_type(v, json_type_boolean) || !json_object_get_boolean(v) ||
        !json_object_is_type(a, json_type_boolean) || !json_object_is_type(tests, json_type_object)) return false;
    const char *const required[] = {"fwtool_device_match", "fwtool_signature"};
    for (size_t i = 0; i < 2; i++) {
        v = jget(tests, required[i]);
        if (!json_object_is_type(v, json_type_boolean) || !json_object_get_boolean(v)) return false;
    }
    json_object_object_foreach(tests, key, value) {
        (void)key;
        if (!json_object_is_type(value, json_type_boolean) || !json_object_get_boolean(value)) return false;
    }
    *allow_backup = json_object_get_boolean(a);
    return true;
}

/* Reviewed CLI contract: LEDE 02072f4752abbdcea6276c79f284fc016b529fc6,
 * package/base-files/files/{sbin/sysupgrade,usr/libexec/validate_firmware_image},
 * lib/upgrade/fwtool.sh; fwtool 04cd252e accepts `-i -` for stdout.
 * Validator exit=0 alone is NOT success; JSON `valid` and ALL tests must pass.
 * Signature test success is the platform policy, not a promise of a signed image.
 */
static bool m_firmware(bool keep, bool *allow_backup, struct api_error *e)
{
    char metadata[32 * 1024], validation[16 * 1024];
    struct stat st, after;
    json_object *o = NULL;
    bool ok = false;
    int fd = -1;
    if (!m_tools()) return m_fail(e, 503, "FIRMWARE_UNAVAILABLE", "缺少系统原生镜像校验程序，升级不可用。");
    if (!m_board()) return m_fail(e, 409, "BOARD_MISMATCH", "当前硬件未确认为小米 R3G v1。");
    fd = m_open(M_UPLOAD, M_FIRMWARE_MAX, true, &st);
    if (fd < 0 || !m_tar(fd, (size_t)st.st_size)) {
        m_fail(e, 400, "FIRMWARE_FORMAT", "只接受完整 R3G v1 sysupgrade tar，不接受内存启动、单独内核或原厂镜像。");
        goto done;
    }
    const char *fwtool[] = {"/usr/bin/fwtool", "-q", "-i", "-", M_UPLOAD, NULL};
    if (run_command(fwtool, metadata, sizeof(metadata), 20) || !(o = m_parse(metadata, strlen(metadata))) || !m_metadata(o)) {
        m_fail(e, 400, "FIRMWARE_METADATA", "镜像校验和、目标或 R3G v1 专用元数据不匹配。"); goto done;
    }
    json_object_put(o); o = NULL;
    const char *validate[] = {"/usr/libexec/validate_firmware_image", M_UPLOAD, NULL};
    if (run_command(validate, validation, sizeof(validation), 25) || !(o = m_parse(validation, strlen(validation))) ||
        !m_validation(o, allow_backup) || (keep && !*allow_backup)) {
        m_fail(e, 400, "FIRMWARE_REJECTED", "系统原生镜像验证未通过，或不允许保留配置。不会强制升级。"); goto done;
    }
    const char *test_keep[] = {"/sbin/sysupgrade", "-T", M_UPLOAD, NULL};
    const char *test_reset[] = {"/sbin/sysupgrade", "-n", "-T", M_UPLOAD, NULL};
    if (run_command(keep ? test_keep : test_reset, NULL, 0, 30) || fstat(fd, &after) || !m_same(&st, &after)) {
        m_fail(e, 400, "SYSUPGRADE_TEST", "sysupgrade -T 校验失败或镜像发生变化。不会强制升级。"); goto done;
    }
    ok = true;
done:
    if (o) json_object_put(o);
    if (fd >= 0 && close(fd)) ok = false;
    return ok;
}

static bool m_stable(struct api_error *e)
{
    if (apply_is_pending()) return m_fail(e, 409, "APPLY_PENDING", "请先确认或撤销待应用设置。");
    if (m_reboot_pending()) return m_fail(e, 409, "REBOOT_PENDING", "设备已排队等待重启。");
    return true;
}

static bool m_verify(struct m_record *r, struct api_error *e)
{
    struct stat st, after;
    char hash[65];
    int fd = m_open(M_UPLOAD, !strcmp(r->kind, "firmware") ? M_FIRMWARE_MAX : M_BACKUP_MAX, true, &st);
    if (fd < 0) return m_fail(e, 409, "UPLOAD_MISSING", "暂存文件不存在或权限不安全，请重新上传。");
    bool ok = (uint64_t)st.st_size == r->size && m_hash(hash) && secure_equal(hash, r->hash);
    if (!ok) {
        close(fd);
        return m_fail(e, 409, "UPLOAD_CHANGED", "暂存文件大小或 SHA-256 已变化，请重新上传。");
    }
    if (!m_board()) { close(fd); return m_fail(e, 409, "BOARD_MISMATCH", "当前硬件未确认为小米 R3G v1。"); }
    if (!strcmp(r->kind, "firmware")) {
        bool allow;
        ok = m_firmware(r->keep, &allow, e) && (!r->keep || allow);
    } else {
        json_object *backup = m_backup_read(e);
        ok = backup != NULL;
        if (backup) json_object_put(backup);
    }
    if (ok) {
        struct stat named;
        int check = m_open(M_UPLOAD, M_FIRMWARE_MAX, true, &named);
        ok = check >= 0 && fstat(fd, &after) == 0 && m_same(&st, &after) && m_same(&st, &named) &&
             m_hash(hash) && secure_equal(hash, r->hash);
        if (check >= 0 && close(check)) ok = false;
        if (!ok) m_fail(e, 409, "UPLOAD_CHANGED", "镜像验证期间暂存文件发生变化。");
    }
    if (close(fd)) ok = false;
    return ok;
}

static json_object *m_public(const struct m_record *r, const struct session *s)
{
    json_object *o = json_object_new_object();
    if (!o) return NULL;
    add_string(o, "state", r->state); add_string(o, "kind", r->kind);
    add_bool(o, "owned", m_owner(r, s));
    if (!m_owner(r, s)) return o;
    add_string(o, "token", r->token); add_string(o, "sha256", r->hash); add_int(o, "size", (int64_t)r->size);
    add_bool(o, "validated", !strcmp(r->state, "staged") || m_pending_record(r));
    add_bool(o, "allow_keep", r->allow_backup); add_string(o, "code", r->code);
    long long now = monotime();
    add_int(o, "expires_in", m_expired(r, now) ? 0 : M_TTL - (now - r->created));
    if (m_pending_record(r)) { add_int(o, "delay", 3); add_bool(o, "keep", r->keep); }
    return o;
}

json_object *maintenance_get(const struct session *s, struct api_error *e)
{
    struct m_record r;
    int lock = global_lock();
    if (lock < 0) { m_fail(e, 503, "BUSY", "系统正忙。"); return NULL; }
    json_object *out = NULL;
    if (!m_runtime()) { m_fail(e, 503, "MAINTENANCE_STORAGE", "维护暂存目录不可用。"); goto done; }
    int present = m_load(&r);
    if (present < 0) { m_fail(e, 503, "MAINTENANCE_STATE", "维护任务记录不安全或损坏，请通过本机管理检查。"); goto done; }
    bool board = m_board(), watchdog = m_watchdog_ready();
    bool restore = board && watchdog && access("/sbin/reboot", X_OK) == 0 && access("/usr/bin/sha256sum", X_OK) == 0;
    bool firmware = board && watchdog && m_tools();
    out = json_object_new_object();
    add_bool(out, "available", board); add_bool(out, "backup_available", board);
    add_bool(out, "restore_available", restore); add_bool(out, "firmware_available", firmware);
    add_bool(out, "restore_lan_change_available", false);
    add_bool(out, "watchdog_available", watchdog); add_string(out, "board", board ? M_BOARD : "");
    add_string(out, "format", M_FORMAT); add_bool(out, "includes_secrets", true); add_bool(out, "admin_password_included", false);
    add_string(out, "reason", !board ? "当前硬件未确认为 R3G v1。" :
        !watchdog ? "维护守护进程不可用，不能恢复或升级。" : !firmware ? "缺少系统原生镜像校验程序，固件升级不可用。" : "");
    json_object *limits = json_object_new_object();
    add_int(limits, "backup", M_BACKUP_MAX); add_int(limits, "firmware", M_FIRMWARE_MAX);
    add_int(limits, "file", M_FILE_MAX); add_int(limits, "ttl", M_TTL); add_int(limits, "reserve", M_RESERVE);
    json_object_object_add(out, "limits", limits);
    json_object_object_add(out, "stage", present && !m_pending_record(&r) ? m_public(&r, s) : NULL);
    json_object_object_add(out, "job", present && m_pending_record(&r) ? m_public(&r, s) : NULL);
    /* Failed jobs remain inspectable after normal configuration saves resume. */
    if (present && !strcmp(r.state, "failed")) {
        json_object_object_add(out, "job", m_public(&r, s));
        json_object_object_add(out, "stage", NULL);
    }
done:
    global_unlock(lock); return out;
}

json_object *maintenance_backup(const struct session *s, struct api_error *e)
{
    int lock = global_lock();
    json_object *root = NULL, *backup = NULL, *files = NULL;
    size_t total = 0;
    bool files_owned = false;
    (void)s;
    if (lock < 0) { m_fail(e, 503, "BUSY", "系统正忙。"); return NULL; }
    if (!m_stable(e) || maintenance_is_pending()) {
        if (!e->status) m_fail(e, 409, "MAINTENANCE_PENDING", "维护任务已排队，请等待任务结束。");
        goto done;
    }
    if (!m_board()) { m_fail(e, 409, "BOARD_MISMATCH", "当前硬件未确认为小米 R3G v1。"); goto done; }
    root = json_object_new_object(); backup = json_object_new_object(); files = json_object_new_object();
    if (!root || !backup || !files) { m_fail(e, 500, "MEMORY", "内存不足。"); goto done; }
    add_string(backup, "format", M_FORMAT); add_string(backup, "board", M_BOARD);
    json_object_object_add(backup, "files", files); files_owned = true; files = NULL;
    json_object_object_add(root, "backup", backup); backup = NULL;
    files = jget(jget(root, "backup"), "files");
    for (size_t i = 0; i < M_COUNT; i++) {
        bool absent;
        char *text = m_read(m_files[i].path, M_FILE_MAX, false, &absent);
        if (!text && (!absent || m_files[i].required)) {
            m_fail(e, 409, "BACKUP_READ", "固定配置文件缺失、不安全、过大或无法读取，未生成不完整备份。"); goto done;
        }
        if (!text) { json_object_object_add(files, m_files[i].path, NULL); continue; }
        size_t length = strlen(text);
        if (total > M_BACKUP_MAX - length || !m_file_valid(i, text, length)) {
            memset(text, 0, length); free(text);
            m_fail(e, 409, "BACKUP_CONFIG", "现有配置语法无效或超过备份限制，未生成不完整备份。"); goto done;
        }
        total += length;
        json_object *value = json_object_new_string_len(text, (int)length);
        memset(text, 0, length); free(text);
        if (!value || json_object_object_add(files, m_files[i].path, value) < 0) {
            if (value) json_object_put(value);
            m_fail(e, 500, "MEMORY", "内存不足。"); goto done;
        }
    }
    if (!m_backup_valid(root, e)) goto done;
    const char *encoded = json_object_to_json_string_ext(root, JSON_C_TO_STRING_PLAIN);
    if (!encoded || strlen(encoded) > M_BACKUP_MAX) m_fail(e, 413, "BACKUP_LIMIT", "编码后的备份超过 2 MiB，未生成无法恢复的备份。");
done:
    /* files is borrowed once root owns the document. */
    if (!files_owned && files) json_object_put(files);
    if (backup) json_object_put(backup);
    if (e->status && root) { json_object_put(root); root = NULL; }
    global_unlock(lock); return root;
}

static bool m_length(const char *text, size_t maximum, size_t *out)
{
    size_t n = 0;
    if (!text || !*text || strlen(text) > 10) return false;
    for (const char *p = text; *p; p++) {
        if (*p < '0' || *p > '9' || n > (maximum - (unsigned)(*p - '0')) / 10) return false;
        n = n * 10 + (unsigned)(*p - '0');
    }
    if (!n || n > maximum) return false;
    *out = n; return true;
}

static bool m_space(size_t length)
{
    struct statvfs st;
    if (statvfs(M_DIR, &st) || !st.f_frsize) return false;
    uint64_t need = (uint64_t)length + M_RESERVE;
    return (uint64_t)st.f_bavail >= (need + st.f_frsize - 1) / st.f_frsize;
}

static bool m_stream(size_t length, bool *created, struct api_error *e)
{
    char leaf[128];
    int parent = m_parent(M_UPLOAD, leaf), fd = -1;
    size_t used = 0;
    bool ok = false;
    struct stat st;
    if (parent < 0) goto storage;
    fd = openat(parent, leaf, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd >= 0) *created = true;
    if (fd < 0 || fstat(fd, &st) || !m_private(&st)) goto storage;
    while (used < length) {
        unsigned char buffer[16384];
        size_t take = length - used < sizeof(buffer) ? length - used : sizeof(buffer);
        ssize_t n = read(STDIN_FILENO, buffer, take);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { m_fail(e, 400, "UPLOAD_BODY", "上传内容不足 CONTENT_LENGTH。"); goto done; }
        size_t written = 0;
        while (written < (size_t)n) {
            ssize_t count = write(fd, buffer + written, (size_t)n - written);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) { memset(buffer, 0, sizeof(buffer)); goto storage; }
            written += (size_t)count;
        }
        memset(buffer, 0, sizeof(buffer));
        used += (size_t)n;
    }
    /* CGI stdin is a finite, content-length-delimited stream. An extra byte is
     * rejected rather than silently becoming a second, unverified payload. */
    unsigned char extra;
    ssize_t n;
    do { n = read(STDIN_FILENO, &extra, 1); } while (n < 0 && errno == EINTR);
    if (n != 0) { m_fail(e, 400, "UPLOAD_BODY", "上传内容与 CONTENT_LENGTH 不符。"); goto done; }
    if (fstat(fd, &st) || (uint64_t)st.st_size != length || fchmod(fd, 0600) || fsync(fd)) goto storage;
    if (close(fd)) { fd = -1; goto storage; }
    fd = -1;
    if (fsync(parent)) goto storage;
    ok = true; goto done;
storage:
    m_fail(e, 503, "UPLOAD_STORAGE", "无法安全保存上传文件，未接受本次上传。");
done:
    if (fd >= 0) close(fd);
    if (parent >= 0) close(parent);
    return ok;
}

json_object *maintenance_upload(const struct session *s, struct api_error *e)
{
    struct m_record old, r;
    json_object *out = NULL;
    int lock = global_lock();
    bool started = false, upload_created = false;
    if (lock < 0) { m_fail(e, 503, "BUSY", "系统正忙。"); return NULL; }
    if (!m_runtime()) { m_fail(e, 503, "MAINTENANCE_STORAGE", "维护暂存目录不可用。"); goto done; }
    int present = m_load(&old);
    if (present < 0) { m_fail(e, 503, "MAINTENANCE_STATE", "维护记录不安全或损坏。"); goto done; }
    if (present && (m_pending_record(&old) || !m_owner(&old, s))) {
        m_fail(e, 409, "MAINTENANCE_BUSY", "另一会话持有暂存文件，或维护任务已排队；不会覆盖。"); goto done;
    }
    if (!s || !m_hex(s->id, 64)) { m_fail(e, 403, "AUTH_REQUIRED", "会话无效。"); goto done; }
    /* Invalidate this session's OLD token before parsing/replacing the new
     * upload. Every subsequent error must leave no committable old stage. */
    if (present && !m_failed(&old, "UPLOAD_REPLACED")) {
        m_fail(e, 503, "MAINTENANCE_STORAGE", "无法撤销上一次暂存，未接受新上传。"); goto done;
    }
    if (!m_stable(e)) goto done;
    const char *kind = getenv("HTTP_X_R3G_UPLOAD_KIND"), *type = getenv("CONTENT_TYPE");
    if (!kind || !m_kind(kind)) { m_fail(e, 400, "UPLOAD_KIND", "上传种类只能是 firmware 或 backup。"); goto done; }
    if (!type || strcmp(type, "application/octet-stream")) { m_fail(e, 415, "CONTENT_TYPE", "上传仅接受 application/octet-stream。"); goto done; }
    size_t length;
    if (!m_length(getenv("CONTENT_LENGTH"), !strcmp(kind, "firmware") ? M_FIRMWARE_MAX : M_BACKUP_MAX, &length)) {
        m_fail(e, 413, "UPLOAD_LIMIT", "上传长度无效；备份限 2 MiB，固件限 64 MiB。"); goto done;
    }
    if (!m_board() || access("/usr/bin/sha256sum", X_OK)) { m_fail(e, 503, "MAINTENANCE_UNAVAILABLE", "R3G v1 硬件或 SHA-256 程序不可用。"); goto done; }
    if (!m_watchdog_ready() || (!strcmp(kind, "firmware") ? !m_tools() : access("/sbin/reboot", X_OK) != 0)) {
        m_fail(e, 503, "MAINTENANCE_UNAVAILABLE", "维护守护进程或系统原生工具不可用。"); goto done;
    }
    if (!m_space(length)) { m_fail(e, 413, "UPLOAD_SPACE", "临时空间不足，必须额外保留 16 MiB。"); goto done; }
    if (!present) {
        struct stat orphan;
        if (!lstat(M_UPLOAD, &orphan) || errno != ENOENT) {
            m_fail(e, 503, "UPLOAD_ORPHAN", "发现没有所属记录的暂存文件；不会删除或覆盖，请通过本机管理检查。"); goto done;
        }
    }
    memset(&r, 0, sizeof(r));
    strcpy(r.session, s->id); strcpy(r.kind, kind); strcpy(r.state, "uploading");
    r.created = monotime(); r.size = length;
    if (r.created <= 0 || !random_hex(r.token, 32) || !m_save(&r)) {
        m_fail(e, 503, "MAINTENANCE_STORAGE", "无法建立私有上传记录。"); goto done;
    }
    started = true;
    /* Only a valid old owner record authorizes removing its known upload. An
     * orphan/unknown file is NOT deleted to make room for a new request. */
    if (present && !m_remove(M_UPLOAD, true)) { m_fail(e, 503, "UPLOAD_STORAGE", "旧暂存文件不安全或无法删除。"); goto done; }
    if (!m_stream(length, &upload_created, e) || !m_hash(r.hash)) {
        if (!e->status) m_fail(e, 503, "UPLOAD_HASH", "无法获取上传文件的 SHA-256。");
        goto done;
    }
    if (!strcmp(kind, "firmware")) {
        /* Probe with -n so images requiring a reset can still be inspected.
         * Commit re-runs both native validators with the selected keep policy. */
        if (!m_firmware(false, &r.allow_backup, e)) goto done;
    } else {
        json_object *backup = m_backup_read(e);
        if (!backup) goto done;
        json_object_put(backup);
    }
    strcpy(r.state, "staged");
    if (!m_save(&r)) { m_fail(e, 503, "MAINTENANCE_STORAGE", "无法提交上传校验结果。"); goto done; }
    out = m_public(&r, s);
done:
    if (started && !out) {
        /* Persist the failed state BEFORE cleanup: a partial cleanup may not
         * expose a formerly validated token. Never retry this write. */
        m_failed(&r, "UPLOAD_FAILED");
        if (upload_created) m_remove(M_UPLOAD, true);
    }
    global_unlock(lock); return out;
}

json_object *maintenance_commit(json_object *body, const struct session *s, struct api_error *e)
{
    const char *const keys[] = {"token", "sha256", "confirm", "keep"};
    const char *const restore_keys[] = {"token", "sha256", "confirm"};
    struct m_record r;
    json_object *out = NULL;
    int lock = global_lock();
    if (lock < 0) { m_fail(e, 503, "BUSY", "系统正忙。"); return NULL; }
    if ((!m_keys(body, keys, 4) && !m_keys(body, restore_keys, 3)) ||
        (has_key(body, "keep") && !json_object_is_type(jget(body, "keep"), json_type_boolean)) ||
        !m_hex(jstr(body, "token"), 64) || !m_hex(jstr(body, "sha256"), 64)) {
        m_fail(e, 400, "MAINTENANCE_CONFIRM", "提交必须包含 token、完整 SHA-256、确认文字及布尔 keep。"); goto done;
    }
    if (!m_runtime() || m_load(&r) != 1) { m_fail(e, 409, "UPLOAD_MISSING", "没有可提交的安全暂存文件。"); goto done; }
    if (!m_owner(&r, s) || !secure_equal(r.token, jstr(body, "token")) || strcmp(r.state, "staged")) {
        m_fail(e, 409, "UPLOAD_TOKEN", "暂存会话或令牌已失效，请重新上传。"); goto done;
    }
    if (m_expired(&r, monotime())) { m_failed(&r, "STAGE_EXPIRED"); m_fail(e, 409, "UPLOAD_EXPIRED", "暂存已超过 15 分钟，请重新上传。"); goto done; }
    const char *confirm = !strcmp(r.kind, "firmware") ? "UPGRADE R3G V1" : "RESTORE R3G V1";
    if (!m_equal_string(body, "confirm", confirm) || !secure_equal(r.hash, jstr(body, "sha256"))) {
        m_fail(e, 400, "MAINTENANCE_CONFIRM", "确认文字或手工核对的完整 SHA-256 不匹配。"); goto done;
    }
    if (!strcmp(r.kind, "firmware") && !has_key(body, "keep")) {
        m_fail(e, 400, "MAINTENANCE_CONFIRM", "固件升级必须显式选择布尔 keep。"); goto done;
    }
    r.keep = jbool(body, "keep", false);
    if (!strcmp(r.kind, "backup") && r.keep) { m_fail(e, 400, "MAINTENANCE_CONFIRM", "配置恢复的 keep 必须为 false。"); goto done; }
    if (!m_stable(e)) goto done;
    if (!m_watchdog_ready() || (!strcmp(r.kind, "backup") && access("/sbin/reboot", X_OK))) {
        m_fail(e, 503, "WATCHDOG_UNAVAILABLE", "维护守护进程或重启程序不可用，未排队。"); goto done;
    }
    if (!m_verify(&r, e)) { m_failed(&r, "REVALIDATION_FAILED"); goto done; }
    if (m_expired(&r, monotime())) { m_failed(&r, "STAGE_EXPIRED"); m_fail(e, 409, "UPLOAD_EXPIRED", "验证期间暂存已过期，请重新上传。"); goto done; }
    r.queued_at = monotime(); strcpy(r.state, "queued");
    if (!m_save(&r)) { m_fail(e, 503, "QUEUE_FAILED", "无法安全记录维护队列，请检查任务状态；不要自动重试。"); goto done; }
    out = json_object_new_object();
    add_bool(out, "queued", true); add_string(out, "kind", r.kind); add_int(out, "delay", 3);
done:
    global_unlock(lock); return out;
}

json_object *maintenance_cancel(json_object *body, const struct session *s, struct api_error *e)
{
    const char *const keys[] = {"token"};
    struct m_record r;
    json_object *out = NULL;
    int lock = global_lock();
    if (lock < 0) { m_fail(e, 503, "BUSY", "系统正忙。"); return NULL; }
    if (!m_keys(body, keys, 1) || !m_hex(jstr(body, "token"), 64) || !m_runtime() || m_load(&r) != 1 ||
        !m_owner(&r, s) || !secure_equal(r.token, jstr(body, "token"))) {
        m_fail(e, 409, "UPLOAD_TOKEN", "维护会话或令牌无效。"); goto done;
    }
    if (!strcmp(r.state, "executing") || !strcmp(r.state, "reboot_queued")) {
        m_fail(e, 409, "MAINTENANCE_EXECUTING", "任务已开始执行，不能取消。"); goto done;
    }
    if (!m_failed(&r, "CANCELLED") || !m_remove(M_UPLOAD, true) || !m_remove(M_STATE, true)) {
        m_fail(e, 503, "CANCEL_FAILED", "无法完整清理已撤销暂存，请检查维护状态。"); goto done;
    }
    out = json_object_new_object(); add_bool(out, "cancelled", true);
done:
    global_unlock(lock); return out;
}

bool maintenance_is_pending(void)
{
    struct stat st;
    struct m_record r;
    /* Called by already-locked writers too; do not recursively global_lock. */
    if (lstat(M_DIR, &st)) return errno != ENOENT;
    if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 07777) != 0700) return true;
    int present = m_load(&r);
    return present < 0 || (present == 1 && m_pending_record(&r));
}

struct m_old { char *text; bool absent, attempted; };
static void m_old_free(struct m_old old[M_COUNT])
{
    for (size_t i = 0; i < M_COUNT; i++) if (old[i].text) {
        memset(old[i].text, 0, strlen(old[i].text)); free(old[i].text);
    }
}

/* An old-format backup has no schedule fields: preserve the current pair.
 * An explicit null pair must not erase an existing at-most-once ledger.
 * Restoring an older valid pair merges BOTH high-water marks and saved_at;
 * importing settings never authorizes replaying an already consumed minute. */
static bool m_reboot_restore_plan(json_object *files, const struct m_old old[M_COUNT],
                                  json_object **record, struct api_error *e)
{
    json_object *current = NULL, *target = NULL;
    bool ok = false;
    *record = NULL;
    if (!m_reboot_pair(old[M_REBOOT_CONFIG].text, old[M_REBOOT_STATE].text, &current))
        return m_fail(e, 409, "RESTORE_REBOOT_STORE", "当前重启计划损坏或不完整；不会通过恢复自动重建或清除消费账本。");
    if (!has_key(files, R3G_REBOOT_SCHEDULE_CONFIG)) { ok = true; goto done; }
    if (!m_reboot_pair(json_object_get_string(jget(files, R3G_REBOOT_SCHEDULE_CONFIG)),
                       json_object_get_string(jget(files, R3G_REBOOT_SCHEDULE_STATE)), &target)) goto done;
    if (!target) {
        if (current) m_fail(e, 409, "RESTORE_REBOOT_LEDGER", "备份中的空计划不能删除当前消费账本；旧格式备份会原样保留当前计划。");
        else ok = true;
        goto done;
    }
    int64_t generation = json_object_get_int64(jget(target, "generation"));
    if (current) {
        const char *const numbers[] = {"generation", "saved_at", "consumed_at"};
        for (size_t i = 0; i < 3; i++) {
            int64_t before = json_object_get_int64(jget(current, numbers[i]));
            if (before > json_object_get_int64(jget(target, numbers[i]))) add_int(target, numbers[i], before);
        }
        if (strcmp(jstr(current, "consumed_civil"), jstr(target, "consumed_civil")) > 0)
            add_string(target, "consumed_civil", jstr(current, "consumed_civil"));
        generation = json_object_get_int64(jget(target, "generation"));
    }
    if (generation >= INT64_MAX - 1) {
        m_fail(e, 409, "RESTORE_REBOOT_GENERATION", "重启计划代次已耗尽；不会重置消费账本。"); goto done;
    }
    add_int(target, "generation", generation + 1);
    if (json_object_get_int64(jget(target, "generation")) != generation + 1) {
        m_fail(e, 500, "MEMORY", "无法准备重启计划代次，未开始恢复。"); goto done;
    }
    *record = target; target = NULL; ok = true;
done:
    json_object_put(current); json_object_put(target); return ok;
}

/* A restore which touched the schedule can NEVER turn failure into permission
 * to run a timer. Keep a durable pending/executing record, not a failed record
 * that ordinary writers could bypass. Manual LOCAL inspection is required. */
static bool m_restore_failed_record(struct m_record *r, const char *code)
{
    if (strcmp(r->code, "REBOOT_SCHEDULE_RESTORE") && strcmp(r->code, "REBOOT_SCHEDULE_BLOCKED"))
        return m_failed(r, code);
    strcpy(r->state, "executing"); strcpy(r->code, "REBOOT_SCHEDULE_BLOCKED");
    return m_save(r);
}

/* The caller holds global_lock. Snapshots live only in this process's memory;
 * reboot/power loss during this sequence is deliberately NOT called atomic. */
static bool m_restore(json_object *root, struct m_record *r, struct api_error *e)
{
    struct m_old old[M_COUNT];
    size_t total = 0;
    bool ok = false;
    bool guarded = false, final_state_attempted = false;
    json_object *record = NULL, *guard = NULL;
    const char *state_text = NULL, *guard_text = NULL;
    json_object *files = jget(jget(root, "backup"), "files");
    memset(old, 0, sizeof(old));
    if (!m_backup_valid(root, e) || !m_restore_lans(root, e)) return false;
    for (size_t i = 0; i < M_COUNT; i++) {
        old[i].text = m_read(m_files[i].path, M_FILE_MAX, false, &old[i].absent);
        if (!old[i].text && (!old[i].absent || m_files[i].required)) {
            m_fail(e, 409, "RESTORE_SNAPSHOT", "当前配置无法完整安全快照，未开始恢复。"); goto done;
        }
        if (old[i].text) {
            size_t length = strlen(old[i].text);
            if (total > M_BACKUP_MAX - length) { m_fail(e, 413, "RESTORE_SNAPSHOT", "回滚快照超过 2 MiB，未开始恢复。"); goto done; }
            total += length;
        }
    }
    if (!m_reboot_restore_plan(files, old, &record, e)) goto done;
    if (record) {
        bool absent;
        int directory = m_reboot_parent(true, &absent);
        if (directory < 0) { m_fail(e, 503, "RESTORE_REBOOT_DIRECTORY", "重启计划私有目录无法安全建立，未开始恢复。"); goto done; }
        if (close(directory) < 0) { m_fail(e, 503, "RESTORE_REBOOT_DIRECTORY", "重启计划目录无法确认，未开始恢复。"); goto done; }
        state_text = json_object_to_json_string_ext(record, JSON_C_TO_STRING_PLAIN);
        guard = state_text ? m_parse(state_text, strlen(state_text)) : NULL;
        if (!guard) { m_fail(e, 500, "MEMORY", "无法准备重启计划消费保护。"); goto done; }
        add_bool(guard, "restore_blocked", true); /* Extra key => backend rejects. Ledger retained. */
        if (!has_key(guard, "restore_blocked") || !jbool(guard, "restore_blocked", false)) {
            m_fail(e, 500, "MEMORY", "无法准备重启计划消费保护，未开始恢复。"); goto done;
        }
        guard_text = json_object_to_json_string_ext(guard, JSON_C_TO_STRING_PLAIN);
        guarded = true;
        if (!guard_text || !write_atomic(R3G_REBOOT_SCHEDULE_STATE, guard_text, strlen(guard_text), 0600)) {
            m_fail(e, 503, "RESTORE_REBOOT_GUARD", "消费保护写入未确认，维护保持阻断。"); goto rollback;
        }
    }
    for (size_t i = 0; i < M_REBOOT_CONFIG; i++) {
        json_object *value = jget(files, m_files[i].path);
        const char *text = value ? json_object_get_string(value) : NULL;
        if ((!text && old[i].absent) || (text && old[i].text && !strcmp(text, old[i].text))) continue;
        /* write_atomic may fail after rename (directory fsync failure), so the
         * failing file itself MUST also be included in rollback. */
        old[i].attempted = true;
        if (text ? !write_atomic(m_files[i].path, text, strlen(text), 0600) : !m_remove(m_files[i].path, false)) {
            m_fail(e, 503, "RESTORE_WRITE", "恢复写入失败，将尝试回滚所有已尝试的文件。"); goto rollback;
        }
    }
    if (record) {
        const char *config_text = json_object_get_string(jget(files, R3G_REBOOT_SCHEDULE_CONFIG));
        if (!write_atomic(R3G_REBOOT_SCHEDULE_CONFIG, config_text, strlen(config_text), 0600)) {
            m_fail(e, 503, "RESTORE_REBOOT_CONFIG", "重启计划配置写入未确认，维护保持阻断。"); goto rollback;
        }
    }
    strcpy(r->state, "reboot_queued");
    /* Reboot gets its own full three-second delay after successful restore.
     * The record must still satisfy the original upload's bounded lifetime. */
    long long now = monotime();
    if (now <= 0 || now < r->created || now - r->created > M_TTL) {
        m_fail(e, 503, "RESTORE_DEADLINE", "恢复超出维护时限，将回滚而不重启。"); goto rollback;
    }
    r->queued_at = now;
    if (record) strcpy(r->code, "REBOOT_SCHEDULE_RESTORE");
    if (!m_save(r)) { m_fail(e, 503, "RESTORE_QUEUE", "无法排队恢复后的重启，将尝试回滚。"); goto rollback; }
    if (record) {
        /* Pending queue is durable BEFORE a valid pair can appear. A crash,
         * uncertain write or lost process-local reboot arm keeps it blocked. */
        final_state_attempted = true;
        if (!write_atomic(R3G_REBOOT_SCHEDULE_STATE, state_text, strlen(state_text), 0600)) {
            m_fail(e, 503, "RESTORE_REBOOT_STATE", "消费账本写入未确认，维护保持阻断。"); goto rollback;
        }
    }
    strcpy(m_reboot_armed, r->token);
    ok = true; goto done;
rollback:;
    bool reverted = true;
    if (final_state_attempted && !write_atomic(R3G_REBOOT_SCHEDULE_STATE, guard_text, strlen(guard_text), 0600)) reverted = false;
    for (size_t i = M_REBOOT_CONFIG; i > 0; i--) if (old[i - 1].attempted) {
        size_t j = i - 1;
        if (old[j].absent ? !m_remove(m_files[j].path, false) :
            !write_atomic(m_files[j].path, old[j].text, strlen(old[j].text), 0600)) reverted = false;
    }
    if (!reverted) m_fail(e, 503, "RESTORE_ROLLBACK_FAILED", "恢复及回滚未完整成功；未自动重启，请通过本机管理检查配置。");
    if (guarded) {
        strcpy(r->state, "executing"); strcpy(r->code, "REBOOT_SCHEDULE_BLOCKED");
        m_save(r); /* No retry; prior durable executing/reboot_queued also blocks. */
        m_fail(e, 503, "RESTORE_REBOOT_FAILCLOSED", "恢复未完整确认；消费保护及维护阻断保留，未重启。必须通过本机管理检查，不能自动重建计划。");
    }
done:
    json_object_put(guard); json_object_put(record);
    m_old_free(old); return ok;
}

int maintenance_watchdog(void)
{
    struct m_record r;
    struct api_error error = {0};
    int lock = global_lock(), result = 0;
    if (lock < 0) return 1;
    struct stat directory;
    if (lstat(M_DIR, &directory)) { result = errno == ENOENT ? 0 : 1; goto done; }
    if (!m_runtime()) { result = 1; goto done; }
    int present = m_load(&r);
    if (present < 0) { result = 1; goto done; }
    if (!present) goto done;
    long long now = monotime();
    /* Never retry a command whose previous daemon may already have handed it
     * to procd. In particular, restarting this daemon does not repeat a flash. */
    if (!strcmp(r.state, "executing")) goto done;
    if (!m_pending_record(&r)) {
        if (m_expired(&r, now)) {
            if (!m_failed(&r, "STAGE_EXPIRED") || !m_remove(M_UPLOAD, true) || !m_remove(M_STATE, true)) result = 1;
        }
        goto done;
    }
    if (now > 0 && now >= r.queued_at && now - r.queued_at < 3) goto done;
    bool reboot = !strcmp(r.state, "reboot_queued");
    /* Disarm BEFORE revalidation too. If a later failed-state write itself
     * fails, the durable executing marker still prevents automatic hash-test
     * retries or command execution by another tick/restarted watchdog. */
    strcpy(r.state, "executing");
    if (!m_save(&r)) { result = 1; goto done; }
    if (now <= 0 || now < r.queued_at) { m_restore_failed_record(&r, "CLOCK_INVALID"); result = 1; goto done; }
    if (!m_stable(&error) || !m_board()) { m_restore_failed_record(&r, "SYSTEM_CHANGED"); result = 1; goto done; }
    if (reboot && !secure_equal(m_reboot_armed, r.token)) {
        m_restore_failed_record(&r, "RESTORED_REBOOT_UNCERTAIN"); result = 1; goto done;
    }
    if (!reboot && (m_expired(&r, now) || !m_verify(&r, &error) || m_expired(&r, monotime()))) {
        m_failed(&r, "REVALIDATION_FAILED"); result = 1; goto done;
    }
    if (!strcmp(r.kind, "backup") && !reboot) {
        json_object *backup = m_backup_read(&error);
        if (!backup || !m_restore(backup, &r, &error)) {
            if (strcmp(error.code, "RESTORE_REBOOT_FAILCLOSED"))
                m_failed(&r, !strcmp(error.code, "RESTORE_ROLLBACK_FAILED") ? "RESTORE_ROLLBACK_FAILED" : "RESTORE_FAILED");
            result = 1;
        }
        if (backup) json_object_put(backup);
        goto done;
    }
    if (reboot) {
        const char *args[] = {"/sbin/reboot", NULL};
        if (run_command(args, NULL, 0, 10)) { m_restore_failed_record(&r, "RESTORED_REBOOT_FAILED"); result = 1; }
    } else {
        const char *keep[] = {"/sbin/sysupgrade", M_UPLOAD, NULL};
        const char *reset[] = {"/sbin/sysupgrade", "-n", M_UPLOAD, NULL};
        if (run_command(r.keep ? keep : reset, NULL, 0, 120)) { m_failed(&r, "SYSUPGRADE_FAILED"); result = 1; }
    }
done:
    global_unlock(lock); return result;
}
