/* SPDX-License-Identifier: GPL-2.0-only */
#include "reboot_schedule.h"
#include "maintenance.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/timex.h>
#include <time.h>
#include <uci.h>
#include <unistd.h>

#define RS_CONFIG "config.json"
#define RS_STATE "state.json"
#define RS_MAX_FILE 4096
#define RS_MIN_EPOCH 1704067200LL
#define RS_MIN_SLOT 1703980800LL /* UTC margin for router-local 2024-01-01. */
#define RS_MAX_EPOCH 4102531199LL /* UTC margin for router-local 2099-12-31. */
#define RS_WINDOW 5
#define RS_MAX_DRIFT_MS 250

enum rs_mode { RS_ONCE, RS_WEEKLY, RS_DAILY };
struct rs_date { int year, month, day; };
struct rs_config {
    bool enabled;
    enum rs_mode mode;
    int minute;
    struct rs_date date;
    unsigned days;
};
struct rs_state {
    int64_t generation, saved_at, consumed_at;
    char consumed_civil[17];
};
struct rs_file { bool present; struct stat original; };
struct rs_store { int fd[4]; struct rs_file files[2]; };
struct rs_clock {
    time_t now;
    int64_t boot_ms, wall_ms;
    struct tm local;
    bool available, trusted;
    char zone[81];
};
struct rs_observation {
    bool valid;
    int64_t wall, wall_ms, boot_ms, generation, high_utc;
    char zone[81], high_civil[17];
};
static struct rs_observation rs_watch;
static const char *const rs_parts[] = {"etc", "r3g-ui", "reboot-schedule"};
static const char *const rs_names[] = {RS_CONFIG, RS_STATE};

static bool rs_fail(struct api_error *e, int status, const char *code, const char *message)
{
    if (e) set_error(e, status, code, message);
    return false;
}

static bool rs_keys(json_object *o, const char *const *keys, size_t count)
{
    if (!o || !json_object_is_type(o, json_type_object) ||
        (size_t)json_object_object_length(o) != count) return false;
    for (size_t i = 0; i < count; i++) if (!has_key(o, keys[i])) return false;
    return true;
}

static bool rs_string(json_object *v, const char **text)
{
    if (!v || !json_object_is_type(v, json_type_string)) return false;
    *text = json_object_get_string(v);
    return *text && strlen(*text) == (size_t)json_object_get_string_len(v);
}

static bool rs_number(json_object *v, int64_t min, int64_t max, int64_t *out)
{
    if (!v || !json_object_is_type(v, json_type_int)) return false;
    *out = json_object_get_int64(v);
    return *out >= min && *out <= max;
}

static int rs_digits(const char *s, size_t n)
{
    int value = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return -1;
        value = value * 10 + s[i] - '0';
    }
    return value;
}

static int rs_month_days(int year, int month)
{
    static const int days[] = {31,28,31,30,31,30,31,31,30,31,30,31};
    if (year < 2024 || year > 2099 || month < 1 || month > 12) return 0;
    return days[month - 1] + (month == 2 && year % 4 == 0 && (year % 100 != 0 || year % 400 == 0));
}

static bool rs_date_valid(const struct rs_date *d)
{ return d->day >= 1 && d->day <= rs_month_days(d->year, d->month); }

static bool rs_date_parse(const char *text, struct rs_date *d)
{
    if (strlen(text) != 10 || text[4] != '-' || text[7] != '-') return false;
    d->year = rs_digits(text, 4); d->month = rs_digits(text + 5, 2); d->day = rs_digits(text + 8, 2);
    return rs_date_valid(d);
}

static int rs_minute(const char *text)
{
    int hour, minute;
    if (strlen(text) != 5 || text[2] != ':') return -1;
    hour = rs_digits(text, 2); minute = rs_digits(text + 3, 2);
    return hour >= 0 && hour < 24 && minute >= 0 && minute < 60 ? hour * 60 + minute : -1;
}

static bool rs_config_parse(json_object *o, struct rs_config *c)
{
    static const char *const keys[] = {"enabled", "mode", "time", "date", "weekdays"};
    const char *mode, *time_text, *date;
    json_object *enabled = jget(o, "enabled"), *days = jget(o, "weekdays");
    memset(c, 0, sizeof(*c));
    if (!rs_keys(o, keys, 5) || !enabled || !json_object_is_type(enabled, json_type_boolean) ||
        !rs_string(jget(o, "mode"), &mode) || !rs_string(jget(o, "time"), &time_text) ||
        !rs_string(jget(o, "date"), &date) || !days || !json_object_is_type(days, json_type_array) ||
        json_object_array_length(days) > 7 || (c->minute = rs_minute(time_text)) < 0) return false;
    c->enabled = json_object_get_boolean(enabled);
    if (!strcmp(mode, "once")) c->mode = RS_ONCE;
    else if (!strcmp(mode, "weekly")) c->mode = RS_WEEKLY;
    else if (!strcmp(mode, "daily")) c->mode = RS_DAILY;
    else return false;
    if (c->mode == RS_ONCE ? !rs_date_parse(date, &c->date) : *date != '\0') return false;
    for (size_t i = 0; i < json_object_array_length(days); i++) {
        int64_t day;
        if (!rs_number(json_object_array_get_idx(days, i), 0, 6, &day) || (c->days & (1U << day))) return false;
        c->days |= 1U << day;
    }
    return c->mode == RS_WEEKLY ? c->days != 0 : c->days == 0;
}

static json_object *rs_config_json(const struct rs_config *c)
{
    json_object *o, *days;
    /* Allow even full-width int formatting without truncation; validate before
     * formatting and require the canonical lengths accepted by the parser. */
    char time_text[24], date[40] = "";
    if (!c || c->minute < 0 || c->minute >= 1440 ||
        (c->mode != RS_ONCE && c->mode != RS_WEEKLY && c->mode != RS_DAILY) ||
        (c->mode == RS_WEEKLY ? !c->days || (c->days & ~127U) : c->days != 0) ||
        (c->mode == RS_ONCE ? !rs_date_valid(&c->date) :
         c->date.year != 0 || c->date.month != 0 || c->date.day != 0)) return NULL;
    if (snprintf(time_text, sizeof(time_text), "%02d:%02d", c->minute / 60, c->minute % 60) != 5 ||
        (c->mode == RS_ONCE &&
         snprintf(date, sizeof(date), "%04d-%02d-%02d", c->date.year, c->date.month, c->date.day) != 10)) return NULL;
    o = json_object_new_object(); days = json_object_new_array();
    if (!o || !days) { json_object_put(o); json_object_put(days); return NULL; }
    add_bool(o, "enabled", c->enabled);
    add_string(o, "mode", c->mode == RS_ONCE ? "once" : c->mode == RS_WEEKLY ? "weekly" : "daily");
    add_string(o, "time", time_text); add_string(o, "date", date);
    for (unsigned i = 0; i < 7; i++) if (c->days & (1U << i)) json_object_array_add(days, json_object_new_int((int)i));
    json_object_object_add(o, "weekdays", days);
    return o;
}

static bool rs_config_equal(const struct rs_config *a, const struct rs_config *b)
{
    return a->enabled == b->enabled && a->mode == b->mode && a->minute == b->minute && a->days == b->days &&
           a->date.year == b->date.year && a->date.month == b->date.month && a->date.day == b->date.day;
}

static bool rs_civil(const struct rs_date *d, int minute, char out[17])
{
    return rs_date_valid(d) && minute >= 0 && minute < 1440 &&
           snprintf(out, 17, "%04d-%02d-%02dT%02d:%02d", d->year, d->month, d->day, minute / 60, minute % 60) == 16;
}

static bool rs_civil_valid(const char *s)
{
    struct rs_date d;
    char date[11];
    if (strlen(s) != 16 || s[10] != 'T') return false;
    memcpy(date, s, 10); date[10] = 0;
    return rs_date_parse(date, &d) && rs_minute(s + 11) >= 0;
}

static bool rs_state_parse(json_object *o, const struct rs_config *config, struct rs_state *s)
{
    static const char *const keys[] = {"version", "generation", "config", "saved_at", "consumed_at", "consumed_civil"};
    struct rs_config binding;
    int64_t version;
    const char *civil;
    memset(s, 0, sizeof(*s));
    if (!rs_keys(o, keys, 6) || !rs_number(jget(o, "version"), 1, 1, &version) ||
        !rs_number(jget(o, "generation"), 1, INT64_MAX - 1, &s->generation) ||
        !rs_number(jget(o, "saved_at"), 0, RS_MAX_EPOCH, &s->saved_at) ||
        !rs_number(jget(o, "consumed_at"), 0, RS_MAX_EPOCH, &s->consumed_at) ||
        !rs_string(jget(o, "consumed_civil"), &civil) ||
        (s->consumed_at ? (s->consumed_at < RS_MIN_SLOT || !rs_civil_valid(civil)) : *civil != '\0') ||
        !rs_config_parse(jget(o, "config"), &binding) || !rs_config_equal(config, &binding)) return false;
    memcpy(s->consumed_civil, civil, strlen(civil) + 1);
    return true;
}

static json_object *rs_state_json(const struct rs_config *c, const struct rs_state *s)
{
    json_object *o = json_object_new_object(), *config = rs_config_json(c);
    if (!o || !config) { json_object_put(o); json_object_put(config); return NULL; }
    add_int(o, "version", 1); add_int(o, "generation", s->generation);
    json_object_object_add(o, "config", config);
    add_int(o, "saved_at", s->saved_at); add_int(o, "consumed_at", s->consumed_at);
    add_string(o, "consumed_civil", s->consumed_civil);
    return o;
}

static bool rs_day_next(struct rs_date *d)
{
    if (!rs_date_valid(d)) return false;
    if (++d->day > rs_month_days(d->year, d->month)) {
        d->day = 1;
        if (++d->month > 12) { d->month = 1; d->year++; }
    }
    return rs_date_valid(d);
}

/* Proleptic Gregorian Sunday=0; no mktime normalization or 86400 s day steps. */
static unsigned rs_weekday(const struct rs_date *d)
{
    static const int offsets[] = {0,3,2,5,0,3,5,1,4,6,2,4};
    int year = d->year - (d->month < 3);
    return (unsigned)((year + year / 4 - year / 100 + year / 400 + offsets[d->month - 1] + d->day) % 7);
}

/* 0=no representation, 1=unique, 2=ambiguous. Enumerate DST choices AND round
 * trip every calendar field. Only POSIX TZ rules (not arbitrary zoneinfo paths)
 * are accepted, so the two DST alternatives cover supported repeated minutes. */
static int rs_resolve(const struct rs_date *d, int minute, time_t *out)
{
    time_t found = 0;
    int count = 0;
    if (!rs_date_valid(d) || minute < 0 || minute >= 1440) return 0;
    for (int dst = -1; dst <= 1; dst++) {
        struct tm request = {0}, back;
        time_t epoch;
        request.tm_year = d->year - 1900; request.tm_mon = d->month - 1; request.tm_mday = d->day;
        request.tm_hour = minute / 60; request.tm_min = minute % 60; request.tm_isdst = dst;
        errno = 0;
        epoch = mktime(&request);
        if (epoch == (time_t)-1 || (int64_t)epoch < RS_MIN_SLOT || (int64_t)epoch > RS_MAX_EPOCH ||
            !localtime_r(&epoch, &back) || back.tm_year != d->year - 1900 || back.tm_mon != d->month - 1 ||
            back.tm_mday != d->day || back.tm_hour != minute / 60 || back.tm_min != minute % 60 || back.tm_sec != 0) continue;
        if (count && epoch != found) return 2;
        found = epoch; count = 1;
    }
    if (count) *out = found;
    return count;
}

static bool rs_unused(const struct rs_state *s, time_t slot, const char *civil)
{
    return (int64_t)slot > s->saved_at && (int64_t)slot > s->consumed_at &&
           (!*s->consumed_civil || strcmp(civil, s->consumed_civil) > 0);
}

static bool rs_next(const struct rs_config *c, const struct rs_state *s, time_t now, time_t *out)
{
    struct tm local;
    struct rs_date d;
    if (!c->enabled || !localtime_r(&now, &local)) return false;
    d = c->mode == RS_ONCE ? c->date : (struct rs_date){local.tm_year + 1900, local.tm_mon + 1, local.tm_mday};
    for (unsigned i = 0; i < 370; i++) {
        time_t candidate;
        char civil[17];
        if (!rs_date_valid(&d)) return false;
        if ((c->mode != RS_WEEKLY || (c->days & (1U << rs_weekday(&d)))) &&
            rs_resolve(&d, c->minute, &candidate) == 1 && candidate >= now &&
            rs_civil(&d, c->minute, civil) && rs_unused(s, candidate, civil)) {
            *out = candidate; return true;
        }
        if (c->mode == RS_ONCE || !rs_day_next(&d)) break;
    }
    return false;
}

static bool rs_name(const char **p)
{
    const char *begin;
    if (**p == '<') {
        begin = ++*p;
        while ((**p >= 'a' && **p <= 'z') || (**p >= 'A' && **p <= 'Z') ||
               (**p >= '0' && **p <= '9') || **p == '+' || **p == '-') ++*p;
        if (*p - begin < 3 || **p != '>') return false;
        ++*p;
    } else {
        begin = *p;
        while ((**p >= 'a' && **p <= 'z') || (**p >= 'A' && **p <= 'Z')) ++*p;
        if (*p - begin < 3) return false;
    }
    return true;
}

static bool rs_uint(const char **p, unsigned min, unsigned max)
{
    const char *begin = *p;
    unsigned value = 0;
    while (**p >= '0' && **p <= '9') {
        if (value > max / 10 + 1) return false;
        value = value * 10 + (unsigned)(*(*p)++ - '0');
        if (value > max) return false;
    }
    return *p != begin && value >= min;
}

static bool rs_offset(const char **p, unsigned max_hour)
{
    if (**p == '+' || **p == '-') ++*p;
    if (!rs_uint(p, 0, max_hour)) return false;
    if (**p == ':') {
        ++*p;
        if (!rs_uint(p, 0, 59)) return false;
        if (**p == ':') { ++*p; if (!rs_uint(p, 0, 59)) return false; }
    }
    return true;
}

static bool rs_rule(const char **p)
{
    if (**p == 'M') {
        ++*p;
        if (!rs_uint(p, 1, 12) || **p != '.') return false;
        ++*p;
        if (!rs_uint(p, 1, 5) || **p != '.') return false;
        ++*p;
        if (!rs_uint(p, 0, 6)) return false;
    } else if (**p == 'J') {
        ++*p; if (!rs_uint(p, 1, 365)) return false;
    } else if (!rs_uint(p, 0, 365)) return false;
    if (**p == '/') { ++*p; if (!rs_offset(p, 167)) return false; }
    return true;
}

static bool rs_zone_valid(const char *zone)
{
    const char *p = zone;
    if (!zone || !*zone || strlen(zone) > 80 || !rs_name(&p) || !rs_offset(&p, 24)) return false;
    if (!*p) return true;
    if (!rs_name(&p)) return false;
    if (*p != ',' && !rs_offset(&p, 24)) return false;
    if (*p != ',') return false;
    p++;
    if (!rs_rule(&p) || *p != ',') return false;
    p++;
    if (!rs_rule(&p)) return false;
    return !*p;
}

/* Same source as config.c:get_system (first system section, default UTC0).
 * No /etc/TZ symlink assumptions; no browser Date/UTC or inherited CGI TZ.
 * uci_load is read-only; no uci_save/commit or external ntpd command. */
static bool rs_timezone(char out[81])
{
    struct uci_context *ctx = uci_alloc_context();
    struct uci_package *pkg = NULL;
    struct uci_element *entry;
    bool ok = false;
    if (!ctx) return false;
    ctx->flags &= ~UCI_FLAG_PERROR;
    if (uci_load(ctx, "system", &pkg) != UCI_OK) goto done;
    uci_foreach_element(&pkg->sections, entry) {
        struct uci_section *section = uci_to_section(entry);
        const char *zone;
        if (strcmp(section->type, "system")) continue;
        zone = uci_lookup_option_string(ctx, section, "timezone");
        if (!zone) zone = "UTC0";
        if (!rs_zone_valid(zone) || setenv("TZ", zone, 1) != 0) break;
        tzset();
        memcpy(out, zone, strlen(zone) + 1); ok = true;
        break;
    }
done:
    uci_free_context(ctx);
    return ok;
}

/* Read-only kernel synchronization evidence. BusyBox sysntpd availability and
 * a plausible year do not establish sync. A kernel/platform that never clears
 * STA_UNSYNC simply keeps scheduled reboots blocked, including after ntp.sync.
 * TIME_ERROR, syscall failure, missing BOOTTIME or failed TZ read fail closed. */
static void rs_clock_read(struct rs_clock *c)
{
    struct timex tx;
    struct timespec boot, wall;
    int sync;
    memset(c, 0, sizeof(*c)); memset(&tx, 0, sizeof(tx));
    if (!rs_timezone(c->zone) || clock_gettime(CLOCK_REALTIME, &wall) != 0 ||
        wall.tv_sec < 0 || wall.tv_sec > (INT64_MAX - 999) / 1000 || wall.tv_nsec < 0 || wall.tv_nsec >= 1000000000) return;
    c->now = (time_t)wall.tv_sec;
    if (!localtime_r(&c->now, &c->local)) return;
    c->wall_ms = (int64_t)wall.tv_sec * 1000 + wall.tv_nsec / 1000000;
    c->available = true;
    sync = adjtimex(&tx); /* modes=0: NEVER changes clock or synchronization flags. */
    if (sync < 0 || sync == TIME_ERROR || (tx.status & STA_UNSYNC) ||
        (int64_t)c->now < RS_MIN_EPOCH || (int64_t)c->now > RS_MAX_EPOCH ||
        clock_gettime(CLOCK_BOOTTIME, &boot) != 0 || boot.tv_sec < 0 || boot.tv_sec > (INT64_MAX - 999) / 1000 ||
        boot.tv_nsec < 0 || boot.tv_nsec >= 1000000000) return;
    c->boot_ms = (int64_t)boot.tv_sec * 1000 + boot.tv_nsec / 1000000;
    c->trusted = true;
}

static bool rs_inode(const struct stat *a, const struct stat *b)
{ return a->st_dev == b->st_dev && a->st_ino == b->st_ino; }

static bool rs_same(const struct stat *a, const struct stat *b)
{
    return rs_inode(a, b) && a->st_mode == b->st_mode && a->st_uid == b->st_uid && a->st_gid == b->st_gid &&
           a->st_nlink == b->st_nlink && a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

static bool rs_directory(const struct stat *st, bool private)
{
    return S_ISDIR(st->st_mode) && st->st_uid == 0 &&
           (private ? (st->st_mode & 07777) == 0700 : !(st->st_mode & 0022));
}

static bool rs_regular(const struct stat *st)
{ return S_ISREG(st->st_mode) && st->st_uid == 0 && st->st_nlink == 1 && (st->st_mode & 07777) == 0600; }

static void rs_store_init(struct rs_store *store)
{
    memset(store, 0, sizeof(*store));
    for (unsigned i = 0; i < 4; i++) store->fd[i] = -1;
}

static bool rs_store_close(struct rs_store *store)
{
    bool ok = true;
    for (unsigned i = 0; i < 4; i++) {
        if (store->fd[i] >= 0 && close(store->fd[i]) < 0) ok = false;
        store->fd[i] = -1;
    }
    return ok;
}

static bool rs_store_current(const struct rs_store *store)
{
    struct stat st, named;
    for (unsigned i = 0; i < 4; i++) {
        if (store->fd[i] < 0) {
            if (!i) return false;
            return fstatat(store->fd[i - 1], rs_parts[i - 1], &named, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT;
        }
        if (fstat(store->fd[i], &st) < 0 || !rs_directory(&st, i >= 2)) return false;
        if (i && (fstatat(store->fd[i - 1], rs_parts[i - 1], &named, AT_SYMLINK_NOFOLLOW) < 0 ||
                  !rs_directory(&named, i >= 2) || !rs_inode(&st, &named))) return false;
    }
    return true;
}

static bool rs_store_open(struct rs_store *store)
{
    if (geteuid() != 0) return false;
    store->fd[0] = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (store->fd[0] < 0) return false;
    for (unsigned i = 1; i < 4; i++) {
        store->fd[i] = openat(store->fd[i - 1], rs_parts[i - 1], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (store->fd[i] < 0) {
            /* /etc is not an optional application directory. */
            if (i < 2 || errno != ENOENT) return false;
            break;
        }
    }
    return rs_store_current(store);
}

static bool rs_store_available(const struct rs_store *store)
{
    struct statvfs filesystem;
    if (!rs_store_current(store)) return false;
    for (int i = 3; i >= 0; i--) if (store->fd[i] >= 0)
        return fstatvfs(store->fd[i], &filesystem) == 0 && !(filesystem.f_flag & ST_RDONLY);
    return false;
}

static bool rs_destination(const struct rs_store *store, unsigned index)
{
    struct stat current;
    if (store->fd[3] < 0) return !store->files[index].present;
    if (fstatat(store->fd[3], rs_names[index], &current, AT_SYMLINK_NOFOLLOW) == 0)
        return store->files[index].present && rs_regular(&current) && rs_same(&store->files[index].original, &current);
    return errno == ENOENT && !store->files[index].present;
}

static bool rs_read_file(struct rs_store *store, unsigned index, json_object **out)
{
    char text[RS_MAX_FILE + 1], extra;
    struct stat after;
    struct rs_file *file = &store->files[index];
    size_t used = 0;
    int fd;
    bool ok = false;
    *out = NULL;
    if (store->fd[3] < 0) return true;
    fd = openat(store->fd[3], rs_names[index], O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT;
    if (fstat(fd, &file->original) < 0 || !rs_regular(&file->original) ||
        file->original.st_size < 1 || file->original.st_size > RS_MAX_FILE) goto done;
    file->present = true;
    while (used < (size_t)file->original.st_size) {
        ssize_t n = read(fd, text + used, (size_t)file->original.st_size - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) goto done;
        used += (size_t)n;
    }
    {
        ssize_t n;
        do { n = read(fd, &extra, 1); } while (n < 0 && errno == EINTR);
        if (n != 0) goto done;
    }
    if (fstat(fd, &after) < 0 || !rs_same(&file->original, &after) ||
        !rs_store_current(store) || !rs_destination(store, index)) goto done;
    *out = parse_json_request(text, used); /* Strict duplicate/escaped key, UTF-8/NUL and depth checks. */
    ok = *out != NULL;
done:
    if (close(fd) < 0) ok = false;
    if (!ok) { json_object_put(*out); *out = NULL; }
    return ok;
}

static bool rs_load(struct rs_store *store, struct rs_config *c, struct rs_state *s)
{
    json_object *config = NULL, *state = NULL;
    bool ok = false;
    memset(c, 0, sizeof(*c)); memset(s, 0, sizeof(*s));
    c->mode = RS_DAILY; c->minute = 180;
    if (!rs_store_open(store) || !rs_read_file(store, 0, &config) || !rs_read_file(store, 1, &state)) goto done;
    if (!config && !state) { ok = true; goto done; }
    ok = config && state && rs_config_parse(config, c) && rs_state_parse(state, c, s);
done:
    json_object_put(config); json_object_put(state);
    return ok;
}

static bool rs_create_dirs(struct rs_store *store)
{
    if (!rs_store_current(store)) return false;
    for (unsigned i = 2; i < 4; i++) if (store->fd[i] < 0) {
        if (mkdirat(store->fd[i - 1], rs_parts[i - 1], 0700) < 0) return false;
        store->fd[i] = openat(store->fd[i - 1], rs_parts[i - 1], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (store->fd[i] < 0 || !rs_store_current(store) || fsync(store->fd[i]) < 0 || fsync(store->fd[i - 1]) < 0) return false;
    }
    return true;
}

static bool rs_suffix(char out[17])
{
    if (!random_hex(out, 8) || strlen(out) != 16) return false;
    for (unsigned i = 0; i < 16; i++) if (!strchr("0123456789abcdef", out[i])) return false;
    return true;
}

/* A failed/uncertain commit is NEVER retried by this module. The inode remains
 * private. The caller must reload after an error; a torn config/state binding
 * remains unavailable instead of silently resetting consumed high-water marks. */
static bool rs_write_file(struct rs_store *store, unsigned index, json_object *o)
{
    const char *text;
    char suffix[17], temp[48] = "";
    struct stat inode, named;
    size_t length, used = 0;
    int fd = -1;
    bool created = false, identified = false, ok = false;
    if (!o || !(text = json_object_to_json_string_ext(o, JSON_C_TO_STRING_PLAIN)) ||
        !(length = strlen(text)) || length > RS_MAX_FILE || !rs_create_dirs(store) ||
        !rs_destination(store, index) || !rs_suffix(suffix)) return false;
    if (snprintf(temp, sizeof(temp), ".%s.%s.tmp", rs_names[index], suffix) >= (int)sizeof(temp)) return false;
    fd = openat(store->fd[3], temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) goto done;
    created = true;
    if (fstat(fd, &inode) < 0 || !rs_regular(&inode)) goto done;
    identified = true;
    while (used < length) {
        ssize_t n = write(fd, text + used, length - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) goto done;
        used += (size_t)n;
    }
    if (fsync(fd) < 0 || fstat(fd, &inode) < 0 || !rs_regular(&inode)) goto done;
    if (close(fd) < 0) { fd = -1; goto done; }
    fd = -1;
    if (!rs_store_current(store) || !rs_destination(store, index) ||
        fstatat(store->fd[3], temp, &named, AT_SYMLINK_NOFOLLOW) < 0 || !rs_same(&inode, &named) ||
        renameat(store->fd[3], temp, store->fd[3], rs_names[index]) < 0) goto done;
    created = false;
    if (fsync(store->fd[3]) < 0 || fstatat(store->fd[3], rs_names[index], &named, AT_SYMLINK_NOFOLLOW) < 0 ||
        !rs_regular(&named) || !rs_inode(&inode, &named)) goto done;
    store->files[index].present = true; store->files[index].original = named;
    ok = true;
done:
    if (fd >= 0 && close(fd) < 0) ok = false;
    if (created && (!identified || fstatat(store->fd[3], temp, &named, AT_SYMLINK_NOFOLLOW) < 0 ||
        !rs_inode(&inode, &named) || !rs_regular(&named) || unlinkat(store->fd[3], temp, 0) < 0 || fsync(store->fd[3]) < 0)) ok = false;
    return ok;
}

static bool rs_busy(void)
{
    struct stat st;
    if (maintenance_is_pending() || apply_is_pending()) return true;
    if (lstat(R3G_RUNTIME "/reboot", &st) == 0) return true;
    return errno != ENOENT;
}

/* Read-only CGI capability check, NOT watchdog execution authorization. Match
 * the existing ready heartbeat to the actual POSIX lease owner. An existing
 * filename, a clock date, or a running-but-unhealthy process is insufficient.
 * Closing this descriptor cannot affect the watchdog's different-process lock.
 * tick never calls this check; its caller MUST already own the healthy lease. */
static bool rs_execution_available(void)
{
    int root = -1, tmp = -1, directory = -1, fd = -1, lease_fd = -1;
    struct stat st, named, original, after;
    struct flock lease;
    struct timespec now;
    json_object *heartbeat = NULL;
    char text[2049], extra;
    size_t used = 0;
    int64_t pid, version, sequence, updated, milliseconds;
    bool ok = false;
    root = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root < 0 || fstat(root, &st) < 0 || !rs_directory(&st, false)) goto done;
    tmp = openat(root, "tmp", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (tmp < 0 || fstat(tmp, &st) < 0 || !S_ISDIR(st.st_mode) || st.st_uid != 0 ||
        ((st.st_mode & 0022) && !(st.st_mode & S_ISVTX))) goto done;
    directory = openat(tmp, "r3g-ui", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (directory < 0 || fstat(directory, &st) < 0 || !rs_directory(&st, true) ||
        fstatat(tmp, "r3g-ui", &named, AT_SYMLINK_NOFOLLOW) < 0 || !rs_inode(&st, &named)) goto done;
    /* BusyBox /sbin/reboot may be an installed symlink; validate its final
     * executable inode, but never execute it from any schedule API. */
    if (stat("/sbin/reboot", &st) < 0 || !S_ISREG(st.st_mode) || st.st_uid != 0 ||
        (st.st_mode & 0022) || !(st.st_mode & 0111)) goto done;
    lease_fd = openat(directory, "watchdog.lock", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (lease_fd < 0 || fstat(lease_fd, &original) < 0 || !rs_regular(&original) ||
        fstatat(directory, "watchdog.lock", &named, AT_SYMLINK_NOFOLLOW) < 0 || !rs_same(&original, &named)) goto done;
    memset(&lease, 0, sizeof(lease)); lease.l_type = F_WRLCK; lease.l_whence = SEEK_SET;
    if (fcntl(lease_fd, F_GETLK, &lease) < 0 || lease.l_type != F_WRLCK || lease.l_pid <= 1) goto done;
    fd = openat(directory, "watchdog.json", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0 || fstat(fd, &original) < 0 || !rs_regular(&original) || original.st_size < 1 || original.st_size > 2048) goto done;
    while (used < (size_t)original.st_size) {
        ssize_t n = read(fd, text + used, (size_t)original.st_size - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) goto done;
        used += (size_t)n;
    }
    {
        ssize_t n;
        do { n = read(fd, &extra, 1); } while (n < 0 && errno == EINTR);
        if (n != 0) goto done;
    }
    if (fstat(fd, &after) < 0 || !rs_same(&original, &after) ||
        fstatat(directory, "watchdog.json", &named, AT_SYMLINK_NOFOLLOW) < 0 || !rs_same(&original, &named)) goto done;
    heartbeat = parse_json_request(text, used);
    if (!heartbeat || !rs_number(jget(heartbeat, "version"), 1, 1, &version) ||
        !rs_number(jget(heartbeat, "pid"), 2, INT_MAX, &pid) || pid != lease.l_pid ||
        !rs_number(jget(heartbeat, "sequence"), 1, INT64_MAX, &sequence) ||
        !rs_number(jget(heartbeat, "updated_ms"), 1, INT64_MAX, &updated) ||
        clock_gettime(CLOCK_MONOTONIC, &now) < 0 || now.tv_sec < 0 || now.tv_sec > (INT64_MAX - 999) / 1000 ||
        now.tv_nsec < 0 || now.tv_nsec >= 1000000000) goto done;
    milliseconds = (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
    ok = updated <= milliseconds && milliseconds - updated <= R3G_WATCHDOG_MAX_AGE_MS;
done:
    json_object_put(heartbeat);
    if (fd >= 0 && close(fd) < 0) ok = false;
    if (lease_fd >= 0 && close(lease_fd) < 0) ok = false;
    if (directory >= 0 && close(directory) < 0) ok = false;
    if (tmp >= 0 && close(tmp) < 0) ok = false;
    if (root >= 0 && close(root) < 0) ok = false;
    return ok;
}

/* Publish a complete fixed marker, without replacement, from an anchored
 * root-only runtime. NEVER call main.c:queue_reboot (it takes the same lock).
 * State has already been fsync'ed INCLUDING its parent before this is called. */
static bool rs_queue(void)
{
    struct stat st, parent, inode, named;
    char suffix[17], temp[48] = "";
    int root = -1, tmp = -1, directory = -1, fd = -1;
    bool created = false, identified = false, ok = false;
    root = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root < 0 || fstat(root, &st) < 0 || !rs_directory(&st, false)) goto done;
    tmp = openat(root, "tmp", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (tmp < 0 || fstat(tmp, &parent) < 0 || !S_ISDIR(parent.st_mode) || parent.st_uid != 0 ||
        ((parent.st_mode & 0022) && !(parent.st_mode & S_ISVTX))) goto done;
    directory = openat(tmp, "r3g-ui", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (directory < 0 || fstat(directory, &st) < 0 || !rs_directory(&st, true) ||
        fstatat(tmp, "r3g-ui", &named, AT_SYMLINK_NOFOLLOW) < 0 || !rs_inode(&st, &named) ||
        !rs_suffix(suffix)) goto done;
    if (snprintf(temp, sizeof(temp), ".reboot.%s.tmp", suffix) >= (int)sizeof(temp)) goto done;
    fd = openat(directory, temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) goto done;
    created = true;
    if (fstat(fd, &inode) < 0 || !rs_regular(&inode)) goto done;
    identified = true;
    /* Two bytes; a short/interrupted write is a failure, not a write retry. */
    if (write(fd, "1\n", 2) != 2 || fsync(fd) < 0 || fstat(fd, &inode) < 0 || !rs_regular(&inode)) goto done;
    if (close(fd) < 0) { fd = -1; goto done; }
    fd = -1;
    if (fstat(directory, &st) < 0 || !rs_directory(&st, true) ||
        fstatat(tmp, "r3g-ui", &named, AT_SYMLINK_NOFOLLOW) < 0 || !rs_inode(&st, &named) ||
        fstatat(directory, temp, &named, AT_SYMLINK_NOFOLLOW) < 0 || !rs_same(&inode, &named) ||
        linkat(directory, temp, directory, "reboot", 0) < 0) goto done;
    /* linkat cannot clobber an existing reboot marker, even a symlink. */
    if (fsync(directory) < 0) goto done;
    ok = true;
done:
    if (fd >= 0 && close(fd) < 0) ok = false;
    if (created) {
        if (!identified || fstatat(directory, temp, &named, AT_SYMLINK_NOFOLLOW) < 0 || !rs_inode(&inode, &named) ||
            !S_ISREG(named.st_mode) || named.st_uid != 0 || named.st_nlink < 1 || named.st_nlink > 2 ||
            unlinkat(directory, temp, 0) < 0 || fsync(directory) < 0) ok = false;
    }
    if (directory >= 0 && close(directory) < 0) ok = false;
    if (tmp >= 0 && close(tmp) < 0) ok = false;
    if (root >= 0 && close(root) < 0) ok = false;
    return ok;
}

/* Pure observation/at-most-once decision: update the in-process high-water
 * BEFORE any I/O attempt, so neither a busy minute nor a failed write retries.
 * A new process first observes only; it never catches up a started minute. */
static bool rs_observe(struct rs_observation *w, const struct rs_config *c,
                       const struct rs_state *s, const struct rs_clock *clock,
                       time_t *due, char civil[17])
{
    struct rs_date d = {clock->local.tm_year + 1900, clock->local.tm_mon + 1, clock->local.tm_mday};
    int minute = clock->local.tm_hour * 60 + clock->local.tm_min;
    int64_t elapsed = clock->boot_ms - w->boot_ms, delta = clock->wall_ms - w->wall_ms;
    time_t slot;
    bool fire = false;
    if (!clock->available || !clock->trusted || !rs_civil(&d, minute, civil)) { w->valid = false; return false; }
    if (c->enabled && w->valid && w->generation == s->generation && !strcmp(w->zone, clock->zone) &&
        elapsed > 0 && elapsed <= RS_WINDOW * 1000 && delta >= 0 && delta <= RS_WINDOW * 1000 &&
        delta - elapsed <= RS_MAX_DRIFT_MS && elapsed - delta <= RS_MAX_DRIFT_MS &&
        clock->local.tm_sec >= 0 && clock->local.tm_sec < RS_WINDOW && c->minute == minute &&
        (c->mode != RS_ONCE || (d.year == c->date.year && d.month == c->date.month && d.day == c->date.day)) &&
        (c->mode != RS_WEEKLY || (c->days & (1U << rs_weekday(&d)))) &&
        rs_resolve(&d, minute, &slot) == 1 && (int64_t)slot > w->wall && slot <= clock->now &&
        (int64_t)slot > w->high_utc && (!*w->high_civil || strcmp(civil, w->high_civil) > 0) &&
        rs_unused(s, slot, civil)) {
        *due = slot; fire = true;
    }
    if ((int64_t)clock->now > w->high_utc) w->high_utc = (int64_t)clock->now;
    if (!*w->high_civil || strcmp(civil, w->high_civil) > 0) memcpy(w->high_civil, civil, 17);
    w->valid = c->enabled;
    w->wall = (int64_t)clock->now; w->wall_ms = clock->wall_ms; w->boot_ms = clock->boot_ms; w->generation = s->generation;
    memcpy(w->zone, clock->zone, strlen(clock->zone) + 1);
    return fire;
}

static json_object *rs_public(const struct rs_config *c, const struct rs_state *s, const struct rs_clock *clock,
                              bool available, const char *unavailable_reason)
{
    json_object *o = rs_config_json(c);
    time_t next;
    char local[20] = "";
    const char *state, *reason = "";
    bool has_next = false;
    if (!o) return NULL;
    if (clock->available && strftime(local, sizeof(local), "%Y-%m-%d %H:%M:%S", &clock->local) != 19) local[0] = 0;
    if (!available) { state = "unavailable"; reason = unavailable_reason; }
    else if (!c->enabled) state = "disabled";
    else if (!clock->available || !clock->trusted || !*local) { state = "clock_untrusted"; reason = "Router timezone or kernel synchronized-clock evidence is unavailable; no scheduled reboot will run."; }
    else {
        has_next = rs_next(c, s, clock->now, &next);
        if (rs_busy()) state = "busy";
        else if (!has_next && c->mode == RS_ONCE) state = "expired";
        else if (!has_next) { state = "unavailable"; available = false; reason = "No unambiguous future local minute is representable."; }
        else state = "armed";
    }
    add_bool(o, "available", available); add_string(o, "reason", reason);
    add_string(o, "timezone", clock->zone); add_string(o, "local_time", local);
    add_bool(o, "clock_trusted", clock->trusted && *local); add_string(o, "state", state);
    json_object_object_add(o, "next_at", has_next ? json_object_new_int64((int64_t)next) : NULL);
    return o;
}

json_object *reboot_schedule_get(struct api_error *e)
{
    struct rs_store store;
    struct rs_config config;
    struct rs_state state;
    struct rs_clock clock;
    json_object *out = NULL;
    int lock = global_lock();
    if (lock < 0) { rs_fail(e, 503, "busy", "Cannot acquire the settings lock."); return NULL; }
    rs_store_init(&store);
    bool loaded = rs_load(&store, &config, &state);
    rs_clock_read(&clock);
    if (!loaded) {
        memset(&config, 0, sizeof(config)); memset(&state, 0, sizeof(state));
        config.mode = RS_DAILY; config.minute = 180;
    }
    out = rs_public(&config, &state, &clock, loaded && rs_store_available(&store) && rs_execution_available(), loaded ?
                    "The persistent store, healthy watchdog lease or fixed reboot executable is unavailable." :
                    "Schedule files are unsafe, invalid or inconsistent; they were not reset.");
    if (!out) rs_fail(e, 500, "out_of_memory", "Cannot allocate reboot schedule response.");
    if (!rs_store_close(&store)) { json_object_put(out); out = NULL; rs_fail(e, 500, "reboot_schedule_read_failed", "Cannot finish the schedule read."); }
    global_unlock(lock);
    return out;
}

json_object *reboot_schedule_set(json_object *body, struct api_error *e)
{
    struct rs_store store;
    struct rs_config config, old;
    struct rs_state state;
    struct rs_clock clock;
    json_object *out = NULL, *document = NULL, *record = NULL;
    int lock = global_lock();
    if (lock < 0) { rs_fail(e, 503, "busy", "Cannot acquire the settings lock."); return NULL; }
    rs_store_init(&store);
    if (!rs_config_parse(body, &config)) {
        rs_fail(e, 400, "invalid_config", "Supply exactly enabled, mode, time, date and unique integer weekdays with valid local calendar values."); goto done;
    }
    if (rs_busy()) { rs_fail(e, 409, "maintenance_pending", "Finish pending maintenance, apply or reboot before saving a schedule."); goto done; }
    if (!rs_load(&store, &old, &state)) {
        rs_fail(e, 500, "reboot_schedule_invalid_store", "Schedule files are unsafe, invalid or inconsistent; they were not reset."); goto done;
    }
    rs_clock_read(&clock);
    if (config.enabled && config.mode == RS_ONCE && clock.available) {
        time_t candidate;
        char civil[17];
        if (rs_resolve(&config.date, config.minute, &candidate) != 1) {
            rs_fail(e, 400, "invalid_local_time", "The once minute is nonexistent, ambiguous or outside the supported calendar range."); goto done;
        }
        if (!rs_civil(&config.date, config.minute, civil) || (clock.trusted && candidate <= clock.now) ||
            (int64_t)candidate <= state.consumed_at || (*state.consumed_civil && strcmp(civil, state.consumed_civil) <= 0)) {
            rs_fail(e, 400, "schedule_expired", "A once schedule must use a future, not previously consumed router-local minute."); goto done;
        }
    }
    if (state.generation >= INT64_MAX - 1) { rs_fail(e, 500, "reboot_schedule_generation", "Schedule generation is exhausted."); goto done; }
    state.generation++;
    state.saved_at = clock.trusted ? (int64_t)clock.now : 0;
    document = rs_config_json(&config); record = rs_state_json(&config, &state);
    if (!document || !record) { rs_fail(e, 500, "out_of_memory", "Cannot allocate schedule save."); goto done; }
    /* Persist binding FIRST. A crash between files cannot arm the old config
     * against new state or reset the at-most-once ledger. No automatic repair. */
    if (!rs_write_file(&store, 1, record) || !rs_write_file(&store, 0, document)) {
        rs_fail(e, 500, "commit_failed_may_be_applied", "Schedule save is unconfirmed; reload before further action. Inconsistent files remain blocked."); goto done;
    }
    out = rs_public(&config, &state, &clock, rs_store_available(&store) && rs_execution_available(),
                    "The persistent store, healthy watchdog lease or fixed reboot executable is unavailable.");
    if (out) add_bool(out, "applied", true); /* Persisted, NOT proof the timer can execute. */
    else rs_fail(e, 500, "out_of_memory", "Saved schedule response is unavailable; reload it.");
done:
    json_object_put(document); json_object_put(record);
    if (!rs_store_close(&store)) { json_object_put(out); out = NULL; rs_fail(e, 500, "commit_failed_may_be_applied", "Cannot confirm the schedule save; reload it."); }
    global_unlock(lock);
    return out;
}

int reboot_schedule_tick(void)
{
    struct rs_store store;
    struct rs_config config;
    struct rs_state state;
    struct rs_clock clock, after;
    json_object *record = NULL;
    char civil[17];
    time_t due = 0;
    int result = 0, lock = global_lock();
    if (lock < 0) { rs_watch.valid = false; return 1; }
    rs_store_init(&store);
    if (!rs_load(&store, &config, &state)) { rs_watch.valid = false; result = 1; goto done; }
    if (!config.enabled) { rs_watch.valid = false; goto done; }
    rs_clock_read(&clock);
    if (!rs_observe(&rs_watch, &config, &state, &clock, &due, civil)) goto done;
    if ((int64_t)due < RS_MIN_SLOT || (int64_t)due > RS_MAX_EPOCH) {
        result = 1; goto done;
    }
    if (rs_busy()) goto done; /* The observed minute is skipped, never retried. */
    state.consumed_at = (int64_t)due; memcpy(state.consumed_civil, civil, sizeof(civil));
    record = rs_state_json(&config, &state);
    if (!record || !rs_write_file(&store, 1, record)) { result = 1; goto done; }
    /* Includes close/read-only revalidation before publication. Failure leaves
     * the slot consumed; it does not retry or queue on uncertain durability. */
    if (!rs_store_current(&store) || !rs_destination(&store, 0) || !rs_destination(&store, 1) || !rs_store_close(&store)) {
        result = 1; goto done;
    }
    /* NAND fsync may be slow and NTP is outside global_lock. A clock change or
     * a minute missed DURING consumption must not become a delayed reboot.
     * The slot stays durably consumed even when this last check skips it. */
    rs_clock_read(&after);
    if (!after.available || !after.trusted || strcmp(after.zone, clock.zone) ||
        after.now < clock.now || (int64_t)after.now >= (int64_t)due + RS_WINDOW ||
        after.boot_ms < clock.boot_ms || after.wall_ms < clock.wall_ms ||
        after.wall_ms - clock.wall_ms - (after.boot_ms - clock.boot_ms) > RS_MAX_DRIFT_MS ||
        after.boot_ms - clock.boot_ms - (after.wall_ms - clock.wall_ms) > RS_MAX_DRIFT_MS) goto done;
    if (!rs_queue()) result = 1;
done:
    json_object_put(record);
    if (!rs_store_close(&store)) result = 1;
    global_unlock(lock);
    return result;
}
