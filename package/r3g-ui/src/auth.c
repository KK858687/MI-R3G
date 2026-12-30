/* SPDX-License-Identifier: GPL-2.0-only */
#include "r3g.h"
#include "maintenance.h"
#include <arpa/inet.h>
#include <crypt.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <net/if.h>
#include <shadow.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <syslog.h>
#include <time.h>
#include <uci.h>
#include <unistd.h>

#define AUTH_COOKIE "R3G_SESSION"
#define AUTH_MAX_SESSIONS 4
#define AUTH_SCAN_MAX 128
#define AUTH_NAME_SIZE 70
#define AUTH_JSON_MAX 2048
#define AUTH_SHADOW_MAX (256U * 1024U)
#define AUTH_HASH_MAX 2048
#define AUTH_RATE_FILE "login-rate.json"
#define AUTH_RATE_JSON_MAX 16384
#define AUTH_RATE_SLOTS 32
#define AUTH_RATE_WINDOW 300
#define AUTH_RATE_IP_MAX 5
#define AUTH_RATE_GLOBAL_MAX 32

struct auth_store {
    int runtime;
    int sessions;
};

struct shadow_image {
    char *text;
    size_t length;
    size_t hash_start, hash_end, date_start, date_end;
    struct stat st;
};

struct rate_entry {
    char ip[INET_ADDRSTRLEN];
    long long start;
    unsigned failures;
};

struct rate_state {
    long long start;
    unsigned failures;
    size_t count;
    struct rate_entry entry[AUTH_RATE_SLOTS];
};

struct lan_policy {
    char ip[INET_ADDRSTRLEN];
    char mask[INET_ADDRSTRLEN];
    char hostname[64];
    char device[IFNAMSIZ];
    struct in_addr address, netmask;
    struct in_addr old_address, old_netmask;
    bool have_old;
};

static void wipe(void *p, size_t n)
{
    volatile unsigned char *v = p;
    while (n--) *v++ = 0;
}

static void io_error(struct api_error *e)
{
    set_error(e, 500, "auth_io", "Authentication storage is unavailable.");
}

static bool hex_string(const char *s, size_t n)
{
    if (!s || strnlen(s, n + 1) != n) return false;
    for (size_t i = 0; i < n; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f') ||
              (s[i] >= 'A' && s[i] <= 'F'))) return false;
    return true;
}

/* json-c strings may contain NULs: never validate only the C-string prefix. */
static const char *string_field(json_object *o, const char *name, size_t min, size_t max)
{
    json_object *v = jget(o, name);
    const char *s;
    int n;
    if (!v || !json_object_is_type(v, json_type_string)) return NULL;
    n = json_object_get_string_len(v);
    s = json_object_get_string(v);
    if (n < 0 || (size_t)n < min || (size_t)n > max || !s ||
        strlen(s) != (size_t)n) return NULL;
    return s;
}

static bool integer_field(json_object *o, const char *name, long long *out)
{
    json_object *v = jget(o, name);
    if (!v || !json_object_is_type(v, json_type_int)) return false;
    *out = json_object_get_int64(v);
    return true;
}

static json_object *parse_document(const char *text, size_t length)
{
    struct json_tokener *t;
    json_object *o;
    size_t end;
    if (!length || length > INT_MAX || memchr(text, '\0', length)) return NULL;
    t = json_tokener_new_ex(12);
    if (!t) return NULL;
    json_tokener_set_flags(t, JSON_TOKENER_STRICT);
    o = json_tokener_parse_ex(t, text, (int)length);
    end = json_tokener_get_parse_end(t);
    if (json_tokener_get_error(t) != json_tokener_success || !o ||
        !json_object_is_type(o, json_type_object)) {
        if (o) json_object_put(o);
        o = NULL;
    } else {
        while (end < length && (text[end] == ' ' || text[end] == '\t' ||
               text[end] == '\r' || text[end] == '\n')) end++;
        if (end != length) {
            json_object_put(o);
            o = NULL;
        }
    }
    json_tokener_free(t);
    return o;
}

static bool private_directory(int fd)
{
    struct stat st;
    return fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == 0 &&
           (st.st_mode & 07777) == 0700;
}

static void store_close(struct auth_store *st)
{
    if (st->sessions >= 0) close(st->sessions);
    if (st->runtime >= 0) close(st->runtime);
    st->runtime = st->sessions = -1;
}

static bool store_open(struct auth_store *st)
{
    st->runtime = st->sessions = -1;
    if (!ensure_private_dir(R3G_RUNTIME)) return false;
    st->runtime = open(R3G_RUNTIME, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (st->runtime < 0 || !private_directory(st->runtime)) goto fail;
    if (mkdirat(st->runtime, "sessions", 0700) < 0 && errno != EEXIST) goto fail;
    st->sessions = openat(st->runtime, "sessions",
                          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (st->sessions < 0 || !private_directory(st->sessions)) goto fail;
    return true;
fail:
    store_close(st);
    return false;
}

/* 1 = read, 0 = missing, -2 = unsafe/corrupt file, -1 = I/O failure. */
static int private_read(int directory, const char *name, size_t maximum,
                        char **out, size_t *length)
{
    struct stat st, after;
    char *buf = NULL;
    size_t used = 0;
    ssize_t n;
    int result = -1;
    int fd = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    *out = NULL;
    *length = 0;
    if (fd < 0) return errno == ENOENT ? 0 : (errno == ELOOP ? -2 : -1);
    if (fstat(fd, &st) < 0) goto done;
    if (!S_ISREG(st.st_mode) || st.st_uid != 0 || st.st_nlink != 1 ||
        (st.st_mode & 07777) != 0600 || st.st_size <= 0 ||
        (uintmax_t)st.st_size > maximum) {
        result = -2;
        goto done;
    }
    buf = malloc((size_t)st.st_size + 1);
    if (!buf) goto done;
    while (used < (size_t)st.st_size) {
        n = read(fd, buf + used, (size_t)st.st_size - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) goto done;
        if (!n) { result = -2; goto done; }
        used += (size_t)n;
    }
    {
        char extra;
        do { n = read(fd, &extra, 1); } while (n < 0 && errno == EINTR);
        if (n < 0) goto done;
        if (n) { result = -2; goto done; }
    }
    if (fstat(fd, &after) < 0) goto done;
    if (st.st_size != after.st_size || st.st_mtim.tv_sec != after.st_mtim.tv_sec ||
        st.st_mtim.tv_nsec != after.st_mtim.tv_nsec ||
        st.st_ctim.tv_sec != after.st_ctim.tv_sec ||
        st.st_ctim.tv_nsec != after.st_ctim.tv_nsec) { result = -2; goto done; }
    buf[used] = '\0';
    *out = buf;
    *length = used;
    buf = NULL;
    result = 1;
done:
    free(buf);
    if (close(fd) < 0 && result == 1) {
        free(*out);
        *out = NULL;
        result = -1;
    }
    return result;
}

static bool write_all(int fd, const char *data, size_t length)
{
    while (length) {
        ssize_t n = write(fd, data, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        data += n;
        length -= (size_t)n;
    }
    return true;
}

/* All callers hold the common flock. Names never contain user-supplied paths. */
static bool private_write(int directory, const char *name, const char *data, size_t length)
{
    char random[33], temporary[48] = "";
    struct stat st;
    int fd = -1;
    bool ok = false;
    if (fstatat(directory, name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(st.st_mode) || st.st_uid != 0 || st.st_nlink != 1 ||
            (st.st_mode & 07777) != 0600) return false;
    } else if (errno != ENOENT) return false;
    for (unsigned i = 0; i < 8; i++) {
        if (!random_hex(random, 16) || !hex_string(random, 32)) return false;
        snprintf(temporary, sizeof(temporary), ".tmp-%s", random);
        fd = openat(directory, temporary,
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) break;
        if (errno != EEXIST) return false;
    }
    if (fd < 0) return false;
    if (fchmod(fd, 0600) < 0 || !write_all(fd, data, length) || fsync(fd) < 0) goto done;
    if (close(fd) < 0) { fd = -1; goto done; }
    fd = -1;
    if (renameat(directory, temporary, directory, name) < 0) goto done;
    temporary[0] = '\0';
    if (fsync(directory) < 0) goto done;
    ok = true;
done:
    if (fd >= 0) close(fd);
    if (*temporary) unlinkat(directory, temporary, 0);
    return ok;
}

static void shadow_free(struct shadow_image *image)
{
    if (image->text) {
        wipe(image->text, image->length);
        free(image->text);
    }
    memset(image, 0, sizeof(*image));
}

static bool shadow_read(struct shadow_image *image)
{
    struct stat after;
    size_t used = 0, pos = 0;
    unsigned roots = 0;
    int fd;
    bool ok = false;
    memset(image, 0, sizeof(*image));
    fd = open("/etc/shadow", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    if (fstat(fd, &image->st) < 0) goto done;
    /* A shadow group may read a conventional 0640 shadow; nobody may write it. */
    if (!S_ISREG(image->st.st_mode) || image->st.st_uid != 0 ||
        image->st.st_nlink != 1 || (image->st.st_mode & 07137) ||
        image->st.st_size <= 0 || (uintmax_t)image->st.st_size > AUTH_SHADOW_MAX) goto done;
    image->length = (size_t)image->st.st_size;
    image->text = malloc(image->length + 1);
    if (!image->text) goto done;
    while (used < image->length) {
        ssize_t n = read(fd, image->text + used, image->length - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) goto done;
        used += (size_t)n;
    }
    {
        char extra;
        ssize_t n;
        do { n = read(fd, &extra, 1); } while (n < 0 && errno == EINTR);
        if (n != 0) goto done;
    }
    if (fstat(fd, &after) < 0 || image->st.st_size != after.st_size ||
        image->st.st_mtim.tv_sec != after.st_mtim.tv_sec ||
        image->st.st_mtim.tv_nsec != after.st_mtim.tv_nsec ||
        image->st.st_ctim.tv_sec != after.st_ctim.tv_sec ||
        image->st.st_ctim.tv_nsec != after.st_ctim.tv_nsec ||
        memchr(image->text, '\0', image->length)) goto done;
    image->text[image->length] = '\0';
    while (pos < image->length) {
        const char *nl = memchr(image->text + pos, '\n', image->length - pos);
        size_t end = nl ? (size_t)(nl - image->text) : image->length;
        if (end - pos >= 5 && !memcmp(image->text + pos, "root:", 5)) {
            size_t colon[8];
            unsigned count = 0;
            roots++;
            for (size_t i = pos; i < end; i++) {
                unsigned char c = (unsigned char)image->text[i];
                if (c < 32 || c == 127) goto done;
                if (c == ':') {
                    if (count == 8) goto done;
                    colon[count++] = i;
                }
            }
            if (count != 8 || colon[1] - colon[0] - 1 > AUTH_HASH_MAX) goto done;
            image->hash_start = colon[0] + 1;
            image->hash_end = colon[1];
            image->date_start = colon[1] + 1;
            image->date_end = colon[2];
        }
        pos = end + (nl ? 1U : 0U);
    }
    if (roots != 1) goto done;
    ok = true;
done:
    if (close(fd) < 0) ok = false;
    if (!ok) shadow_free(image);
    return ok;
}

static void shadow_hash(const struct shadow_image *image, char hash[AUTH_HASH_MAX + 1])
{
    size_t n = image->hash_end - image->hash_start;
    memcpy(hash, image->text + image->hash_start, n);
    hash[n] = '\0';
}

/* An atomic passwd replacement also invalidates sessions if cleanup ever fails.
 * This detects password changes performed outside this application as well. */
static void shadow_tag(const struct shadow_image *image, char tag[160])
{
    snprintf(tag, 160, "%ju:%ju:%lld:%ld:%lld:%ld",
             (uintmax_t)image->st.st_dev, (uintmax_t)image->st.st_ino,
             (long long)image->st.st_ctim.tv_sec, image->st.st_ctim.tv_nsec,
             (long long)image->st.st_mtim.tv_sec, image->st.st_mtim.tv_nsec);
}

static bool shadow_unlocked(const struct shadow_image *image)
{
    return image->hash_end > image->hash_start &&
           image->text[image->hash_start] != '!' && image->text[image->hash_start] != '*';
}

bool auth_needs_password(void)
{
    struct shadow_image image;
    bool empty;
    if (!shadow_read(&image)) return false;
    empty = image.hash_start == image.hash_end;
    shadow_free(&image);
    return empty;
}

/* Only the platform password verifier is used; locked/empty hashes never log in. */
static int password_verify(const char *password, const char *hash)
{
    struct crypt_data *data;
    char *actual;
    int result;
    if (!*hash || hash[0] == '!' || hash[0] == '*') return 0;
    data = calloc(1, sizeof(*data));
    if (!data) return -1;
    actual = crypt_r(password, hash, data);
    if (!actual || actual[0] == '*' || actual[0] == '!' ||
        strnlen(actual, AUTH_HASH_MAX + 1) > AUTH_HASH_MAX) result = -1;
    else result = secure_equal(actual, hash) ? 1 : 0;
    wipe(data, sizeof(*data));
    free(data);
    return result;
}

static unsigned hex_value(char c)
{
    return c <= '9' ? (unsigned)(c - '0') : (unsigned)((c | 32) - 'a' + 10);
}

static bool password_hash(const char *password, char result[AUTH_HASH_MAX + 1])
{
    static const char alphabet[] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    struct crypt_data *data;
    char random[33], salt[21] = "$6$", *hash;
    bool ok = false;
    if (!random_hex(random, 16) || !hex_string(random, 32)) return false;
    /* Six unbiased bits per character, with all sixteen SHA-512-crypt salt chars. */
    for (size_t i = 0; i < 16; i++)
        salt[3 + i] = alphabet[((hex_value(random[i * 2]) << 4) |
                                hex_value(random[i * 2 + 1])) & 63];
    salt[19] = '$';
    salt[20] = '\0';
    wipe(random, sizeof(random));
    data = calloc(1, sizeof(*data));
    if (!data) return false;
    hash = crypt_r(password, salt, data);
    if (hash && !strncmp(hash, salt, strlen(salt)) &&
        strnlen(hash, AUTH_HASH_MAX + 1) <= AUTH_HASH_MAX) {
        strcpy(result, hash);
        ok = true;
    }
    wipe(data, sizeof(*data));
    free(data);
    wipe(salt, sizeof(salt));
    return ok;
}

/* musl's lckpwdf() can be a no-op. Also acquire the conventional fcntl lock
 * ourselves, rather than silently assuming libc serialized passwd writers. */
static int passwd_lock(void)
{
    struct stat st;
    struct flock lock;
    long long deadline = monotime();
    int fd;
    if (deadline <= 0) return -1;
    deadline += 5;
    fd = open("/etc/.pwd.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_uid != 0 ||
        st.st_nlink != 1 || (st.st_mode & 07777) != 0600) goto fail;
    memset(&lock, 0, sizeof(lock));
    lock.l_type = F_WRLCK;
    lock.l_whence = SEEK_SET;
    for (;;) {
        long long now;
        struct timespec delay = { 0, 20000000 };
        if (fcntl(fd, F_SETLK, &lock) == 0) return fd;
        if (errno != EACCES && errno != EAGAIN && errno != EINTR) goto fail;
        now = monotime();
        if (now <= 0 || now >= deadline) goto fail;
        if (nanosleep(&delay, NULL) < 0 && errno != EINTR) goto fail;
    }
fail:
    close(fd);
    return -1;
}

/* expected is checked again under the system-wide passwd lock. committed is
 * set even if a subsequent directory fsync/read fails, so callers revoke tokens. */
static bool shadow_replace(const struct shadow_image *expected, const char *password,
                           char new_tag[160], bool *committed, struct api_error *e)
{
    struct shadow_image current, updated;
    struct stat directory_st, path_st;
    char hash[AUTH_HASH_MAX + 1] = "", old_tag[160], expected_tag[160];
    char random[33], temporary[64] = "", date[32];
    time_t realtime;
    int directory = -1, fd = -1, password_lock = -1;
    bool locked = false, ok = false;
    memset(&current, 0, sizeof(current));
    memset(&updated, 0, sizeof(updated));
    *committed = false;
    if (!password_hash(password, hash)) {
        set_error(e, 500, "password_hash", "The system password service failed.");
        goto done;
    }
    if (lckpwdf() < 0) {
        set_error(e, 503, "password_busy", "The system password file is busy.");
        goto done;
    }
    locked = true;
    password_lock = passwd_lock();
    if (password_lock < 0) {
        set_error(e, 503, "password_busy", "The system password lock is unavailable or busy.");
        goto done;
    }
    if (!shadow_read(&current)) { io_error(e); goto done; }
    shadow_tag(expected, expected_tag);
    shadow_tag(&current, old_tag);
    if (strcmp(expected_tag, old_tag) ||
        current.hash_end - current.hash_start != expected->hash_end - expected->hash_start ||
        memcmp(current.text + current.hash_start, expected->text + expected->hash_start,
               current.hash_end - current.hash_start)) {
        set_error(e, 409, "password_changed", "The password changed; authenticate again.");
        goto done;
    }
    directory = open("/etc", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (directory < 0 || fstat(directory, &directory_st) < 0 ||
        directory_st.st_uid != 0 || (directory_st.st_mode & 0022)) { io_error(e); goto done; }
    realtime = time(NULL);
    if (realtime == (time_t)-1 || realtime < 0) { io_error(e); goto done; }
    snprintf(date, sizeof(date), "%lld", (long long)(realtime / 86400));
    for (unsigned i = 0; i < 8; i++) {
        if (!random_hex(random, 16) || !hex_string(random, 32)) { io_error(e); goto done; }
        snprintf(temporary, sizeof(temporary), ".r3g-shadow-%s", random);
        fd = openat(directory, temporary,
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) break;
        temporary[0] = '\0';
        if (errno != EEXIST) { io_error(e); goto done; }
    }
    if (fd < 0) { io_error(e); goto done; }
    if (fchown(fd, current.st.st_uid, current.st.st_gid) < 0 ||
        fchmod(fd, current.st.st_mode & 0777) < 0 ||
        !write_all(fd, current.text, current.hash_start) ||
        !write_all(fd, hash, strlen(hash)) || !write_all(fd, ":", 1) ||
        !write_all(fd, date, strlen(date)) ||
        !write_all(fd, current.text + current.date_end, current.length - current.date_end) ||
        fsync(fd) < 0) { io_error(e); goto done; }
    if (close(fd) < 0) { fd = -1; io_error(e); goto done; }
    fd = -1;
    if (fstatat(directory, "shadow", &path_st, AT_SYMLINK_NOFOLLOW) < 0 ||
        !S_ISREG(path_st.st_mode) || path_st.st_uid != 0 ||
        path_st.st_dev != current.st.st_dev || path_st.st_ino != current.st.st_ino ||
        path_st.st_size != current.st.st_size || path_st.st_nlink != 1 ||
        path_st.st_mode != current.st.st_mode || path_st.st_gid != current.st.st_gid ||
        path_st.st_mtim.tv_sec != current.st.st_mtim.tv_sec ||
        path_st.st_mtim.tv_nsec != current.st.st_mtim.tv_nsec ||
        path_st.st_ctim.tv_sec != current.st.st_ctim.tv_sec ||
        path_st.st_ctim.tv_nsec != current.st.st_ctim.tv_nsec) { io_error(e); goto done; }
    if (renameat(directory, temporary, directory, "shadow") < 0) { io_error(e); goto done; }
    temporary[0] = '\0';
    *committed = true;
    if (fsync(directory) < 0 || !shadow_read(&updated)) { io_error(e); goto done; }
    if (updated.hash_end - updated.hash_start != strlen(hash) ||
        memcmp(updated.text + updated.hash_start, hash, strlen(hash))) { io_error(e); goto done; }
    shadow_tag(&updated, new_tag);
    ok = true;
done:
    if (fd >= 0) close(fd);
    if (directory >= 0) {
        if (*temporary) unlinkat(directory, temporary, 0);
        close(directory);
    }
    shadow_free(&current);
    shadow_free(&updated);
    wipe(hash, sizeof(hash));
    /* Closing any fd for this inode releases this process's POSIX record lock. */
    if (password_lock >= 0 && close(password_lock) < 0) { io_error(e); ok = false; }
    if (locked && ulckpwdf() < 0) { io_error(e); ok = false; }
    return ok;
}

static bool session_name(const char *name)
{
    char id[65];
    if (strlen(name) != 69 || strcmp(name + 64, ".json")) return false;
    memcpy(id, name, 64);
    id[64] = '\0';
    return hex_string(id, 64);
}

static bool temporary_name(const char *name)
{
    return strlen(name) == 37 && !memcmp(name, ".tmp-", 5) && hex_string(name + 5, 32);
}

static void session_filename(const char *id, char name[AUTH_NAME_SIZE])
{
    snprintf(name, AUTH_NAME_SIZE, "%s.json", id);
}

static int session_read(int directory, const char *name, const char *tag,
                        long long now, struct session *s)
{
    char *text = NULL;
    const char *id, *csrf, *stamp;
    size_t length;
    long long created, touched, version;
    json_object *o;
    int r = private_read(directory, name, AUTH_JSON_MAX, &text, &length);
    memset(s, 0, sizeof(*s));
    if (r != 1) return r == 0 || r == -2 ? 0 : -1;
    o = parse_document(text, length);
    free(text);
    if (!o) return 0;
    id = string_field(o, "id", 64, 64);
    csrf = string_field(o, "csrf", 64, 64);
    stamp = string_field(o, "shadow", 1, 159);
    r = 0;
    if (integer_field(o, "version", &version) && version == 1 &&
        hex_string(id, 64) && hex_string(csrf, 64) &&
        !strncmp(name, id, 64) && stamp && tag && !strcmp(stamp, tag) &&
        integer_field(o, "created", &created) && integer_field(o, "touched", &touched) &&
        created >= 0 && touched >= created && now >= touched &&
        now - created < R3G_SESSION_MAX && now - touched < R3G_SESSION_IDLE) {
        memcpy(s->id, id, 65);
        memcpy(s->csrf, csrf, 65);
        s->created = created;
        s->touched = touched;
        r = 1;
    }
    json_object_put(o);
    return r;
}

static bool session_write(int directory, const struct session *s, const char *tag)
{
    json_object *o = json_object_new_object();
    char name[AUTH_NAME_SIZE];
    const char *text;
    bool ok;
    if (!o) return false;
    add_int(o, "version", 1);
    add_string(o, "id", s->id);
    add_string(o, "csrf", s->csrf);
    add_string(o, "shadow", tag);
    add_int(o, "created", s->created);
    add_int(o, "touched", s->touched);
    text = json_object_to_json_string_ext(o, JSON_C_TO_STRING_PLAIN);
    session_filename(s->id, name);
    ok = text && strlen(text) <= AUTH_JSON_MAX &&
         private_write(directory, name, text, strlen(text));
    json_object_put(o);
    return ok;
}

/* First collect, then unlink: deleting during readdir can skip directory entries.
 * Unknown entries count toward the hard scan bound, too. */
static bool session_names(int directory, char names[AUTH_SCAN_MAX][AUTH_NAME_SIZE], size_t *count)
{
    DIR *d;
    struct dirent *entry;
    size_t scanned = 0;
    int fd = openat(directory, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    bool ok = true;
    *count = 0;
    if (fd < 0) return false;
    d = fdopendir(fd);
    if (!d) { close(fd); return false; }
    errno = 0;
    while ((entry = readdir(d)) != NULL) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        if (++scanned > AUTH_SCAN_MAX) { ok = false; break; }
        if (session_name(entry->d_name) || temporary_name(entry->d_name))
            strcpy(names[(*count)++], entry->d_name);
        errno = 0;
    }
    if (!entry && errno) ok = false;
    if (closedir(d) < 0) ok = false;
    return ok;
}

static bool remove_session(int directory, const char *name)
{
    return unlinkat(directory, name, 0) == 0 || errno == ENOENT;
}

static bool revoke_sessions(int directory)
{
    char names[AUTH_SCAN_MAX][AUTH_NAME_SIZE];
    size_t count;
    bool ok = true;
    if (!session_names(directory, names, &count)) return false;
    for (size_t i = 0; i < count; i++)
        if (!remove_session(directory, names[i])) ok = false;
    return fsync(directory) == 0 && ok;
}

static bool sweep_sessions(int directory, const char *tag, long long now,
                          size_t *live, char oldest[AUTH_NAME_SIZE])
{
    char names[AUTH_SCAN_MAX][AUTH_NAME_SIZE];
    struct {
        char name[AUTH_NAME_SIZE];
        long long touched;
    } keep[AUTH_MAX_SESSIONS];
    size_t count, kept = 0;
    if (!session_names(directory, names, &count)) return false;
    for (size_t i = 0; i < count; i++) {
        struct session s;
        size_t least = 0;
        int r = temporary_name(names[i]) ? 0 : session_read(directory, names[i], tag, now, &s);
        if (r < 0) return false;
        if (!r) {
            if (!remove_session(directory, names[i])) return false;
            continue;
        }
        if (kept == AUTH_MAX_SESSIONS) {
            for (size_t k = 1; k < kept; k++)
                if (keep[k].touched < keep[least].touched) least = k;
            if (s.touched <= keep[least].touched) {
                if (!remove_session(directory, names[i])) return false;
                continue;
            }
            if (!remove_session(directory, keep[least].name)) return false;
        } else least = kept++;
        strcpy(keep[least].name, names[i]);
        keep[least].touched = s.touched;
    }
    *live = kept;
    *oldest = '\0';
    if (kept) {
        size_t least = 0;
        for (size_t i = 1; i < kept; i++)
            if (keep[i].touched < keep[least].touched) least = i;
        strcpy(oldest, keep[least].name);
    }
    return true;
}

static bool session_create(int directory, const char *tag, struct session *s)
{
    struct session fresh;
    struct stat st;
    char name[AUTH_NAME_SIZE], oldest[AUTH_NAME_SIZE];
    size_t live;
    long long now = monotime();
    bool available = false;
    memset(&fresh, 0, sizeof(fresh));
    if (now <= 0 || !sweep_sessions(directory, tag, now, &live, oldest)) return false;
    for (unsigned i = 0; i < 8; i++) {
        if (!random_hex(fresh.id, 32) || !hex_string(fresh.id, 64)) return false;
        session_filename(fresh.id, name);
        if (fstatat(directory, name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
            if (errno != ENOENT) return false;
            available = true;
            break;
        }
    }
    if (!available || !random_hex(fresh.csrf, 32) || !hex_string(fresh.csrf, 64)) return false;
    fresh.created = fresh.touched = now;
    if (live >= AUTH_MAX_SESSIONS && !remove_session(directory, oldest)) return false;
    if (!session_write(directory, &fresh, tag)) return false;
    *s = fresh;
    return true;
}

static bool cookie_id(char id[65])
{
    const char *cookie = getenv("HTTP_COOKIE"), *p;
    bool found = false;
    if (!cookie || strnlen(cookie, 8193) > 8192) return false;
    p = cookie;
    while (*p) {
        const char *end = strchr(p, ';'), *equals, *name_end, *value, *value_end;
        if (!end) end = p + strlen(p);
        while (p < end && (*p == ' ' || *p == '\t')) p++;
        equals = p;
        while (equals < end && *equals != '=') equals++;
        if (equals == end) equals = NULL;
        name_end = equals ? equals : end;
        while (name_end > p && (name_end[-1] == ' ' || name_end[-1] == '\t')) name_end--;
        if ((size_t)(name_end - p) == sizeof(AUTH_COOKIE) - 1 &&
            !memcmp(p, AUTH_COOKIE, sizeof(AUTH_COOKIE) - 1)) {
            if (found || !equals) return false;
            value = equals + 1;
            value_end = end;
            while (value_end > value && (value_end[-1] == ' ' || value_end[-1] == '\t')) value_end--;
            if (value_end - value != 64) return false;
            memcpy(id, value, 64);
            id[64] = '\0';
            if (!hex_string(id, 64)) return false;
            found = true;
        }
        p = *end ? end + 1 : end;
    }
    return found;
}

int auth_load(struct session *s, struct api_error *e)
{
    struct auth_store store;
    struct shadow_image image;
    char id[65], name[AUTH_NAME_SIZE], tag[160], oldest[AUTH_NAME_SIZE];
    size_t live;
    long long now;
    int lock, result = -1;
    memset(s, 0, sizeof(*s));
    memset(&image, 0, sizeof(image));
    if (!cookie_id(id)) return 0;
    lock = global_lock();
    if (lock < 0) { io_error(e); return -1; }
    if (!store_open(&store)) { global_unlock(lock); io_error(e); return -1; }
    now = monotime();
    if (now <= 0 || !shadow_read(&image)) goto done;
    shadow_tag(&image, tag);
    if (!shadow_unlocked(&image)) {
        if (!revoke_sessions(store.sessions)) goto done;
        result = 0;
        goto done;
    }
    if (!sweep_sessions(store.sessions, tag, now, &live, oldest)) goto done;
    session_filename(id, name);
    result = session_read(store.sessions, name, tag, now, s);
    if (result == 1) {
        s->touched = now;
        if (!session_write(store.sessions, s, tag)) result = -1;
    }
done:
    shadow_free(&image);
    store_close(&store);
    global_unlock(lock);
    if (result != 1) memset(s, 0, sizeof(*s));
    if (result < 0) io_error(e);
    return result;
}

json_object *auth_describe(const struct session *s, bool authenticated)
{
    json_object *o = json_object_new_object();
    if (!o) return NULL;
    authenticated = authenticated && s && hex_string(s->id, 64) && hex_string(s->csrf, 64);
    add_bool(o, "authenticated", authenticated);
    add_bool(o, "needs_password", auth_needs_password());
    add_string(o, "csrf", authenticated ? s->csrf : "");
    add_int(o, "timeout", R3G_SESSION_IDLE);
    return o;
}

static bool remote_ip(char ip[INET_ADDRSTRLEN])
{
    struct in_addr address;
    const char *remote = getenv("REMOTE_ADDR");
    return remote && inet_pton(AF_INET, remote, &address) == 1 &&
           inet_ntop(AF_INET, &address, ip, INET_ADDRSTRLEN) != NULL;
}

static bool rate_load(int directory, struct rate_state *rate, long long now)
{
    char *text = NULL;
    size_t length;
    json_object *o, *entries;
    long long version, start, failures;
    int r;
    memset(rate, 0, sizeof(*rate));
    rate->start = now;
    r = private_read(directory, AUTH_RATE_FILE, AUTH_RATE_JSON_MAX, &text, &length);
    if (!r) return true;
    if (r < 0) return false; /* Corrupt/unreadable state must not reset the limiter. */
    o = parse_document(text, length);
    free(text);
    if (!o) return false;
    entries = jget(o, "entries");
    if (!integer_field(o, "version", &version) || version != 1 ||
        !integer_field(o, "global_start", &start) || start < 0 ||
        !integer_field(o, "global_failures", &failures) || failures < 0 ||
        failures > AUTH_RATE_GLOBAL_MAX || !entries ||
        !json_object_is_type(entries, json_type_array) ||
        json_object_array_length(entries) > AUTH_RATE_SLOTS) goto invalid;
    rate->start = start;
    rate->failures = (unsigned)failures;
    rate->count = json_object_array_length(entries);
    for (size_t i = 0; i < rate->count; i++) {
        json_object *entry = json_object_array_get_idx(entries, i);
        const char *ip = string_field(entry, "ip", 1, INET_ADDRSTRLEN - 1);
        struct in_addr address;
        char canonical[INET_ADDRSTRLEN];
        if (!ip || inet_pton(AF_INET, ip, &address) != 1 ||
            !inet_ntop(AF_INET, &address, canonical, sizeof(canonical)) || strcmp(ip, canonical) ||
            !integer_field(entry, "start", &start) || start < 0 ||
            !integer_field(entry, "failures", &failures) || failures < 0 ||
            failures > AUTH_RATE_IP_MAX) goto invalid;
        for (size_t k = 0; k < i; k++) if (!strcmp(rate->entry[k].ip, ip)) goto invalid;
        strcpy(rate->entry[i].ip, ip);
        rate->entry[i].start = start;
        rate->entry[i].failures = (unsigned)failures;
    }
    json_object_put(o);
    return true;
invalid:
    json_object_put(o);
    return false;
}

static bool rate_save(int directory, const struct rate_state *rate)
{
    json_object *o = json_object_new_object(), *entries = json_object_new_array();
    const char *text;
    bool ok = false;
    if (!o || !entries) goto done;
    add_int(o, "version", 1);
    add_int(o, "global_start", rate->start);
    add_int(o, "global_failures", rate->failures);
    for (size_t i = 0; i < rate->count; i++) {
        json_object *entry = json_object_new_object();
        if (!entry) goto done;
        add_string(entry, "ip", rate->entry[i].ip);
        add_int(entry, "start", rate->entry[i].start);
        add_int(entry, "failures", rate->entry[i].failures);
        if (json_object_array_add(entries, entry) < 0) { json_object_put(entry); goto done; }
    }
    if (json_object_object_add(o, "entries", entries) < 0) goto done;
    entries = NULL;
    text = json_object_to_json_string_ext(o, JSON_C_TO_STRING_PLAIN);
    ok = text && strlen(text) <= AUTH_RATE_JSON_MAX &&
         private_write(directory, AUTH_RATE_FILE, text, strlen(text));
done:
    if (entries) json_object_put(entries);
    if (o) json_object_put(o);
    return ok;
}

/* 1 = permitted, 0 = limited, -1 = invalid environment/storage. */
static int rate_prepare(int directory, struct rate_state *rate, long long now,
                         char ip[INET_ADDRSTRLEN])
{
    if (now <= 0 || !remote_ip(ip) || !rate_load(directory, rate, now)) return -1;
    if (now < rate->start) return 0;
    for (size_t i = 0; i < rate->count; i++) if (now < rate->entry[i].start) return 0;
    if (now - rate->start >= AUTH_RATE_WINDOW) {
        rate->start = now;
        rate->failures = 0;
    }
    for (size_t i = 0; i < rate->count;) {
        if (now - rate->entry[i].start >= AUTH_RATE_WINDOW) {
            rate->entry[i] = rate->entry[--rate->count];
        } else i++;
    }
    if (rate->failures >= AUTH_RATE_GLOBAL_MAX) return 0;
    for (size_t i = 0; i < rate->count; i++)
        if (!strcmp(ip, rate->entry[i].ip) && rate->entry[i].failures >= AUTH_RATE_IP_MAX) return 0;
    return 1;
}

static bool rate_result(int directory, struct rate_state *rate, const char *ip,
                        long long now, bool success)
{
    size_t slot = rate->count;
    for (size_t i = 0; i < rate->count; i++)
        if (!strcmp(ip, rate->entry[i].ip)) { slot = i; break; }
    if (success) {
        if (slot < rate->count) rate->entry[slot] = rate->entry[--rate->count];
    } else {
        if (rate->failures < AUTH_RATE_GLOBAL_MAX) rate->failures++;
        if (slot == rate->count) {
            if (rate->count < AUTH_RATE_SLOTS) rate->count++;
            else {
                slot = 0;
                for (size_t i = 1; i < rate->count; i++)
                    if (rate->entry[i].start < rate->entry[slot].start) slot = i;
            }
            strcpy(rate->entry[slot].ip, ip);
            rate->entry[slot].start = now;
            rate->entry[slot].failures = 0;
        }
        if (rate->entry[slot].failures < AUTH_RATE_IP_MAX) rate->entry[slot].failures++;
    }
    return rate_save(directory, rate);
}

static bool allow_attempt(int directory, struct rate_state *rate, long long now,
                          char ip[INET_ADDRSTRLEN], struct api_error *e)
{
    int r = rate_prepare(directory, rate, now, ip);
    if (r < 0) io_error(e);
    else if (!r) set_error(e, 429, "rate_limited", "Too many authentication failures; try again later.");
    return r == 1;
}

static const char *new_password(json_object *body, struct api_error *e)
{
    const char *password = string_field(body, "password", 12, 128);
    const char *confirm = string_field(body, "confirm", 12, 128);
    if (!password || !confirm || !v_password(password) || !v_password(confirm) ||
        !secure_equal(password, confirm)) {
        set_error(e, 400, "invalid_password",
                  "Matching passwords of 12-128 bytes, without colons or control characters, are required.");
        return NULL;
    }
    return password;
}

json_object *auth_login(json_object *body, struct session *s, struct api_error *e)
{
    const char *password = string_field(body, "password", 1, 128);
    struct auth_store store;
    struct shadow_image image;
    struct rate_state rate;
    char ip[INET_ADDRSTRLEN], hash[AUTH_HASH_MAX + 1] = "", tag[160];
    long long now;
    json_object *result = NULL;
    int lock, verified;
    memset(&image, 0, sizeof(image));
    if (!password) {
        set_error(e, 400, "invalid_password", "A password string of at most 128 bytes is required.");
        return NULL;
    }
    lock = global_lock();
    if (lock < 0) { io_error(e); return NULL; }
    if (!store_open(&store)) { global_unlock(lock); io_error(e); return NULL; }
    now = monotime();
    if (!allow_attempt(store.runtime, &rate, now, ip, e)) goto done;
    if (!shadow_read(&image)) { io_error(e); goto done; }
    shadow_hash(&image, hash);
    verified = password_verify(password, hash);
    if (verified < 0) {
        set_error(e, 500, "password_verify", "The system password service failed.");
        goto done;
    }
    if (!rate_result(store.runtime, &rate, ip, now, verified == 1)) { io_error(e); goto done; }
    if (!verified) {
        set_error(e, 401, "invalid_credentials", "The administrator password is incorrect or locked.");
        goto done;
    }
    shadow_tag(&image, tag);
    if (!session_create(store.sessions, tag, s)) { io_error(e); goto done; }
    result = auth_describe(s, true);
    if (!result) io_error(e);
done:
    wipe(hash, sizeof(hash));
    shadow_free(&image);
    store_close(&store);
    global_unlock(lock);
    return result;
}

json_object *auth_setup(json_object *body, struct session *s, struct api_error *e)
{
    const char *password = new_password(body, e);
    struct auth_store store;
    struct shadow_image image;
    struct rate_state rate;
    char ip[INET_ADDRSTRLEN], tag[160];
    long long now;
    bool committed = false;
    json_object *result = NULL;
    int lock;
    memset(&image, 0, sizeof(image));
    if (!password) return NULL;
    lock = global_lock();
    if (lock < 0) { io_error(e); return NULL; }
    if (maintenance_is_pending()) {
        global_unlock(lock);
        set_error(e, 409, "maintenance_pending", "Inspect the queued maintenance job before setting the password.");
        return NULL;
    }
    if (apply_is_pending()) {
        global_unlock(lock);
        set_error(e, 409, "apply_pending", "Confirm or revert pending configuration before setting the password.");
        return NULL;
    }
    if (!store_open(&store)) { global_unlock(lock); io_error(e); return NULL; }
    now = monotime();
    if (!allow_attempt(store.runtime, &rate, now, ip, e)) goto done;
    if (!shadow_read(&image)) { io_error(e); goto done; }
    if (image.hash_start != image.hash_end) {
        set_error(e, 409, "password_already_set", "Initial setup is available only for an empty root password.");
        goto done;
    }
    /* Validate bounded cleanup and persistent rate storage before changing shadow. */
    if (!revoke_sessions(store.sessions) ||
        !rate_result(store.runtime, &rate, ip, now, true)) { io_error(e); goto done; }
    if (!shadow_replace(&image, password, tag, &committed, e)) goto done;
    if (!revoke_sessions(store.sessions) || !session_create(store.sessions, tag, s)) {
        io_error(e);
        goto done;
    }
    result = auth_describe(s, true);
    if (!result) io_error(e);
done:
    if (committed && !result) {
        if (!revoke_sessions(store.sessions)) syslog(LOG_ERR, "r3g-ui: session cleanup failed after password setup");
        memset(s, 0, sizeof(*s));
        set_error(e, 500, "password_updated_session_failed",
                  "The root password was updated, but authentication could not finish. Log in with the new password.");
    }
    shadow_free(&image);
    store_close(&store);
    global_unlock(lock);
    return result;
}

json_object *auth_change_password(json_object *body, struct session *s, struct api_error *e)
{
    const char *current = string_field(body, "current", 1, 128);
    const char *password = new_password(body, e);
    struct auth_store store;
    struct shadow_image image;
    struct rate_state rate;
    struct session active;
    char ip[INET_ADDRSTRLEN], hash[AUTH_HASH_MAX + 1] = "", tag[160], name[AUTH_NAME_SIZE];
    long long now;
    bool committed = false;
    json_object *result = NULL;
    int lock, verified, r;
    memset(&image, 0, sizeof(image));
    if (!password) return NULL;
    if (!current) {
        set_error(e, 400, "invalid_password", "The current password must be a nonempty string of at most 128 bytes.");
        return NULL;
    }
    if (!s || !hex_string(s->id, 64) || !hex_string(s->csrf, 64)) {
        set_error(e, 401, "authentication_required", "Authenticate again before changing the password.");
        return NULL;
    }
    lock = global_lock();
    if (lock < 0) { io_error(e); return NULL; }
    if (maintenance_is_pending()) {
        global_unlock(lock);
        set_error(e, 409, "maintenance_pending", "Inspect the queued maintenance job before changing the password.");
        return NULL;
    }
    if (apply_is_pending()) {
        global_unlock(lock);
        set_error(e, 409, "apply_pending", "Confirm or revert pending configuration before changing the password.");
        return NULL;
    }
    if (!store_open(&store)) { global_unlock(lock); io_error(e); return NULL; }
    now = monotime();
    if (now <= 0 || !shadow_read(&image)) { io_error(e); goto done; }
    shadow_tag(&image, tag);
    session_filename(s->id, name);
    r = session_read(store.sessions, name, tag, now, &active);
    if (r < 0) { io_error(e); goto done; }
    if (!r || !shadow_unlocked(&image) || !secure_equal(active.csrf, s->csrf)) {
        set_error(e, 401, "authentication_required", "The session expired; authenticate again.");
        goto done;
    }
    if (!allow_attempt(store.runtime, &rate, now, ip, e)) goto done;
    shadow_hash(&image, hash);
    verified = password_verify(current, hash);
    if (verified < 0) {
        set_error(e, 500, "password_verify", "The system password service failed.");
        goto done;
    }
    if (!rate_result(store.runtime, &rate, ip, now, verified == 1)) { io_error(e); goto done; }
    if (!verified) {
        set_error(e, 401, "invalid_credentials", "The current administrator password is incorrect.");
        goto done;
    }
    /* A full scan must succeed before committing the password replacement. */
    {
        char names[AUTH_SCAN_MAX][AUTH_NAME_SIZE];
        size_t count;
        if (!session_names(store.sessions, names, &count)) { io_error(e); goto done; }
    }
    if (!shadow_replace(&image, password, tag, &committed, e)) goto done;
    if (!revoke_sessions(store.sessions) || !session_create(store.sessions, tag, s)) {
        io_error(e);
        goto done;
    }
    result = auth_describe(s, true);
    if (!result) io_error(e);
done:
    if (committed && !result) {
        if (!revoke_sessions(store.sessions)) syslog(LOG_ERR, "r3g-ui: session cleanup failed after password change");
        memset(s, 0, sizeof(*s));
        set_error(e, 500, "password_updated_session_failed",
                  "The root password was updated, but authentication could not finish. Log in with the new password.");
    }
    wipe(hash, sizeof(hash));
    shadow_free(&image);
    store_close(&store);
    global_unlock(lock);
    return result;
}

bool auth_logout(const struct session *s)
{
    struct auth_store store;
    char name[AUTH_NAME_SIZE];
    int lock;
    bool ok = false;
    if (!s || !hex_string(s->id, 64)) return false;
    lock = global_lock();
    if (lock < 0) { syslog(LOG_ERR, "r3g-ui: cannot lock session logout"); return false; }
    if (!store_open(&store)) syslog(LOG_ERR, "r3g-ui: cannot open session logout storage");
    else {
        session_filename(s->id, name);
        ok = remove_session(store.sessions, name) && fsync(store.sessions) == 0;
        if (!ok)
            syslog(LOG_ERR, "r3g-ui: cannot remove logout session");
        store_close(&store);
    }
    global_unlock(lock);
    return ok;
}

void auth_cookie(const struct session *s, bool clear)
{
    if (clear)
        printf("Set-Cookie: " AUTH_COOKIE "=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0\r\n");
    else if (s && hex_string(s->id, 64))
        printf("Set-Cookie: " AUTH_COOKIE "=%s; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=%d\r\n",
               s->id, R3G_SESSION_MAX);
}

static bool copy_string(char *out, size_t size, const char *s)
{
    if (!s || strlen(s) >= size) return false;
    strcpy(out, s);
    return true;
}

static bool interface_name(const char *s)
{
    size_t n;
    if (!s || !(n = strlen(s)) || n >= IFNAMSIZ) return false;
    for (size_t i = 0; i < n; i++)
        if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') ||
              (s[i] >= '0' && s[i] <= '9') || strchr("_-.:@", s[i]))) return false;
    return true;
}

static bool lan_policy_load(struct lan_policy *policy)
{
    struct uci_context *ctx = uci_alloc_context();
    struct uci_package *network = NULL, *system = NULL;
    struct uci_section *lan, *system_section = NULL;
    struct uci_element *element;
    const char *device, *legacy, *type, *ip, *mask, *hostname;
    bool ok = false;
    memset(policy, 0, sizeof(*policy));
    if (!ctx) return false;
    /* Source policy must use persisted files, not another tool's uncommitted
     * /tmp/.uci deltas or /var/run/uci overrides. Match the configuration reader. */
    if (uci_load(ctx, "/etc/config/network", &network) != UCI_OK ||
        uci_load(ctx, "/etc/config/system", &system) != UCI_OK) goto done;
    lan = uci_lookup_section(ctx, network, "lan");
    if (!lan || strcmp(lan->type, "interface")) goto done;
    uci_foreach_element(&system->sections, element) {
        struct uci_section *section = uci_to_section(element);
        if (!strcmp(section->type, "system")) { system_section = section; break; }
    }
    if (!system_section) goto done;
    ip = uci_lookup_option_string(ctx, lan, "ipaddr");
    mask = uci_lookup_option_string(ctx, lan, "netmask");
    hostname = uci_lookup_option_string(ctx, system_section, "hostname");
    if (!v_lan_pair(ip, mask) || !v_hostname(hostname) ||
        !copy_string(policy->ip, sizeof(policy->ip), ip) ||
        !copy_string(policy->mask, sizeof(policy->mask), mask) ||
        !copy_string(policy->hostname, sizeof(policy->hostname), hostname) ||
        inet_pton(AF_INET, ip, &policy->address) != 1 ||
        inet_pton(AF_INET, mask, &policy->netmask) != 1) goto done;
    device = uci_lookup_option_string(ctx, lan, "device");
    legacy = uci_lookup_option_string(ctx, lan, "ifname");
    type = uci_lookup_option_string(ctx, lan, "type");
    if (device && *device) {
        if (!interface_name(device)) goto done;
        strcpy(policy->device, device);
    } else if (type && !strcmp(type, "bridge")) strcpy(policy->device, "br-lan");
    else if (legacy && *legacy) {
        if (!interface_name(legacy)) goto done;
        strcpy(policy->device, legacy);
    } else strcpy(policy->device, "br-lan");
    ok = true;
done:
    uci_free_context(ctx);
    return ok;
}

/* SERVER_ADDR is trusted CGI metadata, but a WAN/listening address must never
 * expand the whitelist. A rollback address must actually be on the LAN device;
 * its live netmask also allows a client on the old subnet to confirm/revert. */
static bool rollback_address(struct lan_policy *policy)
{
    struct ifaddrs *addresses = NULL, *it;
    struct in_addr server;
    const char *value = getenv("SERVER_ADDR");
    bool ok = true;
    if (!value || inet_pton(AF_INET, value, &server) != 1 ||
        server.s_addr == policy->address.s_addr) return true;
    /* A leftover LAN alias is not a permanent extra management origin/subnet. */
    if (!apply_is_pending()) return true;
    if (getifaddrs(&addresses) < 0) return false;
    for (it = addresses; it; it = it->ifa_next) {
        struct sockaddr_in *ip, *mask;
        char ip_text[INET_ADDRSTRLEN], mask_text[INET_ADDRSTRLEN];
        if (!it->ifa_addr || !it->ifa_netmask || it->ifa_addr->sa_family != AF_INET ||
            it->ifa_netmask->sa_family != AF_INET || strcmp(it->ifa_name, policy->device)) continue;
        ip = (struct sockaddr_in *)it->ifa_addr;
        mask = (struct sockaddr_in *)it->ifa_netmask;
        if (ip->sin_addr.s_addr != server.s_addr) continue;
        if (!inet_ntop(AF_INET, &ip->sin_addr, ip_text, sizeof(ip_text)) ||
            !inet_ntop(AF_INET, &mask->sin_addr, mask_text, sizeof(mask_text))) { ok = false; break; }
        if (v_lan_pair(ip_text, mask_text)) {
            policy->old_address = ip->sin_addr;
            policy->old_netmask = mask->sin_addr;
            policy->have_old = true;
        }
        break;
    }
    freeifaddrs(addresses);
    return ok;
}

static bool in_subnet(struct in_addr remote, struct in_addr local, struct in_addr mask)
{
    uint32_t address = ntohl(remote.s_addr), bits = ntohl(mask.s_addr), host = address & ~bits;
    if ((address >> 24) == 0 || (address >> 24) == 127 || (address >> 24) >= 224) return false;
    return (remote.s_addr & mask.s_addr) == (local.s_addr & mask.s_addr) &&
           host != 0 && host != ~bits;
}

bool auth_request_allowed(struct api_error *e)
{
    const char *https = getenv("HTTPS"), *host = getenv("HTTP_HOST");
    const char *origin = getenv("HTTP_ORIGIN"), *fetch = getenv("HTTP_SEC_FETCH_SITE");
    const char *remote = getenv("REMOTE_ADDR"), *colon;
    struct lan_policy policy;
    struct in_addr client;
    char hostname[256], lan_name[68], expected_origin[272], old_ip[INET_ADDRSTRLEN];
    size_t length, name_length;
    bool allowed;
    if (!https || (strcmp(https, "on") && strcmp(https, "1"))) {
        set_error(e, 403, "https_required", "Management requests require HTTPS.");
        return false;
    }
    if (!host || !(length = strnlen(host, 260)) || length >= 260) goto forbidden;
    colon = strchr(host, ':');
    if (colon && strcmp(colon, ":443")) goto forbidden;
    name_length = colon ? (size_t)(colon - host) : length;
    if (!name_length || name_length >= sizeof(hostname)) goto forbidden;
    memcpy(hostname, host, name_length);
    hostname[name_length] = '\0';
    for (size_t i = 0; i < name_length; i++)
        if (!((hostname[i] >= 'a' && hostname[i] <= 'z') ||
              (hostname[i] >= 'A' && hostname[i] <= 'Z') ||
              (hostname[i] >= '0' && hostname[i] <= '9') ||
              hostname[i] == '-' || hostname[i] == '.')) goto forbidden;
    if (fetch && strcmp(fetch, "same-origin") && strcmp(fetch, "same-site") &&
        strcmp(fetch, "none")) goto forbidden;
    if (origin) {
        /* Browsers serialize a default HTTPS port without :443; DNS names are
         * case-insensitive. Neither spelling may allow a different authority. */
        snprintf(expected_origin, sizeof(expected_origin), "https://%s", hostname);
        if (strcasecmp(origin, expected_origin)) {
            snprintf(expected_origin, sizeof(expected_origin), "https://%s:443", hostname);
            if (strcasecmp(origin, expected_origin)) goto forbidden;
        }
    }
    if (!lan_policy_load(&policy) || !rollback_address(&policy)) {
        set_error(e, 503, "lan_policy", "The LAN management policy is unavailable.");
        return false;
    }
    snprintf(lan_name, sizeof(lan_name), "%s.lan", policy.hostname);
    allowed = !strcmp(hostname, policy.ip) || !strcasecmp(hostname, policy.hostname) ||
              !strcasecmp(hostname, lan_name);
    if (!allowed && policy.have_old &&
        inet_ntop(AF_INET, &policy.old_address, old_ip, sizeof(old_ip)))
        allowed = !strcmp(hostname, old_ip);
    if (!allowed || !remote || inet_pton(AF_INET, remote, &client) != 1 ||
        (!in_subnet(client, policy.address, policy.netmask) &&
         !(policy.have_old && in_subnet(client, policy.old_address, policy.old_netmask)))) goto forbidden;
    return true;
forbidden:
    set_error(e, 403, "request_forbidden", "The management host, origin or LAN source is not allowed.");
    return false;
}
