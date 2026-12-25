/* SPDX-License-Identifier: GPL-2.0-only */
#include "r3g.h"
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

long long monotime(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return 0;
    return (long long)t.tv_sec;
}

bool random_hex(char *out, size_t bytes)
{
    static const char digits[] = "0123456789abcdef";
    unsigned char buf[64];
    size_t pos = 0;
    int fd;
    if (!out || !bytes || bytes > sizeof(buf)) return false;
    fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    while (pos < bytes) {
        ssize_t n = read(fd, buf + pos, bytes - pos);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { close(fd); return false; }
        pos += (size_t)n;
    }
    close(fd);
    for (size_t i = 0; i < bytes; i++) {
        out[i * 2] = digits[buf[i] >> 4];
        out[i * 2 + 1] = digits[buf[i] & 15];
    }
    out[bytes * 2] = 0;
    memset(buf, 0, sizeof(buf));
    return true;
}

bool ensure_private_dir(const char *path)
{
    struct stat st;
    if (mkdir(path, 0700) && errno != EEXIST) return false;
    return lstat(path, &st) == 0 && S_ISDIR(st.st_mode) &&
           st.st_uid == geteuid() && (st.st_mode & 07777) == 0700;
}

bool read_text(const char *path, char *out, size_t size)
{
    struct stat st;
    int fd;
    size_t used = 0;
    bool ok = false;
    if (!out || size < 2) return false;
    out[0] = 0;
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    /* procfs/sysfs report synthetic sizes, so bound the actual read instead. */
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) goto done;
    while (used < size - 1) {
        ssize_t n = read(fd, out + used, size - 1 - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) goto done;
        if (n == 0) { ok = true; goto done; }
        used += (size_t)n;
    }
    char extra;
    ssize_t n;
    do { n = read(fd, &extra, 1); } while (n < 0 && errno == EINTR);
    ok = n == 0;
done:
    if (close(fd) < 0) ok = false;
    if (!ok || memchr(out, '\0', used)) { out[0] = 0; return false; }
    out[used] = 0;
    return true;
}

static bool atomic_directory_safe(int fd)
{
    struct stat st;
    unsigned permissions;
    if (fstat(fd, &st) < 0 || !S_ISDIR(st.st_mode)) return false;
    /*
     * Root-owned ancestors are expected even in a non-root native harness.
     * A root-owned sticky directory such as /tmp is the one intentional
     * exception to the no-group/other-write rule.
     */
    if (st.st_uid != 0 && st.st_uid != geteuid()) return false;
    permissions = (unsigned)st.st_mode & 07777;
    if ((permissions & 0022) &&
        !(st.st_uid == 0 && (permissions & 01000))) return false;
    return true;
}

static bool atomic_component(const char *name)
{
    return name && *name && strcmp(name, ".") && strcmp(name, "..") &&
           !strchr(name, '/');
}

/*
 * Resolve only the parent, one component at a time.  Every component is
 * opened with O_NOFOLLOW and checked while its fd is live; the returned fd
 * remains the anchor for all subsequent mutations.
 */
static int atomic_open_parent(const char *path, char *leaf, size_t leaf_size)
{
    char parent[512], *slash, *component, *next;
    size_t length, parent_length, leaf_length;
    int directory = -1, child;

    if (!path || !leaf || leaf_size < 2 || path[0] != '/') return -1;
    length = strlen(path);
    if (length < 2 || length >= sizeof(parent) || path[1] == '/') return -1;
    slash = strrchr(path, '/');
    if (!slash || !slash[1]) return -1;
    leaf_length = strlen(slash + 1);
    if (leaf_length + 1 > leaf_size || !atomic_component(slash + 1)) return -1;
    memcpy(leaf, slash + 1, leaf_length + 1);

    parent_length = (size_t)(slash - path);
    if (!parent_length) {
        strcpy(parent, "/");
    } else {
        if (parent_length >= sizeof(parent)) return -1;
        memcpy(parent, path, parent_length);
        parent[parent_length] = '\0';
    }

    directory = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (directory < 0 || !atomic_directory_safe(directory)) goto fail;
    component = parent + 1;
    while (*component) {
        next = strchr(component, '/');
        if (next && !next[1]) goto fail;
        if (next) *next = '\0';
        if (!atomic_component(component)) goto fail;
        child = openat(directory, component,
                       O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (child < 0) goto fail;
        if (!atomic_directory_safe(child)) {
            close(child);
            goto fail;
        }
        if (close(directory) < 0) {
            close(child);
            directory = -1;
            goto fail;
        }
        directory = child;
        if (!next) break;
        *next = '/';
        component = next + 1;
    }
    return directory;
fail:
    if (directory >= 0) close(directory);
    return -1;
}

static bool atomic_destination(int directory, const char *leaf, bool *present,
                               struct stat *st)
{
    if (fstatat(directory, leaf, st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(st->st_mode) || st->st_nlink != 1 ||
            (st->st_uid != 0 && st->st_uid != geteuid())) return false;
        *present = true;
        return true;
    }
    if (errno != ENOENT) return false;
    memset(st, 0, sizeof(*st));
    *present = false;
    return true;
}

bool write_atomic(const char *path, const char *data, size_t size, unsigned mode)
{
    char temp[576] = "", suffix[17], leaf[512];
    struct stat destination, current, temporary_stat;
    bool had_destination = false, has_current = false;
    int directory = -1, fd = -1, written;
    bool temporary_created = false;
    size_t pos = 0;
    bool ok = false;

    if (!path || (size && !data) || strlen(path) >= 500 ||
        !random_hex(suffix, 8)) return false;
    directory = atomic_open_parent(path, leaf, sizeof(leaf));
    if (directory < 0 || !atomic_directory_safe(directory) ||
        !atomic_destination(directory, leaf, &had_destination, &destination))
        goto done;
    written = snprintf(temp, sizeof(temp), "%s.%s.tmp", leaf, suffix);
    if (written < 0 || (size_t)written >= sizeof(temp)) goto done;
    fd = openat(directory, temp,
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) goto done;
    temporary_created = true;
    if (fstat(fd, &temporary_stat) < 0 || !S_ISREG(temporary_stat.st_mode) ||
        temporary_stat.st_nlink != 1 ||
        (temporary_stat.st_uid != 0 && temporary_stat.st_uid != geteuid()))
        goto done;
    while (pos < size) {
        ssize_t n = write(fd, data + pos, size - pos);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) goto done;
        pos += (size_t)n;
    }
    if (fchmod(fd, mode) || fsync(fd)) goto done;
    if (close(fd) < 0) {
        fd = -1;
        goto done;
    }
    fd = -1;
    /*
     * Revalidate the anchored directory and destination after all data has
     * reached the temporary inode.  A changed destination is never silently
     * replaced, and no path is re-resolved during the commit.
     */
    if (!atomic_directory_safe(directory) ||
        !atomic_destination(directory, leaf, &has_current, &current) ||
        has_current != had_destination ||
        (had_destination &&
         (current.st_dev != destination.st_dev ||
          current.st_ino != destination.st_ino)))
        goto done;
    if (renameat(directory, temp, directory, leaf) < 0) goto done;
    temp[0] = '\0';
    temporary_created = false;
    if (fsync(directory) < 0) goto done;
    ok = true;
done:
    if (fd >= 0) {
        if (close(fd) < 0) ok = false;
        fd = -1;
    }
    if (directory >= 0 && temporary_created && unlinkat(directory, temp, 0) < 0)
        ok = false;
    if (directory >= 0 && close(directory) < 0) ok = false;
    return ok;
}

bool copy_private(const char *source, const char *dest)
{
    struct stat st, after;
    int fd = open(source, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    bool complete = false;
    if (fd < 0) return false;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0 || st.st_size > 262144) {
        close(fd); return false;
    }
    size_t size = (size_t)st.st_size, pos = 0;
    char *data = malloc(size + 1);
    if (!data) { close(fd); return false; }
    while (pos < size) {
        ssize_t n = read(fd, data + pos, size - pos);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        pos += (size_t)n;
    }
    if (pos == size) {
        char extra;
        ssize_t n;
        do { n = read(fd, &extra, 1); } while (n < 0 && errno == EINTR);
        complete = n == 0 && fstat(fd, &after) == 0 &&
                   st.st_size == after.st_size &&
                   st.st_mtim.tv_sec == after.st_mtim.tv_sec &&
                   st.st_mtim.tv_nsec == after.st_mtim.tv_nsec &&
                   st.st_ctim.tv_sec == after.st_ctim.tv_sec &&
                   st.st_ctim.tv_nsec == after.st_ctim.tv_nsec;
    }
    if (close(fd) < 0) complete = false;
    bool ok = complete && write_atomic(dest, data, size, 0600);
    memset(data, 0, size);
    free(data);
    return ok;
}

int global_lock(void)
{
    int fd = open(R3G_LOCK, O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    struct stat st;
    long long now, deadline;
    if (fd < 0) return -1;
    now = monotime();
    if (now <= 0 || fstat(fd, &st) || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || st.st_nlink != 1 || (st.st_mode & 07777) != 0600) {
        close(fd); return -1;
    }
    deadline = now + 5;
    while (flock(fd, LOCK_EX | LOCK_NB)) {
        int error = errno;
        now = monotime();
        if ((error != EAGAIN && error != EINTR) || now <= 0 || now >= deadline) {
            close(fd); return -1;
        }
        struct timespec delay = {0, 20000000};
        nanosleep(&delay, NULL);
    }
    return fd;
}

void global_unlock(int fd)
{
    if (fd >= 0) { flock(fd, LOCK_UN); close(fd); }
}

int run_command(const char *const argv[], char *out, size_t capacity, unsigned timeout_seconds)
{
    int pipes[2], status = 0;
    size_t used = 0;
    bool exited = false, eof = false, failed = false, truncated = false;
    long long now, deadline;
    if (out && capacity) out[0] = 0;
    now = monotime();
    if (!argv || !argv[0] || argv[0][0] != '/' || !timeout_seconds || now <= 0 ||
        (out && !capacity) || (!out && capacity) || pipe2(pipes, O_CLOEXEC)) return -1;
    deadline = now + timeout_seconds;
    pid_t pid = fork();
    if (pid < 0) { close(pipes[0]); close(pipes[1]); return -1; }
    if (pid == 0) {
        const char *env[] = { "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "HOME=/", NULL };
        int nullfd = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (setpgid(0, 0) < 0 || nullfd < 0 || dup2(nullfd, STDIN_FILENO) < 0 ||
            dup2(pipes[1], STDOUT_FILENO) < 0 || dup2(nullfd, STDERR_FILENO) < 0) _exit(126);
        if (pipes[0] > 2) close(pipes[0]);
        if (pipes[1] > 2) close(pipes[1]);
        if (nullfd > 2) close(nullfd);
        execve(argv[0], (char *const *)argv, (char *const *)env);
        _exit(127);
    }
    setpgid(pid, pid);
    close(pipes[1]);
    if (fcntl(pipes[0], F_SETFL, O_NONBLOCK) < 0) failed = true;
    while (!failed && !truncated && (!exited || !eof)) {
        char buffer[2048];
        /* Bound every drain batch. A permanently readable pipe must not starve
         * waitpid or the deadline check (including when output is discarded). */
        for (unsigned reads = 0; reads < 8 && !eof; reads++) {
            ssize_t n = read(pipes[0], buffer, sizeof(buffer));
            if (n == 0) { eof = true; break; }
            if (n < 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) failed = true;
                break;
            }
            if (out) {
                size_t take = (size_t)n < capacity - 1 - used ? (size_t)n : capacity - 1 - used;
                if (memchr(buffer, '\0', (size_t)n)) { failed = true; break; }
                memcpy(out + used, buffer, take);
                used += take;
                if (take != (size_t)n) { truncated = true; break; }
            }
        }
        if (!exited) {
            pid_t waited = waitpid(pid, &status, WNOHANG);
            if (waited == pid) exited = true;
            else if (waited < 0 && errno != EINTR) { failed = true; exited = true; }
        }
        now = monotime();
        if (now <= 0 || now >= deadline) failed = true;
        if (failed || truncated || (exited && eof)) break;
        struct pollfd pfd = { .fd = pipes[0], .events = POLLIN | POLLHUP };
        if (!eof) {
            if (poll(&pfd, 1, 100) < 0 && errno != EINTR) failed = true;
        }
        else { struct timespec delay = {0, 10000000}; nanosleep(&delay, NULL); }
    }
    if (failed || truncated) {
        /* Service descendants can retain stdout after the direct child exits. */
        kill(-pid, SIGKILL);
        if (!exited) kill(pid, SIGKILL);
    }
    close(pipes[0]);
    if (!exited) {
        pid_t waited;
        do { waited = waitpid(pid, &status, 0); } while (waited < 0 && errno == EINTR);
        if (waited != pid) failed = true;
    }
    if (out && capacity) out[used] = 0;
    /* -2 is an explicitly truncated text capture, never a successful command.
     * Only the bounded log reader may consume this prefix; JSON callers reject it. */
    if (failed) return -1;
    if (truncated) return -2;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* ubus has a larger size/depth budget than requests. Keep a separate bounded
 * preflight instead of weakening request limits or trusting json-c extensions. */
#define UBUS_JSON_CAPACITY 65536
#define UBUS_JSON_DEPTH 32

struct ubus_json_scan { const char *p, *end; };

static bool ubus_utf8_valid(const char *text, size_t length)
{
    const unsigned char *p = (const unsigned char *)text, *end = p + length;
    while (p < end) {
        uint32_t cp;
        unsigned extra;
        unsigned char c = *p++;
        if (c < 0x80) continue;
        if (c >= 0xc2 && c <= 0xdf) { extra = 1; cp = c & 0x1f; }
        else if (c >= 0xe0 && c <= 0xef) { extra = 2; cp = c & 0x0f; }
        else if (c >= 0xf0 && c <= 0xf4) { extra = 3; cp = c & 7; }
        else return false;
        if ((size_t)(end - p) < extra) return false;
        for (unsigned i = 0; i < extra; i++) {
            if ((*p & 0xc0) != 0x80) return false;
            cp = (cp << 6) | (*p++ & 0x3f);
        }
        if ((extra == 1 && cp < 0x80) || (extra == 2 && cp < 0x800) ||
            (extra == 3 && cp < 0x10000) || cp > 0x10ffff ||
            (cp >= 0xd800 && cp <= 0xdfff)) return false;
    }
    return true;
}

static void ubus_json_ws(struct ubus_json_scan *s)
{
    while (s->p < s->end && strchr(" \t\r\n", *s->p)) s->p++;
}

static int ubus_json_hex4(struct ubus_json_scan *s)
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

static json_object *ubus_json_string(struct ubus_json_scan *s)
{
    const char *start = s->p;
    bool closed = false;
    if (s->p == s->end || *s->p++ != '"') return NULL;
    while (s->p < s->end) {
        unsigned char c = (unsigned char)*s->p++;
        if (c == '"') { closed = true; break; }
        if (c < 32) return NULL;
        if (c != '\\') continue;
        if (s->p == s->end) return NULL;
        c = (unsigned char)*s->p++;
        if (c == 'u') {
            int cp = ubus_json_hex4(s);
            /* C-string consumers must not observe a silently truncated value. */
            if (cp <= 0 || (cp >= 0xdc00 && cp <= 0xdfff)) return NULL;
            if (cp >= 0xd800 && cp <= 0xdbff) {
                int low;
                if (s->end - s->p < 6 || s->p[0] != '\\' || s->p[1] != 'u') return NULL;
                s->p += 2;
                low = ubus_json_hex4(s);
                if (low < 0xdc00 || low > 0xdfff) return NULL;
            }
        } else if (!strchr("\"\\/bfnrt", c)) return NULL;
    }
    if (!closed) return NULL;
    size_t length = (size_t)(s->p - start);
    char *text = malloc(length + 1);
    json_object *value;
    if (!text) return NULL;
    memcpy(text, start, length);
    text[length] = 0;
    /* Grammar and Unicode were checked above; only decode this exact string. */
    value = json_tokener_parse(text);
    free(text);
    if (!value || !json_object_is_type(value, json_type_string) ||
        strlen(json_object_get_string(value)) != (size_t)json_object_get_string_len(value)) {
        if (value) json_object_put(value);
        return NULL;
    }
    return value;
}

static bool ubus_json_scalar(struct ubus_json_scan *s)
{
    const char *start = s->p, *p, *end;
    bool negative = false, floating = false;
    while (s->p < s->end && !strchr(",]} \t\r\n", *s->p)) s->p++;
    size_t length = (size_t)(s->p - start);
    if ((length == 4 && (!memcmp(start, "true", 4) || !memcmp(start, "null", 4))) ||
        (length == 5 && !memcmp(start, "false", 5))) return true;
    p = start;
    end = s->p;
    if (p < end && *p == '-') { negative = true; p++; }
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
        floating = true;
        p++;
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
    /* Match json-c's signed/unsigned 64-bit integer range without saturation. */
    uint64_t value = 0, limit = negative ? (uint64_t)INT64_MAX + 1 : UINT64_MAX;
    for (p = start + (negative ? 1 : 0); p < end; p++) {
        unsigned digit = (unsigned)(*p - '0');
        if (value > (limit - digit) / 10) return false;
        value = value * 10 + digit;
    }
    return true;
}

static bool ubus_json_value(struct ubus_json_scan *s, unsigned depth)
{
    json_object *keys = NULL;
    bool valid = false;
    char open, close;
    if (depth >= UBUS_JSON_DEPTH) return false;
    ubus_json_ws(s);
    if (s->p == s->end) return false;
    open = *s->p;
    if (open == '"') {
        json_object *value = ubus_json_string(s);
        if (!value) return false;
        json_object_put(value);
        return true;
    }
    if (open != '{' && open != '[') return ubus_json_scalar(s);
    close = open == '{' ? '}' : ']';
    s->p++;
    ubus_json_ws(s);
    if (s->p < s->end && *s->p == close) { s->p++; return true; }
    if (open == '{' && !(keys = json_object_new_object())) return false;
    while (s->p < s->end) {
        if (keys) {
            json_object *key = ubus_json_string(s), *unused;
            const char *name;
            bool duplicate;
            if (!key) break;
            name = json_object_get_string(key);
            duplicate = json_object_object_get_ex(keys, name, &unused);
            if (duplicate || json_object_object_add(keys, name, NULL) < 0) {
                json_object_put(key);
                break;
            }
            json_object_put(key);
            ubus_json_ws(s);
            if (s->p == s->end || *s->p++ != ':') break;
        }
        if (!ubus_json_value(s, depth + 1)) break;
        ubus_json_ws(s);
        if (s->p == s->end) break;
        if (*s->p == close) { s->p++; valid = true; break; }
        if (*s->p++ != ',') break;
        ubus_json_ws(s);
    }
    if (keys) json_object_put(keys);
    return valid;
}

static json_object *ubus_json_parse(const char *text)
{
    size_t length = strnlen(text, UBUS_JSON_CAPACITY), end;
    struct ubus_json_scan scan = { text, text + length };
    struct json_tokener *tok;
    json_object *result;
    if (!length || length >= UBUS_JSON_CAPACITY || !ubus_utf8_valid(text, length)) return NULL;
    ubus_json_ws(&scan);
    if (scan.p == scan.end || *scan.p != '{' || !ubus_json_value(&scan, 0)) return NULL;
    ubus_json_ws(&scan);
    if (scan.p != scan.end) return NULL;
    tok = json_tokener_new_ex(UBUS_JSON_DEPTH);
    if (!tok) return NULL;
    /* json-c 0.18 STRICT treats valid high-bit string bytes as controls on
     * signed-char platforms. The bounded preflight above instead enforces JSON
     * grammar, Unicode, duplicate keys, depth and numeric ranges before decode. */
    json_tokener_set_flags(tok, 0);
    result = json_tokener_parse_ex(tok, text, (int)length);
    end = json_tokener_get_parse_end(tok);
    while (end < length && strchr(" \t\r\n", text[end])) end++;
    if (json_tokener_get_error(tok) != json_tokener_success || end != length ||
        !result || !json_object_is_type(result, json_type_object)) {
        if (result) json_object_put(result);
        result = NULL;
    }
    json_tokener_free(tok);
    return result;
}

json_object *ubus_call(const char *object, const char *method)
{
    char *buffer = malloc(UBUS_JSON_CAPACITY);
    json_object *result = NULL;
    if (!buffer) return NULL;
    const char *argv[] = { "/bin/ubus", "-t", "3", "call", object, method, "{}", NULL };
    if (!run_command(argv, buffer, UBUS_JSON_CAPACITY, 4)) result = ubus_json_parse(buffer);
    free(buffer);
    return result;
}

