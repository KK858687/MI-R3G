/* SPDX-License-Identifier: GPL-2.0-only */
#include "vpn_accounts.h"
#include "maintenance.h"
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VA_DIRECTORY "r3g-ui"
#define VA_FILE "vpn-accounts.json"
#define VA_MAX_ACCOUNTS 32
#define VA_MAX_NAME 64
#define VA_ID_BYTES 16
#define VA_ID_LENGTH (VA_ID_BYTES * 2)
#define VA_MAX_TIME INT64_C(4102444800)
#define VA_MAX_FILE R3G_MAX_BODY

/* Only /etc/r3g-ui/vpn-accounts.json is persistent. All resolution and mutation
 * below is anchored to verified directory descriptors, never a client path. */
struct va_store {
    int parent;
    int directory;
    bool present;
    struct stat original;
};

static bool va_fail(struct api_error *e, int status, const char *code, const char *message)
{
    set_error(e, status, code, message);
    return false;
}

static bool va_invalid(struct api_error *e)
{
    return va_fail(e, 400, "invalid_vpn_accounts",
                   "Invalid account fields, duplicate account, or unknown account ID.");
}

static void va_memory_error(struct api_error *e)
{
    set_error(e, 500, "out_of_memory", "Cannot allocate the account library.");
}

/* json_object_object_add takes ownership only on success. */
static bool va_add(json_object *object, const char *key, json_object *value)
{
    if (json_object_object_add(object, key, value) == 0) return true;
    json_object_put(value);
    return false;
}

static bool va_bool(json_object *object, const char *key, bool value)
{
    json_object *item = json_object_new_boolean(value);
    return item && va_add(object, key, item);
}

static bool va_string(json_object *object, const char *key, const char *value)
{
    json_object *item = json_object_new_string(value);
    return item && va_add(object, key, item);
}

static bool va_copy_field(json_object *object, const char *key, json_object *source)
{
    return va_add(object, key, json_object_get(jget(source, key)));
}

static json_object *va_empty(struct api_error *e)
{
    json_object *object = json_object_new_object(), *accounts = json_object_new_array();
    if (!object || !accounts) {
        json_object_put(object);
        json_object_put(accounts);
    } else if (va_add(object, "accounts", accounts)) return object;
    else json_object_put(object);
    va_memory_error(e);
    return NULL;
}

static bool va_keys(json_object *object, const char *const *allowed)
{
    if (!object || !json_object_is_type(object, json_type_object)) return false;
    json_object_object_foreach(object, key, value) {
        bool known = false;
        (void)value;
        for (size_t i = 0; allowed[i]; i++)
            if (!strcmp(key, allowed[i])) known = true;
        if (!known) return false;
    }
    return true;
}

static bool va_hex(const char *text, size_t length)
{
    if (!text || strlen(text) != length) return false;
    for (size_t i = 0; i < length; i++)
        if (!((text[i] >= '0' && text[i] <= '9') || (text[i] >= 'a' && text[i] <= 'f')))
            return false;
    return true;
}

static bool va_session(const struct session *s)
{
    return s && memchr(s->id, 0, sizeof(s->id)) && va_hex(s->id, 64);
}

static bool va_id(json_object *value)
{
    return value && json_object_is_type(value, json_type_string) &&
           (size_t)json_object_get_string_len(value) == VA_ID_LENGTH &&
           va_hex(json_object_get_string(value), VA_ID_LENGTH);
}

/* Length is UTF-8 bytes, not a minimum complexity policy. Preserve all spaces.
 * Reject malformed UTF-8, NUL and Unicode C0/C1 controls (including CR/LF).
 * Future protocol integrations must still escape their own delimiter syntax. */
static bool va_text(json_object *value, size_t maximum)
{
    const unsigned char *p, *end;
    size_t length;
    if (!value || !json_object_is_type(value, json_type_string)) return false;
    length = (size_t)json_object_get_string_len(value);
    p = (const unsigned char *)json_object_get_string(value);
    if (!p || !length || length > maximum || memchr(p, 0, length)) return false;
    end = p + length;
    while (p < end) {
        unsigned char first = *p++;
        uint32_t cp = first;
        unsigned extra = 0;
        if (first >= 0xc2 && first <= 0xdf) { cp = first & 0x1f; extra = 1; }
        else if (first >= 0xe0 && first <= 0xef) { cp = first & 0x0f; extra = 2; }
        else if (first >= 0xf0 && first <= 0xf4) { cp = first & 7; extra = 3; }
        else if (first >= 0x80) return false;
        if ((size_t)(end - p) < extra) return false;
        for (unsigned i = 0; i < extra; i++) {
            if ((*p & 0xc0) != 0x80) return false;
            cp = (cp << 6) | (*p++ & 0x3f);
        }
        if ((extra == 1 && cp < 0x80) || (extra == 2 && cp < 0x800) ||
            (extra == 3 && cp < 0x10000) || cp > 0x10ffff ||
            (cp >= 0xd800 && cp <= 0xdfff) || cp < 0x20 ||
            (cp >= 0x7f && cp <= 0x9f)) return false;
    }
    return true;
}

/* A display label is independent of the login username. Empty labels are
 * allowed; nonempty labels follow the same strict UTF-8/control rules. */
static bool va_name(json_object *value)
{
    return value && json_object_is_type(value, json_type_string) &&
           (json_object_get_string_len(value) == 0 || va_text(value, VA_MAX_NAME));
}

static bool va_times(json_object *row)
{
    json_object *start = NULL, *expires = NULL;
    if (!json_object_object_get_ex(row, "start", &start) ||
        !json_object_object_get_ex(row, "expires", &expires)) return false;
    if (start && (!json_object_is_type(start, json_type_int) ||
                  json_object_get_int64(start) < 0 || json_object_get_int64(start) > VA_MAX_TIME)) return false;
    if (expires && (!json_object_is_type(expires, json_type_int) ||
                    json_object_get_int64(expires) < 0 || json_object_get_int64(expires) > VA_MAX_TIME)) return false;
    return !start || !expires || json_object_get_int64(expires) > json_object_get_int64(start);
}

static json_object *va_find(json_object *accounts, const char *key, const char *value)
{
    if (!accounts) return NULL;
    for (size_t i = 0; i < json_object_array_length(accounts); i++) {
        json_object *row = json_object_array_get_idx(accounts, i);
        if (!strcmp(jstr(row, key), value)) return row;
    }
    return NULL;
}

/* Both stored documents and replacement requests use this one schema. Stored
 * rows require IDs and passwords. Requests can only reference already stored
 * IDs; only the server can allocate a new ID. Never mutate the caller's body. */
static json_object *va_normalize(json_object *body, json_object *previous, bool stored,
                                 struct api_error *e)
{
    static const char *const document_keys[] = {"accounts", NULL};
    static const char *const row_keys[] = {"id", "name", "username", "password", "start", "expires", NULL};
    json_object *input = jget(body, "accounts"), *output = NULL, *rows;
    json_object *old_rows = jget(previous, "accounts");
    if (!va_keys(body, document_keys) || !input || !json_object_is_type(input, json_type_array) ||
        json_object_array_length(input) > VA_MAX_ACCOUNTS) {
        va_invalid(e);
        return NULL;
    }
    output = va_empty(e);
    if (!output) return NULL;
    rows = jget(output, "accounts");
    for (size_t i = 0; i < json_object_array_length(input); i++) {
        json_object *row = json_object_array_get_idx(input, i), *old = NULL, *item;
        json_object *id_value = jget(row, "id"), *password = jget(row, "password");
        const char *id = NULL, *username, *name = "";
        char generated[VA_ID_LENGTH + 1];
        if (!va_keys(row, row_keys) || !va_text(jget(row, "username"), 64) || !va_times(row)) goto invalid;
        username = jstr(row, "username");
        if (va_find(rows, "username", username)) goto invalid;
        if (has_key(row, "id")) {
            if (!va_id(id_value)) goto invalid;
            id = json_object_get_string(id_value);
            if (va_find(rows, "id", id)) goto invalid;
            if (!stored && !(old = va_find(old_rows, "id", id))) goto invalid;
        } else if (stored) goto invalid;
        if (has_key(row, "name")) {
            if (!va_name(jget(row, "name"))) goto invalid;
            name = jstr(row, "name");
        } else if (old) name = jstr(old, "name");
        /* Legacy files normalize only in memory. An older client omitting the
         * label keeps the previous label by stable ID, never by username. */
        if (!has_key(row, "password")) {
            if (!old || stored) goto invalid;
            password = jget(old, "password");
        }
        /* An explicit empty string is an error, not an accidental clear or a
         * special keep token. Omission is the sole keep-password operation. */
        if (!va_text(password, 128)) goto invalid;
        if (!id) {
            bool unique = false;
            for (unsigned attempt = 0; attempt < 8; attempt++) {
                if (!random_hex(generated, VA_ID_BYTES) || !va_hex(generated, VA_ID_LENGTH)) break;
                if (!va_find(old_rows, "id", generated) && !va_find(rows, "id", generated)) {
                    unique = true;
                    break;
                }
            }
            if (!unique) {
                set_error(e, 500, "vpn_accounts_random_failed", "Cannot allocate an account ID.");
                goto error;
            }
            id = generated;
        }
        item = json_object_new_object();
        if (!item) goto memory;
        id_value = json_object_new_string(id);
        if (!id_value) { json_object_put(item); goto memory; }
        if (!va_add(item, "id", id_value) || !va_string(item, "name", name) ||
            !va_copy_field(item, "username", row) ||
            !va_add(item, "password", json_object_get(password)) ||
            !va_copy_field(item, "start", row) || !va_copy_field(item, "expires", row)) {
            json_object_put(item);
            goto memory;
        }
        if (json_object_array_add(rows, item) != 0) {
            json_object_put(item);
            goto memory;
        }
    }
    return output;
invalid:
    va_invalid(e);
    goto error;
memory:
    va_memory_error(e);
error:
    json_object_put(output);
    return NULL;
}

/* Ordinary reads and saves use an explicit allowlist projection. Only the
 * dedicated authenticated reveal action may return an individual password.
 * Never serialize a stored document into an API response. */
static json_object *va_public(json_object *document, bool applied, struct api_error *e)
{
    json_object *out = va_empty(e), *accounts = jget(document, "accounts"), *rows;
    if (!out) return NULL;
    rows = jget(out, "accounts");
    if (!va_bool(out, "available", true) || !va_bool(out, "integrated", false) ||
        (applied && !va_bool(out, "applied", true))) goto memory;
    for (size_t i = 0; i < json_object_array_length(accounts); i++) {
        json_object *source = json_object_array_get_idx(accounts, i), *row = json_object_new_object();
        if (!row) goto memory;
        if (!va_copy_field(row, "id", source) || !va_copy_field(row, "name", source) ||
            !va_copy_field(row, "username", source) ||
            !va_bool(row, "password_set", true) || !va_copy_field(row, "start", source) || !va_copy_field(row, "expires", source)) {
            json_object_put(row);
            goto memory;
        }
        if (json_object_array_add(rows, row) != 0) {
            json_object_put(row);
            goto memory;
        }
    }
    return out;
memory:
    va_memory_error(e);
    json_object_put(out);
    return NULL;
}

static bool va_ancestor(const struct stat *st)
{
    return S_ISDIR(st->st_mode) && (st->st_uid == 0 || st->st_uid == geteuid()) &&
           !(st->st_mode & 0022);
}

static bool va_private(const struct stat *st)
{
    return S_ISDIR(st->st_mode) && st->st_uid == geteuid() && (st->st_mode & 07777) == 0700;
}

static bool va_file_safe(const struct stat *st)
{
    return S_ISREG(st->st_mode) && st->st_uid == geteuid() &&
           st->st_nlink == 1 && (st->st_mode & 07777) == 0600;
}

static bool va_inode(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

static bool va_same_file(const struct stat *a, const struct stat *b)
{
    return va_inode(a, b) && a->st_mode == b->st_mode && a->st_uid == b->st_uid &&
           a->st_nlink == b->st_nlink && a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

static bool va_directory_current(const struct va_store *store)
{
    struct stat parent, directory, named;
    return fstat(store->parent, &parent) == 0 && va_ancestor(&parent) &&
           fstat(store->directory, &directory) == 0 && va_private(&directory) &&
           fstatat(store->parent, VA_DIRECTORY, &named, AT_SYMLINK_NOFOLLOW) == 0 &&
           va_private(&named) && va_inode(&directory, &named);
}

static bool va_destination_current(const struct va_store *store)
{
    struct stat current;
    if (fstatat(store->directory, VA_FILE, &current, AT_SYMLINK_NOFOLLOW) == 0)
        return store->present && va_file_safe(&current) && va_same_file(&store->original, &current);
    return errno == ENOENT && !store->present;
}

/* A missing private directory is not created by GET or by invalid requests.
 * Existing unsafe directories/files are refused, never chmod'ed or replaced. */
static bool va_open_store(struct va_store *store, struct api_error *e)
{
    struct stat st;
    int root = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    bool safe = root >= 0 && fstat(root, &st) == 0 && va_ancestor(&st);
    if (safe) {
        store->parent = openat(root, "etc", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        safe = store->parent >= 0 && fstat(store->parent, &st) == 0 && va_ancestor(&st);
    }
    if (root >= 0 && close(root) < 0) safe = false;
    if (!safe) goto error;
    store->directory = openat(store->parent, VA_DIRECTORY,
                              O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (store->directory < 0) {
        if (errno == ENOENT) return true;
        goto error;
    }
    if (va_directory_current(store)) return true;
error:
    return va_fail(e, 500, "vpn_accounts_storage_unsafe", "Cannot safely open the private account library.");
}

static bool va_close_store(struct va_store *store)
{
    bool ok = true;
    if (store->directory >= 0 && close(store->directory) < 0) ok = false;
    if (store->parent >= 0 && close(store->parent) < 0) ok = false;
    store->directory = store->parent = -1;
    return ok;
}

static void va_wipe(char *text, size_t length)
{
    volatile char *p = text;
    for (size_t i = 0; i < length; i++) p[i] = 0;
}

static json_object *va_read_store(struct va_store *store, struct api_error *e)
{
    json_object *parsed = NULL, *document = NULL;
    struct stat after;
    struct api_error validation = {0};
    int fd = -1;
    char *text = NULL;
    size_t used = 0;
    bool ok = false;
    if (store->directory < 0) return va_empty(e);
    fd = openat(store->directory, VA_FILE, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) return va_empty(e);
        goto done;
    }
    if (fstat(fd, &store->original) < 0 || !va_file_safe(&store->original) ||
        store->original.st_size < 1 || store->original.st_size > VA_MAX_FILE) goto done;
    store->present = true;
    text = malloc(VA_MAX_FILE + 1);
    if (!text) { close(fd); va_memory_error(e); return NULL; }
    while (used < VA_MAX_FILE) {
        ssize_t got = read(fd, text + used, VA_MAX_FILE - used);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) goto done;
        if (got == 0) break;
        used += (size_t)got;
    }
    {
        char extra;
        ssize_t got;
        do { got = read(fd, &extra, 1); } while (got < 0 && errno == EINTR);
        if (got != 0) goto done;
    }
    if (used != (size_t)store->original.st_size || fstat(fd, &after) < 0 ||
        !va_same_file(&store->original, &after) || !va_directory_current(store) ||
        !va_destination_current(store)) goto done;
    parsed = parse_json_request(text, used); /* Includes duplicate/escaped-key and NUL rejection. */
    if (parsed) document = va_normalize(parsed, NULL, true, &validation);
    ok = document != NULL;
done:
    if (fd >= 0 && close(fd) < 0) ok = false;
    if (text) { va_wipe(text, VA_MAX_FILE + 1); free(text); }
    json_object_put(parsed);
    if (ok) return document;
    json_object_put(document);
    set_error(e, 500, "vpn_accounts_invalid_file", "The stored account library is unreadable or invalid; it was not reset.");
    return NULL;
}

static bool va_create_directory(struct va_store *store)
{
    struct stat parent;
    if (store->directory >= 0) return va_directory_current(store);
    if (fstat(store->parent, &parent) < 0 || !va_ancestor(&parent) ||
        mkdirat(store->parent, VA_DIRECTORY, 0700) < 0) return false;
    store->directory = openat(store->parent, VA_DIRECTORY,
                              O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    return store->directory >= 0 && va_directory_current(store) && fsync(store->parent) == 0;
}

static bool va_write_store(struct va_store *store, json_object *document, struct api_error *e)
{
    const char *text = json_object_to_json_string_ext(document, JSON_C_TO_STRING_PLAIN);
    char temporary[80] = "", suffix[VA_ID_LENGTH + 1];
    struct stat temp_stat, named;
    size_t used = 0, length;
    int fd = -1, count;
    bool created = false, identified = false, renamed = false, ok = false, cleanup_ok = true;
    if (!text || (length = strlen(text)) > VA_MAX_FILE ||
        !va_create_directory(store) || !va_destination_current(store) ||
        !random_hex(suffix, VA_ID_BYTES) || !va_hex(suffix, VA_ID_LENGTH)) goto done;
    count = snprintf(temporary, sizeof(temporary), ".vpn-accounts.%s.tmp", suffix);
    if (count < 0 || (size_t)count >= sizeof(temporary)) goto done;
    fd = openat(store->directory, temporary,
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) goto done;
    created = true;
    /* Only an inode created exclusively by this call is ever chmod'ed. */
    if (fstat(fd, &temp_stat) < 0 || !S_ISREG(temp_stat.st_mode) ||
        temp_stat.st_uid != geteuid() || temp_stat.st_nlink != 1) goto done;
    identified = true;
    if (fchmod(fd, 0600) < 0) goto done;
    while (used < length) {
        ssize_t put = write(fd, text + used, length - used);
        if (put < 0 && errno == EINTR) continue;
        if (put <= 0) goto done;
        used += (size_t)put;
    }
    if (fsync(fd) < 0 || fstat(fd, &temp_stat) < 0 || !va_file_safe(&temp_stat)) goto done;
    if (close(fd) < 0) { fd = -1; goto done; }
    fd = -1;
    if (!va_directory_current(store) || !va_destination_current(store) ||
        fstatat(store->directory, temporary, &named, AT_SYMLINK_NOFOLLOW) < 0 ||
        !va_same_file(&temp_stat, &named) || !va_file_safe(&named)) goto done;
    if (renameat(store->directory, temporary, store->directory, VA_FILE) < 0) goto done;
    renamed = true;
    created = false;
    if (fsync(store->directory) < 0) goto done;
    ok = true;
done:
    if (fd >= 0 && close(fd) < 0) ok = false;
    if (created) {
        /* Do not unlink a pathname another actor has replaced. A leftover
         * secret candidate remains private, and cleanup failure is reported. */
        cleanup_ok = identified && fstatat(store->directory, temporary, &named, AT_SYMLINK_NOFOLLOW) == 0 &&
                     va_inode(&temp_stat, &named) && va_file_safe(&named) &&
                     unlinkat(store->directory, temporary, 0) == 0;
    }
    if (ok && cleanup_ok) return true;
    if (renamed)
        return va_fail(e, 500, "commit_failed_may_be_applied", "Account save could not be confirmed; reload before any further change.");
    if (!cleanup_ok)
        return va_fail(e, 500, "vpn_accounts_cleanup_failed", "Cannot safely remove a private account candidate; saved accounts were not replaced.");
    return va_fail(e, 500, "vpn_accounts_write_failed", "Cannot save the private account library; saved accounts were not replaced.");
}

static bool va_write_allowed(struct api_error *e)
{
    struct stat marker;
    /* The dispatcher check alone can race a maintenance queue. This is called
     * only while holding the same global lock used to queue maintenance. */
    if (maintenance_is_pending())
        return va_fail(e, 409, "maintenance_pending", "Finish or cancel the pending maintenance operation before saving accounts.");
    if (apply_is_pending() || lstat(R3G_RUNTIME "/reboot", &marker) == 0)
        return va_fail(e, 409, "apply_pending", "Confirm or revert the pending change, or finish the pending reboot, before saving accounts.");
    if (errno != ENOENT)
        return va_fail(e, 500, "vpn_accounts_state_failed", "Cannot check the pending reboot state.");
    return true;
}

json_object *vpn_accounts_get(struct api_error *e)
{
    struct va_store store = {.parent = -1, .directory = -1};
    json_object *document = NULL, *out = NULL;
    int lock = global_lock();
    if (lock < 0) {
        set_error(e, 503, "busy", "Configuration is busy; retry shortly.");
        return NULL;
    }
    if (va_open_store(&store, e) && (document = va_read_store(&store, e)))
        out = va_public(document, false, e);
    if (!va_close_store(&store)) {
        json_object_put(out);
        out = NULL;
        set_error(e, 500, "vpn_accounts_io_failed", "Cannot finish reading the private account library.");
    }
    json_object_put(document);
    global_unlock(lock);
    return out;
}

json_object *vpn_accounts_set(json_object *body, const struct session *s, struct api_error *e)
{
    struct va_store store = {.parent = -1, .directory = -1};
    json_object *previous = NULL, *document = NULL, *out = NULL;
    bool saved = false;
    int lock;
    /* The dispatcher must authenticate and verify CSRF; this also rejects
     * accidental calls with an uninitialized/non-session administrator ID. */
    if (!va_session(s)) {
        set_error(e, 401, "auth_required", "An authenticated root session is required.");
        return NULL;
    }
    lock = global_lock();
    if (lock < 0) {
        set_error(e, 503, "busy", "Configuration is busy; retry shortly.");
        return NULL;
    }
    if (!va_write_allowed(e) || !va_open_store(&store, e) ||
        !(previous = va_read_store(&store, e)) ||
        !(document = va_normalize(body, previous, false, e)) ||
        !(out = va_public(document, true, e))) goto done;
    saved = va_write_store(&store, document, e);
    if (!saved) { json_object_put(out); out = NULL; }
done:
    if (!va_close_store(&store)) {
        json_object_put(out);
        out = NULL;
        if (saved || !e->status)
            set_error(e, 500, saved ? "commit_failed_may_be_applied" : "vpn_accounts_io_failed",
                      saved ? "Account save could not be confirmed; reload before any further change."
                            : "Cannot close the private account library.");
    }
    json_object_put(previous);
    json_object_put(document);
    global_unlock(lock);
    return out;
}

json_object *vpn_accounts_reveal(json_object *body, const struct session *s, struct api_error *e)
{
    static const char *const keys[] = {"id", NULL};
    struct va_store store = {.parent = -1, .directory = -1};
    json_object *document = NULL, *out = NULL, *row;
    int lock;
    if (!va_session(s)) {
        set_error(e, 401, "auth_required", "An authenticated root session is required.");
        return NULL;
    }
    if (!va_keys(body, keys) || !va_id(jget(body, "id"))) {
        va_invalid(e);
        return NULL;
    }
    lock = global_lock();
    if (lock < 0) {
        set_error(e, 503, "busy", "Configuration is busy; retry shortly.");
        return NULL;
    }
    if (!va_open_store(&store, e) || !(document = va_read_store(&store, e))) goto done;
    row = va_find(jget(document, "accounts"), "id", jstr(body, "id"));
    if (!row) {
        set_error(e, 404, "vpn_account_not_found", "The account no longer exists.");
        goto done;
    }
    out = json_object_new_object();
    if (!out || !va_copy_field(out, "id", row) || !va_copy_field(out, "password", row)) {
        json_object_put(out);
        out = NULL;
        va_memory_error(e);
    }
done:
    if (!va_close_store(&store)) {
        json_object_put(out);
        out = NULL;
        set_error(e, 500, "vpn_accounts_io_failed", "Cannot finish reading the private account library.");
    }
    json_object_put(document);
    global_unlock(lock);
    return out;
}
