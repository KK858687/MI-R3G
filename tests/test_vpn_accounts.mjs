// SPDX-License-Identifier: GPL-2.0-only
// Execute the actual account module and request parser with real json-c.
// Every filesystem, lock, random-source and pending-state operation is an
// in-memory stub. No production CGI/service or host /etc is ever executed.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const src = fileURLToPath(new URL('../package/r3g-ui/src/', import.meta.url));
const load = name => fs.readFileSync(path.join(src, name), 'utf8').replaceAll('\r\n', '\n');
const cString = text => JSON.stringify(text);
const request = (username = 'a', password = '1', start = null, expires = null) =>
  ({ accounts: [{ username, password, start, expires }] });

const invalidRequests = [
  null, [], {}, { accounts: null }, { accounts: {} }, { accounts: [], path: '/etc/shadow' },
  { accounts: [null] }, { accounts: [[]] }, { accounts: ['a'] },
  ...['', 'a'.repeat(65), '汉'.repeat(22), 'a\nb', 'a\rb', '\t', '\0', '\u007f', '\u0085', '\u009f'].map(name => request(name)),
  ...['', 'a'.repeat(129), '汉'.repeat(43), 'a\nb', 'a\rb', '\t', '\0', '\u007f', '\u0085', '\u009f', null, false, 1, [], {}].map(password => request('a', password)),
  ...[null, false, 0, [], {}].map(username => request(username)),
  { accounts: [{ username: 'a', start: null, expires: null }] },
  { accounts: [{ username: 'a', password: '1', expires: null }] },
  { accounts: [{ username: 'a', password: '1', start: null }] },
  { accounts: [{ ...request().accounts[0], password_set: true }] },
  { accounts: [request().accounts[0], request().accounts[0]] },
  ...[null, 1, true, [], {}, '', 'a', 'b'.repeat(31), 'b'.repeat(33), 'B'.repeat(32), 'g'.repeat(32), '../' + 'a'.repeat(29), '\0' + 'a'.repeat(31), 'f'.repeat(32)]
    .map(id => ({ accounts: [{ ...request().accounts[0], id }] })),
  { accounts: Array.from({ length: 33 }, (_, i) => ({ ...request().accounts[0], username: `u${i}` })) },
];

const invalidTimes = [
  ...[-1, 4102444801, '0', false, [], {}, 0.5].flatMap(value => [request('a', '1', value, null), request('a', '1', null, value)]),
  request('a', '1', 0, 0), request('a', '1', 1, 0), request('a', '1', 4102444800, 4102444800),
];

export function fixtureSource(additionalSource = '', additionalScenarios = []) {
  // Win32 does not implement openat. Use a closed in-memory POSIX model rather
  // than replacing json-c or claiming that Windows checks ran Linux syscalls.
  const production = load('vpn_accounts.c').replace(/^#include <(?:sys\/stat\.h|sys\/types\.h|fcntl\.h|unistd\.h)>\n/gm, '');
  return String.raw`
#include "r3g.h"
#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef ptrdiff_t ssize_t;
struct fixture_time { long long tv_sec, tv_nsec; };
struct stat {
    unsigned st_mode, st_uid, st_nlink;
    unsigned long long st_dev, st_ino;
    long long st_size;
    struct fixture_time st_mtim, st_ctim;
};
#define S_IFMT 0170000
#define S_IFDIR 0040000
#define S_IFREG 0100000
#define S_IFLNK 0120000
#define S_ISDIR(m) (((m) & S_IFMT) == S_IFDIR)
#define S_ISREG(m) (((m) & S_IFMT) == S_IFREG)
#define O_RDONLY 0x01
#define O_WRONLY 0x02
#define O_DIRECTORY 0x04
#define O_NOFOLLOW 0x08
#define O_CLOEXEC 0x10
#define O_NONBLOCK 0x20
#define O_CREAT 0x40
#define O_EXCL 0x80
#define AT_SYMLINK_NOFOLLOW 0x100

enum node_id { ROOT, ETC, PRIVATE, STORE, TEMPORARY, INTRUDER, NODE_COUNT };
struct node { bool exists; struct stat st; char text[R3G_MAX_BODY + 128]; size_t length; };
struct handle { bool active; enum node_id node; size_t offset; int flags; };
static struct node nodes[NODE_COUNT];
static struct handle handles[32];
static char temp_name[80];
static enum node_id named_temp;
static bool locked, lock_fail, pending, reboot, reboot_error, random_fail;
static bool maintenance_pending, maintenance_on_lock;
static bool write_fail, chmod_fail, file_sync_fail, directory_sync_fail, rename_fail, cleanup_fail;
static bool replace_destination, replace_temporary, temp_stat_fail, close_after_commit, short_io;
static bool partial_then_fail;
static unsigned lock_calls, unlock_calls, apply_calls, random_calls, random_serial;
static unsigned maintenance_calls;
static unsigned open_calls, mkdir_calls, chmod_calls, write_calls, rename_calls, unlink_calls, committed;
static unsigned sync_calls, read_calls;
static const char *forced_random;
static const char old_id[] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
static const char old_password[] = " KEEP me :#\\\" ";
static const char old_file[] = "{\"accounts\":[{\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"username\":\"old\",\"password\":\" KEEP me :#\\\\\\\" \",\"start\":null,\"expires\":null}]}";
static struct session authenticated;

static void check_locked(void) { assert(locked); }
static struct handle *handle(int fd) {
    check_locked(); assert(fd >= 10 && fd < 42 && handles[fd - 10].active); return &handles[fd - 10];
}
static unsigned fixture_geteuid(void) { return 0; }
static void initialize_node(enum node_id id, unsigned mode) {
    nodes[id].exists = true;
    nodes[id].st = (struct stat){.st_mode = mode, .st_uid = 0, .st_nlink = 1,
        .st_dev = 1, .st_ino = 100 + (unsigned)id, .st_mtim = {1, 2}, .st_ctim = {1, 2}};
    nodes[id].length = 0;
    nodes[id].text[0] = 0;
}
static void put_bytes(enum node_id id, const char *text, size_t length) {
    assert(length < sizeof(nodes[id].text));
    initialize_node(id, S_IFREG | 0600);
    memcpy(nodes[id].text, text, length); nodes[id].text[length] = 0;
    nodes[id].length = length; nodes[id].st.st_size = (long long)length;
}
static void reset(bool existing) {
    memset(nodes, 0, sizeof(nodes)); memset(handles, 0, sizeof(handles));
    memset(&authenticated, 0, sizeof(authenticated)); memset(authenticated.id, 'a', 64);
    initialize_node(ROOT, S_IFDIR | 0755); initialize_node(ETC, S_IFDIR | 0755);
    if (existing) { initialize_node(PRIVATE, S_IFDIR | 0700); put_bytes(STORE, old_file, strlen(old_file)); }
    locked = lock_fail = pending = reboot = reboot_error = random_fail = false;
    maintenance_pending = maintenance_on_lock = false;
    write_fail = chmod_fail = file_sync_fail = directory_sync_fail = rename_fail = cleanup_fail = false;
    replace_destination = replace_temporary = temp_stat_fail = close_after_commit = short_io = false;
    partial_then_fail = false;
    lock_calls = unlock_calls = apply_calls = random_calls = open_calls = mkdir_calls = 0;
    maintenance_calls = 0;
    chmod_calls = write_calls = rename_calls = unlink_calls = committed = sync_calls = read_calls = 0;
    random_serial = 16; forced_random = NULL; temp_name[0] = 0; named_temp = TEMPORARY;
}
int global_lock(void) {
    lock_calls++; if (lock_fail) return -1; assert(!locked); locked = true;
    if (maintenance_on_lock) maintenance_pending = true;
    return 9;
}
void global_unlock(int fd) {
    assert(fd == 9 && locked);
    for (size_t i = 0; i < 32; i++) assert(!handles[i].active);
    locked = false; unlock_calls++;
}
bool apply_is_pending(void) { check_locked(); apply_calls++; return pending; }
bool maintenance_is_pending(void) { check_locked(); maintenance_calls++; return maintenance_pending; }
bool random_hex(char *out, size_t bytes) {
    check_locked(); assert(bytes == 16); random_calls++;
    if (random_fail) return false;
    if (forced_random) memcpy(out, forced_random, 33);
    else assert(snprintf(out, bytes * 2 + 1, "%032x", ++random_serial) == 32);
    return true;
}

static int acquire(enum node_id id, int flags) {
    if (!nodes[id].exists) { errno = ENOENT; return -1; }
    if ((nodes[id].st.st_mode & S_IFMT) == S_IFLNK) { assert(flags & O_NOFOLLOW); errno = ELOOP; return -1; }
    if ((flags & O_DIRECTORY) && !S_ISDIR(nodes[id].st.st_mode)) { errno = ENOTDIR; return -1; }
    for (size_t i = 0; i < 32; i++) if (!handles[i].active) {
        handles[i] = (struct handle){.active = true, .node = id, .flags = flags}; return 10 + (int)i;
    }
    assert(0); return -1;
}
static bool is_temp(const char *name) {
    size_t length = strlen(name);
    return length == strlen(".vpn-accounts.") + 32 + strlen(".tmp") &&
        !strncmp(name, ".vpn-accounts.", strlen(".vpn-accounts.")) && !strcmp(name + length - 4, ".tmp");
}
static enum node_id lookup(int directory, const char *name) {
    enum node_id parent = handle(directory)->node;
    assert(!strchr(name, '/') && strcmp(name, ".") && strcmp(name, ".."));
    if (parent == ROOT) { assert(!strcmp(name, "etc")); return ETC; }
    if (parent == ETC) { assert(!strcmp(name, "r3g-ui")); return PRIVATE; }
    assert(parent == PRIVATE);
    if (!strcmp(name, "vpn-accounts.json")) return STORE;
    assert(is_temp(name));
    if (!temp_name[0]) { assert(strlen(name) < sizeof(temp_name)); strcpy(temp_name, name); }
    assert(!strcmp(name, temp_name)); return named_temp;
}
static int fixture_open(const char *name, int flags, ...) {
    check_locked(); open_calls++; assert(!strcmp(name, "/"));
    assert(flags == (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)); return acquire(ROOT, flags);
}
static int fixture_openat(int directory, const char *name, int flags, ...) {
    check_locked(); open_calls++; assert(flags & O_NOFOLLOW); assert(flags & O_CLOEXEC);
    enum node_id id = lookup(directory, name);
    if (flags & O_CREAT) {
        va_list args; va_start(args, flags); unsigned mode = va_arg(args, unsigned); va_end(args);
        assert(id == TEMPORARY && flags == (O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC) && mode == 0600);
        if (nodes[id].exists) { errno = EEXIST; return -1; }
        initialize_node(id, S_IFREG | mode);
    } else if (id == STORE) assert(flags == (O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    else assert(flags == (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    return acquire(id, flags);
}
static int fixture_close(int fd) {
    struct handle *h = handle(fd); enum node_id id = h->node; h->active = false;
    if (close_after_commit && committed && id == PRIVATE) { close_after_commit = false; errno = EIO; return -1; }
    return 0;
}
static int fixture_fstat(int fd, struct stat *st) {
    enum node_id id = handle(fd)->node;
    if (temp_stat_fail && id == TEMPORARY) { errno = EIO; return -1; }
    *st = nodes[id].st; return 0;
}
static int fixture_fstatat(int directory, const char *name, struct stat *st, int flags) {
    assert(flags == AT_SYMLINK_NOFOLLOW); enum node_id id = lookup(directory, name);
    if (!nodes[id].exists) { errno = ENOENT; return -1; }
    *st = nodes[id].st; return 0;
}
static int fixture_lstat(const char *name, struct stat *st) {
    check_locked(); assert(!strcmp(name, "/tmp/r3g-ui/reboot"));
    if (reboot_error) { errno = EACCES; return -1; }
    if (!reboot) { errno = ENOENT; return -1; }
    *st = (struct stat){.st_mode = S_IFLNK | 0777}; return 0; /* Even a symlink marker blocks writes. */
}
static int fixture_mkdirat(int directory, const char *name, unsigned mode) {
    assert(handle(directory)->node == ETC && !strcmp(name, "r3g-ui") && mode == 0700);
    mkdir_calls++; if (nodes[PRIVATE].exists) { errno = EEXIST; return -1; }
    initialize_node(PRIVATE, S_IFDIR | mode); return 0;
}
static int fixture_fchmod(int fd, unsigned mode) {
    assert(handle(fd)->node == TEMPORARY && mode == 0600); chmod_calls++;
    if (chmod_fail) { errno = EIO; return -1; }
    nodes[TEMPORARY].st.st_mode = S_IFREG | mode; return 0;
}
static ssize_t fixture_read(int fd, void *out, size_t capacity) {
    struct handle *h = handle(fd); assert(h->node == STORE && h->flags & O_RDONLY); read_calls++;
    size_t left = nodes[STORE].length - h->offset, count = left < capacity ? left : capacity;
    if (short_io && count > 3) count = 3;
    memcpy(out, nodes[STORE].text + h->offset, count); h->offset += count; return (ssize_t)count;
}
static ssize_t fixture_write(int fd, const void *text, size_t length) {
    struct handle *h = handle(fd); assert(h->node == TEMPORARY && h->flags & O_WRONLY); write_calls++;
    if (write_fail || (partial_then_fail && h->offset)) { errno = EIO; return -1; }
    if ((short_io || partial_then_fail) && length > 3) length = 3;
    assert(h->offset + length < sizeof(nodes[TEMPORARY].text));
    memcpy(nodes[TEMPORARY].text + h->offset, text, length); h->offset += length;
    nodes[TEMPORARY].text[h->offset] = 0; nodes[TEMPORARY].length = h->offset;
    nodes[TEMPORARY].st.st_size = (long long)h->offset;
    nodes[TEMPORARY].st.st_mtim.tv_nsec++; nodes[TEMPORARY].st.st_ctim.tv_nsec++;
    return (ssize_t)length;
}
static int fixture_fsync(int fd) {
    enum node_id id = handle(fd)->node; sync_calls++;
    if (id == TEMPORARY) {
        if (replace_destination) { put_bytes(STORE, "UNKNOWN_DESTINATION", 19); nodes[STORE].st.st_ino += 1000; }
        if (replace_temporary) {
            put_bytes(INTRUDER, "UNKNOWN_CANDIDATE", 17); nodes[INTRUDER].st.st_ino += 1000; named_temp = INTRUDER;
        }
        if (file_sync_fail) { errno = EIO; return -1; }
    } else {
        assert(id == PRIVATE || id == ETC);
        if (directory_sync_fail && id == PRIVATE) { errno = EIO; return -1; }
    }
    return 0;
}
static int fixture_renameat(int old_dir, const char *old, int new_dir, const char *name) {
    assert(handle(old_dir)->node == PRIVATE && handle(new_dir)->node == PRIVATE);
    assert(!strcmp(old, temp_name) && !strcmp(name, "vpn-accounts.json")); rename_calls++;
    if (rename_fail) { errno = EIO; return -1; }
    assert(named_temp == TEMPORARY && nodes[TEMPORARY].exists);
    nodes[STORE] = nodes[TEMPORARY]; nodes[TEMPORARY].exists = false; temp_name[0] = 0; committed++; return 0;
}
static int fixture_unlinkat(int directory, const char *name, int flags) {
    assert(handle(directory)->node == PRIVATE && !strcmp(name, temp_name) && !flags);
    assert(named_temp == TEMPORARY); unlink_calls++;
    if (cleanup_fail) { errno = EIO; return -1; }
    assert(nodes[TEMPORARY].exists); nodes[TEMPORARY].exists = false; temp_name[0] = 0; return 0;
}

#define open fixture_open
#define openat fixture_openat
#define close fixture_close
#define fstat fixture_fstat
#define fstatat fixture_fstatat
#define lstat fixture_lstat
#define mkdirat fixture_mkdirat
#define fchmod fixture_fchmod
#define read fixture_read
#define write fixture_write
#define fsync fixture_fsync
#define renameat fixture_renameat
#define unlinkat fixture_unlinkat
#define geteuid fixture_geteuid
${production}

static void expect_error(json_object *result, struct api_error *err, int status, const char *code) {
    if (result || err->status != status || strcmp(err->code, code))
        fprintf(stderr, "Expected %d %s, got %d %s: %s\n", status, code, err->status, err->code, err->message);
    assert(!result && err->status == status && !strcmp(err->code, code) && *err->message);
    assert(!strstr(err->message, old_password) && !strstr(err->message, "SECRET_IN_ERROR"));
    assert(!locked);
}
static void no_mutation(void) {
    assert(!mkdir_calls && !chmod_calls && !write_calls && !rename_calls && !unlink_calls && !committed);
}
static void public_result(json_object *out, size_t count, bool applied) {
    assert(out && jbool(out, "available", false) && !jbool(out, "integrated", true));
    assert(has_key(out, "applied") == applied);
    if (applied) assert(jbool(out, "applied", false));
    assert(json_object_object_length(out) == (applied ? 4 : 3));
    json_object *accounts = jget(out, "accounts");
    assert(accounts && json_object_array_length(accounts) == count);
    for (size_t i = 0; i < count; i++) {
        json_object *row = json_object_array_get_idx(accounts, i);
        assert(json_object_object_length(row) == 6 && !has_key(row, "password"));
        assert(va_hex(jstr(row, "id"), 32) && jbool(row, "password_set", false));
        assert(has_key(row, "name") && va_name(jget(row, "name")) &&
            has_key(row, "username") && has_key(row, "start") && has_key(row, "expires"));
    }
    assert(!strstr(json_object_to_json_string_ext(out, JSON_C_TO_STRING_PLAIN), old_password));
}
static json_object *submit(const char *text, int status, const char *code) {
    struct api_error err = {0};
    /* Deliberately allow direct JSON objects containing escaped NUL in tests:
     * the account validator must also be safe outside the request parser. */
    json_object *body = json_tokener_parse(text);
    json_object *result = vpn_accounts_set(body, &authenticated, &err);
    if (status) expect_error(result, &err, status, code);
    else { assert(result && !err.status && !locked); public_result(result, json_object_array_length(jget(body, "accounts")), true); }
    json_object_put(body); return result;
}
static json_object *reveal(const char *text, const struct session *session, int status, const char *code) {
    struct api_error err = {0}; json_object *body = json_tokener_parse(text);
    json_object *out = vpn_accounts_reveal(body, session, &err); json_object_put(body);
    if (status) expect_error(out, &err, status, code);
    else assert(out && !err.status && !locked && json_object_object_length(out) == 2 &&
        has_key(out, "id") && has_key(out, "password"));
    return out;
}
static void same_original(void) {
    assert(nodes[STORE].exists && nodes[STORE].length == strlen(old_file) &&
        !memcmp(nodes[STORE].text, old_file, strlen(old_file)));
}
static json_object *stored(void) {
    json_object *document = parse_json_request(nodes[STORE].text, nodes[STORE].length);
    assert(document); return document;
}
static void basic(void) {
    reset(false); struct api_error err = {0};
    json_object *out = vpn_accounts_get(&err); assert(!err.status); public_result(out, 0, false); json_object_put(out);
    no_mutation(); assert(!nodes[PRIVATE].exists);
    out = submit("{\"accounts\":[{\"username\":\"a\",\"password\":\"1\",\"start\":null,\"expires\":null}]}", 0, "");
    char id[33]; strcpy(id, jstr(json_object_array_get_idx(jget(out, "accounts"), 0), "id")); json_object_put(out);
    assert(nodes[PRIVATE].st.st_mode == (S_IFDIR | 0700) && nodes[STORE].st.st_mode == (S_IFREG | 0600));
    assert(mkdir_calls == 1 && chmod_calls == 1 && committed == 1 && sync_calls == 3);
    out = vpn_accounts_get(&err); assert(!err.status); public_result(out, 1, false);
    assert(!strcmp(id, jstr(json_object_array_get_idx(jget(out, "accounts"), 0), "id"))); json_object_put(out);
    char query[64]; assert(snprintf(query, sizeof(query), "{\"id\":\"%s\"}", id) > 0);
    out = reveal(query, &authenticated, 0, ""); assert(!strcmp(jstr(out, "password"), "1")); json_object_put(out);
    assert(committed == 1 && chmod_calls == 1 && mkdir_calls == 1);
    assert(lock_calls == unlock_calls);
}
static void invalid_fields(void) {
    static const char *const cases[] = {
        ${invalidRequests.map(value => cString(JSON.stringify(value))).join(',\n        ')}
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
        reset(false); submit(cases[i], 400, "invalid_vpn_accounts"); no_mutation();
        assert(!nodes[PRIVATE].exists);
    }
    reset(false); random_fail = true;
    submit("{\"accounts\":[{\"username\":\"a\",\"password\":\"SECRET_IN_ERROR\",\"start\":null,\"expires\":null}]}", 500, "vpn_accounts_random_failed");
    no_mutation();
}
static void text_boundaries(void) {
    static const char *const accepted[] = {
        ${[request('x'.repeat(64), 'p'.repeat(128)), request('汉'.repeat(21), '汉'.repeat(42)),
          request('账户', '一'), request(' ', ' '), request('/etc/not-a-path', ' ":#\\/ SECRET_IN_ERROR ')]
    .map(value => cString(JSON.stringify(value))).join(',\n        ')}
    };
    for (size_t i = 0; i < sizeof(accepted) / sizeof(*accepted); i++) {
        reset(false); short_io = true; json_object *out = submit(accepted[i], 0, ""); json_object_put(out);
        json_object *body = json_tokener_parse(accepted[i]), *document = stored();
        json_object *wanted = json_object_array_get_idx(jget(body, "accounts"), 0);
        json_object *row = json_object_array_get_idx(jget(document, "accounts"), 0);
        assert(!strcmp(jstr(row, "password"), jstr(wanted, "password")) && !strcmp(jstr(row, "username"), jstr(wanted, "username")));
        json_object_put(body); json_object_put(document);
    }
    static const unsigned char bad[][5] = {{0xc0,0xaf}, {0xc1,0xbf}, {0xe0,0x80,0xaf},
        {0xed,0xa0,0x80}, {0xf4,0x90,0x80,0x80}, {0xf5,0x80,0x80,0x80}, {0x80}, {0xc2}, {0xe2,0x82}};
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
        json_object *value = json_object_new_string((const char *)bad[i]); assert(value && !va_text(value, 128)); json_object_put(value);
    }
}
static void times(void) {
    static const char *const rejected[] = {
        ${invalidTimes.map(value => cString(JSON.stringify(value))).join(',\n        ')},
        "{\"accounts\":[{\"username\":\"a\",\"password\":\"1\",\"start\":0.0,\"expires\":null}]}",
        "{\"accounts\":[{\"username\":\"a\",\"password\":\"1\",\"start\":null,\"expires\":1e0}]}",
        "{\"accounts\":[{\"username\":\"a\",\"password\":\"1\",\"start\":18446744073709551615,\"expires\":null}]}"
    };
    for (size_t i = 0; i < sizeof(rejected) / sizeof(*rejected); i++) {
        reset(false); submit(rejected[i], 400, "invalid_vpn_accounts"); no_mutation();
    }
    static const char *const accepted[] = {
        ${[[null, null], [0, null], [4102444800, null], [null, 0], [null, 4102444800], [0, 1], [0, 4102444800], [4102444799, 4102444800]]
    .map(([start, expires]) => cString(JSON.stringify(request('a', '1', start, expires)))).join(',\n        ')}
    };
    for (size_t i = 0; i < sizeof(accepted) / sizeof(*accepted); i++) {
        reset(false); json_object *out = submit(accepted[i], 0, ""); json_object_put(out);
    }
}
static void stable_ids(void) {
    const char *change = "{\"accounts\":[{\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"username\":\"renamed\",\"start\":0,\"expires\":4102444800}]}";
    reset(true); json_object *out = submit(change, 0, ""); json_object_put(out);
    json_object *document = stored(), *row = json_object_array_get_idx(jget(document, "accounts"), 0);
    assert(!strcmp(jstr(row, "id"), old_id) && !strcmp(jstr(row, "password"), old_password)); json_object_put(document);
    char before[R3G_MAX_BODY + 128]; strcpy(before, nodes[STORE].text);
    submit("{\"accounts\":[{\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"username\":\"renamed\",\"password\":\"\",\"start\":null,\"expires\":null}]}", 400, "invalid_vpn_accounts");
    assert(!strcmp(nodes[STORE].text, before) && committed == 1);
    out = submit("{\"accounts\":[{\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"username\":\"renamed\",\"password\":\"0\",\"start\":null,\"expires\":null}]}", 0, ""); json_object_put(out);
    document = stored(); row = json_object_array_get_idx(jget(document, "accounts"), 0);
    assert(!strcmp(jstr(row, "id"), old_id) && !strcmp(jstr(row, "password"), "0")); json_object_put(document);
    out = submit("{\"accounts\":[]}", 0, ""); json_object_put(out);
    submit(change, 400, "invalid_vpn_accounts");
    out = submit("{\"accounts\":[{\"username\":\"renamed\",\"password\":\"1\",\"start\":null,\"expires\":null}]}", 0, "");
    assert(strcmp(jstr(json_object_array_get_idx(jget(out, "accounts"), 0), "id"), old_id)); json_object_put(out);

    reset(true); forced_random = old_id;
    submit("{\"accounts\":[{\"username\":\"new\",\"password\":\"1\",\"start\":null,\"expires\":null}]}", 500, "vpn_accounts_random_failed");
    assert(random_calls == 8); same_original(); no_mutation();
    reset(true);
    submit("{\"accounts\":[{\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"username\":\"a\",\"start\":null,\"expires\":null},{\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"username\":\"b\",\"start\":null,\"expires\":null}]}", 400, "invalid_vpn_accounts");
    no_mutation(); same_original();
}
static void maximum(void) {
    reset(false);
    json_object *body = json_object_new_object(), *rows = json_object_new_array();
    assert(json_object_object_add(body, "accounts", rows) == 0);
    char username[65], password[129]; memset(password, '\\', 128); password[128] = 0;
    for (unsigned i = 0; i < 32; i++) {
        memset(username, '"', 64); username[0] = (char)('A' + i); username[64] = 0;
        json_object *row = json_object_new_object();
        add_string(row, "username", username); add_string(row, "password", password);
        json_object_object_add(row, "start", json_object_new_int64(0));
        json_object_object_add(row, "expires", json_object_new_int64(4102444800LL));
        json_object_array_add(rows, row);
    }
    struct api_error err = {0}; json_object *out = vpn_accounts_set(body, &authenticated, &err);
    assert(out && !err.status && nodes[STORE].length <= R3G_MAX_BODY); public_result(out, 32, true);
    json_object *document = stored(); assert(json_object_array_length(jget(document, "accounts")) == 32);
    json_object_put(out); json_object_put(body); json_object_put(document);
    out = vpn_accounts_get(&err); assert(!err.status); public_result(out, 32, false); json_object_put(out);
}
static void corruption(void) {
    static const char *const bad[] = {
        "{broken", "{}", "{\"accounts\":[],\"accounts\":[]}",
        "{\"accounts\":[],\"acco\\u0075nts\":[]}",
        "{\"accounts\":[],\"unknown\":false}",
        "{\"accounts\":[{\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"username\":\"old\",\"password\":\"first\",\"pass\\u0077ord\":\"second\",\"start\":null,\"expires\":null}]}",
        "{\"accounts\":[{\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"username\":\"old\",\"start\":null,\"expires\":null}]}",
        "{\"accounts\":[{\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"username\":\"old\",\"password\":\"\",\"start\":null,\"expires\":null}]}",
        "{\"accounts\":[{\"id\":\"INVALID\",\"username\":\"old\",\"password\":\"1\",\"start\":null,\"expires\":null}]}",
        "{\"accounts\":[{\"username\":\"old\",\"password\":\"1\",\"start\":null,\"expires\":null}]}",
        "{\"accounts\":[{\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"username\":\"old\",\"password\":\"a\\nb\",\"start\":null,\"expires\":null}]}",
        "{\"accounts\":[{\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"username\":\"old\",\"password\":\"1\",\"start\":0,\"expires\":0}]}",
        "{\"accounts\":[{\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"username\":\"old\",\"password\":\"1\",\"start\":null,\"expires\":null},{\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"username\":\"other\",\"password\":\"2\",\"start\":null,\"expires\":null}]}"
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
        reset(true); put_bytes(STORE, bad[i], strlen(bad[i])); struct api_error err = {0};
        expect_error(vpn_accounts_get(&err), &err, 500, "vpn_accounts_invalid_file");
        submit("{\"accounts\":[]}", 500, "vpn_accounts_invalid_file"); no_mutation();
        assert(nodes[STORE].length == strlen(bad[i]) && !memcmp(nodes[STORE].text, bad[i], strlen(bad[i])));
        assert(!random_calls);
    }
    static const char binary[][20] = {"{\"accounts\":[]}\0x", "{\"accounts\":\"\xc0\xaf\"}"};
    for (size_t i = 0; i < 2; i++) {
        reset(true); put_bytes(STORE, binary[i], i ? strlen(binary[i]) : 17);
        submit("{\"accounts\":[]}", 500, "vpn_accounts_invalid_file"); no_mutation();
    }
    assert(!parse_json_request("{\"id\":\"a\",\"id\":\"b\"}", strlen("{\"id\":\"a\",\"id\":\"b\"}")));
}
static void permissions(void) {
    enum node_id ids[] = {ROOT, ETC, PRIVATE, STORE, STORE, STORE, PRIVATE, STORE, ETC, ROOT};
    unsigned modes[] = {S_IFDIR | 0777, S_IFDIR | 0775, S_IFDIR | 0755, S_IFREG | 0644,
        S_IFLNK | 0600, S_IFDIR | 0600, S_IFLNK | 0700, 0010000 | 0600, S_IFLNK | 0755, S_IFLNK | 0755};
    for (size_t i = 0; i < sizeof(ids) / sizeof(*ids); i++) {
        reset(true); nodes[ids[i]].st.st_mode = modes[i]; struct api_error err = {0};
        const char *code = ids[i] == STORE ? "vpn_accounts_invalid_file" : "vpn_accounts_storage_unsafe";
        expect_error(vpn_accounts_get(&err), &err, 500, code);
        submit("{\"accounts\":[]}", 500, code); no_mutation(); same_original();
        assert(nodes[ids[i]].st.st_mode == modes[i]);
    }
    for (enum node_id id = ROOT; id <= STORE; id++) {
        reset(true); nodes[id].st.st_uid = 1;
        submit("{\"accounts\":[]}", 500, id == STORE ? "vpn_accounts_invalid_file" : "vpn_accounts_storage_unsafe");
        no_mutation(); same_original(); assert(nodes[id].st.st_uid == 1);
    }
    reset(true); nodes[STORE].st.st_nlink = 2;
    submit("{\"accounts\":[]}", 500, "vpn_accounts_invalid_file"); no_mutation(); same_original();
}
static void atomic_failures(void) {
    for (unsigned fault = 0; fault < 7; fault++) {
        reset(true);
        if (fault == 0) write_fail = true;
        if (fault == 1) chmod_fail = true;
        if (fault == 2) file_sync_fail = true;
        if (fault == 3) rename_fail = true;
        if (fault == 4) directory_sync_fail = true;
        if (fault == 5) close_after_commit = true;
        if (fault == 6) partial_then_fail = true;
        bool replaced = fault == 4 || fault == 5;
        submit("{\"accounts\":[]}", 500, replaced ? "commit_failed_may_be_applied" : "vpn_accounts_write_failed");
        if (!replaced) same_original(); else assert(!strcmp(nodes[STORE].text, "{\"accounts\":[]}"));
        assert(!nodes[TEMPORARY].exists && committed == (unsigned)replaced);
    }
    reset(true); write_fail = cleanup_fail = true;
    submit("{\"accounts\":[]}", 500, "vpn_accounts_cleanup_failed"); same_original();
    assert(nodes[TEMPORARY].exists && nodes[TEMPORARY].st.st_mode == (S_IFREG | 0600));
    reset(true); temp_stat_fail = true;
    submit("{\"accounts\":[]}", 500, "vpn_accounts_cleanup_failed"); same_original(); assert(!unlink_calls);
}
static void changed_paths(void) {
    reset(true); replace_destination = true;
    submit("{\"accounts\":[]}", 500, "vpn_accounts_write_failed");
    assert(!strcmp(nodes[STORE].text, "UNKNOWN_DESTINATION") && !rename_calls && !nodes[TEMPORARY].exists);
    reset(true); replace_temporary = true;
    submit("{\"accounts\":[]}", 500, "vpn_accounts_cleanup_failed");
    same_original(); assert(!strcmp(nodes[INTRUDER].text, "UNKNOWN_CANDIDATE") && !unlink_calls && !rename_calls);
    reset(true); forced_random = "cccccccccccccccccccccccccccccccc";
    put_bytes(TEMPORARY, "UNKNOWN_EXISTING_CANDIDATE", 26);
    submit("{\"accounts\":[]}", 500, "vpn_accounts_write_failed");
    same_original(); assert(!strcmp(nodes[TEMPORARY].text, "UNKNOWN_EXISTING_CANDIDATE") && !unlink_calls && !chmod_calls);
}
static void authorization(void) {
    reset(false); struct api_error err = {0}; json_object *body = json_tokener_parse("{\"accounts\":[]}");
    expect_error(vpn_accounts_set(body, NULL, &err), &err, 401, "auth_required");
    memset(authenticated.id, 'A', 64); err = (struct api_error){0};
    expect_error(vpn_accounts_set(body, &authenticated, &err), &err, 401, "auth_required");
    memset(authenticated.id, 'a', 65); err = (struct api_error){0};
    expect_error(vpn_accounts_set(body, &authenticated, &err), &err, 401, "auth_required");
    assert(!lock_calls && !open_calls); no_mutation(); json_object_put(body);
    reset(false); lock_fail = true; err = (struct api_error){0};
    expect_error(vpn_accounts_get(&err), &err, 503, "busy"); submit("{\"accounts\":[]}", 503, "busy");
    assert(!unlock_calls && !open_calls); no_mutation();
    for (unsigned fault = 0; fault < 5; fault++) {
        reset(false); pending = fault == 0; reboot = fault == 1; reboot_error = fault == 2;
        maintenance_pending = fault == 3; maintenance_on_lock = fault == 4;
        submit("{\"accounts\":[]}", fault == 2 ? 500 : 409,
            fault == 2 ? "vpn_accounts_state_failed" : (fault >= 3 ? "maintenance_pending" : "apply_pending"));
        no_mutation(); assert(!open_calls && lock_calls == 1 && unlock_calls == 1);
        assert(maintenance_calls == 1 && (fault < 3 || !apply_calls));
    }
    reset(true); maintenance_pending = pending = reboot = true; err = (struct api_error){0};
    json_object *out = vpn_accounts_get(&err); assert(!err.status); public_result(out, 1, false); json_object_put(out);
    no_mutation(); same_original(); assert(!maintenance_calls);
}
static void reveal_boundaries(void) {
    const char *query = "{\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}";
    reset(true); json_object *out = reveal(query, NULL, 401, "auth_required"); assert(!out && !lock_calls);
    memset(authenticated.id, 'a', 65); reveal(query, &authenticated, 401, "auth_required"); assert(!lock_calls);
    static const char *const invalid[] = {
        "{}", "null", "[]", "{\"id\":null}", "{\"id\":1}", "{\"id\":\"../etc/shadow\"}",
        "{\"id\":\"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\"}",
        "{\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"password\":\"SECRET_IN_ERROR\"}",
        "{\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"path\":\"/etc/shadow\"}"
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); i++) {
        reset(true); reveal(invalid[i], &authenticated, 400, "invalid_vpn_accounts");
        assert(!lock_calls && !open_calls); no_mutation(); same_original();
    }
    reset(true); lock_fail = true; reveal(query, &authenticated, 503, "busy"); no_mutation(); assert(!open_calls);
    reset(true); reveal("{\"id\":\"ffffffffffffffffffffffffffffffff\"}", &authenticated, 404, "vpn_account_not_found");
    no_mutation(); same_original();
    reset(false); reveal(query, &authenticated, 404, "vpn_account_not_found"); no_mutation(); assert(!nodes[PRIVATE].exists);
    reset(true); maintenance_pending = pending = reboot = true; out = reveal(query, &authenticated, 0, "");
    assert(!strcmp(jstr(out, "id"), old_id) && !strcmp(jstr(out, "password"), old_password)); json_object_put(out);
    no_mutation(); same_original(); assert(lock_calls == unlock_calls && !apply_calls && !maintenance_calls);
    struct api_error err = {0}; out = vpn_accounts_get(&err); assert(!err.status); public_result(out, 1, false); json_object_put(out);
    reset(true); nodes[STORE].st.st_mode = S_IFREG | 0644;
    reveal(query, &authenticated, 500, "vpn_accounts_invalid_file"); no_mutation(); same_original();
}
${additionalSource}
int main(int argc, char **argv) {
    assert(argc == 2);
    if (!strcmp(argv[1], "basic")) basic();
    else if (!strcmp(argv[1], "invalid-fields")) invalid_fields();
    else if (!strcmp(argv[1], "text-boundaries")) text_boundaries();
    else if (!strcmp(argv[1], "times")) times();
    else if (!strcmp(argv[1], "stable-ids")) stable_ids();
    else if (!strcmp(argv[1], "maximum")) maximum();
    else if (!strcmp(argv[1], "corruption")) corruption();
    else if (!strcmp(argv[1], "permissions")) permissions();
    else if (!strcmp(argv[1], "atomic-failures")) atomic_failures();
    else if (!strcmp(argv[1], "changed-paths")) changed_paths();
    else if (!strcmp(argv[1], "authorization")) authorization();
    else if (!strcmp(argv[1], "reveal")) reveal_boundaries();
    ${additionalScenarios.map(([scenario, entry]) => `else if (!strcmp(argv[1], ${cString(scenario)})) ${entry}();`).join('\n    ')}
    else assert(0);
    return 0;
}
`;
}

export async function runVpnAccountsFixture(t, source, scenarios) {
  const win = process.platform === 'win32';
  const tools = path.join(process.env.LOCALAPPDATA || '', 'Temp/opencode/r3g-tools');
  const prefix = path.join(tools, 'staging-win');
  const compiler = win ? path.join(tools, 'zig-x86_64-windows-0.14.1/zig.exe') : 'cc';
  const library = path.join(prefix, 'lib/libjson-c.a');
  const pkg = !win && spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
  if (win ? !fs.existsSync(compiler) || !fs.existsSync(library)
    : pkg.status !== 0 || spawnSync(compiler, ['--version']).status !== 0) {
    return t.skip('Requires an existing host C compiler and real json-c development library.');
  }
  const temp = win ? path.dirname(tools) : os.tmpdir();
  const cwd = fs.mkdtempSync(path.join(temp, 'r3g-vpn-accounts-'));
  const file = path.join(cwd, 'test_vpn_accounts_fixture.c');
  const exe = path.join(cwd, win ? 'test_vpn_accounts_fixture.exe' : 'test_vpn_accounts_fixture');
  const run = (cmd, args) => {
    const result = spawnSync(cmd, args, { cwd, encoding: 'utf8', timeout: 90000, windowsHide: true });
    assert.ifError(result.error);
    assert.equal(result.status, 0, `${cmd} (${result.signal ?? 'exit'}):\n${result.stdout}${result.stderr}`);
  };
  try {
    fs.writeFileSync(file, source);
    const flags = ['-std=c99', '-Wall', '-Wextra', '-Werror', '-I', src, file,
      path.join(src, 'request.c'), path.join(src, 'json_util.c'), '-o', exe];
    if (win) run(compiler, ['cc', '-target', 'x86_64-windows-gnu', ...flags, '-I', path.join(prefix, 'include'), library]);
    else run(compiler, [...flags, ...pkg.stdout.trim().split(/\s+/)]);
    for (const [scenario, description] of scenarios) await t.test(description, () => run(exe, [scenario]));
  } finally {
    for (const output of [file, exe, exe.replace(/\.exe$/, '.pdb')]) {
      if (fs.existsSync(output) && fs.statSync(output).isFile()) fs.unlinkSync(output);
    }
    if (!fs.readdirSync(cwd).length) fs.rmdirSync(cwd);
  }
}

// The name regressions import the same closed memory fixture. Register this
// suite only when it is the requested Node test entry, not on that import.
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  test('VPN account module keeps fixed private paths and does not change administrator-password policy', () => {
    const source = load('vpn_accounts.c');
    const header = load('vpn_accounts.h');
    assert.match(source, /#define VA_DIRECTORY "r3g-ui"/);
    assert.match(source, /#define VA_FILE "vpn-accounts\.json"/);
    assert.match(source, /mkdirat\(store->parent, VA_DIRECTORY, 0700\)/);
    assert.match(source, /fchmod\(fd, 0600\)/);
    assert.match(source, /O_EXCL \| O_NOFOLLOW \| O_CLOEXEC, 0600/);
    assert.match(source, /parse_json_request\(text, used\)/);
    assert.match(source, /maintenance_is_pending\(\)/);
    assert.match(source, /apply_is_pending\(\) \|\| lstat\(R3G_RUNTIME "\/reboot"/);
    assert.doesNotMatch(source, /\b(?:v_password|v_wifi_key|run_command|system|execve|printf|puts|syslog)\s*\(/);
    assert.match(header, /json_object \*vpn_accounts_reveal\(json_object \*body, const struct session \*s,/);
    assert.match(header, /HTTPS, CSRF, X-R3G-Request and no-store/);
  });

  test('VPN accounts: real json-c with memory-only filesystem and lock boundaries', async t =>
    runVpnAccountsFixture(t, fixtureSource(), [
      ['basic', 'accepts one-byte credentials and returns only password_set outside explicit reveal'],
      ['invalid-fields', 'rejects empty values, controls, unsafe IDs, client-selected IDs, duplicates and unknown fields'],
      ['text-boundaries', 'counts UTF-8 bytes, preserves spaces and punctuation, rejects malformed UTF-8'],
      ['times', 'requires nullable integer times in 0..2100 with strictly ordered non-null bounds'],
      ['stable-ids', 'keeps server IDs and omitted passwords, rejects clearing, duplicates and ID reuse'],
      ['maximum', 'round-trips 32 maximum-length escape-heavy accounts within the strict parser limit'],
      ['corruption', 'refuses corrupt or duplicate-key stored JSON without silently resetting it'],
      ['permissions', 'refuses unsafe ancestors, symlinks, non-regular files, hard links and incorrect 0700/0600 ownership'],
      ['atomic-failures', 'reports write, cleanup and post-rename durability failures without discarding the prior file'],
      ['changed-paths', 'does not overwrite or unlink substituted destinations and candidates'],
      ['authorization', 'requires a session, serializes through the global lock and blocks writes during pending operations'],
      ['reveal', 'reveals only one existing ID after session checks; malformed requests cannot change passwords'],
    ]));
}
