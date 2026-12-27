// SPDX-License-Identifier: GPL-2.0-only
// These are source contracts and fault-injection unit tests, NOT CGI integration.
// Selected C functions are compiled verbatim; every filesystem/process/environment
// syscall they can reach is replaced by an in-memory double. json-c is real.
// Client configuration loading/freeing are explicit doubles, NOT libuci tests.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const SRC = path.join(ROOT, 'package/r3g-ui/src');
const read = name => fs.readFileSync(path.join(SRC, name), 'utf8');
const util = read('util.c');
const auth = read('auth.c');
const status = read('status.c');
const main = read('main.c');
const header = read('r3g.h');
const validate = read('validate.c');
const jsonUtil = read('json_util.c');

// Mask comments and quoted strings without moving delimiters in the source.
const mask = source => source.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'/g,
  value => value.replace(/[^\n]/g, ' '));
function block(source, expression) {
  const masked = mask(source);
  const match = expression.exec(masked);
  assert(match, `Missing C block ${expression}`);
  const start = source.lastIndexOf('\n', match.index) + 1;
  const opening = masked.indexOf('{', match.index);
  let depth = 0;
  for (let i = opening; i < masked.length; i++) {
    if (masked[i] === '{') depth++;
    else if (masked[i] === '}' && --depth === 0) return source.slice(start, i + 1);
  }
  assert.fail(`Unclosed C block ${expression}`);
}
const fn = (source, name) => block(source, new RegExp(`\\b${name}\\s*\\([^;{}]*\\)\\s*\\{`));
const structure = (source, name) => block(source, new RegExp(`\\bstruct\\s+${name}\\s*\\{`)) + ';';
const define = (source, name) => {
  const match = new RegExp(`^#define[ \\t]+${name}[ \\t]+[^\\r\\n]+`, 'm').exec(source);
  assert(match, `Missing constant ${name}`);
  return match[0];
};
const deviceIpv6BindingState = /^static char device_ipv6_server_bindings\[2\]\[32\];\r?\nstatic size_t device_ipv6_server_binding_count;\r?\nstatic bool device_ipv6_server_config_available;/m.exec(status);
assert(deviceIpv6BindingState, 'Missing device IPv6 server binding state declarations');
const clientLimits = block(status, /\benum\s*\{\s*MAX_CLIENT_CONFIG_BYTES\b/) + ';';

test('root authentication stays on the platform verifier and rejects locked/empty credentials', () => {
  const verifier = fn(auth, 'password_verify');
  assert.match(verifier, /crypt_r\(password, hash, data\)/);
  assert.match(verifier, /if \(!\*hash \|\| hash\[0\] == '!' \|\| hash\[0\] == '\*'\) return 0/);
  assert.match(fn(auth, 'auth_setup'), /image\.hash_start != image\.hash_end/);
  assert.match(fn(auth, 'auth_change_password'), /password_verify\(current, hash\)/);
  assert.match(fn(auth, 'shadow_read'), /O_NOFOLLOW \| O_NONBLOCK \| O_CLOEXEC/);
  assert.match(fn(auth, 'auth_load'), /!shadow_unlocked\(&image\)/);
});

test('LAN policy uses committed UCI and temporary aliases are pending-only', () => {
  const policy = fn(auth, 'lan_policy_load');
  assert.match(policy, /uci_load\(ctx, "\/etc\/config\/network"/);
  assert.match(policy, /uci_load\(ctx, "\/etc\/config\/system"/);
  assert.doesNotMatch(policy, /uci_load\(ctx, "(?:network|system)"/);
  const rollback = fn(auth, 'rollback_address');
  assert(rollback.indexOf('!apply_is_pending()') < rollback.indexOf('getifaddrs('));
  assert.match(rollback, /strcmp\(it->ifa_name, policy->device\)/);
  assert.match(fn(main, 'main'), /post && !secure_equal\(session\.csrf, env\("HTTP_X_CSRF_TOKEN"\)\)/);
});

test('telemetry input and log truncation have explicit backend bounds', () => {
  const leases = fn(status, 'clients');
  assert.match(leases, /O_RDONLY \| O_NOFOLLOW \| O_NONBLOCK \| O_CLOEXEC/);
  assert.match(leases, /!S_ISREG\(st\.st_mode\)/);
  assert.match(leases, /MAX_LEASE_BYTES\s*=\s*256\s*\*\s*1024/);
  assert.match(leases, /MAX_LEASE_LINES\s*=\s*4096/);
  assert.match(leases, /count < 256/);
  assert.match(leases, /bytes < MAX_LEASE_BYTES/);
  const logs = fn(status, 'logs_get');
  assert.match(logs, /result && result != -2/);
  assert.match(logs, /strrchr\(buffer, '\\n'\)/);
  assert.match(logs, /add_bool\(out, "truncated", result == -2\)/);
});

test('client metadata snapshots only fixed committed paths and unlocks before strict libuci import', () => {
  const load = fn(status, 'client_config_load');
  assert.deepEqual([...load.matchAll(/client_config_read\("([^"]+)"/g)].map(match => match[1]),
    ['/etc/config/dhcp', '/etc/config/network']);
  assert.deepEqual([...load.matchAll(/client_config_unchanged\("([^"]+)"/g)].map(match => match[1]),
    ['/etc/config/dhcp', '/etc/config/network']);
  const lock = load.indexOf('int lock = global_lock()');
  const firstRead = load.indexOf('client_config_read(');
  const lastRecheck = load.lastIndexOf('client_config_unchanged(');
  const unlock = load.indexOf('global_unlock(lock)');
  const context = load.indexOf('uci_alloc_context()');
  const importing = load.indexOf('client_config_import(');
  assert(lock >= 0 && lock < firstRead && firstRead < lastRecheck && lastRecheck < unlock);
  assert(unlock < context && context < importing);
  assert.equal((load.match(/\bglobal_lock\(\)/g) || []).length, 1);
  assert.equal((load.match(/\bglobal_unlock\(lock\)/g) || []).length, 1);
  assert.doesNotMatch(mask(load.slice(lock, unlock)), /\b(?:uci_\w+|client_config_import|client_servers|client_reservations)\s*\(/);
  assert.match(load, /if \(lock < 0\) return NULL/);
  assert.match(load, /config->ctx->flags \|= UCI_FLAG_STRICT/);
  assert.match(load, /!client_config_bounded\(dhcp\) \|\| !client_config_bounded\(network\)/);
  assert.doesNotMatch(load, /\buci_(?:load|set_confdir|set_savedir)\s*\(/);
  const importingFunction = fn(status, 'client_config_import');
  assert.match(importingFunction, /fmemopen\(text, strlen\(text\), "r"\)/);
  assert.match(importingFunction, /uci_import\(ctx, stream, name, package, true\) == UCI_OK/);
});

test('client config snapshots have 256 KiB no-follow bounds and stable-file identity checks', () => {
  assert.match(clientLimits, /MAX_CLIENT_CONFIG_BYTES\s*=\s*256\s*\*\s*1024/);
  assert.match(clientLimits, /MAX_CLIENT_CONFIG_SECTIONS\s*=\s*4096/);
  assert.match(clientLimits, /MAX_CLIENT_SERVERS\s*=\s*32/);
  assert.match(clientLimits, /MAX_CLIENT_RESERVATIONS\s*=\s*256/);
  const snapshot = fn(status, 'client_config_read');
  assert.match(snapshot, /open\(path, O_RDONLY \| O_NOFOLLOW \| O_NONBLOCK \| O_CLOEXEC\)/);
  assert.match(snapshot, /!S_ISREG\(image->st_mode\) \|\| image->st_size <= 0/);
  assert.match(snapshot, /image->st_size > MAX_CLIENT_CONFIG_BYTES/);
  assert.match(snapshot, /while \(used < size\)/);
  assert.match(snapshot, /read\(fd, buffer \+ used, size - used\)/);
  assert.match(snapshot, /read\(fd, &extra, 1\)/);
  assert.match(snapshot, /memchr\(buffer, '\\0', size\)/);
  assert.match(snapshot, /!client_config_same\(image, &after\) \|\| !client_config_unchanged\(path, image\)/);
  assert.match(fn(status, 'client_config_unchanged'), /lstat\(path, &after\) == 0 && client_config_same\(before, &after\)/);
  const same = fn(status, 'client_config_same');
  for (const field of ['st_dev', 'st_ino', 'st_size', 'st_mtim.tv_sec', 'st_mtim.tv_nsec', 'st_ctim.tv_sec', 'st_ctim.tv_nsec']) {
    assert(same.includes(`before->${field} == after->${field}`), `Snapshot identity must compare ${field}`);
  }
  assert.match(fn(status, 'client_config_bounded'), /\+\+count > MAX_CLIENT_CONFIG_SECTIONS/);
  assert.match(fn(status, 'client_servers'), /config->server_count >= MAX_CLIENT_SERVERS/);
  assert.match(fn(status, 'client_reservation_add'), /config->reservation_count >= MAX_CLIENT_RESERVATIONS/);
});

function harnessSource() {
  return String.raw`
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <time.h>
#include <json-c/json.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#define strcasecmp _stricmp
/* Windows RPC headers reserve this word; the Linux source uses a field name. */
#ifdef interface
#undef interface
#endif
#else
#include <arpa/inet.h>
#include <strings.h>
#endif

/* Deliberately not POSIX ABI shims: these are isolated behavioral doubles. */
#define ssize_t contract_ssize_t
#define pid_t contract_pid_t
typedef long contract_ssize_t;
typedef int contract_pid_t;
#define pollfd contract_pollfd
struct pollfd { int fd; short events, revents; };
struct contract_stat { unsigned st_mode, st_uid, st_nlink; long long st_size; };
#define stat contract_stat
#ifndef O_RDONLY
#define O_RDONLY 0
#define O_RDWR 2
#define O_CREAT 64
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0x10000
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0x20000
#endif
#ifndef O_NONBLOCK
#define O_NONBLOCK 0x40000
#endif
#define S_ISREG(mode) (((mode) & 0170000) == 0100000)
#define F_SETFL 1
#define LOCK_EX 1
#define LOCK_NB 2
#define LOCK_UN 4
#undef WNOHANG
#undef WIFEXITED
#undef WEXITSTATUS
#define WNOHANG 1
#define WIFEXITED(status) (((status) & 255) == 0)
#define WEXITSTATUS(status) (((status) >> 8) & 255)
#ifndef POLLIN
#define POLLIN 1
#endif
#ifndef POLLHUP
#define POLLHUP 2
#endif
#define SIGKILL 9
#define STDIN_FILENO 0
#define STDOUT_FILENO 1
#define STDERR_FILENO 2
#define R3G_LOCK "/not-a-real-file"
#ifndef IFNAMSIZ
#define IFNAMSIZ 16
#endif
${define(header, 'R3G_SESSION_IDLE')}
${define(header, 'R3G_SESSION_MAX')}
${define(auth, 'AUTH_COOKIE')}
${define(auth, 'AUTH_JSON_MAX')}
${structure(header, 'api_error')}
${structure(header, 'session')}
${structure(auth, 'lan_policy')}
${clientLimits}
${structure(status, 'client_server')}
${structure(status, 'client_reservation')}
${structure(status, 'client_config')}
${deviceIpv6BindingState[0]}
${fn(jsonUtil, 'set_error')}
${fn(jsonUtil, 'jget')}
${fn(jsonUtil, 'jstr')}
${fn(jsonUtil, 'add_string')}
${fn(jsonUtil, 'add_int')}
${fn(validate, 'v_ipv4')}
${fn(validate, 'v_netmask')}
${fn(validate, 'v_lan_pair')}
${fn(validate, 'v_mac')}

enum mode { NORMAL, NONZERO, SIGNALED, FLOOD, HOLD_OPEN, FCNTL_ERROR,
            READ_ERROR, WAIT_ERROR, POLL_ERROR, START_CLOCK_ERROR,
            LATER_CLOCK_ERROR, READ_INTERRUPTED, WAIT_INTERRUPTED,
            CLOSE_ERROR, STAT_ERROR, BUSY_LOCK, LOCK_CLOCK_ERROR,
            OPEN_ERROR, FDOPEN_ERROR };
static struct {
    enum mode mode;
    const char *payload;
    size_t length, cursor;
    unsigned reads, clocks, polls, waits, sleeps, forks, group_kills, child_kills;
    unsigned closes, flocks, file_mode, uid, links, open_flags, line_reads, byte_reads;
    unsigned client_loads, client_frees;
    long long file_size;
    bool reaped;
} state;
static struct client_config client_fixture;
static bool client_fixture_available;
static unsigned checks;
#define CHECK(expr) do { checks++; if (!(expr)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #expr); exit(1); } } while (0)
static void reset(enum mode mode, const char *text, size_t length)
{
    memset(&state, 0, sizeof(state));
    memset(&client_fixture, 0, sizeof(client_fixture));
    client_fixture_available = false;
    state.mode = mode; state.payload = text; state.length = length;
    state.file_mode = 0100600; state.links = 1; state.file_size = (long long)length;
}
static long long mock_monotime(void)
{
    state.clocks++;
    if (state.mode == START_CLOCK_ERROR ||
        (state.mode == LATER_CLOCK_ERROR && state.clocks > 1) ||
        (state.mode == LOCK_CLOCK_ERROR && state.flocks)) return 0;
    if (state.mode == FLOOD) return 100 + state.reads;
    if (state.mode == HOLD_OPEN) return 100 + state.polls + state.sleeps;
    if (state.mode == BUSY_LOCK) return 100 + state.flocks;
    return 100;
}
static int mock_open(const char *name, int flags, ...)
{
    (void)name; state.open_flags = (unsigned)flags;
    if (state.mode == OPEN_ERROR) { errno = ENOENT; return -1; }
    return 80;
}
static int mock_fstat(int fd, struct stat *st)
{
    (void)fd;
    if (state.mode == STAT_ERROR) { errno = EIO; return -1; }
    st->st_mode = state.file_mode; st->st_uid = state.uid; st->st_nlink = state.links;
    st->st_size = state.file_size;
    return 0;
}
static int mock_close(int fd)
{ (void)fd; state.closes++; return state.mode == CLOSE_ERROR ? -1 : 0; }
static ssize_t mock_read(int fd, void *out, size_t capacity)
{
    (void)fd; state.reads++;
    if (state.mode == FLOOD && state.reads < 200) {
        memset(out, 'x', capacity); return (ssize_t)capacity;
    }
    if (state.mode == READ_ERROR) { errno = EIO; return -1; }
    if (state.mode == HOLD_OPEN || state.mode == POLL_ERROR || state.mode == WAIT_ERROR ||
        state.mode == LATER_CLOCK_ERROR || state.mode == FLOOD) { errno = EAGAIN; return -1; }
    if (state.mode == READ_INTERRUPTED && state.reads == 1) { errno = EINTR; return -1; }
    size_t take = state.length - state.cursor;
    if (take > capacity) take = capacity;
    if (take) memcpy(out, state.payload + state.cursor, take);
    state.cursor += take;
    return (ssize_t)take;
}
static int mock_pipe2(int fds[2], int flags)
{ (void)flags; fds[0] = 80; fds[1] = 81; return 0; }
static pid_t mock_fork(void) { state.forks++; return 413; }
static int mock_setpgid(pid_t pid, pid_t group) { (void)pid; (void)group; return 0; }
static int mock_dup2(int fd, int target) { (void)fd; return target; }
static int mock_execve(const char *file, char *const args[], char *const env[])
{ (void)file; (void)args; (void)env; CHECK(false); return -1; }
static void mock_exit(int code) { (void)code; CHECK(false); exit(2); }
static int mock_fcntl(int fd, int operation, int flags)
{
    (void)fd; (void)operation; (void)flags;
    if (state.mode == FCNTL_ERROR) { errno = EIO; return -1; }
    return 0;
}
static pid_t mock_waitpid(pid_t pid, int *status, int options)
{
    state.waits++;
    if (state.mode == WAIT_ERROR) { errno = ECHILD; return -1; }
    if (state.mode == WAIT_INTERRUPTED && state.waits == 1) { errno = EINTR; return -1; }
    if (options == WNOHANG && (state.mode == HOLD_OPEN || state.mode == FCNTL_ERROR ||
        state.mode == READ_ERROR || state.mode == POLL_ERROR || state.mode == FLOOD ||
        state.mode == LATER_CLOCK_ERROR || state.cursor < state.length)) {
        if (state.mode != HOLD_OPEN) return 0;
    }
    *status = state.mode == NONZERO ? 17 << 8 : (state.mode == SIGNALED ? SIGKILL : 0);
    state.reaped = true;
    return pid;
}
static int mock_kill(pid_t pid, int signal)
{
    CHECK(signal == SIGKILL);
    if (pid == -413) state.group_kills++; else { CHECK(pid == 413); state.child_kills++; }
    return 0;
}
static int mock_poll(struct pollfd *fds, unsigned count, int timeout)
{
    (void)fds; (void)count; (void)timeout; state.polls++;
    if (state.mode == POLL_ERROR) { errno = EIO; return -1; }
    return 0;
}
static int mock_nanosleep(const struct timespec *delay, struct timespec *remaining)
{ (void)delay; (void)remaining; state.sleeps++; return 0; }
static unsigned mock_geteuid(void) { return 0; }
static int mock_flock(int fd, int operation)
{
    (void)fd; state.flocks++;
    if (operation != LOCK_UN && (state.mode == BUSY_LOCK || state.mode == LOCK_CLOCK_ERROR)) {
        errno = EAGAIN; return -1;
    }
    return 0;
}
#define monotime mock_monotime
#define open mock_open
#define read mock_read
#define close mock_close
#define fstat mock_fstat
#define pipe2 mock_pipe2
#define fork mock_fork
#define setpgid mock_setpgid
#define dup2 mock_dup2
#define execve mock_execve
#define _exit mock_exit
#define fcntl mock_fcntl
#define waitpid mock_waitpid
#define kill mock_kill
#define poll mock_poll
#define nanosleep mock_nanosleep
#define geteuid mock_geteuid
#define flock mock_flock
${fn(util, 'read_text')}
${fn(util, 'global_lock')}
${fn(util, 'global_unlock')}
${fn(util, 'run_command')}
${define(util, 'UBUS_JSON_CAPACITY')}
${define(util, 'UBUS_JSON_DEPTH')}
${structure(util, 'ubus_json_scan')}
${fn(util, 'ubus_utf8_valid')}
${fn(util, 'ubus_json_ws')}
${fn(util, 'ubus_json_hex4')}
${fn(util, 'ubus_json_string')}
${fn(util, 'ubus_json_scalar')}
${fn(util, 'ubus_json_value')}
${fn(util, 'ubus_json_parse')}
${fn(util, 'ubus_call')}

static FILE *mock_fdopen(int fd, const char *mode)
{
    (void)fd; (void)mode;
    return state.mode == FDOPEN_ERROR ? NULL : (FILE *)(uintptr_t)0x1234;
}
static char *mock_fgets(char *out, int capacity, FILE *file)
{
    (void)file; state.line_reads++;
    if (state.cursor == state.length) return NULL;
    size_t n = 0;
    while (n < (size_t)capacity - 1 && state.cursor < state.length) {
        char ch = state.payload[state.cursor++]; out[n++] = ch;
        if (ch == '\n') break;
    }
    out[n] = 0; return out;
}
static int mock_fgetc(FILE *file)
{
    (void)file; state.byte_reads++;
    if (state.cursor == state.length) return EOF;
    return (unsigned char)state.payload[state.cursor++];
}
static int mock_feof(FILE *file) { (void)file; return state.cursor == state.length; }
static int mock_fclose(FILE *file) { (void)file; state.closes++; return 0; }
#define fdopen mock_fdopen
#define fgets mock_fgets
#define fgetc mock_fgetc
#define feof mock_feof
#define fclose mock_fclose
${fn(status, 'sys_number')}
/* Deliberate libuci boundary double: this copies only in-memory fixtures.
 * No production loader, libuci parser, lock, snapshot or POSIX file is run.
 * The actual loader/snapshot implementation is covered by source checks only. */
static struct client_config *client_config_load(void)
{
    struct client_config *config;
    state.client_loads++;
    if (!client_fixture_available) return NULL;
    config = malloc(sizeof(*config));
    CHECK(config != NULL);
    *config = client_fixture;
    config->ctx = (struct uci_context *)(uintptr_t)0x5678;
    return config;
}
static void mock_uci_free_context(struct uci_context *ctx)
{
    CHECK(ctx == (struct uci_context *)(uintptr_t)0x5678);
    state.client_frees++;
}
#define uci_free_context mock_uci_free_context
${fn(status, 'client_ipv4_number')}
${fn(status, 'client_interface')}
${fn(status, 'client_reservation_add')}
${fn(status, 'client_pair_present')}
${fn(status, 'clients_enrich')}
${fn(status, 'clients')}

static const char *https, *host, *origin, *fetch_site, *remote, *server, *cookie;
static const char *policy_ip, *live_device;
static bool pending, policy_available;
static unsigned address_scans;
struct ifaddrs { struct ifaddrs *ifa_next; char *ifa_name;
                 struct sockaddr *ifa_addr, *ifa_netmask; };
static const char *mock_getenv(const char *name)
{
    if (!strcmp(name, "HTTPS")) return https;
    if (!strcmp(name, "HTTP_HOST")) return host;
    if (!strcmp(name, "HTTP_ORIGIN")) return origin;
    if (!strcmp(name, "HTTP_SEC_FETCH_SITE")) return fetch_site;
    if (!strcmp(name, "REMOTE_ADDR")) return remote;
    if (!strcmp(name, "SERVER_ADDR")) return server;
    if (!strcmp(name, "HTTP_COOKIE")) return cookie;
    return NULL;
}
static bool lan_policy_load(struct lan_policy *p)
{
    memset(p, 0, sizeof(*p));
    strcpy(p->ip, policy_ip); strcpy(p->mask, "255.255.255.0");
    strcpy(p->hostname, "R3G"); strcpy(p->device, "br-lan");
    inet_pton(AF_INET, p->ip, &p->address); inet_pton(AF_INET, p->mask, &p->netmask);
    return policy_available;
}
static bool apply_is_pending(void) { return pending; }
static int mock_getifaddrs(struct ifaddrs **out)
{
    static struct ifaddrs item;
    static struct sockaddr_in ip, netmask;
    memset(&item, 0, sizeof(item)); memset(&ip, 0, sizeof(ip)); memset(&netmask, 0, sizeof(netmask));
    ip.sin_family = netmask.sin_family = AF_INET;
    inet_pton(AF_INET, "192.168.8.1", &ip.sin_addr);
    inet_pton(AF_INET, "255.255.255.0", &netmask.sin_addr);
    item.ifa_name = (char *)live_device; item.ifa_addr = (struct sockaddr *)&ip;
    item.ifa_netmask = (struct sockaddr *)&netmask; *out = &item; address_scans++;
    return 0;
}
static void mock_freeifaddrs(struct ifaddrs *p) { (void)p; }
#define getenv mock_getenv
#define getifaddrs mock_getifaddrs
#define freeifaddrs mock_freeifaddrs
${fn(auth, 'rollback_address')}
${fn(auth, 'in_subnet')}
${fn(auth, 'auth_request_allowed')}
${fn(auth, 'hex_string')}
${fn(auth, 'string_field')}
${fn(auth, 'integer_field')}
${fn(auth, 'parse_document')}
${fn(auth, 'cookie_id')}
static const char *stored_session;
static int stored_result;
static int private_read(int directory, const char *name, size_t maximum, char **out, size_t *length)
{
    (void)directory; (void)name; (void)maximum; *out = NULL; *length = 0;
    if (stored_result != 1) return stored_result;
    *length = strlen(stored_session); *out = malloc(*length + 1);
    CHECK(*out != NULL); memcpy(*out, stored_session, *length + 1); return 1;
}
${fn(auth, 'session_read')}

static void command_tests(void)
{
    const char *const args[] = { "/not-an-executable", "fixed", NULL };
    char out[16];
    reset(NORMAL, "ok\n", 3); CHECK(run_command(args, out, sizeof(out), 3) == 0);
    CHECK(!strcmp(out, "ok\n") && state.reaped && !state.group_kills);
    reset(NONZERO, "", 0); CHECK(run_command(args, out, sizeof(out), 3) == 17);
    reset(SIGNALED, "", 0); CHECK(run_command(args, out, sizeof(out), 3) == -1);
    reset(FLOOD, "", 0); CHECK(run_command(args, NULL, 0, 3) == -1);
    CHECK(state.reads <= 16 && state.group_kills == 1 && state.child_kills == 1 && state.reaped);
    reset(HOLD_OPEN, "", 0); CHECK(run_command(args, out, sizeof(out), 3) == -1);
    CHECK(state.group_kills == 1 && state.child_kills == 0 && state.reaped);
    reset(NORMAL, "0123456789abcdef", 16); CHECK(run_command(args, out, 8, 3) == -2);
    CHECK(!strcmp(out, "0123456") && state.group_kills == 1 && state.reaped);
    const enum mode errors[] = { FCNTL_ERROR, READ_ERROR, WAIT_ERROR, POLL_ERROR, LATER_CLOCK_ERROR };
    for (size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
        reset(errors[i], "", 0); CHECK(run_command(args, out, sizeof(out), 3) == -1);
        CHECK(state.group_kills == 1);
    }
    const enum mode interrupted[] = { READ_INTERRUPTED, WAIT_INTERRUPTED };
    for (size_t i = 0; i < sizeof(interrupted) / sizeof(interrupted[0]); i++) {
        reset(interrupted[i], "ok", 2); CHECK(run_command(args, out, sizeof(out), 3) == 0);
        CHECK(!strcmp(out, "ok") && state.reaped);
    }
    reset(START_CLOCK_ERROR, "", 0); CHECK(run_command(args, out, sizeof(out), 3) == -1 && !state.forks);
    reset(NORMAL, "", 0); CHECK(run_command(args, out, 0, 3) == -1 && !state.forks);
    CHECK(run_command(args, NULL, 2, 3) == -1 && !state.forks);
    const char *const relative[] = { "relative", NULL };
    CHECK(run_command(relative, out, sizeof(out), 3) == -1 && !state.forks);
    reset(NORMAL, "a\0b", 3); CHECK(run_command(args, out, sizeof(out), 3) == -1);
}
static void text_lock_tests(void)
{
    char out[8];
    reset(NORMAL, "abc", 3); CHECK(read_text("/not-a-file", out, sizeof(out)) && !strcmp(out, "abc"));
    CHECK((state.open_flags & (O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)) == (O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    reset(NORMAL, "", 0); CHECK(read_text("/not-a-file", out, sizeof(out)) && !*out);
    reset(NORMAL, "1234567", 7); CHECK(read_text("/not-a-file", out, sizeof(out)) && strlen(out) == 7);
    reset(NORMAL, "12345678", 8); CHECK(!read_text("/not-a-file", out, sizeof(out)) && !*out);
    reset(NORMAL, "a\0b", 3); CHECK(!read_text("/not-a-file", out, sizeof(out)) && !*out);
    reset(READ_ERROR, "", 0); CHECK(!read_text("/not-a-file", out, sizeof(out)) && !*out);
    reset(CLOSE_ERROR, "abc", 3); CHECK(!read_text("/not-a-file", out, sizeof(out)) && !*out);
    reset(STAT_ERROR, "abc", 3); CHECK(!read_text("/not-a-file", out, sizeof(out)) && !state.reads);
    reset(NORMAL, "", 0); state.file_mode = 0010600;
    CHECK(!read_text("/not-a-file", out, sizeof(out)) && !state.reads);
    reset(NORMAL, "", 0); int lock = global_lock(); CHECK(lock == 80); global_unlock(lock);
    CHECK(state.flocks == 2 && state.closes == 1);
    reset(NORMAL, "", 0); state.file_mode = 0100644; CHECK(global_lock() == -1 && !state.flocks);
    reset(NORMAL, "", 0); state.links = 2; CHECK(global_lock() == -1 && !state.flocks);
    reset(NORMAL, "", 0); state.uid = 1; CHECK(global_lock() == -1 && !state.flocks);
    reset(BUSY_LOCK, "", 0); CHECK(global_lock() == -1 && state.flocks <= 5);
    reset(LOCK_CLOCK_ERROR, "", 0); CHECK(global_lock() == -1 && state.flocks == 1);
}
static void ubus_tests(void)
{
    reset(NORMAL, " {\"up\":true}\n", 14);
    /* strlen avoids including a terminator in captured process output. */
    state.length = strlen(state.payload);
    json_object *o = ubus_call("fixed", "status"); CHECK(o != NULL); json_object_put(o);
    const char *text[] = { "\xe8\xb7\xaf\xe7\x94\xb1\xe5\x99\xa8", "\xf0\x9f\x98\x80",
        "\xc2\x80\xdf\xbf\xe0\xa0\x80\xed\x9f\xbf\xee\x80\x80\xef\xbf\xbf",
        "\xf0\x90\x80\x80\xf4\x8f\xbf\xbf" };
    for (size_t i = 0; i < sizeof(text) / sizeof(text[0]); i++) {
        char document[128];
        snprintf(document, sizeof(document), "{\"model\":\"%s\"}", text[i]);
        reset(NORMAL, document, strlen(document)); o = ubus_call("fixed", "status");
        CHECK(o != NULL);
        CHECK(!strcmp(json_object_get_string(jget(o, "model")), text[i]));
        json_object_put(o);
    }
    const char *good[] = { "{\"model\":\"\\u8def\\u7531\\u5668\"}",
        "{\"model\":\"\\ud83d\\ude00\"}", "{\"\xe8\xb7\xaf\":\"\xf0\x9f\x98\x80\"}",
        "{\"\":0,\"x\":{\"same\":1},\"y\":{\"same\":2}}",
        "{\"n\":[0,-0,0.125,-0.0,1E+2,1e-2,true,false,null]}",
        "{\"n\":[9223372036854775807,18446744073709551615,-9223372036854775808]}",
        "{\"x\":\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"}" };
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        reset(NORMAL, good[i], strlen(good[i])); o = ubus_call("fixed", "status");
        CHECK(o != NULL); json_object_put(o);
    }
    const char *bad[] = { "[]", "null", "{}{}", "{} trailing", "{} []", "/*x*/{}", "{//x\n}",
        "{'x':1}", "{\"x\":'single'}", "{x:1}", "{\"x\":1,}", "{\"x\":[1,]}",
        "{\"x\":01}", "{\"x\":-01}", "{\"x\":00}", "{\"x\":01.0}", "{\"x\":0x10}",
        "{\"x\":+1}", "{\"x\":.5}", "{\"x\":1.}", "{\"x\":1e}", "{\"x\":1e+}",
        "{\"x\":NaN}", "{\"x\":Infinity}", "{\"x\":-Infinity}", "{\"x\":TRUE}",
        "{\"x\":18446744073709551616}", "{\"x\":-9223372036854775809}", "{\"x\":1e9999}",
        "{\"x\":1,\"x\":2}", "{\"x\":1,\"\\u0078\":2}", "{\"x\":[{\"a\":1,\"a\":2}]}",
        "{\"\xe8\xb7\xaf\":1,\"\\u8def\":2}", "{\"\":1,\"\":2}",
        "{\"x\":\"\\u0000\"}", "{\"x\\u0000\":1}", "{\"x\":\"\\ud800\"}",
        "{\"x\":\"\\udc00\"}", "{\"x\":\"\\ud800\\u0041\"}", "{\"x\":\"\\q\"}",
        "{\"x\":\"raw\ncontrol\"}", "{\"raw\tkey\":1}", "{\"x\":\"\xff\"}",
        "{\"x\":\"\x80\"}", "{\"x\":\"\xc0\xaf\"}", "{\"x\":\"\xe0\x80\xaf\"}",
        "{\"x\":\"\xed\xa0\x80\"}", "{\"x\":\"\xf4\x90\x80\x80\"}",
        "{\"x\":\"\xe2\x82\"}", "{\"x\":\"\xc3\x28\"}", "{\"x\":\"\xf8\x88\x80\x80\x80\"}",
        "{\"\xc0\xaf\":1}", "{\"x\":1", "{\"x\":[1,2}", "{\"x\":\"unfinished}" };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        reset(NORMAL, bad[i], strlen(bad[i])); CHECK(ubus_call("fixed", "status") == NULL);
    }
    reset(NORMAL, "{}\0{}", 5); CHECK(ubus_call("fixed", "status") == NULL);
    for (unsigned depth = 1; depth <= 34; depth++) {
        char document[256];
        size_t n = 0;
        for (unsigned i = 0; i < depth; i++) { memcpy(document + n, "{\"x\":", 5); n += 5; }
        document[n++] = '0';
        for (unsigned i = 0; i < depth; i++) document[n++] = '}';
        reset(NORMAL, document, n); o = ubus_call("fixed", "status");
        CHECK((o != NULL) == (depth <= 31)); if (o) json_object_put(o);
        /* An empty final container occupies the last level without a child. */
        n = 0;
        for (unsigned i = 1; i < depth; i++) { memcpy(document + n, "{\"x\":", 5); n += 5; }
        memcpy(document + n, "{}", 2); n += 2;
        for (unsigned i = 1; i < depth; i++) document[n++] = '}';
        reset(NORMAL, document, n); o = ubus_call("fixed", "status");
        CHECK((o != NULL) == (depth <= 32)); if (o) json_object_put(o);
    }
    char *large = malloc(70001); CHECK(large != NULL);
    memset(large, ' ', 70000); memcpy(large, "{}", 2); large[70000] = 0;
    const size_t sizes[] = { 16384, 16385, 65534, 65535, 65536, 70000 };
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        reset(NORMAL, large, sizes[i]); o = ubus_call("fixed", "status");
        CHECK((o != NULL) == (sizes[i] <= 65535)); if (o) json_object_put(o);
    }
    memcpy(large, "{\"model\":\"", 10);
    for (unsigned i = 0; i < 7000; i++) memcpy(large + 10 + i * 3, "\xe8\xb7\xaf", 3);
    memcpy(large + 21010, "\"}", 2);
    reset(NORMAL, large, 21012); o = ubus_call("fixed", "status");
    CHECK(o != NULL && json_object_get_string_len(jget(o, "model")) == 21000);
    json_object_put(o); free(large);
}
static void request_reset(void)
{
    https = "on"; host = "192.168.8.1"; origin = "https://192.168.8.1";
    fetch_site = "same-origin"; remote = "192.168.8.10"; server = "192.168.8.1";
    policy_ip = "192.168.8.1"; live_device = "br-lan";
    pending = false; policy_available = true; address_scans = 0;
}
static void telemetry_tests(void)
{
    const char *lease = "0 02:00:00:00:00:10 192.168.8.10 fixture *\n";
    reset(NORMAL, lease, strlen(lease)); json_object *o = clients();
    CHECK(json_object_array_length(o) == 1);
    CHECK(!strcmp(json_object_get_string(jget(json_object_array_get_idx(o, 0), "name")), "fixture"));
    CHECK((state.open_flags & (O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)) == (O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    json_object_put(o);
    reset(NORMAL, lease, strlen(lease)); state.file_mode = 0010600; o = clients();
    CHECK(json_object_array_length(o) == 0 && !state.line_reads); json_object_put(o);
    reset(NORMAL, lease, strlen(lease)); state.file_size = 262145; o = clients();
    CHECK(json_object_array_length(o) == 0 && !state.line_reads); json_object_put(o);
    char *many = malloc(400000); CHECK(many != NULL);
    memset(many, '\n', 10000); reset(NORMAL, many, 10000); o = clients();
    CHECK(json_object_array_length(o) == 0 && state.line_reads == 4096); json_object_put(o);
    size_t n = 0;
    /* Unique MAC/IP pairs exercise the output cap; duplicate leases now dedupe. */
    for (unsigned i = 0; i < 300; i++)
        n += (size_t)snprintf(many + n, 400000 - n,
            "0 02:00:00:01:%02x:%02x 10.42.%u.%u fixture *\n",
            (i >> 8) & 255, i & 255, i / 254, i % 254 + 1);
    reset(NORMAL, many, n); o = clients();
    CHECK(json_object_array_length(o) == 256 && state.line_reads == 256);
    CHECK(!strcmp(jstr(json_object_array_get_idx(o, 0), "ip"), "10.42.0.1"));
    CHECK(!strcmp(jstr(json_object_array_get_idx(o, 255), "mac"), "02:00:00:01:00:ff"));
    json_object_put(o);
    reset(NORMAL, many, n); client_fixture_available = true;
    CHECK(client_reservation_add(&client_fixture, "02:00:00:02:ff:ff", "192.168.99.10", "not-runtime"));
    o = clients();
    CHECK(json_object_array_length(o) == 256 && state.line_reads == 256);
    CHECK(!client_pair_present(o, "02:00:00:02:ff:ff", "192.168.99.10"));
    CHECK(state.client_loads == 1 && state.client_frees == 1); json_object_put(o);
    memset(many, 'x', 511); memcpy(many + 511, lease, strlen(lease));
    memcpy(many + 511 + strlen(lease), lease, strlen(lease));
    reset(NORMAL, many, 511 + 2 * strlen(lease)); o = clients();
    CHECK(json_object_array_length(o) == 1); json_object_put(o);
    memset(many, 'x', 399999); reset(NORMAL, many, 399999); state.file_size = 0; o = clients();
    CHECK(json_object_array_length(o) == 0 && state.cursor <= 262144); json_object_put(o); free(many);
    const char *bad = "999999999999999999999999999999 02:00:00:00:00:10 192.168.8.10 fixture *\n";
    reset(NORMAL, bad, strlen(bad)); o = clients();
    CHECK(json_object_array_length(o) == 0); json_object_put(o);
    reset(NORMAL, "9223372036854775807\n", 20); CHECK(sys_number("/synthetic") == INT64_MAX);
    reset(NORMAL, "9223372036854775808\n", 20); CHECK(sys_number("/synthetic") == 0);
    reset(NORMAL, "10 junk", 7); CHECK(sys_number("/synthetic") == 0);
    reset(NORMAL, "-10", 3); CHECK(sys_number("/synthetic") == 0);
}
static void fixture_server(const char *interface, const char *ip, const char *mask)
{
    CHECK(client_fixture.server_count < MAX_CLIENT_SERVERS);
    struct client_server *server = &client_fixture.servers[client_fixture.server_count++];
    server->interface = interface;
    server->address = client_ipv4_number(ip);
    server->mask = client_ipv4_number(mask);
}
static json_object *check_client_row(json_object *rows, size_t index, const char *mac,
                                     const char *ip, const char *interface, const char *kind)
{
    CHECK(index < json_object_array_length(rows));
    json_object *row = json_object_array_get_idx(rows, index);
    CHECK(json_object_is_type(row, json_type_object));
    CHECK(!strcmp(jstr(row, "mac"), mac) && !strcmp(jstr(row, "ip"), ip));
    CHECK(json_object_is_type(jget(row, "interface"), json_type_string));
    CHECK(!strcmp(jstr(row, "interface"), interface));
    CHECK(json_object_is_type(jget(row, "status"), json_type_string));
    CHECK(!strcmp(jstr(row, "status"), kind));
    return row;
}
static void check_runtime_expiry(json_object *row, int64_t expected)
{
    CHECK(json_object_is_type(jget(row, "expires"), json_type_int));
    CHECK(json_object_get_int64(jget(row, "expires")) == expected);
}
static void check_unknown_expiry(json_object *row)
{
    json_object *expiry = (json_object *)(uintptr_t)1;
    CHECK(json_object_object_get_ex(row, "expires", &expiry) && expiry == NULL);
    CHECK(strstr(json_object_to_json_string_ext(row, JSON_C_TO_STRING_PLAIN), "\"expires\":null") != NULL);
}
static void client_metadata_tests(void)
{
    const char *runtime = "1893456001 02:aa:bb:cc:dd:ee 192.168.8.10 observed *\n";
    json_object *rows, *row;
    CHECK(MAX_CLIENT_CONFIG_BYTES == 262144 && MAX_CLIENT_CONFIG_SECTIONS == 4096);
    CHECK(MAX_CLIENT_SERVERS == 32 && MAX_CLIENT_RESERVATIONS == 256);

    /* Failed configuration loading must not hide valid runtime leases or guess metadata. */
    reset(NORMAL, runtime, strlen(runtime)); rows = clients();
    CHECK(json_object_array_length(rows) == 1);
    row = check_client_row(rows, 0, "02:aa:bb:cc:dd:ee", "192.168.8.10", "", "dynamic");
    check_runtime_expiry(row, 1893456001);
    CHECK(state.client_loads == 1 && state.client_frees == 0);
    json_object_put(rows);
    reset(NORMAL, runtime, strlen(runtime)); client_fixture_available = true;
    rows = clients();
    row = check_client_row(rows, 0, "02:aa:bb:cc:dd:ee", "192.168.8.10", "", "dynamic");
    check_runtime_expiry(row, 1893456001);
    CHECK(state.client_loads == 1 && state.client_frees == 1); json_object_put(rows);

    const char *networks =
        "100 02:00:00:00:00:10 192.168.8.10 lan-client *\n"
        "200 02:00:00:00:00:11 192.168.9.10 lan2-client *\n"
        "300 02:00:00:00:00:12 192.168.10.10 unknown-client *\n";
    reset(NORMAL, networks, strlen(networks)); client_fixture_available = true;
    fixture_server("lan", "192.168.8.1", "255.255.255.0");
    fixture_server("lan2", "192.168.9.1", "255.255.255.0");
    rows = clients(); CHECK(json_object_array_length(rows) == 3);
    check_client_row(rows, 0, "02:00:00:00:00:10", "192.168.8.10", "lan", "dynamic");
    check_client_row(rows, 1, "02:00:00:00:00:11", "192.168.9.10", "lan2", "dynamic");
    check_client_row(rows, 2, "02:00:00:00:00:12", "192.168.10.10", "", "dynamic");
    CHECK(state.client_loads == 1 && state.client_frees == 1); json_object_put(rows);

    /* Duplicate pools on one interface are not ambiguous; a second interface is. */
    reset(NORMAL, runtime, strlen(runtime)); client_fixture_available = true;
    fixture_server("lan", "192.168.8.1", "255.255.255.0");
    fixture_server("lan", "192.168.8.2", "255.255.255.0");
    CHECK(!strcmp(client_interface(&client_fixture, "192.168.8.10"), "lan"));
    CHECK(!strcmp(client_interface(&client_fixture, "192.168.9.10"), ""));
    fixture_server("lan2", "192.168.0.1", "255.255.0.0");
    CHECK(!strcmp(client_interface(&client_fixture, "192.168.8.10"), ""));
    CHECK(client_reservation_add(&client_fixture, "02:AA:BB:CC:DD:EE", "192.168.8.10", "configured"));
    CHECK(client_reservation_add(&client_fixture, "02:00:00:00:00:20", "192.168.8.20", "reservation-only"));
    rows = clients(); CHECK(json_object_array_length(rows) == 2);
    row = check_client_row(rows, 0, "02:aa:bb:cc:dd:ee", "192.168.8.10", "", "static");
    check_runtime_expiry(row, 1893456001);
    row = check_client_row(rows, 1, "02:00:00:00:00:20", "192.168.8.20", "", "static");
    check_unknown_expiry(row); json_object_put(rows);

    /* Match a case-insensitive MAC AND exact IP, not either field alone.
     * Repeated runtime pairs and reservations keep the first row/name/expiry. */
    const char *matching =
        "1893456001 02:aa:bb:cc:dd:ee 192.168.8.10 observed *\n"
        "1893456999 02:AA:BB:CC:DD:EE 192.168.8.10 duplicate *\n"
        "1893456002 02:AA:BB:CC:DD:EE 192.168.8.11 other-ip *\n"
        "1893456003 02:aa:bb:cc:dd:ef 192.168.8.10 other-mac *\n";
    reset(NORMAL, matching, strlen(matching)); client_fixture_available = true;
    fixture_server("lan", "192.168.8.1", "255.255.255.0");
    CHECK(client_reservation_add(&client_fixture, "02:AA:BB:CC:DD:EE", "192.168.8.10", "configured"));
    CHECK(client_reservation_add(&client_fixture, "02:aa:bb:cc:dd:ee", "192.168.8.10", "duplicate-config"));
    CHECK(client_fixture.reservation_count == 1);
    CHECK(client_reservation_add(&client_fixture, "02:00:00:00:00:20", "192.168.8.20", "reservation-only"));
    rows = clients(); CHECK(json_object_array_length(rows) == 4);
    row = check_client_row(rows, 0, "02:aa:bb:cc:dd:ee", "192.168.8.10", "lan", "static");
    CHECK(!strcmp(jstr(row, "name"), "observed")); check_runtime_expiry(row, 1893456001);
    row = check_client_row(rows, 1, "02:AA:BB:CC:DD:EE", "192.168.8.11", "lan", "dynamic");
    check_runtime_expiry(row, 1893456002);
    row = check_client_row(rows, 2, "02:aa:bb:cc:dd:ef", "192.168.8.10", "lan", "dynamic");
    check_runtime_expiry(row, 1893456003);
    row = check_client_row(rows, 3, "02:00:00:00:00:20", "192.168.8.20", "lan", "static");
    CHECK(!strcmp(jstr(row, "name"), "reservation-only")); check_unknown_expiry(row);
    CHECK(client_pair_present(rows, "02:AA:BB:CC:DD:EE", "192.168.8.10"));
    CHECK(!client_pair_present(rows, "02:AA:BB:CC:DD:EE", "192.168.8.12"));
    CHECK(!client_pair_present(rows, "02:AA:BB:CC:DD:F0", "192.168.8.10"));
    CHECK(state.line_reads == 5 && state.client_loads == 1 && state.client_frees == 1);
    json_object_put(rows);

    /* A zero runtime expiry remains a number, unlike missing runtime evidence. */
    const char *zero = "0 02:aa:bb:cc:dd:ee 192.168.8.10 observed *\n";
    reset(NORMAL, zero, strlen(zero)); client_fixture_available = true;
    CHECK(client_reservation_add(&client_fixture, "02:AA:BB:CC:DD:EE", "192.168.8.10", "configured"));
    rows = clients(); CHECK(json_object_array_length(rows) == 1);
    row = check_client_row(rows, 0, "02:aa:bb:cc:dd:ee", "192.168.8.10", "", "static");
    check_runtime_expiry(row, 0); json_object_put(rows);

    /* Missing/unusable runtime files still permit reservation-only metadata. */
    const enum mode missing[] = { OPEN_ERROR, FDOPEN_ERROR, STAT_ERROR, NORMAL, NORMAL };
    for (size_t i = 0; i < sizeof(missing) / sizeof(missing[0]); i++) {
        reset(missing[i], runtime, strlen(runtime)); client_fixture_available = true;
        if (i == 3) state.file_mode = 0010600;
        if (i == 4) state.file_size = 262145;
        fixture_server("lan", "192.168.8.1", "255.255.255.0");
        CHECK(client_reservation_add(&client_fixture, "02:00:00:00:00:20", "192.168.8.20", "reservation-only"));
        rows = clients(); CHECK(json_object_array_length(rows) == 1 && !state.line_reads);
        row = check_client_row(rows, 0, "02:00:00:00:00:20", "192.168.8.20", "lan", "static");
        check_unknown_expiry(row);
        CHECK(state.client_loads == 1 && state.client_frees == 1);
        CHECK(state.closes == (missing[i] == OPEN_ERROR ? 0u : 1u)); json_object_put(rows);
    }

    /* Exercise the extracted reservation dedupe/cap helper with distinct pairs. */
    char macs[MAX_CLIENT_RESERVATIONS + 1][18], ips[MAX_CLIENT_RESERVATIONS + 1][16];
    reset(NORMAL, "", 0); client_fixture_available = true;
    fixture_server("lan", "10.42.255.254", "255.255.0.0");
    CHECK(client_reservation_add(&client_fixture, "not-a-mac", "10.42.0.1", "invalid"));
    CHECK(client_fixture.reservation_count == 0);
    for (unsigned i = 0; i <= MAX_CLIENT_RESERVATIONS; i++) {
        snprintf(macs[i], sizeof(macs[i]), "02:AA:BB:00:%02X:%02X", (i >> 8) & 255, i & 255);
        snprintf(ips[i], sizeof(ips[i]), "10.42.%u.%u", i / 254, i % 254 + 1);
        CHECK(client_reservation_add(&client_fixture, macs[i], ips[i], "reserved") ==
              (i < MAX_CLIENT_RESERVATIONS));
    }
    CHECK(client_fixture.reservation_count == MAX_CLIENT_RESERVATIONS);
    CHECK(client_reservation_add(&client_fixture, "02:aa:bb:00:00:00", "10.42.0.1", "duplicate-at-cap"));
    CHECK(client_fixture.reservation_count == MAX_CLIENT_RESERVATIONS);
    rows = clients(); CHECK(json_object_array_length(rows) == 256);
    for (size_t i = 0; i < json_object_array_length(rows); i++) {
        json_object *expiry = (json_object *)(uintptr_t)1;
        row = json_object_array_get_idx(rows, i);
        CHECK(!strcmp(jstr(row, "status"), "static") && !strcmp(jstr(row, "interface"), "lan") &&
              json_object_object_get_ex(row, "expires", &expiry) && expiry == NULL);
    }
    check_client_row(rows, 0, macs[0], ips[0], "lan", "static");
    check_client_row(rows, 255, macs[255], ips[255], "lan", "static");
    CHECK(!client_pair_present(rows, macs[256], ips[256]));
    CHECK(state.client_loads == 1 && state.client_frees == 1); json_object_put(rows);
}
static void client_parser_tests(void)
{
    const char *bad[] = {
        "", "\n", "not a lease\n", "1 02:00:00:00:00:10 192.168.8.10\n",
        "-1 02:00:00:00:00:10 192.168.8.10 fixture *\n",
        "1x 02:00:00:00:00:10 192.168.8.10 fixture *\n",
        "1.5 02:00:00:00:00:10 192.168.8.10 fixture *\n",
        "9223372036854775808 02:00:00:00:00:10 192.168.8.10 fixture *\n",
        "9999999999999999999999999999999999999999 02:00:00:00:00:10 192.168.8.10 fixture *\n",
        "1 invalid 192.168.8.10 fixture *\n",
        "1 02:00:00:00:00:100 192.168.8.10 fixture *\n",
        "1 03:00:00:00:00:10 192.168.8.10 fixture *\n",
        "1 00:00:00:00:00:00 192.168.8.10 fixture *\n",
        "1 02:00:00:00:00:10 192.168.8.999 fixture *\n",
        "1 02:00:00:00:00:10 ::1 fixture *\n"
    };
    json_object *rows, *row;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        reset(NORMAL, bad[i], strlen(bad[i])); rows = clients();
        CHECK(json_object_array_length(rows) == 0);
        CHECK(state.cursor == strlen(bad[i]) && state.client_loads == 1); json_object_put(rows);
    }
    const char *maximum = "9223372036854775807 02:AA:BB:CC:DD:EE 192.168.8.10 * *";
    reset(NORMAL, maximum, strlen(maximum)); rows = clients();
    CHECK(json_object_array_length(rows) == 1);
    row = check_client_row(rows, 0, "02:AA:BB:CC:DD:EE", "192.168.8.10", "", "dynamic");
    check_runtime_expiry(row, INT64_MAX);
    CHECK(!strcmp(jstr(row, "name"), "")); json_object_put(rows);

    /* The fgets boundary is the real source's 512-byte line buffer. A newline
     * within the first 511 bytes is accepted; an overlong line is drained. */
    char boundary[513];
    for (size_t length = 510; length <= 512; length++) {
        size_t n = (size_t)snprintf(boundary, sizeof(boundary),
            "123 02:00:00:00:00:10 192.168.8.10 ");
        memset(boundary + n, 'n', 255); n += 255; boundary[n++] = ' ';
        memset(boundary + n, '*', length - n - 1); boundary[length - 1] = '\n';
        reset(NORMAL, boundary, length); rows = clients();
        CHECK(json_object_array_length(rows) == (length <= 511 ? 1u : 0u));
        CHECK(state.cursor == length);
        if (length <= 511) {
            row = json_object_array_get_idx(rows, 0);
            CHECK(strlen(jstr(row, "name")) == 255); check_runtime_expiry(row, 123);
        } else CHECK(state.byte_reads == 1);
        json_object_put(rows);
    }
    const char *lease = "123 02:00:00:00:00:10 192.168.8.10 after-long-line *\n";
    char long_line[2048];
    memset(long_line, 'x', 1200);
    memcpy(long_line + 1200, lease, strlen(lease));
    memcpy(long_line + 1200 + strlen(lease), lease, strlen(lease));
    reset(NORMAL, long_line, 1200 + 2 * strlen(lease)); rows = clients();
    CHECK(json_object_array_length(rows) == 1 && state.byte_reads > 0);
    row = check_client_row(rows, 0, "02:00:00:00:00:10", "192.168.8.10", "", "dynamic");
    CHECK(!strcmp(jstr(row, "name"), "after-long-line"));
    CHECK(state.cursor == state.length); json_object_put(rows);

    char *many = malloc(300000); CHECK(many != NULL);
    size_t n = 0;
    for (unsigned i = 0; i < 300; i++) { memcpy(many + n, lease, strlen(lease)); n += strlen(lease); }
    reset(NORMAL, many, n); rows = clients();
    CHECK(json_object_array_length(rows) == 1 && state.line_reads == 301);
    check_runtime_expiry(json_object_array_get_idx(rows, 0), 123); json_object_put(rows);
    memset(many, '\n', 4096); memcpy(many + 4096, lease, strlen(lease));
    reset(NORMAL, many, 4096 + strlen(lease)); rows = clients();
    CHECK(json_object_array_length(rows) == 0 && state.line_reads == 4096);
    CHECK(state.cursor == 4096); json_object_put(rows);
    /* A file growing beyond fstat's image still cannot exceed the byte budget. */
    memset(many, 'x', 300000);
    reset(NORMAL, many, 300000); state.file_size = 0; rows = clients();
    CHECK(json_object_array_length(rows) == 0 && state.cursor == 262144);
    CHECK(state.line_reads == 1 && state.byte_reads == 262144 - 511);
    json_object_put(rows); free(many);
}
static void request_tests(void)
{
    struct api_error e = {0};
    request_reset(); CHECK(auth_request_allowed(&e));
    host = "192.168.8.1:443"; CHECK(auth_request_allowed(&e));
    origin = "https://192.168.8.1:443"; CHECK(auth_request_allowed(&e));
    host = "192.168.8.1"; CHECK(auth_request_allowed(&e));
    host = "R3G.LAN:443"; origin = "https://r3g.lan"; CHECK(auth_request_allowed(&e));
    host = "R3G"; origin = "https://r3g:443"; CHECK(auth_request_allowed(&e));
    request_reset(); origin = NULL; fetch_site = NULL; CHECK(auth_request_allowed(&e));
    const char *bad_origins[] = { "null", "http://192.168.8.1", "https://192.168.8.1:444",
        "https://192.168.8.1/", "https://192.168.8.1.evil", "https://192.168.8.1@evil" };
    for (size_t i = 0; i < sizeof(bad_origins) / sizeof(bad_origins[0]); i++) {
        request_reset(); origin = bad_origins[i]; CHECK(!auth_request_allowed(&e) && e.status == 403);
    }
    const char *bad_hosts[] = { "", "192.168.8.1:444", "R3G.evil", "R3G.lan.evil", "R3G@evil",
        "192.168.8.1/path", "[::1]", "192.168.8.1:443:443" };
    for (size_t i = 0; i < sizeof(bad_hosts) / sizeof(bad_hosts[0]); i++) {
        request_reset(); host = bad_hosts[i]; origin = NULL; CHECK(!auth_request_allowed(&e));
    }
    const char *bad_remotes[] = { "192.168.8.0", "192.168.8.255", "192.168.9.10", "203.0.113.10", "::1", "127.0.0.1" };
    for (size_t i = 0; i < sizeof(bad_remotes) / sizeof(bad_remotes[0]); i++) {
        request_reset(); remote = bad_remotes[i]; CHECK(!auth_request_allowed(&e));
    }
    request_reset(); https = "off"; CHECK(!auth_request_allowed(&e));
    request_reset(); fetch_site = "cross-site"; CHECK(!auth_request_allowed(&e));
    request_reset(); policy_available = false; CHECK(!auth_request_allowed(&e) && e.status == 503);
    request_reset(); policy_ip = "192.168.9.1";
    CHECK(!auth_request_allowed(&e) && address_scans == 0);
    pending = true; CHECK(auth_request_allowed(&e) && address_scans == 1);
    live_device = "wan"; CHECK(!auth_request_allowed(&e));
}
static void session_tests(void)
{
    char id[65], csrf[65], name[70], document[1024], cookie_text[256];
    struct session s;
    memset(id, 'a', 64); id[64] = 0; memset(csrf, 'b', 64); csrf[64] = 0;
    snprintf(name, sizeof(name), "%s.json", id);
    snprintf(document, sizeof(document), "{\"version\":1,\"id\":\"%s\",\"csrf\":\"%s\",\"shadow\":\"tag\",\"created\":100,\"touched\":200}", id, csrf);
    stored_session = document; stored_result = 1;
    CHECK(session_read(0, name, "tag", 300, &s) == 1 && !strcmp(s.id, id) && !strcmp(s.csrf, csrf));
    CHECK(session_read(0, name, "tag", 1100, &s) == 0 && !*s.id);
    CHECK(session_read(0, name, "tag", 199, &s) == 0);
    CHECK(session_read(0, name, "different", 300, &s) == 0);
    name[0] = 'c'; CHECK(session_read(0, name, "tag", 300, &s) == 0); name[0] = 'a';
    snprintf(document, sizeof(document), "{\"version\":1,\"id\":\"%s\",\"csrf\":\"%s\",\"shadow\":\"tag\",\"created\":100,\"touched\":28899}", id, csrf);
    CHECK(session_read(0, name, "tag", 28899, &s) == 1);
    CHECK(session_read(0, name, "tag", 28900, &s) == 0);
    strcat(document, "{}"); CHECK(session_read(0, name, "tag", 28899, &s) == 0);
    stored_result = -2; CHECK(session_read(0, name, "tag", 300, &s) == 0);
    stored_result = -1; CHECK(session_read(0, name, "tag", 300, &s) == -1);
    stored_result = 0; CHECK(session_read(0, name, "tag", 300, &s) == 0);
    snprintf(cookie_text, sizeof(cookie_text), "other=x; R3G_SESSION=%s; extra=y", id);
    cookie = cookie_text; CHECK(cookie_id(s.id) && !strcmp(s.id, id));
    snprintf(cookie_text, sizeof(cookie_text), "R3G_SESSION=%s; R3G_SESSION=%s", id, id);
    CHECK(!cookie_id(s.id));
    cookie = "R3G_SESSION=bad"; CHECK(!cookie_id(s.id));
    cookie = NULL; CHECK(!cookie_id(s.id));
}
int main(void)
{
    command_tests(); text_lock_tests(); ubus_tests(); telemetry_tests();
    unsigned before = checks;
    client_metadata_tests();
    unsigned metadata_checks = checks - before;
    before = checks;
    client_parser_tests();
    unsigned parser_checks = checks - before;
    request_tests(); session_tests();
    printf("ok - %u in-memory backend fault-injection assertions (NOT CGI/POSIX integration)\n", checks);
    printf("ok - %u client metadata assertions (configuration loader/free are doubles, NOT libuci execution)\n", metadata_checks);
    printf("ok - %u additional bounded client-parser assertions (in-memory IO, NOT POSIX execution)\n", parser_checks);
    return 0;
}
`;
}

test('verbatim backend C guards handle simulated output floods, faults, source policy and sessions', { timeout: 180000 }, t => {
  let compiler;
  let args;
  let libraries;
  if (process.platform === 'win32') {
    const tools = path.join(process.env.LOCALAPPDATA || '', 'Temp/opencode/r3g-tools');
    compiler = process.env.R3G_BACKEND_TEST_CC || path.join(tools, 'zig-x86_64-windows-0.14.1/zig.exe');
    const prefix = process.env.R3G_BACKEND_TEST_JSON || path.join(tools, 'staging-win');
    const library = path.join(prefix, 'lib/libjson-c.a');
    if (!fs.existsSync(compiler) || !fs.existsSync(library)) {
      t.skip('Existing Windows Zig/json-c absent; source contracts only. No downloads or CGI execution.');
      return;
    }
    args = ['cc', '-target', 'x86_64-windows-gnu', '-I', path.join(prefix, 'include')];
    libraries = [library, '-lws2_32'];
  } else {
    compiler = process.env.CC || 'cc';
    const flags = spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
    assert.equal(flags.status, 0, 'Real json-c development files are required for the C unit harness.');
    args = [];
    libraries = flags.stdout.trim().split(/\s+/).filter(Boolean);
  }
  const parent = path.join(ROOT, 'build/backend-contract-tests');
  fs.mkdirSync(parent, { recursive: true });
  const build = fs.mkdtempSync(path.join(parent, 'run-'));
  const source = path.join(build, 'in-memory-backend.c');
  const executable = path.join(build, process.platform === 'win32' ? 'backend-unit.exe' : 'backend-unit');
  fs.writeFileSync(source, harnessSource());
  const compilation = spawnSync(compiler, [...args, '-std=c99', '-D_POSIX_C_SOURCE=200809L', '-O0',
    '-Wall', '-Wextra', '-Werror', source, ...libraries, '-o', executable], { encoding: 'utf8', timeout: 120000 });
  assert.equal(compilation.status, 0, compilation.error?.message || compilation.stderr);
  const result = spawnSync(executable, [], { encoding: 'utf8', timeout: 10000 });
  assert.equal(result.status, 0, result.error?.message || result.stderr);
  assert.match(result.stdout, /ok - \d+ in-memory backend fault-injection assertions/);
  t.diagnostic(result.stdout.trim());
});
