// SPDX-License-Identifier: GPL-2.0-only
// Source-derived C state-machine units + isolated POSIX-shell defaults tests.
// All filesystem, locking, clocks and service calls in the C harness are mocks.
// Neither the production CGI nor recovery/watchdog ever runs on the host /etc.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const source = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/src/config.c'), 'utf8');
const defaults = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/files/etc/uci-defaults/95-r3g-ui'), 'utf8');
const init = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/files/etc/init.d/r3g-ui'), 'utf8');
const WINDOWS = process.platform === 'win32';
const TOOLROOT = WINDOWS ? path.join(process.env.LOCALAPPDATA || '', 'Temp/opencode/r3g-tools') : '';
const codeOnly = source.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\*[\s\S]*?\*\/|\/\/[^\n]*/g,
  value => value.replace(/[^\n]/g, ' '));
const CONFIG_ACTIONS = ['network', 'wifi', 'dhcp', 'vlan', 'ipv6', 'routes', 'dns', 'nat', 'ddns', 'firewall', 'system'];
const withoutComments = text => text.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\*[\s\S]*?\*\/|\/\/[^\n]*/g,
  value => value.startsWith('/*') || value.startsWith('//') ? value.replace(/[^\n]/g, ' ') : value);

function definition(name) {
  const match = new RegExp('^(?:static )?(?:bool|int|void|uint32_t|json_object\\s*\\*|const char\\s*\\*)\\s*' + name +
    '\\([^)]*\\)\\s*\\{', 'm').exec(source);
  assert(match, `Missing C function ${name}`);
  let depth = 0;
  const opening = codeOnly.indexOf('{', match.index);
  for (let index = opening; index < source.length; index++) {
    if (codeOnly[index] === '{') depth++;
    else if (codeOnly[index] === '}' && --depth === 0) return { start: match.index, text: source.slice(match.index, index + 1) };
  }
  assert.fail(`Unclosed C function ${name}`);
}

function struct(name) {
  const match = new RegExp('^struct ' + name + ' \\{[\\s\\S]*?^\\};', 'm').exec(source);
  assert(match, `Missing C struct ${name}`);
  return match[0];
}

function command(executable, args, options = {}) {
  const result = spawnSync(executable, args, { encoding: 'utf8', timeout: 120000, windowsHide: true, ...options });
  assert.ifError(result.error);
  assert.equal(result.status, 0, `${executable} failed (${result.status}):\n${result.stdout}\n${result.stderr}`);
  return result.stdout;
}

test('network preflight keeps static LAN and existing reservations usable before writes', () => {
  const lan = definition('lan_address').text;
  assert.match(lan, /"proto",\s*""\),\s*"static"/);
  assert.match(lan, /!option_bool\(ctx, lan, "disabled", false\)/);
  const prepare = definition('prepare_network').text;
  assert(prepare.indexOf('lan_address(') < prepare.indexOf('set_option('));
  assert(prepare.indexOf('check_lan_pool(') < prepare.indexOf('set_option('));
  const pool = definition('check_lan_pool').text;
  assert.match(pool, /host_visible\(ctx, host, old_ip, old_mask\)/);
  assert.match(pool, /!host_ip_valid\(option\(ctx, host, "ip", ""\), ip, mask\)/);
  const commit = definition('commit_changes').text;
  assert(commit.indexOf('uci_export(') < commit.indexOf('uci_commit('));
  assert(commit.indexOf('uci_commit(') < commit.indexOf('sync_committed_config('));
  assert.match(commit, /length <= MAX_CONFIG_SIZE/);
});

test('config_set performs direct commit/reload without pending metadata or rollback snapshots', () => {
  const set = withoutComments(definition('config_set').text);
  assert.doesNotMatch(set, /\bguarded\b/);
  for (const symbol of ['restore_snapshot', 'confirm_snapshot', 'save_pending', 'pending_description',
    'random_hex', 'watchdog_healthy', 'watchdog_still_healthy', 'R3G_APPLY_SECONDS', 'APPLY_FILE']) {
    assert.doesNotMatch(set, new RegExp(`\\b${symbol}\\b`),
      `Direct config saves must not use ${symbol}.`);
  }
  for (const symbol of ['commit_changes', 'reload_pending']) {
    assert.match(set, new RegExp(`\\b${symbol}\\s*\\(`),
      `Direct config saves must call ${symbol}.`);
  }
  const staleGate = set.indexOf('apply_is_pending()');
  const prepare = set.indexOf('prepare_network(');
  const commit = set.indexOf('commit_changes(');
  const reload = set.indexOf('reload_pending(action)');
  assert(staleGate >= 0 && staleGate < prepare && prepare < commit && commit < reload,
    'Reject stale legacy transactions, then prepare, commit and reload exactly once.');
  assert.doesNotMatch(set, /\b(?:create_snapshot|finish_snapshot|restore_snapshot)\s*\(/,
    'Current direct saves must not create or retire rollback snapshots.');
  assert.match(set, /add_bool\(out,\s*"applied",\s*true\)/,
    'Direct config saves must return applied=true.');
  assert.doesNotMatch(set, /R3G_APPLY_SECONDS|deadline|activate_at|p\.token/,
    'Direct config saves must not create a 90-second countdown or token.');
});

test('legacy extracted C recovery handles only injected pre-existing transactions and durable restore failures', t => {
  const zig = path.join(TOOLROOT, 'zig-x86_64-windows-0.14.1/zig.exe');
  const jsonPrefix = path.join(TOOLROOT, 'staging-win');
  if (WINDOWS && (!fs.existsSync(zig) || !fs.existsSync(path.join(jsonPrefix, 'lib/libjson-c.a')))) {
    t.skip('Requires the existing Windows Zig/json-c tools; no download or mock library substitution.');
    return;
  }
  let flags;
  if (!WINDOWS) {
    const discovery = spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
    if (discovery.error || discovery.status !== 0) {
      t.skip('Requires a real host C compiler and json-c development package.');
      return;
    }
    flags = discovery.stdout.trim().split(/\s+/);
  }
  const functions = ['fail', 'invalid', 'object_keys', 'string_value', 'string_field', 'hex_id',
    'ipv4_number', 'pool_valid', 'host_ip_valid',
    'snapshot_included', 'snapshot_required',
    'save_marker', 'load_marker', 'confirm_snapshot', 'save_pending', 'metadata_integer', 'metadata_string',
    'load_pending', 'restore_snapshot', 'finish_snapshot', 'finish_restored', 'reload_pending',
    'sync_committed_config',
    'same_transaction', 'pending_authorized', 'pending_description', 'apply_is_pending', 'request_pending',
    'apply_confirm', 'apply_revert', 'watchdog_restore', 'watchdog_activate', 'apply_watchdog', 'apply_boot_restore']
    .map(definition).sort((a, b) => a.start - b.start).map(item => item.text).join('\n\n');
  const snapshots = /static const struct \{[\s\S]*?\} snapshot_files\[\] = \{[\s\S]*?^\};/m.exec(source)?.[0];
  assert(snapshots, 'Missing fixed snapshot table');
  const macros = source.split(/\r?\n/).filter(line => /^#define (?:APPLY_FILE|SNAP_MARKER|ORDINARY_BACKUP|MAX_CONFIG_SIZE|MAX_DNS_RULE_TEXT|MAX_LEASES|MAX_RADIOS|MAX_WIFI_IFACES|RELOAD_TIMEOUT|WORKER_GRACE)\b/.test(line)).join('\n');
  const harness = `
#include "r3g.h"
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <arpa/inet.h>
#ifndef O_CLOEXEC
#define O_CLOEXEC 0x1000
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0x2000
#endif
#ifndef O_NONBLOCK
#define O_NONBLOCK 0x4000
#endif
#ifndef S_ISREG
#define S_ISREG(mode) (((mode) & S_IFMT) == S_IFREG)
#endif
#define LOG_ERR 3
#define LOG_NOTICE 5
${macros}
${snapshots}
${struct('snapshot')}
${struct('pending')}

/* Virtual files only: no open(), unlink(), /etc access, child processes or
 * production random/constant-time primitives are linked into this unit. */
struct fixture_file { const char *path; bool exists; json_object *json; const char *text; };
static struct fixture_file files[] = {
 { SNAP_MARKER, false, NULL, NULL }, { APPLY_FILE, false, NULL, NULL },
 { "/etc/config/network", false, NULL, NULL }, { "/etc/config/wireless", false, NULL, NULL },
 { "/etc/config/uhttpd", false, NULL, NULL }, { R3G_ROLLBACK "/network", false, NULL, NULL },
 { R3G_ROLLBACK "/wireless", false, NULL, NULL }, { R3G_ROLLBACK "/uhttpd", false, NULL, NULL }
};
static long long now = 110;
static const char *fail_unlink, *fail_save, *fail_command;
static unsigned fail_commands, copies, ncalls;
static unsigned heartbeat_calls;
static bool heartbeat_error;
static bool lease_available;
static bool save_visible, alive;
static struct fixture_file *opened;
static size_t read_position, read_chunk;
static bool open_error, stat_error, read_error, read_interrupt, sync_error, close_error;
static char calls[40][96];
static struct fixture_file *file(const char *p) {
 for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) if (!strcmp(files[i].path, p)) return &files[i];
 return NULL;
}
static void erase(struct fixture_file *f) {
 if (f->json) json_object_put(f->json);
 f->json = NULL; f->text = NULL; f->exists = false;
}
static bool path_exists(const char *p) { struct fixture_file *f = file(p); return f && f->exists; }
static bool regular_config(const char *p) { return path_exists(p); }
static bool sync_directory(const char *p) { (void)p; return true; }
static bool runtime_directory(void) { return true; }
static bool rollback_directory(void) { return true; }
static bool unlink_known(const char *p) {
 struct fixture_file *f = file(p);
 if (fail_unlink && !strcmp(fail_unlink, p)) return false;
 if (f) erase(f);
 return true;
}
static json_object *load_json(const char *p) {
 struct fixture_file *f = file(p); return f && f->exists && f->json ? json_object_get(f->json) : NULL;
}
static bool save_json(const char *p, const char *directory, json_object *o) {
 struct fixture_file *f = file(p); bool failed = fail_save && !strcmp(fail_save, p);
 (void)directory;
 if (!f || (failed && !save_visible)) return false;
 erase(f); f->exists = true;
 f->json = json_tokener_parse(json_object_to_json_string_ext(o, JSON_C_TO_STRING_PLAIN));
 return f->json && !failed;
}
static int fixture_open(const char *p, int flags) {
 assert(flags == (O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
 opened = file(p); read_position = 0;
 return !open_error && opened && opened->exists ? 10 : -1;
}
static int fixture_fstat(int fd, struct stat *st) {
 assert(fd == 10); memset(st, 0, sizeof(*st)); st->st_mode = S_IFREG;
 st->st_size = opened->text ? strlen(opened->text) : 0; return stat_error ? -1 : 0;
}
static ssize_t fixture_read(int fd, void *out, size_t count) {
 size_t remaining = strlen(opened->text) - read_position;
 assert(fd == 10);
 if (read_interrupt) { read_interrupt = false; errno = EINTR; return -1; }
 if (read_error) { errno = EIO; return -1; }
 if (count > remaining) count = remaining;
 if (read_chunk && count > read_chunk) count = read_chunk;
 memcpy(out, opened->text + read_position, count); read_position += count; return (ssize_t)count;
}
static int fixture_fsync(int fd) { assert(fd == 10); return sync_error ? -1 : 0; }
static int fixture_close(int fd) { assert(fd == 10); opened = NULL; return close_error ? -1 : 0; }
#define open fixture_open
#define fstat fixture_fstat
#define read fixture_read
#define fsync fixture_fsync
#define close fixture_close
bool copy_private(const char *from, const char *to) {
 struct fixture_file *a = file(from), *b = file(to);
 if (!a || !a->exists || !b) return false;
 copies++; b->exists = true; b->text = a->text; return true;
}
long long monotime(void) { return now; }
static pid_t fixture_pid(void) { return 777; }
#define getpid fixture_pid
static bool process_alive(pid_t p) { return p > 1 && alive; }
bool random_hex(char *out, size_t bytes) { memset(out, 'c', bytes * 2); out[bytes * 2] = 0; return true; }
bool secure_equal(const char *a, const char *b) { return !strcmp(a, b); }
int global_lock(void) { return 3; }
void global_unlock(int fd) { assert(fd == 3); }
static void syslog(int level, const char *format, ...) { (void)level; (void)format; }
void set_error(struct api_error *e, int status, const char *code, const char *message) {
 if (!e) return;
 e->status = status; snprintf(e->code, sizeof(e->code), "%s", code);
 snprintf(e->message, sizeof(e->message), "%s", message);
}
void add_int(json_object *o, const char *k, int64_t v) { json_object_object_add(o, k, json_object_new_int64(v)); }
void add_bool(json_object *o, const char *k, bool v) { json_object_object_add(o, k, json_object_new_boolean(v)); }
void add_string(json_object *o, const char *k, const char *v) { json_object_object_add(o, k, json_object_new_string(v)); }
int run_command(const char *const argv[], char *out, size_t capacity, unsigned timeout) {
 (void)out; (void)capacity; assert(timeout == RELOAD_TIMEOUT); assert(ncalls < 40);
 snprintf(calls[ncalls++], sizeof(calls[0]), "%s %s", argv[0], argv[1]);
 if (fail_command && fail_commands && !strcmp(fail_command, argv[0])) { fail_commands--; return 1; }
  return 0;
}
static bool watchdog_heartbeat_write(void) {
  heartbeat_calls++;
  return !heartbeat_error;
}
static bool watchdog_lease_acquire(void) { return lease_available; }

${functions}

static unsigned assertions;
#define CHECK(x) do { assertions++; if (!(x)) { fprintf(stderr, "line %d: %s\\n", __LINE__, #x); exit(1); } } while (0)
static bool field_bool(json_object *o, const char *key) {
 json_object *v; return json_object_object_get_ex(o, key, &v) && json_object_get_boolean(v);
}
static struct snapshot fixture(void) {
 struct snapshot snap = { .present = {true, true, true}, .confirmed = false, .kind = "network", .created = 100 };
 for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) erase(&files[i]);
  fail_save = fail_unlink = fail_command = NULL; fail_commands = copies = ncalls = 0;
  heartbeat_calls = 0; heartbeat_error = false; lease_available = true;
 save_visible = alive = false; now = 110;
 opened = NULL; read_position = read_chunk = 0;
 open_error = stat_error = read_error = read_interrupt = sync_error = close_error = false;
 for (size_t i = 0; i < 3; i++) {
  file(snapshot_files[i].saved)->exists = true; file(snapshot_files[i].saved)->text = "old";
  file(snapshot_files[i].live)->exists = true; file(snapshot_files[i].live)->text = "new";
 }
 CHECK(save_marker(&snap)); return snap;
}
static struct pending transaction(const char *phase, const char *kind) {
 struct pending p; memset(&p, 0, sizeof(p)); memset(p.token, 'b', 64); memset(p.owner, 'a', 64);
 snprintf(p.kind, sizeof(p.kind), "%s", kind); snprintf(p.phase, sizeof(p.phase), "%s", phase);
 snprintf(p.lan_ip, sizeof(p.lan_ip), "%s", "192.168.8.1");
 p.created = 100; p.deadline = 190; p.activate_at = 102; p.activated = !strcmp(phase, "active");
 CHECK(save_pending(&p)); return p;
}
static struct session owner(void) {
 struct session s; memset(&s, 0, sizeof(s)); memset(s.id, 'a', 64); s.created = 90; return s;
}
static json_object *request(const struct pending *p) {
 json_object *o = json_object_new_object(); add_string(o, "token", p->token); return o;
}
static void check_live(const char *value) {
 for (size_t i = 0; i < 3; i++) CHECK(file(snapshot_files[i].live)->text && !strcmp(file(snapshot_files[i].live)->text, value));
}
int main(void) {
 struct snapshot snap, loaded; struct pending p, current; struct session s = owner();
 struct api_error e; json_object *body, *out;

  /* Historical marker kinds retain their exact file coverage. These records
   * are explicitly injected; new config_set saves must never create them. */
 const struct { const char *action; unsigned included, required; } coverage[] = {
  { "network", 7, 5 }, { "wifi", 7, 5 }, { "vlan", 21, 21 },
  { "ipv6", 9, 9 }, { "routes", 1, 1 }, { "dhcp", 29, 29 },
  { "dns", 104, 8 }, { "nat", 16, 16 }
 };
 CHECK(sizeof(snapshot_files) / sizeof(snapshot_files[0]) == 7);
 for (size_t i = 0; i < sizeof(coverage) / sizeof(coverage[0]); i++) {
  for (size_t index = 0; index <= sizeof(snapshot_files) / sizeof(snapshot_files[0]); index++) {
   CHECK(snapshot_included(coverage[i].action, index) == !!(coverage[i].included & (1U << index)));
   CHECK(snapshot_required(coverage[i].action, index) == !!(coverage[i].required & (1U << index)));
  }
 }
 CHECK(!snapshot_included("unknown", 0) && !snapshot_required("unknown", 0));

 CHECK(pool_valid("192.168.8.1", "255.255.255.0", 100, 150));
 CHECK(!pool_valid("192.168.8.1", "255.255.255.0", 1, 10));
 CHECK(!pool_valid("192.168.8.1", "255.255.255.128", 100, 150));
 CHECK(!pool_valid("192.168.8.1", "255.255.255.0", 254, 2));
 CHECK(!pool_valid("192.168.8.1", "255.255.255.0", 0, 100));
 CHECK(host_ip_valid("192.168.8.20", "192.168.8.1", "255.255.255.0"));
 CHECK(!host_ip_valid("192.168.8.20", "192.168.8.20", "255.255.255.0"));
 CHECK(!host_ip_valid("192.168.8.20", "192.168.9.1", "255.255.255.0"));
 CHECK(!host_ip_valid("192.168.8.0", "192.168.8.1", "255.255.255.0"));
  CHECK(!host_ip_valid("192.168.8.255", "192.168.8.1", "255.255.255.0"));

  snap = fixture(); erase(file(SNAP_MARKER)); heartbeat_error = true;
  CHECK(apply_watchdog() == 1 && heartbeat_calls == 1 && !apply_is_pending());
  heartbeat_error = false; CHECK(apply_watchdog() == 0 && heartbeat_calls == 2);
  snap = fixture(); erase(file(SNAP_MARKER)); lease_available = false;
  CHECK(apply_watchdog() == 1 && heartbeat_calls == 0 && !apply_is_pending());
  lease_available = true;
  snap = fixture(); p = transaction("waiting", "network");
  CHECK(apply_watchdog() == 0 && heartbeat_calls == 0 && apply_is_pending());

  snap = fixture(); CHECK(sync_committed_config("/etc/config/network", "new", 3));
 CHECK(!sync_committed_config("/etc/config/network", "old", 3));
 CHECK(!sync_committed_config("/etc/config/network", "new?", 4));
 read_chunk = 1; read_interrupt = true; CHECK(sync_committed_config("/etc/config/network", "new", 3));
 read_error = true; CHECK(!sync_committed_config("/etc/config/network", "new", 3)); read_error = false;
 sync_error = true; CHECK(!sync_committed_config("/etc/config/network", "new", 3)); sync_error = false;
 close_error = true; CHECK(!sync_committed_config("/etc/config/network", "new", 3)); close_error = false;
 stat_error = true; CHECK(!sync_committed_config("/etc/config/network", "new", 3)); stat_error = false;
 open_error = true; CHECK(!sync_committed_config("/etc/config/network", "new", 3)); open_error = false;

 snap = fixture(); CHECK(load_marker(&loaded)); CHECK(!loaded.confirmed && loaded.created == 100);
 json_object_object_del(file(SNAP_MARKER)->json, "confirmed");
 CHECK(load_marker(&loaded) && !loaded.confirmed); /* Existing v1 marker. */
 add_string(file(SNAP_MARKER)->json, "confirmed", "false"); CHECK(!load_marker(&loaded));

 snap = fixture(); p = transaction("active", "network"); p.created = 99;
 CHECK(!confirm_snapshot(&p)); CHECK(load_marker(&loaded) && !loaded.confirmed);

 snap = fixture(); p = transaction("active", "network");
 { struct session other = s; memset(other.id, 'd', 64); other.created = p.created - 1;
   CHECK(!pending_authorized(&p, &other)); other.created++; CHECK(pending_authorized(&p, &other));
   other.created = now + 1; CHECK(!pending_authorized(&p, &other)); }

 snap = fixture(); p = transaction("active", "network"); body = request(&p); memset(&e, 0, sizeof(e));
 out = apply_confirm(body, &s, &e); CHECK(out && !e.status && field_bool(out, "confirmed"));
 CHECK(!apply_is_pending()); check_live("new"); CHECK(copies == 0); json_object_put(out); json_object_put(body);

 snap = fixture(); p = transaction("active", "network"); body = request(&p); memset(&e, 0, sizeof(e));
 fail_save = SNAP_MARKER; out = apply_confirm(body, &s, &e);
 CHECK(!out && e.status == 500 && !strcmp(e.code, "confirm_persist_failed"));
 CHECK(load_marker(&loaded) && !loaded.confirmed); CHECK(path_exists(R3G_ROLLBACK "/network"));
 fail_save = NULL; json_object_put(body);

 snap = fixture(); p = transaction("active", "network"); body = request(&p); memset(&e, 0, sizeof(e));
 fail_unlink = SNAP_MARKER; out = apply_confirm(body, &s, &e);
 CHECK(!out && !strcmp(e.code, "confirm_cleanup_failed")); CHECK(load_marker(&loaded) && loaded.confirmed);
 fail_unlink = NULL; erase(file(APPLY_FILE)); CHECK(apply_boot_restore() == 0);
 check_live("new"); CHECK(copies == 0 && !apply_is_pending()); json_object_put(body);

 snap = fixture(); snap.confirmed = true; CHECK(save_marker(&snap));
 erase(file(R3G_ROLLBACK "/network")); CHECK(load_marker(&loaded) && loaded.confirmed);
 CHECK(apply_boot_restore() == 0); check_live("new"); CHECK(copies == 0 && !apply_is_pending());

 snap = fixture(); erase(file(R3G_ROLLBACK "/network"));
 CHECK(apply_boot_restore() == 1); CHECK(path_exists(SNAP_MARKER)); CHECK(copies == 0); check_live("new");

 snap = fixture(); p = transaction("waiting", "network"); erase(file(R3G_ROLLBACK "/network"));
 CHECK(apply_watchdog() == 1); CHECK(path_exists(SNAP_MARKER) && path_exists(APPLY_FILE));
  CHECK(copies == 0 && ncalls == 0 && heartbeat_calls == 0); check_live("new");

 snap = fixture(); p = transaction("waiting", "wifi");
 CHECK(apply_watchdog() == 1); CHECK(path_exists(SNAP_MARKER) && !path_exists(APPLY_FILE));
 CHECK(copies == 0 && ncalls == 0); CHECK(apply_watchdog() == 0); check_live("old");
 CHECK(!apply_is_pending() && !strcmp(calls[0], "/etc/init.d/network reload"));

 snap = fixture(); CHECK(apply_boot_restore() == 0); check_live("old"); CHECK(copies == 3 && !apply_is_pending());

 snap = fixture(); p = transaction("waiting", "network"); now = 190;
 CHECK(apply_watchdog() == 0); check_live("old"); CHECK(!apply_is_pending());
 CHECK(ncalls == 3 && !strcmp(calls[0], "/etc/init.d/network reload") &&
       !strcmp(calls[1], "/etc/init.d/dnsmasq reload") && !strcmp(calls[2], "/etc/init.d/uhttpd restart"));

 snap = fixture(); p = transaction("waiting", "network"); CHECK(apply_watchdog() == 0);
 CHECK(load_pending(&current) && current.activated && !strcmp(current.phase, "active"));
 CHECK(load_marker(&loaded) && !loaded.confirmed); CHECK(copies == 0 && ncalls == 3); check_live("new");

 snap = fixture(); snprintf(snap.kind, sizeof(snap.kind), "%s", "wifi"); CHECK(save_marker(&snap));
 p = transaction("waiting", "wifi"); CHECK(apply_watchdog() == 0);
 CHECK(load_pending(&current) && current.activated); CHECK(ncalls == 2 && !strcmp(calls[0], "/sbin/wifi reload"));

 snap = fixture(); p = transaction("confirming", "network"); CHECK(apply_watchdog() == 0);
 check_live("old"); CHECK(!apply_is_pending()); /* /tmp alone is not a terminal decision. */

 snap = fixture(); snap.confirmed = true; CHECK(save_marker(&snap));
 p = transaction("active", "network"); now = 200; CHECK(apply_watchdog() == 0);
 check_live("new"); CHECK(!apply_is_pending() && copies == 0 && ncalls == 0);

 snap = fixture(); p = transaction("active", "network"); body = request(&p); memset(&e, 0, sizeof(e)); now = 190;
 CHECK(!apply_confirm(body, &s, &e) && e.status == 409 && !strcmp(e.code, "apply_expired"));
 CHECK(load_marker(&loaded) && !loaded.confirmed); json_object_put(body);

 snap = fixture(); p = transaction("active", "network"); body = request(&p); memset(&e, 0, sizeof(e));
 out = apply_revert(body, &s, &e); CHECK(out && !e.status && field_bool(out, "reverting"));
 json_object_put(out); json_object_put(body); now += 2; CHECK(apply_watchdog() == 0); check_live("old"); CHECK(!apply_is_pending());

 snap = fixture(); p = transaction("waiting", "network"); fail_command = "/etc/init.d/dnsmasq"; fail_commands = 1;
 CHECK(apply_watchdog() == 0); check_live("old"); CHECK(!apply_is_pending() && ncalls == 6);

 snap = fixture(); fail_command = "/etc/init.d/network"; fail_commands = 1;
 CHECK(apply_watchdog() == 1); CHECK(load_pending(&current) && current.recovery && !strcmp(current.phase, "rollback_failed"));
 CHECK(copies == 3 && ncalls == 3); now++;
 CHECK(apply_watchdog() == 0); CHECK(copies == 3 && ncalls == 3); /* Recovery respects its retry backoff. */
 now += 5; CHECK(apply_watchdog() == 0); CHECK(!apply_is_pending() && copies == 6 && ncalls == 6);

 for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) erase(&files[i]);
 printf("PASS: %u source-derived C assertions (virtual filesystem/services only)\\n", assertions); return 0;
}
`;
  const build = fs.mkdtempSync(path.join(WINDOWS ? path.join(process.env.LOCALAPPDATA, 'Temp/opencode') : os.tmpdir(), 'r3g-config-contract-'));
  const input = path.join(build, 'contract.c');
  const binary = path.join(build, WINDOWS ? 'contract.exe' : 'contract');
  fs.writeFileSync(input, harness);
  const common = ['-std=c99', '-Wall', '-Wextra', '-Werror', '-O1', '-I', path.join(ROOT, 'package/r3g-ui/src'), input,
    path.join(ROOT, 'package/r3g-ui/src/validate.c')];
  if (WINDOWS) {
    fs.mkdirSync(path.join(build, 'compat/arpa'), { recursive: true });
    fs.writeFileSync(path.join(build, 'compat/arpa/inet.h'), '#include <winsock2.h>\n#include <ws2tcpip.h>\n');
    common.push('-I', path.join(build, 'compat'));
  }
  if (WINDOWS) command(zig, ['cc', '-target', 'x86_64-windows-gnu', ...common,
    '-I', path.join(jsonPrefix, 'include'), path.join(jsonPrefix, 'lib/libjson-c.a'), '-lws2_32', '-o', binary], { cwd: build });
  else command(process.env.CC || 'cc', [...common, ...flags, '-o', binary], { cwd: build });
  const output = command(binary, [], { cwd: build });
  assert.match(output, /PASS: \d+ source-derived C assertions/);
  t.diagnostic(output.trim());
});

test('actual extracted config_set covers every direct action with one direct commit/reload', t => {
  const setSource = definition('config_set').text;
  const executable = withoutComments(setSource);
  assert.doesNotMatch(executable, /\b(?:guarded|restore_snapshot|finish_restored|save_pending|pending_description|random_hex|watchdog_healthy|watchdog_still_healthy|R3G_APPLY_SECONDS)\b/,
    'This fixture executes the direct path, not a retired guarded/watchdog-save orchestration.');
  assert.doesNotMatch(executable, /\b(?:create_snapshot|finish_snapshot|restore_snapshot)\s*\(/);
  const preparers = [...executable.matchAll(/!strcmp\(action,\s*"([^"]+)"\)\)\s*prepared\s*=\s*prepare_(\w+)\(/g)];
  assert.deepEqual(preparers.map(match => match[1]).sort(), [...CONFIG_ACTIONS].sort(),
    'Every implemented action, including DDNS and backend-only NAT, must prepare exactly once.');
  for (const [, action, handler] of preparers)
    assert.equal(handler, action, `${action} must call its own preparer.`);
  const zig = path.join(TOOLROOT, 'zig-x86_64-windows-0.14.1/zig.exe');
  const jsonPrefix = path.join(TOOLROOT, 'staging-win');
  if (WINDOWS && (!fs.existsSync(zig) || !fs.existsSync(path.join(jsonPrefix, 'lib/libjson-c.a')))) {
    t.skip('Requires the existing Windows Zig/json-c tools; no download or mock library substitution.');
    return;
  }
  let flags;
  if (!WINDOWS) {
    const discovery = spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
    if (discovery.error || discovery.status !== 0) {
      t.skip('Requires a real host C compiler and json-c development package.');
      return;
    }
    flags = discovery.stdout.trim().split(/\s+/);
  }
  const configConstants = source.split(/\r?\n/)
    .filter(line => /^#define MAX_DNS_RULE_TEXT\b/.test(line)).join('\n');
  const harness = String.raw`
#include "r3g.h"
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#ifndef INET_ADDRSTRLEN
#define INET_ADDRSTRLEN 16
#endif
${configConstants}
${struct('changes')}

/* Behavioral doubles only, deliberately NOT libuci or a POSIX ABI. Only the
 * actual config_set orchestration below is under test. No filesystem/process
 * syscall, real configuration backend or production random primitive is linked.
 * No snapshot, watchdog-save, pending metadata or automatic restore dependency
 * is supplied; adding one must fail this test. */
struct uci_package { unsigned revision; };
struct uci_context { struct uci_package package; };
static struct {
    bool held, pending, reboot, reload_ok, partial_commit;
    unsigned locks, unlocks, fail_lock, allocations, frees, active, fail_allocate;
    unsigned prepares, fail_prepare, revision, pending_checks, reboot_checks;
    unsigned commits, commit_failure, reloads;
    const char *action;
    char trace[64];
    size_t trace_length;
} state;
static unsigned checks;
#define CHECK(expr) do { checks++; if (!(expr)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #expr); exit(1); } } while (0)
static void step(char event)
{
    CHECK(state.trace_length + 1 < sizeof(state.trace));
    state.trace[state.trace_length++] = event;
    state.trace[state.trace_length] = 0;
}

void set_error(struct api_error *e, int status, const char *code, const char *message)
{
    if (!e) return;
    e->status = status;
    snprintf(e->code, sizeof(e->code), "%s", code);
    snprintf(e->message, sizeof(e->message), "%s", message);
}
${definition('fail').text}
${definition('hex_id').text}
int global_lock(void)
{
    CHECK(!state.held);
    step('L');
    if (++state.locks == state.fail_lock) return -1;
    state.held = true;
    return 17;
}
void global_unlock(int fd)
{
    if (fd < 0) return;
    CHECK(fd == 17 && state.held);
    step('U');
    state.held = false;
    state.unlocks++;
}
bool apply_is_pending(void) { CHECK(state.held); state.pending_checks++; return state.pending; }
static bool path_exists(const char *p)
{
    CHECK(state.held && !strcmp(p, R3G_RUNTIME "/reboot"));
    state.reboot_checks++;
    return state.reboot;
}
static struct uci_context *uci_alloc_context(void)
{
    struct uci_context *ctx;
    CHECK(state.held);
    step('A');
    if (++state.allocations == state.fail_allocate) return NULL;
    ctx = calloc(1, sizeof(*ctx));
    CHECK(ctx != NULL);
    state.active++;
    return ctx;
}
static void uci_free_context(struct uci_context *ctx)
{
    CHECK(ctx != NULL && state.active > 0);
    CHECK(state.held);
    step('F');
    state.frees++;
    state.active--;
    free(ctx);
}
static bool prepare_fixture(const char *action, struct uci_context *ctx, json_object *body,
                            struct changes *ch, struct api_error *e)
{
    struct changes empty;
    memset(&empty, 0, sizeof(empty));
    CHECK(state.held && ctx && body && ch->count == 0);
    CHECK(!memcmp(ch, &empty, sizeof(empty)));
    CHECK(state.action && !strcmp(state.action, action));
    CHECK(state.pending_checks == 1 && state.reboot_checks == 1);
    step('P');
    if (++state.prepares == state.fail_prepare)
        return fail(e, 400, "invalid_config", "Fixture validation failed.");
    ctx->package.revision = state.revision;
    ch->packages[ch->count++] = &ctx->package;
    snprintf(ch->lan_ip, sizeof(ch->lan_ip), "192.168.%u.1", state.revision);
    return true;
}
${CONFIG_ACTIONS.map(action => `
static bool prepare_${action}(struct uci_context *ctx, json_object *body,
                              struct changes *ch, struct api_error *e)
{
    return prepare_fixture("${action}", ctx, body, ch, e);
}`).join('\n')}
long long monotime(void) { return 110; }
static bool commit_changes(struct uci_context *ctx, struct changes *ch, struct api_error *e)
{
    CHECK(state.held && ch->count == 1 && ch->packages[0] == &ctx->package);
    CHECK(ctx->package.revision == state.revision);
    CHECK(state.prepares == 1 && !state.commits && !state.reloads);
    step('C');
    state.commits++;
    state.partial_commit = true;
    if (state.commit_failure == 1)
        return fail(e, 500, "uci_commit_failed", "Fixture partial commit failed.");
    if (state.commit_failure == 2) return false;
    return true;
}
static bool reload_pending(const char *action)
{
    CHECK(state.held && state.commits == 1 && !state.reloads && state.partial_commit);
    CHECK(!strcmp(action, state.action));
    step('R');
    state.reloads++;
    return state.reload_ok;
}
void add_bool(json_object *o, const char *key, bool value)
{
    json_object_object_add(o, key, json_object_new_boolean(value));
}

${setSource}

static void reset(void)
{
    CHECK(!state.held && !state.active);
    memset(&state, 0, sizeof(state));
    state.reload_ok = true;
    state.revision = 8;
    state.reload_ok = true;
}
static void request(const char *action, const struct session *s, int status, const char *code)
{
    struct api_error e = {0};
    json_object *body = json_object_new_object();
    state.action = action;
    json_object *out = config_set(action, body, s, &e);
    CHECK(!state.held && !state.active);
    CHECK(e.status == status);
    if (status) { CHECK(!out && !strcmp(e.code, code)); }
    else {
        json_object *applied = NULL;
        CHECK(out && json_object_is_type(out, json_type_object));
        CHECK(json_object_object_length(out) == 1);
        CHECK(json_object_object_get_ex(out, "applied", &applied));
        CHECK(json_object_is_type(applied, json_type_boolean) && json_object_get_boolean(applied));
        json_object_put(out);
    }
    CHECK(state.unlocks == state.locks - (state.fail_lock ? 1U : 0U));
    CHECK(state.frees == state.allocations - (state.fail_allocate ? 1U : 0U));
    json_object_put(body);
}
static void unchanged(void)
{
    CHECK(!state.commits && !state.reloads && !state.partial_commit);
}
int main(void)
{
    struct session s = {0}, bad = {0};
    memset(s.id, 'c', 64);

    reset(); request("network", NULL, 401, "auth_required"); unchanged(); CHECK(!state.locks);
    reset(); request("wifi", &bad, 401, "auth_required"); unchanged(); CHECK(!state.locks);
    reset(); request(NULL, &s, 404, "unknown_config"); unchanged(); CHECK(!state.locks);
    reset(); request("unknown", &s, 404, "unknown_config"); unchanged(); CHECK(!state.prepares);
    reset(); state.fail_lock = 1; request("network", &s, 503, "busy"); unchanged(); CHECK(!state.allocations);
    const char *actions[] = { ${CONFIG_ACTIONS.map(action => `"${action}"`).join(', ')} };
    for (size_t i = 0; i < sizeof(actions) / sizeof(actions[0]); i++) {
        reset(); state.fail_lock = 1; request(actions[i], &s, 503, "busy"); unchanged();
        CHECK(!state.allocations && !state.prepares && !strcmp(state.trace, "L"));
        reset(); state.pending = true; request(actions[i], &s, 409, "apply_pending"); unchanged();
        CHECK(!state.allocations && !state.prepares && state.pending_checks == 1);
        reset(); state.reboot = true; request(actions[i], &s, 409, "apply_pending"); unchanged();
        CHECK(!state.allocations && !state.prepares && state.reboot_checks == 1);
        reset(); state.fail_allocate = 1; request(actions[i], &s, 500, "out_of_memory"); unchanged();
        CHECK(state.allocations == 1 && !state.prepares && !strcmp(state.trace, "LAU"));
        reset(); state.fail_prepare = 1; request(actions[i], &s, 400, "invalid_config"); unchanged();
        CHECK(state.prepares == 1 && !strcmp(state.trace, "LAPFU"));
        reset(); request(actions[i], &s, 0, NULL);
        CHECK(state.locks == 1 && state.allocations == 1 && state.prepares == 1);
        CHECK(state.commits == 1 && state.reloads == 1 && state.partial_commit);
        CHECK(!strcmp(state.trace, "LAPCRFU"));

        /* A partial commit or reload error cannot be retried or auto-restored.
         * The error remains explicit and locks/contexts are released once. */
        reset(); state.commit_failure = 1; request(actions[i], &s, 500, "uci_commit_failed");
         CHECK(state.commits == 1 && !state.reloads && state.partial_commit);
         CHECK(state.prepares == 1 && state.locks == 1 && !strcmp(state.trace, "LAPCFU"));
         reset(); state.commit_failure = 2; request(actions[i], &s, 500, "commit_failed_may_be_applied");
         CHECK(state.commits == 1 && !state.reloads && state.partial_commit);
         CHECK(state.prepares == 1 && state.locks == 1 && !strcmp(state.trace, "LAPCFU"));
         reset(); state.reload_ok = false; request(actions[i], &s, 500, "reload_failed_committed");
         CHECK(state.commits == 1 && state.reloads == 1 && state.partial_commit);
         CHECK(state.prepares == 1 && state.locks == 1 && !strcmp(state.trace, "LAPCRFU"));
    }
    printf("PASS: %u direct config_set orchestration assertions across %zu actions (virtual UCI/locks/services only)\n",
           checks, sizeof(actions) / sizeof(actions[0]));
    return 0;
}
`;
  const build = fs.mkdtempSync(path.join(WINDOWS ? path.join(process.env.LOCALAPPDATA, 'Temp/opencode') : os.tmpdir(), 'r3g-config-direct-'));
  const input = path.join(build, 'direct.c');
  const binary = path.join(build, WINDOWS ? 'direct.exe' : 'direct');
  fs.writeFileSync(input, harness);
  const common = ['-std=c99', '-Wall', '-Wextra', '-Werror', '-O1', '-I', path.join(ROOT, 'package/r3g-ui/src'), input];
  if (WINDOWS) command(zig, ['cc', '-target', 'x86_64-windows-gnu', ...common,
    '-I', path.join(jsonPrefix, 'include'), path.join(jsonPrefix, 'lib/libjson-c.a'), '-o', binary], { cwd: build });
  else command(process.env.CC || 'cc', [...common, ...flags, '-o', binary], { cwd: build });
  const output = command(binary, [], { cwd: build });
  assert.match(output, new RegExp(`PASS: \\d+ direct config_set orchestration assertions across ${CONFIG_ACTIONS.length} actions`));
  t.diagnostic(output.trim());
});

const shell = WINDOWS ? path.join(TOOLROOT, 'git/usr/bin/dash.exe') : '/bin/sh';
const shellAvailable = fs.existsSync(shell);
function defaultsFixture({ ip = '192.168.8.1', proto = 'static', failSet = '', failDelete = '', failEnable = '' } = {}) {
  // Replace fixed production side-effect sites with shell functions. Never
  // install anything under /etc, invoke real UCI/services, or source host files.
  const safe = defaults.replace('. /lib/functions.sh', ': # fixture functions supplied below')
    .replace('[ -s /etc/config/wireless ]', '[ "$fixture_wireless" = 1 ]')
    .replace('mkdir -p /etc/r3g-ui', 'fixture_mkdir')
    .replace('chmod 700 /etc/r3g-ui', 'fixture_chmod')
    .replace('/etc/init.d/r3g-ui enable', 'fixture_enable r3g-ui')
    .replace('/etc/init.d/uhttpd enable', 'fixture_enable uhttpd');
  assert(!/^\s*(?:\. \/lib|mkdir |chmod |\/etc\/init\.d)/m.test(safe), 'Unmocked shell side effect');
  const prelude = `
main_enabled=1 inherited_enabled=1 http_deleted=0 fixture_wireless=1 loaded=
trap 'printf "STATE:main=%s inherited=%s http_deleted=%s\\n" "$main_enabled" "$inherited_enabled" "$http_deleted"' 0
logger() { printf 'LOG:%s\\n' "$*"; }
uci() {
 [ "$1" != -q ] || shift
 case "$1" in
 get)
  case "$2" in
   network.lan.ipaddr) printf '%s\\n' "$FIXTURE_IP" ;;
   network.lan.proto) printf '%s\\n' "$FIXTURE_PROTO" ;;
   uhttpd.main.listen_http) [ "$http_deleted" = 0 ] || return 1; printf '0.0.0.0:80\\n' ;;
   uhttpd.main.listen_https) printf '0.0.0.0:443\\n' ;;
   uhttpd.main.json_script) return 1 ;;
   *) return 65 ;;
  esac ;;
 set)
  printf 'SET:%s\\n' "$2"
  [ "$2" != "$FAIL_SET" ] || return 1
  case "$2" in
   uhttpd.main.enabled=0) main_enabled=0 ;;
   uhttpd.main.enabled=1) main_enabled=1 ;;
   uhttpd.inherited.enabled=0) inherited_enabled=0 ;;
  esac ;;
 delete)
  printf 'DELETE:%s\\n' "$2"
  [ "$2" != "$FAIL_DELETE" ] || return 1
  [ "$2" != uhttpd.main.listen_http ] || http_deleted=1 ;;
 commit) printf 'COMMIT:%s\\n' "$2" ;;
 *) printf 'Unexpected UCI command\\n' >&2; return 65 ;;
 esac
}
config_load() { loaded="$1"; }
config_foreach() {
 case "$loaded:$2" in
  uhttpd:uhttpd) "$1" main; "$1" inherited ;;
  firewall:defaults) "$1" cfgdefaults ;;
  firewall:zone) "$1" wan; "$1" guest ;;
  wireless:wifi-device) "$1" radio0; "$1" radio1 ;;
  *) return 65 ;;
 esac
}
config_get() {
 [ "$1" = name ] || return 65
 if [ "$2" = wan ]; then name=wan; else name=guest; fi
}
fixture_mkdir() { return 0; }
fixture_chmod() { return 0; }
fixture_enable() { printf 'ENABLE:%s\\n' "$1"; [ "$1" != "$FAIL_ENABLE" ]; }
`;
  return spawnSync(shell, ['-c', prelude + '\n' + safe], { encoding: 'utf8', timeout: 10000, windowsHide: true,
    env: { ...process.env, FIXTURE_IP: ip, FIXTURE_PROTO: proto, FAIL_SET: failSet, FAIL_DELETE: failDelete, FAIL_ENABLE: failEnable } });
}

test('defaults reject wildcard, malformed, loopback/multicast and nonstatic LANs with every listener disabled', { skip: !shellAvailable }, () => {
  for (const ip of ['0.0.0.0', '0.1.2.3', '127.0.0.1', '224.0.0.1', '255.255.255.255',
    '192.168.8.1.', '.192.168.8.1', '192..8.1', '192.168.008.1', '192.168.8.256',
    '192.168.8.1/24', '192.168.8.1;echo BAD', '']) {
    const result = defaultsFixture({ ip });
    assert.ifError(result.error);
    assert.equal(result.status, 1, `${JSON.stringify(ip)} was not rejected:\n${result.stdout}\n${result.stderr}`);
    assert.match(result.stdout, /STATE:main=0 inherited=0/);
    assert.match(result.stdout, /SET:wireless.radio0.disabled=1/);
    assert.match(result.stdout, /SET:wireless.radio1.disabled=1/);
    assert(!/SET:uhttpd.main.listen_https=|SET:uhttpd.main.enabled=1/.test(result.stdout));
  }
  for (const proto of ['dhcp', 'none', '']) {
    const result = defaultsFixture({ proto });
    assert.equal(result.status, 1);
    assert.match(result.stdout, /STATE:main=0 inherited=0/);
  }
});

test('defaults check individual writes/deletes and keep secondary HTTP/IPv6 instances disabled', { skip: !shellAvailable }, () => {
  const success = defaultsFixture();
  assert.ifError(success.error);
  assert.equal(success.status, 0, success.stdout + success.stderr);
  assert.match(success.stdout, /SET:uhttpd.main.listen_https=192\.168\.8\.1:443/);
  assert.match(success.stdout, /STATE:main=1 inherited=0 http_deleted=1/);
  assert.match(success.stdout, /SET:wireless\.radio[01]\.disabled=1/);
  assert.match(success.stdout, /SET:firewall.wan.input=REJECT/);
  for (const failSet of ['uhttpd.main.home=/www', 'uhttpd.main.listen_https=192.168.8.1:443']) {
    const result = defaultsFixture({ failSet });
    assert.equal(result.status, 1);
    assert.match(result.stdout, /STATE:main=0 inherited=0/);
    assert(!result.stdout.includes('COMMIT:uhttpd'));
  }
  const deletion = defaultsFixture({ failDelete: 'uhttpd.main.listen_http' });
  assert.equal(deletion.status, 1);
  assert.match(deletion.stdout, /STATE:main=0 inherited=0 http_deleted=0/);
  assert(!deletion.stdout.includes('COMMIT:uhttpd'));
  assert.equal(defaultsFixture({ failEnable: 'r3g-ui' }).status, 1);
});

test('init blocks later boot services until recovery succeeds and preserves manual-restart transactions', { skip: !shellAvailable }, () => {
  assert.match(init, /^START=18$/m);
  assert.match(init, /^USE_PROCD=1$/m);
  const safe = init.replaceAll('/usr/sbin/r3g-api', 'fixture_api');
  const prelude = `
recover_calls=0
fixture_api() {
 printf 'API:%s\\n' "$*"
 [ "$1" = --recover ] || return 64
 recover_calls=$((recover_calls + 1))
 [ "\${STOP_BEFORE_RECOVERY:-0}" != 1 ] &&
   { [ "\${FAIL_FIRST_RECOVERY:-0}" != 1 ] || [ "$recover_calls" -gt 1 ]; }
}
logger() { printf 'LOG:%s\\n' "$*"; }
sleep() { printf 'SLEEP:%s\\n' "$*"; [ "\${STOP_BEFORE_RECOVERY:-0}" != 1 ] || exit 77; }
procd_open_instance() { printf 'OPEN:%s\\n' "$*"; }
procd_set_param() { printf 'PARAM:%s\\n' "$*"; }
procd_close_instance() { printf 'CLOSE\\n'; }
start() { start_service; }
${safe}
`;
  const success = command(shell, ['-c', prelude + '\nboot\nprintf "NETWORK_START\\n"\n']);
  assert.equal((success.match(/API:--recover/g) || []).length, 1);
  assert(success.indexOf('API:--recover') < success.indexOf('PARAM:command fixture_api --watchdog'));
  assert(success.indexOf('CLOSE') < success.indexOf('NETWORK_START'));
  assert.match(success, /PARAM:respawn 3600 2 0/);
  assert(!success.includes('CRITICAL:'));

  const delayed = spawnSync(shell, ['-c', prelude + '\nboot\nprintf "NETWORK_START\\n"\n'], {
    encoding: 'utf8', timeout: 10000, windowsHide: true,
    env: { ...process.env, FAIL_FIRST_RECOVERY: '1' }
  });
  assert.ifError(delayed.error);
  assert.equal(delayed.status, 0, `${delayed.stdout}\n${delayed.stderr}`);
  assert.equal((delayed.stdout.match(/API:--recover/g) || []).length, 2);
  assert(delayed.stdout.indexOf('API:--recover') < delayed.stdout.indexOf('CRITICAL:'));
  const recoveries = [...delayed.stdout.matchAll(/API:--recover/g)].map(match => match.index);
  assert(delayed.stdout.indexOf('CRITICAL:') < recoveries[1]);
  assert(recoveries[1] < delayed.stdout.indexOf('PARAM:command fixture_api --watchdog'));
  assert(delayed.stdout.indexOf('CLOSE') < delayed.stdout.indexOf('NETWORK_START'));
  assert.equal((delayed.stdout.match(/CRITICAL:/g) || []).length, 1);

  const blocked = spawnSync(shell, ['-c', prelude + '\nboot\nprintf "NETWORK_START\\n"\n'], {
    encoding: 'utf8', timeout: 10000, windowsHide: true,
    env: { ...process.env, FAIL_FIRST_RECOVERY: '1', STOP_BEFORE_RECOVERY: '1' }
  });
  assert.ifError(blocked.error);
  assert.equal(blocked.status, 77, `${blocked.stdout}\n${blocked.stderr}`);
  assert(!blocked.stdout.includes('NETWORK_START'), 'A failed recovery released later boot services.');
  assert(!blocked.stdout.includes('PARAM:command fixture_api --watchdog'), 'Runtime watchdog must not race boot recovery.');

  const manual = command(shell, ['-c', prelude + '\nstart_service\n']);
  assert(!manual.includes('API:--recover'), 'Manual start must leave active transactions to the service-reloading watchdog');
  assert.match(manual, /PARAM:command fixture_api --watchdog/);
});
