// SPDX-License-Identifier: GPL-2.0-only
// Source contracts + production-derived pure C tests with REAL json-c. The C
// fixture has memory-only storage, commandless tar reads and an explicitly
// stubbed UCI boundary; it is not a native service/flash/integration test.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const src = fileURLToPath(new URL('../package/r3g-ui/src/', import.meta.url));
const code = readFileSync(join(src, 'maintenance.c'), 'utf8').replaceAll('\r\n', '\n');
const header = readFileSync(join(src, 'maintenance.h'), 'utf8');
const projectHeader = readFileSync(join(src, 'r3g.h'), 'utf8');
const fixture = readFileSync(new URL('./test_maintenance_pure.c', import.meta.url), 'utf8');
const mask = code.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\*[\s\S]*?\*\/|\/\/[^\n]*/g,
  value => value.replace(/[^\n]/g, ' '));
function definition(name) {
  const match = new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{`, 'm').exec(mask);
  assert(match, `missing C function ${name}`);
  const start = mask.indexOf('{', match.index);
  let depth = 0;
  for (let i = start; i < mask.length; i++) {
    if (mask[i] === '{') depth++;
    if (mask[i] === '}' && --depth === 0) return code.slice(match.index, i + 1);
  }
  assert.fail(`unterminated C function ${name}`);
}
const definitions = names => names.split(' ').map(definition).join('\n');
function replaceOnce(text, before, after) {
  assert.equal(text.split(before).length, 2, `fixture adaptation must match once: ${before}`);
  return text.replace(before, after);
}
const oldBackupPaths = [
  ...['network', 'wireless', 'system', 'dhcp', 'firewall', 'smartdns', 'ddns', 'upnpd', 'mwan3'].map(name => `/etc/config/${name}`),
  ...['nat-policies', 'mac-groups', 'ipv6-groups', 'time-groups', 'connection-limits', 'mac-access',
    'vpn-frp-server', 'vpn-frp-client', 'vpn-pptp-server', 'vpn-pptp-client', 'vpn-l2tp-server', 'vpn-l2tp-client',
    'vpn-ikev2-server', 'vpn-ikev2-client', 'vpn-ipsec-server', 'vpn-ipsec-client', 'vpn-wireguard-server',
    'vpn-wireguard-client', 'vpn-accounts'].map(name => `/etc/r3g-ui/${name}.json`),
];
const schedulePaths = ['/etc/r3g-ui/reboot-schedule/config.json', '/etc/r3g-ui/reboot-schedule/state.json'];
const pathMacros = new Map([...projectHeader.matchAll(/^#define\s+(R3G_\w+)\s+([^\r\n]+)/gm)].map(match => [match[1], match[2]]));
function expandPath(expression, parents = []) {
  const tokens = expression.match(/"(?:\\.|[^"\\])*"|[A-Z_]\w*/g) || [];
  assert.equal(expression.replace(/"(?:\\.|[^"\\])*"|[A-Z_]\w*|\s+/g, ''), '', `unsupported path expression ${expression}`);
  assert(tokens.length);
  return tokens.map(token => {
    if (token.startsWith('"')) return JSON.parse(token);
    assert(!parents.includes(token) && pathMacros.has(token), `unresolved/cyclic path macro ${token}`);
    return expandPath(pathMacros.get(token), [...parents, token]);
  }).join('');
}

test('maintenance API is standalone; only the separate watchdog executes destructive commands', () => {
  for (const name of ['get', 'backup', 'upload', 'commit', 'cancel', 'is_pending', 'watchdog'])
    assert.match(header, new RegExp(`maintenance_${name}\\(`));
  assert.match(header, /#include "r3g.h"/);
  assert.doesNotMatch(mask, /\b(?:fork|system|popen|execl|execvp)\s*\(/);
  assert.doesNotMatch(code, /"(?:tar|curl|wget|\/bin\/sh|\/etc\/shadow|\/root\/)"/);
  for (const name of ['maintenance_get', 'maintenance_backup', 'maintenance_upload', 'maintenance_commit', 'maintenance_cancel'])
    assert.doesNotMatch(definition(name), /"\/sbin\/(?:sysupgrade|reboot)"\s*,\s*(?:M_UPLOAD|NULL)/);
  assert.match(definition('maintenance_watchdog'), /"\/sbin\/sysupgrade", "-n", M_UPLOAD/);
  assert.match(definition('maintenance_watchdog'), /"\/sbin\/reboot", NULL/);
  assert.doesNotMatch(code, /"-F"|"--force"|"--ignore-minor-compat-version"/);
});

test('backup whitelist is exact, bounded, complete and never treats missing keys as optional', () => {
  const table = code.slice(code.indexOf('static const struct m_file m_files[]'), code.indexOf('#define M_COUNT'));
  const rows = table.trim().split('\n').slice(1, -1).map(line => {
    const match = /^\s*\{([^,]+),\s*(NULL|"[^"\n]+"),\s*(true|false)\},?\s*$/.exec(line);
    assert(match, `unparsed whitelist entry ${line}`);
    return { path: expandPath(match[1]), uci: match[2], required: match[3] === 'true' };
  });
  const paths = rows.map(row => row.path);
  assert.equal(paths.length, 30);
  assert.deepEqual(paths, [...oldBackupPaths, ...schedulePaths]);
  assert.equal(new Set(paths).size, paths.length);
  assert.deepEqual(paths.slice(0, 9).map(path => path.slice('/etc/config/'.length)),
    ['network', 'wireless', 'system', 'dhcp', 'firewall', 'smartdns', 'ddns', 'upnpd', 'mwan3']);
  assert(paths.includes('/etc/r3g-ui/vpn-accounts.json'));
  assert(paths.every(path => /^\/etc\/(?:config\/[^/]+|r3g-ui\/[^/]+\.json)$/.test(path) || schedulePaths.includes(path)));
  assert.deepEqual(rows.filter(row => row.required).map(row => row.path), oldBackupPaths.slice(0, 5));
  assert.match(definition('m_backup_valid'), /json_object_object_length\(files\) != M_COUNT/);
  assert.match(definition('m_backup_valid'), /json_object_object_length\(files\) != M_COUNT - 2/);
  assert.match(definition('m_backup_valid'), /legacy && \(has_key\(files, R3G_REBOOT_SCHEDULE_CONFIG\) \|\| has_key\(files, R3G_REBOOT_SCHEDULE_STATE\)\)/);
  assert.match(definition('m_backup_valid'), /!json_object_object_get_ex\(files, m_files\[i\]\.path, &v\)/);
  assert.match(definition('m_uci'), /uci_import\(ctx, stream, name, &package, true\)/);
  assert.doesNotMatch(definition('m_uci'), /\buci_(?:load|save|commit)\s*\(/);
  assert.match(definition('m_uci'), /ctx->flags &= ~UCI_FLAG_PERROR/);
  assert.match(definition('maintenance_backup'), /strlen\(encoded\) > M_BACKUP_MAX/);
});

test('upload and commit bind session, token, lifetime, digest, board, locks and native validation', () => {
  const upload = definition('maintenance_upload'), commit = definition('maintenance_commit');
  assert(upload.indexOf('global_lock()') < upload.indexOf('m_stream('));
  assert(upload.indexOf('m_failed(&old, "UPLOAD_REPLACED")') < upload.indexOf('getenv("CONTENT_TYPE")'));
  assert.match(upload, /m_pending_record\(&old\) \|\| !m_owner\(&old, s\)/);
  assert.match(upload, /UPLOAD_ORPHAN/);
  assert.match(upload, /if \(upload_created\) m_remove\(M_UPLOAD, true\)/);
  assert.match(definition('m_stream'), /O_WRONLY \| O_CREAT \| O_EXCL \| O_NOFOLLOW \| O_CLOEXEC/);
  assert.match(definition('m_stream'), /fsync\(fd\)/);
  assert.match(commit, /UPGRADE R3G V1/); assert.match(commit, /RESTORE R3G V1/);
  assert.match(commit, /secure_equal\(r\.hash, jstr\(body, "sha256"\)\)/);
  assert.match(commit, /m_expired\(&r, monotime\(\)\)/);
  assert(commit.indexOf('m_verify(&r, e)') < commit.indexOf('strcpy(r.state, "queued")'));
  const verify = definition('m_firmware');
  assert.match(verify, /"\/usr\/libexec\/validate_firmware_image", M_UPLOAD, NULL/);
  assert.match(verify, /"\/usr\/bin\/fwtool", "-q", "-i", "-", M_UPLOAD/);
  assert.match(verify, /"\/sbin\/sysupgrade", "-T", M_UPLOAD/);
  assert.match(verify, /m_validation\(o, allow_backup\)/);
  assert.match(definition('m_hash'), /"\/usr\/bin\/sha256sum", M_UPLOAD, NULL/);
  assert.match(definition('m_stable'), /apply_is_pending\(\)/);
  assert.match(definition('m_stable'), /m_reboot_pending\(\)/);
  assert.doesNotMatch(definition('maintenance_is_pending'), /global_lock\s*\(/);
});

test('restore rolls back the failing file too and does not reload running services', () => {
  const restore = definition('m_restore');
  const ordinary = restore.match(/for \(size_t i = 0; i < M_REBOOT_CONFIG; i\+\+\) \{[\s\S]*?^    \}/m)?.[0];
  assert(ordinary, 'missing ordinary-file restore loop');
  assert(ordinary.indexOf('old[i].attempted = true') >= 0);
  assert(ordinary.indexOf('old[i].attempted = true') < ordinary.indexOf('!write_atomic(m_files[i].path'));
  assert.match(restore, /for \(size_t i = M_REBOOT_CONFIG; i > 0; i--\) if \(old\[i - 1\]\.attempted\)/);
  assert.match(restore, /old\[j\]\.absent \? !m_remove/);
  assert.match(restore, /RESTORE_ROLLBACK_FAILED/);
  assert.match(restore, /strcpy\(r->state, "reboot_queued"\)/);
  assert(restore.indexOf('if (!m_save(r))') < restore.indexOf('strcpy(m_reboot_armed, r->token)'));
  assert.match(definition('maintenance_watchdog'), /secure_equal\(m_reboot_armed, r.token\)/);
  assert.doesNotMatch(restore, /run_command\s*\(/);
  assert.match(definition('maintenance_watchdog'), /if \(!strcmp\(r.state, "executing"\)\) goto done/);
  assert.match(definition('m_backup_read'), /m_restore_lans\(o, e\)/);
  assert.match(restore, /m_restore_lans\(root, e\)/);
  assert.match(definition('m_restore_lans'), /RESTORE_MANAGEMENT_ADDRESS/);
});

function hostTools(t, uci = false) {
  const win = process.platform === 'win32';
  const base = win ? join(process.env.LOCALAPPDATA || '', 'Temp', 'opencode') : tmpdir();
  const tools = join(base, 'r3g-tools'), prefix = join(tools, 'staging-win');
  const compiler = win ? join(tools, 'zig-x86_64-windows-0.14.1', 'zig.exe') : 'cc';
  const library = join(prefix, 'lib', 'libjson-c.a');
  if (win && uci) { t.skip('Host libuci is not installed on Windows; memory-import tests require real libuci on Linux.'); return null; }
  const pkg = !win && spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
  if (win ? !existsSync(compiler) || !existsSync(library) : pkg.status !== 0 || spawnSync(compiler, ['--version']).status !== 0) {
    t.skip(`Requires host compiler and real json-c${uci ? '/libuci' : ''} development libraries; no downloads or substitute libraries.`);
    return null;
  }
  if (uci) {
    // libuci does not install a pkg-config file in the pinned upstream source.
    const header = spawnSync(compiler, ['-E', '-x', 'c', '-'], { input: '#include <uci.h>\n', encoding: 'utf8' });
    const libraries = ['libuci.so', 'libuci.a'].map(name => {
      const result = spawnSync(compiler, [`-print-file-name=${name}`], { encoding: 'utf8' });
      return result.status === 0 && existsSync(result.stdout.trim());
    });
    if (header.status !== 0 || !libraries.some(Boolean)) {
      t.skip('Requires installed real libuci headers/library; no substitute implementation.'); return null;
    }
  }
  return { win, base, compiler, prefix, library, pkg };
}

function compileRun(t, body, uci = false) {
  const tools = hostTools(t, uci);
  if (!tools) return;
  const { win, base, compiler, prefix, library, pkg } = tools;
  const cwd = mkdtempSync(join(base, 'r3g-maintenance-unit-'));
  const file = join(cwd, 'test_maintenance.c'), exe = join(cwd, `test_maintenance${win ? '.exe' : ''}`);
  try {
    writeFileSync(file, body);
    const args = [
      ...(win ? ['cc', '-target', 'x86_64-windows-gnu'] : []), '-std=c99', '-Wall', '-Wextra', '-Werror',
      '-Wno-unused-function', '-I', src, ...(win ? ['-I', join(prefix, 'include')] : []),
      file, join(src, 'json_util.c'), ...(uci ? [join(src, 'validate.c')] : []), '-o', exe,
      ...(win ? [library, '-lm'] : pkg.stdout.trim().split(/\s+/)), ...(!win && uci ? ['-luci'] : []),
    ];
    const built = spawnSync(compiler, args, { cwd, encoding: 'utf8', timeout: 120000 });
    assert.equal(built.status, 0, built.error?.message || built.stderr || built.stdout);
    const ran = spawnSync(exe, [], { cwd, encoding: 'utf8', timeout: 10000 });
    assert.equal(ran.status, 0, ran.error?.message || ran.stderr || ran.stdout);
    assert.match(ran.stdout, /maintenance .* passed/);
    for (const line of ran.stdout.trim().split(/\r?\n/)) t.diagnostic(line);
  } finally {
    // Only known, self-created regular test outputs are removed.
    for (const name of ['test_maintenance.c', 'test_maintenance', 'test_maintenance.exe', 'test_maintenance.pdb']) {
      const path = join(cwd, name);
      if (existsSync(path)) unlinkSync(path);
    }
    if (!readdirSync(cwd).length) rmdirSync(cwd);
  }
}

const constants = code.match(/^#define M_[^\n]+/gm).join('\n');
const declarations = code.slice(code.indexOf('struct m_file '), code.indexOf('static bool m_fail'));
const pure = definitions('m_fail m_hex m_utf8 m_text m_ws m_hex4 m_string m_scalar m_value m_parse m_keys m_equal_string m_pending_record m_kind m_record_parse m_owner m_expired m_length m_be32 m_tar_end m_octal m_tar m_single_board m_metadata m_validation');
const rebootPure = definitions('m_reboot_path m_reboot_number m_reboot_string m_reboot_digits m_reboot_date m_reboot_time m_reboot_config m_reboot_pair');

// Only m_reboot_parent's POSIX syscall boundary is modeled. No real fd, open,
// mkdir, fsync, close, uid or /etc lookup is used by the extracted production C.
const directoryBoundary = `
struct fixture_directory_stat { unsigned st_mode, st_uid; uint64_t st_dev, st_ino; };
static bool fixture_directory_missing, fixture_directory_denied;
static unsigned fixture_directory_creates, fixture_directory_syncs, fixture_directory_closes;
static const char *const fixture_parts[] = {"etc", "r3g-ui", "reboot-schedule"};
static int fixture_directory_open(const char *path, int flags) {
    assert(!strcmp(path, "/") && flags == (0x100 | 0x200 | 0x400)); return 70;
}
static int fixture_directory_openat(int fd, const char *part, int flags) {
    assert(fd >= 70 && fd <= 72 && !strcmp(part, fixture_parts[fd - 70]));
    assert(flags == (0x100 | 0x200 | 0x400));
    if (fixture_directory_denied) { errno = EACCES; return -1; }
    if (fd == 72 && fixture_directory_missing) { errno = ENOENT; return -1; }
    return fd + 1;
}
static int fixture_directory_stat(int fd, struct fixture_directory_stat *st) {
    assert(fd >= 70 && fd <= 73); memset(st, 0, sizeof(*st));
    st->st_mode = 0040000 | (fd >= 72 ? 0700 : 0755); st->st_ino = (unsigned)fd; st->st_dev = 1; return 0;
}
static int fixture_directory_statat(int fd, const char *part, struct fixture_directory_stat *st, int flags) {
    assert(fd >= 70 && fd <= 72 && !strcmp(part, fixture_parts[fd - 70]) && flags == 0x800);
    return fixture_directory_stat(fd + 1, st);
}
static int fixture_directory_mkdirat(int fd, const char *part, unsigned mode) {
    assert(fd == 72 && !strcmp(part, "reboot-schedule") && mode == 0700 && fixture_directory_missing);
    fixture_directory_missing = false; fixture_directory_creates++; return 0;
}
static int fixture_directory_fsync(int fd) { assert(fd == 72 || fd == 73); fixture_directory_syncs++; return 0; }
static int fixture_directory_close(int fd) { assert(fd >= 70 && fd <= 73); fixture_directory_closes++; return 0; }
#define stat fixture_directory_stat
#define open fixture_directory_open
#define openat fixture_directory_openat
#define fstat fixture_directory_stat
#define fstatat fixture_directory_statat
#define mkdirat fixture_directory_mkdirat
#define fsync fixture_directory_fsync
#define close fixture_directory_close
#define geteuid() 0
#define O_RDONLY 0
#define O_DIRECTORY 0x100
#define O_NOFOLLOW 0x200
#define O_CLOEXEC 0x400
#define AT_SYMLINK_NOFOLLOW 0x800
#define S_ISDIR(mode) (((mode) & 0170000) == 0040000)
${definition('m_reboot_parent')}
#undef stat
#undef open
#undef openat
#undef fstat
#undef fstatat
#undef mkdirat
#undef fsync
#undef close
#undef geteuid
#undef O_RDONLY
#undef O_DIRECTORY
#undef O_NOFOLLOW
#undef O_CLOEXEC
#undef AT_SYMLINK_NOFOLLOW
#undef S_ISDIR
`;

const exactBackupCases = `
static void exact_backup_compatibility_tests(void) {
    static const char *const old_paths[] = {${oldBackupPaths.map(path => JSON.stringify(path)).join(',')}};
    assert(M_COUNT == 30 && sizeof(old_paths) / sizeof(old_paths[0]) == 28);
    for (unsigned legacy = 0; legacy < 2; legacy++) {
        for (size_t i = 0; i < (legacy ? 28U : M_COUNT); i++) {
            struct api_error e = {0}; json_object *root = valid_backup();
            json_object *files = jget(jget(root, "backup"), "files");
            if (legacy) {
                json_object_object_del(files, R3G_REBOOT_SCHEDULE_CONFIG);
                json_object_object_del(files, R3G_REBOOT_SCHEDULE_STATE);
            }
            assert(m_backup_valid(root, &e));
            const char *path = i < 28 ? old_paths[i] : (i == 28 ? R3G_REBOOT_SCHEDULE_CONFIG : R3G_REBOOT_SCHEDULE_STATE);
            json_object_object_del(files, path);
            json_object_object_add(files, "/etc/r3g-ui/unknown.json", NULL);
            assert(json_object_object_length(files) == (legacy ? 28 : 30));
            assert(!m_backup_valid(root, &e)); /* equal count is NOT an exact key set */
            json_object_object_del(files, "/etc/r3g-ui/unknown.json");
            if (legacy) {
                json_object_object_add(files, R3G_REBOOT_SCHEDULE_CONFIG, NULL);
                assert(json_object_object_length(files) == 28 && !m_backup_valid(root, &e));
                json_object_object_del(files, R3G_REBOOT_SCHEDULE_CONFIG);
                json_object_object_add(files, R3G_REBOOT_SCHEDULE_STATE, NULL);
                assert(json_object_object_length(files) == 28 && !m_backup_valid(root, &e));
            }
            json_object_put(root);
        }
    }
    for (unsigned i = 0; i < 2; i++) {
        struct api_error e = {0}; json_object *root = valid_backup();
        json_object_object_del(jget(jget(root, "backup"), "files"), i ? R3G_REBOOT_SCHEDULE_STATE : R3G_REBOOT_SCHEDULE_CONFIG);
        assert(!m_backup_valid(root, &e)); json_object_put(root);
    }
    bool absent = false;
    fixture_directory_missing = true;
    assert(m_reboot_parent(false, &absent) < 0 && absent && !fixture_directory_creates);
    int fd = m_reboot_parent(true, &absent);
    assert(fd == 73 && !absent && fixture_directory_creates == 1 && fixture_directory_syncs == 2);
    assert(!fixture_directory_close(fd));
    fixture_directory_denied = true;
    assert(m_reboot_parent(true, &absent) < 0 && !absent);
    fixture_directory_denied = false;
    puts("maintenance exact 30/legacy 28 key-set and memory-only directory boundary checks passed");
}
`;

test('real json-c pure parsing, tar/profile checks and memory-only restore/rollback fixtures', t => {
  let text = replaceOnce(fixture, '/* PRODUCTION_FILE_VALIDATORS */', definitions('m_file_valid m_backup_valid'));
  text = replaceOnce(text, '/* PRODUCTION_RESTORE */', code.match(/^struct m_old[^\n]+/m)[0] + '\n' +
    definitions('m_old_free m_reboot_restore_plan') + '\n#define close fixture_directory_close\n' + definition('m_restore') + '\n#undef close');
  text = replaceOnce(text, 'int main(void)', exactBackupCases + '\nint main(void)');
  text = replaceOnce(text, 'backup_tests(); metadata_tests();', 'backup_tests(); exact_backup_compatibility_tests(); metadata_tests();');
  compileRun(t, `#include "r3g.h"
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
${constants}
${declarations.replace(/^#define M_COUNT[^\n]*\n/m, '')}
${code.match(/^struct m_scan[^\n]+/m)[0]}
static bool m_pread(int fd, void *data, size_t length, off_t offset);
${pure}
${rebootPure}
${directoryBoundary}
${text}
`);
});

test('libuci import preflight is real, in-memory and rejects malformed UCI', t => {
  compileRun(t, `#include "r3g.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <uci.h>
${definition('m_uci')}
${definition('m_lan_addresses')}
int main(void) {
 const char *valid = "config interface 'lan'\\n\\toption proto 'static'\\n\\tlist dns '192.0.2.1'\\n";
 assert(m_uci(valid, strlen(valid), "network"));
 const char *bad[] = {"option proto 'static'\\n", "config interface 'lan'\\noption proto 'unterminated\\n", "bogus command\\n", NULL};
 for (size_t i = 0; bad[i]; i++) assert(!m_uci(bad[i], strlen(bad[i]), "network"));
 char addresses[2][64];
 const char *lan = "config interface 'lan'\\noption proto 'static'\\noption ipaddr '192.0.2.1'\\n";
 assert(m_lan_addresses(lan, addresses) && !strcmp(addresses[0], "192.0.2.1") && !*addresses[1]);
 assert(!m_lan_addresses("config interface 'wan'\\noption proto 'dhcp'\\n", addresses));
 assert(!m_lan_addresses("config interface 'lan'\\noption proto 'dhcp'\\noption ipaddr '192.0.2.1'\\n", addresses));
 puts("maintenance real libuci memory-import tests passed");
 return 0;
}
`, true);
});

test('production-derived commit/cancel/watchdog with command-boundary fixtures never retries destructive execution', t => {
  let queueFixture = readFileSync(new URL('./test_maintenance_queue.c', import.meta.url), 'utf8');
  queueFixture = replaceOnce(queueFixture, '/* PRODUCTION_QUEUE_API */',
    definitions('m_restore_failed_record maintenance_commit maintenance_cancel maintenance_is_pending maintenance_watchdog'));
  queueFixture = replaceOnce(queueFixture, 'reboot_calls++; return 0;', 'reboot_calls++; return fixture_reboot_failure ? 1 : 0;');
  queueFixture = replaceOnce(queueFixture, '    if (!restore_success) return m_fail', `    if (fixture_special_restore_failure) {
        strcpy(r->state, "executing"); strcpy(r->code, "REBOOT_SCHEDULE_BLOCKED"); assert(m_save(r));
        return m_fail(e, 503, "RESTORE_REBOOT_FAILCLOSED", "explicit fixture boundary: persistent restore guard");
    }
    if (!restore_success) return m_fail`);
  const specialCases = `
static void assert_special_block(void) {
    struct session s = owner(); struct api_error e = {0};
    assert(!strcmp(persisted.state, "executing") && !strcmp(persisted.code, "REBOOT_SCHEDULE_BLOCKED"));
    assert(maintenance_is_pending());
    unsigned before = saves, before_checks = checks, before_upgrades = upgrade_calls, before_reboots = reboot_calls;
    assert(!maintenance_watchdog() && saves == before && checks == before_checks);
    assert(upgrade_calls == before_upgrades && reboot_calls == before_reboots && !removes);
    json_object *body = json_object_new_object(); add_string(body, "token", persisted.token);
    assert(!maintenance_cancel(body, &s, &e) && !strcmp(e.code, "MAINTENANCE_EXECUTING"));
    assert(saves == before && !removes && maintenance_is_pending()); json_object_put(body);
    body = commit_body(false, false); memset(&e, 0, sizeof(e));
    assert(!maintenance_commit(body, &s, &e) && !strcmp(e.code, "UPLOAD_TOKEN"));
    assert(saves == before && checks == before_checks && maintenance_is_pending()); json_object_put(body);
}
static void special_restore_tests(void) {
    const char *const codes[] = {"REBOOT_SCHEDULE_RESTORE", "REBOOT_SCHEDULE_BLOCKED"};
    for (size_t i = 0; i < 2; i++) {
        /* Each special code survives direct helper failure, clock loss, system
         * change, lost in-process arm and command failure as a PENDING block. */
        reset(); strcpy(persisted.kind, "backup"); strcpy(persisted.code, codes[i]);
        struct m_record r = persisted; strcpy(r.state, "reboot_queued");
        int lock = global_lock(); assert(m_restore_failed_record(&r, "CLOCK_INVALID")); global_unlock(lock);
        assert_special_block();
        for (unsigned fault = 0; fault < 5; fault++) {
            reset(); strcpy(persisted.kind, "backup"); strcpy(persisted.state, "reboot_queued");
            strcpy(persisted.code, codes[i]); persisted.queued_at = now - 3;
            strcpy(m_reboot_armed, persisted.token);
            if (fault == 0) now = 0;
            if (fault == 1) stable = false;
            if (fault == 2) board = false;
            if (fault == 3) m_reboot_armed[0] = 0;
            fixture_reboot_failure = fault == 4;
            assert(maintenance_watchdog() == 1 && !upgrade_calls && !checks);
            assert(reboot_calls == (fault == 4 ? 1U : 0U));
            assert_special_block(); fixture_reboot_failure = false;
        }
    }
    reset(); strcpy(persisted.kind, "backup"); strcpy(persisted.state, "queued"); persisted.queued_at = now - 3;
    fixture_special_restore_failure = true;
    assert(maintenance_watchdog() == 1 && checks == 1 && !reboot_calls && !upgrade_calls);
    assert_special_block(); fixture_special_restore_failure = false;
    /* Normal failure remains failed/nonpending, preserving the old behavior. */
    reset(); struct m_record r = persisted;
    int lock = global_lock(); assert(m_restore_failed_record(&r, "LEGACY_FAILURE")); global_unlock(lock);
    assert(!strcmp(persisted.state, "failed") && !strcmp(persisted.code, "LEGACY_FAILURE") && !maintenance_is_pending());
    puts("maintenance special restore code failclosed/uncancellable/uncommittable checks passed");
}
`;
  queueFixture = replaceOnce(queueFixture, 'int main(void)', specialCases + '\nint main(void)');
  queueFixture = replaceOnce(queueFixture, 'watchdog_tests(); public_tests();', 'watchdog_tests(); public_tests(); special_restore_tests();');
  compileRun(t, `#include "r3g.h"
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
${constants}
${code.match(/struct m_record \{[\s\S]*?\n\};/)[0]}
${code.match(/^static char m_reboot_armed\[65\];/m)[0]}
${definitions('m_fail m_hex m_keys m_equal_string m_pending_record m_kind m_owner m_expired m_record_parse m_public')}
static bool fixture_reboot_failure, fixture_special_restore_failure;
${queueFixture}
`);
});
