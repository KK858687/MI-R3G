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
  const paths = [...table.matchAll(/\{"([^"\n]+)",/g)].map(match => match[1]);
  assert.equal(paths.length, 28);
  assert.equal(new Set(paths).size, paths.length);
  assert.deepEqual(paths.slice(0, 9).map(path => path.slice('/etc/config/'.length)),
    ['network', 'wireless', 'system', 'dhcp', 'firewall', 'smartdns', 'ddns', 'upnpd', 'mwan3']);
  assert(paths.includes('/etc/r3g-ui/vpn-accounts.json'));
  assert(paths.every(path => /^\/etc\/(?:config\/[^/]+|r3g-ui\/[^/]+\.json)$/.test(path)));
  assert.match(definition('m_backup_valid'), /json_object_object_length\(files\) != M_COUNT/);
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
  assert(restore.indexOf('old[i].attempted = true') < restore.indexOf('!write_atomic('));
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

test('real json-c pure parsing, tar/profile checks and memory-only restore/rollback fixtures', t => {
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
${fixture.replace('/* PRODUCTION_FILE_VALIDATORS */', definitions('m_file_valid m_backup_valid'))
  .replace('/* PRODUCTION_RESTORE */', code.match(/^struct m_old[^\n]+/m)[0] + '\n' + definitions('m_old_free m_restore'))}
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
  const queueFixture = readFileSync(new URL('./test_maintenance_queue.c', import.meta.url), 'utf8');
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
${queueFixture.replace('/* PRODUCTION_QUEUE_API */', definitions('maintenance_commit maintenance_cancel maintenance_is_pending maintenance_watchdog'))}
`);
});
