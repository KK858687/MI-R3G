// SPDX-License-Identifier: GPL-2.0-only
// Extracted write_atomic syscall-double tests. These are host contract tests,
// not production CGI, filesystem, target-binary, or firmware execution.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const SRC = path.join(ROOT, 'package/r3g-ui/src');
const util = fs.readFileSync(path.join(SRC, 'util.c'), 'utf8');

const mask = source => source.replace(
  /\/\*[\s\S]*?\*\/|\/\/[^\n]*|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'/g,
  value => value.replace(/[^\n]/g, ' '),
);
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
const fn = (source, name) =>
  block(source, new RegExp(`\\b${name}\\s*\\([^;{}]*\\)\\s*\\{`));

const atomicDirectory = fn(util, 'atomic_directory_safe');
const atomicComponent = fn(util, 'atomic_component');
const atomicParent = fn(util, 'atomic_open_parent');
const atomicDestination = fn(util, 'atomic_destination');
const writeAtomic = fn(util, 'write_atomic');

function harnessSource() {
  return String.raw`
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef long atomic_ssize_t;
struct stat {
    unsigned st_mode, st_uid, st_nlink;
    unsigned long long st_dev, st_ino;
};

#define S_IFMT 0170000
#define S_IFREG 0100000
#define S_IFDIR 0040000
#define S_IFLNK 0120000
#define S_ISREG(mode) (((mode) & S_IFMT) == S_IFREG)
#define S_ISDIR(mode) (((mode) & S_IFMT) == S_IFDIR)
#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT 64
#define O_EXCL 128
#define O_CLOEXEC 0x80000
#define O_NOFOLLOW 0x20000
#define O_DIRECTORY 0x10000
#define AT_SYMLINK_NOFOLLOW 0x100
#define EINTR 4
#define EIO 5
#define ENOENT 2
#define ELOOP 40

static int atomic_errno;
static unsigned checks;
#undef errno
#define errno atomic_errno
#define CHECK(expression) do { checks++; if (!(expression)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #expression); exit(1); \
} } while (0)

enum fault {
    FAULT_NONE,
    FAULT_UNSAFE_UID,
    FAULT_UNSAFE_MODE,
    FAULT_SYMLINK_PARENT,
    FAULT_BAD_DESTINATION,
    FAULT_TEMP_FSYNC,
    FAULT_TEMP_CLOSE,
    FAULT_RENAME,
    FAULT_PARENT_FSYNC,
    FAULT_PARENT_CLOSE,
    FAULT_STICKY_ROOT
};

static struct {
    enum fault fault;
    unsigned open_calls, openat_calls, fstat_calls, fstatat_calls;
    unsigned writes, chmods, fsyncs, renames, unlinks, closes;
    unsigned sequence, first_write, temp_open, rename_sequence, parent_fsync;
    bool bad_name;
    int parent_fd, temp_fd;
    bool destination_exists;
} state;

static void reset_state(enum fault fault)
{
    memset(&state, 0, sizeof(state));
    state.fault = fault;
    state.parent_fd = 12;
    state.temp_fd = 20;
    state.destination_exists = false;
    atomic_errno = 0;
}

static unsigned mock_geteuid(void)
{
    return 1000;
}

static int mock_random_hex(char *out, size_t bytes)
{
    CHECK(bytes == 8);
    memcpy(out, "0123456789abcdef", 17);
    return 1;
}

static int mock_open(const char *name, int flags, ...)
{
    state.open_calls++;
    CHECK(!strcmp(name, "/"));
    CHECK((flags & (O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)) ==
          (O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    return 10;
}

static int mock_openat(int directory, const char *name, int flags, ...)
{
    state.openat_calls++;
    CHECK(!strchr(name, '/'));
    CHECK(strcmp(name, ".") && strcmp(name, ".."));
    if (strstr(name, ".tmp")) {
        CHECK(directory == state.parent_fd);
        CHECK((flags & (O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC)) ==
              (O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC));
        state.temp_open = ++state.sequence;
        return state.temp_fd;
    }
    CHECK((flags & (O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)) ==
          (O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (state.fault == FAULT_SYMLINK_PARENT && state.openat_calls == 2) {
        atomic_errno = ELOOP;
        return -1;
    }
    if (state.openat_calls == 1) return 11;
    if (state.openat_calls == 2) return state.parent_fd;
    atomic_errno = EIO;
    return -1;
}

static int mock_fstat(int fd, struct stat *st)
{
    state.fstat_calls++;
    memset(st, 0, sizeof(*st));
    if (fd == state.temp_fd) {
        if (state.fault == FAULT_TEMP_FSYNC) {
            /* Keep temp fstat valid; the fault is injected by fsync below. */
        }
        st->st_mode = S_IFREG | 0600;
        st->st_uid = 1000;
        st->st_nlink = 1;
        st->st_dev = 4;
        st->st_ino = 20;
        return 0;
    }
    CHECK(fd == 10 || fd == 11 || fd == state.parent_fd);
    st->st_mode = S_IFDIR | 0755;
    st->st_uid = 0;
    st->st_nlink = 2;
    st->st_dev = 1;
    st->st_ino = (unsigned long long)fd;
    if (state.fault == FAULT_UNSAFE_UID && fd == state.parent_fd)
        st->st_uid = 999;
    if (state.fault == FAULT_UNSAFE_MODE && fd == state.parent_fd)
        st->st_mode = S_IFDIR | 0777;
    if (state.fault == FAULT_STICKY_ROOT && fd == 11)
        st->st_mode = S_IFDIR | 01777;
    return 0;
}

static int mock_fstatat(int directory, const char *name, struct stat *st, int flags)
{
    state.fstatat_calls++;
    CHECK(directory == state.parent_fd);
    CHECK(!strchr(name, '/'));
    CHECK(flags == AT_SYMLINK_NOFOLLOW);
    if (state.fault == FAULT_BAD_DESTINATION) {
        memset(st, 0, sizeof(*st));
        st->st_mode = S_IFLNK;
        st->st_uid = 0;
        st->st_nlink = 1;
        return 0;
    }
    if (!state.destination_exists) {
        atomic_errno = ENOENT;
        return -1;
    }
    memset(st, 0, sizeof(*st));
    st->st_mode = S_IFREG | 0644;
    st->st_uid = 0;
    st->st_nlink = 1;
    st->st_dev = 7;
    st->st_ino = 9;
    return 0;
}

static atomic_ssize_t mock_write(int fd, const void *data, size_t length)
{
    (void)data;
    CHECK(fd == state.temp_fd);
    CHECK(length > 0);
    state.writes++;
    if (!state.first_write) state.first_write = ++state.sequence;
    return (atomic_ssize_t)length;
}

static int mock_fchmod(int fd, unsigned mode)
{
    CHECK(fd == state.temp_fd && mode == 0600);
    state.chmods++;
    return 0;
}

static int mock_fsync(int fd)
{
    state.fsyncs++;
    if (fd == state.temp_fd && state.fault == FAULT_TEMP_FSYNC) {
        atomic_errno = EIO;
        return -1;
    }
    if (fd == state.parent_fd) {
        state.parent_fsync = ++state.sequence;
        if (state.fault == FAULT_PARENT_FSYNC) {
            atomic_errno = EIO;
            return -1;
        }
    }
    return 0;
}

static int mock_close(int fd)
{
    state.closes++;
    if (fd == state.temp_fd && state.fault == FAULT_TEMP_CLOSE) {
        atomic_errno = EIO;
        return -1;
    }
    if (fd == state.parent_fd && state.fault == FAULT_PARENT_CLOSE) {
        atomic_errno = EIO;
        return -1;
    }
    return 0;
}

static int mock_renameat(int old_directory, const char *old_name,
                         int new_directory, const char *new_name)
{
    state.renames++;
    state.rename_sequence = ++state.sequence;
    CHECK(old_directory == state.parent_fd && new_directory == state.parent_fd);
    if (strchr(old_name, '/') || strchr(new_name, '/')) state.bad_name = true;
    CHECK(strstr(old_name, ".tmp") != NULL);
    CHECK(!strcmp(new_name, "dest"));
    if (state.fault == FAULT_RENAME) {
        atomic_errno = EIO;
        return -1;
    }
    return 0;
}

static int mock_unlinkat(int directory, const char *name, int flags)
{
    state.unlinks++;
    CHECK(directory == state.parent_fd && flags == 0);
    CHECK(strstr(name, ".tmp") != NULL && !strchr(name, '/'));
    return 0;
}

#define open mock_open
#define openat mock_openat
#define fstat mock_fstat
#define fstatat mock_fstatat
#define write mock_write
#define fchmod mock_fchmod
#define fsync mock_fsync
#define close mock_close
#define renameat mock_renameat
#define unlinkat mock_unlinkat
#define geteuid mock_geteuid
#define random_hex mock_random_hex
#define ssize_t atomic_ssize_t

${atomicDirectory}
${atomicComponent}
${atomicParent}
${atomicDestination}
${writeAtomic}

static void assert_no_mutation(void)
{
    CHECK(state.writes == 0);
    CHECK(state.renames == 0);
    CHECK(state.temp_open == 0);
}

static void unsafe_parent_tests(void)
{
    const enum fault faults[] = {
        FAULT_UNSAFE_UID, FAULT_UNSAFE_MODE, FAULT_SYMLINK_PARENT
    };
    for (size_t i = 0; i < sizeof(faults) / sizeof(faults[0]); i++) {
        reset_state(faults[i]);
        CHECK(!write_atomic("/safe/dir/dest", "payload", 7, 0600));
        assert_no_mutation();
    }

    reset_state(FAULT_NONE);
    CHECK(!write_atomic("/safe/../dest", "payload", 7, 0600));
    assert_no_mutation();
    reset_state(FAULT_NONE);
    CHECK(!write_atomic("/safe//dest", "payload", 7, 0600));
    assert_no_mutation();
    reset_state(FAULT_NONE);
    CHECK(!write_atomic("/safe/./dest", "payload", 7, 0600));
    assert_no_mutation();

    reset_state(FAULT_BAD_DESTINATION);
    CHECK(!write_atomic("/safe/dir/dest", "payload", 7, 0600));
    assert_no_mutation();
}

static void successful_anchor_tests(void)
{
    reset_state(FAULT_NONE);
    CHECK(write_atomic("/safe/dir/dest", "payload", 7, 0600));
    CHECK(state.open_calls == 1 && state.openat_calls == 3);
    CHECK(state.writes == 1 && state.chmods == 1);
    CHECK(state.fstatat_calls == 2 && state.renames == 1);
    CHECK(state.unlinks == 0 && state.fsyncs == 2);
    CHECK(state.first_write > state.temp_open);
    CHECK(state.rename_sequence > state.first_write);
    CHECK(state.parent_fsync > state.rename_sequence);
    CHECK(!state.bad_name);

    /* /tmp's root-owned sticky mode is an allowed intermediate. */
    reset_state(FAULT_STICKY_ROOT);
    CHECK(write_atomic("/tmp/dir/dest", "payload", 7, 0600));
    CHECK(state.writes == 1 && state.renames == 1);
}

static void failure_tests(void)
{
    reset_state(FAULT_TEMP_FSYNC);
    CHECK(!write_atomic("/safe/dir/dest", "payload", 7, 0600));
    CHECK(state.writes == 1 && state.renames == 0 && state.unlinks == 1);

    reset_state(FAULT_TEMP_CLOSE);
    CHECK(!write_atomic("/safe/dir/dest", "payload", 7, 0600));
    CHECK(state.writes == 1 && state.renames == 0 && state.unlinks == 1);

    reset_state(FAULT_RENAME);
    CHECK(!write_atomic("/safe/dir/dest", "payload", 7, 0600));
    CHECK(state.renames == 1 && state.unlinks == 1);

    /* Commit is not rolled back when the post-rename directory fsync fails. */
    reset_state(FAULT_PARENT_FSYNC);
    CHECK(!write_atomic("/safe/dir/dest", "payload", 7, 0600));
    CHECK(state.renames == 1 && state.unlinks == 0);

    /* A close failure after commit is reported false, without fake rollback. */
    reset_state(FAULT_PARENT_CLOSE);
    CHECK(!write_atomic("/safe/dir/dest", "payload", 7, 0600));
    CHECK(state.renames == 1 && state.unlinks == 0);
}

int main(void)
{
    unsafe_parent_tests();
    successful_anchor_tests();
    failure_tests();
    printf("ok - %u dirfd-anchored atomic syscall-double assertions\n", checks);
    return 0;
}
`;
}

test('write_atomic is dirfd anchored and fails closed under syscall faults', { timeout: 180000 }, t => {
  assert.match(writeAtomic, /atomic_open_parent\(path, leaf, sizeof\(leaf\)\)/);
  assert.match(writeAtomic, /openat\(directory, temp/);
  assert.match(writeAtomic, /renameat\(directory, temp, directory, leaf\)/);
  assert.match(writeAtomic, /unlinkat\(directory, temp, 0\)/);
  assert.doesNotMatch(writeAtomic, /\b(?:open|rename|unlink)\s*\(/);
  assert.match(atomicParent, /O_DIRECTORY \| O_NOFOLLOW \| O_CLOEXEC/);
  assert.match(atomicDestination, /AT_SYMLINK_NOFOLLOW/);
  assert.match(atomicDirectory, /st\.st_uid != 0 && st\.st_uid != geteuid\(\)/);

  let compiler;
  let args;
  if (process.platform === 'win32') {
    const tools = path.join(process.env.LOCALAPPDATA || '', 'Temp/opencode/r3g-tools');
    compiler = process.env.R3G_ATOMIC_TEST_CC ||
      path.join(tools, 'zig-x86_64-windows-0.14.1/zig.exe');
    if (!fs.existsSync(compiler)) {
      t.skip('Existing Windows Zig compiler absent; source contracts only. No downloads or target execution.');
      return;
    }
    args = ['cc', '-target', 'x86_64-windows-gnu'];
  } else {
    compiler = process.env.CC || 'cc';
    args = [];
  }

  const parent = path.join(ROOT, 'build/atomic-contract-tests');
  fs.mkdirSync(parent, { recursive: true });
  const build = fs.mkdtempSync(path.join(parent, 'run-'));
  const source = path.join(build, 'atomic-contract.c');
  const executable = path.join(build, process.platform === 'win32' ? 'atomic-contract.exe' : 'atomic-contract');
  fs.writeFileSync(source, harnessSource());
  const compilation = spawnSync(compiler, [...args, '-std=c99', '-O0',
    '-Wall', '-Wextra', '-Werror', source, '-o', executable], {
    encoding: 'utf8',
    timeout: 120000,
  });
  assert.equal(compilation.status, 0, compilation.error?.message || compilation.stderr);
  const result = spawnSync(executable, [], { encoding: 'utf8', timeout: 10000 });
  assert.equal(result.status, 0, result.error?.message || result.stderr);
  assert.match(result.stdout, /ok - \d+ dirfd-anchored atomic syscall-double assertions/);
  t.diagnostic(result.stdout.trim());
});
