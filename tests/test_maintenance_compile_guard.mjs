// SPDX-License-Identifier: GPL-2.0-only
// The source guard also runs without a compiler. The extracted C branch uses
// memory-only stream/hash boundaries, not CGI, real files, services or crypto.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

const read = name => readFileSync(new URL(`../package/r3g-ui/src/${name}`, import.meta.url), 'utf8').replaceAll('\r\n', '\n');
const code = read('maintenance.c');
const mask = source => source.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\*[\s\S]*?\*\/|\/\/[^\n]*/g,
  value => value.replace(/[^\n]/g, ' '));

// This is a narrow source guard, not a replacement for GCC. Inspect each
// line-leading unbraced if, keeping nested call parentheses and newlines intact.
function misleadingIfLines(source) {
  const text = mask(source), lines = [];
  for (const match of text.matchAll(/^[ \t]*if[ \t]*\(/gm)) {
    let i = match.index + match[0].length, depth = 1;
    for (; i < text.length && depth; i++) {
      if (text[i] === '(') depth++;
      if (text[i] === ')') depth--;
    }
    while (/\s/.test(text[i] || '')) i++;
    if (text[i] === '{') continue;
    depth = 0;
    for (; i < text.length; i++) {
      if (text[i] === '(' || text[i] === '[') depth++;
      if (text[i] === ')' || text[i] === ']') depth--;
      if (text[i] === '{' || text[i] === '}') break;
      if (text[i] === ';' && depth === 0) {
        const end = text.indexOf('\n', i);
        const tail = text.slice(i + 1, end < 0 ? text.length : end).trim();
        if (tail && !tail.startsWith('}') && !/^else\b/.test(tail))
          lines.push(text.slice(0, match.index).split('\n').length);
        break;
      }
    }
  }
  return lines;
}

test('maintenance unbraced if statements do not hide same-line follow-up statements', () => {
  assert.deepEqual(misleadingIfLines('    if (!e->status) m_fail(e, 503, "X", "message"); goto done;\n'), [1]);
  assert.deepEqual(misleadingIfLines('    if (!e->status) m_fail(e, 503, "X", "message");\n    goto done;\n'), []);
  assert.deepEqual(misleadingIfLines('    if (failed) { m_fail(e, 503, "X", "message"); goto done; }\n'), []);
  assert.deepEqual(misleadingIfLines(code), [], 'separate unconditional statements from unbraced if statements');
});

function definition(source, name) {
  const text = mask(source);
  const match = new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{`, 'm').exec(text);
  assert(match, `missing production function ${name}`);
  let depth = 0;
  for (let i = text.indexOf('{', match.index); i < text.length; i++) {
    if (text[i] === '{') depth++;
    if (text[i] === '}' && --depth === 0) return source.slice(match.index, i + 1);
  }
  assert.fail(`unterminated production function ${name}`);
}

test('strict C upload failure branch always exits and preserves an existing error', t => {
  const upload = definition(code, 'maintenance_upload');
  const branch = upload.match(/^    if \(!m_stream\(length, &upload_created, e\) \|\| !m_hash\(r.hash\)\) \{\n[\s\S]*?^    \}/m);
  assert(branch, 'missing production stream/hash failure branch');
  const error = read('r3g.h').match(/^struct api_error \{[\s\S]*?^\};/m);
  assert(error, 'missing production api_error');
  const win = process.platform === 'win32';
  const base = win ? join(process.env.LOCALAPPDATA || '', 'Temp', 'opencode') : tmpdir();
  const compiler = win ? join(base, 'r3g-tools', 'zig-x86_64-windows-0.14.1', 'zig.exe') : process.env.CC || 'cc';
  if (win && !existsSync(compiler)) {
    t.skip('Requires an existing C compiler; no downloads or replacement libraries.');
    return;
  }
  const version = spawnSync(compiler, [...(win ? ['cc'] : []), '--version'], { encoding: 'utf8', timeout: 10000 });
  if (version.error?.code === 'ENOENT') { t.skip('No existing host C compiler.'); return; }
  assert.equal(version.status, 0, version.error?.message || version.stderr || version.stdout);
  t.diagnostic(`compiler: ${version.stdout.split(/\r?\n/)[0]}${win ? ' (Zig/Clang, not GNU GCC)' : ''}`);
  const cwd = mkdtempSync(join(base, 'r3g-maintenance-compile-'));
  const file = join(cwd, 'branch.c'), binary = join(cwd, win ? 'branch.exe' : 'branch');
  try {
    writeFileSync(file, `#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
${error[0]}
${definition(read('json_util.c'), 'set_error')}
${definition(code, 'm_fail')}
static bool stream_ok, hash_ok, stream_error;
static unsigned stream_calls, hash_calls, downstream_calls, cleanup_calls;
static bool m_stream(size_t length, bool *created, struct api_error *e)
{
    assert(length == 32); stream_calls++; *created = true;
    if (!stream_ok && stream_error) set_error(e, 400, "UPLOAD_BODY", "original stream error");
    return stream_ok;
}
static bool m_hash(char out[65])
{
    hash_calls++;
    if (hash_ok) { memset(out, 'a', 64); out[64] = 0; }
    return hash_ok;
}
static bool upload_branch(struct api_error *e)
{
    struct { char hash[65]; } r = {{0}};
    size_t length = 32;
    bool upload_created = false, accepted = false;
${branch[0]}
    downstream_calls++;
    accepted = true;
done:
    if (!accepted && upload_created) cleanup_calls++;
    return accepted;
}
static void check(bool stream, bool hash, bool body_error, bool preset_error)
{
    struct api_error e = {0};
    stream_ok = stream; hash_ok = hash; stream_error = body_error;
    stream_calls = hash_calls = downstream_calls = cleanup_calls = 0;
    if (preset_error) set_error(&e, 409, "ORIGINAL_ERROR", "must not be overwritten");
    bool ok = upload_branch(&e);
    assert(stream_calls == 1 && hash_calls == (stream ? 1U : 0U));
    assert(ok == (stream && hash));
    assert(downstream_calls == (ok ? 1U : 0U) && cleanup_calls == (ok ? 0U : 1U));
    if (ok) assert(!e.status);
    else if (body_error) {
        assert(e.status == 400 && !strcmp(e.code, "UPLOAD_BODY"));
        assert(!strcmp(e.message, "original stream error"));
    } else if (preset_error) {
        assert(e.status == 409 && !strcmp(e.code, "ORIGINAL_ERROR"));
        assert(!strcmp(e.message, "must not be overwritten"));
    } else assert(e.status == 503 && !strcmp(e.code, "UPLOAD_HASH") && *e.message);
}
int main(void)
{
    check(false, true, true, false);
    check(false, true, false, false);
    check(false, true, false, true);
    check(true, false, false, false);
    check(true, false, false, true);
    check(true, true, false, false);
    puts("maintenance upload branch: 6 memory-only cases passed");
    return 0;
}
`);
    const built = spawnSync(compiler, [
      ...(win ? ['cc', '-target', 'x86_64-windows-gnu'] : []),
      '-std=c99', '-O2', '-UNDEBUG', '-Wall', '-Wextra', '-Werror', '-Wmisleading-indentation', file, '-o', binary,
    ], { cwd, encoding: 'utf8', timeout: 120000 });
    assert.equal(built.status, 0, built.error?.message || built.stderr || built.stdout);
    const ran = spawnSync(binary, [], { cwd, encoding: 'utf8', timeout: 10000 });
    assert.equal(ran.status, 0, ran.error?.message || ran.stderr || ran.stdout);
    assert.match(ran.stdout, /maintenance upload branch: 6 memory-only cases passed/);
  } finally {
    for (const name of ['branch.c', 'branch', 'branch.exe', 'branch.pdb']) {
      const output = join(cwd, name);
      if (existsSync(output)) unlinkSync(output);
    }
    if (!readdirSync(cwd).length) rmdirSync(cwd);
  }
});
