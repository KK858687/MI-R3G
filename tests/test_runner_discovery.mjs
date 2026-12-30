// SPDX-License-Identifier: GPL-2.0-only
// Runner discovery with in-memory filesystem/process boundaries. Never starts
// another runner, a network request, production CGI or router services.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import vm from 'node:vm';

const runnerURL = new URL('./run.mjs', import.meta.url);
const source = readFileSync(runnerURL, 'utf8')
  .replace(/^import .*;\r?\n/gm, '')
  .replace(/\bimport\.meta\.url\b/g, JSON.stringify(runnerURL.href));
const directories = [new URL('./', import.meta.url), new URL('../package/r3g-ui/tests/', import.meta.url)];

function run(result = { status: 0 }, empty = false) {
  const reads = [], calls = [], process = { execPath: 'fixture-node' };
  vm.runInNewContext(source, { URL, fileURLToPath, process,
    readdirSync(directory, options) {
      assert.equal(options.withFileTypes, true); reads.push(directory.href);
      return empty ? [] : readdirSync(directory, options);
    },
    spawnSync(...args) { calls.push(args); return result; }
  }, { timeout: 1000 });
  return { reads, calls, process };
}

test('the common CI runner discovers root and package UI regressions exactly once in sorted order', () => {
  const { reads, calls, process } = run();
  assert.deepEqual(reads, directories.map(directory => directory.href));
  assert.equal(calls.length, 1); assert.equal(calls[0][0], 'fixture-node');
  const args = Array.from(calls[0][1]); assert.equal(args.shift(), '--test');
  const expected = directories.flatMap(directory => readdirSync(directory, { withFileTypes: true })
    .filter(entry => entry.isFile() && /^test[^/]*\.mjs$/.test(entry.name))
    .map(entry => fileURLToPath(new URL(entry.name, directory)))).sort();
  assert.deepEqual(args, expected); assert.equal(new Set(args).size, args.length);
  for (const name of ['test_table_names_ui.mjs', 'test_admin_integration.mjs'])
    assert(args.includes(fileURLToPath(new URL('../package/r3g-ui/tests/' + name, import.meta.url))));
  assert.equal(calls[0][2].stdio, 'inherit'); assert.equal(process.exitCode, 0);
});

test('the common CI runner forwards failed child status and fails closed on an empty discovery or failed spawn', () => {
  assert.equal(run({ status: 3 }).process.exitCode, 3);
  assert.equal(run({ status: null }).process.exitCode, 1);
  const error = new Error('fixture spawn failure');
  assert.throws(() => run({ error }), value => value === error);
  assert.throws(() => run({ signal: 'SIGTERM' }), /terminated by SIGTERM/);
  assert.throws(() => run({ status: 0 }, true), /No Node regression tests/);
});
