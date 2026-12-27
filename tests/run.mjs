// SPDX-License-Identifier: GPL-2.0-only
// Discover every Node regression explicitly on Windows as well as Linux.
import { readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const directory = new URL('./', import.meta.url);
const tests = readdirSync(directory, { withFileTypes: true })
  .filter(entry => entry.isFile() && /^test[^/]*\.mjs$/.test(entry.name))
  .map(entry => fileURLToPath(new URL(entry.name, directory)))
  .sort();
if (!tests.length) throw new Error('No Node regression tests were found.');
const result = spawnSync(process.execPath, ['--test', ...tests], { stdio: 'inherit' });
if (result.error) throw result.error;
if (result.signal) throw new Error(`Node test runner terminated by ${result.signal}`);
process.exitCode = result.status ?? 1;
