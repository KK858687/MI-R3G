// SPDX-License-Identifier: GPL-2.0-only
// Execute the actual preview request handler with only HTTP/listen replaced.
// Reads real public assets; never starts CGI, a listener or a device operation.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import test from 'node:test';

const preview = new URL('../scripts/preview.mjs', import.meta.url);
const source = readFileSync(preview, 'utf8');
const www = new URL('../package/r3g-ui/files/www/', import.meta.url);
const html = readFileSync(new URL('index.html', www), 'utf8');

function handler() {
  let request, listener;
  const paths = [];
  const context = vm.createContext({
    URL, process: { env: { PORT: '8088' } }, console: { log() {} }, fileURLToPath,
    readFile: async url => { paths.push(url.href); return readFile(url); },
    http: { createServer(callback) {
      request = callback;
      return { listen(...args) { listener = args.slice(0, 2); args[2](); } };
    } },
  });
  const executable = source.replace(/^import .*;\r?\n/gm, '').replaceAll('import.meta.url', JSON.stringify(preview.href));
  vm.runInContext(executable, context, { filename: 'scripts/preview.mjs' });
  return {
    paths, listener,
    async send(url, method = 'GET') {
      let status, body;
      const headers = {};
      await request({ url, method }, {
        setHeader(name, value) { headers[name.toLowerCase()] = value; },
        writeHead(code, fields) { status = code; Object.entries(fields).forEach(([k, v]) => { headers[k.toLowerCase()] = v; }); },
        end(value) { body = value; },
      });
      return { status, body, headers };
    },
  };
}

test('static preview serves every local entrypoint asset, including the administration module', async () => {
  const app = handler();
  assert.deepEqual(app.listener, [8088, '127.0.0.1']);
  const assets = [...html.matchAll(/<(?:script|link)\b[^>]*(?:src|href)="(assets\/[^"?#]+)"/g)].map(match => match[1]);
  assert(assets.includes('assets/admin-pages.js'));
  for (const asset of [...new Set(['index.html', ...assets])]) {
    const out = await app.send('/' + asset + '?demo=1');
    assert.equal(out.status, 200, asset);
    assert.deepEqual(out.body, await readFile(new URL(asset, www)));
    assert.equal(out.headers['cache-control'], 'no-store');
    assert.equal(out.headers['x-content-type-options'], 'nosniff');
    assert.match(out.headers['content-security-policy'], /connect-src 'self'/);
    if (asset.endsWith('.js')) assert.match(out.headers['content-type'], /^text\/javascript/);
    const head = await app.send('/' + asset, 'HEAD');
    assert.equal(head.status, 200);
    assert.equal(head.body, undefined);
  }
});

test('static preview rejects API writes and unlisted files without reading them', async () => {
  const app = handler();
  for (const method of ['POST', 'PUT', 'DELETE']) {
    assert.equal((await app.send('/cgi-bin/r3g-api?action=maintenance.commit', method)).status, 405);
  }
  for (const path of ['/cgi-bin/r3g-api?action=session', '/assets/../../README.md', '/assets/%2e%2e/README.md',
    '/etc/shadow', '/assets/reboot-schedule.js.bak', '/assets/reboot-schedule.js/extra', '/assets/unlisted.js']) {
    assert.equal((await app.send(path)).status, 404);
  }
  assert.deepEqual(app.paths, []);
});
