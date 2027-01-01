// SPDX-License-Identifier: GPL-2.0-only
// Development only. No backend, no passwords and no configuration are stored.
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

const root = new URL('../package/r3g-ui/files/www/', import.meta.url);
const files = new Map([
  ['/', ['index.html', 'text/html; charset=utf-8']],
  ['/index.html', ['index.html', 'text/html; charset=utf-8']],
  ['/assets/app.css', ['assets/app.css', 'text/css; charset=utf-8']],
  ['/assets/app.js', ['assets/app.js', 'text/javascript; charset=utf-8']],
  ['/assets/admin-pages.js', ['assets/admin-pages.js', 'text/javascript; charset=utf-8']],
  ['/assets/reboot-schedule.js', ['assets/reboot-schedule.js', 'text/javascript; charset=utf-8']],
  ['/assets/favicon.svg', ['assets/favicon.svg', 'image/svg+xml']],
]);
const port = Number(process.env.PORT || 8088);
if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error('Invalid PORT');
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: { code: 'PREVIEW_ONLY', message: '这是静态预览服务器，不执行设备操作。请使用 ?demo=1 查看明确标记的演示数据。' } }));
    return;
  }
  const entry = files.get(url.pathname);
  if (!entry) {
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: { code: 'PREVIEW_ONLY', message: '当前是静态预览，不是真实路由器。演示请访问 /?demo=1。' } }));
    return;
  }
  try {
    const data = await readFile(new URL(entry[0], root));
    res.writeHead(200, { 'Content-Type': entry[1], 'Content-Length': data.length });
    res.end(req.method === 'HEAD' ? undefined : data);
  } catch {
    res.writeHead(503, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Frontend assets are not available yet.');
  }
});
server.requestTimeout = 5000;
server.headersTimeout = 5000;
server.listen(port, '127.0.0.1', () => {
  console.log(`R3G Lite static preview: http://127.0.0.1:${port}/?demo=1`);
  console.log(`Serving: ${fileURLToPath(root)} (no device backend)`);
});
