// SPDX-License-Identifier: GPL-2.0-only
// DNS-only capacity regressions. DOM, transport, UCI and service boundaries are
// local doubles; real json-c is used for the extracted C units. No production
// CGI/helper, real /etc paths, network requests or services are executed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import vm from 'node:vm';
import { fixed53Dns, dnsListPayload } from './dns_fixed53_fixture.mjs';
import { createUi } from '../package/r3g-ui/tests/test_table_names_ui.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const src = path.join(root, 'package/r3g-ui/src');
const read = name => fs.readFileSync(path.join(root, name), 'utf8').replaceAll('\r\n', '\n');
const app = read('package/r3g-ui/files/www/assets/app.js');
const config = read('package/r3g-ui/src/config.c');
const helper = read('package/r3g-ui/files/usr/sbin/r3g-dns-filter');
const header = read('package/r3g-ui/src/r3g.h');
const maintenance = read('package/r3g-ui/src/maintenance.c');
const win = process.platform === 'win32';
const temp = win ? path.join(process.env.LOCALAPPDATA, 'Temp/opencode') : os.tmpdir();
const tools = path.join(temp, 'r3g-tools');
const copy = value => JSON.parse(JSON.stringify(value));
const lists = ['blacklist', 'whitelist'];
const row = (list, i, long = false) => {
  const prefix = `https://lists.example.org/${list}/${i}/`;
  return { name: long ? '\\'.repeat(64) : `${list} ${i}`, url: long ? prefix.padEnd(512, '/') : prefix,
    enabled: i % 2 === 0, count: null, updated_at: null };
};
const response = (size = 15, long = false) => fixed53Dns({
  ...Object.fromEntries(lists.flatMap(list => [[list + '_subscriptions', Array.from({ length: size }, (_, i) => row(list, i, long))],
    [list + '_domains', []]])) });
const subscriptionUci = values => {
  const quote = text => "'" + text.replaceAll("'", "'\\''") + "'";
  return "config smartdns 'main'\n option enabled '1'\n" + lists.map(list => {
    const rows = values[list + '_subscriptions'];
    return rows.map(item => ` list r3g_${list}_${item.enabled ? '' : 'disabled_'}urls ${quote(item.url)}\n`).join('') +
      ` option r3g_${list}_subscription_names ${quote(JSON.stringify(Object.fromEntries(rows.map(item => [item.url, item.name]))))}\n`;
  }).join('');
};

function definition(source, name, js = false) {
  const mask = source.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\*[\s\S]*?\*\/|\/\/[^\n]*/g,
    text => text.replace(/[^\n]/g, ' '));
  const expression = js ? new RegExp(`^  (?:async )?function ${name}\\(`, 'm')
    : new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{`, 'm');
  const match = expression.exec(mask);
  assert(match, `Missing function ${name}`);
  const opening = mask.indexOf('{', match.index);
  let depth = 0;
  for (let i = opening; i < mask.length; i++) {
    if (mask[i] === '{') depth++;
    if (mask[i] === '}' && --depth === 0) return source.slice(match.index, i + 1);
  }
  assert.fail(`Unclosed function ${name}`);
}

function frontend() {
  const nodes = new Map();
  const requests = [];
  const node = id => {
    if (!nodes.has(id)) nodes.set(id, { value: '', checked: false, disabled: false, hidden: false, options: [],
      textContent: '', title: '', focus() {}, setAttribute() {}, removeAttribute() {}, addEventListener() {} });
    return nodes.get(id);
  };
  const startup = /\n  createCharts\(\);\n  bindEvents\(\);\n  void bootstrap\(\);\n\}\)\(\);\s*$/;
  assert(startup.test(app));
  const context = vm.createContext({ window: { location: { search: '', protocol: 'https:' }, setTimeout: () => 1, clearTimeout() {} },
    document: { getElementById: node, querySelectorAll: () => [], querySelector: selector => {
      const match = /^\[id=["']?([^"'\]]+)["']?\]$/.exec(selector);
      return match ? node(match[1]) : null;
    } },
    navigator: { onLine: true }, URLSearchParams, TextEncoder, AbortController, Date,
    fetch: async (url, options) => { requests.push({ url, ...options }); return {
      ok: true, status: 200, text: async () => JSON.stringify({ ok: true, data: { fixture: true } })
    }; } });
  vm.runInContext(app.replace(startup, `\n globalThis.dns = { state, validConfig, validDnsListUrl,
    syncDnsControls, configWritePayload, api };\n})();`), context, { timeout: 1000 });
  return { ...context.dns, node, requests };
}

test('both DNS lists accept 15 mixed enabled/disabled identities and reject 16 or duplicate URLs', () => {
  const h = frontend();
  assert.equal(h.validConfig('dns', response()), true);
  assert.equal(h.validConfig('dns', response(15, true)), true, '30 maximum-length rows remain valid');
  for (const list of lists) {
    const key = list + '_subscriptions';
    const good = response();
    assert.equal(h.validConfig('dns', { ...good, [key]: [...good[key], row(list, 15)] }), false);
    assert.equal(h.validConfig('dns', { ...good, [key]: good[key].map(item => ({ ...item, enabled: false })) }), true);
    assert.equal(h.validConfig('dns', { ...good, [key]: [good[key][0], { ...good[key][1], url: good[key][0].url }] }), false);
    assert.equal(h.validConfig('dns', { ...good, [key]: [{ ...good[key][0], enabled: 1 }] }), false);
    const legacy = { ...good, [key]: undefined, [list + '_urls']: good[key].map(item => item.url) };
    assert.equal(h.validConfig('dns', legacy), true);
    assert.equal(h.validConfig('dns', { ...legacy, [list + '_urls']: [...legacy[list + '_urls'], row(list, 15).url] }), false);
  }
  for (const bad of ['http://lists.example.org/a', 'https://127.0.0.1/a', 'https://lists.example.org:443/a',
    'https://lists.local/a', 'https://user@lists.example.org/a', 'https://lists.example.org/a#fragment'])
    assert.equal(h.validDnsListUrl(bad), false, 'Capacity must not relax the endpoint policy');
});

test('add controls count disabled rows, stay independent between lists, and re-enable below 15', () => {
  const uiHarness = createUi({ demo: false });
  const h = { ...uiHarness.ui, node: uiHarness.$ };
  h.state.session = { authenticated: true };
  h.state.config.dns = response();
  h.state.ready.add('dns');
  for (const [index, list] of lists.entries()) h.state.dnsSubscriptions[list] = {
    writable: true, rows: response()[list + '_subscriptions'].slice(0, index ? 14 : 15), editing: null, controls: new Map()
  };
  h.syncDnsControls();
  assert.equal(h.node('dns-add-blacklist-subscription').disabled, true);
  assert.equal(h.node('dns-add-whitelist-subscription').disabled, false);
  h.state.dnsSubscriptions.blacklist.rows.pop();
  h.syncDnsControls();
  assert.equal(h.node('dns-add-blacklist-subscription').disabled, false);
});

test('DNS save profile carries all 30 long rows above 16 KiB, but still rejects above 64 KiB', async () => {
  const h = frontend();
  const full = response(15, true);
  const payload = dnsListPayload(full);
  assert.equal(h.configWritePayload('dns', payload), payload, 'The shared write mapper must not trim the DNS document');
  assert(Buffer.byteLength(JSON.stringify(payload)) > 16384);
  assert(Buffer.byteLength(JSON.stringify(payload)) < 65536);
  assert.deepEqual(lists.map(list => payload[list + '_subscriptions'].length), [15, 15]);
  assert(!JSON.stringify(payload).includes('updated_at'));
  const posts = [], messages = [];
  const context = vm.createContext({ state: { view: 'dns', ready: new Set(['dns']), epoch: 1, viewEpoch: 1, config: {} },
    document: { activeElement: null },
    window: { clearTimeout() {} }, bytesOf: value => Buffer.byteLength(value), writeBlocked: () => false,
    syncWriteAccess() {}, scheduleStatus() {}, scheduleLogs() {}, flash: text => messages.push(text),
    api: async (action, options) => { posts.push({ action, ...options }); return { applied: true }; },
    requireApplied: value => assert.equal(value.applied, true), readDnsAfterWrite: async () => full,
    validConfig: (action, data) => h.validConfig(action, data), modeText: text => text,
    ApiError: class extends Error { constructor(code, message) { super(message); this.code = code; } },
    authError: () => false, uncertainCommit: () => false, describeError: error => error.message,
    handleError: error => assert.fail(error.message) });
  const definitions = app.slice(app.indexOf('  const DNS_LISTS ='), app.indexOf('  const MAX_DDNS_SERVICES ='));
  vm.runInContext(definitions + ['dnsListsOnlyPayload', 'dnsListFieldsMatch', 'dnsSettingsMatch', 'dnsRecordRowsEqual', 'commitDns']
    .map(name => definition(app, name, true)).join('\n') + '\nglobalThis.commit = commitDns;', context);
  assert.equal(await context.commit(payload, 'saved', () => {}, () => true), true);
  assert.equal(posts.length, 1);
  assert.equal(posts[0].action, 'dns');
  assert.deepEqual(copy(posts[0].body), payload);
  const oversized = { ...payload, blacklist_domains: ['x'.repeat(65536)] };
  assert.equal(await context.commit(oversized, '', () => {}, () => true), false);
  assert.equal(posts.length, 1, 'No over-limit write or automatic retry');
  assert.match(messages.at(-1), /65,536/);
  context.readDnsAfterWrite = async () => ({ ...full, blacklist_subscriptions: full.blacklist_subscriptions.map((row, i) =>
    i ? row : { ...row, name: 'readback-name-mismatch' }) });
  assert.equal(await context.commit(payload, 'must not report success', () => assert.fail('Mismatched readback must not update the UI'), () => true), false);
  assert.equal(posts.length, 2, 'Exactly one new POST; readback mismatch does not retry it');
  assert.equal(context.state.ready.has('dns'), false, 'Uncertain writes block further writes until a fresh read');
  assert.match(messages.at(-1), /未能核实 DNS 写入结果.*不会自动重试/);
  assert.equal(await context.commit(payload, '', () => {}, () => true), false);
  assert.equal(posts.length, 2);
});

test('actual API applies the 64 KiB DNS-only profile while refresh and unrelated actions retain 16 KiB', async () => {
  const h = frontend();
  h.state.session = { authenticated: true, csrf: 'fixture-csrf' };
  const long = dnsListPayload(response(15, true));
  await h.api('dns', { method: 'POST', body: long });
  assert.equal(h.requests.length, 1);
  assert.deepEqual(JSON.parse(h.requests[0].body), long);
  const sized = n => ({ value: 'x'.repeat(n - Buffer.byteLength(JSON.stringify({ value: '' }))) });
  await h.api('dns', { method: 'POST', body: sized(65536) });
  assert.equal(Buffer.byteLength(h.requests[1].body), 65536);
  await assert.rejects(h.api('dns', { method: 'POST', body: sized(65537) }), error => error.code === 'BODY_TOO_LARGE');
  for (const action of ['network', 'dns.refresh']) {
    await h.api(action, { method: 'POST', body: sized(16384) });
    await assert.rejects(h.api(action, { method: 'POST', body: sized(16385) }), error => error.code === 'BODY_TOO_LARGE');
  }
  assert.equal(h.requests.length, 4, 'Over-limit requests never reach transport and POSTs are never retried');
  for (const request of h.requests) {
    assert.equal(request.headers['X-CSRF-Token'], 'fixture-csrf');
    assert.equal(request.headers['X-R3G-Request'], '1');
    assert.equal(request.credentials, 'same-origin');
    assert.equal(request.redirect, 'error');
  }
});

function shellFunction(name) {
  const match = new RegExp(`^${name}\\(\\) \\{[\\s\\S]*?^\\}`, 'm').exec(helper);
  assert(match, `Missing shell function ${name}`);
  return match[0];
}

function shellRun(t, script, fixture = {}, timeout = 20000) {
  const shell = win ? path.join(tools, 'git/usr/bin/sh.exe') : '/bin/sh';
  if (!fs.existsSync(shell)) { t.skip('Requires the existing POSIX shell/awk tools; no download.'); return null; }
  const directory = fs.mkdtempSync(path.join(temp, 'r3g-dns-15-shell-'));
  try {
    for (const [name, content] of Object.entries(fixture)) fs.writeFileSync(path.join(directory, name), content);
    fs.writeFileSync(path.join(directory, 'runner.sh'), 'set -eu\nPATH=/usr/bin:/bin:$PATH\nwork=.\n' + script);
    const result = spawnSync(shell, ['runner.sh'], {
      cwd: directory, encoding: 'utf8', windowsHide: true, timeout
    });
    assert.ifError(result.error);
    return { ...result, files: Object.fromEntries(fs.readdirSync(directory).filter(name => fs.statSync(path.join(directory, name)).isFile())
      .map(name => [name, fs.readFileSync(path.join(directory, name), 'utf8')])) };
  } finally {
    for (const name of fs.readdirSync(directory)) {
      const file = path.join(directory, name);
      if (fs.statSync(file).isFile()) fs.unlinkSync(file);
    }
    if (!fs.readdirSync(directory).length) fs.rmdirSync(directory);
  }
}

const awkDomain = helper.match(/^domain_awk='[\s\S]*?^'$/m)?.[0];
assert(awkDomain);
const uci = (black, white, disabled = []) => ['smartdns.main=smartdns', "smartdns.main.enabled='1'",
  ...[['r3g_blacklist_urls', black], ['r3g_whitelist_urls', white], ['r3g_blacklist_disabled_urls', disabled]]
    .filter(([, urls]) => urls.length).map(([key, urls]) => `smartdns.main.${key}=${urls.map(url => `'${url}'`).join(' ')}`)].join('\n') + '\n';

test('download settings accept both 15-source lists and reject an enabled+disabled sixteenth', t => {
  const black = response().blacklist_subscriptions.map(item => item.url);
  const white = response().whitelist_subscriptions.map(item => item.url);
  const script = `${awkDomain}\nmax_subscriptions=15\nsection=fixture\nuci() { cat input; }\n${shellFunction('settings')}\nsettings output`;
  const good = shellRun(t, script, { input: uci(black, white) });
  if (!good) return;
  assert.equal(good.status, 0, good.stderr);
  assert.equal(good.files.output.split('\n').filter(line => /^[BW]U\t/.test(line)).length, 30);
  const bad = shellRun(t, script, { input: uci(black, white, [row('blacklist', 15).url]) });
  assert.notEqual(bad.status, 0);
  const mixed = shellRun(t, script, { input: uci(black.slice(0, 7), white, black.slice(7)) });
  assert.equal(mixed.status, 0, mixed.stderr);
  const overflow = shellRun(t, script, { input: uci(black, white) + "smartdns.main.r3g_blacklist_domains=" +
    Array.from({ length: 65 }, (_, i) => `'m${i}.example.org'`).join(' ') + '\n' });
  assert.notEqual(overflow.status, 0, 'Manual domains retain their independent 64-domain bound');
});

test('cache/status reads all 30 source metadata rows and rejects a 31st without changing old rules', t => {
  const rows = lists.flatMap(list => response()[list + '_subscriptions'].map(item => ({ list, ...item })));
  const hash = url => createHash('sha256').update(url).digest('hex');
  const previous = rows.map(item => `# r3g-meta ${hash(item.url)} 0 123\n`).join('') + 'address /old.example.org/#\n';
  const memberships = rows.map(item => `${hash(item.url)}\t${item.list === 'blacklist' ? 'BU' : 'WX'}\t${item.url}\n`).join('');
  const script = `${awkDomain}\nconfig_dir=.\nconfiguration=include\nconfig_bytes=4194304\nmax_subscriptions=15\nmax_cache_domains=20000\n` +
    ['regular_or_absent', 'safe_include', 'within', 'read_cache', 'show_status'].map(shellFunction).join('\n') +
    '\nread_cache\nshow_status';
  const good = shellRun(t, script, { include: previous, memberships });
  if (!good) return;
  assert.equal(good.status, 0, good.stderr);
  assert.equal(good.stdout.trim().split('\n').length, 30);
  assert.equal(good.files.include, previous);
  const tooMany = previous + `# r3g-meta ${hash('extra')} 0 123\n`;
  const bad = shellRun(t, script, { include: tooMany, memberships });
  assert.notEqual(bad.status, 0);
  assert.equal(bad.files.include, tooMany);
});

test('deadline clamps DNS and HTTPS waits and never retries non-timeout failures', t => {
  assert.match(helper, /^download_budget=600$/m);
  assert.match(shellFunction('download_clock'), /\/proc\/uptime/);
  const script = `download_clock() { printf '100\\n'; }\n${shellFunction('download_remaining')}\n` +
    `download_deadline=105\ndownload_remaining\n[ "$remaining" = 5 ]\ndownload_deadline=100\n! download_remaining\n` +
    `download_deadline=103\n${shellFunction('fetch_once')}\n` +
    `resolve_public() { printf '93.184.216.34\\n'; }\ninternet_route() { return 0; }\n` +
    `curl() { printf '%s\\n' "$@" > curl-args; printf 200; }\nca_bundle=fixture\nsource_bytes=1048576\n` +
    `fetch_once https://lists.example.org/a\n` +
    `${shellFunction('fetch_source')}\nfetch_once() { return 60; }\n` +
    `sleep() { printf 'must not retry\\n'; exit 99; }\n! fetch_source https://lists.example.org/a`;
  const result = shellRun(t, script);
  if (!result) return;
  assert.equal(result.status, 0, result.stderr);
  const args = result.files['curl-args'].trim().split('\n');
  assert.equal(args[args.indexOf('--max-time') + 1], '3');
  assert.equal(args[args.indexOf('--max-filesize') + 1], '1048576');
  for (const flag of ['--no-location', '--cacert', '--resolve', '--noproxy']) assert(args.includes(flag));
  assert(!args.includes('--insecure'));
  assert.match(helper, /fresh_domains=\$\(\(fresh_domains \+ count\)\)[\s\S]*?"\$fresh_domains" -le "\$max_cache_domains"/);
  assert(helper.indexOf("download deadline exceeded; previous rules retained'") < helper.indexOf('mv -f "$stage" "$configuration"'));
  assert.match(definition(config, 'dns_refresh'), /"refresh-one"[\s\S]*?R3G_DNS_REFRESH_TIMEOUT/);
  assert.match(header, /^#define R3G_DNS_REFRESH_TIMEOUT 75$/m);
  assert.match(definition(app, 'refreshDnsSubscription', true), /body: \{ list, url: row\.url \}/);
});

function isolatedHelper(mode, args = []) {
  const replacements = {
    'PATH=/usr/sbin:/usr/bin:/sbin:/bin': 'PATH=/usr/bin:/bin:$PATH',
    'config_dir=/etc/smartdns': 'config_dir=.', 'lock_dir=/var/lock': 'lock_dir=.',
    'scratch_dir=/tmp': 'scratch_dir=.', 'runtime_dir=/tmp/r3g-ui': 'runtime_dir=./runtime',
    'rollback_dir=/etc/r3g-ui/rollback': 'rollback_dir=./rollback',
    'service=/etc/init.d/smartdns': 'service=./smartdns',
    'ca_bundle=/etc/ssl/certs/ca-certificates.crt': 'ca_bundle=./ca.pem',
    "section='/etc/config/smartdns.@smartdns[0]'": 'section=fixture'
  };
  let safe = helper;
  for (const [before, after] of Object.entries(replacements)) {
    assert.equal(safe.split(before + '\n').length, 2);
    safe = safe.replace(before + '\n', after + '\n');
  }
  // Lock ownership and monotonic time are explicit local boundaries. The
  // production trap, source parsing, cache merge and atomic rename stay intact.
  safe = safe.replace(shellFunction('prepare_lock'), 'prepare_lock() { return 0; }')
    .replace(shellFunction('download_clock'), 'download_clock() { cat clock; }')
    .replace('[ -x "$service" ]', '[ -f "$service" ]');
  assert.doesNotMatch(safe, /^(?:config_dir|lock_dir|scratch_dir|runtime_dir|rollback_dir|service|ca_bundle|section)=\/?(?:etc|tmp|var)\//m);
  const quote = text => "'" + text.replaceAll("'", "'\\''") + "'";
  return `uci() { cat input; }
id() { printf '0\\n'; }
flock() { return 0; }
timeout() {
 shift; shift; shift
 if [ "$1" = ./smartdns ]; then printf '%s\\n' "$*" >> service-calls; else "$@"; fi
}
nslookup() { printf 'Name: lists.example.org\\nAddress: 93.184.216.34\\n'; }
ip() {
 if [ "$3" = get ]; then printf '%s via 198.51.100.1 dev wan\\n' "$4";
 else printf 'default via 198.51.100.1 dev wan\\n'; fi
}
sha256sum() { ${quote(process.execPath.replaceAll('\\', '/'))} -e 'const c=require("node:crypto");let s="";process.stdin.on("data",x=>s+=x);process.stdin.on("end",()=>console.log(c.createHash("sha256").update(s).digest("hex")+"  -"));'; }
curl() {
 output= url=
 while [ "$#" -gt 0 ]; do
  case "$1" in --output) output=$2; shift ;; --url) url=$2; shift ;; esac
  shift
 done
 printf '%s\\n' "$url" >> requests
 cat body > "$output"
 [ ! -f expire ] || printf '1000\\n' > clock
 printf 200
}
set -- ${[mode, ...args].map(quote).join(' ')}
${safe}`;
}

test('isolated daily refresh downloads all 30; a row refresh still downloads exactly one', t => {
  const black = response().blacklist_subscriptions.map(item => item.url);
  const white = response().whitelist_subscriptions.map(item => item.url);
  const fixture = { input: uci(black, white), body: 'ads.example.org\n', clock: '100\n', requests: '',
    'r3g-dns-filter.lock': '', 'r3g-ui.lock': '', smartdns: '#!/bin/sh\nprintf "restart\\n" >> service-calls\n' };
  const batch = shellRun(t, isolatedHelper('refresh'), fixture, 120000);
  if (!batch) return;
  assert.equal(batch.status, 0, batch.stderr);
  assert.equal(batch.files.requests.trim().split('\n').length, 30);
  assert.equal(batch.files['r3g-filter.conf'].split('\n').filter(line => line.startsWith('# r3g-meta ')).length, 30);
  const one = shellRun(t, isolatedHelper('refresh-one', ['blacklist', black[14]]), {
    ...fixture, 'r3g-filter.conf': batch.files['r3g-filter.conf']
  }, 120000);
  assert.equal(one.status, 0, one.stderr);
  assert.equal(one.files.requests, black[14] + '\n');
  assert.equal(one.files['r3g-filter.conf'].split('\n').filter(line => line.startsWith('# r3g-meta ')).length, 30);
});

test('isolated batch deadline and aggregate domain overflow retain the previous include without restarting', t => {
  const black = response().blacklist_subscriptions.map(item => item.url);
  const white = response().whitelist_subscriptions.map(item => item.url);
  const previous = '# previous include\naddress /old.example.org/#\n';
  const fixture = { input: uci(black, white), body: 'ads.example.org\n', clock: '100\n', requests: '',
    'r3g-filter.conf': previous, 'r3g-dns-filter.lock': '', 'r3g-ui.lock': '',
    smartdns: '#!/bin/sh\nprintf "must not restart\\n" >> service-calls\n' };
  const expired = shellRun(t, isolatedHelper('refresh'), { ...fixture, expire: '' }, 120000);
  if (!expired) return;
  assert.equal(expired.status, 5, expired.stderr);
  assert.match(expired.stderr, /deadline exceeded; previous rules retained/);
  assert.equal(expired.files['r3g-filter.conf'], previous);
  assert.equal(expired.files['service-calls'], undefined);
  assert.equal(expired.files.requests.trim().split('\n').length, 1);
  const largeBody = Array.from({ length: 8192 }, (_, i) => `h${i}.example.org\n`).join('');
  const overflow = shellRun(t, isolatedHelper('refresh'), { ...fixture, body: largeBody }, 120000);
  assert.equal(overflow.status, 5, overflow.stderr);
  assert.match(overflow.stderr, /combined source domain limit exceeded/);
  assert.equal(overflow.files['r3g-filter.conf'], previous);
  assert.equal(overflow.files['service-calls'], undefined);
  assert.equal(overflow.files.requests.trim().split('\n').length, 3, 'Stop staging before 30 large downloads fill RAM');
});

test('cfgwrite and settings backups retain bounded SmartDNS subscription metadata, not downloaded caches', () => {
  const text = subscriptionUci(response(15, true));
  assert(Buffer.byteLength(text) > 16384);
  assert(Buffer.byteLength(text) < 262144);
  assert.match(config, /^#define MAX_CONFIG_SIZE 262144U$/m);
  assert.match(definition(config, 'commit_changes'), /length <= MAX_CONFIG_SIZE[\s\S]*?uci_commit[\s\S]*?sync_committed_config/);
  const table = maintenance.slice(maintenance.indexOf('static const struct m_file m_files[]'), maintenance.indexOf('#define M_COUNT'));
  assert.match(table, /\{"\/etc\/config\/smartdns", "smartdns", false\}/);
  assert.doesNotMatch(table, /r3g-filter\.conf/);
  assert.match(maintenance, /^#define M_FILE_MAX \(256U \* 1024U\)$/m);
  assert.match(definition(maintenance, 'm_backup_valid'), /length > M_FILE_MAX/);
  const encoded = JSON.stringify({ backup: { format: 'r3g-lite-settings-v1', board: 'xiaomi,mi-router-3g',
    files: { '/etc/config/smartdns': text } } });
  assert.equal(JSON.parse(encoded).backup.files['/etc/config/smartdns'], text,
    'The backup transport must preserve all 30 names, URLs and enabled/disabled options exactly');
  const html = read('package/r3g-ui/files/www/index.html');
  const help = /<p id="dns-list-urls-help"[^>]*>[\s\S]*?<\/p>/.exec(html)?.[0];
  assert.match(help, /data-demo-text="每份名单最多 15 个 HTTPS 订阅/);
  assert.match(help, />每份名单最多 15 个 HTTPS 订阅/);
});

test('real json-c runs extracted 15-entry DNS prepare/get with an in-memory UCI boundary', t => {
  const compiler = win ? path.join(tools, 'zig-x86_64-windows-0.14.1/zig.exe') : process.env.CC || 'cc';
  const prefix = path.join(tools, 'staging-win');
  const library = path.join(prefix, 'lib/libjson-c.a');
  const pkg = !win && spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
  if (win ? !fs.existsSync(compiler) || !fs.existsSync(library) : pkg.error || pkg.status !== 0) {
    t.skip('Requires the existing compiler and real json-c; no downloaded or substitute library.'); return;
  }
  const short = response();
  const payload = Object.fromEntries(lists.flatMap(list => [[list + '_subscriptions', short[list + '_subscriptions'].map(({ name, url, enabled }) => ({ name, url, enabled }))],
    [list + '_domains', []]]));
  const long = dnsListPayload(response(15, true));
  let dns = config.slice(config.indexOf('static bool dns_rule_domain('), config.indexOf('static bool dns_domains_overlap('));
  dns = dns.replace(definition(config, 'dns_subscriptions_status'), '');
  const macros = config.split('\n').filter(line => /^#define MAX_DNS_SUBSCRIPTION/.test(line)).join('\n');
  const backupDeclarations = maintenance.slice(maintenance.indexOf('struct m_file '), maintenance.indexOf('struct m_record '));
  const backupFunctions = ['m_fail', 'm_utf8', 'm_text', 'm_ws', 'm_hex4', 'm_string', 'm_scalar', 'm_value',
    'm_parse', 'm_keys', 'm_equal_string', 'm_reboot_number', 'm_reboot_string', 'm_reboot_digits',
    'm_reboot_date', 'm_reboot_time', 'm_reboot_config', 'm_reboot_pair', 'm_file_valid', 'm_backup_valid']
    .map(name => definition(maintenance, name)).join('\n');
  const harness = `#include "r3g.h"
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
${macros}
/* This is a named memory-only UCI boundary, NOT a substitute libuci library. */
enum { UCI_TYPE_STRING = 1, UCI_TYPE_LIST = 2 };
struct uci_element { char *name; struct uci_element *next; };
struct uci_list { struct uci_element *first; };
struct uci_option { const char *key; int type; union { char *string; struct uci_list list; } v; };
struct uci_context { int unused; };
struct uci_section { int unused; };
#define uci_foreach_element(list, el) for ((el) = (list)->first; (el); (el) = (el)->next)
static struct uci_option slots[8];
static unsigned writes;
static struct uci_option *uci_lookup_option(struct uci_context *ctx, struct uci_section *main, const char *key) {
 (void)ctx; (void)main;
 for (size_t i = 0; i < 8; i++) if (slots[i].type && !strcmp(slots[i].key, key)) return &slots[i];
 return NULL;
}
static struct uci_option *slot(const char *key) {
 struct uci_option *out = uci_lookup_option(NULL, NULL, key);
 if (out) return out;
 for (size_t i = 0; i < 8; i++) if (!slots[i].type) { slots[i].key = key; return &slots[i]; }
 abort();
}
static bool delete_option(struct uci_context *ctx, struct uci_section *main, const char *key, struct api_error *e) {
 (void)e; struct uci_option *out = uci_lookup_option(ctx, main, key); writes++;
 if (!out) return true;
 if (out->type == UCI_TYPE_STRING) free(out->v.string);
 else { struct uci_element *el = out->v.list.first; while (el) { struct uci_element *next = el->next; free(el->name); free(el); el = next; } }
 memset(out, 0, sizeof(*out)); return true;
}
static bool set_option(struct uci_context *ctx, struct uci_section *main, const char *key, const char *text, struct api_error *e) {
 (void)ctx; (void)main; (void)e; struct uci_option *out = slot(key); writes++;
 out->type = UCI_TYPE_STRING; out->v.string = strdup(text); return out->v.string != NULL;
}
static bool add_list(struct uci_context *ctx, struct uci_section *main, const char *key, const char *text, struct api_error *e) {
 (void)ctx; (void)main; (void)e; struct uci_option *out = slot(key); writes++;
 if (!out->type) { out->type = UCI_TYPE_LIST; out->v.list.first = NULL; }
 struct uci_element **tail = &out->v.list.first; while (*tail) tail = &(*tail)->next;
 *tail = calloc(1, sizeof(**tail)); assert(*tail); (*tail)->name = strdup(text); return (*tail)->name != NULL;
}
${definition(read('package/r3g-ui/src/validate.c'), 'v_clean_string')}
${['fail', 'invalid', 'object_keys', 'string_value', 'string_field', 'bool_field'].map(name => definition(config, name)).join('\n')}
${dns}
${maintenance.match(/^#define M_[^\n]+/gm).join('\n')}
${backupDeclarations}
${maintenance.match(/^struct m_scan[^\n]+/m)[0]}
static const char *backup_smartdns = ${JSON.stringify(subscriptionUci(response(15, true)))};
/* Syntax-import boundary only. The strict backup JSON parser, exact whitelist,
 * per-file and aggregate limits below are the production functions. */
static bool m_uci(const char *text, size_t length, const char *name) {
 assert(length == strlen(text));
 return strcmp(name, "smartdns") ? length != 0 : !strcmp(text, backup_smartdns);
}
${backupFunctions}
/* Request stdin/env are memory-only; no CGI process is started. */
static char request_length[32];
static const char *request_input;
static size_t request_used;
static const char *env(const char *key) {
 if (!strcmp(key, "CONTENT_LENGTH")) return request_length;
 if (!strcmp(key, "CONTENT_TYPE")) return "application/json";
 if (!strcmp(key, "HTTP_X_R3G_REQUEST")) return "1";
 return "";
}
static ssize_t fixture_read(int fd, void *out, size_t length) {
 assert(fd == STDIN_FILENO);
 size_t available = strlen(request_input) - request_used;
 if (length > available) length = available;
 memcpy(out, request_input + request_used, length); request_used += length; return (ssize_t)length;
}
#define read fixture_read
${definition(read('package/r3g-ui/src/main.c'), 'read_body')}
#undef read
static void check_request_profile(void) {
 char *text = malloc(R3G_MAX_DNS_BODY + 2); assert(text);
 for (size_t i = 0; i < 4; i++) {
  const char *action = i == 0 ? "dns" : i == 1 ? "dns.refresh" : i == 2 ? "network" : "wifi";
  size_t limit = i == 0 ? R3G_MAX_DNS_BODY : R3G_MAX_BODY;
  for (size_t extra = 0; extra < 2; extra++) {
   size_t length = limit + extra; memset(text, ' ', length); text[0] = '{'; text[1] = '}'; text[length] = 0;
   snprintf(request_length, sizeof(request_length), "%zu", length); request_input = text; request_used = 0;
   struct api_error e = {0}; json_object *o = read_body(action, &e);
   if (extra) assert(!o && e.status == 413 && !strcmp(e.code, "BODY_LIMIT") && request_used == 0);
   else { assert(o && !e.status && request_used == length); json_object_put(o); }
  }
 }
 free(text);
}
static void check_backup(void) {
 struct api_error e = {0};
 json_object *root = json_object_new_object(), *backup = json_object_new_object(), *files = json_object_new_object();
 add_string(backup, "format", M_FORMAT); add_string(backup, "board", M_BOARD);
 json_object_object_add(root, "backup", backup); json_object_object_add(backup, "files", files);
 for (size_t i = 0; i < M_COUNT; i++)
  json_object_object_add(files, m_files[i].path, m_files[i].required ? json_object_new_string("config fixture 'main'\\n") : NULL);
 assert(strlen(backup_smartdns) > R3G_MAX_BODY && strlen(backup_smartdns) < M_FILE_MAX);
 add_string(files, "/etc/config/smartdns", backup_smartdns); assert(m_backup_valid(root, &e));
 const char *encoded = json_object_to_json_string_ext(root, JSON_C_TO_STRING_PLAIN);
 json_object *decoded = m_parse(encoded, strlen(encoded)); assert(decoded && m_backup_valid(decoded, &e));
 assert(!strcmp(jstr(jget(jget(decoded, "backup"), "files"), "/etc/config/smartdns"), backup_smartdns));
 json_object_put(decoded);
 char *too_big = malloc(M_FILE_MAX + 2); assert(too_big); memset(too_big, 'x', M_FILE_MAX + 1); too_big[M_FILE_MAX + 1] = 0;
 add_string(files, "/etc/config/smartdns", too_big); free(too_big);
 assert(!m_backup_valid(root, &e) && !strcmp(e.code, "BACKUP_CONFIG")); json_object_put(root);
}
static json_object *empty(void) {
 json_object *o = json_object_new_object();
 for (size_t i = 0; i < 2; i++) json_object_object_add(o, dns_subscriptions[i].field, json_object_new_array());
 return o;
}
static void check_rows(json_object *wanted, json_object *actual) {
 for (size_t category = 0; category < 2; category++) {
  const char *key = dns_subscriptions[category].field;
  json_object *a = jget(wanted, key), *b = jget(actual, key); assert(json_object_array_length(b) == 15);
  for (size_t i = 0; i < 15; i++) {
   json_object *x = json_object_array_get_idx(a, i), *y = json_object_array_get_idx(b, i);
   assert(!strcmp(jstr(x, "name"), jstr(y, "name")) && !strcmp(jstr(x, "url"), jstr(y, "url")));
   assert(jbool(x, "enabled", false) == jbool(y, "enabled", false));
  }
 }
}
int main(void) {
 struct uci_context ctx = {0}; struct uci_section main = {0}; struct api_error e = {0}; bool configured = false;
 json_object *body = json_tokener_parse(${JSON.stringify(JSON.stringify(payload))});
 json_object *current = empty(), *actual = json_object_new_object(); assert(body);
 assert(dns_filter_prepare(&ctx, &main, body, current, &configured, &e) && configured);
 assert(dns_filter_get(&ctx, &main, actual, &e)); check_rows(body, actual);
 /* A sixteenth entry, including a disabled entry, fails before any UCI write. */
 for (size_t i = 0; i < 2; i++) {
  json_object *bad = json_object_new_object(), *a = json_object_new_array();
  for (size_t j = 0; j < 16; j++) json_object_array_add(a, json_object_get(json_object_array_get_idx(jget(body, dns_subscriptions[i].field), j % 15)));
  json_object_object_add(bad, dns_subscriptions[i].field, a); writes = 0; memset(&e, 0, sizeof(e));
  assert(!dns_filter_prepare(&ctx, &main, bad, actual, &configured, &e) && e.status == 400 && writes == 0); json_object_put(bad);
 }
 /* A legacy client must still account for the seven hidden disabled rows. */
 json_object *legacy = json_object_new_object(), *urls = json_object_new_array();
 for (size_t i = 0; i < 9; i++) {
  char url[80]; snprintf(url, sizeof(url), "https://lists.example.org/new/%zu", i);
  json_object_array_add(urls, json_object_new_string(url));
 }
 json_object_object_add(legacy, "blacklist_urls", urls); writes = 0;
 assert(!dns_filter_prepare(&ctx, &main, legacy, actual, &configured, &e) && writes == 0);
 json_object_put(legacy); json_object_put(body); json_object_put(current); json_object_put(actual);
 /* Maximum-length URL slash runs and escaped names must survive the real
  * strict JSON parser used when re-reading stored presentation metadata. */
 const char *long_request = ${JSON.stringify(JSON.stringify(long))};
 assert(!parse_json_request(long_request, strlen(long_request)));
 body = parse_json_request_limit(long_request, strlen(long_request), R3G_MAX_DNS_BODY);
 assert(body); current = empty(); actual = json_object_new_object();
 assert(strlen(json_object_to_json_string_ext(body, JSON_C_TO_STRING_PLAIN)) > R3G_MAX_BODY);
 assert(dns_filter_prepare(&ctx, &main, body, current, &configured, &e));
 for (size_t i = 0; i < 2; i++) {
  struct uci_option *names = uci_lookup_option(&ctx, &main, dns_subscriptions[i].names);
  assert(names && strlen(names->v.string) < R3G_MAX_BODY);
  /* Also accept the slash-escaped encoding produced by older JSON writers. */
  json_object *map = parse_json_request(names->v.string, strlen(names->v.string)); assert(map);
  char *escaped = strdup(json_object_to_json_string_ext(map, JSON_C_TO_STRING_PLAIN)); assert(escaped);
  free(names->v.string); names->v.string = escaped; json_object_put(map);
  assert(strlen(names->v.string) > R3G_MAX_BODY);
 }
 assert(dns_filter_get(&ctx, &main, actual, &e)); check_rows(body, actual);
 json_object_put(body); json_object_put(current); json_object_put(actual);
 char *sized = malloc(R3G_MAX_DNS_BODY + 2); assert(sized);
 memset(sized, ' ', R3G_MAX_DNS_BODY + 1); sized[0] = '{'; sized[1] = '}'; sized[R3G_MAX_DNS_BODY + 1] = 0;
 json_object *boundary = parse_json_request_limit(sized, R3G_MAX_DNS_BODY, R3G_MAX_DNS_BODY); assert(boundary);
 json_object_put(boundary);
 assert(!parse_json_request_limit(sized, R3G_MAX_DNS_BODY + 1, R3G_MAX_DNS_BODY)); free(sized);
 check_backup();
 check_request_profile();
 for (size_t i = 0; i < 2; i++) {
  delete_option(&ctx, &main, dns_subscriptions[i].active, &e);
  delete_option(&ctx, &main, dns_subscriptions[i].disabled, &e);
  delete_option(&ctx, &main, dns_subscriptions[i].names, &e);
 }
 puts("DNS 15 prepare/get memory-boundary tests passed"); return 0;
}`;
  const directory = fs.mkdtempSync(path.join(temp, 'r3g-dns-15-c-'));
  try {
    const input = path.join(directory, 'dns.c'), output = path.join(directory, win ? 'dns.exe' : 'dns');
    fs.writeFileSync(input, harness);
    const args = [...(win ? ['cc', '-target', 'x86_64-windows-gnu'] : []), '-std=c99', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function',
      '-I', src, ...(win ? ['-I', path.join(prefix, 'include')] : []), input, path.join(src, 'request.c'), path.join(src, 'json_util.c'),
      '-o', output, ...(win ? [library, '-lm'] : pkg.stdout.trim().split(/\s+/))];
    const built = spawnSync(compiler, args, { cwd: directory, encoding: 'utf8', timeout: 120000, windowsHide: true });
    assert.equal(built.status, 0, built.error?.message || built.stderr || built.stdout);
    const ran = spawnSync(output, [], { cwd: directory, encoding: 'utf8', timeout: 10000, windowsHide: true });
    assert.equal(ran.status, 0, ran.error?.message || ran.stderr || ran.stdout);
    assert.match(ran.stdout, /DNS 15 prepare\/get memory-boundary tests passed/);
  } finally {
    for (const name of ['dns.c', 'dns', 'dns.exe', 'dns.pdb']) if (fs.existsSync(path.join(directory, name))) fs.unlinkSync(path.join(directory, name));
    if (!fs.readdirSync(directory).length) fs.rmdirSync(directory);
  }
});
