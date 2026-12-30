// SPDX-License-Identifier: GPL-2.0-only
// node tests/schedule_marker.mjs /path/to/ucode.cjs /path/to/900+901-patched/root
// Ucode sees only WASM memory. The shell fixture redirects all state to a
// temporary working directory and substitutes the lock, renderer and nft.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

assert.equal(process.argv.length, 4, 'Supply a local ucode WASM loader and patched firewall4 root');
const { default: load } = await import(pathToFileURL(resolve(process.argv[2])).href);
const w = await load({ printErr: () => {} });
const root = resolve(process.argv[3]);
const templates = '/usr/share/firewall4/templates/';
const state = '/var/run/r3g-schedule.state';
const old = '1704067200 7 +0000\n';
const instant = Date.parse('2026-06-30T19:00:00Z') / 1000;
const weekly = { days: ['1', '3'], start: '09:00', end: '17:00' };
const mac = { name: 'mac', enabled: true, terminal: '', mac: '02:00:00:00:00:01',
  schedule: { mode: 'weekly', ...weekly } };
const cl = { name: 'cl', enabled: true, addresses: ['192.168.1.10'], group: '', tcp_limit: 5,
  udp_limit: 0, schedule: { mode: 'period', start: '2026-01-01T00:00', end: '2027-01-01T00:00' } };
const nat = { name: 'nat', enabled: true, action: 'filter', ingress: 'lan', egress: 'wan', source: [],
  source_group: '', source_invert: false, destination: [], destination_group: '', destination_invert: false,
  translation: '', time_group: 'office' };
const dhcp = { name: 'dhcp', src: 'lan', family: 'ipv4', proto: 'udp', dest_port: '67', target: 'REJECT',
  src_mac: mac.mac, r3g_managed: '1', r3g_zone: 'lan', r3g_kind: 'dhcp4-blacklist', r3g_time_group: 'office' };
function write(path, data) {
  w.FS_createPath('/', dirname(path).slice(1), true, true);
  w.FS_createDataFile(dirname(path), path.split('/').pop(), Buffer.from(data), true, true);
}
for (const name of readdirSync(join(root, templates)))
  if (name.endsWith('.uc') && !name.startsWith('r3g-'))
    write(templates + name, readFileSync(join(root, templates, name)));
for (const name of ['schedule', 'nat', 'mac-access', 'connection-limit']) {
  const path = `${templates}r3g-${name}.uc`;
  write(path, readFileSync(new URL(`../package/r3g-ui/files${path}`, import.meta.url)));
}
write('/usr/share/ucode/fw4.uc', readFileSync(join(root, 'usr/share/ucode/fw4.uc')));
write('/etc/r3g-ui/time-groups.json', JSON.stringify({ groups: [{ name: 'office', ...weekly }] }));
write(state, old);
write('/fixtures/driver.uc', `{%
  global.modules.uci = {};
  global.modules.ubus = { connect: () => ({ call: () => ({ interface: [
    {interface:'lan', up:true, device:'br-lan'}, {interface:'wan', up:true, device:'eth0.2'}
  ] }), disconnect: () => null }) };
  global.system = () => die('unexpected system command');
  unshift(REQUIRE_SEARCH_PATH, '/usr/share/ucode/*.uc');
  let fw4 = require('fw4');
  fw4.state = fw4.read_ubus();
  fw4.cursor = {get_all: () => null};
  fw4.kernel = 0x060c0000;
  fw4.parse_defaults({ forward:'REJECT', input:'REJECT', output:'ACCEPT' });
  for (let name in ['lan', 'wan'])
    fw4.parse_zone({ name, network:[name], input:'ACCEPT', output:'ACCEPT', forward:'REJECT' });
  for (let rule in fixture.dhcp) fw4.parse_rule(rule);
  fw4.check_flowtable = () => false;
  fw4.resolve_offload_devices = () => [];
  include('${templates}ruleset.uc', { fw4, type, exists, length, include });
%}`);

function render({ action = 'start', epoch = instant, zone = 'UTC', uptime = '123.98 450.03\n',
  macRules = [], limits = [], policies = [], blacklists = [] } = {}) {
  process.env.TZ = zone;
  w._ucode_reset();
  w.flushTty(true);
  const data = { dhcp: blacklists, 'mac-access': { rules: macRules }, 'connection-limits': { rules: limits },
    'nat-policies': { rules: policies, groups: [] } };
  const source = `let fs = require('fs');
    global.fixture = json(${JSON.stringify(JSON.stringify(data))});
    global.getenv = name => name == 'ACTION' ? '${action}' : null;
    global.time = () => ${epoch};
    fs.unlink('${state}.new');
    fs.unlink('/proc/uptime');
    if (${uptime !== null}) fs.writefile('/proc/uptime', ${JSON.stringify(uptime)});
    for (let name in ['mac-access', 'connection-limits', 'nat-policies']) {
      let path = '/etc/r3g-ui/' + name + '.json';
      fs.writefile(path, sprintf('%J', fixture[name]));
      fs.chmod(path, 384);
    }
    let result = { error: '' };
    try { result.rules = render('/fixtures/driver.uc'); }
    catch (e) { result.error = e.message; }
    result.old = fs.readfile('${state}');
    result.stage = fs.readfile('${state}.new');
    print(result);`;
  const size = Buffer.byteLength(source) + 1, ptr = w._malloc(size);
  try {
    w.stringToUTF8(source, ptr, size);
    w._ucode_run(ptr);
    w.flushTty(false);
    assert.equal(w.UTF8ToString(w._ucode_get_error()), '');
    const result = JSON.parse(w.UTF8ToString(w._ucode_get_output()));
    assert.equal(result.old, old);
    return result;
  } finally { w._free(ptr); }
}

for (const [name, fixture, zone, offset] of [
  ['MAC weekly', { macRules: [mac] }, 'Asia/Kathmandu', '+0545'],
  ['connection limit period', { limits: [cl] }, 'America/New_York', '-0400'],
  ['NAT group', { policies: [nat] }, 'Asia/Shanghai', '+0800'],
  ['DHCP group', { blacklists: [dhcp] }, 'America/St_Johns', '-0230']
]) test(`${name}: stage one render timestamp and integer uptime in ${zone}`, () => {
  const result = render({ ...fixture, zone });
  assert.equal(result.error, '');
  assert.match(result.rules, /meta time >= \d+ meta time < \d+/);
  assert.equal(result.stage, `${instant} 123 ${offset}\n`);
});

test('missing wall clock and pre-NTP startup still stage a refresh', () => {
  for (const epoch of [null, -1, 0, 10]) {
    const result = render({ epoch, uptime: '0.95 0.02\n', blacklists: [dhcp] });
    assert.equal(result.error, '');
    assert.equal(result.stage, `${epoch === 10 ? 10 : 0} 0 +0000\n`);
  }
});

test('no marker for print/check, unconditional, disabled, or unresolved rules', () => {
  for (const opts of [{ action: 'print', blacklists: [dhcp] }, {},
    { limits: [{ ...cl, enabled: false }], macRules: [{ ...mac, enabled: false }] },
    { policies: [{ ...nat, time_group: '' }], blacklists: [{ ...dhcp, r3g_time_group: 'absent' }] },
    { macRules: [{ ...mac, schedule: { mode: 'weekly', days: [...'0123456'], start: '00:00', end: '24:00' } }] }]) {
    const result = render({ ...opts, uptime: null });
    assert.equal(result.error, '');
    assert.equal(result.stage, null);
  }
});

test('missing or invalid uptime fails a scheduled render without publishing', () => {
  for (const uptime of [null, '', '4294967296.22 0.00\n', '1.1x 4.56\n']) {
    const result = render({ uptime, blacklists: [dhcp] });
    assert.match(result.error, /invalid render clock/);
    assert.equal(result.stage, null);
  }
});

test('fw4 renders under lock before applying the batch and publishing the marker', t => {
  const shell = process.platform === 'win32' ? join(process.env.LOCALAPPDATA,
    'Temp/opencode/r3g-tools/git/usr/bin/sh.exe') : '/bin/bash';
  const dir = mkdtempSync(join(tmpdir(), 'r3g-marker-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const fw4 = readFileSync(join(root, 'sbin/fw4'), 'utf8').replaceAll('/var/run/', './');
  assert.match(fw4, /^SCHEDULE=\.\/r3g-schedule\.state$/m);
  const script = `
    flock() { echo lock >> events; [ "$FAIL" != lock ]; }
    mktemp() {
      echo mktemp >> events
      [ "$FAIL" != mktemp ] && [ "$1" = ./fw4.ruleset.XXXXXX ] || return 1
      file=$(command mktemp "$1") || return 1
      printf '%s\\n' "$file" > rules-path
      printf '%s\\n' "$file"
    }
    cat() {
      command cat "$@" || return 1
      [ "$FAIL" != write ]
    }
    utpl() {
      printf '%s\\n' "$ACTION" >> events
      if [ "$ACTION" = start ]; then
        printf '%s' "$BATCH"
        [ "$FAIL" != render-clock ] || return 1
        if [ "$TIMED" = 1 ]; then printf '%s' "$LINE" > "$SCHEDULE.new"; fi
        [ "$FAIL" != render ]
      elif [ "$ACTION" = includes ]; then
        [ "$(cat "$SCHEDULE")" = "${old.trim()}" ] && [ "$FAIL" != includes ]
      elif [ "$ACTION" = print ]; then
        printf '%s' "$BATCH"
      else return 1; fi
    }
    nft() {
      case "$1" in
        list) echo 'table inet fw4' ;;
        delete) [ "$FAIL" != delete ] ;;
        -c) cat >/dev/null ;;
        *)
          echo nft >> events
          [ "$1" = -f ] && [ "$2" = "$STDIN" ] || return 1
          cat > nft-input && [ "$FAIL" != nft ] ;;
      esac
    }
    mv() { [ "$FAIL" != rename ] && command mv "$@"; }
    ${fw4}`;
  const marker = join(dir, 'r3g-schedule.state');
  const nftInput = join(dir, 'nft-input');
  const pathLog = join(dir, 'rules-path');
  const next = `${instant} 123 +0000\n`;
  const batch = 'table inet fw4\nflush table inet fw4\ntable inet fw4 {\n\tchain forward { }\n}\n';
  const tempNames = new Set();
  const full = 'lock mktemp start nft includes';
  const unrelated = join(dir, 'fw4.ruleset.keep');
  writeFileSync(unrelated, 'keep\n');
  for (const [action, fail, timed, expected, events] of [
    ['start', 'render-clock', true, old, 'lock mktemp start'], ['reload', 'render', true, old, 'lock mktemp start'],
    ['reload', 'write', true, old, 'lock mktemp start'],
    ['start', '', true, next, full], ['reload', '', true, next, full], ['reload', '', false, null, full],
    ['reload', 'lock', true, old, 'lock'], ['reload', 'mktemp', true, old, 'lock mktemp'],
    ['reload', 'nft', true, old, 'lock mktemp start nft'], ['reload', 'nft', false, old, 'lock mktemp start nft'],
    ['reload', 'includes', true, old, full], ['reload', 'rename', true, old, full],
    ['stop', '', false, null, 'lock'], ['stop', 'delete', false, old, 'lock'],
    ['check', '', true, old, 'print'], ['print', '', true, old, 'print']
  ]) {
    writeFileSync(marker, old);
    writeFileSync(marker + '.new', 'stale\n');
    for (const path of [nftInput, pathLog, join(dir, 'fw4.state'), join(dir, 'events')])
      rmSync(path, { force: true });
    if (action !== 'start') writeFileSync(join(dir, 'fw4.state'), '{}');
    const result = spawnSync(shell, ['-s', '--', action], { cwd: dir, input: script, encoding: 'utf8',
      env: { ...process.env, FAIL: fail, TIMED: timed ? '1' : '0', LINE: next, BATCH: batch,
        PATH: `${dirname(shell)}${process.platform === 'win32' ? ';' : ':'}${process.env.PATH}` } });
    const label = `${action} ${fail}: ${result.error ?? result.stderr}`;
    assert.equal(result.status, fail ? 1 : 0, label);
    assert.equal(existsSync(marker) ? readFileSync(marker, 'utf8') : null, expected, label);
    assert.equal(existsSync(nftInput) ? readFileSync(nftInput, 'utf8') : null,
      events.split(' ').includes('nft') ? batch : null, label);
    assert.deepEqual(readFileSync(join(dir, 'events'), 'utf8').trim().split(/\s+/), events.split(' '), label);
    if (['start', 'reload'].includes(action) && fail !== 'lock')
      assert.equal(existsSync(marker + '.new'), false, label);
    if (existsSync(pathLog)) {
      const path = readFileSync(pathLog, 'utf8').trim();
      assert.match(path, /^\.\/fw4\.ruleset\.[A-Za-z0-9]{6}$/, label);
      assert.equal(existsSync(join(dir, path)), false, label);
      assert.equal(tempNames.has(path), false, label);
      tempNames.add(path);
    }
    assert.deepEqual(readdirSync(dir).filter(name => name.startsWith('fw4.ruleset.')), ['fw4.ruleset.keep'], label);
  }
});
