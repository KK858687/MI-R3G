// SPDX-License-Identifier: GPL-2.0-only
// node tests/schedule_renderer.mjs /path/to/ucode.cjs [/path/to/900+901-patched/root]
// The interpreter sees only its in-memory filesystem. Use real localtime and
// timelocal; fix the render instant so the tests do not depend on today's date.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

assert.ok([3, 4].includes(process.argv.length), 'Supply a local ucode WASM loader and optional patched firewall4 root');
const { default: load } = await import(pathToFileURL(resolve(process.argv[2])).href);
const w = await load({ printErr: () => {} });
const template = '/usr/share/firewall4/templates/r3g-schedule.uc';
const saved = '/etc/r3g-ui/time-groups.json';
const candidate = '/tmp/r3g-ui/time-groups.candidate';
function write(path, content) {
  const i = path.lastIndexOf('/');
  w.FS_createPath('/', path.slice(1, i), true, true);
  w.FS_createDataFile(path.slice(0, i), path.slice(i + 1), Buffer.from(content), true, true);
}
write(template, readFileSync(new URL(`../package/r3g-ui/files${template}`, import.meta.url)));
const unix = iso => Date.parse(iso) / 1000;
const weekly = (days, start, end) => ({ mode: 'weekly', days, start, end });
const period = (start, end) => ({ mode: 'period', start, end });
const group = name => ({ mode: 'group', name });
const condition = (a, b) => `meta time >= ${unix(a)} meta time < ${unix(b)}`;
const all = ['0', '1', '2', '3', '4', '5', '6'];

function render(tz, now, schedules, doc, { staged, useCandidate = false, replaceCandidate = false,
  mode = 0o600, expectedError } = {}) {
  process.env.TZ = tz;
  if (doc !== undefined) write(saved, typeof doc === 'string' ? doc : JSON.stringify(doc));
  if (staged !== undefined)
    write(candidate, typeof staged === 'string' || Buffer.isBuffer(staged) ? staged : JSON.stringify(staged));
  write('/fixtures/schedule.uc', `{%-
    let fw4 = {};
    ${staged !== undefined ? `require('fs').chmod('${candidate}', ${mode});` : ''}
    include('${template}', { fw4${now ? `, time: () => ${unix(now)}` : ''} });
    ${replaceCandidate ? `require('fs').writefile('${candidate}', 'broken');` : ''}
    let rules = json(${JSON.stringify(JSON.stringify(schedules))});
    print(map(rules, r => fw4.r3g_schedule(r)));
  -%}`);
  w._ucode_reset();
  w.flushTty(true);
  const source = `let original_getenv = getenv;
    global.getenv = k => k == 'R3G_TIME_GROUP_CANDIDATE' ? ${useCandidate ? `'1'` : `null`} : original_getenv(k);
    try { print({ output: render('/fixtures/schedule.uc'), error: '' }); }
    catch (e) { print({ error: e.message }); }`;
  const ptr = w._malloc(source.length + 1);
  try {
    w.stringToUTF8(source, ptr, source.length + 1);
    w._ucode_run(ptr);
    w.flushTty(false);
    assert.equal(w.UTF8ToString(w._ucode_get_error()), '');
    const { error, output } = JSON.parse(w.UTF8ToString(w._ucode_get_output()));
    if (expectedError) {
      assert.match(error, expectedError);
      return;
    }
    assert.equal(error, '');
    return JSON.parse(output);
  } finally {
    w._free(ptr);
    w.FS_unlink('/fixtures/schedule.uc');
    if (doc !== undefined) w.FS_unlink(saved);
    if (staged !== undefined) w.FS_unlink(candidate);
  }
}

test('fw4-only include works with the interpreter clock', () => {
  const [result] = render('UTC', null, [weekly(all, '00:01', '00:02')]);
  assert.ok(result.length >= 8);
  assert.match(result[0], /^meta time >= \d+ meta time < \d+$/);
});

test('group, Sunday overnight and unconditional cases', () => {
  const item = { name: '0', days: ['0'], start: '22:00', end: '06:00' };
  const [named, direct, missing, empty, full] = render('Asia/Shanghai', '2026-12-27T18:00Z', [
    group('0'), weekly(item.days, item.start, item.end), group('missing'), group(''),
    weekly(all, '00:00', '24:00'),
  ], { groups: [item] });
  assert.deepEqual(named, [condition('2026-12-27T14:00Z', '2026-12-27T22:00Z'),
    condition('2027-01-03T14:00Z', '2027-01-03T22:00Z')]);
  assert.deepEqual(direct, named);
  assert.deepEqual(missing, []);
  assert.deepEqual(empty, ['']);
  assert.deepEqual(full, ['']);
});

test('invalid or absent groups and malformed rules cannot become unconditional', () => {
  const g = { name: 'x', days: ['0'], start: '22:00', end: '06:00' };
  for (const doc of [undefined, '{', ' '.repeat(4097) + JSON.stringify({ groups: [g] }),
    { groups: [g, g] }, { groups: [g, { ...g, name: ' bad' }] }])
    assert.deepEqual(render('UTC', '2026-01-01T00:00Z', [group('x'), group('')], doc), [[], ['']]);
  const invalid = [null, group(0), { mode: 'other' }, { ...group(''), extra: true },
    ...[[], [1], ['7'], ['1', '1']].map(days => weekly(days, '08:00', '10:00')),
    weekly(all, '09:00', '09:00'), weekly(all, '24:00', '01:00'), weekly(all, '03:00', '24:01'),
    weekly(all, '00:00', '00:60'), weekly(all, '00:00', '00:09; accept')];
  assert.deepEqual(render('UTC', '2026-01-01T00:00Z', invalid), invalid.map(() => []));
});

test('candidate mode reads one snapshot before rule lookups and overrides saved groups', () => {
  const item = { name: '周四/"\\😀', days: ['4'], start: '08:00', end: '09:00' };
  const doc = { groups: [item, { ...item, name: 'saved-only' }] };
  const staged = JSON.stringify({ groups: [{ ...item, start: '10:00', end: '11:00' }] })
    .replaceAll('/', '\\/').replace('😀', '\\ud83d\\ude00');
  const schedules = [group(item.name), group('saved-only'), group(item.name), group('')];
  const now = '2026-01-01T00:00Z';
  const active = render('UTC', now, schedules, doc, { staged, useCandidate: true, replaceCandidate: true });
  const savedWindow = condition('2026-01-01T08:00Z', '2026-01-01T09:00Z');
  assert.equal(active[0][0], condition('2026-01-01T10:00Z', '2026-01-01T11:00Z'));
  assert.deepEqual(active.slice(1), [[], active[0], ['']]);
  for (const unused of [staged, 'broken'])
    assert.equal(render('UTC', now, schedules, doc, { staged: unused })[0][0], savedWindow);
  assert.deepEqual(render('UTC', now, [group(item.name), group('')], doc,
    { staged: { groups: [] }, useCandidate: true }), [[], ['']]);
});

test('missing, unreadable and invalid candidates fail at include time without any group lookup', () => {
  const item = { name: 'x', days: ['4'], start: '08:00', end: '09:00' };
  const doc = { groups: [item] };
  const json = JSON.stringify(doc);
  const cases = [
    ['missing file', undefined], ['empty file', ''], ['wrong file mode', json, 0o644],
    ['oversized file', json.padEnd(4097)], ['incomplete JSON', '{'], ['trailing data', `${json}x`],
    ['comment', '{/* comment */"groups":[]}'], ['trailing comma', '{"groups":[],}'],
    ['duplicate key', '{"groups":[],"gr\\u006fups":[]}'],
    ['unpaired surrogate', json.replace('"x"', '"\\ud800"')],
    ['invalid UTF-8', Buffer.concat([Buffer.from(json.slice(0, json.indexOf('"x"') + 1)),
      Buffer.from([0xc0, 0xaf]), Buffer.from(json.slice(json.indexOf('"x"') + 2))])],
    ['wrong schema', { groups: [], extra: [] }], ['duplicate group', { groups: [item, item] }],
    ['bad weekday', { groups: [{ ...item, days: ['4', '4'] }] }],
    ['bad time', { groups: [{ ...item, end: item.start }] }],
  ];
  for (const [label, staged, mode] of cases) {
    assert.doesNotThrow(() => render('UTC', '2026-01-01T00:00Z', [], doc, {
      staged, mode, useCandidate: true, expectedError: /r3g-schedule: time group candidate validation failed:/,
    }), label);
  }
});

test('the patched ruleset uses the candidate window for every firewall policy', {
  skip: !process.argv[3] && 'Supply the patched firewall4 root',
}, () => {
  const root = resolve(process.argv[3]), templates = '/usr/share/firewall4/templates/';
  for (const name of readdirSync(join(root, templates)))
    if (name.endsWith('.uc') && !name.startsWith('r3g-'))
      write(templates + name, readFileSync(join(root, templates, name)));
  for (const name of ['r3g-nat.uc', 'r3g-mac-access.uc', 'r3g-connection-limit.uc'])
    write(templates + name, readFileSync(new URL(`../package/r3g-ui/files${templates}${name}`, import.meta.url)));
  write('/usr/share/ucode/fw4.uc', readFileSync(join(root, 'usr/share/ucode/fw4.uc')));
  const groupName = 'office', mac = '02:AA:BB:CC:DD:EE', schedule = group(groupName);
  const groups = (start, end) => JSON.stringify({ groups: [{ name: groupName, days: ['1'], start, end }] });
  write(saved, groups('08:00', '09:00'));
  const policies = {
    'nat-policies': { groups: [], rules: [{ name: 'dnat', enabled: true, action: 'dnat', ingress: 'wan', egress: '',
      source: [], source_group: '', source_invert: false, destination: ['203.0.113.9/32'], destination_group: '',
      destination_invert: false, translation: '192.168.1.100', time_group: groupName }] },
    'mac-access': { rules: [{ name: 'mac', terminal: 'pc', mac, enabled: true, schedule }] },
    'connection-limits': { rules: [{ name: 'limit', enabled: true, source_type: 'ipv4', addresses: ['192.168.1.7'],
      group: '', tcp_limit: 12, udp_limit: 0, schedule }] },
  };
  for (const [name, doc] of Object.entries(policies)) write(`/etc/r3g-ui/${name}.json`, JSON.stringify(doc));
  write('/fixtures/full-ruleset.uc', `{%
    global.modules.uci = {};
    global.modules.ubus = { connect: () => ({ call: object => object == 'network.interface' ? { interface: [
      { interface:'lan', up:true, device:'br-lan', 'ipv4-address': [{ address:'192.168.1.1', mask:24 }] },
      { interface:'wan', up:true, device:'eth0.2', l3_device:'pppoe-wan',
        'ipv4-address': [{ address:'203.0.113.9', mask:32 }] },
    ] } : null, disconnect: () => null }) };
    global.system = () => die('unexpected system command');
    unshift(REQUIRE_SEARCH_PATH, '/usr/share/ucode/*.uc');
    let fw4 = require('fw4');
    fw4.state = fw4.read_ubus();
    fw4.cursor = { get_all: () => null };
    fw4.kernel = 0x060c0000;
    fw4.parse_defaults({ forward:'REJECT', input:'REJECT', output:'ACCEPT' });
    fw4.parse_zone({ name:'lan', network:['lan'], input:'ACCEPT', output:'ACCEPT', forward:'ACCEPT' });
    fw4.parse_zone({ name:'wan', network:['wan'], input:'REJECT', output:'ACCEPT', forward:'REJECT', masq:'1' });
    fw4.parse_rule({ name:'timed-dhcp', src:'lan', family:'ipv4', proto:'udp', dest_port:'67', target:'REJECT',
      src_mac:['02:00:00:00:00:31'], r3g_managed:'1', r3g_kind:'dhcp4-blacklist', r3g_zone:'lan',
      r3g_time_group:'${groupName}' });
    fw4.check_flowtable = () => false;
    fw4.resolve_offload_devices = () => [];
    include('${templates}ruleset.uc', { fw4 });
  %}`);

  function renderRuleset(useCandidate) {
    w._ucode_reset();
    w.flushTty(true);
    const source = `let fs = require('fs');
      global.getenv = name => name == 'ACTION' ? 'print' :
        name == 'R3G_TIME_GROUP_CANDIDATE' && ${useCandidate} ? '1' : null;
      fs.chmod('/etc/r3g-ui/mac-access.json', 384);
      if (fs.lstat('${candidate}')) fs.chmod('${candidate}', 384);
      try { print({ output: render('/fixtures/full-ruleset.uc'), error: '' }); }
      catch (e) { print({ error: e.message }); }`;
    const size = Buffer.byteLength(source) + 1, ptr = w._malloc(size);
    const originalNow = Date.now;
    try {
      process.env.TZ = 'UTC';
      // Emscripten reads the host clock in nested templates.
      Date.now = () => Date.parse('2024-01-01T00:00:00Z');
      w.stringToUTF8(source, ptr, size);
      w._ucode_run(ptr);
      w.flushTty(false);
      assert.equal(w.UTF8ToString(w._ucode_get_error()), '');
      return JSON.parse(w.UTF8ToString(w._ucode_get_output()));
    } finally {
      Date.now = originalNow;
      w._free(ptr);
    }
  }

  const consumers = [
    ['NAT', /dnat ip to 192\.168\.1\.100/],
    ['DHCP', /!fw4: timed-dhcp/],
    ['MAC access', /ether saddr 02:AA:BB:CC:DD:EE .*counter drop/],
    ['connection limits', /ip saddr 192\.168\.1\.7 .*jump r3g_cl_check_0/],
  ];
  write(candidate, groups('10:00', '11:00'));
  for (const [use, start, end] of [[false, '08:00', '09:00'], [true, '10:00', '11:00']]) {
    const { output, error } = renderRuleset(use);
    assert.equal(error, '');
    const windows = ['01', '08'].map(day => condition(`2024-01-${day}T${start}Z`, `2024-01-${day}T${end}Z`));
    for (const [name, marker] of consumers) {
      const lines = output.split('\n').filter(line => marker.test(line));
      assert.deepEqual(new Set(lines.map(line => line.match(/meta time >= \d+ meta time < \d+/)?.[0])),
        new Set(windows), `${name}: ${lines.join('\n')}`);
    }
  }
  w.FS_unlink(candidate);
  assert.match(renderRuleset(true).error, /r3g-schedule: time group candidate validation failed:/);
  write(candidate, '{"groups":[],}');
  assert.match(renderRuleset(true).error, /r3g-schedule: time group candidate validation failed:/);
  w.FS_unlink(candidate);
  w.FS_unlink(saved);
});

test('absolute endpoints: leap dates, base 10, 32-bit maximum, no weekly clipping', () => {
  const valid = [period('1970-01-01T00:00', '1970-01-01T00:01'),
    period('2028-02-29T08:09', '2106-02-07T06:28')];
  const invalid = [period('2026-02-29T00:00', '2026-03-02T00:00'),
    period('2026-05-01T00:00', '2026-04-01T00:00'), period('2026-04-01T00:00', '2026-04-01T00:00'),
    period('2026-09-01T00:00', '2106-02-07T06:29'), period('2026-03-01T24:00', '2026-03-03T12:00')];
  assert.deepEqual(render('UTC', '2026-04-01T00:00Z', [...valid, ...invalid]), [
    ['meta time >= 0 meta time < 60'], [condition('2028-02-29T08:09Z', '2106-02-07T06:28Z')],
    ...invalid.map(() => [])]);
});

test('absolute periods reject DST gaps and folds; crossing the transition is valid', () => {
  assert.deepEqual(render('America/New_York', '2026-04-01T00:00Z', [
    period('2026-03-08T02:15', '2026-03-08T03:30'), period('2026-11-01T00:00', '2026-11-01T01:45'),
    period('2026-11-01T00:15', '2026-11-01T02:15'),
  ]), [[], [], [condition('2026-11-01T04:15Z', '2026-11-01T07:15Z')]]);
});

// Compare every minute to an independent local clock over the entire horizon,
// including the last second of each minute and partial first and last days.
for (const [zone, now] of [['America/New_York', '2026-03-06T19:45Z'],
  ['America/New_York', '2026-10-31T00:30Z'], ['Australia/Lord_Howe', '2026-04-04T00:00Z'],
  ['Australia/Lord_Howe', '2026-10-02T23:00Z'], ['Asia/Kathmandu', '2026-12-27T06:00Z']]) {
  test(`weekly wall minutes in ${zone} from ${now}`, () => {
    const rules = [weekly(['0'], '01:35', '01:45'), weekly(['0'], '02:05', '02:15'),
      weekly(['0'], '02:15', '03:30'), weekly(['6'], '22:00', '02:15'),
      weekly(['6', '0'], '00:00', '24:00'), weekly(all, '08:09', '00:00')];
    const outputs = render(zone, now, rules);
    const minutes = s => Number(s.slice(0, 2)) * 60 + Number(s.slice(3));
    for (const [i, rule] of rules.entries()) {
      let last = -1;
      const ranges = outputs[i].map(s => {
        const [, a, b] = /^meta time >= (\d+) meta time < (\d+)$/.exec(s).map(Number);
        assert.ok(a > last && a < b && b <= unix(now) + 8 * 86400);
        last = b;
        return [a, b];
      });
      const start = minutes(rule.start), end = minutes(rule.end);
      for (let t = unix(now); t < unix(now) + 8 * 86400; t += 60) {
        const d = new Date(t * 1000), m = d.getHours() * 60 + d.getMinutes();
        const today = rule.days.includes(String(d.getDay()));
        const yesterday = rule.days.includes(String((d.getDay() + 6) % 7));
        const active = start < end ? today && start <= m && m < end :
          (today && start <= m) || (yesterday && m < end);
        for (const at of [t, t + 59])
          assert.equal(ranges.some(([a, b]) => a <= at && at < b), active, `${i}: ${at}`);
      }
    }
  });
}
