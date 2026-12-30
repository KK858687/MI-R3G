// SPDX-License-Identifier: GPL-2.0-only
// NTP/WOL source contracts only.  These tests never execute the production CGI,
// UCI, init scripts, sockets, shell commands, or target hardware.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const read = relative => fs.readFileSync(path.join(ROOT, relative), 'utf8');
const readOptional = relative => {
  const filename = path.join(ROOT, relative);
  return fs.existsSync(filename) ? fs.readFileSync(filename, 'utf8') : '';
};

const main = read('package/r3g-ui/src/main.c');
const config = read('package/r3g-ui/src/config.c');
const wol = readOptional('package/r3g-ui/src/wol.c');
const validate = read('package/r3g-ui/src/validate.c');
const app = read('package/r3g-ui/files/www/assets/app.js');
const html = read('package/r3g-ui/files/www/index.html');

/*
 * Remove comments and quoted literals while retaining line lengths.  This is
 * used for source ordering and sink counts, so comments and example strings
 * cannot masquerade as executable code.
 */
function cCodeOnly(source) {
  return source.replace(
    /\/\*[\s\S]*?\*\/|\/\/[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g,
    value => value.replace(/[^\n]/g, ' ')
  );
}

function cFunctions(source) {
  const masked = cCodeOnly(source);
  const result = [];
  const declaration = /\b(?:static\s+)?(?:bool|int|void|size_t|uint\d+_t|json_object(?:\s*\*)?|const\s+char(?:\s*\*)?|struct\s+\w+(?:\s*\*)?)\s*([A-Za-z_]\w*)\s*\([^;{}]*\)\s*\{/g;
  for (const match of masked.matchAll(declaration)) {
    const opening = masked.indexOf('{', match.index);
    let depth = 0;
    for (let index = opening; index < masked.length; index++) {
      if (masked[index] === '{') depth++;
      else if (masked[index] === '}' && --depth === 0) {
        result.push({
          name: match[1],
          text: source.slice(match.index, index + 1),
          start: match.index,
          end: index + 1
        });
        break;
      }
    }
  }
  return result;
}

function cFunction(source, name) {
  const found = cFunctions(source).find(item => item.name === name);
  assert(found, `Missing C function ${name}.`);
  return found.text;
}

function attribute(tag, name) {
  const match = new RegExp(`\\b${name}\\s*=\\s*["']([^"']*)["']`, 'i').exec(tag);
  return match?.[1] ?? '';
}

function tags(source, name) {
  return [...source.matchAll(new RegExp(`<${name}\\b[^>]*>`, 'gi'))].map(match => match[0]);
}

test('main routes ntp and wol through authentication and the common CSRF gate', () => {
  const code = cCodeOnly(main);
  const actionRouter = cFunction(main, 'config_action');
  const authGate = code.indexOf('auth_request_allowed');
  const authLoad = code.indexOf('auth_load');
  const csrfGate = code.indexOf('secure_equal(session.csrf');
  const ntpConfigDispatch = main.indexOf('else if (config_action(action))');
  const wolGetDispatch = main.indexOf('else if (!post && !strcmp(action, "wol"))');
  const wolPostDispatch = main.indexOf('else if (post && !strcmp(action, "wol"))');

  assert.match(actionRouter, /!strcmp\(s,\s*"ntp"\)/,
    'NTP must be an explicit configuration action.');
  assert(ntpConfigDispatch >= 0, 'Missing the configuration action dispatch.');
  assert(wolGetDispatch >= 0 && wolPostDispatch >= 0, 'Missing the WOL GET/POST action dispatch.');
  assert.match(main,
    /const\s+char\s*\*\s*wol\[\]\s*=\s*\{\s*"mac"\s*,\s*NULL\s*\}[\s\S]*?else if\s*\(!strcmp\(action,\s*"wol"\)\)\s*allowed\s*=\s*wol/,
    'WOL POST body validation must allow only the mac field.');

  assert.match(main, /if\s*\(!authenticated\)\s*\{[\s\S]*?401[\s\S]*?AUTH_REQUIRED/,
    'The common authenticated-session rejection must remain in place.');
  assert.match(main, /if\s*\(post\s*&&\s*!secure_equal\(\s*session\.csrf,\s*env\("HTTP_X_CSRF_TOKEN"\)\s*\)\)\s*\{[\s\S]*?403[\s\S]*?CSRF/,
    'POST requests must use the existing CSRF token gate.');
  assert(authGate >= 0 && authGate < ntpConfigDispatch &&
    authGate < wolGetDispatch && authGate < wolPostDispatch,
    'Both routes must be behind the request-origin gate.');
  assert(authLoad >= 0 && authLoad < ntpConfigDispatch &&
    authLoad < wolGetDispatch && authLoad < wolPostDispatch,
    'Both routes must be behind authenticated session loading.');
  assert(csrfGate >= 0 && csrfGate < ntpConfigDispatch && csrfGate < wolPostDispatch,
    'NTP and WOL POST routes must be after the common CSRF check.');
});

test('config.c exposes NTP as a real UCI configuration action', () => {
  const getDispatch = cFunction(config, 'config_get');
  const setDispatch = cFunction(config, 'config_set');
  assert.match(getDispatch, /!strcmp\(action,\s*"ntp"\)/);
  assert.match(setDispatch, /!strcmp\(action,\s*"ntp"\)/);
  assert.match(getDispatch, /(?:get_ntp|ntp_[A-Za-z0-9_]+)\s*\(/,
    'NTP GET must call an implemented NTP handler.');
  assert.match(setDispatch, /(?:prepare_ntp|ntp_[A-Za-z0-9_]+)\s*\(/,
    'NTP POST must call an implemented NTP preparer.');
});

test('NTP uses only the UCI timeserver list and rejects more than four entries', () => {
  const functions = cFunctions(config);
  const ntpFunctions = functions.filter(item =>
    /\b(?:ntp|timeserver)\b/i.test(item.name) ||
    /\b(?:ntp|timeserver|sysntpd)\b/i.test(item.text)
  );
  assert(ntpFunctions.length > 0, 'Missing NTP/timeserver implementation in config.c.');
  const ntpSource = ntpFunctions.map(item => item.text).join('\n');
  const ntpWrites = ntpFunctions
    .filter(item => /(?:timeserver|server)/.test(item.text) && /(?:set_option|delete_option|add_list|replace_list)/.test(item.text))
    .map(item => item.text)
    .join('\n');

  assert.match(ntpSource, /"timeserver"/,
    'NTP must use the existing system UCI timeserver section.');
  assert.match(ntpSource, /"server"/,
    'NTP must use the existing timeserver server list field.');
  assert(ntpSource.includes('uci_lookup_option') || ntpSource.includes('option_array') ||
    ntpSource.includes('option('),
  'NTP GET must read the UCI timeserver option rather than inventing values.');
  assert(ntpWrites, 'NTP POST must write the UCI timeserver list.');

  const maxFourMacro = /^#define\s+MAX_NTP_SERVERS\s+4\s*$/m.exec(config);
  const hasLiteralBound = /(?:json_object_array_length|count|servers|timeserver)[^;\n]{0,120}(?:>\s*4|>=\s*5)/.test(ntpSource);
  assert(maxFourMacro || hasLiteralBound,
    'NTP must enforce a maximum of four timeserver entries.');
  if (maxFourMacro) {
    assert.match(ntpSource, /\bMAX_NTP_SERVERS\b/,
      'The four-entry bound must be used by the NTP handler.');
  }
  assert.doesNotMatch(ntpSource, /(?:timeserver|ntp)[^;\n]*\b(?:8|16|32|64)\b/i,
    'The NTP timeserver list must not silently use a larger bound.');
});

test('NTP reports missing capability as 409 before mutating UCI and does not fabricate sync success', () => {
  const functions = cFunctions(config);
  const prepare = functions.find(item =>
    /(?:timeserver|server)/.test(item.text) && /(?:set_option|delete_option|add_list|replace_list)/.test(item.text)
  );
  assert(prepare, 'Missing the NTP UCI preparation function.');
  const firstWrite = Math.min(...['set_option(', 'delete_option(', 'add_list(', 'replace_list(']
    .map(token => {
      const position = prepare.text.indexOf(token);
      return position < 0 ? Number.POSITIVE_INFINITY : position;
    }));
  const preflight = prepare.text.slice(0, firstWrite);
  assert.match(preflight, /(?:capab|avail|support|sysntpd|access|stat|fopen)/i,
    'NTP writes must be preceded by an explicit capability check.');

  const ntpSource = functions
    .filter(item => /\b(?:ntp|timeserver|sysntpd)\b/i.test(item.name) ||
      /\b(?:ntp|timeserver|sysntpd)\b/i.test(item.text))
    .map(item => item.text)
    .join('\n');
  assert.match(ntpSource, /fail\(\s*e\s*,\s*409\s*,/,
    'Unavailable NTP capability must be reported with HTTP 409.');
  assert.doesNotMatch(ntpSource,
    /(?:add_string|json_object_object_add)\([^;]*"(?:status|sync|sync_status|last_sync)"[\s\S]{0,120}"(?:synchronized|synced|success|ok)"/i,
    'NTP must not fabricate a successful synchronization result.');
  const sync = functions.find(item => item.name === 'ntp_sync');
  if (sync) {
    const success = sync.text.search(/add_bool\([^;]*"synced"\s*,\s*true/i);
    assert(success >= 0, 'Immediate NTP sync must expose a result only through the explicit sync handler.');
    const command = sync.text.indexOf('run_command(');
    assert(command >= 0 && command < success,
      'NTP synced:true must follow the one-shot ntpd command, not UCI configuration alone.');
    assert.match(sync.text.slice(command, success), /!=\s*0[\s\S]*fail\(\s*e\s*,/,
      'A failed one-shot NTP command must return an error before synced:true.');
  }
});

test('NTP system-page UI uses one preset select and a selectable custom-address control', () => {
  const system = html.match(/<section\b[^>]*\bid=["']view-system["'][\s\S]*?<\/section>/i)?.[0] || '';
  assert(system, 'Missing the system settings page.');
  assert.match(system, /id=["'](?:system-ntp-panel|ntp-panel)["']/,
    'NTP controls must remain on the system settings page with a stable panel ID.');
  const presetMatches = [...system.matchAll(
    /<select\b(?=[^>]*(?:\bdata-ntp-preset\b|\bid=["']ntp-(?:preset|server-preset)["']))[^>]*>[\s\S]*?<\/select>/gi
  )];
  assert.equal(presetMatches.length, 1,
    'NTP must expose one preset select, not separate built-in/server-group selectors.');
  const preset = presetMatches[0][0];
  const options = [...preset.matchAll(/<option\b[^>]*\bvalue=["']([^"']+)["'][^>]*>([\s\S]*?)<\/option>/gi)]
    .map(match => ({ value: match[1], label: match[2].replace(/<[^>]+>/g, '').trim() }));
  for (const address of ['ntp.aliyun.com', 'ntp.tencent.com', 'ntp.ntsc.ac.cn']) {
    assert(options.some(option => option.value === address || option.label.includes(address)),
      `Preset select must include ${address}.`);
  }
  assert(options.some(option => /custom|manual|自定义/i.test(option.value + ' ' + option.label)),
    'Preset select must include a custom-address choice.');

  const customInput = /<(?:input|textarea)\b[^>]*(?:\bdata-ntp-manual\b|\bid=["'](?:ntp-server|ntp-servers|ntp-custom-server|ntp-manual-server)["'])/i;
  assert.match(system, customInput,
    'Custom NTP address input must have a stable/manual control marker.');
  assert.match(system, /(?:data-ntp-mode-panel=["']manual["']|data-ntp-custom|id=["']ntp-(?:manual|custom)[^"']*["'])/i,
    'Custom NTP address input must belong to a selectable custom panel.');
  assert.match(app, /NTP_PRESETS\s*=\s*\[[\s\S]*?ntp\.aliyun\.com[\s\S]*?ntp\.tencent\.com[\s\S]*?ntp\.ntsc\.ac\.cn/,
    'Frontend NTP preset behavior must use the same three addresses.');
  assert.match(app, /ntpManualControls\(\)[\s\S]*?hidden\s*=\s*state\.ntpPreset\s*!==\s*['"]custom['"]/,
    'Frontend must show custom address controls only for the custom choice.');
});

test('NTP reload uses one fixed sysntpd reload argv', () => {
  const reload = cFunction(config, 'reload_pending');
  assert.match(reload,
    /const\s+char\s*\*const\s+\w+\[\]\s*=\s*\{\s*"\/etc\/init\.d\/sysntpd"\s*,\s*"reload"\s*,\s*NULL\s*\}/,
    'NTP must use the fixed sysntpd init script and reload verb.');
  assert.match(reload,
    /!strcmp\(kind,\s*"ntp"\)[\s\S]{0,240}run_command\(\w+,\s*NULL,\s*0,\s*RELOAD_TIMEOUT\)/,
    'NTP reload must use the bounded fixed-argv command runner.');
});

test('wol.c validates a strict unicast MAC and keeps the destination on LAN broadcast', () => {
  assert(wol, 'Missing package/r3g-ui/src/wol.c.');
  assert.match(wol, /"mac"/, 'WOL must take its target MAC from the request contract.');
  const strictMac = /\bv_mac\s*\(/.test(wol) ||
    (/strlen\([^)]*\)\s*!=\s*17/.test(wol) &&
      /isxdigit/.test(wol) &&
      /['"]:['"]/.test(wol));
  assert(strictMac, 'WOL must use an exact colon-delimited MAC validator.');

  // The existing validator is intentionally strict: it rejects multicast,
  // broadcast and all-zero addresses in addition to malformed text.
  assert.match(validate, /strlen\(s\)\s*!=\s*17/);
  assert.match(validate, /i\s*%\s*3\s*==\s*2\s*\?\s*s\[i\]\s*!=\s*':'/);
  assert.match(validate, /return\s*!\(first\s*&\s*1\)\s*&&\s*strcmp\(s,\s*"00:00:00:00:00:00"\)/);

  const executable = cCodeOnly(wol);
  assert(/(?:INADDR_BROADCAST|255\.255\.255\.255|ifa_broadaddr|SIOCGIFBRDADDR|network\.broadcast)/.test(wol),
    'WOL must select a LAN broadcast destination, not an arbitrary WAN host.');
  assert(/SO_BROADCAST|INADDR_BROADCAST|255\.255\.255\.255/.test(wol),
    'WOL broadcast behavior must be explicit in the socket contract.');
  assert.doesNotMatch(executable,
    /wol_ip_in_lan\s*\([^,]+,\s*\(\s*const\s+struct\s+wol_network\s*\*\s*\)\s*\(\s*uintptr_t\s*\)\s*0\s*\)/,
    'WOL LAN checks must never dereference a fabricated/null network context.');
  assert.doesNotMatch(executable, /jstr\([^)]*,\s*"(?:ip|host|destination|address)"/i,
    'WOL must not turn a caller-supplied arbitrary address into a WAN send target.');
});

test('wol GET derives a bounded DHCP static-host list and presents six explicit numbered table columns', () => {
  assert(wol, 'Missing package/r3g-ui/src/wol.c.');
  const executable = cCodeOnly(wol);
  const get = cFunction(wol, 'wol_get');
  assert.match(get, /wol_(?:static_hosts|devices_load|host)/,
    'WOL GET must load the bounded DHCP static-host inventory.');
  assert.match(wol, /(?:uci_import|\/etc\/config\/dhcp)/,
    'WOL static targets must derive from the persisted DHCP UCI configuration.');
  assert.match(wol, /"host"/,
    'WOL must inspect DHCP host sections, not infer targets from arbitrary runtime rows.');
  assert.match(wol, /WOL_MAX_DEVICES/);
  assert.match(executable, /(?:count|sections)\s*(?:>=|>)\s*(?:WOL_MAX_DEVICES|WOL_MAX_CONFIG_SECTIONS)/,
    'The static-host inventory must have an explicit bounded count.');
  assert.match(wol, /add_string\([^;]*"name"/);
  assert.match(wol, /add_string\([^;]*"ip"/);
  assert.match(wol, /add_string\([^;]*"mac"/);
  assert.match(wol, /add_string\([^;]*"interface"/,
    'Every WOL static target must expose its LAN interface.');

  // Ordinary dnsmasq leases are not static DHCP assignments and must never
  // become wake targets merely because they happen to be online.
  assert.doesNotMatch(executable, /\/tmp\/dhcp\.leases|wol_lease_devices|dhcp_lease/,
    'WOL GET must not include ordinary lease-only entries.');
  assert.match(html, /id=["']wol-devices-table["'][^>]*data-wol-source=["']dhcp-static["']/);
  assert.match(html, /id=["']wol-devices-body["'][^>]*data-wol-static-targets/);
  const table = html.match(/<table\b[^>]*\bid=["']wol-devices-table["'][\s\S]*?<\/table>/i)?.[0] || '';
  assert.deepEqual([...table.matchAll(/<th\b[^>]*>([^<]*)<\/th>/g)].map(match => match[1]),
    ['序号', '设备名称', 'MAC 地址', '接口', '在线状态', '操作'],
    'WOL adds a sequence before the existing name/MAC/interface/online/action columns, not an IP column.');
  assert.match(table, /<tbody\b[^>]*\bid=["']wol-devices-body["'][^>]*\bdata-empty-colspan=["']6["']/);
  assert.match(table, /<td\b[^>]*\bcolspan=["']6["']/,
    'The WOL empty state must span all six columns.');
  assert.doesNotMatch(table, /<(?:input|select|textarea)\b/i,
    'The observed device name is read-only; WOL does not edit DHCP names.');
  const rowTemplate = html.match(/<template\b[^>]*\bid=["']wol-static-device-row-template["'][\s\S]*?<\/template>/i)?.[0] || '';
  assert.equal((rowTemplate.match(/<td\b/g) || []).length, 6,
    'The stable WOL row template must contain sequence plus five data/action cells.');
  assert.match(rowTemplate, /<tr\b[^>]*>\s*<td\b[^>]*\bdata-wol-field=["']sequence["']/,
    'The template sequence must be its first cell.');
  assert.doesNotMatch(rowTemplate, /data-wol-field=["']ip["']/,
    'The WOL table no longer presents an IP-address cell.');
  assert.match(rowTemplate, /<td\b[^>]*\bdata-wol-field=["']online(?:-status)?["']/,
    'The stable row template must expose the online-status cell.');
  assert.match(rowTemplate,
    /<button\b[^>]*\bclass=["'][^"']*\bwol-row-wake\b[^"']*["'][^>]*\bdata-wol-action=["']wake["'][^>]*>\s*立即唤醒\s*<\/button>/,
    'Each static target row must have a stable immediate-wake button.');
});

test('WOL online is a tri-state observation from ARP/conntrack evidence, never DHCP-host existence', () => {
  assert(wol, 'Missing package/r3g-ui/src/wol.c.');
  const json = cFunction(wol, 'wol_devices_json');
  const staticHosts = cFunction(wol, 'wol_static_hosts');
  const onlineScan = cFunction(wol, 'wol_online_scan');
  const executable = cCodeOnly(wol);

  assert.match(json, /"online"/,
    'WOL static-device JSON must expose the online field.');
  assert.match(wol, /add_bool\([^;]*"online"[^;]*\)/,
    'Known online/offline observations must serialize as JSON booleans.');
  assert.match(wol, /json_object_object_add\([^;]*"online"[^;]*json_object_new_null\(\)/,
    'Unavailable online evidence must serialize as JSON null, not false.');
  assert.match(wol, /(?:\/proc\/net\/arp|\/proc\/net\/(?:nf_)?conntrack|\bconntrack\b|\bneighbor\b|\bneigh\b)/i,
    'Online status must use a real ARP/neighbor/conntrack evidence source.');
  assert.match(executable, /(?:online|neighbor|conntrack|arp)[\s\S]{0,500}(?:read_text|fopen|open|ubus_call)/i,
    'The online observation must be derived by reading runtime evidence.');
  assert.doesNotMatch(onlineScan, /online_known\s*=\s*item->online/,
    'A false online result must not be collapsed into unknown.');
  const knownAssignment = onlineScan.match(/online_known[\s\S]{0,220}/i)?.[0] || '';
  assert.match(knownAssignment, /arp_available|conntrack_available/,
    'The online-known flag must depend on availability of real evidence.');
  assert.doesNotMatch(staticHosts, /\bonline\b|add_bool\([^;]*"online"/i,
    'Parsing a DHCP host reservation must not infer that the device is online.');
  assert.doesNotMatch(wol, /(?:static_host|dhcp_static|host->e\.name)[\s\S]{0,240}(?:online|add_bool\([^;]*"online")/i,
    'DHCP host existence must not be the online-status source.');
});

test('WOL frontend renders null online as unknown and row wake calls only the real WOL POST', () => {
  const online = app.match(/function\s+wolOnlineLabel\s*\(row\)[\s\S]*?\n\s*\}/)?.[0] || '';
  assert.match(online, /row\.online\s*===\s*true/);
  assert.match(online, /row\.online\s*===\s*false/);
  assert.match(online, /(?:未知|unknown)/i,
    'Null/unknown online evidence must display as unknown.');
  const render = app.match(/function\s+renderWol\s*\(data\)[\s\S]*?\n\s*\}\n\s*function\s+syncWolControls/)?.[0] || '';
  assert.match(render, /wolOnlineLabel\(row\)/);
  assert.match(render, /cell\(wolOnlineLabel\(row\)\)/);
  assert.match(render, /data-wol-action/);
  assert.match(render, /const mac = wolDeviceMac\(row\);[\s\S]*?\.addEventListener\(['"]click['"],\s*\(\)\s*=>\s*sendWol\(mac\)\)/,
    'Each row button must pass its own device MAC directly to sendWol.');
  assert.doesNotMatch(render, /wolSetSelection\(|state\.wolSelectedMac\s*=(?!=)/,
    'The row action must leave the manual target untouched.');
  const send = app.match(/async function sendWol\(rowMac\)[\s\S]*?\n  \}/)?.[0] || '';
  assert.match(send, /const mac = rowMac === undefined \? wolCurrentMac\(\) : rowMac;/);
  assert.match(send,
    /api\(\s*['"]wol['"]\s*,\s*\{\s*method:\s*['"]POST['"]\s*,\s*body:\s*\{\s*mac\s*\}\s*\}\s*\)/,
    'The real WOL POST must send only the selected MAC.');
  const header = app.match(/function\s+wolHeader\(body\)[\s\S]*?\n  \}/)?.[0] || '';
  assert.match(header,
    /\[['"]序号['"],\s*['"]设备名称['"],\s*['"]MAC 地址['"],\s*['"]接口['"],\s*['"]在线状态['"],\s*['"]操作['"]\]/,
    'Dynamic WOL rendering must preserve the same six numbered column labels.');
  assert.match(header, /RECORD_COLUMN_KEYS\[label\]/,
    'Dynamic WOL headers must retain semantic percentage-column classes.');
  assert.match(render, /syncRecordTable\(body\)/,
    'WOL rendered rows and empty states must pass through the shared sequence/column decorator.');
  assert.match(render,
    /tr\.append\(deviceNameCell\(wolDeviceName\(row\)\),\s*cell\(mac\s*\|\|\s*['"]—['"],\s*['"]mono['"]\),\s*cell\(wolDeviceInterface\(row\),\s*['"]mono['"]\),\s*cell\(wolOnlineLabel\(row\)\),\s*action\)/,
    'The row builder must preserve its five data/action cells before the shared pass inserts sequence.');
  assert.doesNotMatch(render, /wolDeviceIp\(row\)/,
    'Dynamic WOL rows must not render the removed IP-address column.');
  assert.match(render, /element\(['"]button['"],\s*['"]button button-small['"],\s*['"]立即唤醒['"]\)/,
    'Every rendered WOL row must retain the immediate-wake label, including disabled rows.');
});

test('wol.c builds a 102-byte magic packet and performs one bounded sendto without shell/retry', () => {
  assert(wol, 'Missing package/r3g-ui/src/wol.c.');
  const executable = cCodeOnly(wol);
  const sendCalls = executable.match(/\bsendto\s*\(/g) || [];
  assert.equal(sendCalls.length, 1, 'A WOL request must issue exactly one sendto call.');
  assert.doesNotMatch(executable, /\b(?:system|popen|exec[lvpe]*|fork|run_command)\s*\(/,
    'WOL must not invoke a shell or child process.');
  assert.doesNotMatch(executable, /\b(?:retry|retries|retrying|attempt|again)\b/i,
    'WOL must not retry a failed datagram.');

  assert(/\bWOL_PACKET_SIZE\s*=\s*102\b/.test(wol) &&
    /\bpacket\s*\[\s*WOL_PACKET_SIZE\s*\]/.test(wol),
    'The WOL magic packet must be exactly 102 bytes.');
  assert(/memset\([^;]*0xff/.test(executable) || /0xff/.test(wol),
    'The magic packet must begin with six 0xff bytes.');
  assert(/<\s*16\b/.test(executable) && /(?:memcpy|memmove)\s*\(/.test(executable),
    'The MAC must be repeated exactly sixteen times after the six-byte prefix.');
});

test('wol.c returns sent:true only after a successful full-length send', () => {
  assert(wol, 'Missing package/r3g-ui/src/wol.c.');
  const executable = cCodeOnly(wol);
  const send = executable.indexOf('sendto(');
  assert(send >= 0, 'Missing the WOL sendto call.');
  const sentMatch = /add_bool\s*\([^;]*"sent"\s*,\s*true\s*\)|json_object_object_add\s*\([^;]*"sent"[^;]*json_object_new_boolean\s*\(\s*true\s*\)/.exec(wol);
  assert(sentMatch, 'WOL must expose sent:true on its success response.');
  assert(sentMatch.index > send, 'sent:true must not be returned before sendto succeeds.');

  const resultCheck = executable.slice(send, sentMatch.index);
  assert.match(resultCheck,
    /(?:!=|<)\s*(?:\(\s*ssize_t\s*\)\s*)?sizeof\s*\(\s*\w+\s*\)/,
    'WOL must require sendto to write the complete 102-byte packet.');
  assert.match(resultCheck, /fail\(\s*e\s*,\s*5\d\d\s*,|return\s+NULL/,
    'A short or failed send must return an error instead of sent:true.');
});

test('WOL POST success is represented only by sent:true and never by fabricated retry state', () => {
  assert(wol, 'Missing package/r3g-ui/src/wol.c.');
  const executable = cCodeOnly(wol);
  const wake = cFunction(wol, 'wol_wake');
  assert.match(wake, /add_bool\([^;]*"sent"\s*,\s*true\s*\)/);
  assert.doesNotMatch(executable, /add_bool\([^;]*"(?:success|ok|sent)"\s*,\s*true\s*\)[\s\S]*?sendto/,
    'WOL must not report success before the one sendto result.');
  assert.match(app, /result\.sent\s*!==\s*true/,
    'Frontend must treat only an explicit sent:true response as successful.');
  assert.match(app, /不会自动重试|未自动重试/,
    'Frontend must not turn an unknown WOL result into a retry loop.');
  assert.match(wake, /wol_devices_load\(/,
    'WOL POST must reload the bounded static-host inventory before accepting a target.');
  assert.match(wake, /WOL_TARGET_UNKNOWN|not in|不在当前.*静态分配/i,
    'WOL POST must reject MAC addresses outside the enabled LAN static-host list.');
});

test('ARP is an authenticated configuration action with explicit network-neighbor fields', () => {
  const actionRouter = cFunction(main, 'config_action');
  const get = cFunction(config, 'config_get');
  const set = cFunction(config, 'config_set');
  assert.match(actionRouter, /!strcmp\(s,\s*"arp"\)/,
    'ARP must be an explicit configuration action.');
  assert.match(get, /!strcmp\(action,\s*"arp"\)/);
  assert.match(set, /!strcmp\(action,\s*"arp"\)/);
  assert.match(get, /(?:get_arp|arp_[A-Za-z0-9_]+)\s*\(/);
  assert.match(set, /(?:prepare_arp|arp_[A-Za-z0-9_]+)\s*\(/);
  for (const field of ['ipaddr', 'mac', 'interface'])
    assert.match(config, new RegExp(`"${field}"`), `ARP must use the ${field} neighbor field.`);

  const code = cCodeOnly(main);
  const route = main.indexOf('else if (config_action(action))');
  assert(code.indexOf('auth_request_allowed') < route);
  assert(code.indexOf('auth_load') < route);
  assert(code.indexOf('secure_equal(session.csrf') < route);
});

test('ARP validation is bounded to LAN IPv4 unicast MAC entries with exact duplicate semantics', () => {
  const functions = cFunctions(config);
  const arpFunctions = functions.filter(item =>
    /\barp\b|neighbor|neighbour/i.test(item.name) || /\barp\b|neighbor|neighbour/i.test(item.text)
  );
  assert(arpFunctions.length > 0, 'Missing ARP/neighbor implementation in config.c.');
  const arpSource = arpFunctions.map(item => item.text).join('\n');
  assert.match(config, /^#define\s+MAX_ARP_ENTRIES\s+64\s*$/m);
  assert.match(arpSource, /MAX_ARP_ENTRIES/);
  assert.match(arpSource, /v_ipv4\s*\(/);
  assert.match(arpSource, /v_mac\s*\(/,
    'ARP MAC validation must reuse the strict unicast MAC validator.');
  assert.match(arpSource, /lan_address\s*\(|host_ip_valid\s*\(|v_lan_pair\s*\(/,
    'ARP entries must be checked against the configured LAN IPv4 network.');
  assert.match(arpSource, /"unique"/);
  assert.match(arpSource, /"normal"/);

  // The unique mode is one-to-one. Normal mode may reuse a MAC for another
  // address, but an identical MAC/IP/interface tuple is still a duplicate.
  const duplicateSource = arpFunctions
    .filter(item => /duplicate|Duplicate|same|strcmp|strcasecmp/.test(item.text))
    .map(item => item.text).join('\n');
  assert(duplicateSource, 'Missing explicit ARP duplicate-rule validation.');
  assert.match(duplicateSource, /mac/i);
  assert.match(duplicateSource, /ipaddr|ip\b/i);
  assert.match(duplicateSource, /interface/i);
  assert.match(duplicateSource, /unique/);
  assert.match(duplicateSource, /normal/);
  assert.match(duplicateSource, /(?:strcmp|strcasecmp)\s*\([^;]*(?:mac|ipaddr|interface)/i);
});

test('ARP preserves external neighbor sections and does not claim whole-network anti-spoofing', () => {
  const arpSource = cFunctions(config).filter(item =>
    /\barp\b|neighbor|neighbour/i.test(item.name) || /\barp\b|neighbor|neighbour/i.test(item.text)
  ).map(item => item.text).join('\n');
  assert.match(arpSource, /r3g_managed/);
  assert.match(arpSource, /(?:continue|keep|external|unmanaged)/i,
    'Unmanaged/external neighbor entries must remain untouched.');
  assert.match(html, /<div\b[^>]*id="arp-capability-notice"[^>]*role="status"/);
  const render = app.match(/function renderArp\(data\)[\s\S]*?\n  \}/)?.[0] || '';
  assert.match(render, /const unavailable = optionalId\('arp-capability-notice'\)/);
  const availableNotice = render.match(/unavailable\.textContent = state\.arpAvailable\s*\?\s*'([^']+)'/)?.[1];
  assert(availableNotice, 'ARP UI must explain the binding scope when the feature is available.');
  assert.match(availableNotice, /路由器.*IPv4.*MAC.*对应关系/);
  assert.match(availableNotice, /不提供全网 ARP 防护/);
  assert.match(render, /unavailable\.hidden = false/);
  assert.doesNotMatch(arpSource, /\b(?:arptables|ebtables)\b/i,
    'ARP binding must not silently become an unrequested whole-network anti-spoofing firewall.');
});

test('ARP page has stable table/form IDs, exactly unique and normal options, and delete confirmation', () => {
  const view = html.match(/<section\b[^>]*\bid=["']view-arp["'][\s\S]*?<\/section>/i)?.[0] || '';
  assert(view, 'Missing ARP page.');
  for (const id of ['arp-form', 'arp-bindings-table', 'arp-bindings-body', 'arp-entry-ip',
    'arp-entry-mac', 'arp-entry-interface', 'arp-binding-type', 'arp-delete-confirmation', 'arp-save'])
    assert.match(view, new RegExp(`\\bid=["']${id}["']`), `Missing stable ARP ID ${id}.`);
  const type = view.match(/<select\b[^>]*\bid=["']arp-binding-type["'][\s\S]*?<\/select>/i)?.[0] || '';
  const options = [...type.matchAll(/<option\b[^>]*\bvalue=["']([^"']+)["']/gi)].map(match => match[1]);
  assert.deepEqual(options, ['unique', 'normal'],
    'ARP binding type must expose exactly one unique and one normal option.');
  assert.match(view, /data-delete-confirm=["']action-dialog["']/);
  assert.match(view, /arp-delete-confirmation[\s\S]*?(?:确认|确认对话框)/);
});

test('index.html has stable system-page NTP and standalone WOL IDs/forms', () => {
  const allIds = [...html.matchAll(/\bid\s*=\s*["']([^"']+)["']/g)].map(match => match[1]);
  assert.equal(new Set(allIds).size, allIds.length, 'NTP/WOL additions must not duplicate an existing ID.');
  assert.match(html, /\bdata-view=["']wol["']/,
    'Missing standalone WOL navigation entry.');
  const wolView = html.match(/<section\b[^>]*\bid=["']view-wol["'][\s\S]*?<\/section>/i)?.[0] || '';
  assert(wolView, 'Missing stable view-wol ID.');
  assert.match(wolView, /(?:\bid=["']wol-(?:mac|target-mac)["']|\bname=["']mac["'])/i,
    'WOL must expose a stable target-MAC control.');
  assert.match(html, /<form\b[^>]*\bid=["']wol-form["']/,
    'Missing stable wol-form ID.');

  const systemView = html.match(/<section\b[^>]*\bid=["']view-system["'][\s\S]*?<\/section>/i)?.[0] || '';
  assert.match(systemView, /\bid=["']ntp-panel["']/,
    'NTP must remain a stable panel on the system settings page.');
  const ntpForm = tags(systemView, 'form').find(tag => attribute(tag, 'id') === 'ntp-form');
  assert(ntpForm, 'Missing stable system-page ntp-form ID.');
  assert.match(html, /id=["']ntp-sync-now["'][^>]*data-ntp-sync-action=["']ntp\.sync["']/,
    'The NTP sync control must submit the backend ntp.sync action.');
});
