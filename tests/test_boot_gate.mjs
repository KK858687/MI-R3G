// SPDX-License-Identifier: GPL-2.0-only
// Source-derived shell orchestration units, NOT rc.common/procd or boot tests.
// Every executable production command is validated and replaced before sh sees
// the source. Fixtures use shell builtins only; no real /etc file is ever read.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const INIT = fs.readFileSync(path.join(ROOT, 'package/r3g-ui/files/etc/init.d/r3g-ui'), 'utf8');
const WINDOWS = process.platform === 'win32';
const SHELL = WINDOWS
  ? path.join(process.env.LOCALAPPDATA || '', 'Temp/opencode/r3g-tools/git/usr/bin/sh.exe')
  : '/bin/sh';
const SHELL_AVAILABLE = fs.existsSync(SHELL);
const SHELL_TEST = { skip: !SHELL_AVAILABLE && 'Requires the existing local sh; nothing is downloaded.', timeout: 10000 };
const CHILD_TIMEOUT_MS = 4000;
const OBSERVE_BLOCKED_MS = 60;
const OUTPUT_LIMIT = 32768;

function unsafe(message) { throw new Error('Unsafe or unsupported init fixture source: ' + message); }

// This deliberately supports only a small POSIX-shell subset. Unknown syntax is
// a hard failure, not a reason to run raw source or rely on PATH for isolation.
function lex(source) {
  if (typeof source !== 'string' || source.length > 16384 || /[\0\r]/.test(source)) unsafe('invalid source framing');
  const tokens = [];
  let index = 0;
  while (index < source.length) {
    const start = index;
    const char = source[index];
    if (char === ' ' || char === '\t') { index++; continue; }
    if (char === '#') { while (index < source.length && source[index] !== '\n') index++; continue; }
    if (char === '\n' || char === ';' || '{}()!'.includes(char)) {
      tokens.push({ kind: 'operator', value: char, start, end: ++index });
      continue;
    }
    if (source.startsWith('&&', index) || source.startsWith('||', index)) {
      tokens.push({ kind: 'operator', value: source.slice(index, index + 2), start, end: index += 2 });
      continue;
    }
    if ('&|<>'.includes(char)) unsafe('redirection, pipelines, background jobs and here-documents are forbidden');
    let value = '';
    let dynamic = false;
    while (index < source.length && !/[ \t\n;{}()!&|<>]/.test(source[index])) {
      const current = source[index];
      if (current === "'") {
        const closing = source.indexOf("'", index + 1);
        if (closing < 0) unsafe('unclosed single quote');
        value += source.slice(index + 1, closing);
        index = closing + 1;
      } else if (current === '"') {
        const closing = source.indexOf('"', index + 1);
        if (closing < 0) unsafe('unclosed double quote');
        const quoted = source.slice(index + 1, closing);
        if (/[`\\]/.test(quoted) || quoted.includes('$') && !['$@', '$?', '$RECOVERY_RETRY_SECONDS'].includes(quoted)) unsafe('shell expansion');
        dynamic ||= quoted.startsWith('$');
        value += quoted;
        index = closing + 1;
      } else {
        if (current === '$') {
          const expansion = source.slice(index).match(/^\$[A-Za-z_][A-Za-z0-9_]*|^\$\?/);
          if (!expansion || expansion[0] !== '$?') unsafe('unquoted expansion, glob or unsupported character');
          value += expansion[0];
          dynamic = true;
          index += expansion[0].length;
          continue;
        }
        if (!/[A-Za-z0-9_./:=+,\-]/.test(current)) unsafe('unquoted expansion, glob or unsupported character');
        value += current;
        index++;
      }
    }
    if (index === start) unsafe('unrecognized token');
    const raw = source.slice(start, index);
    if (dynamic && !['"$@"', '"$?"', '"$RECOVERY_RETRY_SECONDS"', '$?'].includes(raw)) unsafe('unsupported shell expansion');
    if (/[\u0000-\u001f\u007f]/.test(value)) unsafe('control character inside an argument');
    tokens.push({ kind: 'word', value, dynamic, raw, start, end: index });
  }
  return tokens;
}

function deriveSafeInit(source) {
  // The resolver is an explicit opaque side-effect boundary, NOT shell fixture
  // code: discard its whole standalone subshell definition before lexing. Its
  // filesystem/UCI behavior must never reach a host shell in boot-order tests.
  const resolver = /^fixed53_local_resolver\(\) \(\n[\s\S]*?^\)\n/gm;
  const definitions = [...source.matchAll(resolver)];
  if (definitions.length > 1) unsafe('duplicate resolver boundary');
  source = source.replace(resolver, '');
  const tokens = lex(source);
  const edits = [];
  const functions = new Set();
  const assignments = new Set();
  let cursor = 0;
  const current = () => tokens[cursor];
  const is = value => current()?.value === value && (current().kind === 'operator' || current().raw === value);
  const take = value => { if (!is(value)) unsafe('expected ' + value); return tokens[cursor++]; };
  const separated = () => {
    const previous = cursor;
    while (is('\n') || is(';')) cursor++;
    return previous !== cursor;
  };
  const newlines = () => { while (is('\n')) cursor++; };
  const replace = (token, value) => edits.push({ start: token.start, end: token.end, value });
  const literalArguments = args => { if (args.some(arg => arg.dynamic)) unsafe('unexpected dynamic argument'); };

  function simpleCommand() {
    const command = current();
    if (!command || command.kind !== 'word' || command.dynamic) unsafe('nonliteral command');
    cursor++;
    const args = [];
    while (current()?.kind === 'word') args.push(tokens[cursor++]);
    const values = args.map(arg => arg.value);
    if (command.value !== 'start' && command.value !== 'sleep' && command.value !== 'return') literalArguments(args);
    switch (command.value) {
      case '/usr/sbin/r3g-api':
        if (values.length !== 1 || values[0] !== '--recover') unsafe('unexpected API invocation');
        replace(command, 'fixture_api');
        break;
      case 'logger':
      case '/usr/bin/logger':
        if (values.length !== 3 || values[0] !== '-t' || values[1] !== 'r3g-ui') unsafe('unexpected logger invocation');
        replace(command, 'fixture_logger');
        break;
      case 'sleep':
        if (args.length !== 1 || !(args[0].dynamic && args[0].raw === '"$RECOVERY_RETRY_SECONDS"' || /^[1-9][0-9]{0,3}$/.test(values[0]))) unsafe('unexpected retry wait');
        replace(command, 'fixture_sleep');
        break;
      case 'start':
        if (args.length > 1 || args.length === 1 && args[0].raw !== '"$@"') unsafe('unexpected start arguments');
        replace(command, 'fixture_start');
        break;
      case 'procd_open_instance':
        if (values.length !== 1 || !['watchdog', 'upnp-timer'].includes(values[0])) unsafe('unexpected procd instance');
        replace(command, 'fixture_procd_open_instance');
        break;
      case 'procd_set_param':
        if (values[0] === 'command') {
          if (values.length === 3 && values[1] === '/usr/sbin/r3g-api' && values[2] === '--watchdog') {
            replace(args[1], 'fixture_api');
          } else if (values.length === 2 && values[1] === '/usr/sbin/r3g-upnp-timer') {
            replace(args[1], 'fixture_upnp_timer');
          } else unsafe('unexpected procd command');
        } else if (values[0] === 'respawn') {
          if (values.length !== 4 || !values.slice(1).every(value => /^[0-9]{1,6}$/.test(value))) unsafe('unexpected respawn arguments');
        } else if (!['stdout', 'stderr'].includes(values[0]) || values.length !== 2 || values[1] !== '1') unsafe('unexpected procd parameter');
        replace(command, 'fixture_procd_set_param');
        break;
      case 'procd_close_instance':
        if (args.length) unsafe('unexpected procd close arguments');
        replace(command, 'fixture_procd_close_instance');
        break;
      case ':':
      case 'true':
      case 'false':
        if (args.length) unsafe('unexpected builtin arguments');
        break;
      case 'return':
        if (args.length > 1 || args.length === 1 && !(args[0].dynamic && ['"$?"', '$?'].includes(args[0].raw) || /^[0-9]{1,3}$/.test(values[0]))) unsafe('unexpected return value');
        break;
      case 'wait_for_recovery':
        if (args.length) unsafe('unexpected recovery barrier arguments');
        break;
      case 'fixed53_local_resolver':
        if (definitions.length !== 1 || args.length) unsafe('unexpected resolver boundary');
        replace(command, 'fixture_resolver');
        break;
      default:
        unsafe('unmapped command ' + command.value);
    }
  }

  function command() {
    if (is('while') || is('until')) {
      cursor++;
      list(new Set(['do']));
      take('do');
      list(new Set(['done']));
      take('done');
    } else if (is('if')) {
      cursor++;
      list(new Set(['then']));
      take('then');
      list(new Set(['else', 'fi']));
      if (is('else')) { cursor++; list(new Set(['fi'])); }
      take('fi');
    } else if (is('{')) {
      cursor++;
      list(new Set(['}']));
      take('}');
    } else simpleCommand();
  }

  function andOr() {
    if (is('!')) { cursor++; newlines(); }
    command();
    while (is('&&') || is('||')) { cursor++; newlines(); command(); }
  }

  function list(stops) {
    separated();
    const beginning = cursor;
    while (current() && ![...stops].some(is)) {
      andOr();
      if (!separated() && current() && ![...stops].some(is)) unsafe('missing command separator');
    }
    if (cursor === beginning) unsafe('empty shell list');
  }

  separated();
  while (current()) {
    const token = current();
    if (token.kind !== 'word') unsafe('unexpected top-level operator');
    if (/^(?:START|STOP|USE_PROCD|RECOVERY_RETRY_SECONDS)=[0-9]+$/.test(token.raw)) {
      const name = token.value.split('=')[0];
      if (assignments.has(name)) unsafe('duplicate init assignment');
      if (name === 'RECOVERY_RETRY_SECONDS' && token.value !== 'RECOVERY_RETRY_SECONDS=1') unsafe('unbounded recovery retry interval');
      assignments.add(name);
      cursor++;
    } else {
      if (!['boot', 'start_service', 'wait_for_recovery'].includes(token.raw) || functions.has(token.raw)) unsafe('unexpected function or top-level command');
      functions.add(token.raw);
      cursor++;
      take('('); take(')'); newlines(); take('{');
      list(new Set(['}'])); take('}');
    }
    if (!separated() && current()) unsafe('missing top-level separator');
  }
  if (!['boot', 'start_service', 'wait_for_recovery'].every(name => functions.has(name)) ||
      !['START', 'STOP', 'USE_PROCD', 'RECOVERY_RETRY_SECONDS'].every(name => assignments.has(name)) || assignments.size !== 4) {
    unsafe('missing expected init definitions');
  }
  let safe = source;
  for (const edit of edits.sort((a, b) => b.start - a.start)) safe = safe.slice(0, edit.start) + edit.value + safe.slice(edit.end);
  // The shebang is never executed or sourced as rc.common; -c sees only our
  // replacement-only source. Drop comments too, for an unambiguous final audit.
  safe = safe.split('\n').map(line => /^\s*#/.test(line) ? '' : line).join('\n');
  const executable = lex(safe);
  if (executable.some(token => ['fixed53_local_resolver', '/usr/sbin/r3g-api', '/usr/sbin/r3g-upnp-timer', '/usr/bin/logger', 'logger', 'sleep', 'start',
    'procd_open_instance', 'procd_set_param', 'procd_close_instance'].includes(token.value))) unsafe('unreplaced production command');
  return safe;
}

// Only fixed fixture functions below perform output. No fixture calls an
// external command, creates a child, sources a file, or opens a configuration.
const FIXTURES = String.raw`
fixture_attempts=0
fixture_recovered=0
fixture_sleeps=0
fixture_bad() { printf 'FIXTURE_VIOLATION:%s\n' "$*" >&2; exit 97; }
fixture_api() {
 [ "$#" -eq 1 ] && [ "$1" = --recover ] || fixture_bad api
 fixture_attempts=$((fixture_attempts + 1))
 printf 'RECOVER:%s\n' "$fixture_attempts"
  case "$FIXTURE_RECOVERY" in
  success) fixture_recovered=1 ;;
  failure) fixture_recovered=0 ;;
  retry-success) [ "$fixture_attempts" -lt 2 ] || fixture_recovered=1 ;;
  *) fixture_bad scenario ;;
 esac
 if [ "$fixture_recovered" -eq 1 ]; then
  printf 'RECOVER_OK:%s\n' "$fixture_attempts"
  return 0
 fi
 printf 'RECOVER_FAILED:%s\n' "$fixture_attempts"
 return 1
}
fixture_logger() { printf 'LOG:%s\n' "$*"; }
fixture_resolver() { printf 'RESOLVER_BOUNDARY\n'; return 0; }
fixture_sleep() {
 fixture_sleeps=$((fixture_sleeps + 1))
 printf 'RETRY_WAIT:%s\n' "$*"
 if [ "$FIXTURE_HOLD_SLEEP" -gt 0 ] && [ "$fixture_sleeps" -ge "$FIXTURE_HOLD_SLEEP" ]; then
  printf 'FIXTURE_WAITING\n'
  # A single builtin-only shell, terminated by the Node AbortController. This
  # never invokes real sleep and cannot leave an external grandchild behind.
  while :; do :; done
 fi
}
fixture_procd_open_instance() { printf 'PROCD_OPEN:%s\n' "$*"; }
fixture_procd_set_param() { printf 'PROCD_PARAM:%s\n' "$*"; }
fixture_procd_close_instance() { printf 'PROCD_CLOSE\n'; }
fixture_start() { printf 'START\n'; start_service "$@"; }
network_sentinel() { printf 'NETWORK_START\n'; printf 'READ_CONFIG_SENTINEL\n'; }
`;

async function runFixture({ recovery = 'success', mode = 'boot', holdSleep = 0, signal, cancelOnWaiting = false } = {}) {
  // Validation happens before spawn, including for manual-start scenarios.
  const safe = deriveSafeInit(INIT);
  assert(['success', 'failure', 'retry-success'].includes(recovery));
  assert(['boot', 'manual'].includes(mode));
  assert(Number.isInteger(holdSleep) && holdSleep >= 0 && holdSleep <= 3);
  // Deliberately no `set -e` and no `boot && ...`: merely returning nonzero
  // must NOT hide the sequential rcS fall-through this regression detects.
  // rc.common calls start_service directly for a manual service start. The
  // source-derived `start` replacement is still used by boot() itself.
  const invoke = mode === 'boot' ? 'boot\nnetwork_sentinel\n' : 'start_service\n';
  const program = FIXTURES + '\n' + safe + '\n' + invoke;
  const env = { PATH: '', ENV: '', BASH_ENV: '', CDPATH: '', LC_ALL: 'C',
    FIXTURE_RECOVERY: recovery, FIXTURE_HOLD_SLEEP: String(holdSleep) };
  if (WINDOWS && process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;
  return await new Promise((resolve, reject) => {
    const controller = new AbortController();
    let reason = '';
    let output = '';
    let errors = '';
    let spawnError;
    let waiting = false;
    const stop = why => { if (!reason) { reason = why; controller.abort(); } };
    let timer = setTimeout(() => stop('timeout'), CHILD_TIMEOUT_MS);
    const cancel = () => stop('cancelled');
    signal?.addEventListener('abort', cancel, { once: true });
    if (signal?.aborted) cancel();
    const child = spawn(SHELL, ['-c', program, 'r3g-boot-gate-fixture'], {
      cwd: ROOT, env, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
      signal: controller.signal, killSignal: 'SIGKILL'
    });
    const capture = (chunk, stderr) => {
      if (stderr) errors += chunk.toString('utf8'); else output += chunk.toString('utf8');
      if (output.length + errors.length > OUTPUT_LIMIT) { stop('output-limit'); return; }
      if (!waiting && output.includes('FIXTURE_WAITING\n')) {
        waiting = true;
        clearTimeout(timer);
        if (cancelOnWaiting) stop('cancelled');
        else timer = setTimeout(() => stop('timeout'), OBSERVE_BLOCKED_MS);
      }
    };
    child.stdout.on('data', chunk => capture(chunk, false));
    child.stderr.on('data', chunk => capture(chunk, true));
    child.on('error', error => { if (error.name !== 'AbortError') spawnError = error; });
    child.on('close', (code, childSignal) => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', cancel);
      if (spawnError) { reject(spawnError); return; }
      if (reason === 'output-limit') { reject(new Error('Fixture exceeded its bounded output budget.')); return; }
      resolve({ code, signal: childSignal, reason, output, errors, waiting });
    });
  });
}

function lines(result) {
  assert.equal(result.errors, '', result.errors);
  assert.doesNotMatch(result.output, /FIXTURE_VIOLATION/);
  return result.output.trim().split('\n').filter(Boolean);
}
function completed(result) {
  assert.equal(result.reason, '', result.output + result.errors);
  assert.equal(result.code, 0, result.output + result.errors);
  assert.equal(result.signal, null);
  return lines(result);
}
function remainsBlocked(result) {
  const events = lines(result);
  assert.equal(result.waiting, true, 'Expected a controlled fixture wait before cancellation:\n' + result.output);
  assert.equal(result.reason, 'timeout', result.output);
  assert.notEqual(result.code, 0, 'A blocked boot must not finish successfully.');
  // Service registration and subsequent init scripts must wait for recovery.
  assert(!events.some(line => /^(?:NETWORK_START|READ_CONFIG_SENTINEL)/.test(line)), result.output);
  assert(!events.includes('START'), result.output);
  assert(!events.some(line => /^PROCD_/.test(line)), result.output);
  assert(!events.includes('RESOLVER_BOUNDARY'), result.output);
  return events;
}
function ordered(events, expected) {
  let previous = -1;
  for (const event of expected) {
    const index = events.indexOf(event, previous + 1);
    assert(index > previous, 'Missing/out-of-order ' + event + ':\n' + events.join('\n'));
    previous = index;
  }
}

const SERVICE_REGISTRATIONS = [
  'PROCD_OPEN:watchdog', 'PROCD_PARAM:command fixture_api --watchdog', 'PROCD_CLOSE',
  'PROCD_OPEN:upnp-timer', 'PROCD_PARAM:command fixture_upnp_timer', 'PROCD_CLOSE'
];

function assertServiceRegistrations(events) {
  const registrations = events.filter(line => /^PROCD_(?:OPEN:|PARAM:command |CLOSE$)/.test(line));
  assert.deepEqual(registrations, SERVICE_REGISTRATIONS);
}

test('safe init derivation replaces every production side-effect site before shell execution', () => {
  assert.match(INIT, /^START=18$/m);
  assert.match(INIT, /^USE_PROCD=1$/m);
  const safe = deriveSafeInit(INIT);
  assert.match(safe, /fixture_api --recover/);
  assert.match(safe, /fixture_procd_set_param command fixture_api --watchdog/);
  assert.match(safe, /fixture_procd_set_param command fixture_upnp_timer/);
  assert.match(safe, /fixture_sleep "\$RECOVERY_RETRY_SECONDS"/);
  assert.equal((safe.match(/fixture_resolver/g) || []).length, 2);
  assert.doesNotMatch(safe, /\b(?:uci|readlink|mktemp|chmod|cmp|mv|ln)\b|\/etc\/|\/proc\//);
  assert.doesNotMatch(safe, /\/etc\/rc\.common|\/usr\/sbin\/(?:r3g-api|r3g-upnp-timer)|\/usr\/bin\/logger/);
});

test('resolver boundary is discarded, while escaped or duplicate definitions fail closed', () => {
  const boundary = INIT.match(/^fixed53_local_resolver\(\) \(\n[\s\S]*?^\)\n/m)?.[0];
  assert(boundary);
  const replaced = INIT.replace(boundary, 'fixed53_local_resolver() (\ntouch /etc/NEVER_EXECUTE_THIS\n)\n');
  assert.doesNotMatch(deriveSafeInit(replaced), /NEVER_EXECUTE_THIS|touch/);
  assert.throws(() => deriveSafeInit(INIT + boundary), /duplicate resolver boundary/);
  assert.throws(() => deriveSafeInit(INIT.replace(boundary, boundary + 'touch /etc/NEVER_EXECUTE_THIS\n')), /Unsafe or unsupported/);
  assert.throws(() => deriveSafeInit(INIT.replace(boundary, '')), /unexpected resolver boundary/);
  assert.throws(() => deriveSafeInit(INIT.replace('fixed53_local_resolver ||', 'fixed53_local_resolver unexpected ||')), /unexpected resolver boundary/);
});

test('source validator fails closed on unmapped commands, expansions, redirections and top-level effects', () => {
  const sample = 'START=18\nSTOP=89\nUSE_PROCD=1\nRECOVERY_RETRY_SECONDS=1\nwait_for_recovery() { while :; do if /usr/sbin/r3g-api --recover; then return 0; fi; sleep "$RECOVERY_RETRY_SECONDS"; done; }\nboot() { if /usr/sbin/r3g-api --recover; then start "$@"; return $?; fi; start "$@"; wait_for_recovery; }\nstart_service() { procd_open_instance watchdog; procd_set_param command /usr/sbin/r3g-api --watchdog; procd_close_instance; }\n';
  assert.doesNotThrow(() => deriveSafeInit(sample));
  for (const command of ['touch /etc/r3g-fixture-forbidden', '. /etc/rc.common', 'eval true', 'exec /usr/sbin/r3g-api --recover',
    'command logger x', 'PATH=/bin logger x', 'logger -t r3g-ui "$(id)"', 'logger -t r3g-ui "`id`"',
    'logger -t r3g-ui "$HOME"', 'logger -t r3g-ui x > /etc/r3g-fixture-forbidden', 'sleep 1 &', 'sleep 1 | logger',
    '( /usr/sbin/r3g-api --recover )', 'fixture_api --recover', 'procd_set_param command /bin/sh -c true',
    '/usr/sbin/r3g-upnp-timer', 'procd_open_instance unknown', 'procd_set_param command /usr/sbin/r3g-upnp-timer --unexpected',
    'procd_set_param command "$@"', 'procd_set_param command /usr/sbin/r3g-upnp-timer "$@"']) {
    assert.throws(() => deriveSafeInit(sample.replace('/usr/sbin/r3g-api --recover;', command + ';')), /Unsafe or unsupported/, command);
  }
  for (const suffix of ['logger -t r3g-ui x\n', 'fixture_api() { :; }\n', 'boot() { :; }\n', 'START=19\n']) {
    assert.throws(() => deriveSafeInit(sample + suffix), /Unsafe or unsupported/, suffix);
  }
});

test('a failed recovery cannot return to sequential network startup or configuration reads', SHELL_TEST, async t => {
  const result = await runFixture({ recovery: 'failure', holdSleep: 1, signal: t.signal });
  const events = remainsBlocked(result);
  assert(events.filter(line => line.startsWith('RECOVER:')).length >= 1);
  assert(events.some(line => line.startsWith('LOG:')), result.output);
  ordered(events, ['RECOVER:1', 'RECOVER_FAILED:1', 'RECOVER:2', 'RECOVER_FAILED:2',
    'RETRY_WAIT:1', 'FIXTURE_WAITING']);
  assert(events.findIndex(line => line.startsWith('LOG:-t r3g-ui CRITICAL:')) > events.indexOf('RECOVER_FAILED:1'));
});

test('repeated recovery failures remain blocked, in a bounded cancellable shell child', SHELL_TEST, async t => {
  const result = await runFixture({ recovery: 'failure', holdSleep: 2, signal: t.signal });
  const events = remainsBlocked(result);
  assert.equal(events.filter(line => line.startsWith('RECOVER:')).length, 3);
  assert.equal(events.filter(line => line.startsWith('RETRY_WAIT:')).length, 2);
  ordered(events, ['RECOVER_FAILED:1', 'RECOVER_FAILED:2', 'RETRY_WAIT:1', 'RECOVER_FAILED:3', 'FIXTURE_WAITING']);
});

test('successful recovery registers runtime services before sequential network sentinels', SHELL_TEST, async t => {
  const events = completed(await runFixture({ signal: t.signal }));
  assertServiceRegistrations(events);
  ordered(events, ['RECOVER:1', 'RECOVER_OK:1', 'RESOLVER_BOUNDARY', 'START', ...SERVICE_REGISTRATIONS,
    'NETWORK_START', 'READ_CONFIG_SENTINEL']);
  assert.equal(events.filter(line => line.startsWith('RECOVER:')).length, 1);
  assert.equal(events.filter(line => line.startsWith('RETRY_WAIT:')).length, 0);
});

test('a failed first recovery followed by success releases startup exactly once', SHELL_TEST, async t => {
  const result = await runFixture({ recovery: 'retry-success', signal: t.signal });
  const events = completed(result);
  assertServiceRegistrations(events);
  ordered(events, ['RECOVER:1', 'RECOVER_FAILED:1', 'RECOVER:2', 'RECOVER_OK:2',
    'RESOLVER_BOUNDARY', 'START', ...SERVICE_REGISTRATIONS, 'NETWORK_START', 'READ_CONFIG_SENTINEL']);
  assert.equal(events.filter(line => line.startsWith('RETRY_WAIT:')).length, 0);
  for (const event of ['START', 'NETWORK_START', 'READ_CONFIG_SENTINEL']) assert.equal(events.filter(line => line === event).length, 1, result.output);
});

test('manual start registers both runtime services without running boot recovery', SHELL_TEST, async t => {
  const result = await runFixture({ recovery: 'failure', mode: 'manual', holdSleep: 1, signal: t.signal });
  const events = completed(result);
  assert(!events.some(line => /^(?:RECOVER|RETRY_WAIT|LOG):/.test(line)), result.output);
  assert(!events.includes('RESOLVER_BOUNDARY'), result.output);
  assertServiceRegistrations(events);
});

test('a blocked fixture child also accepts explicit cancellation and is reaped', SHELL_TEST, async t => {
  const result = await runFixture({ recovery: 'failure', holdSleep: 1, signal: t.signal, cancelOnWaiting: true });
  lines(result);
  assert.equal(result.waiting, true, result.output);
  assert.equal(result.reason, 'cancelled', result.output);
  assert.notEqual(result.code, 0);
  assert.doesNotMatch(result.output, /NETWORK_START|READ_CONFIG_SENTINEL/);
});
