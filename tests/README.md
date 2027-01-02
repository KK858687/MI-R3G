# Host tests

Run on a **non-root native Linux development machine**, not on an OpenWrt router:

```sh
# One-time dependency installation only; do not run host.sh with sudo.
sudo apt-get update
sudo apt-get install --no-install-recommends -y build-essential cmake git pkg-config ca-certificates libjson-c-dev libcrypt-dev python3
# Use Node.js 22 or newer; check the installed version before running the suite.
node --version
node tests/run.mjs
python3 -m unittest discover -s tests -p 'test_*.py' -v
bash tests/host.sh
```

The manually dispatched `Tests` workflow (`.github/workflows/test.yml`) uses
Ubuntu 24.04, Node 22 and Python 3.12 (unit tests require Python 3.11+). Its `host`
job runs the checks above and then the fixed-root CGI integration described below.
`tests/run.mjs` discovers `test*.mjs` in both `tests/` and
`package/r3g-ui/tests/`, including the shared app/admin lifecycle and table-name
regressions. Importing a fixture does not bootstrap the UI or run production CGI.
No npm packages, OpenWrt SDK, Lua, Docker, or
system-wide installation of OpenWrt libraries is needed. `CC` may name another
C compiler executable, and `JOBS` controls CMake parallelism (default: 2).

`host.sh` performs these checks:

- Parse shell scripts with `sh -n` or `bash -n`, JavaScript with `node --check`,
  and Python with `ast.parse` plus compilation of the AST. Helpers are **not** run.
- Compile `test_core.c` against the real `json_util.c`, `validate.c`, `request.c`,
  and json-c using C99, `-Wall -Wextra -Werror`; run it normally and again with
  ASan/UBSan, leak detection, and fail-fast sanitizer errors.
- The offline `test_package_source.py` checks the allowlist-based development
  source ZIP helper. It does not inspect credentials exhaustively and does not
  create a final archive during CI.
- Clone the following exact revisions under `build/host-tests/vendor`, build
  with CMake and Lua/examples disabled, and install only to `build/host-tests/stage`:
  - libubox: `e7608b69283d919d031d13cc8e21692503f5dbea`
  - uci: `66127cd76c5d0bd46d5a90302cc6110f53a4e2f8`
- Compile/link **all** backend `src/*.c` against the staged libuci, json-c, and
  libcrypt into `build/host-tests/r3g-api`. `host.sh` **never executes** this binary;
  only the separate fixed-root wrapper below may execute its copied counterpart.

The first vendor build needs network access. Each fixed-SHA shallow fetch uses
`scripts/network-retry.py --attempts 0`: transient read-only network failures are
retried until cancellation or the outer job deadline, each attempt limited to 300
seconds (plus finite process-group stop grace). Backoff starts at 5 seconds,
doubles, and caps at 120 seconds. Ctrl+C/TERM cancels both attempts and backoff.
Only classified transient transport errors/timeouts are retried, with no TLS
verification bypass or credential prompt. Authentication/certificate failures,
missing revisions, checksums, compiler/configuration and unclassified errors stop
immediately. Configuration writes and authentication submissions are never
automatically retried. Initial fetches use unique staging directories; the permanent
vendor path is published only
after the pinned commit is checked out. A failed staging directory is retained
for inspection and does not block a subsequent run.

Existing checkouts must have the expected HEAD and no tracked edits; the script
never resets, cleans, or deletes them, and refuses non-checkouts or symlink
vendor paths. CMake may regenerate its own untracked `uci_config.h` inside the
vendor checkout. Build output remains under `build/host-tests`; no `sudo`, router
service, configuration command, or live `/etc` configuration write is performed.

Firmware preparation/download uses the same `attempts=0` default locally and in
CI (`R3G_FETCH_ATTEMPTS` / `R3G_DOWNLOAD_ATTEMPTS`; positive values impose a cap).
Each `make download` attempt is limited to 2,400 seconds; a timeout alone does not
make its host-prerequisite compiler errors retryable. Unlimited transient retry
does not remove outer limits: Tests / host has a 20-minute job deadline, and the
firmware build script has a 240-minute CI deadline inside finite step/job limits.
Local builds can set `R3G_BUILD_TIMEOUT_MINUTES`. No compilation retry is added.

### OpenWrt 25.12.7 migration contracts

The build workflow also runs `test_openwrt_baseline.py`,
`test_openwrt_source_patches.py`, `test_openwrt_fw4_patch.py`, and
`test_migration_release.py`. They cover the exact official base plus retained
custom feed, DSA/OPKG policy, complete pinned source fixtures, actual Git patch
application, first-prepare firewall4 directory creation, and explicit opt-in
publication. The prepare-copy cases execute only extracted mkdir/exclusive-copy
statements in temporary directories; they never execute preparation or CGI.

These are host/static contracts, not actual package metadata generation,
defconfig, target linking, a firmware build, or hardware acceptance. MSYS Bash
`-n` on Windows proves shell parsing only, not native Linux execution. The full
Linux/CGI integration still needs its own result; no Windows pass substitutes
for it.

## Optional Windows core runner

Windows toolchain setup is **not required**: using only the Linux CI job is fine.
For a local core check, `windows.ps1` uses existing Zig and a real static Windows
json-c build; it never downloads or packages a toolchain, installs software, or
requires elevation. Supply existing tool paths explicitly:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tests/windows.ps1 `
  -ZigPath 'C:\path\to\zig.exe' `
  -JsonPrefix 'C:\path\to\windows-json-c-prefix'
```

`-ExecutionPolicy Bypass` applies only to this PowerShell process, for machines
that block local unsigned scripts; it does not change user/machine policy. It
can be omitted where the existing policy already permits this trusted checkout.

The json-c prefix must contain `include/json-c/json.h` (and its companion headers)
and `lib/libjson-c.a`, built for `x86_64-windows-gnu`. The tested local tools use
Zig 0.14.1 and the real json-c 0.18 headers/library. If parameters are omitted,
the script looks **only** under the existing approved temp tool root
`%LOCALAPPDATA%\Temp\opencode\r3g-tools` (on this machine,
`C:\Users\Administrator\AppData\Local\Temp\opencode\r3g-tools`), using
`zig-x86_64-windows-0.14.1\zig.exe` and `staging-win`; missing tools cause a clear
error, not a download or a search through system installations.

Outputs and Zig caches go under `build/windows-tests`. The script generates
`compat/arpa/inet.h` there to include WinSock's `winsock2.h`/`ws2tcpip.h`, then
compiles the **same** `test_core.c` with production `validate.c`, `request.c`, and
`json_util.c` using C99, `-Wall -Wextra -Werror -O2`, the real static json-c library,
and `-lws2_32`. No production source is patched. It runs only `test-core.exe`;
`auth.c`, `config.c`, `main.c`, and filesystem/process `util.c` are neither linked
nor executed. A compilation failure never runs an old executable.

This is a Windows core test with a WinSock `inet_pton` adapter, **not** the native
Linux backend, a full OpenWrt build, or an ASan/UBSan/leak result. Those checks
still require the Linux host/CI job. The Node static tests can also be run with an
existing Node executable, independently of either C runner.

## Optional Windows complete MIPS link check

With existing Zig and trusted real MIPS/musl static libuci and json-c builds:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tests/mips.ps1 `
  -ZigPath 'C:\path\to\zig.exe' `
  -TargetPrefix 'C:\path\to\mips-prefix'
```

The prefix must contain `include/uci.h`, `include/json-c/json.h`, their companion
headers, `lib/libuci.a` and `lib/libjson-c.a`. Omitted arguments look only in the
same approved existing tool root, using `staging-mips`; nothing is downloaded.

This runner links all backend C sources using `-Werror`, verifies the ELF32
little-endian MIPS32r2 / o32 / soft-float ABI and absence of a dynamic interpreter,
and writes the executable plus input/output SHA-256 evidence to a unique directory
under `build/mips-link-check`. It **does not execute** the binary. Hashes identify
the supplied inputs, not their upstream provenance. A complete static link is
not an OpenWrt SDK/LEDE firmware build, target runtime test, or flashable image.

## Linux-only isolated CGI integration

After the ordinary-user `host.sh` succeeds, in a disposable Ubuntu development
checkout (never on a router):

```sh
sudo bash tests/cgi-sandbox.sh
```

The wrapper accepts no arguments or alternate roots. It creates only the fixed
`build/cgi-sandbox` root, validates ownership/permissions and native ELF libraries,
copies real staged libuci/libubox and host dependencies, and supplies synthetic
configuration, `/proc`, `/sys`, service commands and telemetry. Every production
CGI, watchdog and recovery invocation uses `chroot <fixed-root> ...`; never run
`r3g-api`, `--watchdog` or `--recover` directly on the host. This is filesystem
isolation for a trusted test binary, not containment of malicious root code.

`test_cgi.py` checks application-layer shadow authentication, cookie/CSRF and
request boundaries, current direct-save POSTs, libuci commits, exact
`{"applied":true}` responses, fixed service reload calls, absence of new
pending/snapshot files, non-mutating validation, and direct-save behavior that
does not require watchdog readiness,
LAN/static-reservation conflicts, reload-failure reporting, DNS/NAT reads, and
session revocation/rate limits. It also retains legacy `apply.status` /
`apply.confirm` / `apply.revert` and boot-recovery checks **only with an
explicit synthetic stale marker/runtime fixture**; no current save creates or
uses that fixture. The watchdog section includes 21 independent heartbeat
faults (malformed/unsafe/stale/FIFO frames, wrong lease PID, changing instance
and frozen/regressing sequences). Every fault submits one POST, not an automatic
retry. Pausing first acquires the global configuration lock as a SIGSTOP barrier,
then releases it before the POST; the independent POSIX watchdog lease is never
changed by these fixtures.
Dynamic publishers must stop and join before the original heartbeat is restored.
These Linux fault cases remain unexecuted on the Windows host. The injected
legacy marker/confirmation does not prove NAND ordering or current direct-save
rollback protection.
The integration includes an isolated service-reload failure boundary; it does
not inject a libuci/filesystem commit failure, because this driver has no safe
production-side failure switch. A commit-failure result therefore remains an
unexecuted Linux/target boundary, not a skipped pass.
The injected deadline does **not** measure a real 90-second timeout; injected CGI
variables do **not** test uhttpd/TLS or a browser changing IP addresses.

Diagnostics remain under the private sandbox; reruns refuse an existing root
instead of deleting it. Use a fresh disposable checkout for another run. No real
network/service/boot/flash behaviour or physical power-loss durability is tested.
This integration is wired into `Tests / host` but remains unexecuted on the
Windows development host; see `docs/VALIDATION.md` for actual evidence.

## Boot recovery and watchdog acceptance gates

These gates are implemented but still need native Linux/chroot and real
rc.common/procd fault acceptance. `boot()` synchronously runs `--recover`; on
failure it stays in a recover-only, one-second retry loop and starts the runtime
watchdog only after recovery succeeds. This avoids a runtime network reload
racing boot recovery. `START=18` alone is not the barrier. Read-only inspection of
pinned procd `60fdbf00e924fff0a510c4ec31c520d35e69bfe1` / `rcS.c` supports serial
boot tasks with no boot task timeout; it is **not** a real procd execution result
and does not block arbitrary asynchronous configuration readers.

`/tmp/r3g-ui/watchdog.json` is strict version-1 JSON with exactly five keys:
`version` (1), `pid`, `instance` (64 lowercase hex characters), `sequence`, and
`updated_ms` (monotonic milliseconds). It must be an owner-only `0600`, root-owned,
single-link, nonempty regular file shorter than 1,024 bytes. The separate POSIX `fcntl`
lease at `/tmp/r3g-ui/watchdog.lock` must have the heartbeat PID as its write-lock
owner according to `F_GETLK`; a live PID or an anonymously busy flock is not enough.

The acceptance check requires freshness of at most 3 seconds (not future-dated)
and a bounded 2.5-second probe observing both sequence and timestamp advance for
the same PID/instance. Only idle ticks publish ready heartbeats. A synthetic
legacy recovery transaction does not advance them; do not use that legacy wait
rule as evidence for a current direct save.

For current direct saves, conflict (409) and field-validation (400) checks
remain non-mutating, and a valid POST does not require a watchdog heartbeat or
health-gate probe. The immediate UCI commit and fixed service reload complete
before success. A successful current POST must return only
`{"applied":true}` and leave all legacy transaction paths absent. Integration
faults must use single POSTs, never automatic write/authentication retries, and
every production invocation must remain inside the fixed sandbox wrapper.

Still-required fault evidence includes malformed/stale/FIFO/foreign-PID files,
wrong lease ownership, stopped/exited watchdogs, sequence/instance/time changes,
probe deadlines, re-lock races, direct commit/reload failure boundaries, and
synthetic legacy-marker recovery. Keep source-derived virtual-C results separate
from real Linux `fcntl`, scheduling, procd and hardware evidence; consult
`docs/TESTING.md` and `docs/VALIDATION.md`.

## Coverage and limits

The core runner checks every public `v_*` function, all IPv4 prefix lengths,
LAN network/broadcast exclusions, IPv6/DNS, identifiers/MAC/hostnames, UTF-8 SSID
**byte** boundaries, WPA2 64-hex versus SAE mixed/open keys, password boundaries,
timezone metacharacters, and pure in-memory utility helpers. JSON checks include
escaped-equivalent duplicate keys in nested objects/arrays, strict grammar,
trailing content, bounded non-terminated input, raw/escaped NUL, invalid UTF-8,
depth and body/key-count limits. It enforces a minimum of 80 assertions and
prints the actual count. No filesystem utility, command runner, UCI, CGI,
authentication, or status collection function is called by the core runner.

`test_static.mjs` uses only Node built-ins. It checks deployed asset references,
package install wiring, HTML IDs/labels/navigation, CSP and resource isolation,
unsafe script/HTML sinks, required frontend/backend API action names, secret
fields, and explicit demo opt-in without a network-error demo fallback.
An isolated copy of the actual frontend `api` function is exercised with stubbed
fetch/timers to check fail-closed responses, HTTPS/online guards, JSON body
limits, and CSRF/request headers; it never boots the app or contacts any device.

`test_feature_contract.mjs` keeps the follow-on network contract synchronized:
network MAC clone keys and conflict policy, R3G v1 swconfig physical-port names,
separate IPv6 WAN/LAN scopes, route GET/POST fields, per-interface DHCP servers,
direct DHCP saves, and IPv4/IPv6 MAC blacklists (IPv6 enforcement uses firewall4 DHCPv6 UDP
source-MAC rules, not DUID entries). These checks are source/document contracts,
not real UCI, firewall, swconfig, route-table or packet behavior. When feature
names are staged but no `config.c` handlers exist, the implementation-dependent
check reports an explicit skip; once any handler is wired, all three actions
must be present and guarded or the check fails.

`run.mjs` discovers every `test*.mjs` regression on Windows and Linux. Python
discovery includes `test_sandbox.py`: its mocked process/file operations test the
integration driver itself without sudo or any CGI execution. Such unit tests do
not turn a skipped Linux integration into a passing result.

`test_frontend.mjs` and `test_frontend_behavior.mjs` execute the actual frontend
closure with a small DOM/event/clock/fetch boundary; this is not a browser layout
or real HTTP test. `test_backend_contract.mjs`, `test_config_contract.mjs` and
`test_watchdog_health.mjs` extract selected production C functions and compile
against real json-c, with filesystem/process/service/clock/lock boundaries
replaced by in-memory doubles; their assertion totals are separate from the pure
core runner. The `config_set` orchestration unit also doubles UCI preparation and
commit operations, so it is not a real-libuci check. The watchdog suite exercises
the actual strict parser, reader/writer, progress probe, terminal recheck and lease
helpers, but its virtual record locks are not Linux `fcntl` evidence or a library
build check. `test_config_contract.mjs` also runs
rewritten shell snippets with UCI/service/file-side-effect sites replaced by
fixture functions. `test_boot_gate.mjs` validates a restricted shell grammar and
replaces every production command before exercising boot orchestration; it never
executes the deployed init script or rc.common/procd. Windows uses only existing
tools, and a skipped compiler/shell check is explicitly reported, not counted as
tested behaviour.

`test_build.py` tests the actual verifier and retry logic against synthetic image
containers, mocked network attempts and private temporary files. Two safe local
Python subprocesses check output capture and timeout; no Git/make/network/device
command is run. CRC/metadata rejection tests are not signed-origin verification,
LEDE dependency closure or real firmware evidence. Additional verifier smoke
entries are `python3 scripts/verify-config.py --self-test` and
`python3 scripts/verify-artifacts.py --self-test`.

`test_odhcpd_provenance.py` exercises the exact package-recipe pin and installed
patch hash/path checks using temporary synthetic package trees plus a verbatim
locked-recipe fixture. It never applies or compiles the source patch. The
development archive tests ensure `patches/` and the apply helper are included,
but do not establish that the helper or patch is present, applicable, or
accepted by an odhcpd build.

`test_dhcp_host_mask_contract.mjs` checks source-level ownership, validation,
inheritance, and conflict rules for a per-static-lease DHCP option 1 tag. It
does not execute dnsmasq or prove what a real DHCP client receives.

Keep each result separate: static contracts, mocked behaviour, Windows core,
MIPS link-only, Linux native/sanitizer, Linux chroot, firmware build and hardware.
See `docs/VALIDATION.md` and `docs/PROGRESS.md` for results tied to specific
source snapshots. The Linux integration requires a fresh disposable checkout, a
successful ordinary-user `tests/host.sh`, and then the wrapper-created fixed
root from `sudo bash tests/cgi-sandbox.sh`; it cannot run against this host's
`/etc`. Implemented checks or CI wiring alone are not passing evidence.
None alone is a security audit. Sanitizers instrument only the core sources,
not the system json-c library or the complete CGI. Real TLS, service behaviour,
90-second scheduling, boot ordering, flash durability and routing need a separate
isolated OpenWrt/hardware test environment.
