#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Ubuntu-only filesystem-isolated CGI integration. Never run a CGI on the host.
# Use a disposable development checkout: sudo bash tests/cgi-sandbox.sh
# chroot is not a security boundary for a deliberately malicious root binary.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset LD_PRELOAD LD_LIBRARY_PATH PYTHONPATH PYTHONHOME BASH_ENV ENV CDPATH

die() { printf 'cgi-sandbox: %s\n' "$*" >&2; exit 1; }
[[ "$#" == 0 ]] || die 'No arguments or alternate root paths are accepted.'
[[ "$EUID" == 0 && "${SUDO_UID:-}" =~ ^[1-9][0-9]*$ ]] ||
    die 'Use sudo bash tests/cgi-sandbox.sh after the ordinary-user host build.'
[[ "$(uname -s)" == Linux ]] || die 'A native Linux development runner is required.'
[[ ! -e /etc/openwrt_release && ! -e /etc/openwrt_version ]] ||
    die 'Refusing to run on OpenWrt or a router.'
if [[ -r /etc/os-release ]] && grep -Eiq '^ID=("?)(openwrt|lede|immortalwrt)("?)$' /etc/os-release; then
    die 'Refusing to run on an OpenWrt-derived system.'
fi
for tool in python3 readelf ldd sudo mkdir mknod stat readlink chroot; do
    command -v "$tool" >/dev/null || die "Missing host preparation tool: $tool"
done
[[ ! -L "${BASH_SOURCE[0]}" ]] || die 'The wrapper must not be a symlink.'
ROOT="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
[[ "$ROOT" != / && "$ROOT" != *$'\n'* && "$ROOT" != *:* ]] || die 'Unsafe checkout path.'
BUILD="$ROOT/build"
NATIVE="$BUILD/host-tests/r3g-api"
PREFIX="$BUILD/host-tests/stage"
SANDBOX="$BUILD/cgi-sandbox"
MARKER=.created-by-r3g-cgi-sandbox-v1

# Check every ancestor, not just the leaf. /tmp may be a root-owned sticky parent
# of a private checkout, but arbitrary group/world-writable parents are refused.
check_chain() {
    local path="$1" owner mode
    while :; do
        [[ -d "$path" && ! -L "$path" ]] || die "Non-directory/symlink ancestor: $path"
        owner="$(stat -c %u -- "$path")"
        mode="$(stat -c %a -- "$path")"
        [[ "$owner" == 0 || "$owner" == "$SUDO_UID" ]] || die "Unexpected directory owner: $path"
        if (( (8#$mode & 0022) != 0 )); then
            [[ "$owner" == 0 && ( "$path" == /tmp || "$path" == /var/tmp ) ]] &&
                (( (8#$mode & 01000) != 0 )) || die "Writable directory ancestor: $path"
        fi
        [[ "$path" != / ]] || break
        path="${path%/*}"
        [[ -n "$path" ]] || path=/
    done
}
check_regular() {
    local path="$1" owner mode
    [[ -f "$path" && ! -L "$path" ]] || die "Not a regular, non-symlink file: $path"
    owner="$(stat -c %u -- "$path")"
    mode="$(stat -c %a -- "$path")"
    [[ "$owner" == 0 || "$owner" == "$SUDO_UID" ]] || die "Unexpected file owner: $path"
    [[ "$(stat -c %h -- "$path")" == 1 ]] || die "Hard-linked input refused: $path"
    (( (8#$mode & 0022) == 0 )) || die "Group/world-writable input: $path"
}
check_chain "$ROOT/tests"
check_chain "$BUILD/host-tests"
check_chain "$PREFIX/lib"
check_chain "$PREFIX/bin"
check_chain "$ROOT/package/r3g-ui/files/usr/sbin"
check_regular "$ROOT/tests/test_cgi.py"
check_regular "$NATIVE"
check_regular "$PREFIX/bin/uci"
check_regular "$ROOT/package/r3g-ui/files/usr/sbin/r3g-dns-filter"
check_regular "$ROOT/package/r3g-ui/files/usr/sbin/r3g-dns-intercept"
[[ -x "$NATIVE" && "$(stat -c %u -- "$NATIVE")" == "$SUDO_UID" ]] ||
    die 'Expected the ordinary-user native artifact from tests/host.sh.'

if [[ -e "$SANDBOX" || -L "$SANDBOX" ]]; then
    [[ -d "$SANDBOX" && ! -L "$SANDBOX" ]] || die 'Existing sandbox root is unsafe.'
    [[ "$(stat -c %u:%a -- "$SANDBOX")" == 0:700 ]] || die 'Existing root has unexpected owner/mode.'
    check_regular "$SANDBOX/$MARKER"
    [[ "$(stat -c %u:%a -- "$SANDBOX/$MARKER")" == 0:600 ]] || die 'Existing creation marker is unsafe.'
    [[ "$(<"$SANDBOX/$MARKER")" == "$(printf 'r3g-cgi-sandbox-v1\n%s' "$ROOT")" ]] ||
        die 'Refusing a directory not created by this wrapper.'
    die 'A previous sandbox is retained for diagnostics. Use a fresh checkout/build directory; no automatic deletion is performed.'
fi
mkdir -m 0700 -- "$SANDBOX"
( set -o noclobber; printf 'r3g-cgi-sandbox-v1\n%s\n' "$ROOT" > "$SANDBOX/$MARKER" )
trap 'printf "cgi-sandbox: retained diagnostics at %s (exit %s)\n" "$SANDBOX" "$?" >&2' EXIT

# Check ELF architecture and the standard interpreter BEFORE ldd. ldd is then
# run as the original unprivileged builder, never as host root. No --version or
# other backend entry point is executed during preparation.
SH_REAL="$(readlink -f -- /bin/sh)"
# Fixed offline commands used by DNS, service stubs and fixture assertions.
# Do not add network clients, nft, or init programs to this list.
DNS_TOOLS=(awk cat cmp flock head mkdir mktemp mv rm sed sha256sum sort wc)
ELF_INPUTS=("$NATIVE" "$SH_REAL" "$PREFIX/bin/uci")
for tool in "${DNS_TOOLS[@]}"; do
    ELF_INPUTS+=("$(readlink -f -- "/usr/bin/$tool")")
done
python3 -I -B - "${ELF_INPUTS[@]}" <<'PY'
import pathlib
import re
import stat
import subprocess
import sys

binary, shell, *helpers = map(pathlib.Path, sys.argv[1:])
def elf(path):
    data = path.read_bytes()[:64]
    if len(data) < 52 or data[:4] != b'\x7fELF' or data[4] not in (1, 2) or data[5] not in (1, 2):
        raise SystemExit(f'Not a native dynamic ELF: {path}')
    byteorder = 'little' if data[5] == 1 else 'big'
    if int.from_bytes(data[16:18], byteorder) not in (2, 3):
        raise SystemExit(f'Unexpected ELF type: {path}')
    result = subprocess.run(['/usr/bin/readelf', '-lW', str(path)], check=True,
                            capture_output=True, text=True, env={'LC_ALL': 'C'})
    match = re.search(r'\[Requesting program interpreter: ([^\]]+)\]', result.stdout)
    if not match:
        raise SystemExit(f'Missing dynamic ELF interpreter: {path}')
    return (data[4:6], data[18:20]), pathlib.Path(match.group(1))

native, interpreter = elf(binary)
shell_native, shell_interpreter = elf(shell)
if (native, interpreter) != (shell_native, shell_interpreter) or any(
        elf(helper) != (shell_native, shell_interpreter) for helper in helpers):
    raise SystemExit('CGI and fixed offline helper tools must use the native shell interpreter.')
resolved = interpreter.resolve(strict=True)
info = resolved.stat()
if not interpreter.is_absolute() or not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
    raise SystemExit('Unsafe system ELF interpreter.')
PY

for index in "${!ELF_INPUTS[@]}"; do
    sudo -u "#$SUDO_UID" -- /usr/bin/env -i PATH="$PATH" LC_ALL=C \
        /usr/bin/ldd "${ELF_INPUTS[index]}" > "$SANDBOX/.ldd-$index.txt"
done

# Parse and validate the complete dependency list before copying anything. Copy
# dereferenced, real regular files at the EXACT absolute paths reported by ldd;
# this preserves the native binary's stage/lib RUNPATH, including libuci/ubox.
# No host /etc, /proc, /sys, sockets, mounts or service executables are imported.
python3 -I -B - "$ROOT" "$SANDBOX" "$NATIVE" "$SH_REAL" "$PREFIX" "$SUDO_UID" "${DNS_TOOLS[@]}" <<'PY'
import json
import os
import pathlib
import re
import stat
import sys

project, root, native, shell, prefix = map(pathlib.Path, sys.argv[1:6])
builder = int(sys.argv[6])
tools = sys.argv[7:]
copies = {'/www/cgi-bin/r3g-api': native, '/bin/sh': shell, '/usr/sbin/uci': prefix / 'bin/uci'}
copies.update({f'/usr/bin/{name}': pathlib.Path('/usr/bin') / name for name in tools})
dependencies = []
system = tuple(pathlib.Path(p) for p in ('/lib', '/lib64', '/usr/lib', '/usr/lib64'))
def beneath(path, directory):
    return path == directory or directory in path.parents
def validate_source(path, library=False):
    if not path.is_absolute() or '..' in path.parts or any(c in str(path) for c in '\n\r\t\x00'):
        raise SystemExit(f'Invalid absolute dependency path: {path}')
    real = path.resolve(strict=True)
    info = real.stat()
    staged = beneath(real, prefix)
    if library and not (staged or any(beneath(real, d) for d in system)):
        raise SystemExit(f'Dependency outside system/stage libraries: {path}')
    if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, builder) or info.st_mode & 0o022:
        raise SystemExit(f'Unsafe dependency/input owner or file type: {path}')
    if library and not staged and info.st_uid != 0:
        raise SystemExit(f'System dependency is not root-owned: {path}')
    return real

for listing in (f'.ldd-{i}.txt' for i in range(len(tools) + 3)):
    for line in (root / listing).read_text().splitlines():
        if not line.strip():
            continue
        if re.fullmatch(r'\s*linux-vdso[^\s]*\s+\(0x[0-9a-fA-F]+\)\s*', line):
            continue
        match = re.fullmatch(r'\s*(?:\S+\s+=>\s+)?(/.*?)\s+\(0x[0-9a-fA-F]+\)\s*', line)
        if not match:
            raise SystemExit(f'Unresolved/unrecognised ldd dependency: {line}')
        source = pathlib.Path(match.group(1))
        validate_source(source, library=True)
        copies[str(source)] = source
        dependencies.append(str(source))
for name in ('libuci', 'libubox'):
    if not any(pathlib.Path(p).name.startswith(name + '.so') and
               beneath(pathlib.Path(p).resolve(strict=True), prefix) for p in dependencies):
        raise SystemExit(f'ldd did not resolve real staged {name}; run tests/host.sh first.')
for source in copies.values():
    validate_source(source)

def directory(relative, mode=0o755):
    relative = pathlib.PurePosixPath(relative)
    if relative.is_absolute():
        raise SystemExit('Destination directory must be relative to the new root.')
    current = root
    for part in relative.parts:
        if part in ('.', '..'):
            raise SystemExit('Unsafe destination directory.')
        current /= part
        try:
            current.mkdir(mode=mode)
        except FileExistsError:
            pass
        info = current.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise SystemExit(f'Unsafe destination directory: {current}')
    return current

for absolute, source in copies.items():
    destination = root / absolute.lstrip('/')
    directory(str(pathlib.PurePosixPath(absolute.lstrip('/')).parent))
    real = validate_source(source)
    read_fd = os.open(real, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(read_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, builder) or info.st_mode & 0o022:
            raise SystemExit(f'Source changed type: {source}')
        write_fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o755)
        with os.fdopen(write_fd, 'wb') as out, os.fdopen(os.dup(read_fd), 'rb') as inp:
            while chunk := inp.read(1024 * 1024):
                out.write(chunk)
    finally:
        os.close(read_fd)
for relative in ('etc/config', 'etc/init.d', 'etc/r3g-ui/rollback', 'var/lock', 'var/run',
                 'var/run/mwan3', 'sbin', 'usr/bin', 'usr/sbin', 'lib/mwan3', 'root', 'dev', 'proc/net',
                 'proc/sys/net/netfilter', 'sys/class/net/eth0.2/statistics',
                 'sys/class/net/eth0.3/statistics', 'sys/class/net/br-lan/statistics'):
    directory(relative)
for relative in ('tmp', 'etc/r3g-ui', 'etc/r3g-ui/rollback', 'root'):
    directory(relative).chmod(0o700)
with (root / '.dependencies.json').open('x') as out:
    json.dump({'project': str(project), 'dependencies': dependencies}, out, indent=2)
PY

# Only these two device nodes exist, both under the newly created chroot.
mknod -m 0600 -- "$SANDBOX/dev/urandom" c 1 9
mknod -m 0600 -- "$SANDBOX/dev/null" c 1 3
printf 'root:x:0:0:root:/root:/bin/sh\n' > "$SANDBOX/etc/passwd"
printf 'root:x:0:\n' > "$SANDBOX/etc/group"
printf 'root::0:0:99999:7:::\n' > "$SANDBOX/etc/shadow"
chmod 0600 "$SANDBOX/etc/shadow"

cat > "$SANDBOX/etc/config/network" <<'EOF'
config interface 'loopback'
 option device 'lo'
 option proto 'static'
 option ipaddr '127.0.0.1'
 option netmask '255.0.0.0'
config interface 'lan'
 option device 'br-lan'
 option proto 'static'
 option ipaddr '192.168.8.1'
 option netmask '255.255.255.0'
config device 'br_lan'
 option name 'br-lan'
 option type 'bridge'
 list ports 'eth0.1'
config interface 'wan'
   option device 'eth0.2'
   option proto 'dhcp'
   option peerdns '1'
   option username 'fixture-user'
   option password 'FixturePppSecret'
config interface 'r3g_legacy'
 option device 'eth0.30'
 option proto 'static'
 option ipaddr '192.168.10.1'
 option netmask '255.255.255.0'
config switch
 option name 'switch0'
 option reset '1'
 option enable_vlan '1'
config switch_vlan 'fixture_lan_vlan'
 option device 'switch0'
 option vlan '1'
 option ports '2 3 6t'
config switch_vlan 'fixture_wan_vlan'
 option device 'switch0'
 option vlan '2'
 option ports '1 6t'
config interface 'wan6'
 option device '@wan'
 option proto 'dhcpv6'
 option disabled '0'
EOF
cat > "$SANDBOX/etc/config/wireless" <<'EOF'
config wifi-device 'radio0'
 option type 'mac80211'
 option band '2g'
 option channel '6'
 option htmode 'HT20'
 option country 'US'
 option disabled '1'
config wifi-iface 'default_radio0'
 option device 'radio0'
 option mode 'ap'
 option network 'lan'
 option ssid 'Fixture-2G'
 option encryption 'psk2'
 option key 'FixtureWifi0Secret'
 option disabled '1'
config wifi-device 'radio1'
 option type 'mac80211'
 option band '5g'
 option channel '36'
 option htmode 'VHT80'
 option country 'US'
 option disabled '1'
config wifi-iface 'default_radio1'
 option device 'radio1'
 option mode 'ap'
 option network 'lan'
 option ssid 'Fixture-5G'
 option encryption 'psk2'
 option key 'FixtureWifi1Secret'
 option disabled '1'
EOF
cat > "$SANDBOX/etc/config/dhcp" <<'EOF'
config dnsmasq
 option domain 'lan'
config dhcp 'lan'
 option interface 'lan'
 option start '100'
 option limit '100'
 option leasetime '12h'
 option ignore '0'
config dhcp 'legacy_pool'
 option interface 'r3g_legacy'
 option start '100'
 option limit '50'
 option leasetime '12h'
EOF
cat > "$SANDBOX/etc/config/firewall" <<'EOF'
config defaults
 option input 'REJECT'
 option output 'ACCEPT'
 option forward 'REJECT'
 option flow_offloading '0'
 option flow_offloading_hw '0'
config zone 'lan'
 option name 'lan'
 list network 'lan'
 option input 'ACCEPT'
 option output 'ACCEPT'
 option forward 'ACCEPT'
config zone 'wan'
 option name 'wan'
 list network 'wan'
 list network 'wan6'
 option input 'DROP'
 option output 'ACCEPT'
 option forward 'REJECT'
config rule 'r3g4_020000000031_0'
 option name 'r3g4_020000000031_0'
 option r3g_managed '1'
 option r3g_kind 'dhcp4-blacklist'
 option r3g_zone 'lan'
 option src 'lan'
 option family 'ipv4'
 option proto 'udp'
 option dest_port '67'
 option target 'REJECT'
 option enabled '1'
 list src_mac '02:00:00:00:00:31'
config rule 'r3g6_020000000032_0'
 option name 'r3g6_020000000032_0'
 option r3g_managed '1'
 option r3g_kind 'dhcp6-blacklist'
 option r3g_zone 'lan'
 option src 'lan'
 option family 'ipv6'
 option proto 'udp'
 option dest_port '547'
 option target 'REJECT'
 option enabled '1'
 list src_mac '02:00:00:00:00:32'
EOF
cat > "$SANDBOX/etc/config/uhttpd" <<'EOF'
config uhttpd 'main'
 list listen_https '192.168.8.1:443'
 option home '/www'
 option cgi_prefix '/cgi-bin'
 option max_requests '2'
EOF
cat > "$SANDBOX/etc/config/system" <<'EOF'
config system
 option hostname 'R3G'
 option timezone 'UTC0'
 option zonename 'UTC'
 option description 'Isolated CGI test fixture'
EOF
cat > "$SANDBOX/etc/config/mwan3" <<'EOF'
config globals 'globals'
 option enabled '0'
 option mmx_mask '0x3F00'
EOF
cat > "$SANDBOX/etc/config/ddns" <<'EOF'
config ddns 'global'
EOF
cat > "$SANDBOX/etc/config/upnpd" <<'EOF'
config upnpd 'config'
 option enabled '0'
EOF

# Fixed shell stubs: no host commands, eval or network access.
for service in network uhttpd dnsmasq firewall system odhcpd; do
    cat > "$SANDBOX/etc/init.d/$service" <<'EOF'
#!/bin/sh
printf '%s %s\n' "$0" "$*" >> /tmp/service-calls.log
case "$0:$*" in
 /etc/init.d/network:reload|/etc/init.d/uhttpd:restart|/etc/init.d/dnsmasq:reload|/etc/init.d/firewall:reload|/etc/init.d/firewall:enabled|/etc/init.d/system:reload|/etc/init.d/odhcpd:reload) exit 0 ;;
 *) exit 64 ;;
esac
EOF
    chmod 0755 "$SANDBOX/etc/init.d/$service"
done

cat > "$SANDBOX/etc/init.d/mwan3" <<'EOF'
#!/bin/sh
printf '%s %s\n' "$0" "$*" >> /tmp/service-calls.log || exit 64
[ "$#" = 1 ] && [ "$1" = restart ] || exit 64
enabled=$(/usr/sbin/uci -q get mwan3.globals.enabled) || exit 64
case "$enabled" in
 0) /usr/bin/rm -f /var/run/mwan3/active ;;
 1) : > /var/run/mwan3/active ;;
 *) exit 64 ;;
esac
EOF
chmod 0755 "$SANDBOX/etc/init.d/mwan3"

# Multi-WAN uses fixed capability paths. The trackers and ping are inert, and
# the switch substitute only reads the committed fixture using staged libuci.
for path in bin/ping usr/sbin/mwan3track usr/sbin/mwan3rtmon \
    lib/mwan3/mwan3-manage-rules.uc lib/mwan3/mwan3-create-iface-route.uc; do
    cat > "$SANDBOX/$path" <<'EOF'
#!/bin/sh
exit 64
EOF
    chmod 0755 "$SANDBOX/$path"
done
for path in lib/mwan3/mwan3-skeleton.nft lib/mwan3/libwrap_mwan3_sockopt.so.1.0; do
    printf '# Presence fixture only.\n' > "$SANDBOX/$path"
done
printf 'ok\n' > "$SANDBOX/.multiwan-outcome"
cat > "$SANDBOX/sbin/swconfig" <<'EOF'
#!/bin/sh
printf '%s %s\n' "$0" "$*" >> /tmp/service-calls.log || exit 64
read -r outcome < /.multiwan-outcome || exit 64
case "$*" in
 'dev switch0 vlan 1 get ports') exec /usr/sbin/uci -q get network.fixture_lan_vlan.ports ;;
 'dev switch0 vlan 2 get ports') exec /usr/sbin/uci -q get network.fixture_wan_vlan.ports ;;
 'dev switch0 vlan 3 get ports')
    ports=$(/usr/sbin/uci -q get network.r3g_wan2_vlan.ports) || ports=''
    printf '%s\n' "$ports" ;;
 'dev switch0 port 1 get pvid') printf '2\n' ;;
 'dev switch0 port 2 get link'|'dev switch0 port 3 get link')
    if [ "$outcome" = cable-connected ]; then
        printf 'port:%s link:up speed:1000baseT full-duplex\n' "$4"
    else
        printf 'port:%s link:down\n' "$4"
    fi ;;
 'dev switch0 port 2 get pvid'|'dev switch0 port 3 get pvid')
    port=$(/usr/sbin/uci -q get network.r3g_wan2_vlan.r3g_port) || port=''
    case "$4:$port" in
     2:lan2|3:lan1)
        if [ "$outcome" = wrong-wan2-pvid ]; then printf '1\n'; else printf '3\n'; fi ;;
     *) printf '1\n' ;;
    esac ;;
 *) exit 64 ;;
esac
EOF
chmod 0755 "$SANDBOX/sbin/swconfig"

# Keep SmartDNS unavailable at its active paths until the driver reaches the
# dedicated capability case. The pinned init signatures are stubbed; the real
# helpers render locally using staged UCI. No downloader or nft is installed.
mkdir -m 0700 -- "$SANDBOX/.smartdns-fixture"
mkdir -m 0755 -- "$SANDBOX/etc/smartdns" "$SANDBOX/etc/smartdns/conf.d"
printf 'r3g-smartdns-fixtures-v3\n' > "$SANDBOX/.smartdns-fixture/.ready"
cat > "$SANDBOX/.smartdns-fixture/init" <<'EOF'
#!/bin/sh
# config_get_bool enabled "$section" "enabled"
# config_get port "$section" "port"
# config_get serve_expired "$section" "serve_expired"
# config_get cache_size "$section" "cache_size"
# config_get force_aaaa_soa "$section" "force_aaaa_soa"
# config_get dualstack_ip_selection "$section" "dualstack_ip_selection"
# config_get proxy_server "$section" "proxy_server"
# config_get server_group "$section" "server_group"
# config_get_bool use_proxy "$section" "use_proxy"
# config_list_foreach "$section" "conf_files"
# config_foreach load_server "server"
# config_get set_mark "$section" "set_mark"
# -set-mark $set_mark
printf '%s %s\n' "$0" "$*" >> /tmp/service-calls.log
[ "$(cat /.smartdns-fixture/init.fail)" = 0 ] || exit 9
case "$*" in reload|start|stop|restart) exit 0 ;; *) exit 64 ;; esac
EOF
cat > "$SANDBOX/.smartdns-fixture/binary" <<'EOF'
#!/bin/sh
# Presence probe only; no resolver daemon can run in this fixture.
exit 64
EOF
for helper in filter intercept; do
    install -m 0700 -- "$ROOT/package/r3g-ui/files/usr/sbin/r3g-dns-$helper" \
        "$SANDBOX/.smartdns-fixture/$helper.real"
    cat > "$SANDBOX/.smartdns-fixture/$helper" <<'EOF'
#!/bin/sh
printf '%s%s\n' "$0" "${*:+ $*}" >> /tmp/service-calls.log
case "$0:$#:$*" in
 /usr/sbin/r3g-dns-filter:1:apply) helper=filter ;;
 /usr/sbin/r3g-dns-filter:1:status)
    # DNS reads obtain subscription status after releasing the CGI lock.
    /usr/bin/flock -n -E 73 /var/lock/r3g-ui.lock /bin/sh -c 'exit 0' || exit 65
    exec /.smartdns-fixture/filter.real status ;;
 /usr/sbin/r3g-dns-intercept:0:) helper=intercept ;;
 *) exit 64 ;;
esac
# The parent must hold the product lock while reading the committed UCI and
# rendering. Confirm it with a separate open file description in this child.
/usr/bin/flock -n -E 73 /var/lock/r3g-ui.lock /bin/sh -c 'exit 0'
[ "$?" -eq 73 ] || exit 65
[ "$(cat "/.smartdns-fixture/$helper.fail")" = 0 ] || exit 9
exec "/.smartdns-fixture/$helper.real" "$@"
EOF
done
for name in init filter intercept; do
    printf '0\n' > "$SANDBOX/.smartdns-fixture/$name.fail"
done
cat > "$SANDBOX/.smartdns-fixture/config" <<'EOF'
config smartdns 'main'
 option enabled '0'
EOF
for file in address.conf blacklist-ip.conf custom.conf domain-block.list domain-forwarding.list; do
    printf '# Empty isolated SmartDNS configuration fixture.\n' > "$SANDBOX/etc/smartdns/$file"
done

cat > "$SANDBOX/sbin/wifi" <<'EOF'
#!/bin/sh
printf '%s %s\n' "$0" "$*" >> /tmp/service-calls.log
case "$*" in reload) exit 0 ;; *) exit 64 ;; esac
EOF
cat > "$SANDBOX/sbin/reboot" <<'EOF'
#!/bin/sh
printf '%s %s\n' "$0" "$*" >> /tmp/service-calls.log
exit 0
EOF
cat > "$SANDBOX/usr/bin/logger" <<'EOF'
#!/bin/sh
printf '%s %s\n' "$0" "$*" >> /tmp/service-calls.log
exit 0
EOF
cat > "$SANDBOX/sbin/logread" <<'EOF'
#!/bin/sh
case "$*" in
 '-l 150') printf '%s\n' 'CGI fixture log: no host syslog was read.' 'CGI fixture log: synthetic line 2.' ;;
 *) exit 64 ;;
esac
EOF
cat > "$SANDBOX/bin/ubus" <<'EOF'
#!/bin/sh
case "$*" in
 '-t 3 call system board {}') printf '%s\n' '{"hostname":"R3G","model":"CGI fixture R3G","board_name":"xiaomi,mi-router-3g","kernel":"fixture","release":{"description":"isolated CGI fixture"}}' ;;
 '-t 3 call system info {}') printf '%s\n' '{"uptime":1234,"localtime":1700000000,"load":[65536,32768,0],"memory":{"total":268435456,"free":134217728}}' ;;
 '-t 3 call service list {"name":"mwan3"}')
    if [ -f /var/run/mwan3/active ]; then
        read -r outcome < /.multiwan-outcome || exit 64
        if [ "$outcome" = missing-wan2-tracker ]; then
            printf '%s\n' '{"mwan3":{"instances":{"track_wan":{"running":true,"pid":1001},"rtmon_ipv4":{"running":true,"pid":1003}}}}'
        else
            printf '%s\n' '{"mwan3":{"instances":{"track_wan":{"running":true,"pid":1001},"track_wan2":{"running":true,"pid":1002},"rtmon_ipv4":{"running":true,"pid":1003}}}}'
        fi
    else
        printf '{}\n'
    fi ;;
 '-t 3 call network.interface.lan status {}') printf '%s\n' '{"up":true,"proto":"static","l3_device":"br-lan","uptime":1200,"ipv4-address":[{"address":"192.168.8.1","mask":24}],"ipv6-address":[]}' ;;
 '-t 3 call network.interface.wan status {}') printf '%s\n' '{"up":true,"proto":"dhcp","l3_device":"eth0.2","uptime":1100,"ipv4-address":[{"address":"203.0.113.2","mask":24}],"ipv6-address":[]}' ;;
 '-t 3 call network.interface dump {}')
    # A fixed netifd snapshot for Multi-WAN preflight. Consult isolated UCI
    # only to decide whether WAN2 exists and which fixture protocol to show.
    # Treat static WAN2 as explicitly down; no live static lease is simulated.
    read -r outcome < /.multiwan-outcome || exit 64
    lan='{"interface":"lan","up":true,"l3_device":"br-lan","ipv4-address":[{"address":"192.168.8.1","mask":24}]}'
    if [ "$outcome" = links-down ]; then
        wan='{"interface":"wan","up":false}'
    else
        wan='{"interface":"wan","up":true,"l3_device":"eth0.2","ipv4-address":[{"address":"203.0.113.2","mask":24}],"route":[{"target":"0.0.0.0","mask":0,"nexthop":"203.0.113.1"}]}'
    fi
    wan2=''
    if [ "$outcome" != wan2-missing ] && /usr/sbin/uci -q get network.wan2 >/dev/null; then
        proto=$(/usr/sbin/uci -q get network.wan2.proto) || exit 64
        case "$outcome:$proto" in
         links-down:*|*:static) wan2='{"interface":"wan2","up":false}' ;;
         wan2-no-default:dhcp) wan2='{"interface":"wan2","up":true,"l3_device":"eth0.3","ipv4-address":[{"address":"198.51.100.2","mask":24}],"route":[]}' ;;
         *:dhcp) wan2='{"interface":"wan2","up":true,"l3_device":"eth0.3","ipv4-address":[{"address":"198.51.100.2","mask":24}],"route":[{"target":"0.0.0.0","mask":0,"nexthop":"198.51.100.1"}]}' ;;
         *:pppoe) wan2='{"interface":"wan2","up":true,"l3_device":"pppoe-wan2","ipv4-address":[{"address":"198.51.100.2","mask":32,"ptpaddress":"198.51.100.1"}],"route":[{"target":"0.0.0.0","mask":0,"nexthop":"0.0.0.0"}]}' ;;
         *) exit 64 ;;
        esac
    fi
    printf '{"interface":[%s,%s%s]}\n' "$lan" "$wan" "${wan2:+,$wan2}" ;;
 '-t 3 call network.interface.wan2 status {}')
    case "$(/usr/sbin/uci -q get network.wan2.proto)" in
     dhcp) proto=dhcp; device=eth0.3; prefix=24 ;;
     pppoe) proto=pppoe; device=pppoe-wan2; prefix=32 ;;
     *) exit 64 ;;
    esac
    printf '{"up":true,"proto":"%s","device":"eth0.3","l3_device":"%s","uptime":50,"ipv4-address":[{"address":"198.51.100.2","mask":%s}],"ipv6-address":[]}\n' "$proto" "$device" "$prefix" ;;
 '-t 3 call network.interface.wan6 status {}') printf '%s\n' '{"up":true,"proto":"dhcpv6","l3_device":"eth0.2","ipv4-address":[],"ipv6-address":[{"address":"2001:db8::2","mask":64}]}' ;;
 *) exit 64 ;;
esac
EOF
chmod 0755 "$SANDBOX/sbin/wifi" "$SANDBOX/sbin/reboot" "$SANDBOX/sbin/logread" \
    "$SANDBOX/usr/bin/logger" "$SANDBOX/bin/ubus"
printf 'MemAvailable:     196608 kB\n' > "$SANDBOX/proc/meminfo"
cat > "$SANDBOX/proc/net/arp" <<'EOF'
IP address       HW type     Flags       HW address            Mask     Device
192.168.8.10     0x1         0x2         02:ab:cd:ef:01:10     *        br-lan
EOF
cat > "$SANDBOX/proc/net/route" <<'EOF'
Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
eth0.2 007100CB 00000000 0001 0 0 0 00FFFFFF 0 0 0
eth0.2 00000000 017100CB 0003 0 0 10 00000000 0 0 0
EOF
cat > "$SANDBOX/proc/net/ipv6_route" <<'EOF'
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000001 00000000 00000000 00000001 eth0.2
EOF
printf '10\n' > "$SANDBOX/proc/sys/net/netfilter/nf_conntrack_count"
printf '16384\n' > "$SANDBOX/proc/sys/net/netfilter/nf_conntrack_max"
for device in eth0.2 eth0.3 br-lan; do
    printf '100000\n' > "$SANDBOX/sys/class/net/$device/statistics/rx_bytes"
    printf '200000\n' > "$SANDBOX/sys/class/net/$device/statistics/tx_bytes"
done
printf '0 02:00:00:00:00:10 192.168.8.10 fixture-client *\n' > "$SANDBOX/tmp/dhcp.leases"
printf 'ready\n' > "$SANDBOX/.fixture-ready"

printf '%s\n' 'Running application-layer CGI tests in chroot; TLS, uhttpd, real services and actual power-loss durability are NOT tested.'
/usr/bin/env -i PATH="$PATH" LC_ALL=C /usr/bin/python3 -I -B "$ROOT/tests/test_cgi.py" "$SANDBOX"
