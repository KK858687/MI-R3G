// SPDX-License-Identifier: GPL-2.0-only
// Host-only tests of the actual ACL builders. No UCI, daemon, CGI or router files.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const src = fileURLToPath(new URL('../package/r3g-ui/src/', import.meta.url));
const load = name => fs.readFileSync(path.join(src, name), 'utf8').replaceAll('\r\n', '\n');
const upnp = load('upnp.inc');
const config = load('config.c');
const groups = load('time_groups.inc');
const functions = (source, names) => names.split(' ').map(name => {
  const match = source.match(new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{[\\s\\S]*?^\\}`, 'm'));
  assert.ok(match, `Missing C definition: ${name}`);
  return match[0];
}).join('\n');

test('UPnP retains WAN1 default and permits only explicit static WAN2 service selection', () => {
  const read = functions(upnp, 'upnp_read_settings');
  assert.match(read, /uci_lookup_option\(ctx, config, "config_file"\)/);
  assert.match(read, /strcmp\(option\(ctx, config, "external_iface", ""\), "wan"\)/);
  assert.match(read, /strcmp\(option\(ctx, config, "internal_iface", ""\), "lan"\)/);
  const tick = functions(upnp, 'upnp_tick');
  assert.match(tick, /ubus_call\("network\.interface\.wan", "status"\)/);
  assert.doesNotMatch(tick, /wan2|mwan3/);
  const html = load('../files/www/index.html');
  assert.match(html, /id="upnp-line-help">[^<]*WAN1[^<]*WAN2[^<]*全天静态例外[^<]*显式选择 WAN2 UPnP 服务[^<]*不会被透明转到 WAN2/);
  assert.match(html, /id="upnp-detection-help">[^<]*每 5 分钟[^<]*原 WAN 接口状态/);
  assert.doesNotMatch(html, /id="upnp-default-line"/);
  const select = html.match(/<select id="upnp-policy-line"[^>]*>(.*?)<\/select>/);
  assert(select, 'The real policy editor must retain its explicit service selector.');
  assert.deepEqual([...select[1].matchAll(/value="([^"]*)"/g)].map(match => match[1]), ['wan', 'wan2']);
  const validate = functions(upnp, 'upnp_validate');
  assert.match(validate, /strcmp\(line, "wan"\) \|\|/);
  assert.match(validate, /strcmp\(line, "wan"\) && strcmp\(line, "wan2"\)/);
  assert.match(validate, /!strcmp\(line, "wan2"\) && \*schedule/);
  assert.match(functions(upnp, 'upnp_wan28_hosts'), /Overlapping WAN1\/WAN2 mapping policies are ambiguous/);
  const lifecycle = load('upnp25_lifecycle.inc');
  assert.match(lifecycle, /U25_GUARD/);
  assert.match(lifecycle, /flock\(fd, LOCK_EX \| LOCK_NB\)/);
  assert.match(lifecycle, /upnp_wan28_hosts\(&selected/);
});

test('UPnP timer sends a short-lived snapshot independently of WAN and weekly restart options', () => {
  const tick = functions(upnp, 'upnp_tick');
  const refresh = functions(upnp, 'upnp_refresh_acl');
  assert.match(tick, /if \(!timed && !detection && !jbool\(settings, "scheduled_restart"/);
  assert.match(tick, /if \(timed\) upnp_refresh_acl\(ctx, settings\);/);
  assert.match(tick, /upnp_service\("restart"\)/);
  assert.match(tick, /upnp_worker_due\("wan"/);
  assert.match(tick, /span = 5 \* 60000LL/);
  assert.match(functions(upnp, 'upnp_read_settings'), /json_object_object_del\(out, "line_interval"\)/);
  assert.match(refresh, /read_time_groups\(&error\)/);
  assert.match(refresh, /snapshot \? snapshot : "ACL 0\\n"/);
  assert.match(refresh, /!strcmp\(mask, option\(ctx, owner, "lan_mask"/);
  assert.match(refresh, /path_exists\(UPNP_GRANTS\) && upnp_service\("running"\) == 1 && !upnp_clear_orphans\(\)/);
  assert.match(refresh, /write_atomic\(UPNP_GRANTS[\s\S]+upnp_request\(&sock/);
  assert.match(refresh, /else if \(!snapshot && marked && !unlink_known\(UPNP_GRANTS\)\)/);
  assert.doesNotMatch(refresh, /write_atomic\(UPNP_CONFIG|upnp_service\("(?:restart|stop|start)"\)|unlink\(UPNP_LEASE/);
  const cleanup = functions(upnp, 'upnp_clear_orphans');
  assert.match(cleanup, /return upnp25_command\("--upnp25-stopped"\) == 0 && unlink_known\(UPNP_GRANTS\)/);
  assert.doesNotMatch(cleanup, /flush chain|run_command\(/,
    'Cleanup requires the current lifetime/dirty/empty-chain protocol, not old blind flushing.');
  assert.match(functions(upnp, 'set_upnp'), /upnp_check_time_refs/);
  assert.doesNotMatch(functions(upnp, 'upnp_read_settings'), /time_group_ref_valid|read_time_groups/);
});

test('UPnP native ACL bytes and expiry for empty, timed, overlapping, overnight and mixed policies', t => {
  const win = process.platform === 'win32';
  const tools = path.join(process.env.LOCALAPPDATA || '', 'Temp/opencode/r3g-tools');
  const prefix = path.join(tools, 'staging-win');
  const compiler = win ? path.join(tools, 'zig-x86_64-windows-0.14.1/zig.exe') : 'cc';
  const lib = path.join(prefix, 'lib/libjson-c.a');
  const pkg = !win && spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
  if (win ? !fs.existsSync(compiler) || !fs.existsSync(lib) : pkg.status !== 0 || spawnSync(compiler, ['--version']).status !== 0)
    return t.skip('Requires a host compiler and real json-c development library.');
  const cwd = fs.mkdtempSync(path.join(win ? path.dirname(tools) : os.tmpdir(), 'r3g-upnp-scheduling-'));
  const exe = path.join(cwd, win ? 'acl.exe' : 'acl');
  const run = (file, args) => {
    const result = spawnSync(file, args, { cwd, timeout: 90000, encoding: 'utf8', windowsHide: true });
    assert.ifError(result.error);
    assert.equal(result.status, 0, `${file}: ${result.stdout}\n${result.stderr}`);
  };
  const harness = String.raw`
#include "r3g.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdarg.h>
/* Windows lacks open_memstream. Keep all output in bounded memory. */
struct stream {char *buffer; size_t *len;};
static struct stream *memory_open(char **buf, size_t *len) {
    struct stream *s = calloc(1, sizeof(*s));
    assert(s && (*buf = calloc(1, 131072)));
    s->buffer = *buf; s->len = len; *len = 0; return s;
}
static int memory_write(struct stream *s, const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    int n = vsnprintf(s->buffer + *s->len, 131072 - *s->len, format, ap);
    va_end(ap);
    assert(n >= 0 && *s->len + n < 131072);
    *s->len += n; return n;
}
#define FILE struct stream
#define open_memstream memory_open
#define fprintf memory_write
#define fputs(str, fp) memory_write(fp, "%s", str)
#define fclose(fp) (free(fp), 0)
#define localtime_r(t, tm) (gmtime_s(tm, t) == 0 ? (tm) : NULL)
#else
#include <arpa/inet.h>
#define localtime_r gmtime_r
#endif
${config.match(/^#define MAX_NAT_POLICY_(?:NAME|ADDRESSES) .+$/gm).join('\n')}
${groups.match(/^#define MAX_TIME_GROUPS .+$/m)[0]}
${upnp.slice(upnp.indexOf('#define UPNP_CONFIG '), upnp.indexOf('static bool upnp_installed'))}
static bool invalid(struct api_error *e, const char *msg) { (void)msg; e->status = 400; return false; }
${functions(load('json_util.c'), 'jget jstr jbool has_key')}
${functions(load('validate.c'), 'v_ipv4 v_clean_string')}
${functions(config, 'object_keys string_value string_field bool_field ipv4_number ipv4_unicast nat_policy_array nat_policy_name nat_policy_name_index')}
${config.slice(config.indexOf('struct nat_policy_interval {'), config.indexOf('static bool nat_policy_normalize_addresses('))}
${functions(groups, 'time_group_minutes time_group_days time_group_active')}
${functions(upnp, 'upnp_port_range upnp_ipv4_range upnp_time_valid upnp_restart_days_valid upnp_remark upnp_all_lan upnp_validate upnp_timed_policies')}
${functions(upnp, 'upnp_compare_ranges upnp_merge_hosts upnp_write_acl upnp_write_subnets upnp_collect_hosts upnp_build_acl upnp_wan28_hosts upnp_build_config upnp_covers upnp_active_policies upnp_acl_snapshot')}

static const struct upnp_range bounds[] = {{0xc0a80102, 0xc0a8010f}};
static struct api_error error;
static json_object *settings, *ipgroups, *document, *policies;
static char *base(void) {
    char *data = NULL; size_t size = 0;
    FILE *out = open_memstream(&data, &size);
    assert(upnp_validate(settings, false, &error));
    assert(upnp_build_config(out, settings, ipgroups, bounds, 1, "192.168.1.1", "255.255.255.0",
                             upnp_timed_policies(policies), &error));
    assert(fclose(out) == 0 && size == strlen(data));
    assert(strstr(data, "option external_iface 'wan'\n\toption internal_iface 'lan'"));
    assert(strstr(data, "option int_addr '0.0.0.0/0'"));
    return data;
}
static char *at(time_t now) {
    return upnp_acl_snapshot(settings, ipgroups, document, bounds, 1, now, &error);
}
static void rejected_config(void) {
    char *data = NULL; size_t size = 0;
    FILE *out = open_memstream(&data, &size);
    assert(out);
    assert(!upnp_build_config(out, settings, ipgroups, bounds, 1, "192.168.1.1", "255.255.255.0",
                             upnp_timed_policies(policies), &error));
    assert(fclose(out) == 0); free(data);
}
int main(void) {
    const time_t monday = 1704067200, start = monday + 8 * 3600, end = monday + 18 * 3600;
    settings = json_tokener_parse("{\"enabled\":true,\"excluded_ports\":[\"8080\"],\"allowed_start\":\"192.168.1.2\","
        "\"allowed_end\":\"192.168.1.15\",\"default_line\":\"wan\",\"line_detection\":false,"
        "\"scheduled_restart\":false,\"restart_day\":\"1\",\"restart_time\":\"04:00\",\"policies\":[]}");
    document = json_tokener_parse("{\"groups\":[{\"name\":\"day\",\"days\":[\"1\"],\"start\":\"08:00\",\"end\":\"18:00\"},"
        "{\"name\":\"night\",\"days\":[\"1\"],\"start\":\"18:00\",\"end\":\"01:00\"}]}");
    ipgroups = json_tokener_parse("[{\"name\":\"lan\",\"addresses\":[\"192.168.1.4-192.168.1.7\",\"192.168.2.0/24\"]}]");
    policies = jget(settings, "policies");
    json_object_object_add(settings, "line_interval", json_object_new_int(5));
    assert(!upnp_validate(settings, false, &error));
    json_object_object_del(settings, "line_interval");
    char *data = base(); assert(strstr(data, "option action 'allow'")); free(data);
    json_object *day = json_tokener_parse("{\"name\":\"dayRule\",\"group\":\"lan\",\"line\":\"wan\",\"remark\":\"\","
        "\"addresses\":[\"192.168.1.3\"],\"time_group\":\"day\"}");
    json_object_array_add(policies, day);
    json_object_object_add(day, "line", json_object_new_string("wan2"));
    assert(!upnp_validate(settings, false, &error) && !upnp_validate(settings, true, &error));
    json_object_object_add(day, "time_group", json_object_new_string(""));
    assert(upnp_validate(settings, false, &error) && upnp_validate(settings, true, &error));
    struct upnp_hosts selected;
    assert(upnp_wan28_hosts(&selected, settings, ipgroups, bounds, 1, &error) && selected.count > 0);
    json_object_object_add(settings, "default_line", json_object_new_string("wan2"));
    assert(!upnp_validate(settings, false, &error) && !upnp_validate(settings, true, &error));
    json_object_object_add(day, "line", json_object_new_string("wan"));
    assert(!upnp_validate(settings, false, &error) && !upnp_validate(settings, true, &error));
    json_object_object_add(settings, "default_line", json_object_new_string("wan"));
    json_object_object_add(day, "time_group", json_object_new_string("day"));
    data = base(); assert(!strstr(data, "option action 'allow'")); free(data);
    assert(!at(monday - 1) && !at(start - 1) && !at(end) && !at(start + 86400));
    assert(!at((time_t)UINT32_MAX));
    assert(!upnp_acl_snapshot(settings, ipgroups, NULL, bounds, 1, start, &error));
    data = at(start);
    assert(data && !strcmp(data, "ACL 1704096025\ndeny 8080-8080 0.0.0.0/0 0-65535\n"
        "allow 1024-65535 192.168.1.3/32 0-65535\nallow 1024-65535 192.168.1.4/30 0-65535\n"
        "deny 0-65535 0.0.0.0/0 0-65535\n")); free(data);
    data = at(end - 4); assert(data && !strncmp(data, "ACL 1704132000\n", 15)); free(data);
    json_object *night = json_tokener_parse("{\"name\":\"nightRule\",\"group\":\"\",\"line\":\"wan\",\"remark\":\"\","
        "\"addresses\":[\"192.168.1.0/29\"],\"time_group\":\"night\"}");
    json_object_array_add(policies, night);
    data = at(end - 4); assert(data && !strncmp(data, "ACL 1704132021\n", 15)); free(data);
    data = at(monday + 86400); assert(data && strstr(data, "192.168.1.2/31")); free(data);
    assert(!at(monday + 90000));
    json_object_object_del(night, "time_group");
    data = base(); assert(strstr(data, "option int_addr '192.168.1.2/31'")); free(data);
    assert(!at(start)); /* timed rule is fully covered by an unconditional allow */
    json_object_object_add(night, "time_group", json_object_new_string(""));
    json_object_object_add(night, "addresses", json_tokener_parse("[\"192.168.1.10\"]"));
    data = base(); assert(strstr(data, "192.168.1.10/32") && !strstr(data, "192.168.1.3/32")); free(data);
    data = at(start); assert(data && strstr(data, "192.168.1.10/32") && strstr(data, "192.168.1.3/32")); free(data);
    json_object_object_add(day, "time_group", json_object_new_string("missing"));
    assert(!at(start));
    json_object_object_add(day, "time_group", json_object_new_string("day"));
    json_object_object_add(day, "addresses", json_tokener_parse("[\"192.168.1.8-192.168.1.11\"]"));
    assert(upnp_validate(settings, false, &error));
    data = at(start); assert(data && strstr(data, "192.168.1.8/30")); free(data);
    json_object_object_add(day, "addresses", json_tokener_parse("[\"192.168.1.8\",\"192.168.1.9\"]"));
    assert(!upnp_validate(settings, false, &error) && upnp_validate(settings, true, &error));
    json_object_object_add(day, "addresses", json_tokener_parse("[]"));
    json_object_object_add(day, "time_group", json_object_new_boolean(1));
    assert(!upnp_validate(settings, false, &error));
    json_object_object_add(day, "time_group", json_object_new_string("day"));
    json_object_object_add(day, "addresses", json_tokener_parse("[\"192.168.1.8-192.168.1.11\"]"));
    json_object *wan2 = json_tokener_parse("{\"name\":\"wan2Rule\",\"group\":\"\",\"line\":\"wan2\",\"remark\":\"\","
        "\"addresses\":[\"192.168.1.14\"],\"time_group\":\"\"}");
    json_object_array_add(policies, wan2);
    assert(upnp_validate(settings, false, &error));
    assert(upnp_wan28_hosts(&selected, settings, ipgroups, bounds, 1, &error));
    assert(selected.count == 1 && selected.ranges[0].first == 0xc0a8010e && selected.ranges[0].last == 0xc0a8010e);
    data = base(); assert(strstr(data, "192.168.1.14/32")); free(data);
    data = at(start); assert(data && strstr(data, "192.168.1.14/32")); free(data);
    json_object_object_add(wan2, "addresses", json_tokener_parse("[\"192.168.1.9\"]"));
    assert(upnp_validate(settings, false, &error));
    assert(!upnp_wan28_hosts(&selected, settings, ipgroups, bounds, 1, &error));
    rejected_config();
    json_object_object_add(wan2, "addresses", json_tokener_parse("[\"192.168.2.14\"]"));
    assert(!upnp_wan28_hosts(&selected, settings, ipgroups, bounds, 1, &error));
    rejected_config();
    json_object_object_add(wan2, "time_group", json_object_new_string("day"));
    assert(!upnp_validate(settings, false, &error) && !upnp_validate(settings, true, &error));
    json_object_put(settings); json_object_put(document); json_object_put(ipgroups);
    return 0;
}`;
  const file = path.join(cwd, 'acl.c');
  fs.writeFileSync(file, harness);
  const flags = ['-std=c99', '-Wall', '-Wextra', '-Werror', '-I', src, file, '-o', exe];
  if (win) run(compiler, ['cc', '-target', 'x86_64-windows-gnu', ...flags, '-I', path.join(prefix, 'include'), lib, '-lws2_32']);
  else run(compiler, [...flags, ...pkg.stdout.trim().split(/\s+/)]);
  run(exe, []);
  fs.unlinkSync(file);
  fs.unlinkSync(exe);
  if (win && fs.existsSync(path.join(cwd, 'acl.pdb'))) fs.unlinkSync(path.join(cwd, 'acl.pdb'));
  if (fs.readdirSync(cwd).length === 0) fs.rmdirSync(cwd);
});
