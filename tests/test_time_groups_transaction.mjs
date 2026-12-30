// SPDX-License-Identifier: GPL-2.0-only
// Host regression for the extracted C save flow with real json-c. All router
// paths, UCI dependencies and firewall commands are handled by test doubles.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const src = fileURLToPath(new URL('../package/r3g-ui/src/', import.meta.url));
const load = name => fs.readFileSync(path.join(src, name), 'utf8').replaceAll('\r\n', '\n');

function definitions(file, names) {
  const source = load(file);
  return names.split(' ').map(name => {
    const match = source.match(new RegExp(`^(?:static )?[\\w *]+\\b${name}\\([^;{}]*\\)\\s*\\{[\\s\\S]*?^\\}`, 'm'));
    assert.ok(match, `Missing C definition: ${name}`);
    return match[0];
  }).join('\n');
}

function line(file, pattern) {
  const match = load(file).match(pattern);
  assert.ok(match, `Missing C declaration: ${pattern}`);
  return match[0];
}

function fixtureSource() {
  return String.raw`
#include "r3g.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

${line('config.c', /^#define MAX_NAT_POLICY_NAME .+$/m)}
${line('config.c', /^#define RELOAD_TIMEOUT .+$/m)}
${line('config.c', /^static const char \*const group_document_keys\[\] = .+$/m)}
${line('upnp.inc', /^#define UPNP_CONFIG .+$/m)}
${['TIME_GROUP_FILE', 'TIME_GROUP_CANDIDATE', 'MAX_TIME_GROUPS'].map(name =>
    line('time_groups.inc', new RegExp(`^#define ${name} .+$`, 'm'))).join('\n')}

${definitions('validate.c', 'v_clean_string')}
${definitions('config.c', 'fail invalid object_keys string_value string_field nat_policy_array nat_policy_name nat_policy_name_index')}
${definitions('time_groups.inc', 'time_group_minutes time_group_days time_groups_validate time_group_keep_reference time_group_keep_json_refs')}

static const char old_doc[] = "{ \"groups\": [{\"name\":\"night\",\"days\":[\"1\"],\"start\":\"18:00\",\"end\":\"23:00\"}] }\n";
static const char request[] = "{ \"groups\": [{\"name\":\"night\",\"days\":[\"2\", \"4\"],\"start\":\"21:00\",\"end\":\"24:00\"}] }\n";
static const char new_doc[] = "{\"groups\":[{\"name\":\"night\",\"days\":[\"2\",\"4\"],\"start\":\"21:00\",\"end\":\"24:00\"}]}";
static char saved[sizeof(old_doc) + sizeof(new_doc)], candidate[sizeof(new_doc)];
static char calls[32];
static size_t call_count;

enum fault { NONE, CHECK_REJECTED, RELOAD_FAILED, STAGE_BEFORE_RENAME, STAGE_AFTER_RENAME, CLEANUP_FAILED };
struct testcase {
    const char *name;
    enum fault fault;
    bool referenced, remove_group, committed, left_candidate;
    int status;
    const char *code, *sequence;
};
/* Runtime dir, Atomic candidate write, Check, Unlink, persistent Dir,
 * Persistent write, Sync, reLoad. */
static const struct testcase cases[] = {
    {"referenced", NONE, true, false, true, false, 0, "", "RACUDPSL"},
    {"check-rejected", CHECK_REJECTED, true, false, false, false, 500, "time_groups_check_failed", "RACU"},
    {"reload-failed", RELOAD_FAILED, true, false, true, false, 500, "reload_failed_committed", "RACUDPSL"},
    {"unreferenced", NONE, false, false, true, false, 0, "", "DPS"},
    {"reference-removed", NONE, true, true, false, false, 409, "time_group_in_use", ""},
    {"stage-before-rename", STAGE_BEFORE_RENAME, true, false, false, false, 500, "time_groups_stage_failed", "RAU"},
    {"stage-after-rename", STAGE_AFTER_RENAME, true, false, false, false, 500, "time_groups_stage_failed", "RAU"},
    {"cleanup-failed", CLEANUP_FAILED, true, false, false, true, 500, "time_groups_cleanup_failed", "RACU"},
};
static const struct testcase *scenario;

static void record(char event) {
    assert(call_count < sizeof(calls) - 1);
    calls[call_count++] = event;
    calls[call_count] = '\0';
}

struct uci_context;
struct uci_package;
static bool path_exists(const char *file) {
    assert(!strcmp(file, "/etc/config/upnpd"));
    return false;
}
static struct uci_package *load_package(struct uci_context *ctx, const char *name, struct api_error *e) {
    (void)ctx; (void)name; (void)e;
    assert(0 && "unexpected UCI package lookup");
    return NULL;
}
static void *uci_lookup_section(struct uci_context *ctx, struct uci_package *pkg, const char *name) {
    (void)ctx; (void)pkg; (void)name;
    assert(0 && "unexpected UCI section lookup");
    return NULL;
}
static json_object *upnp_read_settings(struct uci_context *ctx, struct api_error *e) {
    (void)ctx; (void)e;
    assert(0 && "unexpected UPnP read");
    return NULL;
}
static bool cl_keep_refs(const char *kind, json_object *groups, bool *reload, struct api_error *e) {
    assert(!strcmp(kind, "time"));
    (void)groups; (void)reload; (void)e;
    return true;
}
static bool mac_access_keep_time_refs(json_object *groups, bool *reload, struct api_error *e) {
    (void)groups; (void)reload; (void)e;
    return true;
}
static bool time_group_keep_dhcp_refs(struct uci_context *ctx, json_object *groups, bool *reload, struct api_error *e) {
    (void)ctx; (void)groups; (void)reload; (void)e;
    return true;
}
static json_object *read_nat_policies(struct api_error *e) {
    (void)e;
    return json_tokener_parse(scenario->referenced
        ? "{\"rules\":[{\"enabled\":false,\"time_group\":\"night\"}]}"
        : "{\"rules\":[{\"enabled\":true}]}");
}

static bool runtime_directory(void) {
    record('R');
    return true;
}
static bool private_directory(const char *dir, const char *parent) {
    record('D');
    assert(!strcmp(dir, "/etc/r3g-ui") && !strcmp(parent, "/etc"));
    assert(!candidate[0] && !strcmp(saved, old_doc));
    return true;
}
static bool sync_directory(const char *dir) {
    record('S');
    assert(!strcmp(dir, "/etc/r3g-ui"));
    assert(!candidate[0] && !strcmp(saved, new_doc));
    return true;
}
bool write_atomic(const char *file, const char *bytes, size_t length, unsigned mode) {
    assert(mode == 0600 && length == sizeof(new_doc) - 1);
    assert(!memcmp(bytes, new_doc, length));
    assert(!candidate[0] && !strcmp(saved, old_doc));
    if (!strcmp(file, "/tmp/r3g-ui/time-groups.candidate")) {
        record('A');
        if (scenario->fault == STAGE_BEFORE_RENAME) return false;
        memcpy(candidate, bytes, length);
        candidate[length] = '\0';
        return scenario->fault != STAGE_AFTER_RENAME;
    }
    assert(!strcmp(file, "/etc/r3g-ui/time-groups.json"));
    record('P');
    memcpy(saved, bytes, length);
    saved[length] = '\0';
    return true;
}
static int fixture_unlink(const char *file) {
    assert(!strcmp(file, "/tmp/r3g-ui/time-groups.candidate"));
    record('U');
    assert(!strcmp(saved, old_doc));
    if (scenario->fault == CLEANUP_FAILED) { errno = EIO; return -1; }
    if (!candidate[0]) { errno = ENOENT; return -1; }
    candidate[0] = '\0';
    return 0;
}
int run_command(const char *const argv[], char *out, size_t capacity, unsigned timeout) {
    assert(!out && !capacity && timeout == RELOAD_TIMEOUT);
    if (!strcmp(argv[0], "/bin/sh")) {
        record('C');
        assert(!strcmp(argv[1], "-c") && !argv[3]);
        assert(!strcmp(argv[2], "R3G_TIME_GROUP_CANDIDATE=1 exec /sbin/fw4 check"));
        assert(!strcmp(candidate, new_doc) && !strcmp(saved, old_doc));
        return scenario->fault == CHECK_REJECTED ? 1 : 0;
    }
    record('L');
    assert(!strcmp(argv[0], "/sbin/fw4") && !strcmp(argv[1], "reload") && !argv[2]);
    assert(!candidate[0] && !strcmp(saved, new_doc));
    return scenario->fault == RELOAD_FAILED ? 1 : 0;
}

#define unlink fixture_unlink
${definitions('config.c', 'unlink_known save_json')}
${definitions('time_groups.inc', 'time_groups_keep_refs time_groups_precheck set_time_groups')}
#undef unlink

int main(int argc, char **argv) {
    assert(argc == 2);
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
        if (!strcmp(argv[1], cases[i].name)) { scenario = &cases[i]; break; }
    }
    assert(scenario);
    strcpy(saved, old_doc);
    struct api_error err = {0};
    const char *input = scenario->remove_group ? "{\"groups\":[]}" : request;
    json_object *body = parse_json_request(input, strlen(input));
    assert(body);
    json_object *result = set_time_groups(NULL, body, &err);
    assert(err.status == scenario->status && !strcmp(err.code, scenario->code));
    if (scenario->status) assert(!result);
    else assert(result && jbool(result, "applied", false));
    if (strcmp(calls, scenario->sequence)) {
        fprintf(stderr, "Expected operations %s, got %s\n", scenario->sequence, calls);
        return 1;
    }
    assert(!strcmp(saved, scenario->committed ? new_doc : old_doc));
    assert(!strcmp(candidate, scenario->left_candidate ? new_doc : ""));
    json_object_put(result);
    json_object_put(body);
    return 0;
}`;
}

test('time group transaction with real json-c', async t => {
  const win = process.platform === 'win32';
  const tools = path.join(process.env.LOCALAPPDATA || '', 'Temp/opencode/r3g-tools');
  const prefix = path.join(tools, 'staging-win');
  const compiler = win ? path.join(tools, 'zig-x86_64-windows-0.14.1/zig.exe') : 'cc';
  const library = path.join(prefix, 'lib/libjson-c.a');
  const pkg = !win && spawnSync('pkg-config', ['--cflags', '--libs', 'json-c'], { encoding: 'utf8' });
  if (win ? !fs.existsSync(compiler) || !fs.existsSync(library)
    : pkg.status !== 0 || spawnSync(compiler, ['--version']).status !== 0) {
    return t.skip('Requires an existing host C compiler and real json-c development library.');
  }

  const temp = win ? path.dirname(tools) : os.tmpdir();
  const cwd = fs.mkdtempSync(path.join(temp, 'r3g-time-groups-'));
  const file = path.join(cwd, 'fixture.c');
  const exe = path.join(cwd, win ? 'fixture.exe' : 'fixture');
  const run = (cmd, args) => {
    const result = spawnSync(cmd, args, { cwd, encoding: 'utf8', timeout: 90000, windowsHide: true });
    assert.ifError(result.error);
    assert.equal(result.status, 0, `${cmd} (${result.signal ?? 'exit'}):\n${result.stdout}${result.stderr}`);
  };
  try {
    fs.writeFileSync(file, fixtureSource());
    const flags = ['-std=c99', '-Wall', '-Wextra', '-Werror', '-I', src, file,
      path.join(src, 'request.c'), path.join(src, 'json_util.c'), '-o', exe];
    if (win) run(compiler, ['cc', '-target', 'x86_64-windows-gnu', ...flags, '-I', path.join(prefix, 'include'), library]);
    else run(compiler, [...flags, ...pkg.stdout.trim().split(/\s+/)]);
    for (const [scenario, description] of [
      ['referenced', 'checks the 0600 candidate with the override before committing the same bytes and reloading'],
      ['check-rejected', 'removes the candidate and preserves the old document when fw4 check fails'],
      ['reload-failed', 'returns reload_failed_committed and leaves the new document when reload fails'],
      ['unreferenced', 'commits without staging, checking or reloading when there is no saved reference'],
      ['reference-removed', 'rejects deletion of a group referenced by a saved disabled NAT rule'],
      ['stage-before-rename', 'handles a failed stage when there is no candidate to remove'],
      ['stage-after-rename', 'removes the candidate after a failed stage that already renamed it'],
      ['cleanup-failed', 'blocks the commit when an existing candidate cannot be removed'],
    ]) await t.test(description, () => run(exe, [scenario]));
  } finally {
    for (const output of [file, exe, path.join(cwd, 'fixture.pdb')]) {
      if (fs.existsSync(output)) fs.unlinkSync(output);
    }
    if (!fs.readdirSync(cwd).length) fs.rmdirSync(cwd);
  }
});
