// SPDX-License-Identifier: GPL-2.0-only
// The actual account module and parser run against real json-c. Reuse the
// closed memory filesystem; no production CGI/service or host /etc is used.
import { test } from 'node:test';
import { fixtureSource, runVpnAccountsFixture } from './test_vpn_accounts.mjs';

const cString = text => JSON.stringify(text);
const secret = 'ACCOUNT_PRIVATE_WRITE_ONLY';
const account = (name, extra = {}) => ({ name, username: 'login-user', password: secret, start: null, expires: null, ...extra });
const document = row => JSON.stringify({ accounts: [row] });
const validNames = ['', ' ', '  中文名称  ', 'x'.repeat(64), '汉'.repeat(21) + 'a', '𠀀'.repeat(16),
  '"标签\\: # /etc/not-a-path', '\u00a0\u07ff\u0800\ud7ff\ue000\u{10ffff}'];
const invalidNames = [null, false, true, 0, 1.5, [], {}, 'x'.repeat(65), '汉'.repeat(22), '汉'.repeat(21) + 'ab', '𠀀'.repeat(17),
  ...Array.from({ length: 32 }, (_, i) => 'a' + String.fromCharCode(i) + 'b'),
  ...Array.from({ length: 33 }, (_, i) => 'a' + String.fromCharCode(0x7f + i) + 'b')];
const oldId = 'b'.repeat(32);

const additionalSource = String.raw`
static json_object *first_account(json_object *document) {
    assert(document && json_object_array_length(jget(document, "accounts")) >= 1);
    return json_object_array_get_idx(jget(document, "accounts"), 0);
}
static void named_public(json_object *result, size_t count, bool applied, const char *secret) {
    public_result(result, count, applied);
    assert(!strstr(json_object_to_json_string_ext(result, JSON_C_TO_STRING_PLAIN), secret));
}
static void name_roundtrip(void) {
    reset(false);
    const char *text = ${cString(document(account('办公室远程账号', { start: 0, expires: 4102444800 })))};
    json_object *body = parse_json_request(text, strlen(text));
    assert(body);
    char before[R3G_MAX_BODY + 1];
    strcpy(before, json_object_to_json_string_ext(body, JSON_C_TO_STRING_PLAIN));
    struct api_error err = {0};
    json_object *out = vpn_accounts_set(body, &authenticated, &err);
    assert(out && !err.status && !locked);
    named_public(out, 1, true, ${cString(secret)});
    json_object *row = first_account(out);
    assert(!strcmp(jstr(row, "name"), "办公室远程账号") && !strcmp(jstr(row, "username"), "login-user"));
    assert(json_object_get_int64(jget(row, "start")) == 0 && json_object_get_int64(jget(row, "expires")) == 4102444800LL);
    assert(!strcmp(before, json_object_to_json_string_ext(body, JSON_C_TO_STRING_PLAIN)));
    char id[33]; strcpy(id, jstr(row, "id"));
    json_object_put(body); json_object_put(out);

    json_object *saved = stored(); row = first_account(saved);
    assert(json_object_object_length(row) == 6 && !strcmp(jstr(row, "name"), "办公室远程账号") &&
        !strcmp(jstr(row, "username"), "login-user") && !strcmp(jstr(row, "password"), ${cString(secret)}));
    json_object_put(saved);
    out = vpn_accounts_get(&err);
    assert(out && !err.status); named_public(out, 1, false, ${cString(secret)});
    assert(!strcmp(jstr(first_account(out), "id"), id) && !strcmp(jstr(first_account(out), "name"), "办公室远程账号"));
    json_object_put(out);
    char query[64]; assert(snprintf(query, sizeof(query), "{\"id\":\"%s\"}", id) > 0);
    out = reveal(query, &authenticated, 0, "");
    assert(!strcmp(jstr(out, "password"), ${cString(secret)}) && !has_key(out, "name") && !has_key(out, "username"));
    json_object_put(out);
    assert(committed == 1 && mkdir_calls == 1 && chmod_calls == 1 && lock_calls == unlock_calls);
}
static void name_legacy(void) {
    reset(true);
    struct stat before = nodes[STORE].st;
    struct api_error err = {0};
    json_object *out = vpn_accounts_get(&err);
    assert(out && !err.status); named_public(out, 1, false, old_password);
    assert(!strcmp(jstr(first_account(out), "name"), "") && !strcmp(jstr(first_account(out), "username"), "old"));
    json_object_put(out);
    no_mutation(); same_original();
    assert(va_same_file(&before, &nodes[STORE].st) && !random_calls && !maintenance_calls);
    out = reveal("{\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}", &authenticated, 0, "");
    assert(!strcmp(jstr(out, "password"), old_password)); json_object_put(out);
    no_mutation(); same_original();

    out = submit(${cString(document({ id: oldId, username: 'renamed-login', start: null, expires: null }))}, 0, "");
    named_public(out, 1, true, old_password);
    assert(!strcmp(jstr(first_account(out), "name"), "")); json_object_put(out);
    json_object *saved = stored();
    assert(has_key(first_account(saved), "name") && !strcmp(jstr(first_account(saved), "name"), "") &&
        !strcmp(jstr(first_account(saved), "username"), "renamed-login") &&
        !strcmp(jstr(first_account(saved), "password"), old_password));
    json_object_put(saved);
    out = submit(${cString(document({ id: oldId, name: '原有中文名称', username: 'renamed-login', start: null, expires: null }))}, 0, "");
    json_object_put(out);
    out = submit(${cString(document({ id: oldId, username: 'login-changed-again', start: null, expires: null }))}, 0, "");
    named_public(out, 1, true, old_password);
    assert(!strcmp(jstr(first_account(out), "name"), "原有中文名称") &&
        !strcmp(jstr(first_account(out), "username"), "login-changed-again")); json_object_put(out);
    saved = stored();
    assert(!strcmp(jstr(first_account(saved), "name"), "原有中文名称") &&
        !strcmp(jstr(first_account(saved), "password"), old_password)); json_object_put(saved);
    out = submit(${cString(document({ id: oldId, name: '', username: 'login-changed-again', start: null, expires: null }))}, 0, "");
    assert(!strcmp(jstr(first_account(out), "name"), "")); json_object_put(out);
    saved = stored();
    assert(!strcmp(jstr(first_account(saved), "name"), "") &&
        !strcmp(jstr(first_account(saved), "password"), old_password)); json_object_put(saved);
}
static void name_stable_ids(void) {
    reset(false);
    json_object *out = submit(${cString(JSON.stringify({ accounts: [account('名称甲', { username: 'first', password: '1' }), account('名称乙', { username: 'second', password: '2' })] }))}, 0, "");
    char first[33], second[33], body[512];
    strcpy(first, jstr(first_account(out), "id"));
    strcpy(second, jstr(json_object_array_get_idx(jget(out, "accounts"), 1), "id")); json_object_put(out);
    int length = snprintf(body, sizeof(body), "{\"accounts\":[{\"id\":\"%s\",\"username\":\"first\",\"start\":null,\"expires\":null},{\"id\":\"%s\",\"username\":\"second\",\"start\":null,\"expires\":null}]}", second, first);
    assert(length > 0 && (size_t)length < sizeof(body));
    out = submit(body, 0, "");
    assert(!strcmp(jstr(first_account(out), "id"), second) && !strcmp(jstr(first_account(out), "name"), "名称乙"));
    assert(!strcmp(jstr(json_object_array_get_idx(jget(out, "accounts"), 1), "name"), "名称甲")); json_object_put(out);
    json_object *saved = stored();
    assert(!strcmp(jstr(first_account(saved), "password"), "2") &&
        !strcmp(jstr(json_object_array_get_idx(jget(saved, "accounts"), 1), "password"), "1")); json_object_put(saved);

    out = submit("{\"accounts\":[{\"username\":\"first\",\"password\":\"3\",\"start\":null,\"expires\":null}]}", 0, "");
    assert(!strcmp(jstr(first_account(out), "name"), "") && strcmp(jstr(first_account(out), "id"), first) &&
        strcmp(jstr(first_account(out), "id"), second)); json_object_put(out);
    reset(false);
    out = submit(${cString(JSON.stringify({ accounts: [account('相同标签', { username: 'a', password: '1' }), account('相同标签', { username: 'b', password: '1' })] }))}, 0, "");
    assert(json_object_array_length(jget(out, "accounts")) == 2); json_object_put(out);
    reset(false);
    submit(${cString(JSON.stringify({ accounts: [account('不同标签甲'), account('不同标签乙')] }))}, 400, "invalid_vpn_accounts");
    no_mutation();
}
static void name_boundaries(void) {
    static const char *const accepted[] = {
        ${validNames.map(name => cString(document(account(name)))).join(',\n        ')}
    };
    for (size_t i = 0; i < sizeof(accepted) / sizeof(*accepted); i++) {
        reset(false); short_io = true;
        json_object *body = parse_json_request(accepted[i], strlen(accepted[i])); assert(body);
        json_object *out = submit(accepted[i], 0, ""), *saved = stored();
        named_public(out, 1, true, ${cString(secret)});
        assert(!strcmp(jstr(first_account(out), "name"), jstr(first_account(body), "name")) &&
            !strcmp(jstr(first_account(saved), "name"), jstr(first_account(body), "name")));
        assert(!strcmp(jstr(first_account(saved), "username"), "login-user") &&
            !strcmp(jstr(first_account(saved), "password"), ${cString(secret)}));
        json_object_put(out); json_object_put(body); json_object_put(saved);
    }
    static const char *const rejected[] = {
        ${invalidNames.map(name => cString(document(account(name)))).join(',\n        ')}
    };
    for (size_t i = 0; i < sizeof(rejected) / sizeof(*rejected); i++) {
        reset(false); submit(rejected[i], 400, "invalid_vpn_accounts");
        no_mutation(); assert(!nodes[PRIVATE].exists && !random_calls);
    }
    static const struct { unsigned char text[5]; size_t length; } malformed[] = {
        {{0xc0,0xaf}, 2}, {{0xc1,0xbf}, 2}, {{0xe0,0x80,0xaf}, 3},
        {{0xed,0xa0,0x80}, 3}, {{0xf0,0x80,0x80,0xaf}, 4}, {{0xf4,0x90,0x80,0x80}, 4},
        {{0xf5,0x80,0x80,0x80}, 4}, {{0x80}, 1}, {{0xc2}, 1}, {{0xe2,0x82}, 2},
        {{0xe2,0x28,0xa1}, 3}, {{'a',0,'b'}, 3}
    };
    for (size_t i = 0; i < sizeof(malformed) / sizeof(*malformed); i++) {
        reset(false);
        json_object *body = json_tokener_parse(${cString(document(account('')))});
        assert(body && json_object_object_add(first_account(body), "name",
            json_object_new_string_len((const char *)malformed[i].text, (int)malformed[i].length)) == 0);
        struct api_error err = {0};
        expect_error(vpn_accounts_set(body, &authenticated, &err), &err, 400, "invalid_vpn_accounts");
        json_object_put(body); no_mutation(); assert(!random_calls);
    }
}
static void name_corruption(void) {
    static const char *const corrupt[] = {
        ${[null, false, 0, [], {}, '汉'.repeat(22), 'a\nb', '\ud800'].map(name => cString(document(account(name, { id: oldId })))).join(',\n        ')},
        "{\"accounts\":[{\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"name\":\"first\",\"na\\u006de\":\"second\",\"username\":\"old\",\"password\":\"SECRET_IN_ERROR\",\"start\":null,\"expires\":null}]}",
        "{\"accounts\":[{\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"name\":\"\xc0\xaf\",\"username\":\"old\",\"password\":\"SECRET_IN_ERROR\",\"start\":null,\"expires\":null}]}"
    };
    for (size_t i = 0; i < sizeof(corrupt) / sizeof(*corrupt); i++) {
        reset(true); put_bytes(STORE, corrupt[i], strlen(corrupt[i]));
        struct stat before = nodes[STORE].st;
        struct api_error err = {0};
        expect_error(vpn_accounts_get(&err), &err, 500, "vpn_accounts_invalid_file");
        submit("{\"accounts\":[]}", 500, "vpn_accounts_invalid_file");
        reveal("{\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}", &authenticated, 500, "vpn_accounts_invalid_file");
        no_mutation(); assert(!random_calls && va_same_file(&before, &nodes[STORE].st) &&
            nodes[STORE].length == strlen(corrupt[i]) && !memcmp(nodes[STORE].text, corrupt[i], strlen(corrupt[i])));
    }
}
static void name_maximum(void) {
    reset(false);
    const char *label = ${cString('汉'.repeat(21) + 'a')};
    json_object *body = json_object_new_object(), *rows = json_object_new_array();
    assert(body && rows && json_object_object_add(body, "accounts", rows) == 0);
    for (unsigned i = 0; i < 32; i++) {
        char username[16]; assert(snprintf(username, sizeof(username), "login-%u", i) > 0);
        json_object *row = json_object_new_object(); assert(row);
        add_string(row, "name", label); add_string(row, "username", username); add_string(row, "password", "1");
        assert(json_object_object_add(row, "start", NULL) == 0 && json_object_object_add(row, "expires", NULL) == 0 &&
            json_object_array_add(rows, row) == 0);
    }
    struct api_error err = {0};
    json_object *out = vpn_accounts_set(body, &authenticated, &err);
    assert(out && !err.status); public_result(out, 32, true); json_object_put(out); json_object_put(body);
    out = vpn_accounts_get(&err); assert(out && !err.status); public_result(out, 32, false);
    for (size_t i = 0; i < 32; i++) assert(!strcmp(jstr(json_object_array_get_idx(jget(out, "accounts"), i), "name"), label));
    json_object_put(out); assert(committed == 1 && nodes[STORE].length <= R3G_MAX_BODY);
}
`;

const scenarios = [
  ['name-roundtrip', 'name_roundtrip', 'stores and reads a Chinese label separately from username without exposing save/read secrets'],
  ['name-legacy', 'name_legacy', 'reads old files without a migration write, preserves omitted labels and permits an explicit empty clear'],
  ['name-stable-ids', 'name_stable_ids', 'matches omitted labels by stable ID across reordered or renamed logins; display labels need not be unique'],
  ['name-boundaries', 'name_boundaries', 'enforces 0..64 UTF-8 bytes, preserves spaces, rejects every C0/C1 control, malformed UTF-8 and NUL'],
  ['name-corruption', 'name_corruption', 'refuses corrupt label types, bytes and duplicate escaped keys without replacing the stored file'],
  ['name-maximum', 'name_maximum', 'round-trips 32 maximum-byte Chinese labels with unchanged weak-short credential policy'],
];

test('VPN account names: actual C/json-c with a memory-only filesystem', async t =>
  runVpnAccountsFixture(t, fixtureSource(additionalSource, scenarios.map(([name, entry]) => [name, entry])),
    scenarios.map(([name, , description]) => [name, description])));
