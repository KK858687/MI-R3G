/* SPDX-License-Identifier: GPL-2.0-only */
/* This fixture is assembled by test_maintenance.mjs. No production process or
 * system command runs; all configuration storage and tar bytes are in memory.
 * The UCI boundary below is intentionally a fixture, not a pretend libuci.
 * A separate test uses the real libuci when the host provides it. */
static unsigned char tar_data[32768];
static size_t tar_length;
static unsigned uci_checks;
static bool m_pread(int fd, void *data, size_t length, off_t offset)
{
    assert(fd == 17);
    if (offset < 0 || (uint64_t)offset > tar_length || length > tar_length - (size_t)offset) return false;
    memcpy(data, tar_data + (size_t)offset, length); return true;
}

static bool m_uci(const char *text, size_t length, const char *name)
{
    assert(name && *name && length == strlen(text));
    uci_checks++;
    /* All fixture UCI files use this one known marker. This test deliberately
     * makes NO assertion that the fixture implements the libuci grammar. */
    return !strcmp(text, "config fixture 'known'\n");
}

/* PRODUCTION_FILE_VALIDATORS */

static char *stored[M_COUNT];
static long long fixture_now = 100;
static long fail_write_index = -1;
static bool fail_queue, fail_after_queue, rollback_fail, queue_saved;
static unsigned writes, removals;

static char *copy_text(const char *text)
{
    size_t length = strlen(text);
    char *out = malloc(length + 1);
    assert(out); memcpy(out, text, length + 1); return out;
}

static size_t storage_index(const char *path)
{
    for (size_t i = 0; i < M_COUNT; i++) if (!strcmp(path, m_files[i].path)) return i;
    assert(!"unexpected storage path"); return M_COUNT;
}

long long monotime(void) { return fixture_now; }
static char *m_read(const char *path, size_t max, bool secret, bool *absent)
{
    assert(max == M_FILE_MAX && !secret);
    size_t i = storage_index(path);
    *absent = !stored[i];
    return stored[i] ? copy_text(stored[i]) : NULL;
}

bool write_atomic(const char *path, const char *text, size_t length, unsigned mode)
{
    size_t i = storage_index(path);
    assert(text && length == strlen(text) && mode == 0600);
    free(stored[i]); stored[i] = copy_text(text); writes++;
    if (fail_write_index == (long)i) {
        /* Simulate rename succeeding followed by directory-fsync failure. */
        fail_write_index = -1;
        return false;
    }
    if (rollback_fail && !strcmp(text, "{\"old\":true}")) return false;
    return true;
}

static bool m_remove(const char *path, bool secret)
{
    assert(!secret);
    size_t i = storage_index(path);
    free(stored[i]); stored[i] = NULL; removals++; return true;
}

static bool m_save(const struct m_record *r)
{
    assert(!strcmp(r->state, "reboot_queued") && r->queued_at == fixture_now);
    if (fail_queue) return false;
    queue_saved = true; return !fail_after_queue;
}

static bool m_restore_lans(json_object *root, struct api_error *e)
{ (void)e; assert(root); return true; }

/* PRODUCTION_RESTORE */

static void parse_bad(const char *text)
{
    json_object *o = m_parse(text, strlen(text));
    if (o) fprintf(stderr, "unexpected JSON acceptance: %s\n", text);
    assert(!o);
}

static void parser_tests(void)
{
    const char *good[] = {
        "{}", " { \"n\":18446744073709551615, \"a\":-9223372036854775808 } ",
        "{\"utf8\":\"小米 R3G\",\"astral\":\"\\ud83d\\udee0\",\"text\":\"a\\n\\tb\\r\"}",
        "{\"value\":[1,-0,1.0,1e-9,true,false,null,{\"k\":0}]}", NULL
    };
    for (size_t i = 0; good[i]; i++) {
        json_object *o = m_parse(good[i], strlen(good[i])); assert(o); json_object_put(o);
    }
    const char *bad[] = {
        "", "[]", "null", "{}{}", "{\"a\":1,\"a\":2}", "{\"a\":1,\"\\u0061\":2}",
        "{\"nested\":{\"a\":1,\"a\":2}}", "{\"a\":1,}", "{\"a\":[1,]}",
        "{/*comment*/\"a\":1}", "{\"a\":NaN}", "{\"a\":Infinity}", "{\"a\":01}",
        "{\"a\":1.}", "{\"a\":1e}", "{\"a\":18446744073709551616}",
        "{\"a\":-9223372036854775809}", "{\"a\":1e9999}",
        "{\"a\":\"\\u0000suffix\"}", "{\"a\":\"\\ud800\"}", "{\"a\":\"\\udc00\"}",
        "{\"a\":\"\\u001b\"}", "{\"a\":\"\\b\"}", "{\"a\":\"\\f\"}", "{\"a\":\"\\u0085\"}",
        "{\"a\":\"\xc0\xaf\"}", "{\"a\":\"\xed\xa0\x80\"}", "{\"a\":\"\xf4\x90\x80\x80\"}", NULL
    };
    for (size_t i = 0; bad[i]; i++) parse_bad(bad[i]);
    const char embedded[] = {'{', '}', 0, ' '};
    assert(!m_parse(embedded, sizeof(embedded)));
    char deep[256] = "{\"a\":";
    for (unsigned i = 0; i < 40; i++) strcat(deep, "[");
    strcat(deep, "0");
    for (unsigned i = 0; i < 40; i++) strcat(deep, "]");
    strcat(deep, "}"); parse_bad(deep);
    size_t length;
    assert(m_length("67108864", M_FIRMWARE_MAX, &length) && length == M_FIRMWARE_MAX);
    assert(m_length("2097152", M_BACKUP_MAX, &length) && length == M_BACKUP_MAX);
    const char *invalid[] = {"0", "", "-1", "+1", "1 ", " 1", "2097153", "99999999999999999999999999", NULL};
    for (size_t i = 0; invalid[i]; i++) assert(!m_length(invalid[i], M_BACKUP_MAX, &length));
}

static void hash_token(char out[65], char digit)
{ memset(out, digit, 64); out[64] = 0; }

static json_object *record_document(void)
{
    json_object *o = json_object_new_object(); char hex[65]; hash_token(hex, 'a');
    add_int(o, "version", 1); add_string(o, "session", hex); add_string(o, "token", hex); add_string(o, "sha256", hex);
    add_string(o, "kind", "firmware"); add_string(o, "state", "staged"); add_string(o, "code", "");
    add_int(o, "created", 100); add_int(o, "queued_at", 0); add_int(o, "size", 4096);
    add_bool(o, "keep", false); add_bool(o, "allow_backup", true); return o;
}

static void record_tests(void)
{
    struct m_record r; struct session s = {0};
    json_object *o = record_document();
    assert(m_record_parse(o, &r)); hash_token(s.id, 'a'); assert(m_owner(&r, &s));
    hash_token(s.id, 'b'); assert(!m_owner(&r, &s)); assert(!m_owner(&r, NULL));
    assert(!m_pending_record(&r)); assert(!m_expired(&r, 999)); assert(m_expired(&r, 1000));
    assert(m_expired(&r, 99)); assert(m_expired(&r, 0));
    add_string(o, "state", "queued"); assert(!m_record_parse(o, &r));
    add_int(o, "queued_at", 103); assert(m_record_parse(o, &r) && m_pending_record(&r));
    add_string(o, "state", "executing"); assert(m_record_parse(o, &r) && m_pending_record(&r));
    add_string(o, "state", "reboot_queued"); assert(m_record_parse(o, &r) && m_pending_record(&r));
    add_string(o, "state", "failed"); assert(m_record_parse(o, &r) && !m_pending_record(&r));
    add_string(o, "code", "RESTORE_FAILED"); assert(m_record_parse(o, &r));
    add_string(o, "code", "secret text"); assert(!m_record_parse(o, &r));
    add_string(o, "code", ""); add_int(o, "keep", 0); assert(!m_record_parse(o, &r));
    add_bool(o, "keep", false); add_string(o, "token", "bad"); assert(!m_record_parse(o, &r));
    json_object_put(o);
    o = record_document(); add_int(o, "size", (int64_t)M_FIRMWARE_MAX + 1); assert(!m_record_parse(o, &r));
    add_int(o, "size", 4096); add_string(o, "kind", "backup"); assert(m_record_parse(o, &r));
    add_int(o, "size", (int64_t)M_BACKUP_MAX + 1); assert(!m_record_parse(o, &r));
    json_object_put(o);
}

static json_object *valid_backup(void)
{
    json_object *root = json_object_new_object(), *backup = json_object_new_object(), *files = json_object_new_object();
    add_string(backup, "format", M_FORMAT); add_string(backup, "board", M_BOARD);
    for (size_t i = 0; i < M_COUNT; i++) {
        if (m_files[i].required) add_string(files, m_files[i].path, "config fixture 'known'\n");
        else json_object_object_add(files, m_files[i].path, NULL);
    }
    json_object_object_add(backup, "files", files); json_object_object_add(root, "backup", backup); return root;
}

static void backup_tests(void)
{
    struct api_error e = {0}; json_object *o = valid_backup();
    assert(m_backup_valid(o, &e) && !e.status && uci_checks >= 5);
    json_object *files = jget(jget(o, "backup"), "files");
    add_string(files, "/etc/r3g-ui/vpn-accounts.json", "{\"accounts\":[]}"); assert(m_backup_valid(o, &e));
    add_string(files, "/etc/r3g-ui/vpn-accounts.json", "{\"x\":1,\"x\":2}"); assert(!m_backup_valid(o, &e));
    json_object_object_add(files, "/etc/r3g-ui/vpn-accounts.json", NULL);
    json_object_object_del(files, "/etc/config/smartdns"); assert(!m_backup_valid(o, &e));
    json_object_object_add(files, "/etc/config/smartdns", NULL);
    add_string(files, "/etc/shadow", "never"); assert(!m_backup_valid(o, &e));
    json_object_object_del(files, "/etc/shadow");
    json_object_object_add(files, "/etc/config/network", NULL); assert(!m_backup_valid(o, &e));
    add_string(files, "/etc/config/network", "config fixture 'known'\n");
    add_string(jget(o, "backup"), "board", "xiaomi,mi-router-3g-v2"); assert(!m_backup_valid(o, &e));
    add_string(jget(o, "backup"), "board", M_BOARD);
    add_string(jget(o, "backup"), "extra", "no"); assert(!m_backup_valid(o, &e));
    json_object_object_del(jget(o, "backup"), "extra");
    char *large = malloc(M_FILE_MAX + 2); assert(large); memset(large, 'a', M_FILE_MAX + 1); large[M_FILE_MAX + 1] = 0;
    add_string(files, "/etc/r3g-ui/mac-groups.json", large); assert(!m_backup_valid(o, &e)); free(large);
    json_object_put(o);
}

static void metadata_tests(void)
{
    const char *valid = "{\"metadata_version\":\"1.1\",\"compat_version\":\"1.1\","
        "\"new_supported_devices\":[\"" M_BOARD "\"],\"supported_devices\":[\"legacy migration warning\"],"
        "\"version\":{\"target\":\"ramips/mt7621\",\"board\":\"" M_PROFILE "\"}}";
    json_object *o = m_parse(valid, strlen(valid)); assert(o && m_metadata(o));
    add_string(jget(o, "version"), "board", "xiaomi_mi-router-3g-v2"); assert(!m_metadata(o));
    add_string(jget(o, "version"), "board", M_PROFILE);
    json_object_array_add(jget(o, "new_supported_devices"), json_object_new_string("R3G"));
    json_object_array_add(jget(o, "new_supported_devices"), json_object_new_string("mir3g"));
    json_object_array_add(jget(o, "new_supported_devices"), json_object_new_string("xiaomi,mir3g"));
    assert(m_metadata(o));
    json_object_array_add(jget(o, "new_supported_devices"), json_object_new_string("other")); assert(!m_metadata(o));
    json_object_put(o);
    const char *validation = "{\"valid\":true,\"forceable\":true,\"allow_backup\":false,"
        "\"tests\":{\"fwtool_signature\":true,\"fwtool_device_match\":true}}";
    o = m_parse(validation, strlen(validation)); bool keep = true;
    assert(o && m_validation(o, &keep) && !keep);
    add_bool(jget(o, "tests"), "platform_new_check", false); assert(!m_validation(o, &keep));
    json_object_object_del(jget(o, "tests"), "platform_new_check");
    add_int(jget(o, "tests"), "fwtool_device_match", 1); assert(!m_validation(o, &keep));
    add_bool(jget(o, "tests"), "fwtool_device_match", true); add_int(o, "valid", 1); assert(!m_validation(o, &keep));
    add_bool(o, "valid", false); assert(!m_validation(o, &keep)); json_object_put(o);
}

static void put32(unsigned char *out, uint32_t value)
{ out[0] = (unsigned char)(value >> 24); out[1] = (unsigned char)(value >> 16); out[2] = (unsigned char)(value >> 8); out[3] = (unsigned char)value; }

static void checksum(unsigned char *block)
{
    size_t sum = 0; memset(block + 148, ' ', 8);
    for (size_t i = 0; i < 512; i++) sum += block[i];
    int n = snprintf((char *)block + 148, 8, "%06o", (unsigned)sum); assert(n == 6); block[155] = ' ';
}

static size_t add_member(size_t offset, const char *name, char type, size_t size)
{
    unsigned char *b = tar_data + offset;
    assert(strlen(name) < 100 && offset + 512 + ((size + 511) & ~(size_t)511) < sizeof(tar_data));
    memset(b, 0, 512); strcpy((char *)b, name); memcpy(b + 257, "ustar ", 6);
    b[156] = (unsigned char)type; snprintf((char *)b + 124, 12, "%011o", (unsigned)size); checksum(b);
    return offset + 512 + ((size + 511) & ~(size_t)511);
}

static size_t tar_fixture(void)
{
    size_t offset = 0;
    memset(tar_data, 0, sizeof(tar_data));
    offset = add_member(offset, M_TAR_PREFIX "/", '5', 0);
    static const char control[] = "BOARD=" M_PROFILE "\n";
    size_t control_at = offset + 512;
    offset = add_member(offset, M_TAR_PREFIX "/CONTROL", '0', sizeof(control) - 1); memcpy(tar_data + control_at, control, sizeof(control) - 1);
    size_t kernel_at = offset + 512;
    offset = add_member(offset, M_TAR_PREFIX "/kernel", '0', 65);
    put32(tar_data + kernel_at, 0x27051956U); put32(tar_data + kernel_at + 12, 1);
    tar_data[kernel_at + 28] = 5; tar_data[kernel_at + 29] = 5; tar_data[kernel_at + 30] = 2;
    size_t root_at = offset + 512;
    offset = add_member(offset, M_TAR_PREFIX "/root", '0', 96); memcpy(tar_data + root_at, "hsqs", 4);
    offset += 1024;
    memcpy(tar_data + offset + 8, "{}", 2);
    memcpy(tar_data + offset + 10, "FWx0", 4); tar_data[offset + 18] = 1; put32(tar_data + offset + 22, 26);
    tar_length = offset + 26;
    return offset;
}

static void tar_tests(void)
{
    size_t end = tar_fixture(); assert(m_tar(17, tar_length));
    size_t ignored; assert(m_tar_end(17, tar_length, &ignored) && ignored == end);
    tar_data[156] = '2'; checksum(tar_data); assert(!m_tar(17, tar_length));
    tar_fixture(); strcpy((char *)tar_data + 512, M_TAR_PREFIX "/kernel"); checksum(tar_data + 512); assert(!m_tar(17, tar_length));
    tar_fixture(); tar_data[1024] = 'X'; assert(!m_tar(17, tar_length));
    tar_fixture(); tar_data[2048 + 30] = 3; assert(!m_tar(17, tar_length));
    tar_fixture(); tar_data[3072] = 'x'; assert(!m_tar(17, tar_length));
    tar_fixture(); put32(tar_data + end + 22, 27); assert(!m_tar(17, tar_length));
    tar_fixture(); tar_data[1] ^= 1; assert(!m_tar(17, tar_length));
    tar_fixture(); tar_data[end + 18] = 0; assert(!m_tar(17, tar_length));
    tar_fixture();
    size_t signature = tar_length; tar_data[signature] = 1;
    memcpy(tar_data + signature + 1, "FWx0", 4); put32(tar_data + signature + 13, 17); tar_length += 17;
    assert(m_tar(17, tar_length));
    signature = tar_length; tar_data[signature] = 1;
    memcpy(tar_data + signature + 1, "FWx0", 4); put32(tar_data + signature + 13, 17); tar_length += 17;
    assert(!m_tar(17, tar_length));
}

static void storage_reset(void)
{
    for (size_t i = 0; i < M_COUNT; i++) { free(stored[i]); stored[i] = m_files[i].required ? copy_text("config fixture 'known'\n") : NULL; }
    writes = removals = 0; fail_write_index = -1; fail_queue = fail_after_queue = rollback_fail = queue_saved = false;
    m_reboot_armed[0] = 0;
}

static void assert_original(void)
{
    for (size_t i = 0; i < M_COUNT; i++)
        assert(m_files[i].required ? stored[i] && !strcmp(stored[i], "config fixture 'known'\n") : !stored[i]);
}

static struct m_record restore_record(void)
{
    struct m_record r; memset(&r, 0, sizeof(r)); strcpy(r.kind, "backup"); strcpy(r.state, "executing");
    hash_token(r.token, 'a');
    r.created = 80; r.queued_at = 90; return r;
}

static void restore_tests(void)
{
    struct api_error e = {0}; struct m_record r = restore_record(); json_object *o = valid_backup();
    json_object *files = jget(jget(o, "backup"), "files");
    add_string(files, "/etc/r3g-ui/nat-policies.json", "{\"policies\":[]}");
    add_string(files, "/etc/r3g-ui/mac-groups.json", "{\"groups\":[]}");
    storage_reset(); assert(m_restore(o, &r, &e));
    assert(writes == 2 && queue_saved && !strcmp(r.state, "reboot_queued") && r.queued_at == fixture_now);
    assert(secure_equal(m_reboot_armed, r.token));
    storage_reset(); r = restore_record(); fail_write_index = 10; memset(&e, 0, sizeof(e));
    assert(!m_restore(o, &r, &e)); assert_original(); assert(!queue_saved && writes == 2 && removals == 2);
    assert(!strcmp(e.code, "RESTORE_WRITE"));
    storage_reset(); r = restore_record(); fail_queue = true; memset(&e, 0, sizeof(e));
    assert(!m_restore(o, &r, &e)); assert_original(); assert(!queue_saved && writes == 2 && removals == 2);
    assert(!strcmp(e.code, "RESTORE_QUEUE") && !*m_reboot_armed);
    storage_reset(); r = restore_record(); fail_after_queue = true; memset(&e, 0, sizeof(e));
    assert(!m_restore(o, &r, &e)); assert_original();
    assert(queue_saved && !strcmp(e.code, "RESTORE_QUEUE") && !*m_reboot_armed);
    storage_reset(); r = restore_record();
    stored[9] = copy_text("{\"old\":true}"); stored[10] = copy_text("{\"old\":true}");
    fail_write_index = 10; memset(&e, 0, sizeof(e));
    assert(!m_restore(o, &r, &e)); assert(stored[9] && !strcmp(stored[9], "{\"old\":true}"));
    assert(stored[10] && !strcmp(stored[10], "{\"old\":true}")); assert(writes == 4 && !queue_saved);
    storage_reset(); r = restore_record();
    stored[9] = copy_text("{\"old\":true}"); stored[10] = copy_text("{\"old\":true}");
    fail_write_index = 10; rollback_fail = true; memset(&e, 0, sizeof(e));
    assert(!m_restore(o, &r, &e));
    assert(!queue_saved && !*m_reboot_armed && !strcmp(e.code, "RESTORE_ROLLBACK_FAILED"));
    storage_reset(); r = restore_record(); stored[11] = copy_text("{\"external\":true}");
    memset(&e, 0, sizeof(e)); assert(m_restore(o, &r, &e)); assert(!stored[11] && removals == 1);
    storage_reset(); r = restore_record(); r.created = fixture_now - M_TTL - 1;
    memset(&e, 0, sizeof(e)); assert(!m_restore(o, &r, &e)); assert_original(); assert(!queue_saved);
    storage_reset(); free(stored[0]); stored[0] = NULL; r = restore_record(); memset(&e, 0, sizeof(e));
    assert(!m_restore(o, &r, &e) && !writes && !queue_saved && !strcmp(e.code, "RESTORE_SNAPSHOT"));
    storage_reset();
    for (size_t i = 0; i < M_COUNT; i++) { free(stored[i]); stored[i] = NULL; }
    json_object_put(o);
}

int main(void)
{
    parser_tests(); record_tests(); backup_tests(); metadata_tests(); tar_tests(); restore_tests();
    puts("maintenance pure/fixture tests passed (real json-c; no host /etc, services, flash or reboot)");
    return 0;
}
