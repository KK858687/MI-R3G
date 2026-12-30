/* SPDX-License-Identifier: GPL-2.0-only */
/* Memory-only state and explicit command boundary fixtures. The production
 * commit/cancel/watchdog functions are inserted below; NO subprocess, real
 * firmware helper, filesystem operation, sysupgrade or reboot is ever run. */
static struct m_record persisted;
static bool exists, have_upload, lock_held, stable, board, watchdog;
static bool verify_success, save_failure, fail_failed_save, firmware_command_failure;
static bool backup_valid, restore_success;
static unsigned lock_calls, saves, checks, upgrade_calls, reboot_calls, removes;
static long long now;

static void fixture_hash(char out[65], char digit)
{ memset(out, digit, 64); out[64] = 0; }

long long monotime(void) { return now; }
int global_lock(void) { assert(!lock_held); lock_held = true; lock_calls++; return 23; }
void global_unlock(int lock) { assert(lock == 23 && lock_held); lock_held = false; }
static bool m_runtime(void) { return true; }
static int m_load(struct m_record *r)
{ if (!exists) return 0; *r = persisted; return 1; }
static bool m_save(const struct m_record *r)
{
    assert(lock_held); saves++;
    if (save_failure || (fail_failed_save && !strcmp(r->state, "failed"))) return false;
    persisted = *r; exists = true; return true;
}
static bool m_failed(struct m_record *r, const char *code)
{ strcpy(r->state, "failed"); snprintf(r->code, sizeof(r->code), "%s", code); return m_save(r); }
static bool m_stable(struct api_error *e)
{ return stable || m_fail(e, 409, "APPLY_PENDING", "fixture pending"); }
static bool m_board(void) { return board; }
static bool m_watchdog_ready(void) { return watchdog; }
static bool m_verify(struct m_record *r, struct api_error *e)
{ assert(lock_held && !strcmp(r->hash, persisted.hash)); checks++; return verify_success || m_fail(e, 409, "UPLOAD_CHANGED", "fixture hash mismatch"); }
static bool m_remove(const char *path, bool secret)
{
    assert(lock_held && secret); removes++;
    if (!strcmp(path, M_UPLOAD)) have_upload = false;
    else { assert(!strcmp(path, M_STATE)); exists = false; }
    return true;
}
static json_object *m_backup_read(struct api_error *e)
{ if (backup_valid) return json_object_new_object(); m_fail(e, 400, "BACKUP_JSON", "fixture invalid backup"); return NULL; }
static bool m_restore(json_object *o, struct m_record *r, struct api_error *e)
{
    assert(o && !strcmp(r->state, "executing"));
    if (!restore_success) return m_fail(e, 503, "RESTORE_ROLLBACK_FAILED", "fixture rollback failure");
    strcpy(r->state, "reboot_queued"); r->queued_at = now;
    if (!m_save(r)) return false;
    strcpy(m_reboot_armed, r->token); return true;
}

struct fixture_stat { unsigned st_mode, st_uid; };
static int fixture_lstat(const char *path, struct fixture_stat *st)
{ assert(!strcmp(path, M_DIR)); st->st_mode = 0700; st->st_uid = 0; return 0; }
static int fixture_access(const char *path, int mode)
{ assert(!strcmp(path, "/sbin/reboot") && mode == 1); return 0; }
#define X_OK 1
#define stat fixture_stat
#define lstat fixture_lstat
#define access fixture_access
#define geteuid() 0
#define S_ISDIR(mode) ((mode) == 0700)

int run_command(const char *const argv[], char *out, size_t capacity, unsigned timeout)
{
    assert(lock_held && !out && !capacity && timeout && !strcmp(persisted.state, "executing"));
    if (!strcmp(argv[0], "/sbin/reboot")) { assert(!argv[1]); reboot_calls++; return 0; }
    assert(!strcmp(argv[0], "/sbin/sysupgrade"));
    if (persisted.keep) assert(!strcmp(argv[1], M_UPLOAD) && !argv[2]);
    else assert(!strcmp(argv[1], "-n") && !strcmp(argv[2], M_UPLOAD) && !argv[3]);
    upgrade_calls++;
    return firmware_command_failure ? 1 : 0;
}

/* PRODUCTION_QUEUE_API */

static struct session owner(void)
{ struct session s = {0}; fixture_hash(s.id, 'a'); return s; }

static void reset(void)
{
    memset(&persisted, 0, sizeof(persisted));
    fixture_hash(persisted.session, 'a'); fixture_hash(persisted.token, 'b'); fixture_hash(persisted.hash, 'c');
    strcpy(persisted.kind, "firmware"); strcpy(persisted.state, "staged");
    persisted.created = 100; persisted.size = 4096; persisted.allow_backup = true;
    exists = have_upload = stable = board = watchdog = verify_success = backup_valid = restore_success = true;
    save_failure = fail_failed_save = firmware_command_failure = false;
    lock_held = false; lock_calls = saves = checks = upgrade_calls = reboot_calls = removes = 0; now = 110;
    m_reboot_armed[0] = 0;
}

static json_object *commit_body(bool keep, bool include_keep)
{
    json_object *o = json_object_new_object();
    add_string(o, "token", persisted.token); add_string(o, "sha256", persisted.hash);
    add_string(o, "confirm", !strcmp(persisted.kind, "firmware") ? "UPGRADE R3G V1" : "RESTORE R3G V1");
    if (include_keep) add_bool(o, "keep", keep);
    return o;
}

static json_object *commit(json_object *body, const struct session *s, const char *error)
{
    struct api_error e = {0}; json_object *out = maintenance_commit(body, s, &e);
    assert(!lock_held && !upgrade_calls && !reboot_calls);
    if (*error) assert(!out && !strcmp(e.code, error));
    else assert(out && !e.status && jbool(out, "queued", false) && json_object_get_int(jget(out, "delay")) == 3);
    return out;
}

static void confirmation_tests(void)
{
    struct session s = owner(); json_object *body, *out;
    reset(); body = commit_body(false, true); out = commit(body, &s, "");
    assert(checks == 1 && !strcmp(persisted.state, "queued") && persisted.queued_at == now && !persisted.keep);
    assert(maintenance_is_pending() == true); json_object_put(out); json_object_put(body);
    reset(); body = commit_body(true, true); out = commit(body, &s, ""); assert(persisted.keep); json_object_put(out); json_object_put(body);
    reset(); body = commit_body(false, false); commit(body, &s, "MAINTENANCE_CONFIRM"); assert(!checks && !saves); json_object_put(body);
    reset(); body = commit_body(false, true); add_int(body, "keep", 0); commit(body, &s, "MAINTENANCE_CONFIRM"); json_object_put(body);
    reset(); body = commit_body(false, true); add_string(body, "sha256", "c"); commit(body, &s, "MAINTENANCE_CONFIRM"); json_object_put(body);
    reset(); body = commit_body(false, true); add_string(body, "confirm", "UPGRADE R3G V2"); commit(body, &s, "MAINTENANCE_CONFIRM"); assert(!checks); json_object_put(body);
    reset(); body = commit_body(false, true); add_string(body, "path", "/tmp/attacker"); commit(body, &s, "MAINTENANCE_CONFIRM"); json_object_put(body);
    reset(); body = commit_body(false, true); fixture_hash(s.id, 'd'); commit(body, &s, "UPLOAD_TOKEN"); assert(!checks && !saves); json_object_put(body); s = owner();
    reset(); body = commit_body(false, true); now = persisted.created + M_TTL; commit(body, &s, "UPLOAD_EXPIRED"); assert(!checks && !strcmp(persisted.state, "failed")); json_object_put(body);
    reset(); body = commit_body(false, true); stable = false; commit(body, &s, "APPLY_PENDING"); assert(!checks && !saves); json_object_put(body);
    reset(); body = commit_body(false, true); watchdog = false; commit(body, &s, "WATCHDOG_UNAVAILABLE"); assert(!checks && !saves); json_object_put(body);
    reset(); body = commit_body(false, true); verify_success = false; commit(body, &s, "UPLOAD_CHANGED"); assert(checks == 1 && !strcmp(persisted.state, "failed")); json_object_put(body);
    reset(); strcpy(persisted.kind, "backup"); body = commit_body(false, false); out = commit(body, &s, ""); assert(!persisted.keep); json_object_put(out); json_object_put(body);
    reset(); strcpy(persisted.kind, "backup"); body = commit_body(true, true); commit(body, &s, "MAINTENANCE_CONFIRM"); json_object_put(body);
}

static void cancel_tests(void)
{
    struct session s = owner(); struct api_error e = {0};
    reset(); json_object *body = json_object_new_object(); add_string(body, "token", persisted.token);
    json_object *out = maintenance_cancel(body, &s, &e);
    assert(out && !e.status && !exists && !have_upload && removes == 2 && !upgrade_calls && !reboot_calls);
    json_object_put(out);
    const char *blocked[] = {"executing", "reboot_queued", NULL};
    for (size_t i = 0; blocked[i]; i++) {
        reset(); strcpy(persisted.state, blocked[i]); memset(&e, 0, sizeof(e));
        out = maintenance_cancel(body, &s, &e); assert(!out && !strcmp(e.code, "MAINTENANCE_EXECUTING") && !removes && !saves);
    }
    reset(); strcpy(persisted.state, "queued"); memset(&e, 0, sizeof(e));
    out = maintenance_cancel(body, &s, &e); assert(out && !exists && !have_upload); json_object_put(out); json_object_put(body);
}

static void watchdog_tests(void)
{
    reset(); strcpy(persisted.state, "queued"); persisted.queued_at = now;
    assert(!maintenance_watchdog() && !checks && !saves && !upgrade_calls); now += 2;
    assert(!maintenance_watchdog() && !checks && !saves && !upgrade_calls); now++;
    assert(!maintenance_watchdog() && checks == 1 && upgrade_calls == 1 && !strcmp(persisted.state, "executing"));
    assert(!maintenance_watchdog() && checks == 1 && upgrade_calls == 1);
    reset(); strcpy(persisted.state, "queued"); persisted.queued_at = now - 3; persisted.keep = true;
    firmware_command_failure = fail_failed_save = true;
    assert(maintenance_watchdog() == 1 && upgrade_calls == 1 && !strcmp(persisted.state, "executing"));
    assert(!maintenance_watchdog() && upgrade_calls == 1);
    reset(); strcpy(persisted.state, "queued"); persisted.queued_at = now - 3;
    verify_success = false; fail_failed_save = true;
    assert(maintenance_watchdog() == 1 && checks == 1 && !upgrade_calls && !strcmp(persisted.state, "executing"));
    assert(!maintenance_watchdog() && checks == 1 && !upgrade_calls);
    reset(); strcpy(persisted.state, "queued"); persisted.queued_at = now - 3; save_failure = true;
    assert(maintenance_watchdog() == 1 && !checks && !upgrade_calls);
    reset(); strcpy(persisted.state, "queued"); persisted.queued_at = now - 3; stable = false;
    assert(maintenance_watchdog() == 1 && !checks && !upgrade_calls && !strcmp(persisted.state, "failed"));
    reset(); strcpy(persisted.state, "queued"); persisted.queued_at = now - 3; board = false;
    assert(maintenance_watchdog() == 1 && !checks && !upgrade_calls);
    reset(); strcpy(persisted.kind, "backup"); strcpy(persisted.state, "queued"); persisted.queued_at = now - 3;
    assert(!maintenance_watchdog() && checks == 1 && !reboot_calls && !strcmp(persisted.state, "reboot_queued"));
    now += 2; assert(!maintenance_watchdog() && !reboot_calls);
    now++; assert(!maintenance_watchdog() && reboot_calls == 1 && !strcmp(persisted.state, "executing"));
    assert(!maintenance_watchdog() && reboot_calls == 1);
    reset(); strcpy(persisted.kind, "backup"); strcpy(persisted.state, "reboot_queued"); persisted.queued_at = now - 3;
    assert(maintenance_watchdog() == 1 && !reboot_calls && !strcmp(persisted.code, "RESTORED_REBOOT_UNCERTAIN"));
    reset(); strcpy(persisted.kind, "backup"); strcpy(persisted.state, "queued"); persisted.queued_at = now - 3;
    restore_success = false;
    assert(maintenance_watchdog() == 1 && !reboot_calls && !strcmp(persisted.code, "RESTORE_ROLLBACK_FAILED"));
    reset(); now = persisted.created + M_TTL;
    assert(!maintenance_watchdog() && !exists && !have_upload && removes == 2);
}

static void public_tests(void)
{
    reset(); struct session s = owner();
    json_object *out = m_public(&persisted, &s); assert(has_key(out, "token") && has_key(out, "sha256")); json_object_put(out);
    fixture_hash(s.id, 'd'); out = m_public(&persisted, &s);
    assert(!has_key(out, "token") && !has_key(out, "sha256") && !has_key(out, "size") && !has_key(out, "session")); json_object_put(out);
    assert(!maintenance_is_pending());
    const char *pending[] = {"queued", "executing", "reboot_queued", NULL};
    for (size_t i = 0; pending[i]; i++) { strcpy(persisted.state, pending[i]); assert(maintenance_is_pending()); }
    strcpy(persisted.state, "failed"); assert(!maintenance_is_pending());
}

int main(void)
{
    confirmation_tests(); cancel_tests(); watchdog_tests(); public_tests();
    assert(!lock_held);
    puts("maintenance queue/API fixtures passed (no filesystem or actual commands)");
    return 0;
}
