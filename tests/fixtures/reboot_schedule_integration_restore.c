/* SPDX-License-Identifier: GPL-2.0-only */
/* All reads/writes/dirs/queue state below are memory-only syscall boundaries.
 * Failed writes may have applied, matching write_atomic's fsync uncertainty. */
static unsigned checks, writes, saves;
#define CHECK(x) do { checks++; if (!(x)) { fprintf(stderr,"restore:%d: %s\n",__LINE__,#x); abort(); } } while (0)
static bool m_uci(const char *text, size_t length, const char *name) { (void)name; return length == strlen(text) && !strcmp(text,"config fixture 'known'\n"); }
/* PRODUCTION_VALIDATORS */
static char *stored[M_COUNT];
static int fail_at, fail_save_at;
static bool post_apply_failure, fail_all_writes, queue_uncertain, directory_fail;
static long long fixture_now = 100;
static struct m_record persisted;
static char *copy(const char *s) { if (!s) return NULL; size_t n = strlen(s); char *out = malloc(n + 1); CHECK(out); memcpy(out,s,n + 1); return out; }
static size_t index_of(const char *path) { for (size_t i = 0; i < M_COUNT; i++) if (!strcmp(path,m_files[i].path)) return i; CHECK(false); return 0; }
static char *m_read(const char *path, size_t maximum, bool secret, bool *absent) {
    CHECK(maximum == M_FILE_MAX && !secret); size_t i = index_of(path); *absent = !stored[i]; return copy(stored[i]);
}
bool write_atomic(const char *path, const char *text, size_t length, unsigned mode) {
    CHECK(text && strlen(text) == length && mode == 0600); size_t i = index_of(path); writes++;
    bool fail = fail_all_writes || (fail_at > 0 && writes == (unsigned)fail_at);
    if (!fail || post_apply_failure) { free(stored[i]); stored[i] = copy(text); }
    return !fail;
}
static bool m_remove(const char *path, bool secret) { CHECK(!secret); size_t i = index_of(path); free(stored[i]); stored[i] = NULL; return true; }
long long monotime(void) { return fixture_now; }
static bool m_save(const struct m_record *r) {
    saves++;
    if ((int)saves == fail_save_at) { if (queue_uncertain) persisted = *r; return false; }
    persisted = *r; return true;
}
static bool m_failed(struct m_record *r, const char *code) { strcpy(r->state,"failed"); snprintf(r->code,sizeof(r->code),"%s",code); return m_save(r); }
static bool m_restore_lans(json_object *root, struct api_error *e) { (void)e; CHECK(root); return true; }
static int m_reboot_parent(bool create, bool *absent) { CHECK(create); *absent = false; return directory_fail ? -1 : 77; }
static int fixture_close(int fd) { CHECK(fd == 77); return 0; }
#define close fixture_close
/* PRODUCTION_RESTORE */
#undef close
static json_object *parse(const char *s) { json_object *o = m_parse(s,strlen(s)); CHECK(o); return o; }
static const char *config_text = "{\"enabled\":true,\"mode\":\"daily\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[]}";
static char *record_text(int64_t generation, int64_t utc, const char *civil, int64_t saved) {
    json_object *o = json_object_new_object(); add_int(o,"version",1); add_int(o,"generation",generation);
    json_object_object_add(o,"config",parse(config_text)); add_int(o,"saved_at",saved); add_int(o,"consumed_at",utc); add_string(o,"consumed_civil",civil);
    char *out = copy(json_object_to_json_string_ext(o,JSON_C_TO_STRING_PLAIN)); json_object_put(o); return out;
}
static json_object *backup(bool legacy, bool pair) {
    json_object *root = json_object_new_object(), *b = json_object_new_object(), *files = json_object_new_object();
    add_string(b,"format",M_FORMAT); add_string(b,"board",M_BOARD);
    for (size_t i = 0; i < (legacy ? M_COUNT - 2 : M_COUNT); i++) {
        if (m_files[i].required) add_string(files,m_files[i].path,"config fixture 'known'\n");
        else json_object_object_add(files,m_files[i].path,NULL);
    }
    if (pair) {
        char *s = record_text(2,1767225600LL,"2026-01-01T00:00",1767225700LL);
        add_string(files,R3G_REBOOT_SCHEDULE_CONFIG,config_text); add_string(files,R3G_REBOOT_SCHEDULE_STATE,s); free(s);
    }
    json_object_object_add(b,"files",files); json_object_object_add(root,"backup",b); return root;
}
static void reset(bool pair) {
    for (size_t i = 0; i < M_COUNT; i++) { free(stored[i]); stored[i] = m_files[i].required ? copy("config fixture 'known'\n") : NULL; }
    if (pair) { stored[M_REBOOT_CONFIG] = copy(config_text); stored[M_REBOOT_STATE] = record_text(5,1798675200LL,"2026-12-31T00:00",1798675300LL); }
    memset(&persisted,0,sizeof(persisted)); strcpy(persisted.state,"executing"); strcpy(persisted.kind,"backup");
    memset(persisted.token,'a',64); persisted.created = 90;
    fail_at = fail_save_at = -1; post_apply_failure = fail_all_writes = queue_uncertain = directory_fail = false;
    writes = saves = 0; m_reboot_armed[0] = 0; fixture_now = 100;
}
static bool restore(json_object *o, struct api_error *e) { struct m_record r = persisted; return m_restore(o,&r,e); }
static void check_highs(void) {
    json_object *s = NULL; CHECK(m_reboot_pair(stored[M_REBOOT_CONFIG],stored[M_REBOOT_STATE],&s)); CHECK(s);
    CHECK(json_object_get_int64(jget(s,"generation")) == 6);
    CHECK(json_object_get_int64(jget(s,"consumed_at")) == 1798675200LL);
    CHECK(!strcmp(jstr(s,"consumed_civil"),"2026-12-31T00:00"));
    CHECK(json_object_get_int64(jget(s,"saved_at")) == 1798675300LL); json_object_put(s);
}
static void check_block(void) {
    CHECK(!strcmp(persisted.state,"executing") && !strcmp(persisted.code,"REBOOT_SCHEDULE_BLOCKED"));
    CHECK(!*m_reboot_armed); CHECK(!m_reboot_pair(stored[M_REBOOT_CONFIG],stored[M_REBOOT_STATE],NULL));
    json_object *guard = parse(stored[M_REBOOT_STATE]);
    CHECK(has_key(guard,"restore_blocked")); CHECK(json_object_get_int64(jget(guard,"consumed_at")) >= 1798675200LL);
    json_object_put(guard);
}
int main(void) {
    struct api_error e = {0}; json_object *o;
    reset(false); o = backup(true,false); CHECK(restore(o,&e)); CHECK(!stored[M_REBOOT_CONFIG] && !stored[M_REBOOT_STATE]); json_object_put(o);
    reset(true); o = backup(true,false); char *before = copy(stored[M_REBOOT_STATE]); CHECK(restore(o,&e));
    CHECK(!strcmp(before,stored[M_REBOOT_STATE])); free(before); json_object_put(o);
    reset(false); o = backup(false,false); CHECK(restore(o,&e)); CHECK(!stored[M_REBOOT_STATE]); json_object_put(o);
    reset(true); o = backup(false,false); CHECK(!restore(o,&e) && !writes && !strcmp(e.code,"RESTORE_REBOOT_LEDGER")); json_object_put(o);
    reset(true); free(stored[M_REBOOT_STATE]); stored[M_REBOOT_STATE] = NULL;
    o = backup(false,true); CHECK(!restore(o,&e) && !writes && !strcmp(e.code,"RESTORE_REBOOT_STORE")); json_object_put(o);
    reset(true); o = backup(false,true); CHECK(restore(o,&e)); check_highs();
    CHECK(!strcmp(persisted.state,"reboot_queued") && !strcmp(persisted.code,"REBOOT_SCHEDULE_RESTORE") && *m_reboot_armed);
    CHECK(writes == 3); unsigned happy_writes = writes; json_object_put(o);
    reset(false); o = backup(false,true); CHECK(restore(o,&e)); CHECK(stored[M_REBOOT_CONFIG] && stored[M_REBOOT_STATE]); json_object_put(o);
    for (unsigned failure = 1; failure <= happy_writes; failure++) {
        reset(true); o = backup(false,true); fail_at = (int)failure; post_apply_failure = true;
        CHECK(!restore(o,&e) && !strcmp(e.code,"RESTORE_REBOOT_FAILCLOSED")); check_block(); json_object_put(o);
    }
    reset(true); o = backup(false,true); fail_save_at = 1; queue_uncertain = true;
    CHECK(!restore(o,&e)); check_block(); json_object_put(o);
    reset(true); o = backup(false,true); directory_fail = true;
    CHECK(!restore(o,&e) && !writes && !strcmp(e.code,"RESTORE_REBOOT_DIRECTORY")); json_object_put(o);
    reset(true); o = backup(false,true); fixture_now = 2000;
    CHECK(!restore(o,&e)); check_block(); json_object_put(o);
    reset(true); o = backup(false,true); fail_all_writes = true; post_apply_failure = true;
    CHECK(!restore(o,&e)); check_block(); json_object_put(o);
    reset(true); o = backup(false,true); json_object *files = jget(jget(o,"backup"),"files");
    add_string(files,"/etc/r3g-ui/nat-policies.json","{\"new\":true}");
    stored[9] = copy("{\"old\":true}"); fail_at = 2; post_apply_failure = true;
    CHECK(!restore(o,&e)); CHECK(!strcmp(stored[9],"{\"old\":true}")); check_block(); json_object_put(o);
    reset(true); struct m_record r = persisted; strcpy(r.code,"REBOOT_SCHEDULE_RESTORE");
    CHECK(m_restore_failed_record(&r,"RESTORED_REBOOT_UNCERTAIN")); CHECK(!strcmp(persisted.state,"executing") && !strcmp(persisted.code,"REBOOT_SCHEDULE_BLOCKED"));
    reset(true); r = persisted; CHECK(m_restore_failed_record(&r,"LEGACY_FAILURE")); CHECK(!strcmp(persisted.state,"failed") && !strcmp(persisted.code,"LEGACY_FAILURE"));
    for (size_t i = 0; i < M_COUNT; i++) free(stored[i]);
    printf("reboot integration restore passed (%u assertions)\n",checks); return 0;
}
