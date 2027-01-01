/* SPDX-License-Identifier: GPL-2.0-only */
static struct {
    bool held, lock_fail, pending, appear_on_lock, apply, reboot, available, load_fail;
    bool fail_state_write, uncertain_state_write, fail_config_write, fail_queue, fail_close, fail_revalidate;
    bool advance_after_consume, unsync_after_consume;
    unsigned locks, unlocks, writes, state_writes, config_writes, queues, order;
    unsigned consumed_order, closed_order, queued_order;
    json_object *config, *record;
    struct rs_clock clock;
} memory;
static unsigned checks;
#define CHECK(x) do { checks++; if (!(x)) { fprintf(stderr, "queue:%d: %s\n", __LINE__, #x); abort(); } } while (0)
static struct api_error error;
static json_object *parse(const char *text) { return parse_json_request(text, strlen(text)); }
static json_object *clone(json_object *o)
{
    const char *text = json_object_to_json_string_ext(o, JSON_C_TO_STRING_PLAIN);
    return parse(text);
}
static void reset(void)
{
    json_object_put(memory.config); json_object_put(memory.record);
    memset(&memory, 0, sizeof(memory)); memset(&rs_watch, 0, sizeof(rs_watch)); memset(&error, 0, sizeof(error));
    memory.available = true; memory.clock.available = memory.clock.trusted = true;
    strcpy(memory.clock.zone, "UTC0"); memory.clock.boot_ms = 1000000;
}
static void at(int year, int month, int day, int hour, int minute, int second, int elapsed)
{
    struct rs_date d = {year,month,day};
    time_t wall;
    CHECK(rs_resolve(&d, hour * 60 + minute, &wall) == 1);
    memory.clock.now = wall + second; memory.clock.wall_ms = (int64_t)memory.clock.now * 1000;
    CHECK(localtime_r(&memory.clock.now, &memory.clock.local));
    memory.clock.boot_ms += elapsed;
}
int global_lock(void)
{
    CHECK(!memory.held); memory.locks++;
    if (memory.lock_fail) return -1;
    memory.held = true;
    if (memory.appear_on_lock) memory.pending = true;
    return 91;
}
void global_unlock(int fd)
{ CHECK(fd == 91 && memory.held); memory.held = false; memory.unlocks++; }
static bool rs_busy(void)
{ CHECK(memory.held); return memory.pending || memory.apply || memory.reboot; }
static bool rs_execution_available(void) { CHECK(memory.held); return memory.available; }
static void rs_store_init(struct rs_store *store) { memset(store, 0, sizeof(*store)); }
static bool rs_store_close(struct rs_store *store)
{
    (void)store; CHECK(memory.held); memory.closed_order = ++memory.order;
    return !memory.fail_close;
}
static bool rs_store_current(const struct rs_store *store)
{ (void)store; CHECK(memory.held); return !memory.fail_revalidate; }
static bool rs_store_available(const struct rs_store *store)
{ (void)store; CHECK(memory.held); return true; }
static bool rs_destination(const struct rs_store *store, unsigned index)
{ (void)store; CHECK(memory.held && index < 2); return !memory.fail_revalidate; }
static bool rs_load(struct rs_store *store, struct rs_config *c, struct rs_state *s)
{
    (void)store; CHECK(memory.held);
    memset(c, 0, sizeof(*c)); memset(s, 0, sizeof(*s)); c->mode = RS_DAILY; c->minute = 180;
    if (memory.load_fail) return false;
    if (!memory.config && !memory.record) return true;
    return memory.config && memory.record && rs_config_parse(memory.config, c) && rs_state_parse(memory.record, c, s);
}
static void rs_clock_read(struct rs_clock *clock) { CHECK(memory.held); *clock = memory.clock; }
static bool rs_write_file(struct rs_store *store, unsigned index, json_object *o)
{
    (void)store; CHECK(memory.held && o && index < 2); memory.writes++; ++memory.order;
    if (index == 1) {
        memory.state_writes++;
        if (memory.fail_state_write) return false;
        json_object_put(memory.record); memory.record = clone(o); CHECK(memory.record);
        if (json_object_get_int64(jget(o, "consumed_at"))) {
            memory.consumed_order = memory.order;
            if (memory.advance_after_consume) {
                memory.clock.now += 60; memory.clock.wall_ms += 60000; memory.clock.boot_ms += 60000;
                CHECK(localtime_r(&memory.clock.now, &memory.clock.local));
            }
            if (memory.unsync_after_consume) memory.clock.trusted = false;
        }
        return !memory.uncertain_state_write;
    }
    memory.config_writes++;
    if (memory.fail_config_write) return false;
    json_object_put(memory.config); memory.config = clone(o); CHECK(memory.config); return true;
}
static bool rs_queue(void)
{
    CHECK(memory.held && !memory.reboot); memory.queues++; memory.queued_order = ++memory.order;
    CHECK(memory.consumed_order && memory.closed_order > memory.consumed_order && memory.queued_order > memory.closed_order);
    struct rs_config c; struct rs_state s;
    CHECK(rs_config_parse(memory.config, &c) && rs_state_parse(memory.record, &c, &s) && s.consumed_at > 0);
    if (memory.fail_queue) return false;
    memory.reboot = true; return true;
}
static json_object *save_text(const char *text)
{
    json_object *body = parse(text), *out;
    CHECK(body); memset(&error, 0, sizeof(error)); out = reboot_schedule_set(body, &error); json_object_put(body);
    CHECK(!memory.held); return out;
}
static void daily(void)
{
    json_object *out = save_text("{\"enabled\":true,\"mode\":\"daily\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[]}");
    CHECK(out && jbool(out, "applied", false) && !strcmp(jstr(out, "state"), "armed")); json_object_put(out);
}
static void baseline(void)
{ at(2026,12,31,2,59,59,1000); CHECK(reboot_schedule_tick() == 0 && memory.queues == 0); }
static void due(void)
{ at(2026,12,31,3,0,0,1000); }
int main(void)
{
#ifdef _WIN32
    CHECK(_putenv_s("TZ", "UTC0") == 0); _tzset();
#else
    CHECK(setenv("TZ", "UTC0", 1) == 0); tzset();
#endif
    json_object *out;
    reset(); at(2026,12,31,2,59,0,1000);
    out = reboot_schedule_get(&error);
    CHECK(out && !jbool(out, "enabled", true) && !strcmp(jstr(out, "mode"), "daily") && !strcmp(jstr(out, "time"), "03:00"));
    CHECK(jbool(out, "available", false) && jbool(out, "clock_trusted", false));
    CHECK(!strcmp(jstr(out, "local_time"), "2026-12-31 02:59:00") && !strcmp(jstr(out, "state"), "disabled"));
    CHECK(has_key(out, "next_at") && jget(out, "next_at") == NULL && memory.writes == 0); json_object_put(out);
    daily(); CHECK(memory.queues == 0); baseline(); due();
    CHECK(reboot_schedule_tick() == 0 && memory.queues == 1 && memory.reboot);
    memory.reboot = false;
    at(2026,12,31,3,0,1,1000); CHECK(reboot_schedule_tick() == 0 && memory.queues == 1);
    memset(&rs_watch, 0, sizeof(rs_watch));
    at(2026,12,31,3,0,2,1000); CHECK(reboot_schedule_tick() == 0 && memory.queues == 1);
    /* Reloading state / second watchdog / wall rollback never replays. */
    at(2026,12,31,2,59,59,1000); CHECK(reboot_schedule_tick() == 0);
    due(); CHECK(reboot_schedule_tick() == 0 && memory.queues == 1);
    at(2027,1,1,2,59,59,1000); CHECK(reboot_schedule_tick() == 0);
    at(2027,1,1,3,0,0,1000); CHECK(reboot_schedule_tick() == 0 && memory.queues == 2);

    /* Once is durably consumed; neither another process nor an edit resurrects
     * the old slot after a backwards clock/date transition. */
    reset(); at(2026,12,31,2,59,0,1000);
    out = save_text("{\"enabled\":true,\"mode\":\"once\",\"time\":\"03:00\",\"date\":\"2026-12-31\",\"weekdays\":[]}");
    CHECK(out && jbool(out, "applied", false)); json_object_put(out); baseline(); due();
    CHECK(reboot_schedule_tick() == 0 && memory.queues == 1); memory.reboot = false;
    memset(&rs_watch, 0, sizeof(rs_watch));
    at(2026,12,31,2,59,59,1000); CHECK(reboot_schedule_tick() == 0 && memory.queues == 1); due();
    CHECK(reboot_schedule_tick() == 0 && memory.queues == 1);
    at(2026,12,30,2,59,0,1000);
    CHECK(!save_text("{\"enabled\":true,\"mode\":\"once\",\"time\":\"03:00\",\"date\":\"2026-12-31\",\"weekdays\":[]}") && error.status == 400);

    /* Every failure consumes/skips the observation before attempting writes. */
    for (unsigned failure = 0; failure < 7; failure++) {
        reset(); at(2026,12,31,2,59,0,1000); daily(); baseline(); due();
        if (failure == 0) memory.pending = true;
        if (failure == 1) memory.apply = true;
        if (failure == 2) memory.reboot = true;
        if (failure == 3) memory.fail_state_write = true;
        if (failure == 4) memory.uncertain_state_write = true;
        if (failure == 5) memory.fail_close = true;
        if (failure == 6) memory.fail_queue = true;
        unsigned writes = memory.state_writes;
        int result = reboot_schedule_tick(); CHECK(result == (failure >= 3 ? 1 : 0));
        CHECK(memory.queues == (failure == 6 ? 1U : 0U));
        CHECK(memory.state_writes == writes + (failure >= 3 ? 1U : 0U));
        memory.pending = memory.apply = memory.reboot = memory.fail_state_write = memory.uncertain_state_write =
            memory.fail_close = memory.fail_queue = false;
        at(2026,12,31,3,0,1,1000); CHECK(reboot_schedule_tick() == 0);
        CHECK(memory.queues == (failure == 6 ? 1U : 0U));
        memset(&rs_watch, 0, sizeof(rs_watch));
        at(2026,12,31,3,0,2,1000); CHECK(reboot_schedule_tick() == 0);
        CHECK(memory.queues == (failure == 6 ? 1U : 0U));
    }
    /* A time jump, long gap, timezone edit or fresh process must not catch up. */
    for (unsigned jump = 0; jump < 6; jump++) {
        reset(); at(2026,12,31,2,59,0,1000); daily(); baseline();
        if (jump == 0) at(2026,12,31,3,0,2,7000);
        if (jump == 1) at(2026,12,31,3,0,20,1000);
        if (jump == 2) { due(); memory.clock.boot_ms -= 10000; }
        if (jump == 3) { due(); strcpy(memory.clock.zone, "CST-8"); }
        if (jump == 4) { due(); memset(&rs_watch, 0, sizeof(rs_watch)); }
        if (jump == 5) { due(); memory.clock.wall_ms += 400; }
        CHECK(reboot_schedule_tick() == 0 && memory.queues == 0);
        at(2026,12,31,3,0,21,1000); CHECK(reboot_schedule_tick() == 0 && memory.queues == 0);
    }
    for (unsigned delayed = 0; delayed < 2; delayed++) {
        reset(); at(2026,12,31,2,59,0,1000); daily(); baseline(); due();
        memory.advance_after_consume = delayed == 0; memory.unsync_after_consume = delayed == 1;
        CHECK(reboot_schedule_tick() == 0 && memory.queues == 0 && memory.consumed_order);
        memory.advance_after_consume = memory.unsync_after_consume = false; memory.clock.trusted = true;
        at(2026,12,31,3,0,1,1000); CHECK(reboot_schedule_tick() == 0 && memory.queues == 0);
    }
    /* Kernel-untrusted drafts save; becoming trusted mid-minute does not run. */
    reset(); at(2026,12,31,2,59,0,1000); memory.clock.trusted = false;
    out = save_text("{\"enabled\":true,\"mode\":\"once\",\"time\":\"03:00\",\"date\":\"2026-12-31\",\"weekdays\":[]}");
    CHECK(out && !strcmp(jstr(out, "state"), "clock_untrusted") && jget(out, "next_at") == NULL); json_object_put(out);
    baseline(); due(); CHECK(reboot_schedule_tick() == 0 && memory.queues == 0);
    memory.clock.trusted = true; at(2026,12,31,3,0,1,1000); CHECK(reboot_schedule_tick() == 0 && memory.queues == 0);
    out = reboot_schedule_get(&error); CHECK(out && !strcmp(jstr(out, "state"), "expired")); json_object_put(out);
    CHECK(!save_text("{\"enabled\":true,\"mode\":\"once\",\"time\":\"03:00\",\"date\":\"2026-12-31\",\"weekdays\":[]}") && error.status == 400);
    out = save_text("{\"enabled\":false,\"mode\":\"once\",\"time\":\"03:00\",\"date\":\"2026-12-31\",\"weekdays\":[]}");
    CHECK(out && !strcmp(jstr(out, "date"), "2026-12-31") && !strcmp(jstr(out, "state"), "disabled")); json_object_put(out);
    out = save_text("{\"enabled\":false,\"mode\":\"weekly\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[3,0]}");
    CHECK(out && json_object_array_length(jget(out, "weekdays")) == 2 && json_object_get_int(json_object_array_get_idx(jget(out, "weekdays"), 0)) == 0); json_object_put(out);

    reset(); at(2026,12,31,2,59,0,1000); memory.clock.available = memory.clock.trusted = false; memory.clock.zone[0] = 0;
    out = save_text("{\"enabled\":true,\"mode\":\"daily\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[]}");
    CHECK(out && jbool(out, "available", false) && !strcmp(jstr(out, "local_time"), "") && !strcmp(jstr(out, "state"), "clock_untrusted")); json_object_put(out);
    memory.available = false; out = reboot_schedule_get(&error);
    CHECK(out && has_key(out, "available") && !jbool(out, "available", true) && !strcmp(jstr(out, "state"), "unavailable")); json_object_put(out);
    memory.load_fail = true; out = reboot_schedule_get(&error);
    CHECK(out && !jbool(out, "available", true) && !strcmp(jstr(out, "state"), "unavailable")); json_object_put(out);
    unsigned writes = memory.writes;
    CHECK(!save_text("{\"enabled\":false,\"mode\":\"daily\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[]}") && memory.writes == writes);

    reset(); at(2026,12,31,2,59,0,1000); memory.appear_on_lock = true;
    CHECK(!save_text("{\"enabled\":false,\"mode\":\"daily\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[]}") && error.status == 409 && memory.writes == 0);
    memory.appear_on_lock = memory.pending = false; memory.lock_fail = true;
    CHECK(!reboot_schedule_get(&error) && error.status == 503);
    CHECK(reboot_schedule_tick() == 1 && !rs_watch.valid);
    memory.lock_fail = false;
    CHECK(!save_text("{\"enabled\":false,\"mode\":\"daily\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[],\"clock_trusted\":true}") && error.status == 400 && memory.writes == 0);

    /* Interrupted two-file save remains unavailable, never auto-recreated. */
    reset(); at(2026,12,31,2,59,0,1000); daily(); memory.fail_config_write = true;
    CHECK(!save_text("{\"enabled\":false,\"mode\":\"daily\",\"time\":\"04:00\",\"date\":\"\",\"weekdays\":[]}") && error.status == 500);
    memory.fail_config_write = false; writes = memory.writes;
    out = reboot_schedule_get(&error); CHECK(out && !jbool(out, "available", true)); json_object_put(out);
    CHECK(reboot_schedule_tick() == 1 && memory.queues == 0 && memory.writes == writes);

    /* Ambiguous/nonexistent local minutes cannot be silently normalized or
     * queued. Disabled once keeps a valid calendar draft for later editing. */
    reset(); at(2026,1,1,0,0,0,1000);
#ifdef _WIN32
    CHECK(_putenv_s("TZ", "EST5EDT") == 0); _tzset();
#else
    CHECK(setenv("TZ", "EST5EDT,M3.2.0/2,M11.1.0/2", 1) == 0); tzset();
#endif
    CHECK(!save_text("{\"enabled\":true,\"mode\":\"once\",\"time\":\"02:30\",\"date\":\"2026-03-08\",\"weekdays\":[]}") && !strcmp(error.code, "invalid_local_time"));
    CHECK(!save_text("{\"enabled\":true,\"mode\":\"once\",\"time\":\"01:30\",\"date\":\"2026-11-01\",\"weekdays\":[]}") && !strcmp(error.code, "invalid_local_time"));
    out = save_text("{\"enabled\":false,\"mode\":\"once\",\"time\":\"01:30\",\"date\":\"2026-11-01\",\"weekdays\":[]}");
    CHECK(out && !strcmp(jstr(out, "state"), "disabled")); json_object_put(out);
#ifdef _WIN32
    CHECK(_putenv_s("TZ", "UTC0") == 0); _tzset();
#else
    CHECK(setenv("TZ", "UTC0", 1) == 0); tzset();
#endif
    reset(); CHECK(!memory.held);
    printf("reboot schedule memory-only API/queue passed (%u assertions)\n", checks);
    return 0;
}
