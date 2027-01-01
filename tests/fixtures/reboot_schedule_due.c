/* SPDX-License-Identifier: GPL-2.0-only */
/* Only extracted calendar/observation/tick code and real json-c execute here.
 * Every lock, clock, store, durability and queue boundary is memory-only.
 * No production filesystem function, CGI, watchdog or reboot is executed. */
static struct {
    struct rs_config config;
    struct rs_state state;
    struct rs_clock clock;
    json_object *record;
    bool held, lock_fail, load_fail, busy;
    unsigned locks, unlocks, closes, writes, queues, order, consumed_order, closed_order;
    int inject, after_seconds, after_fault;
    time_t expected;
} memory;
static unsigned checks, no_due_cases, invalid_cases, exact_cases, deadline_cases;
static const char *case_name = "setup";
#define CHECK(x) do { checks++; if (!(x)) { fprintf(stderr, "due:%s:%d: %s\n", case_name, __LINE__, #x); exit(2); } } while (0)
static void zone(const char *value)
{
#ifdef _WIN32
    CHECK(_putenv_s("TZ", value) == 0); _tzset();
#else
    CHECK(setenv("TZ", value, 1) == 0); tzset();
#endif
}
static time_t instant(int year, int month, int day, int minute)
{
    struct rs_date date = {year, month, day};
    time_t value = 0;
    CHECK(rs_resolve(&date, minute, &value) == 1);
    return value;
}
static void at(time_t value, int elapsed_ms)
{
    memory.clock.now = value;
    memory.clock.wall_ms = (int64_t)value * 1000;
    memory.clock.boot_ms += elapsed_ms;
    CHECK(localtime_r(&value, &memory.clock.local));
}
static void snapshot(void)
{
    json_object_put(memory.record);
    memory.record = rs_state_json(&memory.config, &memory.state);
    CHECK(memory.record);
}
static void reset(void)
{
    json_object_put(memory.record);
    memset(&memory, 0, sizeof(memory)); memset(&rs_watch, 0, sizeof(rs_watch));
    memory.config.enabled = true; memory.config.mode = RS_DAILY; memory.config.minute = 180;
    memory.state.generation = 1;
    memory.clock.available = memory.clock.trusted = true;
    strcpy(memory.clock.zone, "UTC0"); memory.clock.boot_ms = 1000000;
    memory.expected = instant(2026, 12, 31, 180);
    at(memory.expected - 1, 0); memory.state.saved_at = (int64_t)memory.expected - 60;
    snapshot();
}
int global_lock(void)
{
    CHECK(!memory.held); memory.locks++;
    if (memory.lock_fail) return -1;
    memory.held = true; return 91;
}
void global_unlock(int fd)
{ CHECK(fd == 91 && memory.held); memory.held = false; memory.unlocks++; }
static void rs_store_init(struct rs_store *store) { memset(store, 0, sizeof(*store)); }
static bool rs_store_close(struct rs_store *store)
{
    (void)store; CHECK(memory.held); memory.closes++; memory.closed_order = ++memory.order;
    return true;
}
static bool rs_load(struct rs_store *store, struct rs_config *config, struct rs_state *state)
{
    (void)store; CHECK(memory.held);
    *config = memory.config; *state = memory.state;
    return !memory.load_fail;
}
static void rs_clock_read(struct rs_clock *clock) { CHECK(memory.held); *clock = memory.clock; }
static bool rs_busy(void) { CHECK(memory.held); return memory.busy; }
static bool rs_write_file(struct rs_store *store, unsigned index, json_object *record)
{
    (void)store; CHECK(memory.held && index == 1 && record);
    memory.writes++; memory.consumed_order = ++memory.order;
    json_object_put(memory.record); memory.record = json_object_get(record);
    memory.state.consumed_at = json_object_get_int64(jget(record, "consumed_at"));
    const char *civil = jstr(record, "consumed_civil");
    CHECK(strlen(civil) == 16); memcpy(memory.state.consumed_civil, civil, 17);
    if (memory.after_seconds) at(memory.clock.now + memory.after_seconds, memory.after_seconds * 1000);
    if (memory.after_fault == 1) memory.clock.available = false;
    if (memory.after_fault == 2) memory.clock.trusted = false;
    if (memory.after_fault == 3) strcpy(memory.clock.zone, "CST-8");
    if (memory.after_fault == 4) memory.clock.now--;
    if (memory.after_fault == 5) memory.clock.boot_ms -= 1000;
    if (memory.after_fault == 6) memory.clock.wall_ms -= 1000;
    if (memory.after_fault == 7) memory.clock.wall_ms += 251;
    if (memory.after_fault == 8) memory.clock.boot_ms += 251;
    return true;
}
static bool rs_store_current(const struct rs_store *store)
{ (void)store; CHECK(memory.held); return true; }
static bool rs_destination(const struct rs_store *store, unsigned index)
{ (void)store; CHECK(memory.held && index < 2); return true; }
static bool rs_queue(void)
{
    CHECK(memory.held && memory.writes == 1);
    CHECK(memory.state.consumed_at == (int64_t)memory.expected);
    CHECK(memory.closed_order > memory.consumed_order);
    memory.queues++; CHECK(++memory.order > memory.closed_order);
    return true;
}
static bool rs_observe(struct rs_observation *watch, const struct rs_config *config,
                       const struct rs_state *state, const struct rs_clock *clock,
                       time_t *due, char civil[17])
{
    if (!memory.inject) return rs_observe_real(watch, config, state, clock, due, civil);
    /* Explicit broken-output contract injection, NOT a real observation. */
    strcpy(civil, "2026-12-31T03:00");
    if (memory.inject == 2) *due = 0;
    if (memory.inject == 3) *due = (time_t)(RS_MIN_SLOT - 1);
    if (memory.inject == 4) *due = (time_t)(RS_MAX_EPOCH + 1);
    if (memory.inject == 5) *due = (time_t)RS_MIN_SLOT;
    if (memory.inject == 6) *due = (time_t)RS_MAX_EPOCH;
    return true; /* inject == 1 deliberately leaves *due untouched */
}
/* PRODUCTION_TICK */
static void prime(void)
{
    CHECK(reboot_schedule_tick() == 0);
    CHECK(!memory.held && memory.unlocks == 1 && memory.closes == 1);
    CHECK(memory.writes == 0 && memory.queues == 0);
}
static void unchanged_tick(int expected_result)
{
    char before[4096];
    const char *text = json_object_to_json_string_ext(memory.record, JSON_C_TO_STRING_PLAIN);
    CHECK(strlen(text) < sizeof(before)); strcpy(before, text);
    unsigned writes = memory.writes, queues = memory.queues, unlocks = memory.unlocks, closes = memory.closes;
    CHECK(reboot_schedule_tick() == expected_result);
    CHECK(memory.writes == writes && memory.queues == queues);
    CHECK(!strcmp(before, json_object_to_json_string_ext(memory.record, JSON_C_TO_STRING_PLAIN)));
    CHECK(!memory.held && memory.unlocks == unlocks + 1 && memory.closes == closes + 1);
}
static void no_due(void)
{
    struct rs_observation watch = rs_watch;
    time_t output = 123;
    char civil[17] = "";
    CHECK(!rs_observe_real(&rs_watch, &memory.config, &memory.state, &memory.clock, &output, civil));
    CHECK(output == 123); rs_watch = watch;
    unchanged_tick(0); no_due_cases++;
}
static void exact_slots(void)
{
    for (int second = 0; second < 5; second++) {
        case_name = "exact-slot"; reset(); prime(); at(memory.expected + second, (second + 1) * 1000);
        struct rs_observation watch = rs_watch;
        time_t output = 0; char civil[17] = "";
        CHECK(rs_observe_real(&rs_watch, &memory.config, &memory.state, &memory.clock, &output, civil));
        CHECK(output == memory.expected && !strcmp(civil, "2026-12-31T03:00")); rs_watch = watch;
        CHECK(reboot_schedule_tick() == 0);
        CHECK(memory.writes == 1 && memory.queues == 1 && !memory.held);
        CHECK(memory.state.consumed_at == (int64_t)memory.expected);
        CHECK(!strcmp(memory.state.consumed_civil, "2026-12-31T03:00"));
        CHECK(memory.unlocks == 2 && memory.closes == 3);
        at(memory.expected + second + 1, 1000); unchanged_tick(0);
        CHECK(memory.writes == 1 && memory.queues == 1); exact_cases++;
    }
}
static void no_due_matrix(void)
{
    static const char *const names[] = {
        "cold", "disabled", "unavailable", "untrusted", "generation", "timezone",
        "wrong-minute", "weekly", "once", "gap", "second-five", "drift-plus",
        "drift-minus", "high-utc", "high-civil", "saved", "consumed-utc", "consumed-civil",
        "zero-elapsed", "negative-elapsed", "wall-backwards", "bad-calendar"
    };
    for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        case_name = names[i]; reset(); if (i) prime(); at(memory.expected, 1000);
        if (i == 1) memory.config.enabled = false;
        if (i == 2) memory.clock.available = false;
        if (i == 3) memory.clock.trusted = false;
        if (i == 4) memory.state.generation++;
        if (i == 5) strcpy(memory.clock.zone, "CST-8");
        if (i == 6) memory.config.minute++;
        if (i == 7) { memory.config.mode = RS_WEEKLY; memory.config.days = 1U << 0; }
        if (i == 8) { memory.config.mode = RS_ONCE; memory.config.date = (struct rs_date){2027, 1, 1}; }
        if (i == 9) memory.clock.boot_ms += 5000;
        if (i == 10) { at(memory.expected + 5, 0); memory.clock.boot_ms += 5000; }
        if (i == 11) memory.clock.wall_ms += 251;
        if (i == 12) memory.clock.boot_ms += 251;
        if (i == 13) rs_watch.high_utc = (int64_t)memory.expected;
        if (i == 14) strcpy(rs_watch.high_civil, "2026-12-31T03:00");
        if (i == 15) memory.state.saved_at = (int64_t)memory.expected;
        if (i == 16) memory.state.consumed_at = (int64_t)memory.expected;
        if (i == 17) strcpy(memory.state.consumed_civil, "2026-12-31T03:00");
        if (i == 18) memory.clock.boot_ms -= 1000;
        if (i == 19) memory.clock.boot_ms -= 2000;
        if (i == 20) memory.clock.wall_ms -= 2000;
        if (i == 21) memory.clock.local.tm_mday = 32;
        no_due();
        /* With at least one rejected observation of the due minute, recovery
         * cannot catch it up. Disabled deliberately bypasses observe entirely. */
        if (i != 1 && i != 21) {
            memory.clock.available = memory.clock.trusted = true;
            at(memory.expected + 1, 1000); unchanged_tick(0);
        }
    }
    /* Local fields are deliberately synthetic: this is a resolver boundary
     * test, not a claim that an impossible real clock produces a gap minute. */
#ifdef _WIN32
    zone("EST5EDT");
#else
    zone("EST5EDT,M3.2.0/2,M11.1.0/2");
#endif
    for (int ambiguous = 0; ambiguous < 2; ambiguous++) {
        case_name = ambiguous ? "resolver-two" : "resolver-zero";
        reset();
        memory.config.minute = ambiguous ? 90 : 150;
        memory.clock.local = (struct tm){.tm_year = 126, .tm_mon = ambiguous ? 10 : 2,
            .tm_mday = ambiguous ? 1 : 8, .tm_hour = ambiguous ? 1 : 2, .tm_min = 30};
        rs_watch.valid = true; rs_watch.generation = memory.state.generation;
        rs_watch.wall = (int64_t)memory.clock.now - 1; rs_watch.wall_ms = memory.clock.wall_ms - 1000;
        rs_watch.boot_ms = memory.clock.boot_ms - 1000; strcpy(rs_watch.zone, memory.clock.zone);
        time_t output = 123;
        struct rs_date date = {2026, ambiguous ? 11 : 3, ambiguous ? 1 : 8};
        CHECK(rs_resolve(&date, memory.config.minute, &output) == (ambiguous ? 2 : 0));
        CHECK(output == 123); no_due();
    }
    zone("UTC0");
}
static void output_contract(void)
{
    static const char *const names[] = {"", "true-no-output", "true-zero", "true-below-min", "true-above-max"};
    for (int mode = 1; mode <= 4; mode++) {
        case_name = names[mode]; reset(); prime(); at(memory.expected, 1000); memory.inject = mode;
        unchanged_tick(1); CHECK(memory.writes == 0 && memory.queues == 0); invalid_cases++;
    }
    /* Both exact range endpoints must pass the guard, not RS_MIN_EPOCH's
     * narrower trusted-clock lower bound. Observation is intentionally stubbed. */
    for (int mode = 5; mode <= 6; mode++) {
        case_name = mode == 5 ? "guard-min-margin" : "guard-max"; reset(); prime();
        memory.expected = (time_t)(mode == 5 ? RS_MIN_SLOT : RS_MAX_EPOCH);
        CHECK((int64_t)memory.expected == (mode == 5 ? RS_MIN_SLOT : RS_MAX_EPOCH));
        at(memory.expected, 1000); memory.inject = mode;
        CHECK(reboot_schedule_tick() == 0 && memory.writes == 1 && memory.queues == 1 && !memory.held);
        CHECK(memory.state.consumed_at == (int64_t)memory.expected);
    }
}
static void final_deadline(void)
{
    for (int seconds = 4; seconds <= 5; seconds++) {
        case_name = seconds == 4 ? "after-due-plus-four" : "after-due-plus-five";
        reset(); prime(); at(memory.expected, 1000); memory.after_seconds = seconds;
        CHECK(reboot_schedule_tick() == 0);
        CHECK(memory.writes == 1 && memory.queues == (seconds == 4 ? 1U : 0U));
        CHECK(memory.state.consumed_at == (int64_t)memory.expected && !memory.held);
        memory.after_seconds = 0; at(memory.clock.now + 1, 1000); unchanged_tick(0);
        CHECK(memory.writes == 1 && memory.queues == (seconds == 4 ? 1U : 0U)); deadline_cases++;
    }
    static const char *const names[] = {"", "after-unavailable", "after-untrusted", "after-zone",
        "after-now-backwards", "after-boot-backwards", "after-wall-backwards", "after-drift-plus", "after-drift-minus"};
    for (int fault = 1; fault <= 8; fault++) {
        case_name = names[fault]; reset(); prime(); at(memory.expected, 1000); memory.after_fault = fault;
        CHECK(reboot_schedule_tick() == 0 && memory.writes == 1 && memory.queues == 0);
        CHECK(memory.state.consumed_at == (int64_t)memory.expected && !memory.held);
        CHECK(memory.closes == 3 && memory.unlocks == 2);
        memory.after_fault = 0; memory.clock.available = memory.clock.trusted = true;
        strcpy(memory.clock.zone, "UTC0"); at(memory.expected + 1, 1000); unchanged_tick(0);
        CHECK(memory.writes == 1 && memory.queues == 0); deadline_cases++;
    }
}
int main(void)
{
    zone("UTC0");
    exact_slots(); no_due_matrix(); output_contract(); final_deadline();
    case_name = "load-failure"; reset(); memory.load_fail = true; unchanged_tick(1);
    CHECK(memory.writes == 0 && memory.queues == 0 && !rs_watch.valid);
    case_name = "lock-failure"; reset(); memory.lock_fail = true;
    CHECK(reboot_schedule_tick() == 1 && !memory.held && !rs_watch.valid);
    CHECK(memory.unlocks == 0 && memory.closes == 0 && memory.writes == 0 && memory.queues == 0);
    json_object_put(memory.record); memory.record = NULL;
    printf("reboot schedule strict due passed (%u assertions; exact=%u no-due=%u invalid-output=%u deadline=%u)\n",
           checks, exact_cases, no_due_cases, invalid_cases, deadline_cases);
    return 0;
}
