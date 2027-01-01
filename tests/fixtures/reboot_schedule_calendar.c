/* SPDX-License-Identifier: GPL-2.0-only */
static unsigned checks;
#define CHECK(x) do { checks++; if (!(x)) { fprintf(stderr, "calendar:%d: %s\n", __LINE__, #x); abort(); } } while (0)
static bool rs_busy(void) { return false; }
static void zone(const char *value)
{
#ifdef _WIN32
    CHECK(_putenv_s("TZ", value) == 0); _tzset();
#else
    CHECK(setenv("TZ", value, 1) == 0); tzset();
#endif
}
static json_object *parsed(const char *text)
{ return parse_json_request(text, strlen(text)); }
static struct rs_config config(const char *text)
{
    struct rs_config c;
    json_object *o = parsed(text);
    CHECK(o && rs_config_parse(o, &c)); json_object_put(o); return c;
}
static time_t instant(int y, int m, int d, int minute)
{
    time_t t;
    struct rs_date date = {y,m,d};
    CHECK(rs_resolve(&date, minute, &t) == 1); return t;
}
static void invalid_config(void)
{
    static const char *const bad[] = {
        "{}",
        "{\"enabled\":0,\"mode\":\"daily\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[]}",
        "{\"enabled\":false,\"mode\":\"daily\",\"time\":\"3:00\",\"date\":\"\",\"weekdays\":[]}",
        "{\"enabled\":false,\"mode\":\"daily\",\"time\":\"24:00\",\"date\":\"\",\"weekdays\":[]}",
        "{\"enabled\":false,\"mode\":\"weekly\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[]}",
        "{\"enabled\":false,\"mode\":\"weekly\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[1,1]}",
        "{\"enabled\":false,\"mode\":\"weekly\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[7]}",
        "{\"enabled\":false,\"mode\":\"weekly\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[1.0]}",
        "{\"enabled\":false,\"mode\":\"weekly\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[\"1\"]}",
        "{\"enabled\":false,\"mode\":\"daily\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[1]}",
        "{\"enabled\":false,\"mode\":\"daily\",\"time\":\"03:00\",\"date\":\"2026-01-01\",\"weekdays\":[]}",
        "{\"enabled\":false,\"mode\":\"once\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[]}",
        "{\"enabled\":false,\"mode\":\"once\",\"time\":\"03:00\",\"date\":\"2026-02-30\",\"weekdays\":[]}",
        "{\"enabled\":false,\"mode\":\"once\",\"time\":\"03:00\",\"date\":\"2100-01-01\",\"weekdays\":[]}",
        "{\"enabled\":false,\"mode\":\"daily\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[],\"state\":\"armed\"}",
        "{\"enabled\":false,\"mode\":\"daily\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[],\"available\":true}",
        NULL
    };
    for (unsigned i = 0; bad[i]; i++) {
        json_object *o = parsed(bad[i]); struct rs_config c;
        CHECK(!o || !rs_config_parse(o, &c)); json_object_put(o);
    }
    CHECK(!parsed("{\"enabled\":false,\"enabl\\u0065d\":true}"));
    CHECK(!parsed("{\"time\":\"03:00\\u0000junk\"}"));
}
int main(void)
{
    struct rs_date d;
    struct rs_state state = {.generation = 1};
    struct rs_config c;
    time_t next, now, expected;
    char civil[17];
    zone("UTC0"); invalid_config();
    CHECK(rs_date_parse("2024-02-29", &d)); CHECK(!rs_date_parse("2025-02-29", &d));
    CHECK(!rs_date_parse("2026-02-30", &d)); CHECK(!rs_date_parse("2026-04-31", &d));
    CHECK(!rs_date_parse("2023-12-31", &d)); CHECK(rs_date_parse("2099-12-31", &d));
    CHECK(!rs_day_next(&d)); CHECK(!rs_date_parse("2100-01-01", &d));
    CHECK(rs_date_parse("2024-02-28", &d) && rs_day_next(&d) && d.day == 29);
    CHECK(rs_day_next(&d) && d.month == 3 && d.day == 1);
    CHECK(rs_date_parse("2026-12-31", &d) && rs_day_next(&d) && d.year == 2027 && d.month == 1 && d.day == 1);
    CHECK(rs_weekday(&d) == 5);
    CHECK(rs_date_parse("2026-02-01", &d) && rs_weekday(&d) == 0);
    CHECK(rs_zone_valid("UTC0")); CHECK(rs_zone_valid("CST-8"));
    CHECK(rs_zone_valid("EST5EDT,M3.2.0/2,M11.1.0/2"));
    CHECK(rs_zone_valid("<+1030>-10:30<+11>-11,M10.1.0/2,M4.1.0/2"));
    CHECK(!rs_zone_valid("UTC")); CHECK(!rs_zone_valid(":/etc/passwd"));
    CHECK(!rs_zone_valid("Europe/London")); CHECK(!rs_zone_valid("ABC99"));
    CHECK(!rs_zone_valid("EST5EDT")); CHECK(!rs_zone_valid("EST5EDT,M13.1.0,M11.1.0"));
    CHECK(!rs_zone_valid("EST5EDT,M3.2.0/2")); CHECK(!rs_zone_valid("UTC0;reboot"));

    c = config("{\"enabled\":true,\"mode\":\"daily\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[]}");
    now = instant(2026,12,31,180) + 1;
    CHECK(rs_next(&c, &state, now, &next) && next == instant(2027,1,1,180));
    now = instant(2024,2,28,181);
    CHECK(rs_next(&c, &state, now, &next) && next == instant(2024,2,29,180));
    now = instant(2025,2,28,181);
    CHECK(rs_next(&c, &state, now, &next) && next == instant(2025,3,1,180));
    c.mode = RS_WEEKLY; c.days = (1U << 0) | (1U << 3);
    now = instant(2026,12,31,181);
    CHECK(rs_next(&c, &state, now, &next) && next == instant(2027,1,3,180));
    now = instant(2027,1,3,181);
    CHECK(rs_next(&c, &state, now, &next) && next == instant(2027,1,6,180));
    c.mode = RS_ONCE; c.days = 0; c.date = (struct rs_date){2027,1,1};
    CHECK(rs_next(&c, &state, instant(2026,12,31,181), &next) && next == instant(2027,1,1,180));
    CHECK(!rs_next(&c, &state, instant(2027,1,1,181), &next));
    state.consumed_at = instant(2027,1,1,180);
    CHECK(rs_civil(&c.date, c.minute, state.consumed_civil));
    CHECK(!rs_next(&c, &state, instant(2026,12,31,181), &next));
    json_object *record = rs_state_json(&c, &state); struct rs_state decoded;
    CHECK(record && rs_state_parse(record, &c, &decoded) && decoded.consumed_at == state.consumed_at);
    c.minute++; CHECK(!rs_state_parse(record, &c, &decoded)); c.minute--; json_object_put(record);
    CHECK(rs_civil(&c.date, c.minute, civil) && rs_civil_valid(civil));
    CHECK(!rs_civil_valid("2026-02-30T03:00")); CHECK(!rs_civil_valid("2026-01-01T24:00"));

    zone("CST-8");
    expected = instant(2027,1,1,180);
    zone("UTC0"); CHECK(expected == instant(2026,12,31,19 * 60));

    /* Windows uses the real CRT US rule; Linux uses the exact supported POSIX
     * rule string. Both intentionally test the SAME 2026 transition dates. */
#ifdef _WIN32
    zone("EST5EDT");
#else
    zone("EST5EDT,M3.2.0/2,M11.1.0/2");
#endif
    d = (struct rs_date){2026,3,8}; CHECK(rs_resolve(&d, 150, &next) == 0);
    d = (struct rs_date){2026,11,1}; CHECK(rs_resolve(&d, 90, &next) == 2);
    c.mode = RS_DAILY; c.days = 0; c.minute = 150; memset(&state, 0, sizeof(state));
    now = instant(2026,3,7,181);
    CHECK(rs_next(&c, &state, now, &next) && next == instant(2026,3,9,150));
    c.minute = 90; now = instant(2026,10,31,181);
    CHECK(rs_next(&c, &state, now, &next) && next == instant(2026,11,2,90));
    c.mode = RS_WEEKLY; c.days = 1U << 0; c.minute = 150; now = instant(2026,3,7,181);
    CHECK(rs_next(&c, &state, now, &next) && next == instant(2026,3,15,150));

    zone("UTC0");
    printf("reboot schedule real-json-c/libc calendar passed (%u assertions)\n", checks);
    return 0;
}
