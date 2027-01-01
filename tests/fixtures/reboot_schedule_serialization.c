/* SPDX-License-Identifier: GPL-2.0-only */
/* Pure serializer/parser and real json-c only: no production I/O or clocks. */
static unsigned checks;
#define CHECK(x) do { checks++; if (!(x)) { fprintf(stderr, "serialization:%d: %s\n", __LINE__, #x); abort(); } } while (0)
static bool rs_busy(void) { return false; }

static void round_trip(const struct rs_config *c, const char *time_text, const char *date)
{
    struct rs_config parsed;
    json_object *o = rs_config_json(c);
    CHECK(o);
    CHECK(!strcmp(json_object_get_string(jget(o, "time")), time_text));
    CHECK(!strcmp(json_object_get_string(jget(o, "date")), date));
    CHECK(rs_config_parse(o, &parsed) && rs_config_equal(c, &parsed));
    json_object_put(o);
}

int main(void)
{
    struct rs_config c = {.enabled = true, .mode = RS_DAILY};
    static const int bad_minutes[] = {INT_MIN, -1, 1440, INT_MAX};
    static const struct rs_date bad_dates[] = {
        {INT_MIN, 1, 1}, {INT_MAX, 1, 1}, {2023, 12, 31}, {2100, 1, 1},
        {2024, INT_MIN, 1}, {2024, INT_MAX, 1}, {2024, 0, 1}, {2024, 13, 1},
        {2024, 1, INT_MIN}, {2024, 1, INT_MAX}, {2024, 1, 0}, {2024, 1, 32},
        {2025, 2, 29}, {2024, 4, 31}
    };
    CHECK(!rs_config_json(NULL));
    /* Every parser-valid minute, all weekly masks, both enabled states. */
    for (int minute = 0; minute < 1440; minute++) {
        char expected[6];
        expected[0] = (char)('0' + minute / 600);
        expected[1] = (char)('0' + minute / 60 % 10);
        expected[2] = ':';
        expected[3] = (char)('0' + minute % 60 / 10);
        expected[4] = (char)('0' + minute % 10); expected[5] = 0;
        c.minute = minute; c.enabled = minute % 2 != 0;
        round_trip(&c, expected, "");
    }
    c.minute = 0; c.mode = RS_WEEKLY;
    for (unsigned days = 1; days <= 127; days++) {
        c.days = days; round_trip(&c, "00:00", "");
    }
    c.days = 0; CHECK(!rs_config_json(&c));
    c.days = 128; CHECK(!rs_config_json(&c));
    c.days = UINT_MAX; CHECK(!rs_config_json(&c));
    c.days = 0; c.mode = RS_ONCE; c.date = (struct rs_date){2024, 1, 1};
    round_trip(&c, "00:00", "2024-01-01");
    c.minute = 1439; c.date = (struct rs_date){2099, 12, 31};
    round_trip(&c, "23:59", "2099-12-31");
    c.date = (struct rs_date){2024, 2, 29};
    round_trip(&c, "23:59", "2024-02-29");
    for (unsigned i = 0; i < sizeof(bad_dates) / sizeof(bad_dates[0]); i++) {
        c.date = bad_dates[i]; CHECK(!rs_config_json(&c));
    }
    c.date = (struct rs_date){2024, 1, 1};
    for (unsigned i = 0; i < sizeof(bad_minutes) / sizeof(bad_minutes[0]); i++) {
        c.minute = bad_minutes[i]; CHECK(!rs_config_json(&c));
    }
    c.minute = 0; c.days = 1; CHECK(!rs_config_json(&c));
    c.days = 0; c.mode = (enum rs_mode)-1; CHECK(!rs_config_json(&c));
    c.mode = (enum rs_mode)INT_MAX; CHECK(!rs_config_json(&c));
    c.mode = RS_DAILY; CHECK(!rs_config_json(&c)); /* stale non-once date */
    c.date = (struct rs_date){0}; c.days = 1; CHECK(!rs_config_json(&c));
    printf("reboot schedule serialization passed (%u assertions)\n", checks);
    return 0;
}
