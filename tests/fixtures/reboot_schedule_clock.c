/* SPDX-License-Identifier: GPL-2.0-only */
static struct { bool zone_fail; int sync, status, boot_fail; time_t now; long long boot; } clock_fixture;
static unsigned checks;
#define CHECK(x) do { checks++; if (!(x)) { fprintf(stderr, "clock:%d: %s\n", __LINE__, #x); abort(); } } while (0)
static bool rs_timezone(char out[81])
{
    if (clock_fixture.zone_fail) return false;
    strcpy(out, "UTC0"); return true;
}
static int fixture_adjtimex(struct timex *tx)
{ CHECK(tx->modes == 0 && tx->status == 0); tx->status = clock_fixture.status; return clock_fixture.sync; }
static int fixture_clock_gettime(int clock_id, struct timespec *out)
{
    CHECK(clock_id == CLOCK_BOOTTIME || clock_id == CLOCK_REALTIME);
    out->tv_sec = clock_id == CLOCK_BOOTTIME ? (time_t)clock_fixture.boot : clock_fixture.now;
    out->tv_nsec = 123000000;
    return clock_id == CLOCK_BOOTTIME ? clock_fixture.boot_fail : 0;
}
int main(void)
{
    struct rs_clock clock;
#ifdef _WIN32
    CHECK(_putenv_s("TZ", "UTC0") == 0); _tzset();
#else
    CHECK(setenv("TZ", "UTC0", 1) == 0); tzset();
#endif
    memset(&clock_fixture, 0, sizeof(clock_fixture)); clock_fixture.now = 1798671600; clock_fixture.boot = 500;
    rs_clock_read(&clock); CHECK(clock.available && clock.trusted && clock.boot_ms == 500123);
    clock_fixture.status = STA_UNSYNC; rs_clock_read(&clock); CHECK(clock.available && !clock.trusted);
    clock_fixture.status = 0; clock_fixture.sync = TIME_ERROR; rs_clock_read(&clock); CHECK(!clock.trusted);
    clock_fixture.sync = -1; rs_clock_read(&clock); CHECK(!clock.trusted);
    clock_fixture.sync = 0; clock_fixture.boot_fail = -1; rs_clock_read(&clock); CHECK(!clock.trusted);
    clock_fixture.boot_fail = 0; clock_fixture.boot = -1; rs_clock_read(&clock); CHECK(!clock.trusted);
    clock_fixture.boot = 0; clock_fixture.now = RS_MIN_EPOCH - 1; rs_clock_read(&clock); CHECK(!clock.trusted);
    clock_fixture.now = 1798671600; clock_fixture.zone_fail = true; rs_clock_read(&clock); CHECK(!clock.available && !clock.trusted && !*clock.zone);
    printf("reboot schedule clock-boundary passed (%u assertions)\n", checks);
    return 0;
}
