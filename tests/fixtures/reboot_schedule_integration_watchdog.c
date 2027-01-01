/* SPDX-License-Identifier: GPL-2.0-only */
/* Pure memory boundaries: not a real watchdog/lease/reboot execution. */
static struct {
    int health[3], health_calls;
    bool lease, marker, apply, maintenance, tick_marker, lose_in_maintenance, lose_in_tick, command_fail;
    unsigned ticks, maintenance_calls, commands, logs, unlinks, accesses, assertions;
    long long now;
} f;
#define CHECK(x) do { f.assertions++; assert(x); } while (0)
int apply_watchdog(void) {
    CHECK(f.health_calls < 3);
    int result = f.health[f.health_calls++];
    f.lease = result == 0;
    return result;
}
int maintenance_watchdog(void) { CHECK(f.lease); f.maintenance_calls++; if (f.lose_in_maintenance) f.health[1] = 1; return 0; }
int reboot_schedule_tick(void) {
    CHECK(f.lease); f.ticks++;
    if (f.tick_marker) f.marker = true;
    if (f.lose_in_tick) f.health[2] = 1;
    return 0;
}
bool apply_is_pending(void) { CHECK(f.lease); return f.apply; }
bool maintenance_is_pending(void) { CHECK(f.lease); return f.maintenance; }
long long monotime(void) { CHECK(f.lease); return f.now; }
static int fixture_access(const char *path, int mode) {
    CHECK(f.lease && mode == 0 && !strcmp(path, R3G_RUNTIME "/reboot")); f.accesses++; return f.marker ? 0 : -1;
}
static int fixture_unlink(const char *path) { CHECK(f.lease && !strcmp(path, R3G_RUNTIME "/reboot")); f.unlinks++; f.marker = false; return 0; }
int run_command(const char *const args[], char *out, size_t capacity, unsigned timeout) {
    CHECK(f.lease && !out && !capacity);
    if (!strcmp(args[0], "/sbin/reboot")) { CHECK(!args[1] && timeout == 5); f.commands++; return f.command_fail ? 1 : 0; }
    CHECK(!strcmp(args[0], "/usr/bin/logger") && timeout == 2); f.logs++; return 0;
}
#ifndef F_OK
#define F_OK 0
#endif
#define access fixture_access
#define unlink fixture_unlink
/* PRODUCTION_CYCLE */
#undef access
#undef unlink
static void reset(void) { unsigned count = f.assertions; memset(&f, 0, sizeof(f)); f.assertions = count; f.now = 100; }
static void cycle(long long *at) { f.health_calls = 0; watchdog_cycle(at); }
int main(void) {
    long long at = 99;
    reset(); f.health[0] = 1; f.marker = true; cycle(&at);
    CHECK(!at && !f.ticks && !f.maintenance_calls && !f.commands && !f.accesses && f.marker);
    reset(); at = 99; f.marker = true; f.lose_in_maintenance = true; cycle(&at);
    CHECK(!at && f.maintenance_calls == 1 && !f.ticks && !f.commands && !f.accesses && f.marker);
    reset(); at = 99; f.marker = true; f.lose_in_tick = true; cycle(&at);
    CHECK(!at && f.ticks == 1 && !f.commands && !f.accesses && f.marker);
    reset(); at = 0; f.tick_marker = true; cycle(&at);
    CHECK(at == 103 && f.marker && f.commands == 0 && f.ticks == 1);
    f.now = 102; cycle(&at); CHECK(at == 103 && !f.commands);
    f.health[0] = 1; f.now = 103; cycle(&at); CHECK(!at && f.marker && !f.commands);
    f.health[0] = 0; f.now = 200; cycle(&at); CHECK(at == 203 && !f.commands);
    f.now = 203; cycle(&at); CHECK(!at && f.commands == 1 && f.unlinks == 1 && !f.marker);
    reset(); at = 99; f.marker = f.apply = true; cycle(&at); CHECK(!at && !f.commands && f.marker);
    reset(); at = 99; f.marker = f.maintenance = true; cycle(&at); CHECK(!at && !f.commands && f.marker);
    reset(); at = 99; cycle(&at); CHECK(!at && !f.commands);
    reset(); at = 99; f.marker = true; f.now = 0; cycle(&at); CHECK(!at && !f.commands && f.marker);
    reset(); at = 99; f.marker = f.command_fail = true; cycle(&at);
    CHECK(!at && f.commands == 1 && f.logs == 1 && f.unlinks == 1);
    printf("reboot integration watchdog passed (%u assertions)\n", f.assertions); return 0;
}
