/* SPDX-License-Identifier: GPL-2.0-only */

/* fw4 atomically publishes this one-line marker only for successfully loaded
 * rulesets with rolling time windows. No marker means no horizon to extend. */
#define SCHEDULE_STATE "/var/run/r3g-schedule.state"
#define SCHEDULE_ATTEMPT R3G_RUNTIME "/schedule.attempt"
#define SCHEDULE_MIN_EPOCH 1704067200LL /* 2024-01-01 UTC */
#define SCHEDULE_INTERVAL 86400LL
#define SCHEDULE_CLOCK_STEP 300LL

/* Format: decimal render epoch, integer /proc/uptime seconds, date +%z. */
static bool schedule_due(const char *state)
{
    char wall[11], boot[11], zone[6], current[6], newline, extra;
    uint64_t epoch, uptime, offset;
    struct timespec elapsed;
    struct tm local;
    time_t rendered, now;
    long long age, drift;
    if (sscanf(state, "%10[0-9]%*1[ ]%10[0-9]%*1[ ]%5[+0123456789-]%c%c",
               wall, boot, zone, &newline, &extra) != 4 || newline != '\n' || strlen(zone) != 5 ||
        (zone[0] != '+' && zone[0] != '-') || !decimal(zone + 1, 2359, &offset) || offset % 100 >= 60 ||
        !decimal(wall, UINT32_MAX, &epoch) || !decimal(boot, UINT32_MAX, &uptime)) return false;
    now = time(NULL);
    if (now < SCHEDULE_MIN_EPOCH || (uint64_t)now > UINT32_MAX ||
        clock_gettime(CLOCK_BOOTTIME, &elapsed) || elapsed.tv_sec < 0 ||
        (uint64_t)elapsed.tv_sec < uptime) return false;
    age = (long long)elapsed.tv_sec - (long long)uptime;
    drift = (long long)now - (long long)epoch - age;
    if (epoch < SCHEDULE_MIN_EPOCH || age >= SCHEDULE_INTERVAL ||
        drift >= SCHEDULE_CLOCK_STEP || drift <= -SCHEDULE_CLOCK_STEP) return true;
    /* Compare at the same instant: ordinary DST transitions are already
     * accounted for in the rendered calendar. */
    rendered = (time_t)epoch;
    return localtime_r(&rendered, &local) && strftime(current, sizeof(current), "%z", &local) == 5 &&
           strcmp(current, zone) != 0;
}

int schedule_tick(void)
{
    const char *const enabled[] = {"/etc/init.d/firewall", "enabled", NULL};
    const char *const reload[] = {"/sbin/fw4", "reload", NULL};
    char state[48], previous[64], attempt[64];
    struct timespec elapsed;
    int lock, result = 0;
    if (!path_exists(SCHEDULE_STATE)) return 0;
    lock = global_lock();
    if (lock < 0) return 1;
    if (maintenance_is_pending() || apply_is_pending() || path_exists(R3G_RUNTIME "/reboot") ||
        !read_text(SCHEDULE_STATE, state, sizeof(state)) || !schedule_due(state)) goto done;
    if (clock_gettime(CLOCK_BOOTTIME, &elapsed) || elapsed.tv_sec < 0 ||
        (uint64_t)elapsed.tv_sec > UINT32_MAX) { result = 1; goto done; }
    if (path_exists(SCHEDULE_ATTEMPT)) {
        if (!read_text(SCHEDULE_ATTEMPT, previous, sizeof(previous))) {
            result = 1;
            goto done;
        }
        char *separator = strchr(previous, ':');
        if (separator && !strcmp(separator + 1, state)) {
            uint64_t last;
            *separator = '\0';
            if (!decimal(previous, UINT32_MAX, &last) || last > (uint64_t)elapsed.tv_sec) {
                result = 1;
                goto done;
            }
            if ((uint64_t)elapsed.tv_sec - last < SCHEDULE_INTERVAL) goto done;
        }
    }
    if (run_command(enabled, NULL, 0, 3) != 0) goto done;
    /* A hotplug reload may have refreshed or removed the marker meanwhile.
     * Record the attempt before starting fw4: even a timeout or lost reply
     * must not turn the timer into a reload loop. A new daily maintenance
     * interval can advance a still-stale horizon without replaying a save. */
    if (!read_text(SCHEDULE_STATE, previous, sizeof(previous)) || strcmp(previous, state)) goto done;
    int length = snprintf(attempt, sizeof(attempt), "%llu:%s", (unsigned long long)elapsed.tv_sec, state);
    if (length <= 0 || (size_t)length >= sizeof(attempt) ||
        !write_atomic(SCHEDULE_ATTEMPT, attempt, (size_t)length, 0600)) {
        result = 1;
        goto done;
    }
    if (run_command(reload, NULL, 0, RELOAD_TIMEOUT) != 0) {
        syslog(LOG_ERR, "r3g-ui: schedule refresh failed; check firewall and reload it manually");
        result = 1;
    }
done:
    global_unlock(lock);
    return result;
}
