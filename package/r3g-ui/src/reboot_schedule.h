/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef R3G_REBOOT_SCHEDULE_H
#define R3G_REBOOT_SCHEDULE_H
#include "r3g.h"

/* Standalone API; EACH entry point takes global_lock. Do not call while locked.
 * The dispatcher must authenticate GET and authenticate/check CSRF for SET.
 * SET accepts EXACTLY enabled:boolean, mode:once|weekly|daily, time:HH:MM,
 * date:""|YYYY-MM-DD, weekdays:integer[0..6] (Sunday=0, unique).
 * Weekly needs >=1 weekday; other modes need []. Only once has a date; once
 * needs a date even when disabled, but disabled drafts may be in the past.
 * Default: false / daily / 03:00 / "" / []. A save NEVER queues a reboot.
 * GET additionally returns available, reason, timezone (router POSIX TZ),
 * local_time (YYYY-MM-DD HH:MM:SS or ""), clock_trusted, next_at (Unix integer/null),
 * state: disabled|armed|clock_untrusted|expired|busy|unavailable.
 * Successful SET also returns applied:true (saved, not execution proof), for
 * existing requireApplied + independent GET/readback UI handling.
 * Missing/untrusted clock evidence never becomes an NTP-synchronized claim.
 *
 * Only the existing healthy LEASE-OWNING watchdog may call tick. It does NOT
 * execute reboot or start another process; it publishes the existing fixed
 * R3G_RUNTIME "/reboot" marker AFTER durable at-most-once consumption.
 * Restart, clock/timezone discontinuity, busy state or a >5 s observation gap
 * skips a due minute. A live watchdog must observe the minute boundary; only
 * the first 5 s of that minute can fire. There is no catch-up or write retry.
 * REALTIME/BOOTTIME drift over 250 ms is a discontinuity (small NTP slews fit
 * within that conservative tolerance); lack of either clock fails closed.
 * Calendar years are 2024..2099. Nonexistent/ambiguous POSIX-local minutes are
 * skipped for daily/weekly and rejected for an enabled once save when the
 * router timezone is readable. An untrusted clock permits saving drafts but
 * never triggering; a trusted clock additionally rejects a past enabled once.
 * Changing timezone does not convert once
 * to UTC: it retains its router-local date/time, with the same conservative
 * discontinuity rule. UTC AND civil high-water marks prevent replay.
 *
 * Persistence is the FIXED root-only /etc/r3g-ui/reboot-schedule/{config,state}.json
 * pair. Preserve BOTH in backup/restore. State includes its configuration and
 * a generation: a torn two-file save fails closed, it is not auto-repaired.
 * A failed/uncertain durable write never queues a reboot; a queue failure after
 * consumption never replays that slot. Hardware/power-loss behavior still
 * requires target validation. This module alone is NOT runtime integration.
 */
json_object *reboot_schedule_get(struct api_error *e);
json_object *reboot_schedule_set(json_object *body, struct api_error *e);
int reboot_schedule_tick(void);
#endif
