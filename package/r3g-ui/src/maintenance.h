/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef R3G_MAINTENANCE_H
#define R3G_MAINTENANCE_H
#include "r3g.h"

/* The dispatcher must authenticate and check CSRF/X-R3G-Request before upload
 * reads stdin. No API starts a background process. Only the existing, separate
 * --watchdog process may consume a committed queue.
 *
 * New backups contain every fixed whitelist key. JSON null means an optional file
 * was absent (and must be absent after restore), not an omitted/ignored file.
 * Save the ENTIRE maintenance_backup() result as the downloaded JSON object.
 * They include Wi-Fi/VPN/DDNS secrets, never the administrator password.
 * Restore provides checked per-file replacement and best-effort rollback, NOT
 * a power-loss transaction. A successful restore queues a separate 3 s reboot.
 * Reboot schedules include BOTH private config and consumption-ledger files.
 * Their schema/binding is checked; restore merges UTC/civil consumption and
 * saved-time high-water marks, never resetting them. Old-format backups omit
 * BOTH keys and preserve the current pair. An explicit null pair cannot erase
 * an existing ledger. Invalid current pairs require local repair, not rebuild.
 * Once schedule restoration starts, failures/rollback keep a durable pending
 * maintenance block (and invalid schedule guard); no automatic retry/unlock.
 * An interrupted/restarted watchdog never automatically retries execution; an
 * uncertain restored-reboot record requires a human to inspect/reboot locally.
 * Because uhttpd is outside the authorized backup whitelist, restoring a
 * different management LAN IPv4 address currently fails closed (HTTP 409).
 */
json_object *maintenance_get(const struct session *session, struct api_error *e);
json_object *maintenance_backup(const struct session *session, struct api_error *e);
json_object *maintenance_upload(const struct session *session, struct api_error *e);
json_object *maintenance_commit(json_object *body, const struct session *session,
                                struct api_error *e);
json_object *maintenance_cancel(json_object *body, const struct session *session,
                                struct api_error *e);
bool maintenance_is_pending(void);
int maintenance_watchdog(void);
#endif
