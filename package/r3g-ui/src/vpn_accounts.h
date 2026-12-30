/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef R3G_VPN_ACCOUNTS_H
#define R3G_VPN_ACCOUNTS_H

#include "r3g.h"

/* Account-library preparation only: no VPN authentication or time enforcement.
 * Dispatch after the normal administrator authentication / POST CSRF checks.
 * These entry points acquire global_lock themselves; do not call while locked.
 * GET and successful save expose password_set, never stored passwords. Save is
 * a full replacement; omitted existing-account passwords are preserved.
 * Each optional name is a display-only label: empty or at most 64 UTF-8 bytes,
 * with no C0/C1 controls or malformed UTF-8. It never replaces username.
 * Missing names in legacy files read as empty without a GET-time rewrite;
 * omitted names keep the previous name by stable ID, or default to empty for
 * new accounts. Successful reads/saves always include name, never passwords.
 * Saves check maintenance/apply/reboot pending state under global_lock.
 * Only the explicit reveal action returns one existing account's password.
 * Dispatch reveal as POST only, with HTTPS, CSRF, X-R3G-Request and no-store. */
json_object *vpn_accounts_get(struct api_error *e);
json_object *vpn_accounts_set(json_object *body, const struct session *s,
                              struct api_error *e);
json_object *vpn_accounts_reveal(json_object *body, const struct session *s,
                                 struct api_error *e);

#endif
