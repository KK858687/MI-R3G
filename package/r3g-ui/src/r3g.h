/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef R3G_H
#define R3G_H
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <json-c/json.h>

#define R3G_VERSION "0.1.0"
#define R3G_RUNTIME "/tmp/r3g-ui"
#define R3G_SESSIONS R3G_RUNTIME "/sessions"
#define R3G_WATCHDOG_HEARTBEAT R3G_RUNTIME "/watchdog.json"
#define R3G_WATCHDOG_LOCK R3G_RUNTIME "/watchdog.lock"
#define R3G_WATCHDOG_MAX_AGE_MS 3000
#define R3G_WATCHDOG_PROBE_MS 2500
#define R3G_ROLLBACK "/etc/r3g-ui/rollback"
#define R3G_REBOOT_SCHEDULE_DIR "/etc/r3g-ui/reboot-schedule"
#define R3G_REBOOT_SCHEDULE_CONFIG R3G_REBOOT_SCHEDULE_DIR "/config.json"
#define R3G_REBOOT_SCHEDULE_STATE R3G_REBOOT_SCHEDULE_DIR "/state.json"
#define R3G_LOCK "/var/lock/r3g-ui.lock"
#define R3G_SMARTDNS_CONFIG "/etc/config/smartdns"
#define R3G_SMARTDNS_RULES "/etc/smartdns/conf.d/r3g-ui.conf"
#define R3G_DNS_REFRESH_TIMEOUT 75
#define R3G_MAX_BODY 16384
#define R3G_MAX_CONNECTION_LIMIT_BODY 65536
#define R3G_MAX_DNS_BODY 65536
#define R3G_MAX_JSON_KEYS 1024 /* leases and both DHCP blacklists share one request */
#define R3G_SESSION_IDLE 900
#define R3G_SESSION_MAX 28800
#define R3G_APPLY_SECONDS 90

struct api_error {
    int status;
    char code[48];
    char message[256];
};

struct session {
    char id[65];
    char csrf[65];
    long long created;
    long long touched;
};

void set_error(struct api_error *e, int status, const char *code, const char *message);
long long monotime(void);
bool random_hex(char *out, size_t bytes);
bool secure_equal(const char *a, const char *b);
bool ensure_private_dir(const char *path);
bool read_text(const char *path, char *out, size_t size);
bool write_atomic(const char *path, const char *data, size_t size, unsigned mode);
bool copy_private(const char *source, const char *dest);
int global_lock(void);
void global_unlock(int fd);
int run_command(const char *const argv[], char *out, size_t capacity, unsigned timeout_seconds);
json_object *ubus_call(const char *object, const char *method);
const char *jstr(json_object *o, const char *key);
bool jbool(json_object *o, const char *key, bool fallback);
bool has_key(json_object *o, const char *key);
json_object *jget(json_object *o, const char *key);
void add_string(json_object *o, const char *key, const char *value);
void add_bool(json_object *o, const char *key, bool value);
void add_int(json_object *o, const char *key, int64_t value);
json_object *parse_json_request(const char *body, size_t length);
json_object *parse_json_request_limit(const char *body, size_t length, size_t limit);

bool v_ipv4(const char *s);
bool v_netmask(const char *s);
bool v_lan_pair(const char *ip, const char *mask);
bool v_ipv6(const char *s);
bool v_dns(const char *s);
bool v_hostname(const char *s);
bool v_mac(const char *s);
bool v_identifier(const char *s);
bool v_ssid(const char *s);
bool v_wifi_key(const char *s, const char *encryption);
bool v_password(const char *s);
bool v_clean_string(const char *s, size_t min, size_t max);
bool v_timezone(const char *s);

/* auth.c: normal root-password verification via the platform crypt(3). */
bool auth_needs_password(void);
int auth_load(struct session *s, struct api_error *e);
json_object *auth_describe(const struct session *s, bool authenticated);
json_object *auth_login(json_object *body, struct session *s, struct api_error *e);
json_object *auth_setup(json_object *body, struct session *s, struct api_error *e);
json_object *auth_change_password(json_object *body, struct session *s, struct api_error *e);
bool auth_logout(const struct session *s);
void auth_cookie(const struct session *s, bool clear);
bool auth_request_allowed(struct api_error *e);

/* config.c: only explicitly enumerated UCI options may be read or written. */
json_object *config_get(const char *action, struct api_error *e);
json_object *config_set(const char *action, json_object *body,
                        const struct session *s, struct api_error *e);
json_object *dns_refresh(json_object *body, struct api_error *e);
json_object *ntp_sync(json_object *body, struct api_error *e);
json_object *apply_status(const struct session *s, struct api_error *e);
json_object *apply_confirm(json_object *body, const struct session *s, struct api_error *e);
json_object *apply_revert(json_object *body, const struct session *s, struct api_error *e);
bool apply_is_pending(void);
int apply_watchdog(void);
int apply_boot_restore(void);
int upnp_tick(void);
int upnp25_command(const char *operation);
int schedule_tick(void);

/* status.c: bounded, read-only device telemetry. */
json_object *status_get(struct api_error *e);
json_object *logs_get(struct api_error *e);
json_object *clone_mac_get(const char *remote, struct api_error *e);
json_object *route_table_get(struct api_error *e);

/* wol.c: fixed-LAN, read-only device discovery and one-shot UDP magic packet. */
json_object *wol_get(struct api_error *e);
json_object *wol_wake(json_object *body, struct api_error *e);

#endif
