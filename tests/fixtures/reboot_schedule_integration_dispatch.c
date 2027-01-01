/* SPDX-License-Identifier: GPL-2.0-only */
/* Real request/body/dispatch/API code; LAN-policy, auth/session, storage and
 * every process/system effect below are explicit memory boundaries. */
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>
#include <strings.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#define localtime_r(t, out) (localtime_s(out, t) == 0 ? (out) : NULL)
#else
#include <arpa/inet.h>
#endif
static unsigned checks;
#define CHECK(x) do { checks++; if (!(x)) { fprintf(stderr,"dispatch:%d: %s\n",__LINE__,#x); abort(); } } while (0)
static struct {
    const char *method, *query, *body, *header, *csrf, *type, *origin, *fetch, *https, *host, *remote;
    size_t body_used;
    int authenticated, status, cookie;
    bool held, maintenance, apply, marker;
    unsigned locks, writes, replies, session_loads, parses;
    json_object *out, *config, *record;
} f;
static const char *fixture_getenv(const char *name) {
    static char length[32];
    if (!strcmp(name,"REQUEST_METHOD")) return f.method;
    if (!strcmp(name,"QUERY_STRING")) return f.query;
    if (!strcmp(name,"CONTENT_TYPE")) return f.type;
    if (!strcmp(name,"CONTENT_LENGTH")) { snprintf(length,sizeof(length),"%u",(unsigned)strlen(f.body)); return length; }
    if (!strcmp(name,"HTTP_X_R3G_REQUEST")) return f.header;
    if (!strcmp(name,"HTTP_X_CSRF_TOKEN")) return f.csrf;
    if (!strcmp(name,"HTTPS")) return f.https;
    if (!strcmp(name,"HTTP_HOST")) return f.host;
    if (!strcmp(name,"HTTP_ORIGIN")) return f.origin;
    if (!strcmp(name,"HTTP_SEC_FETCH_SITE")) return f.fetch;
    if (!strcmp(name,"REMOTE_ADDR")) return f.remote;
    CHECK(false); return NULL;
}
static ssize_t fixture_read(int fd, void *out, size_t size) {
    CHECK(fd == STDIN_FILENO); size_t left = strlen(f.body) - f.body_used;
    if (size > left) size = left;
    memcpy(out,f.body + f.body_used,size); f.body_used += size; return (ssize_t)size;
}
static json_object *fixture_parse(const char *text) { json_object *o = parse_json_request(text,strlen(text)); CHECK(o); return o; }
int global_lock(void) { CHECK(!f.held); f.held = true; f.locks++; return 71; }
void global_unlock(int fd) { CHECK(f.held && fd == 71); f.held = false; }
bool apply_is_pending(void) { return f.apply; }
bool maintenance_is_pending(void) { return f.maintenance; }
bool ensure_private_dir(const char *path) { CHECK(!strcmp(path,R3G_RUNTIME) || !strcmp(path,R3G_SESSIONS)); return true; }
bool write_atomic(const char *path, const char *text, size_t length, unsigned mode) {
    CHECK(f.held && !strcmp(path,R3G_RUNTIME "/reboot") && length == 2 && !strcmp(text,"1\n") && mode == 0600);
    f.marker = true; f.writes++; return true;
}
static int fixture_access(const char *path, int mode) { CHECK(!strcmp(path,R3G_RUNTIME "/reboot") && mode == F_OK); return f.marker ? 0 : -1; }
static void reply(json_object *data, struct api_error *e, struct session *s, int cookie) {
    (void)s; f.replies++; f.status = e->status ? e->status : 200; f.cookie = cookie;
    json_object_put(f.out); f.out = data;
}
int auth_load(struct session *s, struct api_error *e) { (void)e; f.session_loads++; strcpy(s->csrf,"valid-csrf"); return f.authenticated; }
bool auth_logout(const struct session *s) { (void)s; return true; }
#define STUB0(name) json_object *name(struct api_error *e) { (void)e; CHECK(false); return NULL; }
#define STUBBODY(name) json_object *name(json_object *body, struct api_error *e) { (void)body; (void)e; CHECK(false); return NULL; }
#define STUBSESSION(name) json_object *name(const struct session *s, struct api_error *e) { (void)s; (void)e; CHECK(false); return NULL; }
#define STUBBOTH(name) json_object *name(json_object *body, const struct session *s, struct api_error *e) { (void)body; (void)s; (void)e; CHECK(false); return NULL; }
STUB0(vpn_accounts_get) STUB0(status_get) STUB0(logs_get) STUB0(wol_get)
STUBBODY(wol_wake) STUBBODY(dns_refresh) STUBBODY(ntp_sync)
STUBSESSION(maintenance_get) STUBSESSION(maintenance_backup) STUBSESSION(maintenance_upload) STUBSESSION(apply_status)
STUBBOTH(maintenance_commit) STUBBOTH(maintenance_cancel) STUBBOTH(apply_confirm) STUBBOTH(apply_revert)
STUBBOTH(vpn_accounts_set) STUBBOTH(vpn_accounts_reveal)
json_object *auth_change_password(json_object *b, struct session *s, struct api_error *e) { (void)b;(void)s;(void)e; CHECK(false);return NULL; }
json_object *auth_login(json_object *b, struct session *s, struct api_error *e) { (void)b;(void)s;(void)e; CHECK(false);return NULL; }
json_object *auth_setup(json_object *b, struct session *s, struct api_error *e) { (void)b;(void)s;(void)e; CHECK(false);return NULL; }
json_object *auth_describe(const struct session *s, bool a) { (void)s;(void)a; CHECK(false);return NULL; }
json_object *clone_mac_get(const char *s, struct api_error *e) { (void)s;(void)e; CHECK(false);return NULL; }
json_object *config_get(const char *a, struct api_error *e) { (void)a;(void)e; CHECK(false);return NULL; }
json_object *config_set(const char *a,json_object *b,const struct session *s,struct api_error *e) { (void)a;(void)b;(void)s;(void)e; CHECK(false);return NULL; }
int apply_boot_restore(void) { CHECK(false); return 1; }
int upnp_tick(void) { CHECK(false); return 1; }
int upnp25_command(const char *command) { (void)command; CHECK(false); return 1; }
int schedule_tick(void) { CHECK(false); return 1; }
static int watchdog_loop(void) { CHECK(false); return 1; }
struct lan_policy { char ip[16], mask[16], hostname[64]; struct in_addr address, netmask, old_address, old_netmask; bool have_old; };
static bool lan_policy_load(struct lan_policy *p) {
    memset(p,0,sizeof(*p)); strcpy(p->ip,"192.0.2.1"); strcpy(p->hostname,"r3g");
    CHECK(inet_pton(AF_INET,"192.0.2.1",&p->address) == 1);
    CHECK(inet_pton(AF_INET,"255.255.255.0",&p->netmask) == 1); return true;
}
static bool rollback_address(struct lan_policy *p) { (void)p; return true; }
/* PRODUCTION_SCHEDULE */
static bool rs_busy(void) { CHECK(f.held); return f.maintenance || f.apply || f.marker; }
static void rs_store_init(struct rs_store *s) { memset(s,0,sizeof(*s)); }
static bool rs_store_close(struct rs_store *s) { (void)s; return true; }
static bool rs_store_available(const struct rs_store *s) { (void)s; return true; }
static bool rs_execution_available(void) { return true; }
static void rs_clock_read(struct rs_clock *c) { CHECK(f.held); memset(c,0,sizeof(*c)); }
static bool rs_load(struct rs_store *s, struct rs_config *c, struct rs_state *record) {
    (void)s; CHECK(f.held); memset(c,0,sizeof(*c)); memset(record,0,sizeof(*record)); c->mode = RS_DAILY; c->minute = 180;
    if (!f.config && !f.record) return true;
    return f.config && f.record && rs_config_parse(f.config,c) && rs_state_parse(f.record,c,record);
}
static bool rs_write_file(struct rs_store *s, unsigned index, json_object *value) {
    (void)s; CHECK(f.held && index < 2); f.writes++;
    json_object **target = index ? &f.record : &f.config;
    json_object_put(*target); *target = fixture_parse(json_object_to_json_string_ext(value,JSON_C_TO_STRING_PLAIN)); return true;
}
/* PRODUCTION_SCHEDULE_API */
#define getenv fixture_getenv
#define read fixture_read
#define access fixture_access
#define umask(mode) ((void)(mode))
#ifndef SIGPIPE
#define SIGPIPE 13
#endif
#define signal(signo, handler) ((void)(signo), (void)(handler))
#define alarm(seconds) ((void)(seconds))
/* PRODUCTION_ENTRY */
#undef getenv
#undef read
#undef access
static void reset(void) {
    json_object_put(f.out); json_object_put(f.config); json_object_put(f.record); memset(&f,0,sizeof(f));
    f.method = "GET"; f.query = "action=reboot.schedule"; f.body = "{}"; f.header = "1"; f.csrf = "valid-csrf";
    f.type = "application/json"; f.https = "on"; f.host = "192.0.2.1"; f.origin = "https://192.0.2.1";
    f.fetch = "same-origin"; f.remote = "192.0.2.42"; f.authenticated = 1;
}
static void request(int status, unsigned writes) {
    char *argv[] = {"memory-fixture",NULL}; CHECK(fixture_cgi_entry(1,argv) == 0);
    CHECK(f.status == status && f.writes == writes && f.replies == 1 && !f.held);
}
int main(void) {
    const char *valid = "{\"enabled\":false,\"mode\":\"daily\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[]}";
    reset(); request(200,0); CHECK(f.out && has_key(f.out,"available") && f.locks == 1);
    reset(); f.authenticated = 0; request(401,0); CHECK(!f.locks);
    reset(); f.method = "POST"; f.body = valid; request(200,2); CHECK(jbool(f.out,"applied",false) && f.locks == 1 && !f.marker);
    reset(); f.method = "POST"; f.body = valid; f.csrf = "forged"; request(403,0); CHECK(!f.locks);
    reset(); f.method = "POST"; f.body = valid; f.header = ""; request(403,0); CHECK(!f.session_loads);
    reset(); f.method = "POST"; f.body = valid; f.type = "text/plain"; request(415,0);
    reset(); f.method = "POST"; f.body = valid; f.authenticated = 0; request(401,0);
    reset(); f.origin = "https://attacker.example"; request(403,0); CHECK(!f.session_loads);
    reset(); f.fetch = "cross-site"; request(403,0);
    reset(); f.host = "attacker.example"; f.origin = NULL; request(403,0);
    reset(); f.remote = "203.0.113.2"; request(403,0);
    reset(); f.https = "off"; request(403,0);
    reset(); f.method = "POST"; f.body = "{\"enabled\":true,\"enabled\":false}"; request(400,0);
    reset(); f.method = "POST"; f.body = "[]"; request(400,0);
    reset(); f.method = "POST"; f.body = valid; f.maintenance = true; request(409,0); CHECK(!f.locks);
    reset(); f.method = "POST"; f.body = valid; f.apply = true; request(409,0); CHECK(f.locks == 1);
    const char *fields[] = {"available","reason","clock_trusted","timezone","local_time","next_at","state","applied","unknown",NULL};
    for (unsigned i = 0; fields[i]; i++) {
        reset(); json_object *o = fixture_parse(valid); add_bool(o,fields[i],true);
        f.method = "POST"; f.body = json_object_to_json_string_ext(o,JSON_C_TO_STRING_PLAIN); request(400,0); CHECK(f.locks == 1); json_object_put(o);
    }
    reset(); f.query = "action=reboot.schedule.extra"; request(404,0);
    reset(); f.query = "action=reboot.schedule&extra=1"; request(400,0);
    reset(); f.method = "PUT"; request(405,0);
    reset(); f.method = "POST"; f.query = "action=reboot"; request(200,1);
    CHECK(f.marker && jbool(f.out,"rebooting",false) && json_object_get_int(jget(f.out,"delay")) == 3);
    reset(); printf("reboot integration dispatch passed (%u assertions)\n",checks); return 0;
}
