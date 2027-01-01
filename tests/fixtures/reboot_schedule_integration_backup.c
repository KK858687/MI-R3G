/* SPDX-License-Identifier: GPL-2.0-only */
/* json-c/parser production code, no filesystem or configuration operation. */
static unsigned checks, uci_calls;
#define CHECK(x) do { checks++; if (!(x)) { fprintf(stderr,"backup:%d: %s\n",__LINE__,#x); abort(); } } while (0)
static bool m_uci(const char *text, size_t length, const char *name) {
    CHECK(length == strlen(text) && name); uci_calls++;
    /* Explicit grammar boundary; this is NOT a replacement libuci. */
    return !strcmp(text,"config fixture 'known'\n");
}
/* PRODUCTION_VALIDATORS */
static json_object *parse(const char *s) { json_object *o = m_parse(s,strlen(s)); CHECK(o); return o; }
static json_object *config(void) { return parse("{\"enabled\":true,\"mode\":\"daily\",\"time\":\"03:00\",\"date\":\"\",\"weekdays\":[]}"); }
static json_object *state(json_object *c) {
    json_object *o = json_object_new_object(); add_int(o,"version",1); add_int(o,"generation",1);
    json_object_object_add(o,"config",json_object_get(c)); add_int(o,"saved_at",0); add_int(o,"consumed_at",0); add_string(o,"consumed_civil",""); return o;
}
static const char *encoded(json_object *o) { return json_object_to_json_string_ext(o,JSON_C_TO_STRING_PLAIN); }
static void compare_config(json_object *c) {
    struct rs_config parsed; CHECK(m_reboot_config(c,NULL) == rs_config_parse(c,&parsed));
}
static void compare_pair(json_object *c, json_object *s) {
    struct rs_config parsed; struct rs_state record;
    bool backend_ok = rs_config_parse(c,&parsed) && rs_state_parse(s,&parsed,&record);
    CHECK(m_reboot_pair(encoded(c),encoded(s),NULL) == backend_ok);
}
static void schema_tests(void) {
    json_object *c = config(), *s = state(c); compare_config(c); compare_pair(c,s);
    CHECK(m_reboot_pair(NULL,NULL,NULL)); CHECK(!m_reboot_pair(encoded(c),NULL,NULL)); CHECK(!m_reboot_pair(NULL,encoded(s),NULL));
    const char *unknown[] = {"available","clock_trusted","timezone","local_time","next_at","state","extra",NULL};
    for (unsigned i = 0; unknown[i]; i++) { add_bool(c,unknown[i],true); compare_config(c); CHECK(!m_reboot_config(c,NULL)); json_object_object_del(c,unknown[i]); }
    add_string(c,"mode","once");
    for (int year = 2023; year <= 2100; year++) for (int month = 0; month <= 13; month++) for (int day = 0; day <= 32; day++) {
        char text[32]; snprintf(text,sizeof(text),"%04d-%02d-%02d",year,month,day); add_string(c,"date",text); compare_config(c);
    }
    add_string(c,"date","2028-02-29");
    for (int hour = 0; hour <= 24; hour++) for (int minute = 0; minute <= 60; minute++) {
        char text[32]; snprintf(text,sizeof(text),"%02d:%02d",hour,minute); add_string(c,"time",text); compare_config(c);
    }
    add_string(c,"time","03:00"); add_string(c,"mode","weekly"); add_string(c,"date","");
    for (unsigned mask = 0; mask < 128; mask++) {
        json_object *days = json_object_new_array();
        for (int i = 6; i >= 0; i--) if (mask & (1U << i)) json_object_array_add(days,json_object_new_int(i));
        json_object_object_add(c,"weekdays",days); compare_config(c);
    }
    json_object_array_add(jget(c,"weekdays"),json_object_new_int(0)); compare_config(c); CHECK(!m_reboot_config(c,NULL));
    json_object_array_del_idx(jget(c,"weekdays"),7,1);
    json_object_array_add(jget(c,"weekdays"),json_object_new_string("0")); compare_config(c); CHECK(!m_reboot_config(c,NULL));
    json_object_put(c); json_object_put(s); c = config(); s = state(c);
    const char *numbers[] = {"version","generation","saved_at","consumed_at",NULL};
    const int64_t values[] = {-1,0,1,1703980799LL,1703980800LL,4102531199LL,4102531200LL,INT64_MAX - 1,INT64_MAX};
    for (unsigned key = 0; numbers[key]; key++) for (unsigned i = 0; i < sizeof(values)/sizeof(values[0]); i++) {
        json_object_put(s); s = state(c); add_int(s,numbers[key],values[i]); compare_pair(c,s);
    }
    json_object_put(s); s = state(c); add_int(s,"consumed_at",1703980800LL);
    const char *civils[] = {"","2024-01-01T03:00","2028-02-29T23:59","2026-02-29T03:00","2024-01-01 03:00","2099-12-31T24:00",NULL};
    for (unsigned i = 0; civils[i]; i++) { add_string(s,"consumed_civil",civils[i]); compare_pair(c,s); }
    add_string(s,"consumed_civil","2024-01-01T03:00"); add_bool(s,"restore_blocked",true); compare_pair(c,s); CHECK(!m_reboot_pair(encoded(c),encoded(s),NULL));
    json_object_object_del(s,"restore_blocked");
    json_object *binding = config(); add_string(binding,"time","04:00"); json_object_object_add(s,"config",binding);
    compare_pair(c,s); CHECK(!m_reboot_pair(encoded(c),encoded(s),NULL));
    json_object_put(s); json_object_put(c);
}
static json_object *backup(bool legacy) {
    json_object *root = json_object_new_object(), *b = json_object_new_object(), *files = json_object_new_object();
    add_string(b,"format",M_FORMAT); add_string(b,"board",M_BOARD);
    for (size_t i = 0; i < (legacy ? M_COUNT - 2 : M_COUNT); i++) {
        if (m_files[i].required) add_string(files,m_files[i].path,"config fixture 'known'\n");
        else json_object_object_add(files,m_files[i].path,NULL);
    }
    json_object_object_add(b,"files",files); json_object_object_add(root,"backup",b); return root;
}
static bool valid(json_object *o) { struct api_error e = {0}; return m_backup_valid(o,&e); }
static void backup_tests(void) {
    CHECK(M_COUNT == 30); json_object *root = backup(false), *files = jget(jget(root,"backup"),"files"); CHECK(valid(root));
    json_object *c = config(), *s = state(c);
    add_string(files,R3G_REBOOT_SCHEDULE_CONFIG,encoded(c)); CHECK(!valid(root));
    add_string(files,R3G_REBOOT_SCHEDULE_STATE,encoded(s)); CHECK(valid(root));
    json_object_object_add(files,R3G_REBOOT_SCHEDULE_CONFIG,c); CHECK(!valid(root));
    add_string(files,R3G_REBOOT_SCHEDULE_CONFIG,"{}"); CHECK(!valid(root));
    add_string(files,R3G_REBOOT_SCHEDULE_CONFIG,"{\"enabled\":true,\"enabled\":false}"); CHECK(!valid(root));
    json_object_object_add(files,R3G_REBOOT_SCHEDULE_CONFIG,NULL); json_object_object_add(files,R3G_REBOOT_SCHEDULE_STATE,NULL); CHECK(valid(root));
    add_string(files,"/etc/shadow","no"); CHECK(!valid(root)); json_object_object_del(files,"/etc/shadow");
    json_object_object_del(files,"/etc/config/smartdns"); CHECK(!valid(root)); json_object_object_add(files,"/etc/config/smartdns",NULL);
    json_object_object_del(files,R3G_REBOOT_SCHEDULE_CONFIG); CHECK(!valid(root));
    json_object_object_del(files,R3G_REBOOT_SCHEDULE_STATE); CHECK(valid(root));
    json_object_object_del(files,"/etc/config/smartdns"); json_object_object_add(files,R3G_REBOOT_SCHEDULE_CONFIG,NULL); CHECK(!valid(root));
    json_object_put(root); root = backup(true); CHECK(valid(root));
    files = jget(jget(root,"backup"),"files"); json_object_object_add(files,"/etc/r3g-ui/vpn-accounts.json",json_object_new_array()); CHECK(!valid(root));
    json_object_put(root); json_object_put(s); CHECK(uci_calls > 5);
}
int main(void) { CHECK(!*m_reboot_armed); schema_tests(); backup_tests(); printf("reboot integration backup passed (%u assertions)\n",checks); return 0; }
