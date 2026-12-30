/* SPDX-License-Identifier: GPL-2.0-only */
/* Pure validation/JSON tests: no CGI entry point, UCI, files, or commands. */
#include "r3g.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned checks;
static unsigned failures;

static void check_result(bool success, const char *expression, unsigned line)
{
    checks++;
    if (!success) {
        failures++;
        fprintf(stderr, "not ok %u - line %u: %s\n", checks, line, expression);
    }
}

#define CHECK(expression) check_result(!!(expression), #expression, __LINE__)

static void check_json(const char *name, const char *body, size_t length,
                       bool expected, unsigned line)
{
    json_object *value = parse_json_request(body, length);
    bool success = (value != NULL) == expected;
    checks++;
    if (!success) {
        failures++;
        fprintf(stderr, "not ok %u - line %u: JSON %s (%s)\n", checks, line,
                name, expected ? "should accept" : "should reject");
    }
    if (value) json_object_put(value);
}

#define JSON_OK(body) check_json(#body, body, sizeof(body) - 1, true, __LINE__)
#define JSON_BAD(body) check_json(#body, body, sizeof(body) - 1, false, __LINE__)
#define JSON_BYTES(name, body, length, expected) \
    check_json(name, body, length, expected, __LINE__)

static void fill(char *out, size_t length, char byte)
{
    memset(out, byte, length);
    out[length] = '\0';
}

static void test_addresses(void)
{
    CHECK(!v_ipv4(NULL));
    CHECK(!v_ipv4(""));
    CHECK(v_ipv4("192.168.8.1"));
    CHECK(v_ipv4("0.0.0.0"));
    CHECK(v_ipv4("255.255.255.255"));
    CHECK(!v_ipv4("256.0.0.1"));
    CHECK(!v_ipv4("192.168.1"));
    CHECK(!v_ipv4("192.168.01.1"));
    CHECK(!v_ipv4("0x7f.0.0.1"));
    CHECK(!v_ipv4("127.1"));
    CHECK(!v_ipv4("-1.2.3.4"));
    CHECK(!v_ipv4(" 192.168.1.1"));
    CHECK(!v_ipv4("192.168.1.1\n"));
    CHECK(!v_ipv4("192.168.1.1/24"));
    CHECK(!v_ipv4("::1"));

    CHECK(!v_netmask(NULL));
    CHECK(!v_netmask(""));
    /* Exercise every prefix, including both unsupported endpoints. */
    for (unsigned prefix = 0; prefix <= 32; prefix++) {
        uint32_t bits = prefix ? UINT32_MAX << (32 - prefix) : 0;
        char mask[16];
        snprintf(mask, sizeof(mask), "%u.%u.%u.%u",
                 (unsigned)(bits >> 24), (unsigned)((bits >> 16) & 255),
                 (unsigned)((bits >> 8) & 255), (unsigned)(bits & 255));
        CHECK(v_netmask(mask) == (prefix >= 1 && prefix <= 30));
    }
    CHECK(!v_netmask("255.0.255.0"));
    CHECK(!v_netmask("255.255.255.1"));
    CHECK(!v_netmask("255.255.254.128"));
    CHECK(!v_netmask("255.255.255.256"));
    CHECK(!v_netmask("24"));
    CHECK(!v_netmask("ffff:ffff::"));

    CHECK(v_lan_pair("192.168.8.1", "255.255.255.0"));
    CHECK(v_lan_pair("10.0.0.1", "255.0.0.0"));
    CHECK(v_lan_pair("172.16.1.0", "255.255.0.0"));
    CHECK(v_lan_pair("192.168.0.255", "255.255.254.0"));
    CHECK(v_lan_pair("192.168.8.1", "255.255.255.252"));
    CHECK(v_lan_pair("192.168.8.2", "255.255.255.252"));
    CHECK(!v_lan_pair("192.168.8.0", "255.255.255.0"));
    CHECK(!v_lan_pair("192.168.8.255", "255.255.255.0"));
    CHECK(!v_lan_pair("192.168.8.0", "255.255.255.252"));
    CHECK(!v_lan_pair("192.168.8.3", "255.255.255.252"));
    CHECK(!v_lan_pair("192.168.0.0", "255.255.254.0"));
    CHECK(!v_lan_pair("192.168.1.255", "255.255.254.0"));
    CHECK(!v_lan_pair("0.0.0.0", "255.255.255.0"));
    CHECK(!v_lan_pair("0.1.2.3", "255.0.0.0"));
    CHECK(!v_lan_pair("127.0.0.1", "255.0.0.0"));
    CHECK(!v_lan_pair("224.0.0.1", "255.255.255.0"));
    CHECK(!v_lan_pair("239.1.2.3", "255.0.0.0"));
    CHECK(!v_lan_pair("240.1.2.3", "255.0.0.0"));
    CHECK(!v_lan_pair("255.255.255.255", "255.255.255.0"));
    CHECK(!v_lan_pair("192.168.1.1", "255.0.255.0"));
    CHECK(!v_lan_pair("192.168.1.1", "255.255.255.254"));
    CHECK(!v_lan_pair("192.168.1.1", "255.255.255.255"));
    CHECK(!v_lan_pair("invalid", "255.255.255.0"));
    CHECK(!v_lan_pair(NULL, "255.255.255.0"));
    CHECK(!v_lan_pair("192.168.1.1", NULL));

    CHECK(!v_ipv6(NULL));
    CHECK(!v_ipv6(""));
    CHECK(v_ipv6("::"));
    CHECK(v_ipv6("::1"));
    CHECK(v_ipv6("2001:db8::1"));
    CHECK(v_ipv6("2001:0DB8:0000:0000:0000:0000:0000:0001"));
    CHECK(v_ipv6("::ffff:192.0.2.1"));
    CHECK(!v_ipv6("2001:db8:::1"));
    CHECK(!v_ipv6("2001:db8::1::2"));
    CHECK(!v_ipv6("2001:db8::gggg"));
    CHECK(!v_ipv6("2001:db8:0:0:0:0:0:0:1"));
    CHECK(!v_ipv6("[2001:db8::1]"));
    CHECK(!v_ipv6("fe80::1%eth0"));
    CHECK(!v_ipv6("2001:db8::1/64"));
    CHECK(!v_ipv6("192.0.2.1"));

    CHECK(v_dns("1.1.1.1"));
    CHECK(v_dns("2001:4860:4860::8888"));
    CHECK(!v_dns(NULL));
    CHECK(!v_dns(""));
    CHECK(!v_dns("dns.example.com"));
    CHECK(!v_dns("https://1.1.1.1/dns-query"));
    CHECK(!v_dns("1.1.1.1,8.8.8.8"));
    CHECK(!v_dns("1.1.1.1 8.8.8.8"));
    CHECK(!v_dns("2001:db8::1/64"));
}

static void test_names_and_strings(void)
{
    char name63[64], name64[65], ssid32[33], ssid33[34];
    const char *ten_cjk = "\xe8\xb7\xaf\xe8\xb7\xaf\xe8\xb7\xaf\xe8\xb7\xaf\xe8\xb7\xaf"
                          "\xe8\xb7\xaf\xe8\xb7\xaf\xe8\xb7\xaf\xe8\xb7\xaf\xe8\xb7\xaf";
    char utf8_32[33], utf8_33[34];
    fill(name63, 63, 'a');
    fill(name64, 64, 'a');
    fill(ssid32, 32, 'S');
    fill(ssid33, 33, 'S');
    memcpy(utf8_32, ten_cjk, 30);
    memcpy(utf8_32 + 30, "ab", 3);
    memcpy(utf8_33, ten_cjk, 30);
    memcpy(utf8_33 + 30, "\xe8\xb7\xaf", 4);

    CHECK(v_clean_string("", 0, 0));
    CHECK(!v_clean_string(NULL, 0, 20));
    CHECK(!v_clean_string("", 1, 20));
    CHECK(v_clean_string("abc", 3, 3));
    CHECK(!v_clean_string("ab", 3, 8));
    CHECK(!v_clean_string("abcd", 0, 3));
    CHECK(!v_clean_string("abc", 4, 2));
    CHECK(v_clean_string("a b", 1, 3));
    CHECK(v_clean_string(ten_cjk, 30, 30));
    CHECK(!v_clean_string("line\nbreak", 0, 40));
    CHECK(!v_clean_string("tab\there", 0, 40));
    CHECK(!v_clean_string("carriage\rreturn", 0, 40));
    CHECK(!v_clean_string("\x01", 0, 40));
    CHECK(!v_clean_string("\x7f", 0, 40));

    CHECK(v_hostname("R3G-Livingroom"));
    CHECK(v_hostname("a"));
    CHECK(v_hostname("7"));
    CHECK(v_hostname(name63));
    CHECK(!v_hostname(name64));
    CHECK(!v_hostname(NULL));
    CHECK(!v_hostname(""));
    CHECK(!v_hostname("-router"));
    CHECK(!v_hostname("router-"));
    CHECK(!v_hostname("router.local"));
    CHECK(!v_hostname("router_name"));
    CHECK(!v_hostname("router name"));
    CHECK(!v_hostname("router;reboot"));
    CHECK(!v_hostname("\xe8\xb7\xaf\xe7\x94\xb1\xe5\x99\xa8"));

    CHECK(v_identifier("radio0"));
    CHECK(v_identifier("default_radio1"));
    CHECK(v_identifier("7_radio"));
    CHECK(v_identifier("_"));
    CHECK(v_identifier(name63));
    CHECK(!v_identifier(name64));
    CHECK(!v_identifier(NULL));
    CHECK(!v_identifier(""));
    CHECK(!v_identifier("radio-0"));
    CHECK(!v_identifier("radio.0"));
    CHECK(!v_identifier("radio 0"));
    CHECK(!v_identifier("radio0;reboot"));
    CHECK(!v_identifier("../radio0"));

    CHECK(v_mac("24:5E:BE:82:41:A0"));
    CHECK(v_mac("02:ab:cd:ef:12:34"));
    CHECK(v_mac("00:00:00:00:00:01"));
    CHECK(!v_mac(NULL));
    CHECK(!v_mac(""));
    CHECK(!v_mac("00:00:00:00:00:00"));
    CHECK(!v_mac("01:00:5e:00:00:01"));
    CHECK(!v_mac("ff:ff:ff:ff:ff:ff"));
    CHECK(!v_mac("03:ab:cd:ef:12:34"));
    CHECK(!v_mac("02-ab-cd-ef-12-34"));
    CHECK(!v_mac("02:ab:cd:ef:12:3g"));
    CHECK(!v_mac("02:ab:cd:ef:12:3"));
    CHECK(!v_mac("002:ab:cd:ef:12:34"));
    CHECK(!v_mac(" 02:ab:cd:ef:12:34"));

    CHECK(v_ssid("R3G-Home"));
    CHECK(v_ssid(" "));
    CHECK(v_ssid(ssid32));
    CHECK(!v_ssid(ssid33));
    CHECK(strlen(utf8_32) == 32);
    CHECK(strlen(utf8_33) == 33);
    CHECK(v_ssid(utf8_32));
    CHECK(!v_ssid(utf8_33));
    CHECK(!v_ssid(NULL));
    CHECK(!v_ssid(""));
    CHECK(!v_ssid("R3G\nHome"));
    CHECK(!v_ssid("R3G\tHome"));
    CHECK(!v_ssid("R3G\x7f"));
}

static void test_secrets_and_timezone(void)
{
    char key63[64], hex64[65], upper64[65], invalid64[65], key65[66];
    char pass128[129], pass129[130], zone80[81], zone81[82];
    fill(key63, 63, 'k');
    fill(hex64, 64, 'a');
    fill(upper64, 64, 'F');
    fill(invalid64, 64, 'g');
    fill(key65, 65, 'a');
    fill(pass128, 128, 'P');
    fill(pass129, 129, 'P');
    fill(zone80, 80, 'A');
    fill(zone81, 81, 'A');

    CHECK(!v_wifi_key(NULL, "psk2"));
    CHECK(!v_wifi_key("password", NULL));
    CHECK(v_wifi_key("12345678", "psk2"));
    CHECK(!v_wifi_key("1234567", "psk2"));
    CHECK(!v_wifi_key("", "psk2"));
    CHECK(v_wifi_key(key63, "psk2"));
    CHECK(v_wifi_key(hex64, "psk2"));
    CHECK(v_wifi_key(upper64, "psk2"));
    CHECK(!v_wifi_key(invalid64, "psk2"));
    hex64[63] = 'z';
    CHECK(!v_wifi_key(hex64, "psk2"));
    hex64[63] = '0';
    CHECK(v_wifi_key(hex64, "psk2"));
    CHECK(!v_wifi_key(key65, "psk2"));
    CHECK(!v_wifi_key("1234567\n", "psk2"));
    CHECK(!v_wifi_key("1234567\x7f", "psk2"));
    CHECK(v_wifi_key("12345678", "sae-mixed"));
    CHECK(v_wifi_key(key63, "sae-mixed"));
    CHECK(!v_wifi_key("1234567", "sae-mixed"));
    CHECK(!v_wifi_key(hex64, "sae-mixed"));
    CHECK(!v_wifi_key(invalid64, "sae-mixed"));
    CHECK(!v_wifi_key("1234567\n", "sae-mixed"));
    CHECK(v_wifi_key("", "none"));
    CHECK(!v_wifi_key("not-empty", "none"));
    CHECK(!v_wifi_key(NULL, "none"));
    CHECK(!v_wifi_key("password", "wep"));
    CHECK(!v_wifi_key("password", "psk"));
    CHECK(!v_wifi_key("password", "sae"));
    CHECK(!v_wifi_key("password", ""));

    CHECK(!v_password(NULL));
    CHECK(!v_password(""));
    CHECK(!v_password("12345678901"));
    CHECK(v_password("123456789012"));
    CHECK(v_password("long independent phrase"));
    CHECK(v_password(pass128));
    CHECK(!v_password(pass129));
    CHECK(!v_password("long:password-value"));
    CHECK(!v_password("long\npassword-value"));
    CHECK(!v_password("long\rpassword-value"));
    CHECK(!v_password("long\tpassword-value"));
    CHECK(!v_password("long-password\x7f"));

    CHECK(v_timezone("UTC0"));
    CHECK(v_timezone("CST-8"));
    CHECK(v_timezone("<+08>-8"));
    CHECK(v_timezone("EST5EDT,M3.2.0/2,M11.1.0/2"));
    CHECK(v_timezone("NST3:30NDT,M3.2.0,M11.1.0"));
    CHECK(v_timezone(zone80));
    CHECK(!v_timezone(zone81));
    CHECK(!v_timezone(NULL));
    CHECK(!v_timezone(""));
    CHECK(!v_timezone("CST -8"));
    CHECK(!v_timezone("CST-8\n"));
    CHECK(!v_timezone("UTC0;reboot"));
    CHECK(!v_timezone("$(reboot)"));
    CHECK(!v_timezone("`reboot`"));
    CHECK(!v_timezone("UTC0|reboot"));
    CHECK(!v_timezone("TZ=UTC0"));
    CHECK(!v_timezone("'UTC0'"));
    CHECK(!v_timezone("\xe4\xb8\xad\xe5\x9b\xbd"));
}

static void test_memory_helpers(void)
{
    struct api_error error = {0};
    char long_message[400];
    json_object *object = json_object_new_object();
    CHECK(object != NULL);
    if (!object) return;

    CHECK(secure_equal("same", "same"));
    CHECK(secure_equal("", ""));
    CHECK(!secure_equal("same", "diff"));
    CHECK(!secure_equal("same", "same-more"));
    CHECK(!secure_equal(NULL, ""));
    CHECK(!secure_equal("", NULL));
    CHECK(!secure_equal(NULL, NULL));
    set_error(&error, 400, "INVALID", "invalid value");
    CHECK(error.status == 400);
    CHECK(!strcmp(error.code, "INVALID"));
    CHECK(!strcmp(error.message, "invalid value"));
    fill(long_message, sizeof(long_message) - 1, 'x');
    set_error(&error, 403, long_message, long_message);
    CHECK(strlen(error.code) == sizeof(error.code) - 1);
    CHECK(strlen(error.message) == sizeof(error.message) - 1);

    add_string(object, "name", "router");
    add_string(object, "empty", NULL);
    add_bool(object, "enabled", true);
    add_bool(object, "disabled", false);
    add_int(object, "counter", INT64_C(5000000000));
    json_object_object_add(object, "null", NULL);
    CHECK(has_key(object, "name"));
    CHECK(has_key(object, "null"));
    CHECK(!has_key(object, "missing"));
    CHECK(!has_key(NULL, "name"));
    CHECK(jget(object, "name") != NULL);
    CHECK(jget(NULL, "name") == NULL);
    CHECK(jget(object, "missing") == NULL);
    CHECK(jget(jget(object, "name"), "nested") == NULL);
    CHECK(!strcmp(jstr(object, "name"), "router"));
    CHECK(!strcmp(jstr(object, "empty"), ""));
    CHECK(!strcmp(jstr(object, "counter"), ""));
    CHECK(!strcmp(jstr(object, "null"), ""));
    CHECK(!strcmp(jstr(NULL, "missing"), ""));
    CHECK(jbool(object, "enabled", false));
    CHECK(!jbool(object, "disabled", true));
    CHECK(jbool(object, "missing", true));
    CHECK(!jbool(object, "counter", false));
    CHECK(json_object_get_int64(jget(object, "counter")) == INT64_C(5000000000));
    json_object_put(object);
}

static void test_json_grammar(void)
{
    JSON_OK("{}");
    JSON_OK(" \t\r\n{\"a\":1} \t\r\n");
    JSON_OK("{\"string\":\"text\",\"integer\":-2,\"fraction\":1.25,\"exp\":1e2}");
    JSON_OK("{\"numbers\":[0,-0,0.125,-0.0,1E+2,1e-2]}");
    JSON_OK("{\"true\":true,\"false\":false,\"null\":null,\"list\":[1,\"two\",{}]}");
    JSON_OK("{\"unrecognised_setting\":true}"); /* Schema belongs to dispatch. */
    JSON_OK("{\"s\":\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"}");
    JSON_OK("{\"s\":\"\\u8def\\u7531\\u5668\"}");
    JSON_OK("{\"s\":\"\xe8\xb7\xaf\xe7\x94\xb1\xe5\x99\xa8\"}");
    JSON_OK("{\"s\":\"\xc2\xa3\xe2\x82\xac\xf0\x9f\x98\x80\"}");
    JSON_OK("{\"s\":\"\xc2\x80\xe0\xa0\x80\xed\x9f\xbf\xee\x80\x80\xf0\x90\x80\x80\xf4\x8f\xbf\xbf\"}");
    JSON_OK("{\"s\":\"\\ud83d\\ude00\"}");
    JSON_OK("{\"s\":\"\\\\u0000\"}"); /* Literal backslash, not a NUL. */
    JSON_OK("{\"s\":\"braces { } [ ], : and quote \\\" inside\"}");
    JSON_OK("{\"left\":{\"same\":1},\"right\":{\"same\":2}}");
    JSON_OK("{\"items\":[{\"same\":1},{\"same\":2}]}");
    JSON_OK("{\"a\":1,\"A\":2}");
    JSON_OK("{\"a\":1,\"\\\\u0061\":2}");
    JSON_OK("{\"\\u00e9\":1,\"e\\u0301\":2}"); /* No Unicode normalisation of keys. */
    JSON_OK("{\"\":1}");

    JSON_BAD("");
    JSON_BAD(" \t\n");
    JSON_BAD("[]");
    JSON_BAD("[{}]");
    JSON_BAD("null");
    JSON_BAD("true");
    JSON_BAD("1");
    JSON_BAD("\"object required\"");
    JSON_BAD("{\"a\":1}{}");
    JSON_BAD("{} []");
    JSON_BAD("{}null");
    JSON_BAD("{} trailing");
    JSON_BAD("{};");
    JSON_BAD("{\"a\":1,}");
    JSON_BAD("{\"a\":[1,]}");
    JSON_BAD("{\"a\":}");
    JSON_BAD("{\"a\" 1}");
    JSON_BAD("{\"a\":1 \"b\":2}");
    JSON_BAD("{unquoted:1}");
    JSON_BAD("{'a':1}");
    JSON_BAD("{\"a\":undefined}");
    JSON_BAD("{\"a\":True}");
    JSON_BAD("{\"a\":NULL}");
    JSON_BAD("{\"a\":NaN}");
    JSON_BAD("{\"a\":Infinity}");
    JSON_BAD("{\"a\":-Infinity}");
    JSON_BAD("{\"a\":+1}");
    JSON_BAD("{\"a\":01}");
    JSON_BAD("{\"a\":00}");
    JSON_BAD("{\"a\":-01}");
    JSON_BAD("{\"a\":01.0}");
    JSON_BAD("{\"a\":0x10}");
    JSON_BAD("{\"a\":.5}");
    JSON_BAD("{\"a\":1.}");
    JSON_BAD("{\"a\":1.e2}");
    JSON_BAD("{\"a\":1e}");
    JSON_BAD("{\"a\":/*comment*/1}");
    JSON_BAD("{//comment\n\"a\":1}");
    JSON_BAD("{\"a\":\"bad\\q\"}");
    JSON_BAD("{\"a\":\"bad\\u123x\"}");
    JSON_BAD("{\"a\":\"bad\\u123\"}");
    JSON_BAD("{\"a\":\"line\nbreak\"}");
    JSON_BAD("{\"a\":\"tab\there\"}");
    JSON_BAD("{\"a\":\"\x01\"}");
    JSON_BAD("{\"a\":\"unterminated}");
    JSON_BAD("{\"a\":\"unfinished\\");
    JSON_BAD("{\"a\":[1,2}");
    JSON_BAD("{\"a\":1");

    JSON_BAD("{\"a\":1,\"a\":2}");
    JSON_BAD("{\"a\":1,\"\\u0061\":2}");
    JSON_BAD("{\"\\u0061\":1,\"a\":2}");
    JSON_BAD("{\"ab\":1,\"a\\u0062\":2}");
    JSON_BAD("{\"\\u8Def\":1,\"\\u8def\":2}");
    JSON_BAD("{\"/\":1,\"\\/\":2}");
    JSON_BAD("{\"\\t\":1,\"\\u0009\":2}");
    JSON_BAD("{\"\\\\\":1,\"\\u005c\":2}");
    JSON_BAD("{\"\\\"\":1,\"\\u0022\":2}");
    JSON_BAD("{\"\xe8\xb7\xaf\":1,\"\\u8def\":2}");
    JSON_BAD("{\"\xf0\x9f\x98\x80\":1,\"\\ud83d\\ude00\":2}");
    JSON_BAD("{\"\":1,\"\":2}");
    JSON_BAD("{\"outer\":{\"a\":1,\"a\":2}}");
    JSON_BAD("{\"items\":[{\"a\":1,\"\\u0061\":2}]}");
    JSON_BAD("{\"s\":\"\\u0000\"}");
    JSON_BAD("{\"s\":\"before\\u0000after\"}");
    JSON_BAD("{\"\\u0000key\":1}");
    JSON_BAD("{\"key\\u0000\":1}");
    JSON_BAD("{\"s\":\"\\ud800\"}");
    JSON_BAD("{\"s\":\"\\udfff\"}");
    JSON_BAD("{\"s\":\"\\ud800text\"}");
    JSON_BAD("{\"s\":\"\\ud800\\u0041\"}");
    JSON_BAD("{\"s\":\"before\0after\"}");
    JSON_BAD("{}\0trailing");

    /* Invalid raw UTF-8, not C-string termination or escaped Unicode. */
    JSON_BAD("{\"s\":\"\x80\"}");
    JSON_BAD("{\"s\":\"\xc0\xaf\"}");
    JSON_BAD("{\"s\":\"\xe0\x80\xaf\"}");
    JSON_BAD("{\"s\":\"\xed\xa0\x80\"}");
    JSON_BAD("{\"s\":\"\xf4\x90\x80\x80\"}");
    JSON_BAD("{\"s\":\"\xf8\x88\x80\x80\x80\"}");
    JSON_BAD("{\"s\":\"\xc3\x28\"}");
    JSON_BAD("{\"s\":\"\xe2\x82\"}");
    JSON_BAD("{\"s\":\"\xff\"}");
    JSON_BAD("{\"\xc0\xaf\":1}");
}

static void test_json_limits(void)
{
    char body[R3G_MAX_BODY + 2];
    const char bounded[] = { '{', '"', 'a', '"', ':', '1', '}' };
    JSON_BYTES("NULL pointer", NULL, 2, false);
    JSON_BYTES("zero length", "{}", 0, false);
    JSON_BYTES("non-NUL-terminated bounded input", bounded, sizeof(bounded), true);
    JSON_BYTES("truncated input", bounded, sizeof(bounded) - 1, false);
    JSON_BYTES("length includes NUL", "{}", sizeof("{}"), false);
    JSON_BYTES("only the supplied prefix is parsed", "{}not part of input", 2, true);

    memset(body, ' ', sizeof(body));
    body[0] = '{';
    body[1] = '}';
    JSON_BYTES("exact body limit", body, R3G_MAX_BODY, true);
    JSON_BYTES("one byte over body limit", body, R3G_MAX_BODY + 1, false);

    /* Root depth is zero; a scalar at depth eight is allowed. */
    for (unsigned levels = 1; levels <= 12; levels++) {
        size_t pos = 0;
        for (unsigned i = 0; i < levels; i++) {
            memcpy(body + pos, "{\"a\":", 5);
            pos += 5;
        }
        body[pos++] = '0';
        for (unsigned i = 0; i < levels; i++) body[pos++] = '}';
        JSON_BYTES("object nesting boundary", body, pos, levels <= 8);
    }
    for (unsigned arrays = 1; arrays <= 10; arrays++) {
        size_t pos = 0;
        memcpy(body, "{\"a\":", 5);
        pos += 5;
        for (unsigned i = 0; i < arrays; i++) body[pos++] = '[';
        body[pos++] = '0';
        for (unsigned i = 0; i < arrays; i++) body[pos++] = ']';
        body[pos++] = '}';
        JSON_BYTES("array nesting boundary", body, pos, arrays <= 7);
    }
    JSON_BAD("{\"a\":[{\"b\":[{\"c\":[{\"d\":[{\"e\":0}]}]}]}]}");

    for (unsigned count = 64; count <= 65; count++) {
        json_object *object = json_object_new_object();
        CHECK(object != NULL);
        if (!object) continue;
        for (unsigned i = 0; i < count; i++) {
            char key[16];
            snprintf(key, sizeof(key), "key%u", i);
            add_int(object, key, i);
        }
        const char *encoded = json_object_to_json_string_ext(object, JSON_C_TO_STRING_PLAIN);
        JSON_BYTES("per-object key limit", encoded, strlen(encoded), count == 64);
        json_object_put(object);
    }

    /* Sixteen root keys plus 16*63 children = 1024 keys in the entire request. */
    for (unsigned extra = 0; extra <= 1; extra++) {
        json_object *object = json_object_new_object();
        CHECK(object != NULL);
        if (!object) continue;
        for (unsigned group = 0; group < 16; group++) {
            char key[16];
            json_object *child = json_object_new_object();
            CHECK(child != NULL);
            if (!child) continue;
            snprintf(key, sizeof(key), "group%u", group);
            json_object_object_add(object, key, child);
            unsigned count = 63 + (group == 0 ? extra : 0);
            for (unsigned i = 0; i < count; i++) {
                snprintf(key, sizeof(key), "key%u", i);
                add_int(child, key, i);
            }
        }
        const char *encoded = json_object_to_json_string_ext(object, JSON_C_TO_STRING_PLAIN);
        JSON_BYTES("whole-request key limit", encoded, strlen(encoded), extra == 0);
        json_object_put(object);
    }
}

int main(void)
{
    test_addresses();
    test_names_and_strings();
    test_secrets_and_timezone();
    test_memory_helpers();
    test_json_grammar();
    test_json_limits();
    CHECK(checks >= 80);
    if (failures) {
        fprintf(stderr, "%u of %u assertions failed\n", failures, checks);
        return EXIT_FAILURE;
    }
    printf("ok - %u core assertions (validation, JSON, memory-only helpers)\n", checks);
    return EXIT_SUCCESS;
}
