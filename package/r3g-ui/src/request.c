/* SPDX-License-Identifier: GPL-2.0-only */
#include "r3g.h"
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

/* json-c accepts duplicate keys by default. Reject them before dispatch, including
 * equivalent escaped spellings, and reject NUL so C validation never truncates. */
struct scan { const char *p, *end; unsigned keys; };

static bool utf8_valid(const char *text, size_t length)
{
    const unsigned char *p = (const unsigned char *)text, *end = p + length;
    while (p < end) {
        uint32_t cp;
        unsigned extra;
        unsigned char c = *p++;
        if (c < 0x80) continue;
        if (c >= 0xc2 && c <= 0xdf) { extra = 1; cp = c & 0x1f; }
        else if (c >= 0xe0 && c <= 0xef) { extra = 2; cp = c & 0x0f; }
        else if (c >= 0xf0 && c <= 0xf4) { extra = 3; cp = c & 7; }
        else return false;
        if ((size_t)(end - p) < extra) return false;
        for (unsigned i = 0; i < extra; i++) {
            if ((*p & 0xc0) != 0x80) return false;
            cp = (cp << 6) | (*p++ & 0x3f);
        }
        if ((extra == 1 && cp < 0x80) || (extra == 2 && cp < 0x800) ||
            (extra == 3 && cp < 0x10000) || cp > 0x10ffff ||
            (cp >= 0xd800 && cp <= 0xdfff)) return false;
    }
    return true;
}

static int hex4(struct scan *s)
{
    int value = 0;
    for (unsigned i = 0; i < 4; i++) {
        if (s->p >= s->end || !isxdigit((unsigned char)*s->p)) return -1;
        unsigned char c = (unsigned char)*s->p++;
        value = value * 16 + (c <= '9' ? c - '0' : (c | 32) - 'a' + 10);
    }
    return value;
}

static void ws(struct scan *s)
{ while (s->p < s->end && strchr(" \t\r\n", *s->p)) s->p++; }

static json_object *scan_string(struct scan *s)
{
    const char *start = s->p;
    if (s->p >= s->end || *s->p++ != '"') return NULL;
    bool closed = false;
    while (s->p < s->end) {
        unsigned char c = (unsigned char)*s->p++;
        if (c == '"') { closed = true; break; }
        if (c < 32) return NULL;
        if (c == '\\') {
            if (s->p == s->end) return NULL;
            c = (unsigned char)*s->p++;
            if (c == 'u') {
                int cp = hex4(s);
                if (cp < 0 || cp == 0 || (cp >= 0xdc00 && cp <= 0xdfff)) return NULL;
                if (cp >= 0xd800 && cp <= 0xdbff) {
                    if (s->end - s->p < 6 || s->p[0] != '\\' || s->p[1] != 'u') return NULL;
                    s->p += 2;
                    int low = hex4(s);
                    if (low < 0xdc00 || low > 0xdfff) return NULL;
                }
            } else if (!strchr("\"\\/bfnrt", c)) return NULL;
        }
    }
    if (!closed) return NULL;
    size_t len = (size_t)(s->p - start);
    char *text = malloc(len + 1);
    if (!text) return NULL;
    memcpy(text, start, len);
    text[len] = 0;
    json_object *v = json_tokener_parse(text);
    free(text);
    if (!v || !json_object_is_type(v, json_type_string) ||
        strlen(json_object_get_string(v)) != (size_t)json_object_get_string_len(v)) {
        if (v) json_object_put(v);
        return NULL;
    }
    return v;
}

static bool scan_value(struct scan *s, unsigned depth)
{
    if (depth > 8) return false;
    ws(s);
    if (s->p >= s->end) return false;
    char open = *s->p;
    if (open == '"') {
        json_object *str = scan_string(s);
        if (!str) return false;
        json_object_put(str);
        return true;
    }
    if (open != '{' && open != '[') {
        const char *start = s->p;
        while (s->p < s->end && !strchr(",]} \t\r\n", *s->p)) s->p++;
        size_t length = (size_t)(s->p - start);
        if ((length == 4 && (!memcmp(start, "true", 4) || !memcmp(start, "null", 4))) ||
            (length == 5 && !memcmp(start, "false", 5))) return true;
        const char *p = start, *end = s->p;
        if (p < end && *p == '-') p++;
        if (p == end) return false;
        if (*p == '0') p++;
        else {
            if (*p < '1' || *p > '9') return false;
            while (p < end && *p >= '0' && *p <= '9') p++;
        }
        if (p < end && *p == '.') {
            p++;
            const char *fraction = p;
            while (p < end && *p >= '0' && *p <= '9') p++;
            if (p == fraction) return false;
        }
        if (p < end && (*p == 'e' || *p == 'E')) {
            p++;
            if (p < end && (*p == '+' || *p == '-')) p++;
            const char *exponent = p;
            while (p < end && *p >= '0' && *p <= '9') p++;
            if (p == exponent) return false;
        }
        return p == end;
    }
    s->p++;
    ws(s);
    char close = open == '{' ? '}' : ']';
    if (s->p < s->end && *s->p == close) { s->p++; return true; }
    json_object *keys[64] = {0};
    unsigned nkeys = 0;
    bool valid = false;
    while (s->p < s->end) {
        if (open == '{') {
            if (nkeys >= 64 || ++s->keys > R3G_MAX_JSON_KEYS) break;
            json_object *key = scan_string(s);
            if (!key) break;
            bool duplicate = false;
            for (unsigned i = 0; i < nkeys; i++)
                if (!strcmp(json_object_get_string(keys[i]), json_object_get_string(key))) duplicate = true;
            if (duplicate) { json_object_put(key); break; }
            keys[nkeys++] = key;
            ws(s);
            if (s->p == s->end || *s->p++ != ':') break;
        }
        if (!scan_value(s, depth + 1)) break;
        ws(s);
        if (s->p == s->end) break;
        if (*s->p == close) { s->p++; valid = true; break; }
        if (*s->p++ != ',') break;
        ws(s);
    }
    for (unsigned i = 0; i < nkeys; i++) json_object_put(keys[i]);
    return valid;
}

json_object *parse_json_request_limit(const char *body, size_t length, size_t limit)
{
    if (!body || !length || !limit || limit > 2097152U || length > limit || memchr(body, 0, length) ||
        !utf8_valid(body, length)) return NULL;
    struct scan s = { body, body + length, 0 };
    if (!scan_value(&s, 0)) return NULL;
    ws(&s);
    if (s.p != s.end) return NULL;
    struct json_tokener *tok = json_tokener_new_ex(10);
    if (!tok) return NULL;
    /* The bounded scanner above enforces RFC JSON grammar/Unicode/duplicates
     * before constructing objects. json-c 0.18's STRICT mode rejects some valid
     * non-ASCII strings on signed-char platforms, so it is not the validator. */
    json_tokener_set_flags(tok, 0);
    json_object *v = json_tokener_parse_ex(tok, body, (int)length);
    bool valid = json_tokener_get_error(tok) == json_tokener_success &&
                 v && json_object_is_type(v, json_type_object);
    json_tokener_free(tok);
    if (!valid) { if (v) json_object_put(v); return NULL; }
    return v;
}

json_object *parse_json_request(const char *body, size_t length)
{
    return parse_json_request_limit(body, length, R3G_MAX_BODY);
}
