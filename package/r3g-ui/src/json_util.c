/* SPDX-License-Identifier: GPL-2.0-only */
#include "r3g.h"
#include <stdio.h>
#include <string.h>

/* Kept free of filesystem/process operations so core tests are side-effect free. */
void set_error(struct api_error *e, int status, const char *code, const char *message)
{
    e->status = status;
    snprintf(e->code, sizeof(e->code), "%s", code);
    snprintf(e->message, sizeof(e->message), "%s", message);
}

bool secure_equal(const char *a, const char *b)
{
    volatile unsigned char diff = 0;
    size_t an = a ? strlen(a) : 0, bn = b ? strlen(b) : 0;
    if (an != bn || !a || !b) return false;
    for (size_t i = 0; i < an; i++) diff |= (unsigned char)a[i] ^ (unsigned char)b[i];
    return diff == 0;
}

json_object *jget(json_object *o, const char *key)
{
    json_object *v = NULL;
    if (o && json_object_is_type(o, json_type_object)) json_object_object_get_ex(o, key, &v);
    return v;
}

const char *jstr(json_object *o, const char *key)
{
    json_object *v = jget(o, key);
    return v && json_object_is_type(v, json_type_string) ? json_object_get_string(v) : "";
}

bool has_key(json_object *o, const char *key)
{
    json_object *unused;
    return o && json_object_is_type(o, json_type_object) && json_object_object_get_ex(o, key, &unused);
}

bool jbool(json_object *o, const char *key, bool fallback)
{
    json_object *v = jget(o, key);
    return v && json_object_is_type(v, json_type_boolean) ? json_object_get_boolean(v) : fallback;
}

void add_string(json_object *o, const char *key, const char *value)
{ json_object_object_add(o, key, json_object_new_string(value ? value : "")); }
void add_bool(json_object *o, const char *key, bool value)
{ json_object_object_add(o, key, json_object_new_boolean(value)); }
void add_int(json_object *o, const char *key, int64_t value)
{ json_object_object_add(o, key, json_object_new_int64(value)); }
