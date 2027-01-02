/* SPDX-License-Identifier: GPL-2.0-only */
/* Standalone parser link probe; no CGI, UCI path loader or service execution.
 * Input is an explicit stdin fixture. Target binary is linked, never executed
 * on the Windows development host. Host units use the same header separately. */
#include "../package/r3g-ui/src/dsa_topology.h"
#include <json-c/json.h>
#include <stdio.h>

int main(void)
{
    struct uci_context *ctx = uci_alloc_context();
    struct r3g_dsa_topology topology;
    if (!ctx) return 2;
    if (uci_import(ctx, stdin, NULL, NULL, false) != UCI_OK) {
        uci_free_context(ctx);
        return 3;
    }
    bool valid = r3g_dsa_default(ctx, uci_lookup_package(ctx, "network"), &topology);
    json_object *result = json_object_new_object();
    if (!result) { uci_free_context(ctx); return 4; }
    json_object_object_add(result, "supported", json_object_new_boolean(valid));
    json_object_object_add(result, "wan2_writes", json_object_new_boolean(false));
    puts(json_object_to_json_string_ext(result, JSON_C_TO_STRING_PLAIN));
    json_object_put(result);
    uci_free_context(ctx);
    return 0;
}
