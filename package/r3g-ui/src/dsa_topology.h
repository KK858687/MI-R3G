/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef R3G_DSA_TOPOLOGY_H
#define R3G_DSA_TOPOLOGY_H

/* Pure committed-UCI reader. No filesystem, RPC, mutation or runtime inference.
 * First migration tier accepts only the official R3G v1 unfiltered LAN bridge.
 * WAN2 writes remain blocked until quarantine survives reload AND boot recovery.
 * A marker, a matching device name, or an old switch_vlan is never ownership. */
#include <stdbool.h>
#include <string.h>
#include <uci.h>

#define R3G_DSA_WAN2_REASON "DSA WAN2 writes are disabled: physical-link, master/ifindex and netifd admission plus reboot-safe quarantine have not been verified. Keep external cables out of LAN ports."

struct r3g_dsa_topology {
    struct uci_section *lan, *wan, *bridge;
    const char *lan_device, *wan_device;
};

static inline const char *r3g_dsa_string(struct uci_context *ctx,
                                        struct uci_section *s, const char *key)
{
    struct uci_option *o = s ? uci_lookup_option(ctx, s, key) : NULL;
    return o && o->type == UCI_TYPE_STRING ? o->v.string : NULL;
}

static inline bool r3g_dsa_optional(struct uci_context *ctx, struct uci_section *s,
                                   const char *key, const char *value)
{
    struct uci_option *o = s ? uci_lookup_option(ctx, s, key) : NULL;
    return !o || (o->type == UCI_TYPE_STRING && !strcmp(o->v.string, value));
}

/* Device/interface binding tokens only; comments, credentials and display names
 * do not grant or conflict with topology ownership. Stacked devices conflict. */
static inline bool r3g_dsa_reserved_word(const char *word, size_t n)
{
    static const char *const names[] = {"lan", "lan1", "lan2", "wan", "wan2", "br-lan", "eth0", "eth1"};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        size_t length = strlen(names[i]);
        if (n >= length && !memcmp(word, names[i], length) &&
            (n == length || word[length] == '.' || word[length] == ':')) return true;
    }
    return false;
}

static inline bool r3g_dsa_reserved(const char *value)
{
    while (*value) {
        value += strspn(value, " \t\r\n,!@:");
        size_t n = strcspn(value, " \t\r\n,!@:");
        if (r3g_dsa_reserved_word(value, n)) return true;
        value += n;
    }
    return false;
}

static inline bool r3g_dsa_ports(struct uci_context *ctx, struct uci_section *bridge)
{
    struct uci_option *o = uci_lookup_option(ctx, bridge, "ports");
    struct uci_element *el;
    unsigned seen = 0;
    /* Official config_generate writes a list. Scalar input is not silently
     * normalized into active hardware membership by this read-only parser. */
    if (!o || o->type != UCI_TYPE_LIST) return false;
    uci_foreach_element(&o->v.list, el) {
        unsigned bit = !strcmp(el->name, "lan1") ? 1u : !strcmp(el->name, "lan2") ? 2u : 0;
        if (!bit || (seen & bit)) return false;
        seen |= bit;
    }
    return seen == 3u;
}

static inline bool r3g_dsa_default(struct uci_context *ctx, struct uci_package *p,
                                  struct r3g_dsa_topology *out)
{
    struct r3g_dsa_topology t = {0};
    struct uci_element *el, *oe, *item;
    size_t count = 0;
    if (out) memset(out, 0, sizeof(*out));
    if (!ctx || !p) return false;
    t.lan = uci_lookup_section(ctx, p, "lan");
    t.wan = uci_lookup_section(ctx, p, "wan");
    if (!t.lan || !t.wan || strcmp(t.lan->type, "interface") || strcmp(t.wan->type, "interface")) return false;
    t.lan_device = r3g_dsa_string(ctx, t.lan, "device");
    t.wan_device = r3g_dsa_string(ctx, t.wan, "device");
    const char *proto = r3g_dsa_string(ctx, t.lan, "proto");
    if (!t.lan_device || strcmp(t.lan_device, "br-lan") ||
        !t.wan_device || strcmp(t.wan_device, "wan") || !proto || strcmp(proto, "static") ||
        !r3g_dsa_optional(ctx, t.lan, "disabled", "0") ||
        !r3g_dsa_optional(ctx, t.lan, "auto", "1")) return false;
    proto = r3g_dsa_string(ctx, t.wan, "proto");
    if (!proto || (strcmp(proto, "dhcp") && strcmp(proto, "static") && strcmp(proto, "pppoe"))) return false;
    for (size_t i = 0; i < 2; i++) {
        const char *key = i ? "auto" : "disabled";
        struct uci_option *o = uci_lookup_option(ctx, t.wan, key);
        if (o && (o->type != UCI_TYPE_STRING || (strcmp(o->v.string, "0") && strcmp(o->v.string, "1")))) return false;
    }
    uci_foreach_element(&p->sections, el) {
        struct uci_section *s = uci_to_section(el);
        const char *name = r3g_dsa_string(ctx, s, "name");
        if (++count > 256 || !strncmp(s->type, "switch", 6) || !strcmp(s->type, "bridge-vlan") || !strcmp(s->type, "alias") ||
            !strcmp(s->e.name, "wan2") || !strcmp(s->e.name, "wan2v6") ||
            !strcmp(s->e.name, "r3g_wan2_vlan") || !strcmp(s->e.name, "r3g_wan2_layout") ||
            !strcmp(s->e.name, "r3g_wan2_device") || !strcmp(s->e.name, "r3g_lan2")) return false;
        if (!strcmp(s->type, "device")) {
            if (!name || !*name) return false;
            /* Reject duplicate device identities, not merely duplicate UCI IDs. */
            struct uci_element *before;
            uci_foreach_element(&p->sections, before) {
                if (before == el) break;
                struct uci_section *other = uci_to_section(before);
                const char *previous = r3g_dsa_string(ctx, other, "name");
                if (!strcmp(other->type, "device") && previous && !strcmp(previous, name)) return false;
            }
            if (!strcmp(name, "br-lan")) {
                const char *type = r3g_dsa_string(ctx, s, "type");
                if (t.bridge || !type || strcmp(type, "bridge") || !r3g_dsa_ports(ctx, s) ||
                    !r3g_dsa_optional(ctx, s, "vlan_filtering", "0")) return false;
                t.bridge = s;
            } else if (r3g_dsa_reserved(name) && strcmp(name, "wan") && strcmp(name, "lan1") && strcmp(name, "lan2")) return false;
            else if ((!strcmp(name, "wan") || !strcmp(name, "lan1") || !strcmp(name, "lan2")) &&
                     (uci_lookup_option(ctx, s, "type") || uci_lookup_option(ctx, s, "ports"))) return false;
        }
        uci_foreach_element(&s->options, oe) {
            struct uci_option *o = uci_to_option(oe);
            const char *key = oe->name;
            if (!strcmp(key, "r3g_wan2")) return false;
            if (strcmp(key, "device") && strcmp(key, "ifname") && strcmp(key, "ports") &&
                strcmp(key, "ifnames") && strcmp(key, "master") && strcmp(key, "parent") &&
                strcmp(key, "network")) continue;
            if (s == t.lan || s == t.wan) {
                if (!strcmp(key, "device") && o->type == UCI_TYPE_STRING) continue;
                return false; /* Do not mix legacy ifname/type bridge bindings. */
            }
            if (!strcmp(s->type, "device") && name && !strcmp(name, "br-lan") && !strcmp(key, "ports")) continue;
            if (!strcmp(s->type, "device") && name &&
                (!strcmp(name, "br-lan") || !strcmp(name, "wan") || !strcmp(name, "lan1") || !strcmp(name, "lan2"))) return false;
            if (!strcmp(s->type, "interface") && !strcmp(s->e.name, "wan6") && !strcmp(key, "device") &&
                o->type == UCI_TYPE_STRING && (!strcmp(o->v.string, "wan") || !strcmp(o->v.string, "@wan"))) continue;
            if (!strcmp(s->type, "interface") && !strcmp(s->e.name, "wan6")) return false;
            if (o->type == UCI_TYPE_STRING) {
                if (r3g_dsa_reserved(o->v.string)) return false;
            } else if (o->type == UCI_TYPE_LIST) {
                uci_foreach_element(&o->v.list, item) if (r3g_dsa_reserved(item->name)) return false;
            } else return false;
        }
        if ((s == t.lan || s == t.wan) &&
            (!r3g_dsa_optional(ctx, s, "type", "") || uci_lookup_option(ctx, s, "ifname"))) return false;
    }
    if (!t.bridge) return false;
    if (out) *out = t;
    return true;
}
#endif
