/* SPDX-License-Identifier: GPL-2.0-only */
/* R3G v1, pinned LEDE 02072f4752ab: ramips-switch.sh maps LAN1/LAN2/WAN
 * to 3/2/1. board.d/02_network adds 6t@eth0. Only split the stock shared
 * VLAN 1; VLAN 2 and the br-lan device are never rewritten. The caller owns
 * the transaction and must discard the entire context on failure. */
struct w2_layout {
    struct uci_section *lan_vlan, *vlan, *iface, *device, *zone, *pool, *v6;
    const char *port, *vid3_conflict;
    bool referenced, lan_uses_v6;
    char shared[16];
    char networks[32];
};

static const char w2_device_section[] = "r3g_wan2_device";

/* Bridge and firewall bindings may be lists or scalars. Pinned swconfig's
 * swlib_map_settings() skips lists, so switch_vlan.ports must be a scalar. */
static bool w2_words(struct uci_context *ctx, struct uci_section *s, const char *key,
                     char *buf, size_t size)
{
    struct uci_option *o = uci_lookup_option(ctx, s, key);
    struct uci_element *el;
    size_t used = 0;
    if (!o) return false;
    if (o->type == UCI_TYPE_STRING) {
        if (strlen(o->v.string) >= size) return false;
        strcpy(buf, o->v.string);
        return *buf != 0;
    }
    if (o->type != UCI_TYPE_LIST) return false;
    uci_foreach_element(&o->v.list, el) {
        size_t n = strlen(el->name);
        if (!n || strpbrk(el->name, " \t\r\n") || used + !!used + n >= size) return false;
        if (used) buf[used++] = ' ';
        memcpy(buf + used, el->name, n + 1);
        used += n;
    }
    return used != 0;
}

/* The preflight verifies the exact original binding and, on removal, our
 * final wan2 entry. Preserve list type, order and unrelated zone options. */
static bool w2_zone_member(struct uci_context *ctx, struct w2_layout *w, const char *name, bool enable,
                           struct api_error *e)
{
    struct uci_ptr ptr = option_ptr(ctx, w->zone, "network", name);
    if (ptr.o->type == UCI_TYPE_LIST) {
        if (enable) return add_list(ctx, w->zone, "network", name, e);
        return uci_del_list(ctx, &ptr) == UCI_OK ||
               fail(e, 500, "uci_set_failed", "Cannot remove WAN2 from the WAN zone.");
    }
    if (enable) {
        if (strlen(w->networks) + 1 + strlen(name) >= sizeof(w->networks))
            return fail(e, 500, "uci_set_failed", "Cannot extend the WAN zone.");
        strcat(w->networks, " ");
        strcat(w->networks, name);
    } else *strrchr(w->networks, ' ') = 0;
    return set_option(ctx, w->zone, "network", w->networks, e);
}

static bool w2_keys(struct uci_section *s, const char *const keys[])
{
    struct uci_element *el;
    uci_foreach_element(&s->options, el) {
        size_t i;
        for (i = 0; keys[i] && strcmp(keys[i], el->name); i++) {}
        if (!keys[i] || uci_to_option(el)->type != UCI_TYPE_STRING) return false;
    }
    return true;
}

static bool w2_optional(struct uci_context *ctx, struct uci_section *s,
                        const char *key, const char *expected)
{
    return !uci_lookup_option(ctx, s, key) || !strcmp(option(ctx, s, key, ""), expected);
}

/* Inspect list and scalar bindings, including @interface aliases, bridge
 * port suffixes and a VLAN stacked on the reserved device. */
static bool w2_reserved(const char *value)
{
    while (*value) {
        size_t n;
        value += strspn(value, " \t\r\n,!@:");
        n = strcspn(value, " \t\r\n,!@:");
        if ((n == 4 && (!strncmp(value, "lan2", n) || !strncmp(value, "wan2", n))) ||
            (n == 8 && !strncmp(value, "r3g_lan2", n)) || (n == 6 && !strncmp(value, "wan2v6", n)) ||
            (n == 10 && !strncmp(value, "pppoe-wan2", n)) ||
            (n == sizeof(w2_device_section) - 1 && !strncmp(value, w2_device_section, n)) ||
            (n >= 5 && !strncmp(value, "wan2.", 5)) ||
            (n >= 6 && !strncmp(value, "eth0.", 5) &&
              (value[5] == '0' || value[5] == '+' || value[5] == '-' ||
               (value[5] == '3' && (n == 6 || value[6] == '.'))))) return true;
        value += n;
    }
    return false;
}

static bool w2_references(struct uci_section *s, const char *permitted, bool *referenced)
{
    static const char *const bindings[] = {
        "network", "interface", "device", "ifname", "ports", "port", "ifnames", "interfaces",
        "notinterface", "listen_interface", "master", "parent", "in", "out", "iif", "oif",
        "src", "dest", "src_device", "dest_device", "r3g_inlet", "r3g_mtu_device", NULL
    };
    struct uci_element *el, *item;
    if (w2_reserved(s->e.name)) return true;
    uci_foreach_element(&s->options, el) {
        struct uci_option *o = uci_to_option(el);
        size_t i;
        if (!strcmp(el->name, "r3g_wan2")) return true;
        /* w2_firewall validates the entire zone membership separately. */
        if (!strcmp(s->type, "zone") && !strcmp(el->name, "network")) continue;
        /* Names, comments, credentials and SSIDs are not bindings. Only a
         * device section's name identifies an actual network device. */
        for (i = 0; bindings[i] && strcmp(bindings[i], el->name); i++) {}
        if (!bindings[i] && (strcmp(s->type, "device") || strcmp(el->name, "name"))) continue;
        if (permitted && !strcmp(el->name, permitted) && o->type == UCI_TYPE_STRING &&
            !strcmp(o->v.string, "wan2")) {
            *referenced = true;
            continue;
        }
        if (o->type == UCI_TYPE_STRING) {
            if (w2_reserved(o->v.string)) return true;
        } else uci_foreach_element(&o->v.list, item) {
            if (w2_reserved(item->name)) return true;
        }
    }
    return false;
}

static bool w2_shared_ports(const char *ports)
{
    return !strcmp(ports, "3 2 6t") || !strcmp(ports, "2 3 6t") ||
           !strcmp(ports, "6t 3 2") || !strcmp(ports, "6t 2 3") ||
           !strcmp(ports, "3 6t 2") || !strcmp(ports, "2 6t 3");
}

static const char *w2_pair(const char *port)
{
    return !strcmp(port, "lan1") ? "3 6t" : "2 6t";
}

static const char *w2_remaining(const char *port)
{
    return !strcmp(port, "lan1") ? "2 6t" : "3 6t";
}

static bool w2_mtu_valid(const char *mtu, bool pppoe)
{
    uint64_t number;
    return strlen(mtu) == 4 && decimal(mtu, pppoe ? 1492 : 1500, &number) && number >= 1280;
}

static bool w2_dns4_valid(const char *value)
{
    struct in_addr addr;
    char canonical[INET_ADDRSTRLEN];
    if (inet_pton(AF_INET, value, &addr) != 1 || !inet_ntop(AF_INET, &addr, canonical, sizeof(canonical)) ||
        strcmp(value, canonical)) return false;
    uint32_t a = ntohl(addr.s_addr);
    unsigned first = a >> 24, net = a >> 16, subnet = a >> 8;
    return first && first != 127 && first < 224 && net != 0xa9fe && (a >> 22) != 0x191 &&
           subnet != 0xc00000 && subnet != 0xc00002 && subnet != 0xc05863 &&
           net != 0xc612 && net != 0xc613 && subnet != 0xc63364 && subnet != 0xcb0071;
}

static bool w2_dns4_list_valid(struct uci_option *list)
{
    if (!list) return true;
    if (list->type != UCI_TYPE_LIST) return false;
    struct uci_element *el;
    const char *seen[4];
    size_t count = 0;
    uci_foreach_element(&list->v.list, el) {
        if (count == sizeof(seen) / sizeof(*seen) || !w2_dns4_valid(el->name)) return false;
        for (size_t i = 0; i < count; ++i) if (!strcmp(seen[i], el->name)) return false;
        seen[count++] = el->name;
    }
    return count > 0;
}

/* Native DNS is owned only as an exact ordered copy of our metadata. Keep
 * accepting the old metadata-only peerdns=0 profile, but never adopt an
 * administrator's native-only or mismatched DNS list when detaching WAN2. */
static bool w2_dns4_owned(struct uci_context *ctx, struct uci_section *s, struct uci_option *stored)
{
    struct uci_option *native = uci_lookup_option(ctx, s, "dns");
    const char *peer = option(ctx, s, "peerdns", NULL);
    if ((peer && strcmp(peer, "0") && strcmp(peer, "1")) ||
        (peer && !strcmp(peer, "1") && !strcmp(option(ctx, s, "proto", ""), "static")) ||
        !w2_dns4_list_valid(stored) || !w2_dns4_list_valid(native)) return false;
    if (!native) return !stored || (peer && !strcmp(peer, "0"));
    if (!stored || !peer) return false;
    struct uci_element *el;
    struct uci_list *item = native->v.list.next;
    uci_foreach_element(&stored->v.list, el) {
        if (item == &native->v.list || strcmp(el->name, list_to_element(item)->name)) return false;
        item = item->next;
    }
    return item == &native->v.list;
}

/* netifd's config_init_devices() marks an explicit eth0.3 as non-default,
 * keeping interface MTU from changing PPPoE's Ethernet carrier. A native
 * DHCP/static interface uses a carrier override; ppp.sh reads interface MTU
 * for pppd's mtu/mru even when its Ethernet device is explicit. */
static bool w2_device_owned(struct uci_context *ctx, struct w2_layout *w, bool pppoe)
{
    static const char *const keys[] = { "name", "r3g_wan2", "mtu", "macaddr", "ipv6", NULL };
    struct uci_section *dev = w->device;
    const char *ppp_mtu = option(ctx, w->iface, "mtu", NULL);
    if (ppp_mtu && (!pppoe || !w2_mtu_valid(ppp_mtu, true))) return false;
    if (!dev) return !ppp_mtu;
    if (dev->anonymous || strcmp(dev->type, "device") || !w2_keys(dev, keys) ||
        strcmp(option(ctx, dev, "name", ""), "eth0.3") ||
        strcmp(option(ctx, dev, "r3g_wan2", ""), "1")) return false;
    const char *mtu = option(ctx, dev, "mtu", NULL), *mac = option(ctx, dev, "macaddr", NULL);
    return (!mtu || (!pppoe && w2_mtu_valid(mtu, false))) &&
           (!mac || v_mac(mac));
}

static bool w2_owned(struct uci_context *ctx, struct w2_layout *w)
{
    static const char *const vlan_keys[] = {
        "device", "vlan", "ports", "r3g_wan2", "r3g_port", "r3g_lan_ports", NULL
    };
    static const char *const iface_keys[] = {
        "device", "proto", "r3g_wan2", "metric", "ipaddr", "netmask", "gateway",
        "peerdns", "username", "password", "ipv6", "mtu", NULL
    };
    const char *port = option(ctx, w->vlan, "r3g_port", "");
    const char *original = option(ctx, w->vlan, "r3g_lan_ports", "");
    const char *proto = option(ctx, w->iface, "proto", "");
    if (!w->iface || !w->vlan || strcmp(w->iface->type, "interface") ||
        strcmp(w->vlan->type, "switch_vlan") || !w2_keys(w->vlan, vlan_keys) ||
        strcmp(option(ctx, w->iface, "r3g_wan2", ""), "1") ||
        strcmp(option(ctx, w->vlan, "r3g_wan2", ""), "1") ||
        strcmp(option(ctx, w->iface, "device", ""), "eth0.3") ||
        (strcmp(proto, "dhcp") && strcmp(proto, "static") && strcmp(proto, "pppoe")) ||
        strcmp(option(ctx, w->vlan, "device", ""), "switch0") ||
        strcmp(option(ctx, w->vlan, "vlan", ""), "3") ||
        (strcmp(port, "lan1") && strcmp(port, "lan2")) || !w2_shared_ports(original) ||
        strcmp(option(ctx, w->vlan, "ports", ""), w2_pair(port)) ||
        !w2_device_owned(ctx, w, !strcmp(proto, "pppoe"))) return false;
    struct uci_option *dns = uci_lookup_option(ctx, w->iface, "r3g_dns");
    struct uci_option *native_dns = uci_lookup_option(ctx, w->iface, "dns");
    struct uci_element *el;
    if (!w2_dns4_owned(ctx, w->iface, dns)) return false;
    uci_foreach_element(&w->iface->options, el) {
        size_t i;
        if (uci_to_option(el) == dns || uci_to_option(el) == native_dns) continue;
        for (i = 0; iface_keys[i] && strcmp(iface_keys[i], el->name); ++i) {}
        if (!iface_keys[i] || uci_to_option(el)->type != UCI_TYPE_STRING) return false;
    }
    w->port = !strcmp(port, "lan1") ? "lan1" : "lan2";
    strcpy(w->shared, original);
    return true;
}

static bool w2_interface(struct uci_context *ctx, struct uci_section *s, const char *device)
{
    return s && !strcmp(s->type, "interface") && !strcmp(option(ctx, s, "device", ""), device) &&
           !uci_lookup_option(ctx, s, "ifname") && !uci_lookup_option(ctx, s, "ports") &&
           !uci_lookup_option(ctx, s, "network") && !uci_lookup_option(ctx, s, "type");
}

static bool w2_ipv6_selected(struct uci_context *ctx, struct uci_section *v6)
{
    return v6 && !strcmp(option(ctx, v6, "r3g_uplink", ""), "wan2");
}

static const char *w2_ipv6_parent_mode(struct uci_context *ctx, struct uci_section *v6,
                                      const char *proto)
{
    return w2_ipv6_selected(ctx, v6) && !option_bool(ctx, v6, "disabled", false)
        ? (!strcmp(proto, "pppoe") ? "1" : "auto") : "0";
}

static const char *w2_ipv6_carrier_mode(struct uci_context *ctx, struct uci_section *v6, const char *proto)
{
    return !strcmp(w2_ipv6_parent_mode(ctx, v6, proto), "auto") ? "1" : "0";
}

static bool w2_ipv6_owned(struct uci_context *ctx, struct w2_layout *w)
{
    static const char *const keys[] = {"r3g_uplink", "device", "proto", "disabled", "reqprefix", "peerdns",
        "ip6addr", "ip6gw", "clientid", "r3g_ipv6_saved_mode", NULL};
    const char *proto = option(ctx, w->iface, "proto", "");
    const char *prefix = option(ctx, w->v6, "reqprefix", "auto");
    const char *mode = option(ctx, w->v6, "r3g_ipv6_saved_mode", "dhcpv6");
    const char *proto6 = option(ctx, w->v6, "proto", "");
    struct uci_option *dns = uci_lookup_option(ctx, w->v6, "r3g_dns");
    struct uci_element *el;
    unsigned count = 0;
    /* DNS is project metadata. Never let a native dns list on this
     * interface publish WAN2 resolvers to netifd's shared resolver file. */
    if (dns) {
        if (dns->type != UCI_TYPE_LIST) return false;
        uci_foreach_element(&dns->v.list, el)
            if (++count > 4 || !ipv6_unicast(el->name)) return false;
    }
    uci_foreach_element(&w->v6->options, el) {
        size_t i;
        if (uci_to_option(el) == dns) continue;
        for (i = 0; keys[i] && strcmp(keys[i], el->name); ++i) {}
        if (!keys[i] || uci_to_option(el)->type != UCI_TYPE_STRING) return false;
    }
    return *w->port && w2_interface(ctx, w->v6, !strcmp(proto, "pppoe") ? "@wan2" : "eth0.3") &&
           !w->v6->anonymous && w2_ipv6_selected(ctx, w->v6) &&
           (!strcmp(mode, "dhcpv6") || !strcmp(mode, "relay") || !strcmp(mode, "static")) &&
           (!strcmp(proto6, "dhcpv6") || !strcmp(proto6, "static")) &&
           !strcmp(option(ctx, w->v6, "peerdns", ""), "0") &&
           (!strcmp(option(ctx, w->v6, "disabled", ""), "0") || !strcmp(option(ctx, w->v6, "disabled", ""), "1")) &&
           (!strcmp(prefix, "auto") || !strcmp(prefix, "60") || !strcmp(prefix, "62") || !strcmp(prefix, "64") || !strcmp(prefix, "no")) &&
           !strcmp(option(ctx, w->iface, "ipv6", ""), w2_ipv6_parent_mode(ctx, w->v6, proto));
}

enum { W2_MAX_VID = 4094 };

static unsigned w2_vid(const char *value)
{
    uint64_t vid;
    /* Match the VLAN writer's canonical decimal form. swconfig uses base 0. */
    return *value != '0' && decimal(value, W2_MAX_VID, &vid) ? (unsigned)vid : 0;
}

/* The VLAN page keeps this static profile when rejoining LAN2. Netifd skips
 * an interface with scalar disabled=1. Accept only that exact shape and
 * leave it in place. Other sections still go through w2_references(). */
static unsigned w2_disabled_lan2_vid(struct uci_context *ctx, struct uci_section *s)
{
    static const char *const keys[] = { "device", "proto", "ipaddr", "netmask", "disabled", NULL };
    const char *device = option(ctx, s, "device", "");
    if (s->anonymous || strcmp(s->type, "interface") || !w2_keys(s, keys) ||
        strcmp(option(ctx, s, "disabled", ""), "1") || strcmp(option(ctx, s, "proto", ""), "static") ||
        !v_lan_pair(option(ctx, s, "ipaddr", ""), option(ctx, s, "netmask", "")) ||
        strncmp(device, "eth0.", 5)) return 0;
    return w2_vid(device + 5);
}

static bool w2_network(struct uci_context *ctx, struct uci_package *p, struct w2_layout *w)
{
    /* Historical swconfig validator retained below, never a migration fallback.
     * No DSA WAN2 state is adopted before reboot-safe quarantine is verified. */
    (void)ctx; (void)p;
    memset(w, 0, sizeof(*w));
    w->port = "";
    return false;
    static const char *const sw_keys[] = { "name", "reset", "enable_vlan", NULL };
    static const char *const vlan_keys[] = { "device", "vlan", "vid", "ports", NULL };
    struct uci_section *lan = uci_lookup_section(ctx, p, "lan");
    struct uci_section *wan = uci_lookup_section(ctx, p, "wan");
    struct uci_section *v6 = uci_lookup_section(ctx, p, "wan6");
    struct uci_element *el;
    uint32_t vids[W2_MAX_VID / 32 + 1] = {0};
    unsigned disabled_lan2_vid = 0;
    bool sw = false, wan_vlan = false, bridge = false;
    char ports[16];
    w->port = "";
    w->iface = uci_lookup_section(ctx, p, "wan2");
    w->vlan = uci_lookup_section(ctx, p, "r3g_wan2_vlan");
    w->device = uci_lookup_section(ctx, p, w2_device_section);
    w->v6 = uci_lookup_section(ctx, p, "wan2v6");
    if ((w->iface || w->vlan || w->device) && !w2_owned(ctx, w)) return false;
    if (w->v6 && !w2_ipv6_owned(ctx, w)) return false;
    if (w->device && !w2_optional(ctx, w->device, "ipv6", w2_ipv6_carrier_mode(ctx, w->v6, option(ctx, w->iface, "proto", ""))))
        return false;
    w->lan_uses_v6 = !strcmp(option(ctx, lan, "r3g_ipv6_uplink", ""), "wan2");
    if (!w2_interface(ctx, lan, "br-lan") || !w2_interface(ctx, wan, "eth0.2") ||
        !w2_optional(ctx, lan, "disabled", "0") || !w2_optional(ctx, lan, "auto", "1") ||
        strcmp(option(ctx, lan, "proto", ""), "static") ||
        !v_lan_pair(option(ctx, lan, "ipaddr", ""), option(ctx, lan, "netmask", "")) ||
        (v6 && ((!w2_interface(ctx, v6, "eth0.2") && !w2_interface(ctx, v6, "@wan")) ||
                (strcmp(option(ctx, v6, "proto", ""), "dhcpv6") &&
                 strcmp(option(ctx, v6, "proto", ""), "static"))))) return false;
    uci_foreach_element(&p->sections, el) {
        struct uci_section *s = uci_to_section(el);
        if (s == w->iface || s == w->vlan || s == w->device || s == w->v6) continue;
        if (!strcmp(s->e.name, "r3g_lan2")) {
            if (disabled_lan2_vid || !(disabled_lan2_vid = w2_disabled_lan2_vid(ctx, s))) return false;
            continue;
        }
        const char *permitted = *w->port && !strcmp(s->type, "route") ? "interface" : NULL;
        if (w2_references(s, permitted, &w->referenced)) return false;
        if (!strcmp(s->type, "switch")) {
            if (sw || !w2_keys(s, sw_keys) || strcmp(option(ctx, s, "name", ""), "switch0") ||
                strcmp(option(ctx, s, "enable_vlan", ""), "1") ||
                strcmp(option(ctx, s, "reset", ""), "1")) return false;
            sw = true;
        } else if (!strcmp(s->type, "switch_vlan")) {
            const char *value = option(ctx, s, "vlan", "");
            unsigned vid = w2_vid(value);
            if (vid == 3 && !strcmp(option(ctx, s, "device", ""), "switch0")) {
                w->vid3_conflict = s->e.name;
                return false;
            }
            if (!w2_keys(s, vlan_keys) || strcmp(option(ctx, s, "device", ""), "switch0") ||
                !vid || !w2_optional(ctx, s, "vid", value) || !w2_words(ctx, s, "ports", ports, sizeof(ports))) return false;
            uint32_t bit = 1U << (vid % 32);
            if (vids[vid / 32] & bit) return false;
            vids[vid / 32] |= bit;
            if (vid == 1) {
                if (*w->port) {
                    if (strcmp(ports, w2_remaining(w->port))) return false;
                } else {
                    if (!w2_shared_ports(ports)) return false;
                    strcpy(w->shared, ports);
                }
                w->lan_vlan = s;
            } else if (vid == 2) {
                if (strcmp(ports, "1 6t") && strcmp(ports, "6t 1")) return false;
                wan_vlan = true;
            } else if (strcmp(ports, "6t")) return false;
        } else if (!strcmp(s->type, "device")) {
            const char *name = option(ctx, s, "name", "");
            if (!*name || strpbrk(name, " \t\r\n\v\f") ||
                uci_lookup_option(ctx, s, "ifname") || uci_lookup_option(ctx, s, "device") ||
                uci_lookup_option(ctx, s, "vid") || uci_lookup_option(ctx, s, "vlan_filtering")) return false;
            if (!strcmp(name, "br-lan")) {
                if (bridge || strcmp(option(ctx, s, "type", ""), "bridge") ||
                    !w2_words(ctx, s, "ports", ports, sizeof(ports)) || strcmp(ports, "eth0.1")) return false;
                bridge = true;
            } else if (uci_lookup_option(ctx, s, "type") || uci_lookup_option(ctx, s, "ports")) return false;
        } else if (!strcmp(s->type, "interface") && s != lan && s != wan && s != v6) {
            const char *dev = option(ctx, s, "device", "");
            if (!w2_interface(ctx, s, dev) || !*dev || *dev == '@' || strpbrk(dev, " \t\r\n\v\f:") ||
                !strcmp(dev, "eth0") || !strcmp(dev, "eth0.1") || !strcmp(dev, "eth0.2") ||
                !strcmp(dev, "br-lan")) return false;
        } else if (!strncmp(s->type, "switch", 6) || !strcmp(s->type, "alias") ||
                   !strcmp(s->type, "bridge-vlan")) return false;
    }
    /* A merge retains both the disabled interface and its former VLAN row.
     * VID 3 is never added to this bitmap, even when owned by WAN2. */
    return sw && w->lan_vlan && wan_vlan && bridge &&
           (!disabled_lan2_vid || (vids[disabled_lan2_vid / 32] & (1U << (disabled_lan2_vid % 32))));
}

static const char *wan2_port(struct uci_context *ctx, struct uci_package *network)
{
    struct w2_layout w = {0};
    return network && uci_lookup_section(ctx, network, "wan2") &&
           w2_network(ctx, network, &w) ? w.port : "";
}

static bool w2_firewall(struct uci_context *ctx, struct uci_package *p, struct w2_layout *w,
                        struct api_error *e)
{
    struct uci_element *el;
    bool lan = false;
    uci_foreach_element(&p->sections, el) {
        struct uci_section *s = uci_to_section(el);
        const char *name = option(ctx, s, "name", "");
        if (strcmp(s->type, "zone")) {
            if (w2_references(s, *w->port && !strcmp(s->type, "redirect") ? "r3g_inlet" : NULL,
                              &w->referenced)) return false;
            continue;
        }
        if (w2_references(s, NULL, NULL) || !w2_optional(ctx, s, "enabled", "1") ||
            !w2_optional(ctx, s, "disabled", "0") ||
            !firewall_mac_zone_options_safe(ctx, s, e)) return false;
        if (!strcmp(name, "lan") && !lan) {
            char networks[16];
            if (strcmp(option(ctx, s, "input", ""), "ACCEPT") ||
                !w2_words(ctx, s, "network", networks, sizeof(networks)) || strcmp(networks, "lan")) return false;
            lan = true;
        } else if (!strcmp(name, "wan") && !w->zone) {
            const char *input = option(ctx, s, "input", "");
            const char *forward = option(ctx, s, "forward", "");
            if ((strcmp(input, "DROP") && strcmp(input, "REJECT")) ||
                (strcmp(forward, "DROP") && strcmp(forward, "REJECT")) ||
                !w2_words(ctx, s, "network", w->networks, sizeof(w->networks)) ||
                (strcmp(w->networks, w->v6 ? "wan wan6 wan2 wan2v6" : *w->port ? "wan wan6 wan2" : "wan wan6") &&
                 strcmp(w->networks, w->v6 ? "wan wan2 wan2v6" : *w->port ? "wan wan2" : "wan"))) return false;
            w->zone = s;
        } else return false;
    }
    return lan && w->zone;
}

static bool w2_dhcp(struct uci_context *ctx, struct uci_package *p, struct w2_layout *w)
{
    static const char *const keys[] = { "interface", "ignore", "r3g_wan2", NULL };
    static const char *const relay_keys[] = { "interface", "r3g_ipv6_relay", "master", "ra", "dhcpv6", "ndp", NULL };
    struct uci_element *el;
    bool relay_seen = false;
    w->pool = uci_lookup_section(ctx, p, "wan2");
    if (!!w->pool != !!*w->port || (w->pool &&
        (strcmp(w->pool->type, "dhcp") || !w2_keys(w->pool, keys) ||
         strcmp(option(ctx, w->pool, "r3g_wan2", ""), "1") ||
         strcmp(option(ctx, w->pool, "interface", ""), "wan2") ||
         strcmp(option(ctx, w->pool, "ignore", ""), "1")))) return false;
    uci_foreach_element(&p->sections, el) {
        struct uci_section *s = uci_to_section(el);
        if (w->v6 && !relay_seen && !strcmp(s->type, "dhcp") && w2_keys(s, relay_keys) &&
            !strcmp(option(ctx, s, "interface", ""), "wan2v6") &&
            !strcmp(option(ctx, s, "r3g_ipv6_relay", ""), "1") &&
            !strcmp(option(ctx, s, "master", ""), "1") &&
            !strcmp(option(ctx, s, "ra", ""), "relay") &&
            !strcmp(option(ctx, s, "dhcpv6", ""), "relay") &&
            !strcmp(option(ctx, s, "ndp", ""), "relay") &&
            !option_bool(ctx, w->v6, "disabled", true) &&
            !strcmp(option(ctx, w->v6, "r3g_ipv6_saved_mode", ""), "relay")) {
            relay_seen = true;
            continue;
        }
        if (s != w->pool && w2_references(s, NULL, NULL)) return false;
    }
    return true;
}

static bool w2_create(struct uci_context *ctx, struct uci_package *p, const char *type,
                      const char *name, struct uci_section **s, struct api_error *e)
{
    struct uci_ptr ptr = { .p = p, .package = p->e.name, .section = name, .value = type };
    if (uci_lookup_section(ctx, p, name) || uci_set(ctx, &ptr) != UCI_OK || !ptr.s)
        return fail(e, 500, "uci_set_failed", "Cannot create the WAN2 configuration.");
    *s = ptr.s;
    return set_option(ctx, *s, "r3g_wan2", "1", e);
}

static bool w2_ipv6_prepare(struct uci_context *ctx, struct uci_package *network,
                            struct uci_package *firewall, bool enabled, const char *mode, const char *prefix,
                            struct api_error *e)
{
    struct w2_layout w = {0};
    if (!w2_network(ctx, network, &w) || !*w.port || !w2_firewall(ctx, firewall, &w, e))
        return fail(e, 409, "wan2_ipv6_unavailable", "Cannot verify the WAN2 network and firewall zone.");
    if (!w.v6) {
        struct uci_ptr ptr = { .p = network, .package = network->e.name, .section = "wan2v6", .value = "interface" };
        if (uci_set(ctx, &ptr) != UCI_OK || !ptr.s)
            return fail(e, 500, "uci_set_failed", "Cannot create WAN2 IPv6 settings.");
        w.v6 = ptr.s;
        if (!w2_zone_member(ctx, &w, "wan2v6", true, e)) return false;
    }
    const char *proto = option(ctx, w.iface, "proto", "");
    bool pppoe = !strcmp(proto, "pppoe");
    return set_option(ctx, w.v6, "r3g_uplink", "wan2", e) &&
           set_option(ctx, w.v6, "proto", !strcmp(mode, "static") ? "static" : "dhcpv6", e) &&
           set_option(ctx, w.v6, "r3g_ipv6_saved_mode", mode, e) &&
           set_option(ctx, w.v6, "device", pppoe ? "@wan2" : "eth0.3", e) &&
           set_option(ctx, w.v6, "disabled", enabled ? "0" : "1", e) &&
           set_option(ctx, w.v6, "peerdns", "0", e) &&
           set_option(ctx, w.v6, "reqprefix", !strcmp(mode, "relay") ? "no" : prefix, e) &&
           set_option(ctx, w.iface, "ipv6", enabled ? (pppoe ? "1" : "auto") : "0", e) &&
           (!w.device || set_option(ctx, w.device, "ipv6", enabled && !pppoe ? "1" : "0", e));
}

static bool wan2_switch(struct uci_context *ctx, struct uci_package *network,
                        struct uci_package *firewall, struct uci_package *dhcp,
                        const char *port, struct api_error *e)
{
    /* Includes disable: returning an attached WAN cable to LAN is not safe
     * merely because netifd reports the logical uplink down. No mutation. */
    return fail(e, 409, "dsa_wan2_unverified", R3G_DSA_WAN2_REASON);
    struct w2_layout w = {0};
    struct uci_package *wireless = uci_lookup_package(ctx, "wireless");
    struct uci_element *el;
    if (!port || (*port && strcmp(port, "lan1") && strcmp(port, "lan2")))
        return invalid(e, "WAN2 must use LAN1 or LAN2.");
    if (!network || !firewall || !dhcp || !w2_network(ctx, network, &w) ||
        !w2_firewall(ctx, firewall, &w, e) || !w2_dhcp(ctx, dhcp, &w)) {
        if (w.vid3_conflict) {
            char message[sizeof(e->message)];
            snprintf(message, sizeof(message), "Switch VLAN section '%.100s' occupies VLAN 3, which WAN2 requires.",
                     w.vid3_conflict);
            return fail(e, 409, "unsupported_wan2", message);
        }
        return fail(e, 409, "unsupported_wan2", "WAN2 requires the shared R3G v1 LAN on VLAN 1, primary WAN on VLAN 2, a free VLAN 3 and unambiguous firewall and DHCP bindings.");
    }
    if (wireless) {
        uci_foreach_element(&wireless->sections, el) {
            if (w2_references(uci_to_section(el), NULL, NULL))
                return fail(e, 409, "unsupported_wan2", "A wireless binding conflicts with WAN2 or a dedicated LAN2.");
        }
    }
    if (!strcmp(port, w.port)) return true;
    if (*port && *w.port)
        return fail(e, 409, "wan2_port_conflict", "Disable WAN2 before changing its physical port.");
    if (!*port) {
        if (w.lan_uses_v6 || (w.v6 && !option_bool(ctx, w.v6, "disabled", true)))
            return fail(e, 409, "wan2_ipv6", "Bind LAN to WAN1 and disable WAN2 IPv6 before disabling WAN2.");
        if (w.referenced)
            return fail(e, 409, "wan2_in_use", "Remove WAN2 static routes, port mappings and DMZ before disabling WAN2.");
        return set_option(ctx, w.lan_vlan, "ports", w.shared, e) &&
               (!w.v6 || (w2_zone_member(ctx, &w, "wan2v6", false, e) && delete_section(ctx, w.v6, e))) &&
               w2_zone_member(ctx, &w, "wan2", false, e) &&
               delete_section(ctx, w.pool, e) && delete_section(ctx, w.iface, e) &&
               (!w.device || delete_section(ctx, w.device, e)) &&
               delete_section(ctx, w.vlan, e);
    }
    return w2_create(ctx, network, "switch_vlan", "r3g_wan2_vlan", &w.vlan, e) &&
           set_option(ctx, w.vlan, "device", "switch0", e) &&
           set_option(ctx, w.vlan, "vlan", "3", e) &&
           set_option(ctx, w.vlan, "r3g_lan_ports", w.shared, e) &&
           set_option(ctx, w.vlan, "r3g_port", port, e) &&
           set_option(ctx, w.vlan, "ports", w2_pair(port), e) &&
           w2_create(ctx, network, "interface", "wan2", &w.iface, e) &&
           set_option(ctx, w.iface, "device", "eth0.3", e) &&
           set_option(ctx, w.iface, "proto", "dhcp", e) &&
           w2_create(ctx, network, "device", w2_device_section, &w.device, e) &&
           set_option(ctx, w.device, "name", "eth0.3", e) && set_option(ctx, w.device, "ipv6", "0", e) &&
           w2_create(ctx, dhcp, "dhcp", "wan2", &w.pool, e) &&
           set_option(ctx, w.pool, "interface", "wan2", e) &&
           set_option(ctx, w.pool, "ignore", "1", e) &&
           w2_zone_member(ctx, &w, "wan2", true, e) &&
           set_option(ctx, w.lan_vlan, "ports", w2_remaining(port), e);
}
