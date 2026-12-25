/* SPDX-License-Identifier: GPL-2.0-only */
#include "r3g.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <string.h>

bool v_clean_string(const char *s, size_t min, size_t max)
{
    size_t n;
    if (!s || (n = strlen(s)) < min || n > max) return false;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)s[i] < 32 || (unsigned char)s[i] == 127) return false;
    return true;
}

bool v_ipv4(const char *s)
{
    struct in_addr a;
    return s && inet_pton(AF_INET, s, &a) == 1;
}

bool v_ipv6(const char *s)
{
    struct in6_addr a;
    return s && inet_pton(AF_INET6, s, &a) == 1;
}

bool v_dns(const char *s) { return v_ipv4(s) || v_ipv6(s); }

bool v_netmask(const char *s)
{
    struct in_addr a;
    uint32_t m, inv;
    if (!s || inet_pton(AF_INET, s, &a) != 1) return false;
    m = ntohl(a.s_addr);
    inv = ~m;
    /* LAN /1../30; /0, point-to-point and host masks lock out DHCP clients. */
    return m != 0 && inv >= 3 && (inv & (inv + 1)) == 0;
}

bool v_lan_pair(const char *ip, const char *mask)
{
    struct in_addr a, m;
    uint32_t host, bits;
    if (!v_ipv4(ip) || !v_netmask(mask)) return false;
    inet_pton(AF_INET, ip, &a);
    inet_pton(AF_INET, mask, &m);
    host = ntohl(a.s_addr);
    bits = host & ~ntohl(m.s_addr);
    /* Do not allow loopback, unspecified, multicast or broadcast LANs. */
    if ((host >> 24) == 0 || (host >> 24) == 127 || (host >> 24) >= 224) return false;
    return bits != 0 && bits != ~ntohl(m.s_addr);
}

bool v_hostname(const char *s)
{
    size_t n;
    if (!s || !(n = strlen(s)) || n > 63 || s[0] == '-' || s[n - 1] == '-') return false;
    for (size_t i = 0; i < n; i++)
        if (!(s[i] >= 'a' && s[i] <= 'z') && !(s[i] >= 'A' && s[i] <= 'Z') &&
            !(s[i] >= '0' && s[i] <= '9') && s[i] != '-') return false;
    return true;
}

bool v_identifier(const char *s)
{
    size_t n;
    if (!s || !(n = strlen(s)) || n > 63) return false;
    for (size_t i = 0; i < n; i++)
        if (!isalnum((unsigned char)s[i]) && s[i] != '_') return false;
    return true;
}

bool v_mac(const char *s)
{
    unsigned first;
    if (!s || strlen(s) != 17) return false;
    for (size_t i = 0; i < 17; i++)
        if (i % 3 == 2 ? s[i] != ':' : !isxdigit((unsigned char)s[i])) return false;
    first = (unsigned)(isdigit((unsigned char)s[0]) ? s[0] - '0' : tolower((unsigned char)s[0]) - 'a' + 10) * 16;
    first += (unsigned)(isdigit((unsigned char)s[1]) ? s[1] - '0' : tolower((unsigned char)s[1]) - 'a' + 10);
    return !(first & 1) && strcmp(s, "00:00:00:00:00:00") != 0;
}

bool v_ssid(const char *s) { return v_clean_string(s, 1, 32); }

bool v_wifi_key(const char *s, const char *encryption)
{
    if (!encryption || !s) return false;
    if (!strcmp(encryption, "none")) return !*s;
    if (!strcmp(encryption, "sae-mixed")) return v_clean_string(s, 8, 63);
    if (strcmp(encryption, "psk2")) return false;
    if (strlen(s) == 64) {
        for (size_t i = 0; i < 64; i++) if (!isxdigit((unsigned char)s[i])) return false;
        return true;
    }
    return v_clean_string(s, 8, 63);
}

bool v_password(const char *s)
{
    /* BusyBox passwd and shadow formats must not receive delimiters/newlines. */
    return v_clean_string(s, 12, 128) && !strchr(s, ':');
}

bool v_timezone(const char *s)
{
    if (!v_clean_string(s, 1, 80)) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++)
        if (!isalnum(*p) && !strchr("<>+-:,./", *p)) return false;
    return true;
}
