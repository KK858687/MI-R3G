# Fixed SmartDNS C core inputs

Target: Xiaomi R3G **v1** only.

`piku-core.diff` is the root Makefile and `src/` tree delta from upstream
Release47.1 (`3e48a94b9875b74509c5265d740915e7c8e60315`) to
PikuZheng/smartdns `74ea4c730d5cf2849eed5502efec67bb96c254e3`.
It is GPL-3.0-or-later, like the original SmartDNS source. Existing copyright
and license notices in the source are retained. The original archive's
`LICENSE` remains the package license file.

Source: <https://github.com/smartdns/smartdns/compare/3e48a94b9875b74509c5265d740915e7c8e60315..PikuZheng:smartdns:74ea4c730d5cf2849eed5502efec67bb96c254e3.diff>

Core delta: 867981 bytes, SHA256
`6cc93a41ea1f4ab599451ec1162fba1e8cd673759bfddd7fa60b5987726ac080`.

The original feed archive and SHA256 are retained, not replaced with a hash
for a mismatching download. The recipe applies this local delta with git's
rename-aware patch reader, then `r3g-core.patch`. That small local patch
keeps new cache files at 0640 and respects the build caller's job limit.
Compilation is from C source with the pinned target toolchain; this is not
a downloaded third-party executable. No UI or DHCP plugin is built.

`smartdns.init` is the separately adapted fixed-53 service, installed by the
SmartDNS package rather than by r3g-ui. Its presence does not attest to
successful startup, DNS queries, failover or hardware results.

Bootstrap completion belongs to `dhcp.@dnsmasq[0].r3g_fixed53_bootstrap`.
The service rechecks that marker with DHCP-only and fixed SmartDNS fields;
it does not invent a second marker under SmartDNS. WAN automatic upstreams
are screened from netifd's independent `resolv.conf.auto`, never from the
router's loopback resolver. Source integration has not been built or run.
