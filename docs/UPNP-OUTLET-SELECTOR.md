# IPv4 UPnP outlet selector integration

The selector in `patches/miniupnpd/910-r3g-outlet-selector.patch` is independent of the UPnP daemon and firewall changes. Apply it after the existing miniupnpd patch and build `r3g_outlet.o` in the nftables Makefile. Link with `-lnetfilter_conntrack`; the pinned LEDE 1.1.0 package already depends on libmnl, libnfnetlink and the kernel conntrack netlink module. The package recipe and build verifier must declare and check the new direct dependency and installed patch. Account for the linked library's GPL terms in the packaged binary. Keep the daemon's existing `CAP_NET_ADMIN` capability.

Call `r3g_outlet_select(client, internal_port, ip_protocol)` after verifying requester ownership and the current managed dual-WAN profile. Pass the original IPv4 source address in network order and the port in host order. UPnP `RemoteHost` scopes allowed inbound peers; the selector checks all matching outbound destinations. For the managed profile, `wan` has mwan3 ID 1 and mark `0x100`; `wan2` has ID 2 and mark `0x200`, under mask `0x3f00`. These policy bits do not prove the output device. Connected-prefix exceptions, earlier routing rules and static routes can produce a different outlet.

The observation rules must run in IPv4 postrouting after source NAT, match LAN-originated TCP/UDP in the conntrack original direction, and use the verified current WAN output device. Set `0x01000000` for WAN1 or `0x02000000` for WAN2, preserving unrelated bits and earlier observations. A plain nftables mark read/OR/write can race with another CPU updating the same connection; the selector can recognize both bits if retained, and cannot detect an overwritten observation. The dataplane needs to address this before promising complete detection of simultaneous outlet changes. Scope observations to the managed WAN/LAN paths; preserve only trusted observations across reconfiguration. If the routing or firewall configuration changes, revalidate mapping state against current interface devices and addresses. An observation reports the selected postrouting device; it cannot prove that the upstream peer received traffic. Existing offloaded flows can need fresh traffic before they carry an observation.

| Result | Meaning |
| --- | --- |
| `R3G_OUTLET_WAN1` / `R3G_OUTLET_WAN2` | Every eligible flow in the completed dump has observed the same WAN. |
| `R3G_OUTLET_NO_FLOW` | The completed dump has no eligible tracked flow. |
| `R3G_OUTLET_AMBIGUOUS` | There are observations of both WANs, whether on one flow or across multiple flows. |
| `R3G_OUTLET_UNPROVEN` | At least one eligible flow lacks usable postrouting evidence. This includes policy-only marks and outbound flows without source NAT. |
| `R3G_OUTLET_UNAVAILABLE` | The lookup failed or was incomplete. |

Only either WAN result authorizes proceeding, with the selected WAN's live device and address independently checked. Reject all other dual-WAN results without selecting a default based on health, preference or weights. The lookup is synchronous, uses a fresh read-only filtered kernel conntrack dump, and limits userspace processing to a 100 ms monotonic deadline, 4,096 records and 4 MiB. Kernel time spent initiating a dump can exceed the userspace deadline; consider rate limits for repeated client requests. A completed kernel dump is a point-in-time observation and can race with flow or route changes.

The selector does not pin later flows. To maintain outlet consistency after creating a mapping, the dataplane needs a scoped routing pin for matching new original-direction LAN flows, with agreed handling for routing exceptions, overlapping mappings, line loss, lease restoration and rule teardown. Keep inbound DNAT and its reply routing scoped to the selected outlet separately. Verify route changes, simultaneous traffic, software/hardware flow offload, and WAN health transitions on Xiaomi R3G v1.

`python -B -m unittest discover -s tests -p test_upnp_outlet_selector.py -v` runs the source contract and a synthetic Linux fixture when the real development libraries are installed. The fixture constructs netlink records in memory and opens no network sockets.
