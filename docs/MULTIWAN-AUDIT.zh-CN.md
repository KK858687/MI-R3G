# VenCI 多 WAN 全功能覆盖审查（小米 R3G v1）

审查日期：2026-12-30。范围：`package/`、`patches/`、`scripts/`、`tests/` 及相应固定依赖。硬件限定为 MT7621、128 MiB NAND、256 MiB RAM 的 R3G v1。第 2、3 节记录全菜单静态检查范围，行号以开发时快照为准。第 4 节汇总三轮发现与整改；通过的验证及未验证事项分列于 [VALIDATION.md](VALIDATION.md)。

**结论：37 个菜单入口、33 个页面 ID、46 个 CGI action 均有归类。** 已看到独立的双 IPv4 上联配置、状态、策略、端口分配和四包恢复路径。故障切换主要作用于经 `lan` 转发的新 IPv4 连接。DNS、路由器本机进程、指定入口的入站服务、IPv6 和既有连接各有边界。优先验证原 WAN 掉线时的 DNS、端口映射管理和 WAN2 释放，以及换口、回滚时的二层隔离。

## 1. 判读规则

- **适配**：依赖端口角色、地址族、选线、入口、出口、路由表或服务生命周期，须显式处理。表中写明已看到的处理和剩余检查；分类不代表通过验收。
- **随动**：沿用逻辑 LAN、通用地址对象或普通转发策略，通常无需新增线路选项。仍须复测切换后的实际结果。
- **原 WAN**：固定原物理 WAN（含依附于它的 `wan6`）。即使用户把优先线路设为 `wan2`，此类功能也不随之移动。
- **无关**：功能自身不使用外线选择。与共享配置、时钟或管理连接有关的影响另列。

路径简写：`C` = `package/r3g-ui/src/config.c`，`S` = 同目录 `status.c`；其余 `.inc` 同目录。`JS` = `package/r3g-ui/files/www/assets/app.js`；下文 `etc/`、`usr/` 等相对 `package/r3g-ui/files/`。`F` = `patches/firewall4/900-r3g-nat.patch`，`T` = `usr/share/firewall4/templates/`。`M` = `package/r3g-mwan3/`。标注上游的路径相对配方固定版本解包目录。

### 线路与选路的实际含义

|对象|源码证据及边界|
|---|---|
|物理口与管理网|`wan2_switch.inc:w2_network/w2_owned/wan2_switch`（约 142–239、311–354）：原 WAN 为交换机端口 1、VLAN 2、`eth0.2`；LAN 1/2 为端口 3/2，任选其一改为 VLAN 3、`eth0.3`，CPU 为 `6t`。剩余口和桥 `br-lan` 仍属 VLAN 1、逻辑 `lan`。独立 `r3g_lan2` 与该方案互斥。必须从另一 LAN 口管理；确认启用成功后才接第二条外线，停用前先拔掉。|
|上联与防火墙|`w2_firewall/w2_dhcp`、`mw_network_set`：`wan2` 在 `wan` 分区，`dhcp.wan2.ignore=1`；`wan` 接口仍是原线。WAN2 两族 `peerdns=0`，手填 DNS 只存 `r3g_dns`。PPPoE 运行设备为 `pppoe-wan2`，原始 VLAN 的载波或计数不能替代它。|
|主备与均衡|`mw_policy`：主备按 `primary` 分配成员 metric 1/2，只有首选线的掉线切换开关决定是否纳入备用成员。两开关分别保存，旧配置缺省为开。均衡时成员 metric 同为 1、权重各 1–100；无可用成员时 `unreachable`。主表首选线 metric 10、另一路 20，停用时还原原值或移除原本不存在的字段。`r3g_primary` 仅含原 WAN。|
|规则顺序|`r3g_lan` 按 `src_iface=lan` 先用 `r3g_both`；其后 SmartDNS 标记 `0x10000000`、TCP/UDP 目的端口 53、853 使用 `r3g_both`，UDP 500、4500 和 ESP 使用 `r3g_primary`。未命中的本机连接还依赖源地址规则和普通路由；没有覆盖所有 443、123 或 VPN 客户端的统一双线规则。|
|连接与标记|固定上游 `files/lib/mwan3/mwan3.sh`（约 595–699、1528–1533）在 prerouting/output 处理连接标记、直连目标和用户规则；解析不到 `src_iface` 时会跳过相关规则。mwan3 使用 `0x3F00`；`T/r3g-nat.uc` 的策略 DNAT 区分 `0x80000000` / `0xa0000000`，F 的 WAN2 端口映射用 `0x40000000`。验证各自只修改所属位、回包同线、旧连接在切换后行为明确。单连接不叠加带宽。|
|健康与状态|`MW_TRACK`：仅 IPv4，初始 offline，新配置 ping `223.5.5.5`、`119.29.29.29`，旧配置保留 `1.1.1.1`、`208.67.222.222`。可靠数 1，间隔 10 秒、超时 2 秒、down 3、up 2。`mw_health/get_multiwan` 核对 active 文件、procd 实例、PID、STARTED、30 秒内的 TIME 及两份状态；不一致返回 unknown。接口 up、探测 online、业务可用须分别判断。|

## 2. 菜单、页面与 action 对照

来源：`www/index.html` 的 `data-view`、`data-nat-subview`；JS `PAGES`、`natConfigKey`、`activeConfigKey`、`configAction`、`loadConfiguration`、VPN 映射和专用请求；`src/main.c:config_action` 与 `main`（约 118–134、202–306）。`R` 为 GET，`W` 为 POST，`RW` 为两者；表内列主请求及相关读取，权限与全局请求见表后。`nat:…` 表示同一页面的五个菜单，`ipv6-groups` 是页内标签。演示数据和前端可选项不证明设备可用。

|#|菜单 / 页面 ID|CGI action|分类、源码定位与待验行为|
|---:|---|---|---|
|1|运行概览 `overview`|R `status`|适配。S `managed_wan2_protocol/wan2_info`、JS `renderWan2`。无受管 WAN2 时隐藏；ubus 缺失或设备不符应显示未知，勿把地址存在当成健康。|
|2|实时流量 `traffic`|R `status`|适配。JS `state.traffic.wan2`，S `device_traffic/device_arp_read`。分线采样，重拨、计数倒退、切换设备后重新建立基线；终端统计为观测值，不能按线路重复累加。|
|3|路由表 `routes`|R `routes`|适配。C `get_routes`、S `route_table_get` 读取 `/proc/net/route`、`/proc/net/ipv6_route`。没有完整展示 `ip rule`、成员路由表或连接标记；不能据主表 metric 推断策略出口。|
|4|上网设置 `network`|RW `network`、`multiwan`；R `mac.clone`|共用「保存」，仅改端口角色时弹出确认。混合更改先按已保存 LAN 校验并写 `multiwan`，回读匹配才提交 WAN1、LAN 和重拨计划；后段失败时前段可已生效。`clone_mac_get` 按管理来源查邻居。|
|5|多 WAN `multiwan`|RW `multiwan`|适配。JS `saveMultiwan`、`multiwan.inc:mw_request/mw_read/prepare_multiwan`、`multiwan_apply.inc:set_multiwan`。支持 DHCP、静态、PPPoE；首次 PPPoE 需密码，后续省略复用，仅返回 `password_set`。换口先停用；写入结果不明时先核实状态。|
|6|IPv6 设置 `ipv6`|RW `ipv6`|适配。C `wan6_sync/prepare_ipv6`、S `client_ipv6_servers`。`wan6`、`wan2v6` 分别配置，主 LAN 选一路；检查 PD、静态、relay、RA、重拨与剩余 LAN 客户端。没有随 IPv4 探测自动换线。|
|7|端口 VLAN `vlan`|RW `vlan`|适配。C `get_vlan/prepare_vlan`：被占用口保持物理 ID 并标 `wan2:true, enabled:false`，多 WAN 期间锁定 VLAN 写入。核对两个换口方向、非标准布局拒绝及停用恢复。|
|8|静态路由 `static-routes`|RW `routes`；R `vlan`|适配。C `route_vlan_state_get/route_interface_active/prepare_routes`。WAN2 仅 IPv4；双线启用时拒绝启用的静态 IPv4 默认路由，禁用行也可能持有 WAN2 引用。需检查反向操作顺序及具体前缀在成员表的结果。|
|9|无线设置 `wifi`|RW `wifi`|随动。已桥接 `lan` 的无线终端走 LAN 策略；`prepare_multiwan` 只读加载 `wireless`，`wan2_switch` 检查冲突绑定。双频、访客配置及 Wi-Fi 重载不得把 WAN2 接入 LAN。|
|10|DHCP 服务器 `dhcp`|RW `dhcp`；R `vlan`|适配。C `get_dhcp/dhcp_servers_topology/prepare_dhcp`、JS `loadConfiguration`。仅逻辑 LAN 可服务；受管 `dhcp.wan2` 忽略段应保留且不可选。改服务器地址也会写 `network`。|
|11|DHCP 静态分配 `dhcp-static`|RW `dhcp`|随动。C `check_lan_pool/prepare_dhcp`。地址、掩码、网关及每主机 DNS 仍按管理网校验；切线后保留预留项和其他池。独立 DNS 地址可能只在某条线路可达。|
|12|DHCP 黑名单 `dhcp-blacklist`|RW `dhcp`；R `status` 辅助名称|随动。C `blacklist_inherit_time_groups`、`firewall_zones_for_binding`、`patches/firewall4/901-r3g-dhcp.patch`。仅针对 LAN 客户端，复测 DHCPv4/v6 与时间窗口，勿影响 WAN2 客户端续租。|
|13|DHCP 客户端 `dhcp-clients`|R `status`、`dhcp`、`vlan`、`arp`；快捷写 `dhcp`、`arp`|适配。S `client_ipv6_servers` 已按改口位置取剩余 LAN；JS `readArpSnapshot/arpHostIPValid`。切换后复查在线、静态分配、黑名单及 ARP 快捷操作，接口不明时禁止猜测。|
|14|NAT 规则 `nat:rules`|RW `nat.policies`；分组 `ip.groups`、`time.groups`|适配。C `nat_policy_interfaces`，`T/r3g-nat.uc:active_policy/inactive_reason`。按运行 iif/oif 选择，缺失则暂停；SNAT/过滤匹配已选出口，不能指定路由。校验 DNAT 正反向、分组、时段及与端口映射的优先级。|
|15|端口映射 `nat:ports`|RW `nat`|适配。C `nat_read_rule_spec/prepare_nat`、F `parse_redirect/wan-inlets.uc`。每条指定入口，旧规则默认原 WAN，旧客户端省略入口不得移动已存 WAN2 规则。测双线相同端口、不同目标、回环、续租和入口失效。|
|16|DMZ 主机 `nat:dmz`|RW `nat`|适配。`dmz`、`dmz_wan2` 各设主机，F 在通用 zone DNAT 前单独处理 WAN2。验证共享分区不会串线，释放 WAN2 前清空该线主机地址。|
|17|UPnP 设置 `nat:upnp-settings`|RW `upnp`；R `ip.groups`；引用 `time.groups`|原 WAN。`upnp.inc` 的 `default_line`、`external_iface=wan`、`internal_iface=lan`；重载后检查申请范围、排除端口及分组策略仍限原线。|
|18|UPnP 状态 `nat:upnp`|R `upnp.status`；W `upnp.delete`、`upnp.cleanup`|原 WAN。JS 内部键 `upnp-status`；`upnp.inc` 查询 `network.interface.wan`。检查原线断开时租约、删除与清理权限，以及重拨后旧 ifindex 的处理。|
|19|IP 分组 `ip-groups`；标签 `ipv6-groups`|RW `ip.groups`、`ipv6.groups`|随动。IPv4 组供 NAT、UPnP 和连接限制引用，IPv6 组独立。组本身不选线；检查变更后的消费者重载和被引用分组删除保护。|
|20|MAC 分组 `mac-groups`|RW `mac.groups`|随动。检查 `connection_limits.inc` 的组引用和共享计数；MAC 分组本身不创建选路，区分无线接入名单、DHCP 黑名单和外网限制。|
|21|时间分组 `time-groups`|RW `time.groups`|随动。`time_groups.inc`、`T/r3g-schedule.uc`、`schedule_tick.inc`。NAT、DHCP、UPnP、连接限制、MAC 访问的时段应独立于线路，换线与时钟跳变后复核。|
|22|防火墙与加速 `firewall`|RW `firewall`|适配。C `prepare_firewall` 存储软硬件加速开关；F `flowtable_devices` 对受管第二上联抑制 flowtable。需区分保存偏好与实际生效，停用后按其他限制恢复。|
|23|ARP 绑定 `arp`|RW `arp`；R `vlan`|适配。C `arp_vlan_port` 及管理口选择、JS `arpVlanInterfaces/arpHostIPValid` 已考虑 LAN 1 转 WAN2。两种换口方向均须保留 `lan`，禁止绑定上联；检查物理口标签。|
|24|连接数限制 `connection-limits`|RW `connection.limits`；R `time.groups`、`ip.groups`、`ipv6.groups`、`mac.groups`|适配。`T/r3g-connection-limit.uc` 按实际可核实的两线双栈出口渲染。三类共 8 条，`all` 时每条同协议按源跨线共计，MAC 还跨族共计；重载重建集合。|
|25|MAC 访问限制 `mac-access`|RW `mac.access`；R `time.groups`|适配。`T/r3g-mac-access.uc:trusted_devices` 按地址族及 zone 取唯一出口。验证切线后约束仍在，缺少或别名冲突时检查实际生成集合和告警。|
|26|FRP `vpn-frp`|RW `vpn.frp`|适配。服务端可选入口，检查控制与远端 TCP 端口同时限于所选线；客户端连接由本机选路，断线重连另验。|
|27|PPTP `vpn-pptp`|RW `vpn.pptp`|适配。服务端选线覆盖 TCP 1723 和 GRE；控制连接成功不足以证明 GRE 同线。客户端外层由本机选路。|
|28|L2TP `vpn-l2tp`|RW `vpn.l2tp`|适配。服务端选线覆盖 UDP 1701；检查回包、断线与 PPP 接口隔离。此页面为不带 IPsec 的 L2TP。|
|29|IKEv2/IPsec `vpn-ikev2`|RW `vpn.ikev2`|原 WAN。`T/r3g-vpn.uc:site` 按原 WAN 和 XFRM reqid 验证站点流量；单测 WAN2 优先、均衡时 LAN 到远端子网的双向选择器。|
|30|WireGuard `vpn-wireguard`|RW `vpn.wireguard`|适配。服务端选 UDP 入口；客户端 `usr/libexec/r3g-vpn/wireguard` 解析 endpoint 并设 keepalive。检查首次握手、反向发起、重新握手及地址改变；入口选择不保证主动发包同线。|
|31|IPsec VPN `vpn-ipsec`|RW `vpn.ipsec`|原 WAN。`T/r3g-vpn.uc:router_client`、`etc/init.d/r3g-vpn`。IKE/ESP、远程接入及 XFRM 约束固定原线，与站点 IKEv2 互斥。检查原线断开时受保护流量停止。|
|32|DNS 加速 `dns`|RW `dns`；W `dns.refresh`|适配。C `dns_routing_snapshot/prepare_dns`，`r3g-dns-intercept`、`r3g-dns-filter`。分别验收普通 DNS、SmartDNS、DoH/代理、域名覆盖、过滤订阅和 LAN 劫持；只读路由快照不保证解析可用。|
|33|动态 DNS `ddns`|RW `ddns`|适配。C `ddns_interface_valid/ddns_provider_available`：A 选 `wan` 或受管 `wan2`，AAAA 选 `wan6`，来源和绑定匹配；同服务商、域名、地址族不能重复。指定线离线时不得改发另一线地址。|
|34|网络唤醒 `wol`|RW `wol`|随动。`wol.c:wol_network_load/wol_arp_scan/wol_wake` 从逻辑 `lan` 取设备，绑定接口发广播。两种换口后只向剩余 LAN 发送，复测静态主机在线提示。|
|35|系统设置 `system`|RW `system`、`ntp`；W `ntp.sync`、`password`|主机名及密码无关；NTP 需适配。C `get_ntp/prepare_ntp`、`sysntpd` 和手工 `ntpd`：核对本机 UDP 123 路径、域名解析、时区变化对重拨和时间分组的影响。|
|36|系统日志 `logs`|R `logs`|无关。S `logs_get`。排查时按 `wan`、`wan2`、`pppoe-wan2`、mwan3、fw4 关联事件；检查日志不含密码、令牌和更新 URL。|
|37|重启设备 `reboot`|W `reboot`|适配。`main.c:queue_reboot/watchdog_loop` 和 `etc/init.d/r3g-ui`。事务未结束应拒绝重启；冷启动须先完成恢复，再启网络、策略和管理服务。|

**全局 action**：R `session`、W `setup`、`login`、`logout` 的认证语义与选线无关，监听与连接中断需验收。R `apply.status`、W `apply.confirm`、`apply.revert` 属于配置恢复流程。`multiwan` 自己直接保存并使用持久快照，前端确认框在提交前；成功后不等待上述二次确认。`--version`、`--recover`、`--watchdog`、`--upnp-tick`、`--schedule-tick` 是 CLI 模式，不计入 CGI 数量。

## 3. 后端服务、热插拔和恢复

|触发 / 组件|静态证据|待验结果|
|---|---|---|
|安装、升级与首次启动|`M/Makefile` 固定 mwan3 3.6.12、提交 `cdd4fc56…`，独立包 `r3g-mwan3` 与普通 mwan3 冲突；`M/files/etc/config/mwan3` 默认关闭。`package/r3g-ui/Makefile`、`scripts/verify-config.py`、`scripts/verify-artifacts.py` 约束依赖和来源。|分别核对配置、包清单、rootfs 文件与运行服务；保留配置升级时核对四个 UCI 包、`lib/upgrade/keep.d/r3g-ui` 所列 JSON 和旧快照兼容。默认单线不应启动跟踪或残留策略表。|
|HTTPS 管理、保存与超时|`95-r3g-ui` 绑定 LAN IPv4:443；`97-r3g-ui-cgi-timeout-v1` 按条件迁移到 120 秒。多 WAN POST 认证后 alarm 116 秒，浏览器 119 秒。`config_set` 用全局锁并检查待恢复与重启。|认证及等待时间可能使外层先超时。检查并发写、客户端断开和超时后的可读状态；不得自动重发写操作。|
|切换事务与回滚|`set_multiwan` 在备份前核实 DNS 转发和标记，版本 4 备份 `network/firewall/dhcp/mwan3`。提交后 network reload → `swconfig` 回读 → LAN DNS 接管准备（限 5 秒）→ fw4 reload → dnsmasq reload → mwan3 restart → 进程核对；写 confirmed 后清理，提交或重载失败尝试恢复并重载。|`mw_readback` 查 VLAN 1–3 与三个外部口 PVID，停用时要求 VLAN 3 无成员。仍需验证桥转发表、实际隔离、重启及失败恢复。`applied` 不代表线路已通过健康检查。|
|启动与运行时恢复|`etc/init.d/r3g-ui` START=18，`apply_boot_restore` 在 network 前执行，失败阻塞；运行时 `apply_watchdog/watchdog_restore` 处理待恢复记录和重载。|分别中断于首次提交、重载、confirmed 标记及清理，核对冷启动与运行时恢复路径；恢复不完整时保持第二条外线拔除，确认写操作被阻止。|
|停用及引用|`wan2_switch.inc:w2_references/wan2_switch` 检查 route、redirect、无线及设备；`multiwan_apply.inc:mw_can_detach` 检查 DDNS 三种绑定、`vpn_uses_wan2`、NAT 策略进出接口、UPnP 外部接口；C `clear_detached_redial` 清除不再适用的计划。|逐项加入已启用和已停用的引用，确认拒绝时四包不变；移除引用后还原原 LAN 端口集合和 metric。缺包、外部配置、损坏 JSON 分别测；不得静默改成原 WAN。|
|mwan3 init、procd 与 CLI|`M/patches/100-venci-lifecycle.patch`、`110-venci-cli.patch`、`120-propagate-apply-errors.patch`：启用条件、active 标记、停用清理、启动和路由错误传播；上游独立 `table inet mwan3`、`mwan3track`、`mwan3rtmon`、`mwan3ct`。|启用后检查 procd 实例、两套成员表、源规则、fwmark 与探测；重启、关闭、重复热插拔要无重复项，关闭后只清理自有状态。专测 stop 失败后能否继续恢复。|
|netifd 与 mwan3 热插拔|补丁 130 固定入站回包，140 补 `ifupdate` 地址和路由变化、LAN 晚上线及桥重建，150 处理受管 IPv4 路由。|分别模拟物理掉线、仅探测失败、仅地址/网关改变及 PPPoE 重建。比对源规则、路由表归属、成员标记清理与旧连接，复测普通续租对入站服务的影响。|
|fw4 与网络事件|F 关注 `lan/r3g_lan2/wan/wan6/wan2/wan2v6` 的 up、down 和地址、数据、设备变化；比较 `/var/run/fw4.state`。`wan-inlets.uc` 从 netifd L3、物理设备、zone、地址核实入口。|检查仅路由变化、设备同名但 ifindex 改变、地址未就绪、先 down 后 up、各服务重载乱序。验证 `inet fw4` 重建后 `inet mwan3` 仍有效。|
|fw4 入站、转发与 NAT|F `r3g_wan2_input/r3g_wan2_mapping/r3g_wan2_forward` 在通用已建立连接规则前检查；`dstnat/srcnat` 分离第二条线，再处理普通 zone。`T/r3g-nat.uc` 和 `T/r3g-vpn.uc` 各有守卫。|验证允许的回包、DHCP、ICMP、显式 VPN 和映射；对旧规则、DMZ、UPnP、管理地址逐一验证两线作用域。检查共享区确有 LAN→WAN 转发和合适的 masquerade；`w2_firewall` 仅检查区与部分选项。|
|常规网络、路由、IPv6、无线、ARP 保存|C `reload_pending` 的普通路径按类别调用 network、wifi、dnsmasq、odhcpd、firewall、uhttpd；`arp` 仅 network reload。与 `reload_multiwan` 的服务序列不同。|每条独立保存路径之后复测健康、分流和 DNS；确认 netifd 事件足以刷新策略，特别是同接口改地址和静态路由。|
|PPPoE 定时任务|`etc/uci-defaults/98-r3g-pppoe-redial`、`usr/sbin/r3g-pppoe-redial:50–120`：两线计划同存 `network.wan`，错开分钟，分线记日期、加锁、检查 netifd 后仅对到期接口 down/up。|两计划同时开启时检查对端 `up`，这不足以判定互联网连通；单计划也测对端已坏。复测时钟回拨、重启、漏分钟不补拨、PPP 重建后 DNS/DDNS、映射与 `wan6`。|
|DNS、过滤订阅、定时刷新|`etc/uci-defaults/96-r3g-dns` 安排 04:00；`usr/sbin/r3g-dns-filter:internet_route` 比较路由与默认下一跳；`r3g-dns-intercept` 从 LAN 生成片段，由 `etc/nftables.d/40-r3g-dns-intercept.nft` 引入。|分别测试 dnsmasq 继承、手动上游、SmartDNS、代理和 HTTPS 下载；订阅与解析的出口可能不同。验证运行片段只覆盖 LAN，切换前后无旧地址或意外上游。|
|DDNS 服务与地址变化|C `prepare_ddns`、`reload_pending`，`usr/sbin/r3g-ddns-update` 被 ddns-scripts 调用，复核 generation、设备及待发布地址，以 curl `ifhost!设备!地址` 绑定。原线旧配置与新配置走法不同。|核对安装、ddns-scripts 版本和接口事件触发，分别检查 Cloudflare、DNSPod、自定义可用能力；核对地址变更、原进程退出、旧请求不再提交。受 NAT 的接口地址不保证公网可达。|
|UPnP 与时间窗口|`upnp.inc`、`usr/sbin/r3g-upnp-timer` 每轮调用 `--upnp-tick`，存在 schedule 状态时调用 `--schedule-tick`，间隔 10 秒。固定 miniupnpd 2.3.11 的 `upnpredirect.c` 传 `ext_if_name`，`netfilter_nft/nftnlrdr_misc.c:1190–1196,1354–1360` 依赖 `USE_IFNAME_IN_RULES` 和非空接口名。|检查目标编译宏、`50-miniupnpd` 事件及重拨后 ifindex；核对 fw4 reload、时间切换、租约清理与连接计数重建的相互影响。|
|VPN 服务|`vpn.inc:vpn_selectable_inlet/vpn_uses_wan2`，`etc/uci-defaults/99-r3g-vpn`、`etc/init.d/r3g-vpn`、`usr/libexec/r3g-vpn/{frp,pptp,l2tp,ppp-common,wireguard,ikev2,ipsec}`。procd 每协议一个角色；入站由 fw4 控制。|对六协议分别查服务端和客户端。`allow_wan`、角色、入口、地址、活动进程和回包路由分开检查。`reload_multiwan` 未主动重启所有 VPN 客户端，不应承诺自动重连。|
|本机其他服务|C `get_ntp/prepare_ntp`、`ntp.sync` 走 BusyBox `ntpd`；系统时区会影响 cron 和时段匹配。`r3g-cert-info`、本地登录、日志读取、静态资源不选择外线。|主线仅探测失败而默认路由仍在时，分别核对对时、名称解析、证书时间检查和登录；无关服务无需新增第二线选项。|

## 4. 三轮复查与功能取舍

1. **配置、端口与管理可达性。** 修正把物理 LAN1 当作逻辑管理 LAN 的读取和界面逻辑；ARP/MAC 克隆同时验证设备和网段。VLAN 写入使用固定驱动识别的标量格式；已恢复共享布局时，保留无物理端口成员的 VID 4–4094 和精确匹配的禁用 LAN2 遗留项。VID 3 占用、残留 `eth0.3` 设备或 LAN2 引用仍须清理，或恢复拆分前的配置。原线明确离线时允许管理端口映射；状态缺失或网段冲突仍拒绝。启用前检查 IPv4 默认路由、策略规则、已观测地址和重复网关；网络页和 DHCP 页更新地址时也检查 WAN2。动态续租仍可能取得冲突地址，启用前检查无法预防今后分配，请使用隔离且不重叠的上游网络。
2. **转发与服务。** 确认保存前检查拔线；应用回读 VLAN 1–3、PVID 和 procd 实例。虚拟文件故障注入覆盖部分提交、读回或服务失败、中断、恢复失败和重启恢复。SmartDNS 用 `0x10000000` 独立标记，按新连接选择 IPv4 路径；旧受管配置可在保存时迁移或直接停用。对端 DNS 不绑定来源线路，原线断开时推荐手工选两线均可达的 IPv4 上游；旧 SmartDNS 上游需重新保存以写入标记。IPsec 用原 WAN；在设备上验证其 XFRM、NAT 豁免和防止明文回落。多 WAN、MAC 访问限制或 IPsec 启用时会暂停全局流量卸载；需要策略或过滤时保留这些功能，预留性能余量再评估是否追求最大吞吐。
3. **跨功能、页面与构建。** 核对 37 个菜单入口并更正双口相关标签与 Demo 可选接口。端口映射可在不同 WAN 复用外部端口；同一入口的重叠映射目标或 VPN 监听冲突受检查。DDNS 更新器已纳入安装及固件产物门禁；产物检查另验证内核 IPv4 策略路由、`nft_ct` 和 `nft_numgen`。四种 Edge 视口检查只使用 Demo；实际设备流程由下面的验收矩阵覆盖。

### 建议组合

|组合|建议与原因|
|---|---|
|双 IPv4 WAN + IPv6|主 LAN 只使用所选上联及其前缀。防火墙能拒绝错误出口，实际选路仍须验证；静态 ULA 不保证公网转发。释放 WAN2 前切回 WAN1、停用 WAN2 IPv6。独立 IPv6 保存没有四包回滚。|
|双 WAN + UPnP / DMZ|DMZ 可分线设置，优先用显式端口映射。UPnP 仅限 WAN1，构建流程只安装 900，910 选线补丁未启用。停用时可原样保留旧策略；需实测异常退出后控制套接字、文件与内核租约同步、过期清理、线路变化失败恢复和 LAN 迁移后的 ACL。|
|双 WAN + DNS|WAN2 手填地址仅保存。共享自动 DNS 可能依赖 WAN1；优先选两线均可达的共享上游。外部 dnsmasq 配置须先核对归属；旧受管 SmartDNS 需确认标记。代理模式只控制到代理的路径；端口 53 接管不覆盖 853、DoH。启动准备失败或片段丢失后应检查日志、重建片段并核实已加载规则，不能依赖日常热插拔。|
|时段 + 连接限制 / MAC / NAT / DHCP|周窗口预生成约八天。相同渲染标记每 24 小时至多发起一次维护重载，按开机经过时间计。见日志 `schedule refresh failed` 时应及时核对时钟、规则和服务，排除原因后手动重载防火墙并检查新标记；持续失败仍会耗尽窗口。重载会重建限额计数集合，已有 conntrack 保留。`filter - 1` 先于 IPv6 出口检查；实际并发、重连、硬件卸载退出均待测。|
|双 WAN + 入站 VPN / DDNS|FRP、PPTP、L2TP、WireGuard 服务端可指定 WAN2；IPv4 DDNS 条目分别绑定线路。已有会话、外网入站和 DNS 记录不会自动迁移；需要公网可达地址和上游允许入站。|
|本机 VPN 和旧协议|同一协议的服务端、客户端互斥，两个 IPsec 模式互斥。新部署优先用 WireGuard 或适当的 IKEv2/IPsec；PPTP 仅用于遗留兼容，L2TP 单独运行不提供加密。FRP 建议配置可信 CA。PPTP/L2TP 服务端启动时检查端点是否撞路由，客户端协商地址及启动后的新增路由仍需避免重叠。|
|自定义 IPv4 默认/策略路由 + 双 WAN|两者不能由本页同时维护。保留多 WAN 时，先停用冲突的默认路由和策略规则；需要自维护多路由表时，停用本页托管配置。|
|多个功能争用端口|优先分开线路或端口。同一个外网五元组无法同时转发至不同目的；管理员应核对自定义 DNAT、端口映射、UPnP 与本机服务。手工配置或旧版保存的规则可能需要重新核对。|

## 5. 验收记录建议

|层级|最小覆盖与判据|
|---|---|
|静态清单|从 `index.html` 提取全部 `data-view` 和 NAT 子项，与 JS `PAGES`、配置别名、VPN 映射、`main.c` 的动作及方法逐一对照。将 F 与 901 补丁按构建顺序应用到固定源，联合渲染全部模板，检查实际生成的规则、入口和标记。|
|主机测试|优先复核 `tests/test_wan2_switch.mjs`、`test_multiwan_profiles.mjs`、`test_wan2_redial.mjs`、`test_status_wan2.mjs`、`test_static_routes_wan2.mjs`、`test_r3g_mwan3_package.py`、`test_frontend_behavior.mjs`、`test_ddns_contract.mjs`、`test_vpn_profiles.mjs`。补齐菜单联动、反向配置顺序、缺包、禁用引用、脱敏及超时场景。|
|隔离集成|仅用项目固定 Linux 沙箱测试 CGI、恢复和 watchdog；不得操作开发宿主机真实 `/etc`。真实 UCI、netifd、procd、nft 和 hotplug 行为须另有对应环境证据。比较切换前后四包、`ip -4 rule`、`ip -4 route show table all`、`inet fw4`、`inet mwan3`、接口计数与健康状态。|
|目标链接与固件|用真实 libuci/json-c 完成目标链接；另做固定 LEDE/feeds 全量构建、包依赖、补丁应用、镜像大小、清单、启动脚本、服务和文件权限检查。链接、构建、可启动和可刷写分别记录。|
|R3G v1 实机|两种改口方向 × WAN2 三协议 × 两个主备方向及均衡；覆盖原 WAN 三协议、旧单线升级、冷启动和恢复。逐次测双在线、任一线掉线、两线掉线、仅探测失败、地址续租、重拨、切回、停用。按新连接统计权重；既有 TCP/UDP、入站回包、回环、IPv6、DNS、VPN、时间窗口与管理可达分别留证。|

每条结果记录源码版本、硬件、拓扑、协议、预期、实际、证据与未覆盖项。历史设计文档中的规划、演示页、单项测试及本表均不能替代目标固件和设备验收。
