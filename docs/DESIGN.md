# R3G Lite 设计与接口约定

<!-- SPDX-License-Identifier: GPL-2.0-only -->

> **状态：开发原型，更新于 2026-12-31。** 本文描述当前源码合同，保留并明确标注必要的旧版兼容约定。维护、账号及名称字段另见[维护与账号说明](MAINTENANCE-ACCOUNTS.zh-CN.md)，WAN2 DNS 现状见 [WAN2-DNS.zh-CN.md](WAN2-DNS.zh-CN.md)，既有多 WAN 联动和取舍见[全功能审查](MULTIWAN-AUDIT.zh-CN.md)。本轮不扩展双 WAN 策略；各层证据与未验证范围见 [VALIDATION.md](VALIDATION.md)，本文不作固件、硬件、刷写或安全验收结论。

> **2027-01-01 构建试验覆盖约定：WireGuard 暂时禁用。** 本候选不打包 `wireguard-tools`／`kmod-wireguard`，WireGuard API 与启动入口必须明确拒绝，页面只显示不可用。下文 WireGuard 字段／数据面描述仅保留为未启用的历史设计，不能作为本候选可用功能。此禁用不恢复其他 VPN／路由研发、实现审阅或采用，也不改变固定源码与校验门槛；Tests、固件及硬件结果分别见 [PROGRESS.md](PROGRESS.md)。

## 1. 定位、源码和范围

R3G Lite 是面向小米 R3G v1（MT7621、256 MiB RAM、128 MiB NAND）的原创轻量管理界面。原创代码与本文使用 **GPL-2.0-only**，见 [LICENSE](../LICENSE)。它不是 FreshTomato 固件移植，也不是 FreshTomato 官方产品。

固件基线锁定为 `coolsnowwolf/lede` 的 **2026-12-19 release 源码快照**：

- 仓库：<https://github.com/coolsnowwolf/lede>
- 提交：[`02072f4752abbdcea6276c79f284fc016b529fc6`](https://github.com/coolsnowwolf/lede/commit/02072f4752abbdcea6276c79f284fc016b529fc6)
- 目标：`ramips/mt7621`，设备 profile `xiaomi_mi-router-3g`，不是 `xiaomi_mi-router-3g-v2`。

这不是 OpenWrt 主仓的同名发行版，也不是 R3G Lite 的成品发布证明。复现构建还需记录 `.config`、feeds 各提交、补丁、工具链、下载校验和及镜像 manifest；仅固定主仓提交还不够。

| 当前开发页面 | 源码范围，不代表设备验收 |
| --- | --- |
| 运行概览、实时流量 | 系统、WAN/受管 WAN2/LAN、内存、连接跟踪计数、DHCP 租约和接口字节计数；浏览器计算速率；实时设备表只接受真实在线证据 |
| 网络设置 | DHCP / PPPoE / static、MTU、PPPoE 定时重拨、LAN IPv4、MAC、端口 VLAN、双 IPv4 WAN 策略、独立 IPv6、路由表与静态路由 |
| 无线网络 | 枚举已有 radio 与绑定 LAN 的 AP；修改受支持的 SSID、安全、密钥、信道和启停设置 |
| DHCP 与 DNS | LAN 地址池、静态分配、黑名单、客户端、DNS 加速、域名覆盖及动态 DNS |
| 防火墙与加速 | 流量卸载开关、TCP/UDP 连接数量限制、MAC 访问限制；设备按功能组合决定是否启用卸载 |
| NAT 与分组 | 端口映射、DMZ、自定义 NAT、UPnP 设置和状态、IP/MAC/时间分组 |
| 虚拟专网 | FRP、PPTP、L2TP、IKEv2/IPsec、WireGuard、IPsec VPN；每协议有服务端和客户端页面，滑块与字段统一保存 |
| 独立账号库 | 实际读取/保存及单条密码回显；中文显示名称与登录账号独立；`integrated:false`，未接入 VPN 认证，时间仅为元数据 |
| 系统设置、维护、日志、重启 | 主机名、说明、时区、root 密码、BusyBox NTP、有限日志；真实维护 API 的白名单配置备份/恢复、固件上传校验/升级和延迟重启 |

独立 IPv6 页面支持 `wan6` 和受管第二上联的 `wan2v6`，可配置 DHCPv6、静态地址、中继及主 LAN；逐客户端静态前缀分配仍延期。无线配置不创建访客网、STA、mesh 或任意 VLAN。

维护页已接到真实后端，不再属于“没有 Web 升级或配置恢复”的阶段；但只接受规定格式的固定白名单备份和通过原生校验的 R3G v1 固件。**不提供任意备份导入、原始 NAND/校准分区恢复、任意路径读写、应用商店或命令/脚本执行。** 备份含敏感配置，不包含管理员 shadow 密码、证书和原始分区，不是整机灾难恢复备份；恢复管理 LAN IPv4 改变仍被拒绝。维护链路尚无 R3G v1 实机验收结果。日志下载仅包含已读取的日志。`miniupnpd-nftables` 已选入构建配置，默认关闭；UPnP、VPN、DNS 加速、NAT、DDNS 均按各自的设备能力启用。

早期七项主线为 MAC、每口 VLAN、独立 IPv6、路由表、静态路由、多 DHCP 与 IPv4/IPv6 DHCP 黑名单。既有静态和替身回归仍按具体快照记录；目标服务、固件和真机需分别验收。

### 1.1 原生 nftables 多 WAN

本节仅记录现有基础功能，本轮不增加或研究新的双 WAN 策略。

- **端口角色。** 默认关闭、无预选口。要求 LAN1 和 LAN2 共用 VLAN 1，原 WAN 使用 VLAN 2，VLAN 3 空闲。指定一个 LAN 口作 WAN2 后，该口改用 VLAN 3（`eth0.3`），加入 `wan` 分区；另一口和原 LAN 的 Wi-Fi 留在 `br-lan`（逻辑 `lan`）。独立 `r3g_lan2` 与多 WAN 互斥。请从剩余管理口操作，确认改口成功后才接第二条外线。启用期间端口 VLAN 页只读。
- **保存与换口。** `multiwan` POST 启用时提交端口、协议、策略和必要协议字段。首次配置 PPPoE 需密码，编辑同一 PPPoE 配置可省略密码以保留。更换物理口须先停用：拔掉第二条外线并确认链路断开，将主 LAN 的 IPv6 出口切回 WAN1，停用 WAN2 IPv6，清空 WAN2 DMZ 地址，移除路由、映射、NAT 策略、DDNS、VPN 等 WAN2 引用，再提交 `{"enabled":false}`。停用条目也可能保留引用。恢复共享 LAN 后才能另选端口。
- **网络前提。** 两个上游须相互隔离、IPv4 网关不同，且两个上联和主 LAN 的 IPv4 网段互不重叠。保存时检查静态配置和已观测的地址；动态续租仍可能引入冲突。原 WAN 需允许默认路由。启用的静态 IPv4 默认路由、其他 IPv4 策略规则及自定义路由表等与托管方案冲突。
- **主备与均衡。** `r3g-mwan3` 固定 `dl12345/mwan3 3.6.12-1`。`primary` 指定主表首选线（metric 10，另一路 20）。主备成员 metric 为 1/2；两线的自动切换偏好分别保存，只有首选线的 `failover_wan` 或 `failover_wan2` 决定是否加入备用成员。均衡时成员 metric 均为 1，按在线成员权重（各 1–100，初始 1:1）分配新 IPv4 连接。策略无可用成员时返回 `unreachable`。单个连接不叠加带宽，旧连接可能中断。
- **适用流量。** 先匹配从 `lan` 转发的 IPv4 流量，再匹配 SmartDNS 标记、TCP/UDP 目的端口 53、853，均使用 `r3g_both`。后续 UDP 500、4500 和 ESP 规则使用仅含原 WAN 的 `r3g_primary`。其余本机流量还受源地址规则和普通路由影响。IPv4 探测不切换 IPv6、UPnP 或指定入口的服务。多 WAN 时 fw4 暂停软硬件流量卸载，保留开关偏好。
- **健康与提交。** `multiwan` GET 分线返回 IPv4 探测状态；跟踪进程不符、探测时间超过 30 秒或两份状态不一致时显示未知。报告在线还需路由监视进程和路由状态佐证。接口 `up`、探测在线和业务可用需分别核实。「上网设置」一次保存可顺序调用 `multiwan`、`network`；先按已保存的 LAN 校验第一步，回读不符时停止。第二步失败时第一步可能已生效。仅 `multiwan` 有第 6 节所述四包快照，超时不重发 POST。

### 1.2 连接数限制与分组

- `connection.limits` 的 IPv4、IPv6、MAC **每族各最多 20 条、总计 60 条，含停用项**。新建或改变来源时，在一个直接地址项与同类非空分组间二选一，不能叠加。IP 直接项接受单地址、CIDR 或有序起止范围；MAC 只接受单个非零单播地址。旧多地址或直接地址加分组仅在唯一名称、来源类型、分组和规范化后的有序地址列表均不变时兼容，不能改名复制成新组合；可明确改为新的单来源或单分组。停用或不限额仍保留分组引用。
- 规则使用表格原行编辑；来源分组及时间分组选择中的“新建”打开对应分组弹窗，不另开规则编辑页。新时间设置选择已有时间分组或空名称的“全天”；旧周计划/日期时段可读且仅原样保留，修改时须明确改选分组或全天。MAC 访问同样在单个 MAC 与非空 MAC 分组间二选一，并保留停用规则的引用。
- `tcp_limit`、`udp_limit` 各为 0–4096，0 表示该协议不限。每条规则按源、按协议独立计数；`outlet` 可选 `wan`、`wan2` 或 `all`（默认，跨线共计），MAC 还跨地址族共计。仅检查能核实的 LAN→外线转发路径上原方向的 `ct state new`；同一分组内的不同源各自计数。下级路由器后的设备可能共用可见的下一跳 MAC。
- 保存前检查 IPv4、IPv6、MAC 的 nft `ct count` 支持并用 `fw4 check` 预检候选。每条生效规则的每个受限协议各有动态集合，容量为 1024 个 IP 或 32 个 MAC；超限或新增键失败时丢包，未超限继续检查后续规则。重载重建集合，不清空既有 conntrack。实际计数、集合回收、重载和设备变化仍须目标验证。

## 2. 风格参考与原创边界

参考 FreshTomato 的左侧分类导航、紧凑两列字段和分节状态表；实现自己的响应式 HTML/CSS/JS，不复刻整套页面或品牌。所有管理页面共用左对齐纵排的面包屑、标题、说明，右上角不显示上次读取时间或全页刷新按钮。运行概览与实时流量在页面可见、已登录且可轮询时，每次读取完成后隔 3 秒再读取状态；日志保留自己的自动刷新控制。系统信息与网络信息分组展示，load average 明确标为 1 / 5 / 15 分钟，不能当成 CPU 百分比；DHCP 租约数也不能当成全部在线设备数。

记录列表第一列为连续“序号”，仅作呈现，不替代稳定 ID。配置记录的独立显示名称位于第二列并支持中文；只读接口/路由等观测表不增加可编辑名称，键值详情表保持原结构。`col-sequence`、`col-name`、`col-address` 等语义列类让百分比列宽不依赖插列前的位置；按表和地址族分配宽度，长地址使用表级最小宽度与局部横向滚动，不承诺任意小视口均无需滚动。显示名称通常为 0–64 UTF-8 字节，拒绝 NUL、C0/C1 控制字符和非法 UTF-8；既有规则/分组的独立名称上限仍按各自合同执行，不统一放宽。

路由表以 IPv4 / IPv6 标签切换只读表格，静态路由另页编辑；`interface` 根据当前拓扑和地址族提供原 WAN、主 LAN、独立 LAN 2 或受管 WAN2（仅 IPv4）。端口 VLAN 标签标识物理口；即使 LAN 1 改作 WAN2，剩余管理口仍对应逻辑 `lan`。DHCP 服务实例用横向标签切换；静态分配与 **`DHCP黑名单`**（IPv4 DHCP / IPv6 DHCPv6）各有独立子页面。黑名单按 MAC 启停，停用保留配置条目，仅禁用对应防火墙规则。

静态路由、静态分配、两族 DHCP 黑名单、ARP 绑定和端口映射在“操作”列控制启停。客户端类别、流量在线状态和 DDNS 更新结果只读。静态分配表显示 `序号、名称、主机名、MAC 地址、IPv4 地址、子网掩码、首选 DNS、备选 DNS、操作`：中文显示名称为 `leases[].display_name`，ASCII hostname 仍为原 `leases[].name`，两者不能互相替代。掩码留空沿用主 LAN 掩码；显式掩码须连续、为 /1–/30、前缀不短于主 LAN，且租约与路由器地址同网段。独立主机标签下发 DHCP option 1，仅影响匹配客户端。

上述表格的已保存行启停立即提交，删除须先**确认删除**。即时操作以最近读取的配置为基线，只改目标行，不携带无关草稿。普通表单编辑和新建草稿行随“保存”提交；删除未提交行只改本地草稿。写入超时应重读核验，不自动重发。

VPN 字段上方滑块是例外：只修改当前角色草稿，不即时发送 POST；启停和有效参数统一通过右下“保存”提交并 GET 回读。切换角色或重新读取不提交草稿。DHCP 服务器的开关也保留其表单保存合同，不能把所有开关都理解为即时操作。

**DHCP服务** 初始折叠，包含 DHCP服务器、DHCP静态分配、DHCP黑名单、DHCP客户端。从其他页面进入 DHCP黑名单时重新读取规则。客户端表显示静态/动态类别、设备名称、IP、MAC、剩余租期和可核实的接口，操作列依次为静态分配、IPv4 黑名单和 ARP 绑定。加入或重新启用匹配的静态分配或 IPv4 黑名单条目、加入 ARP 绑定均即时提交；移除须确认后即时提交。重新启用匹配租约保留 ID、名称和 DNS；客户端页只可移除能以 MAC、IPv4 和稳定 ID 唯一定位的启用分配。表头与数据列对齐居中，IPv6 地址预留单行宽度，窄屏在表格容器内横向滚动。

### NTP、实时流量、网络唤醒与 ARP 绑定

- 系统设置中的 NTP 只使用固定 BusyBox `sysntpd` 能力合同。服务器下拉框只有 `ntp.aliyun.com`、`ntp.tencent.com`、`ntp.ntsc.ac.cn` 和“自定义”；只有选择自定义时显示地址输入，服务器列表最多四条。立即对时使用固定 `/usr/sbin/ntpd -n -q -p ...`，只有真实退出码为 0 才返回 `synced:true`；LAN-only NTP server 只有在已核实 LAN 后才可用。未核实能力、接口、服务监听或同步状态时显示不可用/未知。
- 左侧导航保留 **实时流量**；页内横向标签为 **IPV4流量**、**IPV6流量** 和接口流量/曲线。IPv4/IPv6 设备表都使用 9 个实际列：序号、设备名称、对应地址、MAC地址、上行速度、下行速度、TCP/UDP连接数、今日流量、在线时长；设备名称为只读观测，不增加编辑框。IPv4 行需有当前 ARP 邻居或 conntrack 证据；MAC 只从当前邻居读取，DHCP 租约名称不能冒充确认名称。IPv6 行只在精确 `dhcp.ipv6leases` `/128` 本地租约地址与完整当前 conntrack TCP/UDP 元组相交时产生；远端 conntrack peer 不得标记为本地在线设备。后端 status 对象区分 available、empty、unavailable、truncated、parse_failure。conntrack 当前字节计数不是日累计值，方向无法证明时字节数为 null；速率、今日流量、在线时长无可信来源时均显示未知，不补造历史。接口曲线保持第三个横向标签。
- 网络唤醒只显示启用的 LAN DHCP 静态分配主机，不把普通租约加入目标表；界面不展示 IPv4 地址列，IP 仍可保留在 API 中用于身份与安全校验。每行的在线状态为 `true`、`false` 或 JSON `null`：只有当前 ARP/conntrack 观测才可生成布尔值，证据缺失保持未知；`sent:true` 仅表示固定 LAN 广播 magic packet 的一次 `sendto` 成功，不表示目标设备已经开机。逐行“立即唤醒”直接提交该行 MAC。手动目标框初始为空，逐行操作和列表更新都不覆盖手动草稿；发送不自动重试。
- ARP 绑定启用时使用 netifd `/etc/config/network` 的 `config neighbor`。主 LAN 始终用 `lan`，只有启用且 VID 独立的 LAN 2 才用 `r3g_lan2`；共享口不重复列出，两个上联都不可选。后端按对应静态 VLAN 子网校验 IPv4，保留外部 neighbor；唯一模式要求 IP/MAC 一对一，普通模式允许同 MAC 多 IP。该功能不宣称全网 ARP 防欺骗。
- DHCP客户端 ARP 按钮按当前绑定状态显示“加入ARP绑定”或“移除ARP绑定”，匹配需基于可核实的接口/IP/MAC，而不是仅按设备名称。加入使用真实客户端 IPv4/MAC 与已确认的 `lan`/`r3g_lan2` 接口，默认 `mode=normal`；用户明确要求加入直接提交完整 ARP 配置，不弹普通确认；仅遇重复/冲突时弹窗。移除保留破坏性操作确认。其它已存在绑定必须先读取并保留，失败/超时不得自动重试。
- 点击已收起的导航分组会进入该组首个页面；点击已展开的分组只收起菜单。进入页面后展开其所在分组并收起其他分组。视图切换时调用 `window.scrollTo(0, 0)`；同一页面再次点击也回到顶部，浏览器不支持该 API 时仍可导航。该交互不代表配置或服务已应用。

两族 DHCP 黑名单的 `name` 已是可编辑、独立保存的显示元数据，不能再把名称仅当作 `status.clients` 按 MAC 推导的只读字段。旧客户端省略时按地址族和 MAC 保留名称，显式空串清除；防火墙分区副本的名称、启用状态和时间分组须一致，无法核实则拒绝操作。客户端页的黑名单快捷操作只处理 IPv4 DHCP 规则，保留匹配项的既有名称，不连带修改 IPv6 规则，也不封禁全部流量。

### 动态域名（DDNS）

`ddns` 页面列出 Cloudflare、3322、花生壳、DNSPod、阿里云、自定义。固定 packages feed 的 ddns-scripts 2.8.2-58 中 `3322.org` 与 `oray.com` 的定义使用 HTTP，阿里云缺少固定服务依据；这三项不可用，提交返回 409。Cloudflare 和经典 DNSPod 分别依赖 `ddns-scripts-cloudflare`、`ddns-scripts-dnspod`。可选列表不证明目标包已安装。

DDNS API 使用 C99/libuci/json-c 和固定文件及参数：

- `GET /cgi-bin/r3g-api?action=ddns` 使用 `available`、`providers[]` 能力对象、`interfaces[]` 和最多八条 `services[]` 的统一合同；返回凭据存在标志，绝不返回账户、密码、token、完整自定义 URL 或其它 secret。不能把自造的 UCI `r3g_last_*` 字段或服务 reload 退出码作为更新证据；没有已核实遥测时结果为 unknown/unavailable。
- `POST ddns` 只接受最多 8 个服务和白名单 provider 字段；secret/密码/token 仅允许写入，字段省略保留现有 secret，显式 clear 才清除。自定义只能使用受限 HTTPS 更新 URL/既有 ddns-scripts 替换变量，不接受脚本、命令、路径、任意 header 或 shell 元字符。
- 服务商能力依赖固定核心脚本、`/etc/init.d/ddns`、项目更新器、curl 和 CA；Cloudflare 和经典 DNSPod 另查固定 JSON 定义和扩展，支持 A/AAAA，自定义仅支持 A。缺少必需能力时拒绝写入。当前 GET 固定返回 `mac:""`、`last_result:"unknown"`、`last_update:null`，未接入更新结果遥测。
- 只管理 `r3g_managed=1` 的 `config service`，保留外部及默认停用占位配置，拒绝不支持的活动外部服务；另将全局 `use_curl` 设为 1。地址来源固定 `ip_source=network`，保存时 `interface`、`ip_network`、`bind_network` 一致。A 记录选 `wan` 或受管 `wan2`，AAAA 仅选 `wan6`，启用 AAAA 要求 WAN6 未被管理性禁用。服务商、域名、地址族组合不能重复；两线不可同时启用指向同一主机名的 A 记录更新，即使服务商不同。
- 新保存的服务移除 `service_name`，指定 `/usr/sbin/r3g-ddns-update`。该更新器在请求前核对配置代号 `r3g_generation`、接口状态、L3 设备和待发布地址，使用 curl `ifhost!设备!地址` 绑定 HTTPS 请求。指定线断开不改发另一线地址。旧原线配置可能仍走原生更新路径；重拨后需核对服务商记录，接口地址也可能位于上游 NAT 后。
- Cloudflare/经典 DNSPod 的 `domain` 使用 `host@zone`（根记录为 `@zone`），`lookup_host` 为完整 FQDN。DNSPod v3 不在此范围内。启用自定义更新时，受限 HTTPS `update_url` 必须显式含 `[IP]`，替换变量不能用在主机名中。

DDNS 页面通过「+添加DDNS」进入单条表单，保留编辑、启停、删除及保存；列表不包含批量选择、导入和导出。没有条目时不读取或轮询更新状态。表格/表单 UI 本身不证明服务商可用或更新成功。

### SmartDNS 加速与域名解析覆盖

- 独立 `overrides[]` 表达 `{domain,ip,name?}`，与 SmartDNS 域名转发 `rules[]` 完全分开。每条覆盖由 dnsmasq `config domain` 表示，原生 `option name` 仍是域名、`ip` 仍是应答地址，中文显示名称另存 `r3g_name`；最多 32 条。仅由本页的 `r3g_managed=1` 标记项可编辑/删除，外部项保留。域名和 IPv4/IPv6 单播地址均严格校验；重复、父子域名重叠或无法安全判断的外部冲突 fail-closed。
- 转发 `rules[]` 表达 `{domain,mode,target,name?}`，可选 `name` 同样仅作显示，保存到 SmartDNS 主节的 `r3g_rule_names` 有界 JSON map，键为小写 canonical 域名；不拼入域名、上游组、代理标记或 SmartDNS 运行指令。覆盖和转发省略名称时，按大小写等价的同一域名继承，不按行号继承；显式空串清除，新域名不继承旧名称。旧配置 GET 返回空名称且不写入迁移。规则删除时裁剪对应 map 元数据，孤立旧名称不能凭空生成运行规则。
- 名称为 0–64 UTF-8 字节。名称字段的类型、控制字符或 UTF-8 非法，以及已存 map 的损坏 JSON、重复/大小写等价键、错误值类型、超限等，均明确报错并阻止不安全替换；不静默剥离坏名称后继续保存。DNS 显示名称不能替代原生域名。
- DNS 覆盖改变的是 DNS 查询答案，不是 HTTP 反向代理；浏览器的 HTTP 请求不被此功能转发。可与 dnsmasq 原生解析路径共存；保存仍走有界 DHCP 配置写入与 DNS 服务 apply，不能从界面状态推出目标服务已经运行。
- SmartDNS 多上游与 DoH 模式最多配置 4 个不同上游；多上游接受单播 IPv4/IPv6，DoH 接受 HTTPS 端点。原生 UDP 与代理模式最多 2 个上游。兼容读取旧 `primary`/`secondary`；空备用项不发送，重复项前后端均拒绝。
- 原生 UDP 由 dnsmasq 解析。加速模式由 dnsmasq 的 53 端口转交给绑定 `lo` 的 SmartDNS TCP/UDP 6053，保留 DHCP 与本地域名；端口不在界面展示，后端固定为 6053。缓存默认 1500。双栈优选与 AAAA 过滤都选中时，保存两个偏好，实际运行以 AAAA 过滤优先；关闭过滤后恢复所保存的双栈优选。
- **WAN2 IPv4 DNS 配置。** `multiwan.peerdns` 是严格 JSON 布尔值；DHCP/PPPoE 新建默认自动获取，也可关闭自动获取并提供至少一个有效手动地址。静态 IPv4 必须使用手动 DNS，不接受 `peerdns:true`。`dns[]` 最多 4 个不重复、规范格式的公网或 RFC 1918 私有 IPv4 地址；显式保存时按顺序同时写原生 `network.wan2.dns` 与有序所有权元数据 `r3g_dns`。`peerdns=0` 只排除协议下发 DNS，不屏蔽原生手动列表。
- **省略与旧配置。** 已有接口省略 DNS 字段保留原值；自动获取开启时才可显式用 `dns:[]` 清空手动地址。同一协议下、两字段均省略的无关保存兼容旧空手动列表，也不会把 metadata-only `r3g_dns` 自动激活为原生列表；显式提交 DNS 获取方式或地址才写入对应原生列表。新建、切换协议或显式提交 DNS 字段且自动获取关闭时，须有至少一个有效手动地址。原生列表若存在，必须与元数据逐项且顺序一致，否则拒绝接管。切换到静态时，省略获取方式仍保留旧值，不会把已有自动模式静默改成手动。
- **共享解析不等于专线。** 原生 netifd 可将 IPv4 配置 DNS 写入共享 resolver 文件；dnsmasq 是否采用取决于实际解析配置。双线启用受管自定义普通上游时使用 `server` 与 `noresolv=1`；SmartDNS 使用其独立配置的上游，不因填写 WAN2 地址自动采用它。`ipv6.wan2.dns` 仍仅写 `wan2v6.r3g_dns`、保持 `peerdns=0`，未接入解析。当前没有 WAN2 专用解析进程、“全机使用 WAN2 DNS”或专线出口保护保证；地址保存、原生配置接线、共享服务采用及实际出接口须分别核验。完整说明及未部署设计见 [WAN2-DNS.zh-CN.md](WAN2-DNS.zh-CN.md)。
- **选路与接管。** 双线使用 SmartDNS 时，要求 dnsmasq 只转发给 `127.0.0.1#6053`，启用的受管上游设置 `set_mark=268435456`（`0x10000000`）。旧配置可能须先重新保存 DNS 设置或停用加速。`dns.routing` 是可选只读快照，不能证明上游可用；代理模式依赖已有代理配置，标记只影响到代理的路径。普通 HTTPS、订阅下载和 IPv6 不因此统一切线。
- 仅 SmartDNS 模式可开启 `intercept`（局域网强制 DNS）。受管主 LAN / 独立 LAN 2 经路由器的普通 TCP/UDP 53 查询重定向到本机 dnsmasq，再转给 SmartDNS；静态分配或客户端自选 DNS 不豁免。改作 WAN2 的端口、同网段直连、本地、广播、组播、任播目的及 DoH/DoT 不在接管范围。目的端口 853 的 IPv4 选路规则不会把加密 DNS 重定向到本机。关闭后外部 DNS 可绕过 SmartDNS 名单。
- DNS 设置与手填域名分别保存；转发与覆盖新行“加入列表”后随设置保存，可用“取消”放弃新增。订阅增删改、启停及已保存转发规则和覆盖的删除即时提交；删除先确认，并保留无关草稿。逐条刷新要求已保存的 DNS 设置启用 SmartDNS，且该订阅已保存并启用；只更新该订阅的规则数和时间，保留无关草稿。停用或切回 UDP 后编辑名单仍离线整理缓存，保留其他名单或停用订阅仍引用的缓存。
- DNS 设置与黑白名单分为横向页面标签。黑、白名单各有至多 **15 个 HTTPS 订阅地址，含停用项**，及 64 个手填域名（每行一个）；规则匹配域名和子域，白名单优先于黑名单，仍受全局 AAAA 过滤。订阅仅从解析及路由检查合格的公网 IPv4 下载。每天按路由器本地时间 04:00 处理已启用的非空名单并重启 SmartDNS；订阅失败保留旧有效规则。设置保存只离线渲染手填规则与已缓存订阅，不等待远端下载；路由器侧写入继续采用直接 UCI/service apply。

### WAN MTU、受管 IPv6 与定时任务

- 「上网设置」按 WAN、WAN2、LAN 排列，默认显示 WAN；多 WAN 开关草稿关闭时隐藏 WAN2。原 WAN 勾选“自动获取上游 DNS”时，自定义 DNS 列表保留已有值并禁止编辑；取消勾选后，页面要求至少填写一个地址。原 WAN 自定义 DNS 每行一个 IPv4 或 IPv6 地址，最多 4 个；SmartDNS 的上游单独配置。
- `wan.mtu` 省略时保留设置，`null` 清除覆盖。PPPoE 接受 1280–1492，DHCP/static 接受 1280–1500。覆盖要求匹配专用 WAN VLAN；PPPoE 的 MTU 作用于 PPP 接口，DHCP/static 同步到该 VLAN，不修改上级 `eth0`。存在独立外部设备 MTU、设备不明确或管理值被外部改动时拒绝写入。
- 受管 WAN6 限于绑定当前 WAN VLAN 或 `@wan`、使用 `dhcpv6` 或 `static` 且没有自定义 `ifname`、`ports`、`network` 的既有段。启用时，PPPoE 使用 `wan.ipv6=1` 和 `wan6.device=@wan`，由配置好的 `wan6` 保留 DNS、DUID 等设置，避免自动生成 `wan_6`；切回 DHCP/static 时恢复物理 WAN VLAN。关闭时设 `wan6.disabled=1` 和 `wan.ipv6=0`。协议或 VLAN 同步不接管自定义 WAN6 绑定。
- WAN2 的 `multiwan.mtu` 使用相同协议范围，传十进制字符串；它与 `multiwan.macaddr` 均为省略保留、空串清除。旧配置缺少受管设备段时，先用默认 MTU 和 MAC 保存一次，再设置覆盖值。`wan2v6` 绑定 `eth0.3`，PPPoE 时绑定 `@wan2`。两条 IPv6 上联可同时启用，主 LAN 的 `lan.uplink` 只选 `wan`（默认）或 `wan2`；中继要求 LAN 与选定的唯一中继上游配套。实际前缀分配、选路与转发分别验证。
- IPv6 页面在同一表单内切换 WAN IPv6、可用时的 WAN2 IPv6 和 LAN IPv6/RA。POST 必须包含 `wan` 和 `lan`，可附受管 `wan2`。主 LAN 静态前缀长度只接受 /60、/62、/64。逐客户端静态前缀委派仍延期：固定 odhcpd 的静态 host 依赖 DUID/IAID 与 hostid，不能用链路本地地址及 WAN 线路字段表达此类委派。构建保留 odhcpd 固定源码溯源。
- **PPPoE 定时重拨。** 两线计划都通过 `network.wan` 保存，默认关闭。原 WAN 使用 `redial_enabled` / `redial_time`（默认 `04:30`），受管 PPPoE WAN2 使用 `wan2_redial_enabled` / `wan2_redial_time`（默认 `05:00`）。停用多 WAN 或将 WAN2 改为其他协议时清除 WAN2 计划。两计划开启时必须错开分钟，执行前还要检查对端接口 `up`；单计划没有此项保护。`up` 不能证明外网可用。
- 固定 cron 每分钟按路由器本地时间检查已提交配置。取得配置锁且没有待恢复或重启标记时，只对到点、已连接且允许自动启动的 PPPoE 接口请求 `down` / `up`。先按线路持久记录当天尝试，同日不重复，错过不补跑。请求成功仅表示 netifd 接受操作；该线既有连接、依附 IPv6、地址和 DDNS 结果需重查。
- 两项任务由 `96-r3g-dns` 和 `98-r3g-pppoe-redial` 安装固定 root crontab 条目，保留其他任务；后台任务读取已提交配置。SmartDNS 订阅刷新为每日 04:00；PPPoE 检查为每分钟，实际执行时间以配置为准。界面不提供通用 cron 或命令入口。

### Wi-Fi 多 SSID、双频合一与 AP MAC 过滤

- `wifi` 只管理已有 2.4/5 GHz radio 上的 LAN AP；每个频段最多 4 个 AP。`combined[]` 仅可把一对现有 2.4 GHz/5 GHz AP 关联为一组，并同步 SSID、安全类型、口令和启停状态；不得复制/虚构无线设备或把其它频段伪装成双频支持。
- 已保存 SSID 删除是独立的 removal-only POST，不与普通 `radios`/`combined` 草稿混发：`{remove_interfaces:[stable_wifi_iface_id]}` 只删除一个未配对、GET 返回 `removable:true` 的受支持 LAN AP；`{remove_combined:[stable_r3g_pair_id]}` 只删除该 pair 精确核验的 2.4 GHz 与 5 GHz 两个 AP，不是解除配对。两种请求每次只能提交一种且只能携带该字段；过期/重复/非 LAN/非 2.4/5 GHz、pair 成员走 standalone 路径、未知 UCI 字段或不安全类型均拒绝并不产生删除副作用。保存的删除须确认、基线无未保存 Wi-Fi 草稿并在请求/确认后复核稳定 ID；新建未保存单频/双频行确认后仅本地移除，pair 本地移除保留其底层 AP 与其它草稿并压缩显示序号。GET 的 `removable` 必须为严格布尔能力值；普通编辑仍走保存。
- 每个 AP 的黑/白名单仅使用无线 UCI 原生 `macfilter=allow|deny|disable` 与 `maclist[]`，单列表最多 64 个唯一单播 MAC。当前没有可靠的固定运行时可依据每周/时段调度名单，故 `macfilter_schedule_available=false`，不得在界面宣称时间策略已生效。信号强度/发射功率、工作模式、频宽能力如果没有固定 R3G v1 无线驱动证据，只能报告 unavailable 并保留未经管理的旧值，不得暴露可写的伪选项。

### NAT、UPnP 与 VPN 入口

端口映射使用 `nat.rules[]` 中最多 32 条托管 `firewall redirect`。新条目的 `inlet` 默认 `wan`，按 ID 编辑时省略则保留旧入口。两线可复用外部端口，同一入口检查活动映射的协议和端口重叠。两线 DMZ 分别用 `nat.dmz`、`nat.dmz_wan2` 表示 `{enabled,host}`，WAN2 DMZ 仅在该线可用时提供。

- **独立配置：** `nat.policies` 读取、保存 `{groups,rules}`，POST 只提交 `rules` 时沿用已保存分组；设备配置文件为 `/etc/r3g-ui/nat-policies.json`。增删改与启停先进入草稿，点击保存一并提交；Demo 只更新当前页内存。
- **匹配规则：** IPv4 专用，最多 16 条有序规则、8 个分组，每个地址列表最多 16 项。直接项支持单地址或 CIDR，分组还支持起止范围。每一侧对直接项和分组取并集，可对非空并集取反；`time_group` 可限定时段。逻辑接口为 `lan`、`r3g_lan2`、`wan` 和受管 `wan2`。过滤（源 NAT 豁免）与 SNAT 必填出口，入口可选，仅匹配已经选定的路径。DNAT 只选 `wan` 或 `wan2` 入口，须有正向、非全网的原始目标范围；启用时转换地址必须是主 LAN 的可用主机，不能指向路由器。
- **设备加载：** 固定 firewall4 按运行设备匹配；匹配的自定义 DNAT 优先于端口映射，以 conntrack 标记 `0x80000000` / `0xa0000000` 区分两线，守卫转发路径、阻止到达路由器并排除该流的 flow offload。WAN2 端口映射另用 `0x40000000`，mwan3 使用掩码 `0x3f00`。接口不可用时不生成依赖它的规则；热插拔重载、同线回包及标记共存仍需目标验收。
- **保存错误：** `fw4 check` 使用候选文件预检，通过后以原子写入提交配置并调用 `fw4 reload`。预检失败保持旧文件；提交后若重载失败，返回 `reload_failed_committed`，提示配置已保存而生效状态待核对。接口可在预检与重载之间变化。

- **UPnP：** 默认关闭。仅限主 `lan` 到原 `wan` 的 IPv4 映射，`default_line`、策略 `line` 均只接受 `wan`；不按实际流量、首选线或健康自动选 WAN2。启用 secure mode，关闭 NAT-PMP 和 IPv6。先排除外部端口，再按主 LAN 允许范围和策略放行 1024–65535，最后拒绝其余请求。策略可引用非空 IPv4 分组及时间分组；修改被引用的 IPv4 分组地址前须先停用 UPnP。定时放行只在运行时加入，依赖周期刷新。保存设置会停旧实例、清除旧租约，启用时再启动。
- **状态与清理：** 区分安装、进程、控制接口和实际转发。状态最多列 128 条；截断时不能批量清理。单条删除核对映射标识，批量清理仅取完整主 LAN IPv4 邻居快照中的 `NUD_FAILED`，未知项保留。可选断线检测每 5 分钟读取原 WAN 的 `up`；按周重启只在命中本地时间且 WAN 可用时尝试，错过不补跑。删映射不保证既有连接随即终止。
- **VPN：** FRP、PPTP、L2TP、WireGuard 服务端可指定 IPv4 入口；WireGuard 客户端的 `outlet` 可选 `auto`、`wan`、`wan2`，固定出口只约束外层 IPv4 UDP，不自动改线。两种 IPsec 互斥，固定原 WAN。页面滑块仅改草稿，右下“保存”提交含 `role`、布尔 `enabled` 和协议参数的完整配置；不以即时启停替代保存。全量 POST 可直接启用或停用，后端仍兼容仅 `{role,enabled}` 对已存配置的启停。
- 服务端完整保存或显式启用时规范化 `allow_wan:true`，页面不再提供该选项行；旧文件只读和双字段独立停止不会强迫迁移它。启用前风险确认、角色/协议互斥、活动 LAN 及所选线路前提保留；同时核对本机监听、同线映射、DMZ、自定义 DNAT 和 UPnP 所需的端口排除，不能通过更换入口或提交 `allow_wan:false` 绕过。`enabled:false` 的有效配置允许在线路离线时保存，独立停止不依赖当前 WAN2、LAN 或协议 helper 可用性；停用保存仍须满足格式与凭据校验，不能发送坏草稿。

### 路由表与设计参考

只读路由表每行 8 列：IPv4 为 `序号、协议、目标地址、子网掩码、距离、优先级、网关、接口`，IPv6 为 `序号、协议、目标地址、前缀长度、距离、优先级、网关、接口`；不添加可编辑显示名称。数据来自 `/proc/net/route`、`/proc/net/ipv6_route`，API 分别返回 `target` 与 `mask`；`protocol` 固定为 `kernel`，`distance` 固定为 `—`，未测得真实路由来源协议或管理距离。页面未完整呈现策略规则、成员表和连接标记；不能仅凭 metric 判断实际出口。

参考标本固定为 FreshTomato ARM 提交 **`75bcdf2d133b101093383c0b74718d0761653a03`**（2026-12-21）：

- [默认主题 `default.css`](https://github.com/FreshTomato-Project/freshtomato-arm/blob/75bcdf2d133b101093383c0b74718d0761653a03/release/src-rt-6.x.4708/router/www/default.css)
- [导航与公共逻辑 `tomato.js`](https://github.com/FreshTomato-Project/freshtomato-arm/blob/75bcdf2d133b101093383c0b74718d0761653a03/release/src-rt-6.x.4708/router/www/tomato.js)
- [状态页 `status-overview.asp`](https://github.com/FreshTomato-Project/freshtomato-arm/blob/75bcdf2d133b101093383c0b74718d0761653a03/release/src-rt-6.x.4708/router/www/status-overview.asp)

这些是设计研究标本，**不是本项目的构建输入**。该仓库顶层虽为 GPLv3，部分 GUI 文件仍声明「For use with Tomato Firmware only. No part of this file may be used without permission.」。本项目不复制这些受限 JS、ASP/JSX、SVG 图表，也不搬主题、内嵌字体、Logo 或图片。许可与引用详见 [THIRD_PARTY.md](../THIRD_PARTY.md)。

## 3. 运行结构与安全边界

```text
管理 LAN IPv4 上的浏览器
  └─ HTTPS :443 → uhttpd（静态文件 + 最多 2 个并发 CGI 请求）
                   └─ /cgi-bin/r3g-api（C，root 身份）
                         ├─ JSON-C：解析、生成 JSON
                         ├─ libuci：固定配置项读写
                         ├─ 独立账号库与维护暂存/排队
                         ├─ 固定 argv 的 ubus / 服务操作
                         └─ /tmp 会话 + 有界运行时状态
procd → r3g-ui 启动恢复 + 独立 watchdog
```

- 前端是原生 HTML/CSS/JS SPA，无打包依赖、运行时框架、CDN、远程字体或云账户。图表在浏览器绘制；演示模式必须显式开启并持续标注，真实请求失败不能自动换演示数据。
- **HTTPS-only、LAN4-only。这里 LAN4 指 LAN IPv4，不是第四个物理网口。** R3G v1 只有 WAN、LAN1、LAN2。监听当前静态 LAN IPv4 的 `:443`，不监听 HTTP、`0.0.0.0`、WAN 或 `[::]`；IPv6 上网可用不代表开放 IPv6 管理。
- CGI 同时校验 HTTPS、允许的 Host、同源 Origin/Fetch Metadata 和 LAN IPv4 来源；不信任客户端传来的转发头，不通过反向代理扩大信任范围。CORS 不开放。
- **CGI 以 root 运行，不是沙箱。** 白名单、长度限制、固定参数和进程超时是风险收敛手段，不是权限隔离。CGI 漏洞可能取得整机 root 权限；项目级文件锁也约束不了其他 root 程序。
- 「可信 LAN」不等于「同一物理位置安全」：无线客户端、被入侵的终端、错误桥接及可路由来源都可能扩大暴露面。防火墙和监听地址须共同验证，不能仅凭私网 IP 判断安全。
- 每台设备自行生成 HTTPS 密钥和自签证书，不随镜像分发共享私钥。首次输入密码前，经独立可信 SSH/串口执行 `r3g-cert-info`，将 SHA-256 指纹与浏览器显示逐字核对。自签警告不是可以盲目忽略的正常手续；指纹来源不可信时不能证明设备身份。

外部进程只允许后端固定的绝对程序路径和独立 argv，经 `execve()` 调用，限制时间与输出。禁止 `system()`、`popen()` 和用户输入拼接命令。部分 `fw4 check` 的候选标记和 WireGuard 公钥核对管道使用固定 `/bin/sh -c` 字面量；请求数据经受限文件传入。配置由 libuci 或专用文件处理，不提供通用 UCI 或 ubus 代理。

## 4. 认证、会话和锁

认证对象是系统 `/etc/shadow` 的 **root 正常密码**，使用平台 `crypt(3)` / `crypt_r(3)` 校验，链接 `-lcrypt`；在此 musl 工具链中密码接口由 musl libc 提供，不要求另外安装 libxcrypt，也不自制浏览器密码协议。

- 不内置、不展示默认密码。仅 root 密码字段确实为空时允许首次设密；空密码不能直接登录，`!` / `*` 锁定账户不能被「首次设密」自动解锁。无法读取 shadow 或不支持其格式时拒绝认证，不降级绕过。
- 首次设密、改密按后端校验：12–128 **字节**，不含冒号、NUL 或控制字符，两次一致。已有密码登录不套用新密码的最小长度要求。改密还须验证当前密码，并废止旧会话。
- 最多 **4 个有效会话**，新会话超额时淘汰最久未活动者；服务端闲置超时 **900 秒**，绝对寿命 **8 小时（28,800 秒）**，绝对期限不随访问延长。后端闲置按有效请求计算；前端另按用户交互闲置主动退出，避免状态轮询无限续期。
- 会话仅存 `/tmp/r3g-ui/sessions`，目录 `0700`、文件 `0600`，重启失效。Cookie 为 `R3G_SESSION`，`Secure; HttpOnly; SameSite=Strict; Path=/`，不设置跨主机 Domain。密码和 CSRF 不写 localStorage、不放 URL，普通配置读取不回填已保存密钥；独立账号库的单条认证密码回显是明确的专用接口，见下文，不适用于管理员、Wi-Fi、VPN 配置或 DDNS 密钥。
- 登录/设密采用有界的来源与全局失败限流。认证后的 POST 另需会话 CSRF；自定义请求头不是认证凭据，不能替代密码或 CSRF。
- 项目内会话更新、直接配置提交和 watchdog 共用 **`/var/lock/r3g-ui.lock` 单个全局配置锁**。获取失败应返回忙，不阻塞整个服务。watchdog 另持独立 POSIX `fcntl` 进程锁，用于独占恢复工作。shadow 更新还遵守系统密码文件锁。

维护排队后，公共分发入口对已认证管理操作阻止除退出和取消维护外的 POST；登录/首次设密仍走独立认证入口。普通配置、首次设密/改密、账号写入、单条 DNS 刷新和立即对时还在**取得同一配置锁后**复查维护状态，防止入口检查后另一个请求排队的并发窗口。维护记录不安全或损坏时按 pending 拒绝，不自动清理后继续写。已认证的 GET 状态读取不因排队而被全局禁止，但仍可能因锁忙或能力不可用返回错误。定时 UPnP/时段任务同样在锁内避让维护，不在此时重启服务或重载防火墙。

从旧管理 IP 切换到新管理 IP 会改变浏览器 origin，**必须在新地址重新认证**，再重新读取设备配置和服务状态。不跨 IP 转送 Cookie、密码或 CSRF，不用 URL 携带令牌。此约束不是声称所有会话都与客户端源 IP 绑定，也不能防御已被控制的管理员浏览器。

## 5. 最小 API 契约

常量与公共入口见 [`src/r3g.h`](../package/r3g-ui/src/r3g.h)，分发见 [`src/main.c`](../package/r3g-ui/src/main.c)。基址为 **`/cgi-bin/r3g-api?action=<操作>`**，不是 FreshTomato 的 ASP/JSX 协议。字段有变更时须同步 C 实现、前端和测试；下表不是已完成全部联调的声明。

成功和失败分别为：

```json
{"ok":true,"data":{}}
```

```json
{"ok":false,"error":{"code":"稳定错误标识","message":"可显示的说明"}}
```

JSON API 返回 `application/json; charset=utf-8`、`Cache-Control: no-store`；使用正确的 HTTP 状态码。普通 POST 必须为 JSON 对象，`Content-Type: application/json`、`X-R3G-Request: 1`，认证后再带 `X-CSRF-Token`，浏览器使用同源凭据。普通 JSON 请求体上限 **16,384 字节（16 KiB）**；只有 `dns` 与 `connection.limits` 两个配置 action 分别使用 **65,536 字节（64 KiB）** 上限，不放宽 `dns.refresh`、分组、账号或其他 action。拒绝重复键、NUL、错误类型、超深结构及未知配置字段；前端校验不能代替服务端校验。

**`maintenance.upload` 是唯一的原始流上传例外，不走普通 JSON 请求解析器。** 使用 `application/octet-stream`、准确的 `Content-Length`、`X-R3G-Upload-Kind: backup|firmware`，并携带会话、`X-R3G-Request: 1` 和 CSRF。CGI 在读取其 stdin/上传流之前先完成 HTTPS、来源/同源、认证和 CSRF 检查，之后才将数据写入固定私有暂存路径；不接受客户端文件路径。备份上传上限 2 MiB，固件上限 64 MiB，另需 16 MiB 临时空间。此限制与两个 64 KiB JSON 配置上限互不替代。

| 方法 / action | 请求与返回摘要 |
| --- | --- |
| GET `session` | 允许未登录；返回 `authenticated`、`needs_password`、`csrf`、`timeout`；未认证不返回有效 CSRF |
| POST `login` / `setup` | 分别为 `{password}`、`{password, confirm}`；成功建立会话并返回会话描述 |
| POST `logout` / `password` | 退出；或 `{current, password, confirm}` 改密并轮换会话 |
| GET `status` | 系统及接口只读状态；受管时另有 `wan2`，设备或协议不符时 `up:null`。PPPoE 使用 `pppoe-wan2` 采样，不以 VLAN 载波代替会话状态 |
| GET / POST `network` | GET 返回 `wan`、`lan` 和只读 `ipv6` 摘要；POST 只接收 `wan` / `lan`，含 MAC，`wan` 另有原 WAN MTU 与两线定时重拨设置 |
| GET / POST `multiwan` | 端口角色、WAN2 IPv4、严格布尔 `peerdns`、`dns[]`、默认线路及已有策略；GET 另含线路健康快照。POST 独立应用并使用四包恢复记录 |
| GET `mac.clone` | 按管理请求来源和邻居信息查客户端 MAC，填入表单后须保存才应用 |
| GET / POST `wifi` | GET 返回 `radios[].interfaces[].removable` 与 `combined[].removable` 严格布尔能力；普通 POST 为 `radios[]`/`combined[]` 草稿，另支持单独的 `remove_interfaces:[stable_iface_id]` 或 `remove_combined:[stable_pair_id]` 定点删除；校验后直接 UCI/service apply，不建立 pending |
| GET / POST `dhcp` | 保留 `start`、`limit`、`leasetime`、`disabled`、`leases[]`，新增 `servers[]`、`blacklist`；校验后直接 UCI/service apply，不建立 pending |
| GET / POST `vlan` | R3G v1 `swconfig` 的受限 VLAN 配置；物理端口标识为 `lan1`、`lan2`、`wan`；校验后直接 UCI/service apply，不建立 pending |
| GET / POST `ipv6` | `wan`、可用时的 `wan2`、`lan` 分开配置；主 LAN 出口 `lan.uplink`；直接保存，无四包快照 |
| GET / POST `routes` | GET 返回 IPv4/IPv6 路由表；POST 管理静态路由；校验后直接 UCI/service apply，不建立 pending |
| GET / POST `nat` | IPv4 端口映射 `rules[]`、`dmz`、可用时的 `dmz_wan2`。GET 的 `upnp` 仅为能力摘要；向 `nat` 提交该字段返回 409 `upnp_separate_action` |
| GET / POST `nat.policies` | 独立的 IPv4 NAT 策略及其地址分组；保存前预检候选规则 |
| GET / POST `upnp` | 原 WAN 的 IPv4 动态映射设置、策略、排除端口、断线检测与定时重启 |
| GET `upnp.status` / POST `upnp.delete`、`upnp.cleanup` | 读取映射、删除单条或按完整邻居快照批量清理 |
| GET / POST `ip.groups`、`ipv6.groups`、`mac.groups`、`time.groups` | 地址、MAC、时间分组，保存时检查已有引用 |
| GET / POST `connection.limits`、`mac.access` | 连接限制每族 20/总 60 条含停用项，单直接来源或分组；MAC 访问单 MAC 或组。旧组合选择器与旧时段仅按不变合同兼容 |
| GET / POST `vpn.frp`、`vpn.pptp`、`vpn.l2tp`、`vpn.ikev2`、`vpn.wireguard`、`vpn.ipsec` | 按协议管理服务端和客户端；完整 POST 的 `enabled` 可启停，兼容双字段启停；同协议角色互斥，配置凭据不回显 |
| GET / POST `vpn.accounts` | 独立账号库最多 32 项，`{accounts:[{id?,name?,username,password?,start,expires}]}`；返回稳定 ID、`password_set` 和 `integrated:false`，不是协议认证配置 |
| POST `vpn.accounts.reveal` | `{id}`，经认证及 CSRF 后回显该条已保存账号的 `{id,password}`；不提供整库明文读取 |
| GET / POST `dns` | DNS 模式、`upstreams[]`、带显示 `name` 的 `rules[]`/`overrides[]`、双栈优选、AAAA 过滤、强制 DNS；每名单最多 15 个 HTTPS 订阅及手填域名，直接保存 |
| POST `dns.refresh` | `{list,url}`，刷新已保存且启用的 `blacklist` 或 `whitelist` 中指定的 HTTPS 订阅 |
| GET / POST `ddns` | 读取服务商能力和已保存服务，按记录类型、指定上联保存配置 |
| GET / POST `arp`、`wol` | 分别管理 ARP 绑定、列出可唤醒主机并按 `{mac}` 发送唤醒包 |
| GET / POST `ntp`、POST `ntp.sync` | 配置对时及 LAN 服务；立即对时只接收 `{}` |
| GET / POST `firewall` | 读取策略摘要；只允许写 `flow_offloading`、`flow_offloading_hw`；校验后直接 UCI/service apply，不建立 pending |
| GET / POST `system` | `hostname`、`description`、`timezone`、`zonename`；不接受任意 UCI 选项；校验后直接 UCI/service apply，不建立 pending |
| GET `logs` | `{lines:[...]}`，有界日志，按纯文本显示 |
| GET `maintenance` | 机型、备份/恢复/升级/watchdog 能力、独立上传大小限制与 `stage`/`job` 状态；不把能力或排队当成功执行 |
| POST `maintenance.backup` | `{}`，返回 `{backup:{format,board,files}}`，固定白名单配置文本；包含敏感信息，须保留完整 `backup` 外层 |
| POST `maintenance.upload` | 已认证的原始上传流，`X-R3G-Upload-Kind` 为 `backup` 或 `firmware`；校验后返回所属会话的暂存 token、SHA-256、大小、期限和 `allow_keep`，尚未排队 |
| POST `maintenance.commit` | `{token,sha256,confirm,keep?}`；完整摘要与固定确认文字，固件必须明确给布尔 `keep`，恢复只接受省略或 `false`；重新验证后仅返回排队结果 |
| POST `maintenance.cancel` | `{token}`，只允许所属会话撤销暂存或尚未执行的任务；已执行或已进入恢复后重启阶段不能取消 |
| GET `apply.status` / POST `apply.confirm` / `apply.revert` | CGI 保留的旧版接口，用于处理已存在的 90 秒待确认资料。新版页面不调用，当前直接保存不创建此类资料 |
| POST `reboot` | `{}`，只排队受控重启；有未决恢复记录时拒绝。重启结果仍须按目标/procd 实测 |

`network.wan.dns` 为原 WAN 配置，DHCP 的 `dns` 为 DHCPv4 下发设置，独立 `dns` action 配置路由器 DNS 解析。浏览器 DNS 保存/逐条刷新超时为 90/130 秒，对应认证后 CGI 50/85 秒；`multiwan` POST 分别为 119/116 秒。uhttpd 脚本超时为 120 秒，旧项目监听配置通过 `97-r3g-ui-cgi-timeout-v1` 迁移。计时起点不同，外层请求可能先超时。

关键字段约定：

- `network.wan.proto` 仅为 `dhcp` / `pppoe` / `static`；DNS 为 IP 地址数组。读取 PPPoE 密码仅提供 `password_set`，写入留空保留，明确 `password_clear` 才清除。IPv6 配置通过独立 `ipv6` action 写入。
- Wi-Fi 返回 `id`、`band`、`channel`、`htmode`、`country`、`disabled` 及 AP 信息；SSID、加密模式和密钥必须通过后端白名单与设备配置检查。读取只给 `key_set`，不返回明文密钥。POST radio 只接受 `id/channel/country/disabled/interfaces`，AP 只接受 `id/ssid/encryption/key/disabled/macfilter/maclist`；`band`、`htmode`、`key_set` 和 WAN 的 `password_set` 等只读字段不能原样回传。
- `network.wan.macaddr`、`network.lan.macaddr` 和 `multiwan.macaddr` 配置 MAC 克隆；非空值须为合法单播 MAC，三者不得冲突。两线静态 IPv4 均须检查子网重叠。
- `multiwan.peerdns` 仅接受 JSON 布尔值；`multiwan.dns` 省略/显式提交与旧 metadata-only 的保留规则见上文，不能将 `dns:[]` 无条件解释为手动模式清空。GET 的 `dns` 取有序 `r3g_dns`，原生 `dns` 的存在及共享解析服务采用是不同层次。
- VLAN 合同仅针对 **小米 R3G v1 / MT7621 / swconfig**；物理端口名固定为 `lan1`、`lan2`、`wan`。单线时，LAN 1 使用有效管理 IPv4/掩码；共用 VID 时两口须用相同地址和掩码（LAN 2 可留空继承）。独立 LAN 2 需自己的 IPv4/掩码及网络接口，并加入现有 LAN 防火墙分区；若已有活动 DHCP 服务，变更子网或禁用/合并 VLAN 前须先调整或停用 DHCP。共享 VID 不创建独立 `r3g_lan2` 服务端点。双线时，改口仍保留物理 ID，`wan2:true, enabled:false` 表示不再作为 LAN 口，不能据此判断上联离线。CPU 标记及物理映射仍须逐口实测。
- `routes` GET 的 `ipv4`、`ipv6` 为运行路由数组，每项提供 `{protocol,target,mask,distance,metric,gateway,interface}`；另有已管理静态路由 `routes[]`。POST 使用 `routes:[{id?,name?,family,target,mask,gateway,metric,interface,enabled}]`，最多 32 条；编辑已有项带回 `id`，可选 `name` 是独立中文显示标签，省略按 ID 保留、空串清除，不提交只读 `protocol` / `distance`。新建或启用项限当前可用的 `wan`、`lan`、独立 `r3g_lan2` 或受管 `wan2`；`wan2` 即使停用条目也仅限多 WAN 下的 IPv4，并阻止释放端口。多 WAN 下拒绝启用静态 IPv4 默认路由。
- DHCP 保留旧版顶层池字段。`servers[]` 项为 `{id,name,interface,ipaddr,netmask,gateway,dns,start,limit,leasetime,disabled}`。`id` 标识配置段，改名只写 `r3g_name`；新名称须唯一，限 1–32 个英文字母、数字或下划线。未命名时，`lan` 默认 `DHCP_1`，匿名独立 LAN 2 池默认 `DHCP_2`，其他沿用段名。保留主 LAN，每个受支持的 LAN 接口只允许一个池；`dhcp.wan2.ignore=1`，不提供上联地址池。
- 地址池 `dns` 按顺序最多填 4 个不同的单播 IPv4 地址，`[]` 取消自定义 option 6；省略字段保留原值，便于旧池 DNS 继续显示并按需更正。静态分配 `leases[]` 项为 `{id?,name,display_name?,mac,ip,netmask,disabled,dns}`，最多 64 条，限主 LAN。`name` 仍按原 ASCII hostname 校验，`display_name` 为 0–64 UTF-8 字节的独立标签，省略按匹配的稳定租约身份保留、空串清除；DHCP 服务器 `servers[].name` 的 ASCII 池名称合同不因此放宽。校验子网、保留地址和重复 MAC/IP。首选、备选各限一个单播 IPv4，不能重复或只填备选。
- **静态分配优先于地址池 DNS**：主机标签单独下发 option 6；手填时用所填地址，`dns:[]` 写入 `6,0.0.0.0`，由 dnsmasq 展开为该 LAN 的路由器地址，即使池已指定外部 DNS 也如此。省略 `dns` 保留既有覆盖，旧版最多 3 项或含 IPv6 的配置可显示并在编辑时更正或清空。掩码和 DNS 标签独立管理，不覆盖外部标签。强制 DNS 对实际流量的影响见上文。
- 历史专项证据范围：固定 LEDE 快照中的 dnsmasq 2.93（源码归档 SHA-256 `0c00d4e5c97c8306e5fb932b348b34269c9c29a0e7df0e8e82958b407092bc19`）经源码核对，`src/dhcp-common.c` 的 `option_filter()` 按客户端标签过滤选项。此前独立网络命名空间中运行 dnsmasq 2.93，在两个网段共检查了 6 次 DHCP ACK 的 option 6；仅对应当时的专项，不是本轮整合或小米 R3G v1 硬件验收结果。
- `blacklist:{ipv4:[{mac,disabled,name?,time_group?}],ipv6:[{mac,disabled,name?,time_group?}]}` 按 MAC 匹配，不提供 DUID 黑名单。`name` 为独立显示标签；名称和 `time_group` 省略时均按地址族和 MAC 保留，空串清除，停用仍保留引用。分区副本不一致时 fail-closed，普通 DHCP 保存隐式重建规则也须保留这些元数据。IPv6 使用 firewall4 的 DHCPv6 UDP 源 MAC 规则，须验证生成规则及实际拒绝行为。
- `status` 的 `uptime` 为秒、`localtime` 为 Unix 秒；内存和接口计数为字节，`load[]` 是已换算的负载值。`wan` / `lan` 地址为数组；`clients[]` 是 DHCP 租约和已配置静态保留项，不是在线探测。客户端项沿用 `ip`、`mac`、`name`、`expires`，追加 `interface` 与 `status=static|dynamic`。接口只能来自可核实的 DHCP 服务/子网；无法判断时返回空字符串、页面显示 `—`。静态匹配不把租期变成永久：有运行租约时保留真实 Unix 秒 `expires`；只有静态配置而无运行租约时返回 `expires:null`、页面显示 `—`；仅真实租约值 `0` 表示无限期。日志实现当前限制最近 150 行、总读取缓冲约 32 KiB，不能把前端显示上限当成服务端可供数量。
- offload 开关只代表请求配置，不证明加速已生效。尤其不能承诺它控制了此 LEDE 树的厂商 MTK HNAT 路径；内核、驱动、netfilter 和协议支持须分别实测。硬件卸载要求软件卸载开启，可能影响流量统计与其他转发功能。
- 防火墙策略摘要不等于完整运行时规则审计，服务开机启用不等于当前运行正常。发布前必须核对返回的 WAN 策略与真实 UCI/规则，不能用固定的「安全」文字替代检测。

401 应退回登录；403 不自动绕过来源或 CSRF；409 表示配置或能力冲突，未决恢复记录或重启标记可返回 `apply_pending`，维护排队可返回 `MAINTENANCE_PENDING`（入口）或 `maintenance_pending`（写入器）；429 等待限流；503 显示忙或服务不可用。前端不得因超时自动重发配置写入、上传、升级、恢复或重启，或假定失败响应意味着设备绝未提交；应重新读取配置、维护任务和服务状态。直接 UCI/service apply 与维护 API 接线均不是 Linux、procd、目标固件或硬件验收，也不是安全刷写保证。

### 5.1 维护接口的独立合同

- 备份文件须为 UTF-8 JSON，保留完整 `{ "backup": { "format", "board", "files" } }` 外层；`format=r3g-lite-settings-v1`、`board=xiaomi,mi-router-3g`。每个固定白名单路径必须出现，可选文件的 `null` 表示恢复时保持不存在，不能改成省略。内容含 Wi-Fi、VPN、DDNS 和账号库等敏感配置，应离线保护；不含管理员 shadow 密码、证书、脚本、校准或原始 NAND 分区。
- 上传只生成校验后的私有暂存，绑定所属会话、随机 token、大小、完整 SHA-256 及 15 分钟期限，不等于排队/恢复/刷写。提交前和执行前重新核对文件、机型与摘要；固件还须通过系统原生镜像验证与 `sysupgrade -T`，无能力或不支持的镜像保持拒绝。不能靠客户端文件名或哈希一致就认定固件可刷。
- 提交必须核对完整 SHA-256 并输入 `RESTORE R3G V1` 或 `UPGRADE R3G V1`。固件明确提交布尔 `keep`，`allow_keep:false` 时不能保留配置；配置恢复的 `keep` 只能省略或为 `false`。同一配置锁下检查后，仅排队并返回 `queued:true`；不是执行完成。
- 独立 watchdog 等待至少 3 秒后处理队列，只有持有独占恢复租约且 `apply_watchdog()==0` 的实例继续维护。配置恢复逐文件替换，失败时尽力恢复原字节，包括可能已 rename 的当前文件；**不是跨文件断电事务**。全部恢复成功后才另排队延迟重启，不在恢复中途重载网络。管理 LAN IPv4 不同的备份当前返回 `409 RESTORE_MANAGEMENT_ADDRESS`，因为 HTTPS 监听配置不在备份白名单内。
- 任务状态、watchdog 重启或执行结果不明确时，不自动重试；确认排队不代表刷写完成，也不能保证重启后可达。Demo 禁用真实备份、上传、恢复和升级，不调用设备维护 API 或模拟执行成功。实现与风险详见 [MAINTENANCE-ACCOUNTS.zh-CN.md](MAINTENANCE-ACCOUNTS.zh-CN.md)。

### 5.2 独立账号库，不是 VPN 认证接入

- `vpn.accounts` 实际保存 `/etc/r3g-ui/vpn-accounts.json`，最多 32 项；新 ID 由后端分配，客户端只能带回已存稳定 ID。请求列表为完整替换，未列出的旧记录会被删除，界面删除须确认并保留其他账号。
- `name` 可空且最多 64 UTF-8 字节，支持中文显示；独立登录字段 `username` 非空、最多 64 字节且唯一。密码非空、最多 128 字节，**允许短弱密码及空格**，拒绝 NUL、C0/C1 控制字符和非法 UTF-8。已有项省略 `password` 才保留，显式空串/`null` 非法；名称省略按 ID 保留，空串清除。这不改变管理员 root 的 12–128 字节新密码政策，也不放宽各 VPN 协议配置凭据的校验。
- 普通 GET/保存仅返回 `password_set`，不返回明文；专用 `POST vpn.accounts.reveal` 只回显一个已有 ID 的密码，仍须认证、同源和 CSRF，切换页面或重置时清除页面密码。维护备份包含账号库，不应当作普通只读状态传播。
- `start`、`expires` 均须出现，可以为 `null`；非空使用有界整数时间值，同时存在时到期须晚于开始。**`integrated:false`：账号库未绑定 PPTP、L2TP、IKEv2 等 VPN 协议认证，时间字段仅为元数据，不会限制 VPN 登录。** 保存成功不表示 VPN 用户已生效。Demo 中账号库禁用，不读取、显示或保存真实账号。

## 6. 配置保存与启动恢复边界

### 直接保存（当前合同）

本节适用于 `network`、`wifi`、`dhcp`、`vlan`、`ipv6`、`routes`、`dns`、`nat` 等普通 UCI 保存。`multiwan` 及独立文件另见下文；维护上传/排队和账号库遵循第 5.1、5.2 节，不把维护 token 或队列混同于旧版配置确认窗口。

1. 后端取得全局锁，在锁内复查维护、恢复和重启状态，再完成字段、跨字段和当前配置校验；非法请求或明确冲突在写入前返回错误，不产生配置或服务副作用。
2. 合法请求直接写入允许的 UCI 包，并在请求的有界执行范围内调用固定的网络、无线、DHCP、firewall、路由或管理监听 service apply/reload；响应必须报告直接应用的成功或失败。
3. 不创建设备侧 pending、令牌、倒计时、90 秒确认窗口、持久回滚快照或自动 confirm/revert。超时、断网、服务失败、重启或掉电不触发浏览器或设备自动回滚；出现部分应用时必须如实报告并由后续诊断/人工恢复处理。
4. 支持即时删除的已保存行确认后立即提交；取消不发送请求。未保存草稿只在本地移除，普通离开页面时丢弃。自定义 NAT 等整表草稿须另行保存。

独立 JSON 文件按各自的校验和重载流程处理。例如 `time.groups` 先核对 NAT、DHCP 黑名单、MAC 访问、连接限制与 UPnP 引用。需要重载防火墙时，在 `/tmp/r3g-ui/time-groups.candidate` 暂存候选（0600），以 `R3G_TIME_GROUP_CANDIDATE=1` 执行 `fw4 check`；暂存、预检或清理失败即终止保存。提交后重载失败返回 `reload_failed_committed`。UPnP 的定时授权由服务另行处理。

按周生效的防火墙规则预生成约八天的未来窗口。`--schedule-tick` 根据规则加载标记、时间漂移和时区判断是否刷新；同一标记记录尝试后，24 小时内不重复触发。出现 `schedule refresh failed` 时须核对时钟并检查实际规则，排除故障后手动重载并核对新标记。

### `multiwan` 的四包恢复记录

以下保留现有四包事务与版本 1–3/旧 90 秒资料的兼容约定。旧确认接口不是当前普通保存的新功能，也不是维护升级失败后自动回退固件的机制。

1. `set_multiwan` 在全局锁内核对端口角色、引用、DNS 转发配置和防火墙启用状态。提交前将 `network`、`firewall`、`dhcp`、`mwan3` 的原文件复制到 `/etc/r3g-ui/rollback/`，同步后写 `marker.json`（版本 4，`kind=multiwan`）。仍按旧格式读取版本 1–3。快照不包含后续独立 `network` 请求所做的更改。
2. 逐包提交后依次重载 network，回读 VLAN 1–3 成员与三个外部端口的 PVID，准备 LAN DNS 接管，重载 fw4、dnsmasq，重启 mwan3，核对活动标记和 procd 实例。成功后由设备写 `confirmed:true` 并清理记录，返回 `applied:true`；不等待浏览器确认。进程核对不能证明线路健康、流量隔离或管理连接仍可达。
3. 提交或应用失败时尝试恢复、重载并清理。`multiwan_restored` 表示此流程成功；`multiwan_recovery` 表示恢复未完成；`commit_failed_may_be_applied` 表示确认或清理失败，更改可能已生效。结果不明时保持 WAN2 外线断开，核实端口和恢复状态。记录不保证跨文件原子性、闪存完好或恢复网络会话。
4. 运行中断后 watchdog 可按有效未确认记录尝试恢复；冷启动由 `--recover` 在网络启动前恢复。已确认记录只清理，不回退。损坏或残缺的恢复资料可能阻塞启动，需要人工处理。旧 `apply.status`、`apply.confirm`、`apply.revert` 的 90 秒交互仅兼容旧事务，当前四包保存不使用此窗口。

### watchdog 心跳与身份

watchdog 在 `/tmp/r3g-ui/watchdog.lock` 持有独立、执行新程序时关闭的 POSIX `fcntl` 写锁。没有恢复标记及运行时事务时才更新 `/tmp/r3g-ui/watchdog.json`：`version`（整数 1）、`pid`、`instance`（64 个小写十六进制字符的进程实例标识）、`sequence`、`updated_ms`（单调时钟毫秒）。当前普通 `config_set` 不以心跳读取或推进探测作为保存前提；维护恢复/升级则另行检查 watchdog 可用性。旧心跳可能仍在，文件存在不能证明进程健康、服务生效或恢复完成。

### 启动恢复屏障

`r3g-ui` 使用 **`START=18`**，开机先执行 `--recover` 处理多 WAN 及旧版持久恢复资料，成功后启动 watchdog；恢复失败时保持脚本运行并按秒重试。`--recover` 还会准备 LAN DNS 接管规则；该步骤失败会记日志，不单独阻塞启动。真实 procd/rc.common 启动顺序仍须单独验收。

固定 procd 提交 **`60fdbf00e924fff0a510c4ec31c520d35e69bfe1`** 的 `rcS.c` 经只读核对：boot 队列串行执行，未设 boot task timeout；这是保持脚本未返回以阻挡后续串行 network/uhttpd 的**静态设计依据，不是真实 procd 运行证据**。单靠较小 `START` 或退出非零不成立；该屏障也**不阻挡任意异步配置读取者**。真实 rc.common/procd 的失败、持续失败和恢复成功路径仍须单独验收。

直接保存不提供刷机回滚或掉电保护。overlay 损坏、闪存写入失败、服务重载中断及其他 root 工具同时改配置均可能造成部分应用。源码中的旧版恢复路径和替身测试不能证明目标设备上的保存、启动与服务行为。验证范围见 [VALIDATION.md](VALIDATION.md)。

## 7. 资源约束与发布门槛

- uhttpd 的动态请求并发设为 **2**（`max_requests`）；这不是「整机只运行两个进程」，不含 watchdog、静态连接及短时服务 worker。连接数、CGI 执行时间、外部命令输出另设上限。
- 概览和实时流量轮询间隔为 3 秒，更新时保留页面和表格滚动位置；DHCP 客户端和黑名单为 5 秒。隐藏、离线、写入或已有请求期间暂停轮询。速率按相邻累计计数计算，接口曲线仅在浏览器保留最近约 5 分钟、最多 101 个样本。接口计数可能重复，卸载后也可能漏计。
- 高频数据读取受限的 `/proc`、`/sys` 与固定 ubus 状态。设备流量扫描 conntrack 的缓冲为 1 MiB，行数上限为 8192；截断时不能当作完整统计。日志按需读取，自动刷新只在日志页且由用户开启。
- 不增加 Node/Python/PHP、数据库、常驻图表服务或 Web 包管理器；`/tmp` 是 RAM，不当作无限缓存。状态轮询不能触发 UCI commit 或写 flash。
- CI 需验证目标 ABI、musl 的 `crypt_r` 链接、JSON-C/libuci 链接、镜像 manifest 和 4 MiB kernel 限制；主机单测不能替代交叉编译。
- 实机至少覆盖：原厂/Breed 实际布局核对，WAN DHCP/PPPoE/static，IPv6，双频 Wi-Fi，LAN 改 IP 后重新认证，直接 UCI/service apply 的成功/失败/响应丢失，重启/掉电后的实际配置状态，四会话及过期，来源/CSRF 拒绝，并发写锁，证书指纹与只读策略真实性。
- 维护还须单独验收真实上传/原生镜像校验、备份恢复与回滚失败、排队并发拒绝、watchdog 中断和延迟重启、升级后配置及管理连接；源码派生单元、内存替身、目标链接或旧固件构建均不能代替这些结果。独立账号库仅验收保存/回显，不得据此宣称 VPN 认证或到期控制已接入。

上述验证没有完成前，只能称为开发原型。刷写风险和有限的升级操作说明见 [FLASHING.md](FLASHING.md)。
