# WAN2 DNS：现有配置与普通双 WAN 解析故障切换

适用设备：小米 R3G 第一代（MT7621，128 MiB NAND，256 MiB RAM），不支持 R3G v2。本文没有固件或实机运行结果。

## 2027-01-01 用户明确收敛的目标（覆盖下方历史方案）

**一条 WAN 断网后，使用路由器 DNS 的设备仍能通过另一条正常 WAN 解析，允许短暂切换等待。** 复用现有共享解析和双 WAN 故障切换；当前架构为 **dnsmasq `port=0` DHCP-only＋PikuZheng/SmartDNS 固定53**，不是 dnsmasq53→SmartDNS6053。不再推进 WAN2 专用解析进程、全机强制锁 WAN2、禁止回退或为此另造事务／生命周期框架。详细边界见 [统一 DNS 故障切换](DNS-SHARED-FAILOVER.zh-CN.md)。

原专用方案及相关未合并候选只保留为历史，不再作为交付待办或普通故障切换前置。下方“历史”章节完整保留旧说明，**不是当前需求或已实现功能**；旧逐上游 AUTO／WAN1／WAN2 扩展方向亦已被固定53指令覆盖，不借恢复资料重新激活。已有合法配置不静默改写，加密保护不降低；用户尚未要求删除 WAN 页 DNS 字段，现有原生配置接线保留。Build195 失败后的维修、重跑和自动跟进已停止，全部 VPN 研发／审阅／采用继续暂停。

## 当前实现：IPv4 地址和原生 DNS 获取方式

- WAN2 的 DHCP、PPPoE、静态 IPv4 共用 `multiwan.dns` 和 `multiwan.peerdns`。手填框默认两行，最多四个不重复、规范格式的公网或 RFC 1918 私有 IPv4 单播地址。API 的 `peerdns` 必须是真正的 JSON 布尔值，拒绝字符串、数字、`null`、数组或对象；GET 也返回布尔值。
- 随「上网设置 → 保存」，显式提交的 `dns[]` 按顺序同时写入 `network.wan2.dns`（原生 netifd 列表）和 `network.wan2.r3g_dns`（项目所有权及回读元数据）；`peerdns` 写成原生 UCI 的 `1` 或 `0`。自动获取只控制协议下发的 DNS，不会清除已保存的手动列表；显式提交手动地址时，即使自动获取开启也会写入原生 `dns`。

| WAN2 IPv4 协议 | 新配置的默认值与手动要求 |
| --- | --- |
| DHCP、PPPoE | 新建默认 `peerdns:true`，可不填手动地址；关闭自动获取时，必须至少有一个有效手动地址。 |
| 静态 IPv4 | 必须为手动 DNS，不接受 `peerdns:true`；新建或编辑 DNS 时必须至少有一个有效手动地址。由既有自动模式切到静态时，须同时明确关闭自动获取，不能把省略解释为自动切换。 |

- 已有受管接口省略 `peerdns` 时保留原值，省略 `dns` 时保留原列表；只有自动获取开启时，才可用显式 `dns:[]` 清空手动地址。旧 `peerdns=0` 且列表为空的配置仍可读取；同一协议下，两字段都省略的无关保存继续保留其原状，不强迫补填或重新启用自动获取。新建、切换协议或显式修改 DNS 字段时，若自动获取关闭，就重新执行手动至少一项的检查。
- **旧 metadata-only 列表不会因无关保存而激活。** 兼容原来只含 `r3g_dns`、没有原生 `dns` 的 `peerdns=0` 接口：两字段均省略时，不补写原生列表；显式提交 `dns`，或明确提交 DNS 获取方式后，才按已校验的有序列表写入原生 `dns`。只读回显仍取 `r3g_dns`。原生列表若存在，必须与元数据逐项、按顺序完全相等；仅有原生列表、内容/顺序不符、类型异常等外部改动不被自动接管，停用 WAN2 时也不能据此删除陌生配置。
- **WAN2 IPv6 不随本次改变。** IPv6 页的 `wan2v6` 手填地址仍只保存在 `network.wan2v6.r3g_dns`，保持 `peerdns=0`，不写原生 `dns`；这些地址尚未接入解析。受管 IPv6 所有权检查也不接受额外的原生 `dns` 列表。

## 原生配置与共享解析服务的边界

- IPv4 的原生 `dns`/`peerdns` 已提交给 netifd 配置路径；这不等于已完成 netifd、运营商下发或真实查询的目标运行验证。原生 netifd 的共享自动 resolver 文件可包含配置 DNS，`peerdns=0` 只排除协议下发的 DNS，并不屏蔽手动 `dns`。
- 当前源码保留固定53架构：dnsmasq 关闭 DNS、保留 DHCP，PikuZheng/SmartDNS 直接监听主 LAN 与本机 53，服务开关／端口／模式不可由页面修改；没有新增 WAN2 专用解析进程，也不恢复 `127.0.0.1#6053` 转发链。SmartDNS 使用 DNS 设置中的自身上游；无显式活动上游时沿用经筛选的 netifd 独立 `/tmp/resolv.conf.d/resolv.conf.auto`，不把路由器本机的 loopback resolver 读作上游，不擅加公共 DNS。
- 多 WAN 仍保留 `network/firewall/dhcp/mwan3` 四包恢复边界，不借本文新增 DNS 事务框架。DNS 页保存不暗改 WAN2 的 DNS 获取方式和地址；需要 WAN1 断开后仍能解析时，须按实际共享服务配置选择可达上游，并分别核实自动上游更新、两向断线切换和路由器本机解析。源码接线不等于这些目标运行结果已通过。
- **未实现、也不再以本工作线推进专线 DNS 出口保护或“全机使用 WAN2 DNS”。** 地址已保存、原生列表已写入、mwan3 健康状态或 procd `running` 均不能单独证明查询实际采用和解析可用。路由器本机与使用路由器 DNS 的客户端分别核实；普通模式允许随可用 WAN 恢复。下方不回退、独立进程和出口门控只属已退役历史，不能再当作当前要求。
- UPnP 的 WAN2 **全天静态例外**及客户端显式选择同一 miniupnpd 进程的 **WAN2 第二服务**属于映射 tuple 合同，不是 DNS 锁线能力；服务与策略不符拒绝、不透明代选，也不能据此宣称 DNS 或双 WAN 数据面已验收。见 [UPnP 映射目标与历史](UPNP-MAPPING-WAN-PLAN.zh-CN.md)。

## 历史设计：专用解析与出口保护（未部署，现已取消推进）

**从本节起至文末均是旧方案审计存档，包含旧接入任务、设计和旧验收清单；不再安排实现，不作为统一 DNS 故障切换或发布的新门禁。**
- 建议显式选择「全机使用 WAN2 自定义 DNS」，默认沿用现有共享 DNS。这个选项影响通过路由器 DNS 服务查询的 LAN、独立 LAN2 和路由器本机应用。保存地址不等于选择出口或服务可用。WAN2 停用时恢复现有共享 DNS 的语义；地址清空与退出 WAN2 DNS 模式须在同一保存中完成。IPv6 WAN2 页已保存的 `wan2v6.r3g_dns` 独立保留，仍不接入本方案；访问本地 DNS 的客户端可使用 IPv6，DNS 的 AAAA 查询也可经 IPv4 上游传输，现有 AAAA 过滤开关继续有效。
- 首版建议把共享上游（运营商自动、共享普通 DNS、SmartDNS 多上游／DoH／代理）与 WAN2 专用上游设为互斥的运行模式。全机 WAN2 模式下，主 dnsmasq 的普通公网递归只有一个本地转发目标，指向 WAN2 专用 dnsmasq。WAN1 设置和 SmartDNS 配置可保留；若现有 SmartDNS 或 DNS 接管开启，先明确提示影响并拒绝同时启用，两个页面都须复核。无需改变 DHCP、LAN 监听、本地域名、租约主机名、DNS 覆盖、AAAA 过滤和主 DNS 的缓存行为。若发现主实例还包含外部的分域上游，先报告冲突；将来若需同时运行 SmartDNS，需另行定义分域、优先级及失败语义。
- WAN2 掉线、暂未获址、上游超时或服务异常时，公网未缓存查询可能失败；不得回退给 WAN1、共享 resolv 文件、共享普通上游或 SmartDNS。只允许使用同一 WAN2 列表中的备用地址。数据流量仍走现有故障切换或负载均衡；DNS 专用服务取 WAN2 的可用地址和路由，mwan3 的 ICMP 健康状态单列，不能当成 DNS 服务检查结果。
- 作用范围止于使用路由器 DNS 的请求。DHCP 选项 6（含静态租约）、IPv6 RA/RDNSS 或设备自填的外部 DNS、应用独立的 DoH/DoT、指定 DNS 服务器的路由器进程均可绕过它。保留管理员原有客户端覆盖，但在 UI 提醒；首版不新增强制接管或对这些客户端承诺 WAN2 DNS。

## 当前源码与接入点

| 位置 | 现状与接入任务 |
| --- | --- |
| [`src/multiwan.inc`](../package/r3g-ui/src/multiwan.inc) 的 `mw_read()`、`mw_request()`、`get_multiwan()`、`mw_network_set()`、`prepare_multiwan()` | 三协议已共用 `dns[]` 与严格布尔 `peerdns`，按上文规则写入原生 DNS 和有序元数据。省略保留、旧空列表及 metadata-only 兼容与新建/编辑校验分别处理；无关保存不激活旧地址。原生配置不是专用 resolver 或逐线出口保证。 |
| [`src/wan2_switch.inc`](../package/r3g-ui/src/wan2_switch.inc) 的 `w2_dns4_owned()`、`w2_owned()`、`w2_ipv6_owned()`、`wan2_port()` | IPv4 列表已检查类型、数量、规范地址、唯一性及原生/元数据的有序一致性；标记字段不能单独证明所有权。IPv6 仍为 `r3g_dns` 元数据、`peerdns=0`，拒绝原生 `dns`。后续专用模式中，DNS 不能指向本机、LAN、其他受管内部网络或本地广播；与 WAN2 网关同值不能一概拒绝，须按实际接口和可达路由验证。DHCP 续租和 PPPoE 重连后仍须重查地址冲突。 |
| [`src/config.c`](../package/r3g-ui/src/config.c) 的 `get_dns()`、`dns_routing_snapshot()`、`prepare_dns()`、`dns_prepare_multiwan()`、`reload_pending()`、`commit_changes()` | 普通 DNS 使用 `server`，受管普通 DNS 在双线下设置 `noresolv`。SmartDNS 模式把主实例指向 `127.0.0.1#6053` 且设置 `noresolv`，其套接字标记 `0x10000000` 由 mwan3 分流。新增 WAN2 模式须区分保存的共享配置与实际转发，避免误读本地转发端口或重置 `noresolv`。 |
| [`files/usr/sbin/r3g-dns-intercept`](../package/r3g-ui/files/usr/sbin/r3g-dns-intercept)、[`files/etc/nftables.d/40-r3g-dns-intercept.nft`](../package/r3g-ui/files/etc/nftables.d/40-r3g-dns-intercept.nft) | 现有接管仅对 SmartDNS、单一 UCI dnsmasq 配置和受管 LAN 的 53 端口生效。后续 WAN2 专用进程须单独注册 procd、使用独立配置；不新增第二个 `config dnsmasq`，也不把现有接管规则当作出口保护。 |
| [`src/multiwan_apply.inc`](../package/r3g-ui/src/multiwan_apply.inc) 的 `set_multiwan()`、`reload_multiwan()`、`mw_readback()`，以及 `config.c` 的回滚、watchdog、boot recovery | 多 WAN 事务保护 `network/firewall/dhcp/mwan3` 四包，现有应用次序为网络、交换机回读、DNS 接管准备、fw4、主 dnsmasq、mwan3、服务回读。若新增持久文件或引入 SmartDNS 写入，需先扩展持久恢复格式及兼容读取。 |
| [`files/www/index.html`](../package/r3g-ui/files/www/index.html) 与 [`files/www/assets/app.js`](../package/r3g-ui/files/www/assets/app.js) 的 `renderMultiwan()`、`collectMultiwan()`、`multiwanChanged()` 和 DNS 页状态 | 当前在上网设置的 WAN2 三种 IPv4 协议下提供 DNS 获取方式与手填字段，静态模式关闭自动获取。后续专用模式才可增加“已选择全机使用”“等待 WAN2”“已核实出口”等状态，当前未实现；配置、mwan3 探针或 procd 的 running 标志不能单独证明 DNS 可达。演示只模拟本地状态，不证明实机联通。 |

## 进程与路由设计（后续，未部署）

1. **进程隔离。** 复用固件已有 `/usr/sbin/dnsmasq`，新增独立 procd 服务实例。固定未占用的高端口，仅绑定 `127.0.0.1`（核实 TCP／UDP 监听均无 IPv4 通配和 IPv6 监听），只转发；配置使用固定路径和严格权限，不读系统 hosts、resolv、共享 `conf-dir`、DHCP／TFTP 配置、租约或钩子。仅生成经复校的 WAN2 DNS 地址；测试缓存关闭以便观察故障后实际查询，首版可只保留主实例的缓存。仅开启需要的协议与资源，不增加软件包依赖，除非目标构建证明现有工具缺能力。
2. **从创建套接字起使用独立 UID。** 包内预留唯一非零 UID/GID，核查全镜像账号冲突，不复用主 dnsmasq 的 `453` 或 `nobody`。在非 jail 的 procd 启动路径传 `user`/`group`，启动服务前验证名称、数值、组、可读配置和无路径注入，再在 `exec` 前用小型无特权启动器复核真实／有效／保存 UID 和 GID 均为预期值。固定 procd [`instance.c`](https://github.com/openwrt/procd/blob/60fdbf00e924fff0a510c4ec31c520d35e69bfe1/service/instance.c#L546-L559) 在非 jail 路径先切身份再执行命令，但[同文件的参数解析](https://github.com/openwrt/procd/blob/60fdbf00e924fff0a510c4ec31c520d35e69bfe1/service/instance.c#L1354-L1371) 在账号找不到时不会拒绝实例。不能依赖 dnsmasq 从 root 降权：nftables `meta skuid` 读取的是套接字文件创建时记录的凭据（Linux `net/netfilter/nft_meta.c`），早期创建的套接字可能仍算作 root。若启用 jail，另验身份通过 ujail 的方式；首次启动、重新启动和 UID 异常都要验证。已知 PID 或进程名不能替代套接字身份。若启动器用 C 实现，在 [`package/r3g-ui/Makefile`](../package/r3g-ui/Makefile) 单列目标，避免被现有 CGI 的 `*.c` 通配纳入。
3. **保护首次路由查询。** 在保留内核本地路由及回环应答后，为专用 UID 配置优先于 mwan3 常规策略的 IPv4 `uidrange` 规则和独占路由表；表中只添加已确认的 WAN2 直连 DNS /32，或经 WAN2 当前网关的 DNS /32 及其所需的链路路由，使用确切的 WAN2 IPv4 源和 `l3_device`。查询无有效路由即返回不可达，使用 WAN2 表中的终止项或独立的 UID 不可达规则强制阻止落入 `main`。端口、目的 IP 或 WAN2 IP 源单独作为选择器会影响其他应用或有串线风险。运行表编号及规则优先级需查重、读回，并纳入归属检查；不借用 mwan3 动态分配的表号，也不把这些 /32 写入主表。DHCP、静态通常是 `eth0.3`；PPPoE 必须以 netifd 实际 `l3_device` 为准，不能用原始 PPPoE VLAN 做 IP 出口。
4. **处理 mwan3 重新查路。** 固定 mwan3 的 `files/lib/mwan3/mwan3-skeleton.nft` 使用 `type route hook output priority mangle + 1`；`mwan3.sh` 的 `mwan3_output` 恢复 conntrack 标记，再执行接口、直连/自定义目标和 `r3g_dns_tcp`/`r3g_dns_udp` 所用的普通 DNS 策略，末尾还可能重置策略位。项目 `130`、`150` 补丁也在这一路径参与处理。`dnsmasq -S IPv4@interface` 可增加套接字级约束；此前源码审查发现 IPv4 UDP 会用 `IP_UNICAST_IF`。Linux 6.18.68 [`ip_route_me_harder()`](https://github.com/gregkh/linux/blob/v6.18.68/net/ipv4/netfilter.c#L21-L53) 重建流键时取 `sk_bound_dev_if` 和包的 mark；没有从套接字填入 `flowi4_uid`，因此单用 `uidrange` 也护不住重新查路。建议在 mwan3 输出分类入口按专用 `skuid` 提前返回，覆盖 conntrack 恢复和后续重写，保持其他流量原样；实际目标生成规则须核实这一顺序。若还有能触发重查的受管链，设计专用包标记及对应的优先路由／不可达规则，按 UID 写入、仅保留指定掩码并检查冲突；需证明与 `0x3f00`、SmartDNS `0x10000000`、VPN `0x04000000`／`0x08000000` 和 NAT 标记互不干扰。
5. **在最终出接口拦截。** 另设默认拒绝专用进程外发的 nftables 保护，按 UID（如有专用标记亦核对）只放行已核实的 WAN2 设备、已许可的 IPv4 目标和 UDP/TCP 53，以及必要的本地回环应答。其他出口、协议、地址一律阻断。校验最后一次可能重查路或改目的地址之后的实际 `oif`；门控使用已核实的设备索引，设备重建后需要再次核对，不能仅凭接口名自动恢复。预期先在 output 检查源和拦截不符流量，再用 postrouting 检查最终出口。对连接应答、TCP 重传、ICMP、分片、内核生成包和无可见套接字的路径逐项证明确实受控；若某条输出路径会丢失身份，须提供可核验的标记延续或更强的隔离，否则不可开放此功能。双层保护不能只靠把 DNS 目标追加到 mwan3 分流规则。测试同一 DNS IP 在 WAN1 与 WAN2 同时可达、同名设备重建、源地址变更、外部静态路由重叠和 fw4/mwan3 重载。

## 启停与回退边界（后续，未部署）

- 启用前，核查已提交的托管配置和主 DNS 实例的有效参数。专用路由与 nftables 拒绝规则先就位，再启动专用进程；先验证账号、规则以及局部监听，再把主 DNS 只指向回环保留端口。允许配置已经提交、WAN2 尚未获址的状态：保护保持关闭，主实例只指向回环目标，界面显示「等待 WAN2」。启动或核验出错时报告失败／恢复状态。禁止静默恢复共享公网 DNS；用户主动切换回共享模式，或现有事务明确回滚到原来的共享配置，才恢复旧有效路径。
- WAN2 接口变化由受限 netifd 事件触发：监听 `ifup`、`ifdown` 和涉及 L3 设备／地址／路由改变的 `ifupdate`，启动时也做全量核对。事件只发出重新核对请求，执行时重新读已提交配置和完整 netifd 运行状态；与 CGI 保存、mwan3/fw4 重载、恢复及 procd 退出串行，忽略过时事件。换地址、换 L3 设备、重拨或修改上游时先关闭出口、停止旧实例并确认套接字退出，再按新状态原子更新允许集合和路由，最后重启。不能假设 dnsmasq 收到 HUP 后会重读完整配置或立即退出旧 TCP 子进程。接入现有 boot recovery 的启动屏障；保护未生效时，procd respawn 也不得把实例启动到可外发状态。
- nftables 更新失败必须保留上一次的拒绝保护，同时停用专用进程，不能先删除有流量的保护链。建议规则在 fw4 独立的项目表维护，明确与 fw4 `flush table inet fw4`、fw4 stop/restart、mwan3 stop/restart 的关系并进行读回；核实停防火墙、升级、重启和 `preinit` 到正式服务之间不存在未保护窗口。停用功能时先停专用进程和所有继承套接字，再清理独占路由和规则；反复调用应幂等。WAN2 的交换机改口、回读及回滚约束仍按现有多 WAN 事务执行。
- **主实例没有第二条公网转发路径。** 有效配置必须同时设 `noresolv=1`、唯一的公网转发目标和适当的 `localuse=1`。检查当前的 UCI `server`／`rev_server`、`serversfile`、默认或每实例 `/etc/dnsmasq*.conf` 及 `confdir`，避免隐藏转发、替换监听或递归环路。保留本地应答；无法明确解析安全范围的外部 include 直接报告冲突。核查主 dnsmasq 的重启是否保留旧缓存或未完成的公网连接：如出口切换须立即生效，用已验证的完整重启并明确缓存过期策略。
- **路由器本机 resolver 是独立边界。** 锁定 LEDE 的 [`dnsmasq.init`](https://github.com/coolsnowwolf/lede/blob/02072f4752abbdcea6276c79f284fc016b529fc6/package/network/services/dnsmasq/files/dnsmasq.init#L1016-L1024) 只有启用默认 `resolvfile` 时才默认开启 `localuse`；`noresolv=1` 不会主动把本机切到回环。其[启动写入逻辑](https://github.com/coolsnowwolf/lede/blob/02072f4752abbdcea6276c79f284fc016b529fc6/package/network/services/dnsmasq/files/dnsmasq.init#L1149-L1159) 可加入 `cachelocal=0` 收集的地址，[停止逻辑](https://github.com/coolsnowwolf/lede/blob/02072f4752abbdcea6276c79f284fc016b529fc6/package/network/services/dnsmasq/files/dnsmasq.init#L1177-L1187) 可将 `/tmp/resolv.conf` 链回 netifd 的自动文件。必须确认 `/etc/resolv.conf` 指向的实际路径，并在所选模式从开机、切换到服务停止期间都只保留回环 nameserver；核实默认 resolver 是否还有 IPv6 `::1`，若保留则须确认它仍进入主实例。可在固定 dnsmasq 的启动／停止路径加入小范围项目钩子，使启用期间保持回环；若不能在目标上证明，暂不开放「全机」选择。不能只在网页保存后临时改写 `/tmp`。退出模式只恢复由项目持有的设置，保留管理员配置。

## 核验和发布顺序

现有原生配置的源码派生、真实库内存回归见 [`tests/test_wan2_peerdns.mjs`](../tests/test_wan2_peerdns.mjs)，不等于生产 CGI、netifd 或解析服务已在目标上运行。以下是**未来专用模式**仍须完成的门槛，不能据文档或字段接线直接开放。

1. **静态及 UI：** 三协议同合同；省略／清空、重复／无效地址、保存／运行状态、策略页保留设置、旧配置读取、DNS 模式互斥与手工 include 冲突。扩充 [`tests/test_dns_multiwan.mjs`](../tests/test_dns_multiwan.mjs)、多 WAN 配置及前端用例。静态断言不能验证出接口。
2. **隔离 Linux：** 生产 CGI、恢复和 watchdog 仅由固定 [`tests/cgi-sandbox.sh`](../tests/cgi-sandbox.sh) wrapper 运行。独立网络命名空间用两条虚拟上行和各自可观测的 DNS，使用固定 dnsmasq、procd、iproute2、nft/内核及应用本地补丁的 mwan3，分别核验普通 UDP、直接 TCP、TC 后 UDP 转 TCP、失败与备用地址、同目的 IP、LAN 覆盖/本机 resolver、并发保存／重载、PPPoE L3 设备变化、账号缺失／冲突和保护规则失败。对照两侧抓包、路由规则、进程身份与 nft 计数；验收标准包含 WAN1 上专用进程查询为零及普通进程分流保持原行为。还须测试 WAN2 无路由和仅有 WAN1 自动 DNS 时，主路由器 DNS 仍无回退。
3. **目标构建和实机单列：** 核对 `USERID`、目标 dnsmasq 2.93-1 功能、固定 procd 版本、必要的 `ip-full`／nft 支持、包安装文件和镜像空间。MIPS 静态链接、完整 LEDE 构建、R3G v1 的 WAN2 DHCP/PPPoE/静态三模式、冷启动／断线／重载抓包分别记录。固定 netifd [`interface-ip.c`](https://github.com/openwrt/netifd/blob/7901e66c5f273bceee8981bc8a0c8b0e60945f60/interface-ip.c#L1562-L1571) 会总是写入配置 DNS 并只按 `no_dns` 排除协议 DNS；未来专用模式须确认最终 `resolv.conf.auto` 无 WAN2 自定义或对端地址，包括 `wan2v6` 及 PPP 派生接口，不能把目前 IPv4 原生列表接线当作已满足该要求。当前 IPv4 字段可说明「已保存并接入 netifd 配置」，IPv6 仍为「仅保存」；专用模式的目标证据完成前，不得提示已启用全机 DNS、专线出口保护或镜像可刷写。
