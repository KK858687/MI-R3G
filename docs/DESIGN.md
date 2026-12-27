# R3G Lite 设计与接口约定

<!-- SPDX-License-Identifier: GPL-2.0-only -->

> **状态：开发原型，待 CI 交叉编译、集成验证和 R3G v1 实机测试。** 本文描述设计约束和接口，不代表固件已经可刷、直接保存/服务应用已经通过 Linux、procd、目标或真机验证，或安全性已经审计。

## 1. 定位、源码和范围

R3G Lite 是面向小米 R3G v1（MT7621、256 MiB RAM、128 MiB NAND）的原创轻量管理界面。原创代码与本文使用 **GPL-2.0-only**，见 [LICENSE](../LICENSE)。它不是 FreshTomato 固件移植，也不是 FreshTomato 官方产品。

固件基线锁定为 `coolsnowwolf/lede` 的 **2026-12-19 release 源码快照**：

- 仓库：<https://github.com/coolsnowwolf/lede>
- 提交：[`02072f4752abbdcea6276c79f284fc016b529fc6`](https://github.com/coolsnowwolf/lede/commit/02072f4752abbdcea6276c79f284fc016b529fc6)
- 目标：`ramips/mt7621`，设备 profile `xiaomi_mi-router-3g`，不是 `xiaomi_mi-router-3g-v2`。

这不是 OpenWrt 主仓的同名发行版，也不是 R3G Lite 的成品发布证明。复现构建还需记录 `.config`、feeds 各提交、补丁、工具链、下载校验和及镜像 manifest；仅固定主仓提交还不够。

| 一期页面 | 实际范围 |
| --- | --- |
| 运行概览、实时流量 | 系统、WAN/LAN、内存、连接跟踪计数、DHCP 租约和接口字节计数；浏览器计算速率；实时设备表只接受真实在线证据 |
| 网络设置 | WAN IPv4 的 DHCP / PPPoE / static，LAN IPv4 地址与掩码，既有 IPv6 上联的启停 |
| 无线网络 | 枚举已有 radio 与绑定 LAN 的 AP；修改受支持的 SSID、安全、密钥、信道和启停设置 |
| DHCP / 静态租约 | LAN 地址池、租期与静态租约；不扩展为任意 dnsmasq 配置编辑器 |
| 防火墙与加速 | 安全策略只读；仅软件、硬件 flow offload 两项可写 |
| 系统设置、日志、重启 | 主机名、说明、时区、root 密码、BusyBox NTP 对时/服务器、有限日志和确认后的重启 |

IPv6 开关不等于完整的静态 IPv6、前缀委派、隧道或路由编辑器。无线配置不创建访客网、STA、mesh 或任意 VLAN。不存在的设备能力应明确提示，不用虚构接口填充。

**一期不包含**固件升级、整机备份导入、VPN、应用商店、任意命令或脚本执行。导航只放可用页面，不放跳转占位或伪菜单；设备端也不能保留对应的通用写入后门。用户要求的 DDNS 服务条目 JSON 导入/导出仅限浏览器本地、字段白名单与无密钥模板，不是整机备份恢复。浏览器下载已读取的日志也不属于配置备份。DNS 加速、NAT、DDNS 页面正在整合；已有后端不等于页面、服务或目标构建已完成。miniupnpd 尚未打包，不得显示虚构的运行状态。

当前七项主线功能保持为 **1. MAC → 2. 每口 VLAN → 3. 独立 IPv6 → 4. 路由表 → 5. 静态路由 → 6. 多 DHCP → 7. IPv4/IPv6 DHCP 黑名单**。它们的 UI、API、表格/行行为、前端逻辑、C handler 与静态/mock 回归均按本合同维护；这不等于配置写入、目标服务或硬件行为已完成，仍须完成 Linux/procd、固件与真机门槛。

### 1.1 后续扩展规划：多 WAN（未实现）

**当前 R3G v1 主线仍是单 WAN。** 现有 `network.wan` 只描述一个上联；当前没有多 WAN 菜单、API action、配置字段或运行服务。以下是未来版本的边界草案，不是现状、接口承诺或实现证明。在实现、目标构建和 R3G v1 实机验收之前，禁止显示多 WAN 菜单、占位页面、假按钮或伪造成员/健康状态。

- **数据模型与兼容性：** 未来若新增 API，必须使用明确版本的成员模型（建议返回/提交 `wan.members[]`，每项有稳定 `id`、逻辑接口、协议、启用状态及有界的优先级/权重；敏感凭据仍只写入且不回显），并把 `wan.policy`、`wan.rules[]`、成员 `health` 配置与只读运行状态分开。规则只允许有限的来源/目的网段、协议/端口和成员选择，不提供任意命令、脚本或探测 URL。现有 `network.wan` 保持原有单 WAN GET/POST 语义；没有成员数组时必须等价于一个成员，迁移不得静默删除、改名或把该对象强行解释成数组，旧配置、导入导出和直接保存语义必须可保留。多 WAN 只可通过显式版本/迁移启用，歧义配置应拒绝。
- **策略与健康：** `policy` 至少明确 `failover` 与 `load_balance` 模式、成员优先级/权重和按连接的持久性；不能默认逐包分流或让策略绕过返回路径。健康检查须有固定上限的目标、间隔、超时及连续成功/失败阈值，状态与配置分离，失败/恢复切换可解释且不能仅凭链路亮灭宣称互联网可用。健康探测不得访问管理面、开放任意外部目标或写 flash。
- **路由、NAT、防火墙、DNS：** 每个成员的默认路由/策略路由表和规则必须显式、有限且可冲突校验，不能暗改现有静态路由 API。NAT 出口和连接跟踪必须与选定成员一致；端口映射、DMZ 等入站规则必须明确绑定成员，不能因切换自动扩大暴露面，也不能自动引入 UPnP。每个上联仍处于受限 WAN 防火墙边界，策略路由不能绕过 input/forward 默认拒绝。DNS 必须定义成员上游、故障切换及 LAN 下发的一致语义，不能变成开放解析器或把不可达/未验证的上游伪报成功。
- **资源与安全：** 方案须适配 R3G v1 的 256 MiB RAM、128 MiB NAND、最多 2 个 CGI 并发及现有 HTTPS/LAN/会话/CSRF/固定 argv 边界；成员、规则、探测目标、状态和日志都必须有界，不增加 Node/Python、数据库、云服务或无界常驻守护进程。运行状态优先留在 RAM，避免按探测频率写 flash；配置变更必须复用现有全局锁并走直接 UCI/service apply，不能引入设备侧 90 秒确认/回滚，健康探测不能成为写配置或重试写入的入口。
- **前置证据：** 至少要有匹配的 LEDE/feeds 目标包和完整链接/镜像证据，真实核对 R3G v1 的第二上联拓扑、VLAN/交换机物理映射及服务支持；随后在目标上验证 DHCP、PPPoE、static 成员，故障/恢复阈值、failover、按连接 load-balance、路由回程、NAT/端口映射/DMZ、fw4 规则、DNS 上游和 IPv4/IPv6 行为。真机还须覆盖拔线/断电/重启/恢复、已有连接与新连接、WAN 入站与管理面隔离、资源峰值和长时间运行。任一门槛缺失都只能保持“未实现/未验证”，不能从静态或 mock 检查推出多 WAN 可用。

## 2. 风格参考与原创边界

参考 FreshTomato 的左侧分类导航、紧凑两列字段、分节状态表和明确的保存/刷新区；实现自己的响应式 HTML/CSS/JS，不复刻整套页面或品牌。系统信息与网络信息分组展示，load average 明确标为 1 / 5 / 15 分钟，不能当成 CPU 百分比；DHCP 租约数也不能当成全部在线设备数。

路由表以 IPv4 / IPv6 横向标签切换只读表格，静态路由编辑分开为独立页面；DHCP 服务实例用横向标签切换，静态分配与名为 **`DHCP黑名单`**（标题中无空格）的 IPv4 DHCP / IPv6 DHCPv6 黑名单为独立子页面。每个 MAC 黑名单项有启用/停用规则选择器；停用时仍保留配置条目，仅禁用对应防火墙规则。端口 VLAN 标签按 WAN、LAN 1、LAN 2 排列；静态路由接口使用依据 VLAN 配置产生的 WAN、LAN 1、独立 LAN 2 选择项，保留 API 字段 `interface`。LAN 1 / LAN 2 只有在端口启用且 VID 不同、代表独立 routed LAN2 时才提供独立 `r3g_lan2`；共用 VID 时，两口须使用同一管理 IPv4/掩码，不另造 LAN2 DHCP / 路由端点。独立 IPv6 页面分别显示 WAN 和 LAN 启用项。上述子页面继续复用 `routes`、`dhcp`、`vlan`、`ipv6` 配置 action，不增加 CGI action。当前执行证据按 [VALIDATION.md](VALIDATION.md) 的源码快照记录；合同测试不代表设备运行或 DHCP/VLAN/IPv6 实际行为。

配置行的启停不是单独的数据列：静态路由、静态租约、两族 DHCP 黑名单、ARP 绑定和端口映射均将真实配置启停控制放在“操作”列；纯运行/在线状态（如 DHCP 客户端类别、流量在线、DDNS 更新结果）保持只读数据，不混作开关。静态租约表显示 `设备名称、MAC 地址、IPv4 地址、子网掩码、首选DNS、备选DNS、操作`；空掩码表示继承对应 LAN DHCP server。租约 DNS API仍为最多三个有序地址，首项显示首选，其余地址放入备选列，不丢旧配置。dnsmasq 用独立托管 host tag 下发 DHCP option 1；只允许有效连续 IPv4 mask /1–/30、不宽于 LAN DHCP server mask，且租约地址和 LAN DHCP server 地址必须同属显式掩码的网络；冲突的外部按 tag option 1 拒绝写入。此选项仅影响匹配客户端的 DHCP 参数，不改变路由器接口掩码或创建额外 DHCP scope。

所有配置启停按钮点击后立即提交并 apply/reload；已有配置行的破坏性删除先显示明确 **“确认删除”** 对话框，确认后立即提交，不再依赖页面底部“保存”。即时动作从最近一次成功读取的配置基线只修改/删除一个稳定标识目标，不得提交同页其它未保存草稿；网络请求不得自动重试，超时结果须提示重新读取核验。新建且从未提交到设备的行删除只在本地移除。普通输入编辑、添加新行及明确仍属草稿的客户端加入操作继续在点底部“保存”后提交；普通页面离开丢弃这些草稿，不进入设备侧 pending 或确认/回滚流程。

当前追加 UI 合同（实现/回归仍在整合）：导航以 **DHCP服务** 为父组，包含 DHCP服务器、DHCP静态分配、DHCP黑名单、DHCP客户端。客户端表显示 IP、MAC、剩余租期、实际可核实的接口及静态/动态类别；类别不是在线状态。已有“移除静态分配 / 移除黑名单 / 移除 ARP 绑定”快捷动作须二次确认并即时提交目标删除；加入静态分配、加入黑名单仍为草稿，点击“保存”才提交。列标题式数据表的表头与下方内容均相对各自单元格居中，表格铺满面板可用宽度，列向两侧展开；窄屏横向滚动而不挤坏内容。表头与行使用相同真实列结构，不再用 CSS 伪元素补造列。普通设置表单与键值详情不因此变成居中的数据网格。

### NTP、实时流量、网络唤醒与 ARP 绑定

- 系统设置中的 NTP 只使用固定 BusyBox `sysntpd` 能力合同。服务器下拉框只有 `ntp.aliyun.com`、`ntp.tencent.com`、`ntp.ntsc.ac.cn` 和“自定义”；只有选择自定义时显示地址输入，服务器列表最多四条。立即对时使用固定 `/usr/sbin/ntpd -n -q -p ...`，只有真实退出码为 0 才返回 `synced:true`；LAN-only NTP server 只有在已核实 LAN 后才可用。未核实能力、接口、服务监听或同步状态时显示不可用/未知。
- 左侧导航保留 **实时流量**；页内横向标签为 **IPV4流量**、**IPV6流量** 和接口流量/曲线。IPv4/IPv6 设备表都使用 8 个实际列：设备名称、对应地址、MAC地址、上行速度、下行速度、TCP/UDP连接数、今日流量、在线时长。IPv4 行需有当前 ARP 邻居或 conntrack 证据；MAC 只从当前邻居读取，DHCP 租约名称不能冒充确认名称。IPv6 行只在精确 `dhcp.ipv6leases` `/128` 本地租约地址与完整当前 conntrack TCP/UDP 元组相交时产生；远端 conntrack peer 不得标记为本地在线设备。后端 status 对象区分 available、empty、unavailable、truncated、parse_failure。conntrack 当前字节计数不是日累计值，方向无法证明时字节数为 null；速率、今日流量、在线时长无可信来源时均显示未知，不补造历史。接口曲线保持第三个横向标签。
- 网络唤醒只显示启用的 LAN DHCP 静态分配主机，不把普通租约加入目标表；界面不展示 IPv4 地址列，IP 仍可保留在 API 中用于身份与安全校验。每行的在线状态为 `true`、`false` 或 JSON `null`：只有当前 ARP/conntrack 观测才可生成布尔值，证据缺失保持未知；`sent:true` 仅表示固定 LAN 广播 magic packet 的一次 `sendto` 成功，不表示目标设备已经开机。页面提供逐行“立即唤醒”，不自动重试。
- ARP 绑定使用固定 netifd `/etc/config/network` `config neighbor`，接口选项直接来自端口 VLAN 拓扑：`lan1` 映射 `lan`，只有启用且 VID 独立的 `lan2` 映射 `r3g_lan2`；共享 LAN2 不重复，WAN 永不作为选项。后端按对应静态 VLAN 子网校验 IPv4，保留外部 neighbor；唯一模式要求 IP/MAC 一对一，普通模式允许同 MAC 多 IP。该功能不宣称全网 ARP 防欺骗。
- DHCP客户端 ARP 按钮按当前绑定状态显示“加入ARP绑定”或“移除ARP绑定”，匹配需基于可核实的接口/IP/MAC，而不是仅按设备名称。加入使用真实客户端 IPv4/MAC 与已确认的 `lan`/`r3g_lan2` 接口，默认 `mode=normal`；用户明确要求加入直接提交完整 ARP 配置，不弹普通确认；仅遇重复/冲突时弹窗。移除保留破坏性操作确认。其它已存在绑定必须先读取并保留，失败/超时不得自动重试。
- 点击任一主导航页面后，页面在视图切换成功时调用 `window.scrollTo(0, 0)`；同一页面再次点击也回到顶部，浏览器不支持该 API 时不阻断导航。该交互不代表配置或服务已应用。

DHCP 黑名单表追加只读 `设备名称` 显示列：名称按 MAC 从同一 `status.clients` 结果关联，未知或没有名称显示 `—`，不把名称加入后端 `{mac,disabled}` 黑名单字段。DHCP客户端黑名单快捷操作按有效草稿中对应 IPv4 MAC 规则显示“加入黑名单”或“移除黑名单”；移除需确认，均只改草稿。客户端静态分配和黑名单的操作单元格保留固定宽度与稳定按钮顺序，文案变化不得造成列横移。

状态列中的“启用/停用”是单条状态控制，不是普通文本编辑：静态路由、DHCP静态分配、DHCP黑名单等列式表格使用可键盘操作的文字按钮；启用显示默认文字色，停用显示蓝色。点击后从最近一次成功读取的完整配置基线定位该行，只修改对应 `enabled` / `disabled` 字段并立即 POST 该 action；不得携带其它未保存编辑，不等待右下角“保存”，不创建 pending。删除仍须二次确认；普通协议、地址族和服务商选择框不受此规则影响。

### 动态域名（DDNS，追加主线）

新增独立 `ddns` 配置页面，表格列与截图同类：选择、序号、名称、服务商、域名、解析设置、解析网卡、MAC、更新结果、操作。支持的显示 provider 固定为 Cloudflare、3322、花生壳、DNSPod、阿里云、自定义；显示列表不等于目标包已安装。固定 packages feed 的 ddns-scripts 2.8.2-58 源码证据包含 base `3322.org` 与 `oray.com`，但它们的 JSON 定义使用 HTTP，未证明兼容的验证 HTTPS 端点前不可发送凭据或标记安全可用。Cloudflare 和经典 DNSPod 分别由 `ddns-scripts-cloudflare`、`ddns-scripts-dnspod` 扩展提供。当前没有固定 feed 的 Aliyun 服务证据，故必须显示“不可用”并返回 409，不可写入或伪造更新结果。

DDNS API（落地前合同）应保持 C99/libuci/json-c 和固定文件/argv边界：

- `GET /cgi-bin/r3g-api?action=ddns` 使用 `available`、`providers[]` 能力对象、`interfaces[]` 和最多八条 `services[]` 的统一合同；返回凭据存在标志，绝不返回账户、密码、token、完整自定义 URL 或其它 secret。不能把自造的 UCI `r3g_last_*` 字段或服务 reload 退出码作为更新证据；没有已核实遥测时结果为 unknown/unavailable。
- `POST ddns` 只接受最多 8 个服务和白名单 provider 字段；secret/密码/token 仅允许写入，字段省略保留现有 secret，显式 clear 才清除。自定义只能使用受限 HTTPS 更新 URL/既有 ddns-scripts 替换变量，不接受脚本、命令、路径、任意 header 或 shell 元字符。
- 服务商能力由固定核心脚本、`/etc/init.d/ddns`、`/usr/share/ddns/default/<固定服务>.json`、扩展、curl/CA 等 fail-closed 核验；缺包/缺协议返回 unavailable 409，不能把页面按钮当成已支持。成功保存使用直接 UCI/service apply，更新结果只有真实 ddns 状态或明确错误，不产生虚构成功日志。
- DDNS 使用 `config service`，只修改/删除 `r3g_managed=1` 的服务，保留外部及默认停用占位配置；重载前必须拒绝会触发任意脚本的不安全活动外部服务。地址来源固定 `ip_source=network`、`ip_network=wan|wan6`，与家族相符；MAC/设备只读且不可核实时留空。UCI 明文凭据须限制文件权限；页面空输入保留已有值，不回填。
- Cloudflare/经典 DNSPod 的 `domain` 使用原生 `host@zone`（根记录为 `@zone`），另设 `lookup_host` 为完整 FQDN，不通过“第一个点”猜测区域。DNSPod v3 不冒充经典扩展。自定义模式须移除 `service_name`，只写受限 HTTPS `update_url` 和支持的 `[DOMAIN]` / `[IP]` / 凭据占位符，不使用无效的 `%h` 等替代语法。

DDNS 页面采用条目列表与单条新增/编辑表单，并按参考图提供导入/导出按钮；文件只在浏览器本地操作，导出为有界版本化 JSON 模板且不含任何 secret，导入严格校验后只加入页面草稿、不自动 POST。没有条目时不读取或轮询更新状态。表格/表单 UI 本身不证明服务商可用或更新成功。

### DNS 域名解析覆盖

- 独立 `overrides[]` 表达 `{domain,ip}`，与 SmartDNS 域名转发 `rules[]` 完全分开。每条记录由 dnsmasq `config domain` 及 `name`/`ip` 表示，最多 32 条；仅由本页的 `r3g_managed=1` 标记项可编辑/删除，外部项保留。域名和 IPv4/IPv6 单播地址均严格校验；重复域名或无法安全判断的外部冲突 fail-closed。
- DNS 覆盖改变的是 DNS 查询答案，不是 HTTP 反向代理；浏览器的 HTTP 请求不被此功能转发。可与 dnsmasq 原生解析路径共存；保存仍走有界 DHCP 配置写入与 DNS 服务 apply，不能从界面状态推出目标服务已经运行。
- SmartDNS 多上游与 DoH 模式最多配置 4 个不同上游；多上游必须是有效 unicast IPv4/IPv6，DoH 必须是 HTTPS endpoint。旧 `primary`/`secondary` 配置要兼容读取；空备用项不发送，重复项前后端均拒绝。原生 UDP 与代理模式不因这项请求扩大上游数。

### Wi-Fi 多 SSID、双频合一与 AP MAC 过滤

- `wifi` 只管理已有 2.4/5 GHz radio 上的 LAN AP；每个频段最多 4 个 AP。`combined[]` 仅可把一对现有 2.4 GHz/5 GHz AP 关联为一组，并同步 SSID、安全类型、口令和启停状态；不得复制/虚构无线设备或把其它频段伪装成双频支持。
- 已保存 SSID 删除是独立的 removal-only POST，不与普通 `radios`/`combined` 草稿混发：`{remove_interfaces:[stable_wifi_iface_id]}` 只删除一个未配对、GET 返回 `removable:true` 的受支持 LAN AP；`{remove_combined:[stable_r3g_pair_id]}` 只删除该 pair 精确核验的 2.4 GHz 与 5 GHz 两个 AP，不是解除配对。两种请求每次只能提交一种且只能携带该字段；过期/重复/非 LAN/非 2.4/5 GHz、pair 成员走 standalone 路径、未知 UCI 字段或不安全类型均拒绝并不产生删除副作用。保存的删除须确认、基线无未保存 Wi-Fi 草稿并在请求/确认后复核稳定 ID；新建未保存单频/双频行确认后仅本地移除，pair 本地移除保留其底层 AP 与其它草稿并压缩显示序号。GET 的 `removable` 必须为严格布尔能力值；普通编辑仍走保存。
- 每个 AP 的黑/白名单仅使用无线 UCI 原生 `macfilter=allow|deny|disable` 与 `maclist[]`，单列表最多 64 个唯一单播 MAC。当前没有可靠的固定运行时可依据每周/时段调度名单，故 `macfilter_schedule_available=false`，不得在界面宣称时间策略已生效。信号强度/发射功率、工作模式、频宽能力如果没有固定 R3G v1 无线驱动证据，只能报告 unavailable 并保留未经管理的旧值，不得暴露可写的伪选项。

IPv6 设置页的 WAN IPv6 与 LAN IPv6/RA 以同一 `ipv6` 配置表单内的横向标签切换；默认 WAN IPv6。切换只改变可见面板，不拆分 GET/POST、不复制表单，也不改变直接保存合同。截图式 IPv6 prefix static assignment 不属于当前实现，UI/API 必须保持 unavailable/拒绝写入：锁定 odhcpd 原生静态 host 依赖 DUID/IAID + hostid，不能用 link-local 地址及 WAN 线路字段表示静态 per-client delegated prefix；用户已正式延期该能力。构建保留 odhcpd 精确 pinned source provenance，但不引入未经安全验证的本地 patch/helper。

NAT 左侧父菜单包含 NAT规则、端口映射、DMZ主机、UPnP 四个二级视图。端口映射对应现有托管 `firewall redirect` DNAT 清单 `nat.rules[]`；该清单不可改作通用 NAT 策略。NAT规则是另一类有序策略，参考截图字段包括动作（过滤/源地址NAT/目的地址NAT）、接口及源/目的地址条件；其 UCI/API schema 与可执行语义须独立于 `rules[]`。截图中的“过滤”依据参考设备厂商文档是源 NAT 豁免，不是防火墙丢弃，亦不能外推为跳过 DNAT。锁定 firewall4 对通用 `config nat` 源/目的地址条件仅支持单值；其地址组不接受原生 `nat.ipset`，接口字段与截图的 ingress/egress selector 也不完全等价。因此地址列表、反向匹配、地址组以及任意入口等字段必须由有真实、可证明映射的实现支持；不满足时显示不可用并拒绝写入，不能展开规则来伪装集合逻辑。实现前必须核验列表逻辑、空集合、取反、过滤作用阶段、SNAT 转换地址和出口区域限制。DMZ 仍使用 `dmz:{enabled,host}`。UPnP 需要真实安装并核验 miniupnpd 才可写/显示运行状态；当前构建没有 miniupnpd-nftables，GET 必须返回 unsupported，POST 返回 409。菜单不代表服务已实现。

只读路由表保持每行 7 列：IPv4 为 `协议、目标地址、子网掩码、距离、优先级、网关、接口`，IPv6 为 `协议、目标地址、前缀长度、距离、优先级、网关、接口`。拆分只改变显示，API 仍返回 `target` 与 `mask`；空表行也占 7 列，不能保留旧组合单元格或旧 colspan。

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

外部进程只允许后端固定的绝对程序路径和独立 argv，经 `execve()` 调用，限制时间与输出。不使用 `system()`、`popen()`、`sh -c`，不把用户输入拼成 UCI 路径、程序名、服务名、文件名或 ubus 方法。正常配置写入使用 libuci，不提供通用 UCI 或 ubus 代理。

## 4. 认证、会话和锁

认证对象是系统 `/etc/shadow` 的 **root 正常密码**，使用平台 `crypt(3)` / `crypt_r(3)` 校验，链接 `-lcrypt`；在此 musl 工具链中密码接口由 musl libc 提供，不要求另外安装 libxcrypt，也不自制浏览器密码协议。

- 不内置、不展示默认密码。仅 root 密码字段确实为空时允许首次设密；空密码不能直接登录，`!` / `*` 锁定账户不能被「首次设密」自动解锁。无法读取 shadow 或不支持其格式时拒绝认证，不降级绕过。
- 首次设密、改密按后端校验：12–128 **字节**，不含冒号、NUL 或控制字符，两次一致。已有密码登录不套用新密码的最小长度要求。改密还须验证当前密码，并废止旧会话。
- 最多 **4 个有效会话**，新会话超额时淘汰最久未活动者；服务端闲置超时 **900 秒**，绝对寿命 **8 小时（28,800 秒）**，绝对期限不随访问延长。后端闲置按有效请求计算；前端另按用户交互闲置主动退出，避免状态轮询无限续期。
- 会话仅存 `/tmp/r3g-ui/sessions`，目录 `0700`、文件 `0600`，重启失效。Cookie 为 `R3G_SESSION`，`Secure; HttpOnly; SameSite=Strict; Path=/`，不设置跨主机 Domain。密码和 CSRF 不写 localStorage，不放 URL，不回填已保存密钥。
- 登录/设密采用有界的来源与全局失败限流。认证后的 POST 另需会话 CSRF；自定义请求头不是认证凭据，不能替代密码或 CSRF。
- 项目内会话更新、直接配置提交和 watchdog 共用 **`/var/lock/r3g-ui.lock` 单个全局配置锁**。获取失败应返回忙，不阻塞整个服务。watchdog 另持独立 POSIX `fcntl` 进程 lease，仅用于验证健康心跳的拥有者，不是第二套配置锁。shadow 更新还遵守系统密码文件锁。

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

JSON API 返回 `application/json; charset=utf-8`、`Cache-Control: no-store`；使用正确的 HTTP 状态码。POST 必须为 JSON 对象，`Content-Type: application/json`、`X-R3G-Request: 1`，认证后再带 `X-CSRF-Token`，浏览器使用同源凭据。请求体上限 **16,384 字节**，拒绝重复键、NUL、错误类型、超深结构及未知配置字段；前端校验只用于交互，不能代替服务端校验。

| 方法 / action | 请求与返回摘要 |
| --- | --- |
| GET `session` | 允许未登录；返回 `authenticated`、`needs_password`、`csrf`、`timeout`；未认证不返回有效 CSRF |
| POST `login` / `setup` | 分别为 `{password}`、`{password, confirm}`；成功建立会话并返回会话描述 |
| POST `logout` / `password` | 退出；或 `{current, password, confirm}` 改密并轮换会话 |
| GET `status` | 返回系统及接口只读状态，不修改网络或确认事务 |
| GET / POST `network` | `wan`、`lan`、`ipv6` 对象，新增 `wan.macaddr`、`lan.macaddr`；校验后直接 UCI/service apply，返回直接成功或失败，不建立 pending |
| GET / POST `wifi` | GET 返回 `radios[].interfaces[].removable` 与 `combined[].removable` 严格布尔能力；普通 POST 为 `radios[]`/`combined[]` 草稿，另支持单独的 `remove_interfaces:[stable_iface_id]` 或 `remove_combined:[stable_pair_id]` 定点删除；校验后直接 UCI/service apply，不建立 pending |
| GET / POST `dhcp` | 保留 `start`、`limit`、`leasetime`、`disabled`、`leases[]`，新增 `servers[]`、`blacklist`；校验后直接 UCI/service apply，不建立 pending |
| GET / POST `vlan` | R3G v1 `swconfig` 的受限 VLAN 配置；物理端口标识为 `lan1`、`lan2`、`wan`；校验后直接 UCI/service apply，不建立 pending |
| GET / POST `ipv6` | WAN 与 LAN 分开的 IPv6 配置字段；校验后直接 UCI/service apply，不建立 pending |
| GET / POST `routes` | GET 返回 IPv4/IPv6 路由表；POST 管理静态路由；校验后直接 UCI/service apply，不建立 pending |
| GET / POST `nat` | 已有后端；管理 WAN→LAN IPv4 `rules[]`、`dmz:{enabled,host}`；只修改受管理 redirect，校验后直接 UCI/service apply。当前 `upnp` 只读返回 unsupported，写入返回 409 |
| GET / POST `dns` | DNS 模式与受管理规则（以实际落地字段为准）；校验后直接 UCI/service apply，不建立 pending；SmartDNS 可用性须由目标依赖和服务证据决定 |
| GET / POST `firewall` | 读取策略摘要；只允许写 `flow_offloading`、`flow_offloading_hw`；校验后直接 UCI/service apply，不建立 pending |
| GET / POST `system` | `hostname`、`description`、`timezone`、`zonename`；不接受任意 UCI 选项；校验后直接 UCI/service apply，不建立 pending |
| GET `logs` | `{lines:[...]}`，有界日志，按纯文本显示 |
| GET `apply.status` / POST `apply.confirm` / `apply.revert` | 旧 90 秒 pending/确认/回滚接口，不属于当前直接保存合同；新页面不得调用。若旧后端仍识别，只能作为 legacy 兼容路径记录，不得据此宣称当前保存有回滚保护 |
| POST `reboot` | `{}`，只排队受控重启；直接保存合同不存在待确认网络事务，重启结果仍须按目标/procd 实测 |

独立 `dns` action 正在整合；已有 `network`、DHCP server 和租约中的 `dns` 字段仍按上文既有 IP 地址/主机覆盖语义处理，不等于 SmartDNS 模式。DNS 配置保存按直接 UCI/service apply 处理，不建立 pending；构建依赖、模式和实际服务状态须按落地代码及实跑结果同步，不能从页面选项推出服务已生效。没有独立 `upnp` action；未打包 miniupnpd 时必须明确 unavailable。

关键字段约定：

- `network.wan.proto` 仅为 `dhcp` / `pppoe` / `static`；DNS 为 IP 地址数组。PPPoE 密码读取仅提供 `password_set`，写入密码留空保留，明确 `password_clear` 才清除。`lan` 为 `ipaddr`、`netmask`；当前网络 action 的 `ipv6` 仅为既有上联启停字段，不替代后续独立 `ipv6` action。
- Wi-Fi 返回 `id`、`band`、`channel`、`htmode`、`country`、`disabled` 及 AP 信息；SSID、加密模式和密钥必须通过后端白名单与设备配置检查。读取只给 `key_set`，不返回明文密钥。POST radio 只接受 `id/channel/country/disabled/interfaces`，AP 只接受 `id/ssid/encryption/key/disabled`；`band`、`htmode`、`key_set` 和 WAN 的 `password_set` 等只读字段不能原样回传。
- `leases[]` 项为 `id`、`name`、`mac`、`ip`，最多 64 条受管理静态租约。地址池、网关、广播地址、重复 MAC/IP 及子网关系均须验证。
- 后续网络合同：`network.wan.macaddr` 与 `network.lan.macaddr` 是分别读取/写入的 MAC clone 字段；非空值须为合法单播 MAC，WAN 与 LAN clone 值不得相同。现有 WAN static IPv4 与 LAN 子网重叠检查继续生效，不能因 clone 字段而绕过。
- VLAN 合同仅针对 **小米 R3G v1 / MT7621 / swconfig**；面向管理 API 的物理端口名固定为 `lan1`、`lan2`、`wan`，不得把 R3G v2、DSA 端口名或未核验的交换机编号套入该映射。启用 LAN 1 必须有有效管理 IPv4/掩码；LAN 1 与 LAN 2 只有在 VID 相同且两者 IPv4/掩码相同（LAN 2 可留空以继承 LAN 1）时才是同一 LAN。启用的独立 LAN 2 VID 必须有自己的有效 IPv4/掩码与网络接口，并加入现有 LAN 防火墙 zone；若 LAN 2 已有活动 DHCP 服务，变更其子网或禁用/合并 VLAN 前必须先调整或停用 DHCP。共享 VID 不创建独立 `r3g_lan2` 服务端点。静态路由/DHCP 可选接口只来自当前启用的 WAN、LAN 1 和独立 LAN 2；端口启用/VID 变更后仍须做设备验证。CPU/tagged VLAN 映射须以 v1 板级配置和逐口实测核对，不能从上述三个物理名称反推端口编号。
- 独立 IPv6 action 必须分别表达 `wan` 与 `lan` 的字段；改动其中一侧不能隐式改写另一侧。具体叶字段由后端实现和测试逐项同步，不以一个总开关伪装成独立配置。
- 路由表 GET 的 `ipv4`、`ipv6` 均为运行路由数组，每项按只读表字段提供 `{protocol,target,mask,distance,metric,gateway,interface}`；另可带 `routes[]` 作为已管理静态路由的编辑列表（含稳定 `id`、`family`、目标字段与启用状态）。POST 使用 `routes:[{family,target,mask,gateway,metric,interface,enabled}]`；编辑已有受管理项时可附带 GET 返回的 `id`，新建项不需要 id。不能把 GET 的只读 `protocol` / `distance` 字段误当成可写字段。`interface` 仍是同一 API 字段，配置页以当前已启用的 WAN、LAN 1、独立 LAN 2 VLAN 产生选择项；共享 VID 的 LAN 2 不出现独立 `r3g_lan2` 选择。服务端还要校验逻辑接口存在并与当前 VLAN 启用/共享状态相符。
- DHCP 保留既有顶层池字段及 `leases[]`，并添加 `servers:[{id,interface,ipaddr,netmask,gateway,dns,start,limit,leasetime,disabled}]`，每台服务器分别配置接口、地址/掩码、网关、DNS、池范围、租期与启停。`leases[]` 项为 `{id,name,mac,ip,netmask,disabled,dns}`；租约 `netmask` 空字符串表示继承对应 DHCP server 的掩码；显式值由独立主机 tag 发 DHCP option 1，并受同 subnet 与不宽于 DHCP server 的边界限制，不能改变 router interface / 创建额外 DHCP scope。租约 `dns` 为空数组表示继承对应 DHCP 服务的 DNS，非空覆盖才使用该主机单独 DNS。C 配置层为每主机 DNS option 6 使用独立 tag，清空覆盖会移除专用 tag/恢复继承；mask 与 DNS tag 必须分别拥有/移除，不覆盖外部 tag 选项。固定 LEDE commit `02072f4752abbdcea6276c79f284fc016b529fc6` 所用 dnsmasq 2.93 源归档 SHA-256 `0c00d4e5c97c8306e5fb932b348b34269c9c29a0e7df0e8e82958b407092bc19` 已做只读源码检查：`src/dhcp-common.c` 的 `option_filter()` 按客户端 tag 过滤 DHCP options；这是源码机制依据，不是目标 dnsmasq 运行/实际客户端验收。新增 `blacklist:{ipv4:[{mac,disabled}],ipv6:[{mac,disabled}]}`；IPv4/IPv6 两类条目都按 MAC 表示，**不提供 DUID denylist**。黑名单页面按地址族切换，每项的规则状态选择“启用 / 停用”；停用项仍保留配置，并使对应 firewall4 规则保持配置但禁用，不等于删除该条目。IPv6 黑名单由 firewall4 的 DHCPv6 UDP 规则按源 MAC 匹配；必须测试生成的规则与实际拒绝行为，不能仅验证 UCI 字段保存。
- `status` 的 `uptime` 为秒、`localtime` 为 Unix 秒；内存和接口计数为字节，`load[]` 是已换算的负载值。`wan` / `lan` 地址为数组；`clients[]` 是 DHCP 租约和已配置静态保留项，不是在线探测。客户端项沿用 `ip`、`mac`、`name`、`expires`，追加 `interface` 与 `status=static|dynamic`。接口只能来自可核实的 DHCP 服务/子网；无法判断时返回空字符串、页面显示 `—`。静态匹配不把租期变成永久：有运行租约时保留真实 Unix 秒 `expires`；只有静态配置而无运行租约时返回 `expires:null`、页面显示 `—`；仅真实租约值 `0` 表示无限期。日志实现当前限制最近 150 行、总读取缓冲约 32 KiB，不能把前端显示上限当成服务端可供数量。
- offload 开关只代表请求配置，不证明加速已生效。尤其不能承诺它控制了此 LEDE 树的厂商 MTK HNAT 路径；内核、驱动、netfilter 和协议支持须分别实测。硬件卸载要求软件卸载开启，可能影响流量统计与其他转发功能。
- 防火墙策略摘要不等于完整运行时规则审计，服务开机启用不等于当前运行正常。发布前必须核对返回的 WAN 策略与真实 UCI/规则，不能用固定的「安全」文字替代检测。

401 应退回登录；403 不自动绕过来源或 CSRF；409 处理配置并发/字段冲突或不支持的功能，不表示 pending；429 等待限流；503 显示忙或服务不可用。前端不得因超时自动重发配置写入，或假定失败响应意味着设备绝未提交；应重新读取配置和服务状态。直接 UCI/service apply 不是 Linux、procd、目标固件或硬件验收，也不是安全刷写保证。

## 6. 配置保存与启动恢复边界

### 直接保存（当前合同）

`network`、`wifi`、`dhcp`、`vlan`、`ipv6`、`routes`、`dns`、`nat` 以及其它可写配置 action 的保存均采用直接提交：

1. 后端取得全局锁，完成字段、跨字段和当前配置校验；非法请求或明确冲突在写入前返回错误，不产生配置或服务副作用。
2. 合法请求直接写入允许的 UCI 包，并在请求的有界执行范围内调用固定的网络、无线、DHCP、firewall、路由或管理监听 service apply/reload；响应必须报告直接应用的成功或失败。
3. 不创建设备侧 pending、令牌、倒计时、90 秒确认窗口、持久回滚快照或自动 confirm/revert。超时、断网、服务失败、重启或掉电不触发浏览器或设备自动回滚；出现部分应用时必须如实报告并由后续诊断/人工恢复处理。
4. 前端保存按钮是直接写入入口；破坏性行删除仍先要求 UI “确认删除”，确认只修改页面草稿。取消删除不标脏、不发送请求；普通离开页面直接丢弃未保存草稿。

直接 UCI/service apply 只描述保存动作的协议合同，不证明 Linux、procd、目标固件、真实服务、分区/闪存或 R3G v1 硬件行为已经验证，也不构成安全刷写结论。旧 `apply.status`、`apply.confirm`、`apply.revert` 和 90 秒 pending/恢复路径均为 **legacy / not applicable**；旧实现、旧测试或旧报告不得作为当前直接保存已通过的证据。

### watchdog 心跳与身份

`/tmp/r3g-ui/watchdog.json` 使用严格 JSON，version 1 **恰有五个键**：`version`（整数 1）、`pid`、`instance`（64 个小写十六进制字符的进程实例标识）、`sequence`、`updated_ms`（单调时钟毫秒）。文件须为本机 root 属主、`0600`、单硬链接普通文件，长度大于 0 且小于 1,024 字节；不接受 FIFO、符号链接或坏格式。

watchdog 在 `/tmp/r3g-ui/watchdog.lock` 持有独立、不可由 exec 继承的 POSIX `fcntl` 写 lease；读者用 **`F_GETLK` 返回的拥有者 PID** 对应心跳 `pid`，而不是仅检查 PID 存活或匿名 flock 忙碌。心跳须不在未来且不旧于 **3 秒**，再用最长 **2.5 秒**探测确认相同 PID/instance 的 `sequence` 和 `updated_ms` 都前进；直接保存不创建 pending，也不以旧快照/事务作为健康证明。

watchdog 只在自身处于可报告的 idle 状态时发布 ready 心跳；启动故障或自身异常时不应伪造健康。直接配置保存不因 90 秒 pending 而暂停或获得回滚保护；此心跳只能描述进程健康，不能证明 UCI/service apply、procd 或硬件行为，也不是对其它 root 程序的权限隔离。

### 启动恢复屏障

`r3g-ui` 的 **`START=18`** 只规定排序；真实 procd/rc.common 启动和服务首次读配置仍须单独验收。旧 `--recover`、持久回滚资料和 recover-only 循环属于旧 guarded-save 路径，不是当前直接保存合同；不能借旧源码或静态顺序核对宣称保存失败会自动恢复。

固定 procd 提交 **`60fdbf00e924fff0a510c4ec31c520d35e69bfe1`** 的 `rcS.c` 经只读核对：boot 队列串行执行，未设 boot task timeout；这是保持脚本未返回以阻挡后续串行 network/uhttpd 的**静态设计依据，不是真实 procd 运行证据**。单靠较小 `START` 或退出非零不成立；该屏障也**不阻挡任意异步配置读取者**。真实 rc.common/procd 的失败、持续失败和恢复成功路径仍须单独验收。

直接保存不等于双固件、刷机回滚、救砖或掉电保护。overlay 损坏、闪存写入失败、服务重载中断及其他 root 工具同时改配置仍可能造成旧、新或部分应用状态，必须通过 Linux/procd、目标构建和 R3G v1 真机分别验收。当前文档已移除设备侧 90 秒保存流程；生产后端、前端和测试是否已经同步到直接保存合同仍需以实际源码/重跑结果确认。七项主线以及 DNS/NAT 的静态或 mock 检查不证明目标 UCI、swconfig、fw4、procd、路由、DHCP 或服务行为已通过。当前执行范围见 [VALIDATION.md](VALIDATION.md)。

## 7. 资源约束与发布门槛

- uhttpd 的动态请求并发设为 **2**（`max_requests`）；这不是「整机只运行两个进程」，不含 watchdog、静态连接及短时服务 worker。连接数、CGI 执行时间、外部命令输出另设上限。
- 概览继续使用 5 秒状态轮询；实时流量页面使用横向标签，默认显示“设备实时流量”，该页每 3 秒读取一次当前状态并暂停于隐藏、离线、写入或已有请求期间，不重叠请求。设备表只显示后端明确标记为当前在线且有在线证据的设备，不把 DHCP 租约或静态/动态分类当作在线状态；没有可靠来源的日流量、在线时长显示未知，不造数据。上行/下行由相邻的真实累计计数计算为 KB/s，TCP/UDP 为当前可核实连接数。接口曲线只保留浏览器最近约 5 分钟的有界样本，不在路由器维护每 IP 历史数据库；接口计数可能重复，卸载后也可能漏计。
- 高频数据直接读有限的 `/proc`、`/sys` 与固定 ubus 状态，避免管道进程和全量 conntrack 扫描。日志按需读取，自动刷新只在日志页且由用户开启。
- 不增加 Node/Python/PHP、数据库、常驻图表服务或 Web 包管理器；`/tmp` 是 RAM，不当作无限缓存。状态轮询不能触发 UCI commit 或写 flash。
- CI 需验证目标 ABI、musl 的 `crypt_r` 链接、JSON-C/libuci 链接、镜像 manifest 和 4 MiB kernel 限制；主机单测不能替代交叉编译。
- 实机至少覆盖：原厂/Breed 实际布局核对，WAN DHCP/PPPoE/static，IPv6，双频 Wi-Fi，LAN 改 IP 后重新认证，直接 UCI/service apply 的成功/失败/响应丢失，重启/掉电后的实际配置状态，四会话及过期，来源/CSRF 拒绝，并发写锁，证书指纹与只读策略真实性。

上述验证没有完成前，只能称为开发原型。刷写风险和有限的升级操作说明见 [FLASHING.md](FLASHING.md)。
