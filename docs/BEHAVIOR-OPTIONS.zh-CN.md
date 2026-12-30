# R3G v1 上网行为管理：方案讨论与规则库核查

2026-12-30（北京时间）｜小米 R3G 第一代，MT7621、256 MiB RAM、128 MiB NAND。仅讨论选型，未接入规则、部署服务、构建固件或实测设备。

**建议先做“按服务域名限制访问”**：优先选 v2fly 的可读分类源，离线挑选少量明确归属的域名，沿用 SmartDNS 黑白名单。需要“孩子的设备晚间禁游戏、其他人照常用”时，优先评估按设备和时段区分 DNS 策略。现有名单全局生效，不能直接满足这个例子。若必须统计应用流量或识别不经过本机 DNS 的连接，再单独评估 OAF；暂不把 nDPI 放进这台路由器的默认转发路径。

## 一、哪些规则近期真的变了

下表为 GitHub 只读快照，查询时间约 **2026-12-29 17:09 UTC**。日期均按 UTC，仓库推送取 `pushed_at`，规则取默认分支指定路径的提交者时间及文件变更。链接固定到相应提交。六个仓库查询时均未归档；单次导入不能证明持续维护。日期只覆盖列出的文件，未验证在线私有库、每条规则的有效期或识别率。

| 项目与仓库推送时间 | 可核实的规则变动（UTC） | 如何理解维护状态 |
|---|---|---|
| [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) · 12-29 08:39 | [2026-12-29 08:38:35 · 4cd51a28](https://github.com/v2fly/domain-list-community/commit/4cd51a28285acfbbc095d6e1d92dd625b9e365f0)：调整广告与遥测分类，更新 TikTok、Twitter、WordPress 等条目。 | 分类源活跃，能逐项审阅。具体服务要另查，例如[国内游戏子表](https://github.com/v2fly/domain-list-community/commit/5e6ae993cf0ccdf1db43514d7feae56e75cb1542)于 2026-12-01 14:51:36 增加多家游戏平台域名。 |
| [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) · 12-29 03:45 | [2026-12-28 14:14:55 · 5cb92435](https://github.com/Loyalsoldier/v2ray-rules-dat/commit/5cb9243501d279413cee4662ed509b34d20fc972)：将 `.wang` 加入直连排除清单。 | 聚合发布和自定义规则均有更新；这是路由分类调整，无法据此判断某款游戏的覆盖率。 |
| [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) · 12-29 04:21 | [2026-12-24 10:56:54 · 1c263215](https://github.com/MetaCubeX/meta-rules-dat/commit/1c2632157e3aa3e80c66d0ac74a9bc620a61e18d)：`patches/cn-remove.txt` 移除十项排除记录。 | 自动构建活跃，提供 GeoSite Lite。[分类配置](https://github.com/MetaCubeX/meta-rules-dat/blob/1c2632157e3aa3e80c66d0ac74a9bc620a61e18d/configs/geosite-lite.yaml)大量引用 v2fly，三家来源有重叠。 |
| [ntop/nDPI](https://github.com/ntop/nDPI) · 12-29 14:17 | `dev` 的[主机名匹配表](https://github.com/ntop/nDPI/commit/36dbf66397d429f9d69d8ff9ff48af66768e5758)于 2026-12-03 10:32:58 扩充 AnyDesk 识别；[生成的地址表](https://github.com/ntop/nDPI/commit/446ae50ac067dcf9e26f49d807ebc5090817cce1)于 2026-11-23 08:21:52 修正 AWS 分类重叠。 | 检测引擎活跃，协议代码还有独立更新。上述提交晚于 [6.0 发布](https://github.com/ntop/nDPI/releases/tag/6.0)（08-28），不能算进该版本。 |
| [destan19/OpenAppFilter](https://github.com/destan19/OpenAppFilter) · 12-02 09:08 | [2026-08-26 08:50:34 · 15b2b27b](https://github.com/destan19/OpenAppFilter/commit/15b2b27ba01ef059c35a29478349246d88a93a55) 新增随包 `feature.bin`；[所查版本](https://github.com/destan19/OpenAppFilter/tree/282ea051b10a4c0ffc67037d631793b655c50b9d/open-app-filter/files)仍是同一文件，2,385 字节，`custom_feature.cfg` 为空。 | 有后续代码维护及 [11-11 发布](https://github.com/destan19/OpenAppFilter/releases/tag/v7.0.2)。只能确认随包文件入库日期；[在线更新](https://github.com/destan19/OpenAppFilter/blob/282ea051b10a4c0ffc67037d631793b655c50b9d/open-app-filter/src/fwx_feature_online.c)另有服务接口，在线库最近规则变动、条数和授权均未确认。 |
| [M-OS 的 OAF 特征库](https://github.com/zxl8888888888/m-os-behavior-management) · 12-17 10:01 | [2026-12-17 10:01:13 · 79fb2d4f](https://github.com/zxl8888888888/m-os-behavior-management/commit/79fb2d4fd5eb5328b9a556e487cff44fb18d7a53) 一次导入源数据和成品；[作者标注](https://github.com/zxl8888888888/m-os-behavior-management/blob/79fb2d4fd5eb5328b9a556e487cff44fb18d7a53/README.md)版本 26.12.08、887 应用、1,466 条域名规则、16 类。 | 只见一次导入，实际编订时间和持续更新频率未知。作者限定识别依据为域名、SNI、HTTP Host；应用数不能换算为完整 DPI 特征数。 |

**判断新鲜度要看选中的分类及其引用。** 例如 [游戏总表](https://github.com/v2fly/domain-list-community/blob/4cd51a28285acfbbc095d6e1d92dd625b9e365f0/data/category-games)只有两个子表引用，[总表修改](https://github.com/v2fly/domain-list-community/commit/e5579f4090bc59a53c3084acd11805a7da06622c)停在 2025-06-05，但国内游戏子表在 2026 年 12 月仍有实质更新。反过来，12-29 的聚合包也不一定包含当天稍晚才合入的变更。应分别记录源提交、所选分类实际增删、产物摘要和设备上次成功刷新时间。

## 二、与 VenCI 的兼容性及代价

基线为[固定 LEDE 与 packages feed](../config/sources.lock.json)、内核 6.18.68、fw4/nftables、[SmartDNS 47.1](https://github.com/coolsnowwolf/packages/blob/96f770111db45309b676bfb672a780ec95ef7091/net/smartdns/Makefile) 和[无 LuCI 的 GPL-2.0-only 管理包](../package/r3g-ui/Makefile)。以下为源码判断。未在 MT7621 上测得 CPU、常驻内存、峰值内存或转发速率。

| 候选 | 可得到的能力和代价 | 授权与选型意见 |
|---|---|---|
| v2fly 精选域名 | 复用现有解析服务，开销集中在名单加载、查询和刷新；不为每条业务连接另建 DPI 状态。按服务筛选，容易排查误伤。 | [MIT](https://github.com/v2fly/domain-list-community/blob/4cd51a28285acfbbc095d6e1d92dd625b9e365f0/LICENSE)，分发保留版权和许可声明。首选。 |
| Loyalsoldier、MetaCubeX | 适合已有 GeoSite 消费端的环境。聚合包还含分流或地域语义，不能把“代理”“境外”直接当成“应阻止”。仅为读库而增加代理核心会占用额外存储和内存。 | 两仓库根许可均为 GPLv3（[Loyalsoldier](https://github.com/Loyalsoldier/v2ray-rules-dat/blob/049bec03da07839e96c9b061f7b51547bd713ee9/LICENSE)、[MetaCubeX](https://github.com/MetaCubeX/meta-rules-dat/blob/1c2632157e3aa3e80c66d0ac74a9bc620a61e18d/LICENSE)）。聚合数据需逐源核对再分发条件；避免直接并入 GPL-2.0-only 源码。作为分类对照。 |
| OpenAppFilter | 最接近成套家长控制。[内核模块](https://github.com/destan19/OpenAppFilter/blob/282ea051b10a4c0ffc67037d631793b655c50b9d/oaf/Makefile)依赖 Netfilter/conntrack，[用户态包](https://github.com/destan19/OpenAppFilter/blob/282ea051b10a4c0ffc67037d631793b655c50b9d/open-app-filter/Makefile)有 Lua、SQLite、curl 等依赖。另需适配 VenCI、核对内核 ABI、双栈、钩子顺序、流状态和统计写入。 | [LICENSE](https://github.com/destan19/OpenAppFilter/blob/282ea051b10a4c0ffc67037d631793b655c50b9d/LICENSE)为 GPLv2，[README](https://github.com/destan19/OpenAppFilter/blob/282ea051b10a4c0ffc67037d631793b655c50b9d/README.md#license)另要求衍生开发保留引用、企业联系授权。先澄清条款及特征库独立分发权。仅作独立候选。 |
| M-OS 库 | 独立维护的 OAF 集成版，作者列出的内核模块对应 6.18.60；不能据此认定兼容本项目或原版 OAF。若只要域名分类，额外安装内核模块的收益有限。 | [库许可](https://github.com/zxl8888888888/m-os-behavior-management/blob/79fb2d4fd5eb5328b9a556e487cff44fb18d7a53/oaf-feature-lib/LICENSE)对代码和文档采用 MIT，生成数据另写个人学习、家庭家长控制和技术研究用途。未确认固件再分发权，暂不随包。 |
| nDPI | [用户态识别库](https://github.com/ntop/nDPI/blob/3f5bcf4098bf27d886adfcd9c46d69ae4362f18c/README.md)，需要额外的流管理、识别服务、策略执行和统计。内存随并发流增加，CPU 受新连接速率影响。更适合资源充裕的独立网关。 | [核心 LGPLv3，部分组件双许可](https://github.com/ntop/nDPI/blob/3f5bcf4098bf27d886adfcd9c46d69ae4362f18c/README.license.md)，商业使用附加组件需另核授权。不能假定可直接链接进现有 CGI。 |

## 三、轻量方案能做多远

1. **全网按服务限制。** 当前 [dnsmasq 转给本机 SmartDNS](../package/r3g-ui/files/usr/sbin/r3g-dns-intercept)，[名单处理器](../package/r3g-ui/files/usr/sbin/r3g-dns-filter)接受逐行 ASCII 域名，命中含子域，白名单优先。黑白名单各最多 4 个 HTTPS 来源、64 个手填域名；单源最多 1 MiB、8,192 条域名记录，合计缓存最多 20,000 条，生成文件最多 4 MiB。刷新时新旧文件、排序和解析内存可能同时存在；这些上限不能当作实测安全容量。
2. **只纳入含义可保留的规则。** [v2fly 格式](https://github.com/v2fly/domain-list-community/blob/4cd51a28285acfbbc095d6e1d92dd625b9e365f0/README.md)含引用、属性筛选、域名后缀、精确域名、关键字和正则。建议路由器外审阅引用与属性后，只保留合适的后缀项，列出被排除的规则。把 `full:` 去掉会错误扩大到子域。像 [哔哩哔哩](https://github.com/v2fly/domain-list-community/blob/4cd51a28285acfbbc095d6e1d92dd625b9e365f0/data/bilibili)还引用游戏、CDN，含支付及其他业务域名，整表阻止会超出“限制视频”的范围。
3. **需要分组时先解决客户端身份。** 现有 dnsmasq 共用缓存，向 `127.0.0.1:6053` 转发后，SmartDNS 通常只看到本机来源。[上游 47.1](https://github.com/pymumu/smartdns/blob/Release47.1/etc/smartdns/smartdns.conf)虽有客户端规则、组和独立监听，现状无法直接按终端套用。可讨论在身份仍可见的入口按[设备组](../package/r3g-ui/files/usr/share/firewall4/templates/r3g-connection-limit.uc)和[时间组](../package/r3g-ui/files/usr/share/firewall4/templates/r3g-schedule.uc)选择隔离的解析策略与缓存，保留本地域名。必须验证组间互不影响、跨时段缓存、IPv6 临时地址和下级路由器隐藏终端 MAC 等情况。
4. **可选增强：域名对应的目的地址集合。** SmartDNS 上游有双栈 nftset 与超时选项。可讨论仅将专用服务地址与源设备组、时间组组合，限制新连接；尚未核验固定包权限、`inet fw4` 写入及重载后的恢复。需要正常 DNS 答案才有地址可收集，同一域名若先被 DNS 拒答，就无法依靠这次查询填充集合。共享地址会误伤，DNS 白名单也无法自动撤销 IP 层阻止。默认避开共享 CDN。

**为什么不能直接订阅整包？** GitHub 当次发布信息显示，[v2fly 的 `dlc.dat`](https://github.com/v2fly/domain-list-community/releases/tag/20261229083857)为 2,462,506 字节；[Loyalsoldier 的 `geosite.dat` 和 `reject-list.txt`](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/tag/202612290344)分别为 12,771,786 和 4,652,912 字节，都超过现有单源限制。[MetaCubeX 滚动发布](https://github.com/MetaCubeX/meta-rules-dat/releases/tag/latest)当次 `geosite-lite.dat` 为 376,440 字节，体积虽小，仍是二进制。当前下载器也不跟随重定向。大小来自发布元数据，不代表运行内存或可用规则数。

## 四、向使用者说明的边界

- **HTTPS、QUIC、ECH**：域名只能提示可能访问的服务。HTTPS 隐藏路径和内容；QUIC/HTTP/3 不能按普通 TCP 会话判断；[ECH](https://www.rfc-editor.org/rfc/rfc9849.html) 可隐藏真实目标主机名。即使识别到服务，也不能可靠区分看视频、聊天、后台预取或实际使用时长。未知连接应保留为未知。
- **加密 DNS 与缓存**：现有接管覆盖受管 LAN 经路由器的普通 TCP/UDP 53 查询。终端直连 DoH、DoT、DoQ、应用内解析、直连 IP、隧道和本地缓存均可能让本机看不到查询。路由器自己使用加密上游时，仍可对收到的查询应用本地策略。DNS 拒答不会中止已建立连接。
- **转发加速**：[Linux flowtable](https://github.com/torvalds/linux/blob/v6.18/Documentation/networking/nf_flowtable.rst) 命中后可绕过常规转发钩子，软件和硬件卸载都要考虑。[现有 fw4 补丁](../patches/firewall4/900-r3g-nat.patch)已有部分禁用条件及 `0x80000000` 标记排除，不能自动覆盖新策略。[OAF 的可选脚本](https://github.com/destan19/OpenAppFilter/blob/282ea051b10a4c0ffc67037d631793b655c50b9d/open-app-filter/files/hnat.sh)在特定条件下会修改全局卸载和 fullcone 设置。禁用加速可能降低吞吐，保留加速又可能漏判或漏计。单纯的本机 DNS 名单不要求逐包检查业务流量。
- **验收依据**：将来如进入验证，先比较原配置与精选名单下的可用内存、刷新峰值、DNS 延时、CPU、双栈吞吐及闪存写入；再核对两个设备组访问同一服务、共享 CDN、时段切换、旧连接、防火墙重载及卸载开关。统计只区分 DNS 命中、实际阻止的新连接和未知流量，默认不留逐人浏览记录。没有真机结果前，不承诺识别率、带宽或可刷写性。
