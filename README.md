# R3G Lite

面向**小米路由器 3G 第一代（MT7621 / 128 MiB NAND / 256 MiB RAM）**的精简 LEDE 固件工程，使用原创 Tomato 风格管理界面 **VENCI（闻西）**。

> **当前为开发版本，不能当作已经实机验证的可刷固件。** 本仓库包含界面、C 后端、OpenWrt 包、固定源码配置及 GitHub Actions。完整固件需要在 Linux/Actions 构建，并按测试清单通过真机验收。**不支持 R3G v2**。

> **2027-01-01 当前边界：** 最新完整 Tests71 和手动 Build235 均失败。按用户最新确认，本轮保持上一轮**仅 WireGuard 禁用并排除打包**的基线，不打包 `wireguard-tools`／`kmod-wireguard`，WG 接口与启动入口拒绝使用，页面仅告知不可用；不彻底删除 WG 源码，不加入 PPTP 禁用，其他协议与共享组件保留。Build235 的实际 fatal 是独立 UPnP 辅助目标链接缺符号；现已补充测试专用 WAN 输入及真实后端辅助链接依赖，保留原 13 个目标与四个原测试，源码审核和有界静态回归通过，但真实完整链接及固件仍待 CI 验证。Tests71 的仅 WG 合同修正保留，旧含 PPTP 禁用候选仅归档、不发布。Build235 未成功，彻底移除 WG 的条件尚未触发。其他 VPN／路由研发、实现审阅和采用仍暂停。历史源供给问题、校验值与 pins 不变，没有完整固件或安全可刷证明；最新状态以 [PROGRESS.md](docs/PROGRESS.md) 为准。

**上网设置共用「保存」。** 多 WAN 改口和策略先提交，回读匹配后再写 WAN1、LAN 或重拨计划。只有 `multiwan` 这一步带四包恢复记录，后续失败可能只保存了第一步。没有设备侧确认倒计时。结果不明确时先重读，保持 WAN2 外线拔除。见[功能与取舍](docs/MULTIWAN-AUDIT.zh-CN.md)、[显式选包及首启状态](docs/PACKAGES.zh-CN.md)、[验证记录](docs/VALIDATION.md)。

## 设置界面截图

以下五图是**此前 Demo（本地演示）的外观快照**，使用 Edge 桌面视口截取；并非本轮维护、账号、表格和保存行为的最新截图，本轮未替换图片。`?demo=1` 使用示例数据，支持的编辑和保存仅影响页面内存，重新加载即重置；维护上传、恢复、升级和独立账号库在 Demo 中禁用。截图仅展示界面；服务是否可用、设置是否生效及固件能否刷写均需另行验证。[本地预览方法](#本地查看界面)。

### DNS 设置

![Demo：DNS 设置，显示 SmartDNS 多上游、双栈优选与局域网强制 DNS 选项](docs/screenshots/dns-settings.png)

### DNS 黑白名单

![Demo：DNS 黑白名单，显示订阅输入和手动域名示例](docs/screenshots/dns-lists.png)

### DHCP 静态分配

![Demo：DHCP 静态分配，显示 IPv4 地址、子网掩码及 DNS 示例](docs/screenshots/dhcp-static.png)

### 端口映射

![Demo：端口映射，显示一条 TCP 映射示例](docs/screenshots/port-forwarding.png)

### 端口 VLAN

![Demo：端口 VLAN，显示 WAN、LAN 1、LAN 2 标签及 LAN 1 配置](docs/screenshots/port-vlan.png)

上传 GitHub 时，将 `docs/screenshots/` 与本 README 一并上传，保留相对目录结构。

## 技术选择

| 层级 | 实现 |
| --- | --- |
| 固件基础 | coolsnowwolf/lede，固定 MT7621 已发布构建对应 commit |
| 管理界面 | 原生 HTML / CSS / JavaScript，无前端框架、CDN、字体包或打包器 |
| 管理后端 | C99 + libuci + json-c，单一 CGI；不运行 Node/Python/PHP |
| HTTP 服务 | uhttpd，HTTPS-only，仅绑定管理 LAN IPv4 地址，CGI 并发上限 2 |
| 路由与防火墙 | netifd、dnsmasq、fw4/nftables、IPv6、PPPoE |
| 配置安全 | root 认证、私有会话、CSRF/同源检查、全局配置锁；多 WAN 独立恢复记录 |

界面参考 FreshTomato 的经典顶栏、左侧分组导航、紧凑状态表和表单，**不是 FreshTomato 固件移植或官方关联项目**；未复制其带额外限制的 GUI 文件、Logo 或图片。见 [THIRD_PARTY.md](THIRD_PARTY.md)。

### 固定的 LEDE 构建基线

核查日期：2026-12-23。LEDE 当前没有可直接等同于官方 OpenWrt stable 的稳定分支。本工程选择最近的 **MT7621 已发布构建**：

- 发布：`ramips-mt7621-2026.12.19-4.1`
- 主仓库：`02072f4752abbdcea6276c79f284fc016b529fc6`
- 使用的 feeds 同样锁定，详见 [`config/sources.lock.json`](config/sources.lock.json)。

固定源码提高可复现性，不代表本次自定义配置已经稳定。不要把浮动 `master` 或 GitHub 全平台 `/releases/latest` 当成 R3G 稳定版。

## 当前开发范围（不代表目标验收）

- 首次设密、登录/退出、管理员改密。
- 系统/WAN/LAN/内存/连接数、DHCP 租约、浏览器端即时带宽图。
- WAN DHCP / 静态 IPv4 / PPPoE，按接入方式采用默认 MTU；PPPoE 可设每日定时重拨。WAN、IPv6 WAN 和 LAN 通告 DNS 均可逐行填写，最多四项。
- WAN2 可占用一个 LAN 口，默认关闭。保留已有 IPv4 主备或按新连接加权均衡；主 LAN 另选一条 IPv6 上联，本轮不扩展双 WAN 策略。WAN2 的 DHCP/PPPoE 新配置默认自动获取 DNS，也可关闭自动获取并填写至少一个手动 IPv4 DNS；静态 IPv4 必须使用手动 DNS。手填框默认两行、最多四项，显式保存的 IPv4 地址写入原生 `dns` 和元数据 `r3g_dns`；WAN2 IPv6 仍只保存 `r3g_dns`。**接入 netifd 配置不等于固定53共享 SmartDNS 已实际采用，更不代表专线 DNS 出口保护或全机专用解析已实现。** 现目标是复用现有多 WAN 故障切换，允许短暂等待，不恢复 WAN2 专用解析工程。详见 [DNS 现状与历史方案](docs/WAN2-DNS.zh-CN.md)。
- 连接数限制按 IPv4、IPv6、MAC 分页，**每族最多 20 条、总计 60 条，包括停用项**；独立设置 TCP/UDP 上限、出口和时间分组，规则原行编辑。新来源为单个 IP、CIDR、有序 IP 范围、单播 MAC，或同类型分组，二选一且不能叠加；旧多地址或地址加分组仅兼容同名、同族、规范化地址顺序和分组均未改变的选择器。MAC 访问规则也在单个 MAC 与 MAC 分组间二选一。
- VPN 与 FRP 默认关闭。VPN 字段上方滑块只改草稿，启停和参数统一由右下“保存”提交并回读；服务端保存或启用时固定允许所选 WAN 入站访问，不再提供单独的允许开关。启用前风险确认、角色/协议互斥及运行时监听冲突检查仍保留。
- 双频无线：SSID、国家码、频道、启停、WPA2 / WPA2-WPA3 混合。
- 多 DHCP 地址池、每池最多四个 IPv4 DNS、静态租约、两族 DHCP 黑名单；基本防火墙策略状态及 flow-offload 开关。
- 主机名、时区、系统日志；维护页的配置备份、上传校验、配置恢复、固件升级及延迟重启已接到真实维护 API。上传不等于执行，提交有机型、摘要和确认检查；维护队列、恢复与升级**尚无 R3G v1 硬件验收结果**，不能当作已验证可刷。白名单备份、管理地址恢复限制和风险见[维护与账号说明](docs/MAINTENANCE-ACCOUNTS.zh-CN.md)。
- 独立账号库 `vpn.accounts` 已支持真实保存，中文显示名称 `name` 与登录账号 `username` 独立；允许非空短弱密码，但拒绝控制字符和非法 UTF-8。**当前 `integrated:false`，尚未接入 VPN 协议认证，开始/到期时间仅为元数据，不限制 VPN 登录。** 管理员 root 仍使用原有 12–128 UTF-8 字节密码政策。详见[账号边界](docs/MAINTENANCE-ACCOUNTS.zh-CN.md#2-独立-vpn-账号库)。
- `network`、`wifi`、`dhcp`、`vlan`、`ipv6`、`routes`、`dns`、`nat` 采用直接保存；watchdog 心跳不代表这些保存具有自动恢复保护。

不提供任意命令终端、任意文件导入、QoS/SQM、USB/NAS 或插件商店。维护页仅接受规定格式的白名单配置备份和通过原生验证的固件，不是任意配置或刷写入口。带宽历史仅保存在浏览器内存，不持续写 NAND。

路由表和静态路由分开显示；演示的 IPv6 路由表包含一条学习到的示例路由。DHCP 服务分为服务器、静态分配、黑名单和客户端。客户端使用租约及静态配置显示 IP、MAC、剩余租期、可核实接口及静态/动态类别；类别不表示在线状态。静态分配、IPv4 DHCP 黑名单和 ARP 绑定的快捷加入即时保存，移除经确认后即时保存。记录表增加连续序号，配置记录的独立中文显示名称放在第二列；只读观测数据不增加可编辑名称，键值详情表不套用记录表结构。显示名称不替换 DHCP ASCII 主机名、DNS 原生域名、稳定 ID 或登录账号。列宽按字段使用百分比分配，长地址保留表级最小宽度，窄屏在表格内部横向滚动；详见[表格名称与保存语义](docs/MAINTENANCE-ACCOUNTS.zh-CN.md#3-表格名称与保存语义)。

共享 VID 或启用 WAN2 时不产生独立 `r3g_lan2` 端点。静态租约的首选、备选 DNS 各填一个 IPv4 地址，两栏留空时通告对应接口的路由器地址。两族 DHCP 黑名单保留停用项和时间分组；设备名只用于显示。IPv6 条目按 DHCPv6 UDP 源 MAC 过滤，DUID 和其他流量不在此功能范围内。

DNS 正在按固定后台架构整合：**dnsmasq `port=0` 仅负责 DHCP，PikuZheng/SmartDNS 直接监听主 LAN 与本机 53**；服务开关、端口和运行模式不开放修改。原 DNS 页面保留上游、缓存、AAAA/双栈、域名覆盖/转发、主 LAN 普通 DNS 强制接管、名单及日志；未指定显式上游时沿用 WAN 自动 DNS，不擅加公共 DNS。**黑、白名单各最多 15 个 HTTPS 订阅，含停用项**，失败保留既有有效规则；04:00 更新及单条刷新复用原下载器。强制接管仅限真实主 LAN 的 TCP/UDP 53，不包含 LAN2、DoH 或 DoT。当前为源码整合，未取得本轮固件或设备运行通过证据。见[固定服务边界](docs/SMARTDNS-FIXED-SERVICE.zh-CN.md)及[三项交付历史](docs/DELIVERY-BUILD-ORDER.zh-CN.md)。

端口映射、DMZ 和自定义 NAT 保留已有按线路配置。UPnP 保留 main 的**单 miniupnpd 进程、映射 tuple（内网 IPv4／协议／内部端口）选线**合同，只约束匹配的应用连接，其余连接保持原分流；默认 WAN1，WAN2 仅支持“映射策略”中的**全天静态例外**，WAN1／WAN2 策略地址不可重叠。客户端必须显式选择同一进程提供的 **WAN2 第二服务**；服务与策略不符会拒绝，不透明代选，不支持同一内网 IP 按不同应用透明分线，同一 tuple 不能跨 WAN。原生链接、生命周期／锁协议和双 WAN 数据面尚未验收，不把源码或 Demo 当作双 WAN 已可用。见[映射选线目标及历史](docs/UPNP-MAPPING-WAN-PLAN.zh-CN.md)。

**动态域名（DDNS）**使用独立页面及 `ddns` action 合同，显示 Cloudflare、3322、花生壳、DNSPod、阿里云、自定义六类服务商；显示选项不等于设备支持。固定 packages feed 的 ddns-scripts 2.8.2-58 提供 Cloudflare / 经典 DNSPod 扩展；3322 / 花生壳虽有定义，但使用旧 HTTP 端点，未核实安全传输前保持不可用。**阿里云没有固定包/服务证据，保持 unavailable，写入返回 409。** 所有服务商均须按实际安装的固定文件/服务 fail-closed 核验；凭据只写不读，保存不冒充更新成功。

本轮改动与增量基线见[12 月 31 日修改报告](docs/CHANGE-REPORT-20261231.zh-CN.md)，维护、账号和列表合同见[维护与账号说明](docs/MAINTENANCE-ACCOUNTS.zh-CN.md)；此前改动记录见 [历史修改报告](docs/CHANGE-REPORT.zh-CN.md)，基础字段与保存行为见 [设计/API](docs/DESIGN.md)，分层测试证据及未验证范围见 [验证记录](docs/VALIDATION.md)。旧截图、旧源码包和旧测试总数不代表当前整合已完成。

## 保留包与依赖边界

保留用户指定的基础包和 dnsmasq、firewall4、odhcpd-ipv6only、odhcp6c、ppp、ppp-mod-pppoe、kmod-ipt-offload；显式使用 **OPKG 而不是当前 LEDE 默认 APK**。

此外必须保留内核、procd/ubus、libuci/libubox、NAND/UBI、MT753x 交换机、MT7603/MT76x2、wpad 等必要依赖，以及本界面的 uhttpd/TLS/json-c。不能把功能清单误当成可启动固件的完整包白名单。

OPKG 和包签名校验保留，但禁用该源码基线默认指向无关发行版的公共软件源；只可使用**完全相同构建/内核 ABI 的签名仓库**。固件下载包不是完整 IPK 仓库，不能混装官方 OpenWrt、ImmortalWrt 或其它 LEDE 的内核模块。

**fw4 使用 `kmod-nft-offload`，不是 `kmod-ipt-offload`。** 两者按要求保留，但不运行旧 firewall3 或重复 NAT 规则。软件/硬件 offload 默认关闭；LEDE 厂商 HNAT、PPPoE 和 IPv6 加速效果需要实测，不承诺开关等同于硬件加速生效。

## 本地查看界面

开发电脑安装 Node.js 22+ 后：

```sh
node scripts/preview.mjs
```

打开 **http://127.0.0.1:8088/?demo=1**。显式演示模式使用虚构数据，**不会控制设备**。不带 `?demo=1` 时必须连接真实 CGI，失败不会自动伪造设备状态。Node 仅用于开发，不进入路由器固件。

## 上传 GitHub 后编译

1. 将本目录内容上传为仓库根目录，包括 `.github/`、`package/`、`config/`、`scripts/`、`tests/`。
2. 在 Actions 手动运行 **Tests**，检查 Node/Python 回归、完整原生 C 链接、核心 sanitizer 及固定 chroot 集成结果；也检查固件工作流的静态 checks job。
3. 在 Actions 中手动运行 **R3G v1 checks and manual firmware build** 工作流；push/PR 的静态检查不会编译固件。
4. 构建及产物校验成功后，工作流自动发布到 **Releases**，标签为 `r3g-v1-dev-运行编号-尝试次数`，标记 **Pre-release**，不替换 Latest 或旧版附件。只发布白名单固件、构建元数据、`verification.json` 和 `SHA256SUMS`；诊断日志仍在 Actions Artifacts，校验后的固件也保留一份 Artifact。
5. 从 Releases 下载固件及对应校验信息；先阅读 [`docs/FLASHING.md`](docs/FLASHING.md)，**结构校验成功不等于实机验收，不要仅凭文件名就刷写**。

发布使用 Actions 自带的 `GITHUB_TOKEN`，无需额外 PAT；仅独立发布 job 请求 `contents: write`，构建与静态检查仍只读。建议先将更新合入默认分支再手动运行；组织策略、标签规则或 GitHub 对非默认分支工作流提交的权限限制都可能阻止发布，失败时不会自动换用更高权限令牌。

每次重新运行使用新标签，同名标签已存在则停止；不会自动覆盖、删除或重试发布。仅重跑发布任务会按 artifact ID 使用先前验证通过的构建结果（Artifact 保留 30 天），不重新编译。上传中断时可能留下不完整的 Release，须人工核对后处理。这里只修改工作流，不代表已在 GitHub 完成发布。

本源码包未提交或推送。此前的 GitHub 构建只覆盖当时的源码；请用本次源码重新构建并验证。

### 生成开发源码包

2026-12-31 本轮仅交付修改、新增文件：`dist/r3g-lite-v1-ui-maintenance-delta-20261231.zip`，保留仓库相对路径，无额外外层目录。差异为 **82 个文件：新增 31、修改 51、删除 0**，未改文件、构建缓存及旧截图不重复打包。须先按顺序叠加 20261230 完整源码、20261231 CI 修复和 Releases 补丁，再覆盖本轮增量；准确包名、基线摘要及风险见[本轮修改报告](docs/CHANGE-REPORT-20261231.zh-CN.md)。先备份自己的改动，不要把增量当作完整源码或固件。

同目录同名 `.manifest.json` 记录新增/修改、逐文件新旧摘要，`.sha256` 记录 ZIP 摘要；归档后的独立完整性核对记录在 `.verification.json`。这些只证明源码交付完整性，不代表 Linux 服务、固件或实机验收。既有包保留，不覆盖历史。下列命令是通用完整开发源码打包方法，不是本轮增量打包命令。

```sh
python3 scripts/package-source.py --output dist/r3g-lite-v1-development-source.zip
```

只收录源码目录、文档、许可证和必要点文件，排除构建缓存/二进制，拒绝覆盖已有包并验证逐文件哈希；同目录生成 manifest 和 SHA-256。打包前先停止编辑并检查真实凭据，脚本不是完整的密钥扫描器。解压后将内容上传到仓库根目录，保留 `.github/` 和 `.gitattributes`；ZIP 是开发源码，不是刷机镜像。

### 本地开发回归

```sh
node tests/run.mjs
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

这些是无设备的静态/mock 回归。Windows 纯 C 核心测试、完整 MIPS 链接检查，以及 Linux 真实库/chroot 入口见 [`tests/README.md`](tests/README.md)。实际执行证据与仍未验证范围见 [`docs/VALIDATION.md`](docs/VALIDATION.md)：**完整 MIPS 链接成功也不等于固件构建或真机通过**。

### Linux 构建

推荐 Ubuntu 24.04，普通用户，预留至少 40–60 GiB 磁盘；完整依赖见构建工作流。

```sh
bash scripts/prepare.sh
bash scripts/build.sh
```

本地和 CI 的固定 fetch/download 均默认 `attempts=0`：只对已识别的瞬态只读网络错误持续退避重试，可随时 **Ctrl+C / TERM** 取消。`R3G_FETCH_ATTEMPTS` / `R3G_DOWNLOAD_ATTEMPTS` 设为正数可限制次数；每次 fetch 限时 300 秒、download 限时 1,200 秒，另有进程停止宽限。

持续重试不取消总期限：本地可用 `R3G_BUILD_TIMEOUT_MINUTES` 设置总时限，CI 构建脚本为 240 分钟，外层 step/job 仍有限时。`tests/host.sh` 的固定 fetch 也使用 `attempts=0`，受 Tests job 总期限约束。校验、证书、认证、配置、未知错误及编译失败直接停止；**配置写入、认证提交、校验失败和编译失败均不自动重试**。不会重置或清理不属于本工程的工作目录。

## 首次使用

- 有线连接 LAN，查询设备实际 LAN 地址后访问 **`https://<LAN-IP>/`**。不提供 HTTP 口令入口，不绑定 WAN 或 IPv6 通配地址。
- 通过独立可信 SSH/串口运行 `r3g-cert-info`，核对浏览器证书 SHA-256 指纹。不要把无条件忽略证书警告当作身份验证。
- 若 root 已有口令，使用现有口令；若确实为空口令，首次设置为 UTF-8 编码 12–128 字节（不是 12 个 Unicode 字符保证）。建议使用更长且独立的随机口令。**没有预设密码**；锁定账户不会自动解锁。
- 无线沿用系统生成的设备能力，首次需要在有线管理界面明确配置，不预置开放热点。
- 普通行编辑、DHCP 服务器启停及 VPN 滑块先留在草稿中，由页面底部／右下“保存”提交；跨页会丢弃未保存草稿。已保存规则表的启停（VPN 除外）、确认删除、DHCP 客户端快捷操作及 DNS 订阅操作即时提交，保留无关草稿。删除已保存的 Wi-Fi 项目前须先处理该页草稿。DNS 黑白名单页底的保存按钮仅提交手填域名。
- 普通配置保存后**没有 90 秒确认或自动恢复**；超时、断网或失败响应也不能证明设备未写入，不自动重试写入，应重新读取配置与服务状态。维护页使用独立的校验、确认和排队流程，响应丢失同样不能重复提交或推断未执行。改变 LAN IP 后，访问新地址、核验证书并**重新登录**；Cookie、密码、CSRF 不通过 URL 传递。

## 项目结构

```text
config/                   固件裁剪配置、源码锁
package/r3g-ui/src/        C CGI、认证、UCI、事务、状态接口
package/r3g-ui/files/www/  原创静态管理界面
scripts/                  准备、构建、验证、静态预览
tests/                    核心/前端/构建回归、完整后端链接、固定隔离夹具
.github/workflows/        测试与手动固件构建
docs/                     架构、安全、测试与硬件刷写边界
```

详细说明：[设计](docs/DESIGN.md) · [安全](docs/SECURITY.md) · [测试](docs/TESTING.md) · [刷写前必读](docs/FLASHING.md)。

本项目原创部分为 GPL-2.0-only。分发完整固件时必须同时履行各上游组件的许可证和对应源码提供义务。
