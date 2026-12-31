# 小米 R3G v1 软件包与默认功能清单

**显式选入 121 个包**，适用于 MT7621、128 MiB NAND、256 MiB 内存的 R3G v1。

统计[构建配置][seed]中的 `CONFIG_PACKAGE_*=y`，不含未选项、BusyBox 子功能和自动补入的依赖。包名表示构建选择；实际安装数量和版本要查同一次构建的固件清单。本文没有提供固件构建、开机或真机测试结果。

## 首次开机：哪些功能默认打开？

以下按**全新配置、首启脚本成功执行**说明。保留旧配置升级时可能不同。“开”指配置要求启用；监听、联网、发放地址及实际转发仍需在设备上核实。库、命令和内核模块没有统一的开机开关。

| 功能 | 默认状态 | 范围、条件与源码依据 |
|---|---|---|
| 有线 LAN | 开 | 两个 LAN 口同属主 LAN，默认静态地址 `192.168.1.1/24`；独立 LAN 2 未建立。见[板级端口][board]、[接口协议][proto]、[配置生成][generate]。 |
| WAN 上网 | 开，自动获取 | WAN 用 DHCP 获取 IPv4；有 IPv6 内核接口时生成 DHCPv6 客户端 `wan6`。是否拿到地址和前缀取决于上游。[接口协议][proto]、[配置生成][generate] |
| LAN DHCPv4 | 开 | dnsmasq 发放，起始偏移 100、最多 150 个、租期 12 小时；WAN 不发放。见 [dhcp.conf][dhcp]。 |
| LAN IPv6 | 有条件开启 | 静态 LAN 且内核提供 IPv6 时，odhcpd 开启 RA、SLAAC 和 DHCPv6 服务；静态前缀委派未提供。[odhcpd.defaults][odhcpd]、[版本锁定][lock] |
| 基础 DNS | 开 | 首启成功后，SmartDNS 固定监听 LAN/本机 53，dnsmasq 仅负责 DHCP。未配置显式上游时沿用 WAN 自动 DNS，不内置新公共 DNS；保存值与运行成功须区分。[固定核心与服务][smart]、[96-r3g-dns][dns] |
| 防火墙和上网转发 | 开 | fw4 基础配置允许 LAN 到 WAN 转发并对 WAN 做 IPv4 地址伪装；WAN 入站和转发默认拒绝，具体放行规则另计。[fw4 基础规则][fw4]、[95-r3g-ui][ui] |
| HTTPS 管理 | 有条件开启 | 仅绑定有效的静态 LAN IPv4 的 443 端口；无合适地址则关闭管理监听。HTTP 管理关闭。[95-r3g-ui][ui] |
| SSH 管理 | 开 | Dropbear 原始配置启用 TCP 22 和密码认证；实际可达范围还受防火墙约束。[dropbear.config][ssh] |
| 时间同步与授时 | 对时开、授时关 | 新装保留 NTP 客户端，同步上游时间；首次启动关闭对外授时。升级或恢复的配置保留，启用授时须绑定管理 LAN。[首启设置](../package/r3g-ui/files/etc/uci-defaults/94-r3g-ntp)、[配置生成][generate]、[sysntpd][ntp] |
| 管理后台任务 | 开 | 开机先检查配置恢复，再启动看门狗和 UPnP 定时检查；定时检查不创建端口映射。[r3g-ui 启动脚本][service] |
| OPKG 软件包签名校验 | 开 | 预置公共源关闭。仅使用与构建和内核 ABI 匹配的签名仓库。[选包配置][seed]、[构建脚本][prepare] |
| 2.4 GHz / 5 GHz Wi-Fi | 关 | 首启脚本将已有无线设备设为 `disabled=1`。首次管理用有线 LAN。[95-r3g-ui][ui] |
| PPPoE 与定时重拨 | 关 | 每分钟检查任务已登记；需另选 PPPoE、启用相应线路计划并满足运行条件才会重拨。[任务登记][cron]、[重拨脚本][redial] |
| WAN2 与多 WAN | 关 | 无默认第二外线。`r3g-mwan3` 的 `globals.enabled=0`，也没有启用的线路。全局开关和至少一条线路都开启后才启动策略路由。[板级端口][board]、[mwan3 配置][mwan]、[启动条件][mwanboot] |
| DoH、DNS 强制接管和订阅过滤 | 按已保存配置 | SmartDNS 服务固定后台开启，但不自动新建 DoH 上游或订阅。强制接管另有开关；本地时间 04:00 仅刷新已启用的名单，更新失败保留旧有效规则。[固定核心与服务][smart]、[管理端检查][cgi]、[计划任务][dns]、[刷新脚本][filter] |
| 动态域名 DDNS | 关 | 默认示例未设 `enabled`，更新脚本按 0 处理。需自行配置服务商和账号。[示例配置][ddns]、[更新脚本][update] |
| UPnP 自动映射 | 关 | `miniupnpd-nftables` 的 `enabled=0`。即使存在启动链接或空规则链，也不能据此认定在映射端口。[upnpd.config][upnp] |
| 手动端口映射、DMZ、连接数限制 | 无预设规则 | 需另行配置。连接数限制没有规则文件时按空规则处理。[fw4 基础规则][fw4]、[管理端检查][cgi]、[限制模板][limits] |
| 软件 / 硬件流量卸载 | 均关 | `flow_offloading=0`、`flow_offloading_hw=0`。fw4 走 `kmod-nft-offload`；`kmod-ipt-offload` 仅保留旧 xtables 接口。未选厂商 `kmod-mediatek-hnat`。[首启配置][ui]、[构建脚本][prepare]、[版本锁定][lock] |
| VPN 与 FRP | 实例均关 | `r3g-vpn` 开机检查已启用的配置文件；全新配置不启动 FRP、PPTP、L2TP、WireGuard、IKEv2 或 IPsec 实例。构建和首启脚本禁用原包的独立自启。[构建脚本][prepare]、[99-r3g-vpn][vpn]、[实例检查][vpnboot] |

[seed]: ../config/r3g.config
[lock]: ../config/sources.lock.json
[prepare]: ../scripts/prepare.sh
[ui]: ../package/r3g-ui/files/etc/uci-defaults/95-r3g-ui
[dns]: ../package/r3g-ui/files/etc/uci-defaults/96-r3g-dns
[cron]: ../package/r3g-ui/files/etc/uci-defaults/98-r3g-pppoe-redial
[redial]: ../package/r3g-ui/files/usr/sbin/r3g-pppoe-redial
[filter]: ../package/r3g-ui/files/usr/sbin/r3g-dns-filter
[service]: ../package/r3g-ui/files/etc/init.d/r3g-ui
[cgi]: ../package/r3g-ui/src/config.c
[vpn]: ../package/r3g-ui/files/etc/uci-defaults/99-r3g-vpn
[vpnboot]: ../package/r3g-ui/files/etc/init.d/r3g-vpn
[mwan]: ../package/r3g-mwan3/files/etc/config/mwan3
[mwanboot]: ../package/r3g-mwan3/patches/100-venci-lifecycle.patch
[limits]: ../package/r3g-ui/files/usr/share/firewall4/templates/r3g-connection-limit.uc
[board]: https://github.com/coolsnowwolf/lede/blob/02072f4752abbdcea6276c79f284fc016b529fc6/target/linux/ramips/mt7621/base-files/etc/board.d/02_network
[proto]: https://github.com/coolsnowwolf/lede/blob/02072f4752abbdcea6276c79f284fc016b529fc6/package/base-files/files/lib/functions/uci-defaults.sh
[generate]: https://github.com/coolsnowwolf/lede/blob/02072f4752abbdcea6276c79f284fc016b529fc6/package/base-files/files/bin/config_generate
[ntp]: https://github.com/coolsnowwolf/lede/blob/02072f4752abbdcea6276c79f284fc016b529fc6/package/utils/busybox/files/sysntpd
[ssh]: https://github.com/coolsnowwolf/lede/blob/02072f4752abbdcea6276c79f284fc016b529fc6/package/network/services/dropbear/files/dropbear.config
[dhcp]: https://github.com/coolsnowwolf/lede/blob/02072f4752abbdcea6276c79f284fc016b529fc6/package/network/services/dnsmasq/files/dhcp.conf
[odhcpd]: https://github.com/coolsnowwolf/lede/blob/02072f4752abbdcea6276c79f284fc016b529fc6/package/network/services/odhcpd/files/odhcpd.defaults
[fw4]: https://github.com/openwrt/firewall4/blob/18fc0ead19faf06b8ce7ec5be84957278e942dfa/root/etc/config/firewall
[smart]: ../package/r3g-ui/smartdns/README.md
[upnp]: https://github.com/coolsnowwolf/packages/blob/96f770111db45309b676bfb672a780ec95ef7091/net/miniupnpd-nftables/files/upnpd.config
[ddns]: https://github.com/coolsnowwolf/packages/blob/96f770111db45309b676bfb672a780ec95ef7091/net/ddns-scripts/files/etc/config/ddns
[update]: https://github.com/coolsnowwolf/packages/blob/96f770111db45309b676bfb672a780ec95ef7091/net/ddns-scripts/files/usr/lib/ddns/dynamic_dns_updater.sh

## 显式选包明细

下表按主要用途归类，每个包只计一次。共用组件可供多个功能调用。

| 包名 | 类别 | 用在何处、提供什么功能 |
|---|---|---|
| `base-files` | 系统与启动 | 根文件系统：提供基础目录、首启配置及升级脚本。 |
| `busybox` | 系统与启动 | 系统脚本：提供命令行工具、计划任务和 NTP 校时程序。 |
| `libc` | 系统与启动 | 用户空间：为本机程序提供 C 标准库和系统调用接口。 |
| `libgcc` | 系统与启动 | 本机程序：提供编译器生成代码所需的运算辅助函数。 |
| `libpthread` | 系统与启动 | strongSwan 等多线程程序：提供线程和同步接口。 |
| `procd` | 系统与启动 | 系统启动：管理服务进程、事件和按配置重启。 |
| `procd-ujail` | 系统与启动 | 服务隔离：为指定进程提供受限的文件和运行环境。 |
| `procd-seccomp` | 系统与启动 | 服务隔离：按服务策略限制进程的系统调用。 |
| `logd` | 系统与启动 | 系统日志：接收并缓存服务及内核日志，供诊断读取。 |
| `urandom-seed` | 系统与启动 | 启动与关机：管理随机种子，帮助初始化随机数池。 |
| `urngd` | 系统与启动 | 系统运行时：采集随机性并补充内核熵池。 |
| `fstools` | 存储与升级 | 启动挂载：管理根文件系统及可写叠加层。 |
| `mtd` | 存储与升级 | 闪存维护：提供原始 MTD 分区的擦写工具。 |
| `fwtool` | 存储与升级 | 固件升级：读取或附加镜像元数据，供升级流程检查。 |
| `ubi-utils` | 存储与升级 | NAND 维护：管理 UBI 设备和逻辑卷。 |
| `uboot-envtools` | 存储与升级 | 引导环境维护：按板级配置读取或写入 U-Boot 环境变量。 |
| `opkg` | 存储与升级 | 软件管理：记录已安装包，处理 IPK 安装、删除与依赖。 |
| `uclient-fetch` | 存储与升级 | 软件源与系统脚本：提供轻量的 HTTP/HTTPS 下载命令。 |
| `r3g-ui` | 管理与安全连接 | VenCI 管理端：提供静态页面、C CGI、配置恢复和定时辅助程序。 |
| `uhttpd` | 管理与安全连接 | 管理 LAN：通过 HTTPS 提供网页并执行 CGI。 |
| `libuci` | 管理与安全连接 | 管理 CGI：用 C 接口读写 UCI 网络及服务配置。 |
| `libjson-c` | 管理与安全连接 | 管理 CGI 和系统工具：解析请求并生成 JSON 响应。 |
| `libustream-openssl` | 管理与安全连接 | uhttpd 等服务：用 OpenSSL 为数据流提供 TLS。 |
| `openssl-util` | 管理与安全连接 | 管理站点：生成本地 HTTPS 证书并读取证书信息。 |
| `ca-bundle` | 管理与安全连接 | 外部 HTTPS 请求：提供验证订阅和域名更新服务器所需的根证书。 |
| `dropbear` | 管理与安全连接 | 命令行管理：提供 SSH 远程登录服务。 |
| `netifd` | 网络与配置接口 | 网络启动与变更：管理设备、逻辑接口、地址和路由。 |
| `ip-full` | 网络与配置接口 | 多 WAN 与 VPN：提供完整版 ip 命令，管理接口、路由和策略规则。 |
| `libnl-tiny` | 网络与配置接口 | ip-full 与路由脚本：通过 Netlink 和内核交换网络信息。 |
| `libbpf` | 网络与配置接口 | ip-full 网络工具：提供访问内核 BPF 对象的库，选入本库不会自动加载策略。 |
| `uci` | 网络与配置接口 | 首启和服务脚本：用命令行查询、修改和提交配置。 |
| `ubus` | 网络与配置接口 | 管理端和脚本：调用本机服务，查询接口与进程状态。 |
| `ubusd` | 网络与配置接口 | 本机服务总线：在 netifd、procd 和客户端之间传递消息。 |
| `jsonfilter` | 网络与配置接口 | VPN 与重拨脚本：从配置文件或接口状态 JSON 中提取字段。 |
| `jshn` | 网络与配置接口 | 多 WAN 等 Shell 脚本：构造和解析 JSON 消息。 |
| `libblobmsg-json` | 网络与配置接口 | jshn 等工具：在 JSON 和系统消息格式之间转换。 |
| `flock` | 网络与配置接口 | 多 WAN 和服务脚本：用文件锁防止并发修改同一状态。 |
| `dnsmasq` | 地址分配与域名 | 主 LAN：分配 IPv4 地址、管理租约；固定 port=0，不提供 DNS。 |
| `odhcpd-ipv6only` | 地址分配与域名 | 局域网 IPv6：发送路由通告并提供 DHCPv6 服务。 |
| `odhcp6c` | 地址分配与域名 | WAN6 客户端：向上游申请 IPv6 地址、前缀和网络参数。 |
| `smartdns` | 地址分配与域名 | 固定后台 DNS：Piku C 核心直接监听 LAN/本机 53，处理上游、缓存和域名过滤。 |
| `ddns-scripts` | 地址分配与域名 | 动态域名：检测出口地址变化并调用服务商更新记录。 |
| `ddns-scripts-services` | 地址分配与域名 | 动态域名：提供服务商定义；仅有 HTTP 定义的服务仍受 HTTPS 策略限制。 |
| `ddns-scripts-cloudflare` | 地址分配与域名 | 动态域名：通过 Cloudflare 接口更新 IPv4 或 IPv6 记录。 |
| `ddns-scripts-dnspod` | 地址分配与域名 | 动态域名：通过 DNSPod 接口更新 IPv4 或 IPv6 记录。 |
| `curl` | 地址分配与域名 | 动态域名与 DNS 名单：向服务商发请求或下载 HTTPS 订阅。 |
| `libcurl` | 地址分配与域名 | curl 命令：提供 HTTP 传输、代理支持和 TLS 接口。 |
| `firewall4` | 防火墙与转发 | 防火墙：把分区、转发、NAT 和项目模板转换为 nftables 规则。 |
| `nftables-json` | 防火墙与转发 | 防火墙及多 WAN：提供 nft 命令，检查、加载规则并支持 JSON 输出。 |
| `kmod-nft-core` | 防火墙与转发 | 内核防火墙：执行 nftables 表、链和基本匹配表达式。 |
| `kmod-nft-nat` | 防火墙与转发 | 内核地址转换：执行 nftables 的源、目的地址转换规则。 |
| `kmod-nf-conntrack` | 防火墙与转发 | 有状态防火墙和 NAT：跟踪连接及双向报文状态。 |
| `kmod-nf-conncount` | 防火墙与转发 | 连接数限制：在内核按指定键统计跟踪中的连接。 |
| `kmod-nft-connlimit` | 防火墙与转发 | 连接数限制：为 nftables 提供 ct count 表达式。 |
| `kmod-nft-offload` | 防火墙与转发 | firewall4 流量卸载：提供 nftables 流表加速接口，默认关闭。 |
| `kmod-ipt-offload` | 防火墙与转发 | 旧 xtables 兼容：保留 xt_FLOWOFFLOAD 模块，fw4 不使用它。 |
| `miniupnpd-nftables` | 防火墙与转发 | UPnP 服务：按访问策略为内网设备建立动态端口映射。 |
| `r3g-mwan3` | 多 WAN 与脚本 | 多 WAN：按线路状态和策略选择出口，使用独立 nftables 表。 |
| `libnetfilter-conntrack` | 多 WAN 与脚本 | 多 WAN 的 mwan3ct 工具：查询和管理内核连接跟踪条目。 |
| `libnfnetlink` | 多 WAN 与脚本 | 连接跟踪库：处理 Netfilter 专用的 Netlink 消息。 |
| `libmnl` | 多 WAN 与脚本 | 多 WAN、UPnP 等组件：构造和解析内核 Netlink 消息。 |
| `kmod-nf-conntrack-netlink` | 多 WAN 与脚本 | 多 WAN：向用户空间开放连接跟踪查询与管理接口。 |
| `kmod-nft-fib` | 多 WAN 与脚本 | 多 WAN 与防火墙：让规则查询路由表，判断报文路径。 |
| `libucode` | 多 WAN 与脚本 | 脚本运行库：提供 ucode 虚拟机和模块接口。 |
| `ucode` | 多 WAN 与脚本 | firewall4 和多 WAN：解释执行规则模板和路由脚本。 |
| `ucode-mod-rtnl` | 多 WAN 与脚本 | 多 WAN：读取路由与接口状态，处理路由变化事件。 |
| `ucode-mod-uloop` | 多 WAN 与脚本 | 多 WAN 监控：给脚本提供定时器和事件循环。 |
| `ucode-mod-uci` | 多 WAN 与脚本 | 防火墙和多 WAN：让脚本读取或修改 UCI 配置。 |
| `ucode-mod-ubus` | 多 WAN 与脚本 | 防火墙和多 WAN：让脚本调用系统服务总线。 |
| `ucode-mod-fs` | 多 WAN 与脚本 | 防火墙和多 WAN：让脚本读取规则、配置和运行状态文件。 |
| `ucode-mod-socket` | 多 WAN 与脚本 | 多 WAN 相关脚本：提供网络套接字操作接口。 |
| `ucode-mod-log` | 多 WAN 与脚本 | 多 WAN 相关脚本：把运行信息和错误写入系统日志。 |
| `ppp` | 拨号与传统隧道 | 宽带拨号与传统 VPN：由 pppd 协商链路、认证和地址。 |
| `ppp-mod-pppoe` | 拨号与传统隧道 | WAN 拨号：让 pppd 在以太网上建立 PPPoE 会话。 |
| `ppp-mod-pptp` | 拨号与传统隧道 | PPTP 隧道：为 pppd 提供 PPTP 通道插件。 |
| `ppp-mod-pppol2tp` | 拨号与传统隧道 | L2TP 隧道：把 pppd 与内核的 PPPoL2TP 通道连接。 |
| `pptpd` | 拨号与传统隧道 | PPTP 服务端：接受远端客户接入并交给 pppd。 |
| `xl2tpd` | 拨号与传统隧道 | L2TP 客户端和服务端：建立并维护隧道及 PPP 会话。 |
| `resolveip` | 拨号与传统隧道 | VPN 连接前：将远端主机名解析为 IP 地址。 |
| `shellsync` | 拨号与传统隧道 | PPP 配套工具：协调多个 Shell 脚本的执行时序。 |
| `kmod-ppp` | 拨号与传统隧道 | 内核拨号层：为 PPPoE、PPTP 和 L2TP 提供通用 PPP 支持。 |
| `kmod-mppe` | 拨号与传统隧道 | PPP 链路：提供 MPPE 数据加密支持。 |
| `kmod-pppox` | 拨号与传统隧道 | 内核隧道层：为多种承载 PPP 的协议提供通用接口。 |
| `kmod-gre` | 拨号与传统隧道 | PPTP 数据传输：提供 GRE 封装支持。 |
| `kmod-pptp` | 拨号与传统隧道 | PPTP 隧道：在内核中处理 PPP 数据通道。 |
| `kmod-l2tp` | 拨号与传统隧道 | L2TP 隧道：管理内核中的隧道和会话。 |
| `kmod-pppol2tp` | 拨号与传统隧道 | L2TP 数据通道：在隧道中收发 PPP 帧。 |
| `coreutils` | VPN 管理与穿透 | VPN 文件检查：提供 GNU 核心工具的基础包，供 stat 子包依赖。 |
| `coreutils-stat` | VPN 管理与穿透 | VPN 启动前：用 stat -c 核对配置文件属主、权限和硬链接数。 |
| `frpc` | VPN 管理与穿透 | FRP 客户端：主动连接中转服务器，转发内网服务。 |
| `frps` | VPN 管理与穿透 | FRP 服务端：接收客户端连接并中转代理流量。 |
| `wireguard-tools` | WireGuard | 隧道管理：用 wg 配置对端、密钥和允许的地址。 |
| `kmod-wireguard` | WireGuard | 内核网络层：创建 WireGuard 接口并收发加密报文。 |
| `kmod-crypto-lib-chacha20poly1305` | WireGuard | WireGuard 数据通道：提供带认证的加密算法。 |
| `kmod-crypto-lib-curve25519` | WireGuard | WireGuard 握手：提供密钥协商所需的曲线运算。 |
| `kmod-udptunnel4` | WireGuard | WireGuard 等隧道：支持通过 IPv4 收发 UDP 封装报文。 |
| `kmod-udptunnel6` | WireGuard | WireGuard 等隧道：支持通过 IPv6 收发 UDP 封装报文。 |
| `strongswan` | IKEv2 与 IPsec | IPsec 套件：提供公共库、基础配置与插件框架。 |
| `strongswan-charon` | IKEv2 与 IPsec | IKEv2 守护进程：协商密钥，建立和维护安全关联。 |
| `strongswan-swanctl` | IKEv2 与 IPsec | IPsec 管理脚本：加载连接和凭据，控制隧道。 |
| `strongswan-mod-vici` | IKEv2 与 IPsec | 本机控制：提供 swanctl 和 charon 的通信接口。 |
| `strongswan-mod-kernel-netlink` | IKEv2 与 IPsec | IPsec 策略：由 charon 向内核安装安全关联和策略。 |
| `strongswan-mod-socket-default` | IKEv2 与 IPsec | IKE 通信：提供收发协商报文的 UDP 套接字。 |
| `strongswan-mod-openssl` | IKEv2 与 IPsec | IKEv2 协商：通过 OpenSSL 提供加密、摘要和密钥交换。 |
| `strongswan-mod-random` | IKEv2 与 IPsec | IKEv2 协商：提供基于系统随机源的随机数。 |
| `strongswan-mod-kdf` | IKEv2 与 IPsec | IKEv2 协商：从共享秘密等输入派生会话密钥。 |
| `kmod-ipsec` | IKEv2 与 IPsec | IPsec 数据通道：提供内核通用安全策略和报文转换支持。 |
| `kmod-ipsec4` | IKEv2 与 IPsec | IPv4 隧道：提供包括 ESP 在内的 IPsec 报文处理。 |
| `kmod-ipsec6` | IKEv2 与 IPsec | IPv6 隧道：提供包括 ESP 在内的 IPsec 报文处理。 |
| `kmod-crypto-gcm` | IKEv2 与 IPsec | IPsec 数据通道：提供 GCM 认证加密模式。 |
| `kmod-crypto-seqiv` | IKEv2 与 IPsec | IPsec 数据通道：为加密报文生成基于序列号的初始化向量。 |
| `kmod-nft-xfrm` | IKEv2 与 IPsec | VPN 防火墙规则：匹配内核 IPsec 策略及请求标识。 |
| `swconfig` | 硬件与无线 | 有线端口：读取和设置交换芯片的端口及 VLAN。 |
| `kmod-mt753x-switch` | 硬件与无线 | 有线交换：驱动 MT753x 交换芯片，配合 swconfig 划分端口。 |
| `kmod-leds-gpio` | 硬件与无线 | 机身指示灯：通过 GPIO 控制 LED。 |
| `kmod-gpio-button-hotplug` | 硬件与无线 | 机身按键：将 GPIO 按键变化交给热插拔脚本处理。 |
| `kmod-mt7603` | 硬件与无线 | 2.4 GHz 无线：驱动 MT7603 系列射频设备。 |
| `kmod-mt76x2` | 硬件与无线 | 5 GHz 无线：驱动 MT76x2 系列射频设备。 |
| `kmod-usb3` | 硬件与无线 | USB 端口：提供 USB 3.0 主控制器支持，不含文件共享服务。 |
| `kmod-usb-ledtrig-usbport` | 硬件与无线 | USB 指示灯：可按端口连接状态触发 LED。 |
| `wpad-openssl` | 硬件与无线 | 无线网络：为接入点和客户端提供 WPA 认证与密钥管理。 |

## 如何核对某次构建

在源码根目录用 Python 3 运行，固件内无需安装 Python。把示例路径替换为同一次构建的固件 `.manifest` 和根文件系统的 `usr/lib/opkg/status`。源码 ZIP 的文件列表和 `profiles.json` 的默认包列表都不能代替固件清单。

```sh
python3 scripts/package-inventory.py --check
python3 scripts/package-inventory.py --manifest path/to/image.manifest
python3 scripts/package-inventory.py --manifest path/to/image.manifest --status path/to/rootfs/usr/lib/opkg/status
```

只传 `--manifest` 时按完整包名比对；同时提供 `--status` 时先核对包名、版本，再按 `ABIVersion` 还原包名。报告单列额外项目和待核对项。完整构建验收另见 [verify-artifacts.py](../scripts/verify-artifacts.py)。

本页由 [package-inventory.py](../scripts/package-inventory.py) 生成。更新选包、中文说明或首启策略后，执行 `python3 scripts/package-inventory.py --write` 重建，再用 `--check` 校验。
