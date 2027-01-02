# 第三方组件、参考来源与版权

<!-- SPDX-License-Identifier: GPL-2.0-only -->

## 1. 本项目原创部分

R3G Lite 的原创 C CGI、原生 HTML/CSS/JS、集成脚本和文档采用 **GNU GPL version 2 only（`GPL-2.0-only`）**，完整文本见 [LICENSE](LICENSE)。这不将固件镜像中的所有独立组件重新授权为 GPLv2，也不改变其原作者版权。新增原创文件应保留 SPDX 标识，版权署名应使用实际作者/贡献者，不冒用上游身份。

目前为开发版本，构建状态见 [验证记录](docs/VALIDATION.md)。发行前仍须核对实际组件的许可证清单；本文不提供完整固件 SBOM 或发行合规证明。

## 本仓构建源码归档

`vendor/sources/` 保存 fortify-headers 1.1（0BSD）及 libbpf 1.7.0
（LGPL-2.1 / BSD-2-Clause，文件级声明优先）的完整固定源码归档和上游许可证。
来源、完整提交、原始 SHA256、fortify 的 zstd 格式修正及核验范围见
[`vendor/sources/README.md`](vendor/sources/README.md)。两项原归档摘要和
LEDE/feeds 固定提交均未变更；不将第三方源码改授本项目 GPLv2。

## 2. FreshTomato：只参考风格，不复制 GUI

实际调研仓库：

- <https://github.com/FreshTomato-Project/freshtomato-arm>（`arm-master`）
- <https://github.com/FreshTomato-Project/freshtomato-mips>（`mips-master`）

本项目参考标本为 ARM 提交 **`75bcdf2d133b101093383c0b74718d0761653a03`**，提交日期 2026-12-21。它独立于下面的固件源码锁，不是本项目依赖。

| 标本 | 用途 |
| --- | --- |
| [`LICENSE.md`](https://github.com/FreshTomato-Project/freshtomato-arm/blob/75bcdf2d133b101093383c0b74718d0761653a03/LICENSE.md) | 顶层为 GPLv3 文本，不能据此忽略文件级声明 |
| [`www/tomato.js`](https://github.com/FreshTomato-Project/freshtomato-arm/blob/75bcdf2d133b101093383c0b74718d0761653a03/release/src-rt-6.x.4708/router/www/tomato.js) | 研究分类导航，不复制代码 |
| [`www/status-overview.asp`](https://github.com/FreshTomato-Project/freshtomato-arm/blob/75bcdf2d133b101093383c0b74718d0761653a03/release/src-rt-6.x.4708/router/www/status-overview.asp) | 研究系统、端口、WAN、LAN、无线的信息分组 |
| [`www/default.css`](https://github.com/FreshTomato-Project/freshtomato-arm/blob/75bcdf2d133b101093383c0b74718d0761653a03/release/src-rt-6.x.4708/router/www/default.css) | 研究深色导航与浅色内容区、紧凑字段布局，不搬 CSS |
| [`www/bwm-graph.svg`](https://github.com/FreshTomato-Project/freshtomato-arm/blob/75bcdf2d133b101093383c0b74718d0761653a03/release/src-rt-6.x.4708/router/www/bwm-graph.svg) | 核对图表文件受限声明，不引入素材 |

上述 `tomato.js`、`status-overview.asp`、`bwm-graph.svg` 等仍含 Jonathan Zarate 的声明：

> Copyright (C) 2006-2010 Jonathan Zarate
>
> For use with Tomato Firmware only.
> No part of this file may be used without permission.

`admin-access.asp`、`status-data.jsx` 等也有类似声明。因此**不能将 GitHub 的顶层 GPL-3.0 标记当成所有 GUI 文件可直接复用的授权**。未找到足以消除此疑义的明确重新授权，本项目不复制这些文件，也不把去掉文件头后的内容当原创。即使某素材确实只受 GPLv3 约束，也不能未经兼容性判断直接合入本项目的 GPL-2.0-only 代码。

不分发 FreshTomato/Tomato 的 JS、ASP/JSX、主题 CSS、SVG 图表、内嵌字体、Logo、背景图或截取图像素材；不从其展示模拟器或第三方主题站绕道获取相同文件。没有文件头不等于公有领域。当前前端采用系统字体、自有标记及原创绘图，不需要引入上游字体/图片许可证。

参考文档：[界面分类](https://wiki.freshtomato.org/doku.php/documentation)、[Overview](https://wiki.freshtomato.org/doku.php/status-overview)、[主题与管理设置](https://wiki.freshtomato.org/doku.php/admin-access)。仅链接、概括事实，不搬运其页面正文或截图。若日后需要特定素材，须先确认权利人及书面授权，再单独记录来源、版本、许可和修改，不能以致谢替代授权。

建议对外说明：**「界面布局受 FreshTomato 启发；R3G Lite 是独立实现，与 FreshTomato Project 无隶属或背书关系。」** 产品使用自己的名称和标记，不伪称官方 FreshTomato 移植。

## 3. 固件基线和运行依赖

主仓锁定 [`coolsnowwolf/lede@02072f4752abbdcea6276c79f284fc016b529fc6`](https://github.com/coolsnowwolf/lede/tree/02072f4752abbdcea6276c79f284fc016b529fc6)，即 **2026-12-19 release 源码快照**；不是 OpenWrt 主仓同名 release。以下版本来自该快照包定义，发行时仍须以真实 manifest、源包及各文件声明复核。

| 组件 | 本项目关系 | 已核对的许可 / 版本 |
| --- | --- | --- |
| Linux、OpenWrt/LEDE 构建和基础工具 | 固件平台，不是本项目原创 | Linux 以 GPL-2.0-only 为主，其他平台组件按各文件/包许可；不能给整仓套单一结论 |
| JSON-C | CGI 解析与生成 JSON，动态链接 `libjson-c` | MIT；锁定树包版本 0.18，须保留其 `COPYING` 及版权声明 |
| libuci | CGI 的受控 UCI 读写；`-luci` 是链接 UCI 库，不是安装 LuCI | LGPL-2.1；包源提交 `66127cd76c5d0bd46d5a90302cc6110f53a4e2f8` |
| uci CLI | 基础配置/集成工具，与库区分 | CLI 文件为 GPLv2，不应因库的许可而统一标成 LGPL |
| musl libc / crypt 接口 | 标准 C 库、root shadow 密码校验；`-lcrypt` 接口由该 musl 工具链提供 | 1.2.5；MIT 为主，另有历史文件声明，以 musl `COPYRIGHT` 和具体文件为准；无另行引入的 libxcrypt |
| uhttpd | 独立 HTTPS/静态文件/CGI 服务 | ISC；源提交 `ebb92e6b339b88bbc6b76501b6603c52d4887ba1` |
| libustream-openssl | uhttpd TLS 适配，不直接链接至本项目 CGI | ISC；源提交 `99f1c0db5a729f615bc5114b3b52fd8ac8083f34` |
| OpenSSL / openssl-util | TLS 后端与独立证书指纹工具，不直接链接至本项目 CGI | 锁定树为 3.5.9，Apache-2.0；保留上游许可证及适用声明 |
| ubus、libubox、procd、BusyBox 等 | 状态采集、服务监管与基础命令 | 按实际选包逐项核对；libubox 包标 ISC，procd/BusyBox 含 GPLv2 组件，不能从依赖关系推断所有文件相同 |
| SmartDNS | 独立 DNS 服务，不链接至 CGI；不安装 smartdns-ui / DHCP 插件 | 保留固定 feed 的 Release47.1 原归档及 hash，通过本地固定差异采用 PikuZheng `74ea4c730d5cf2849eed5502efec67bb96c254e3` C 核心；`GPL-3.0-or-later`，保留源包 `LICENSE` 和原版权；构建版本 `1.2026.v48.5.23-r3g`，实际包版本以固件 manifest 为准 |
| ddns-scripts、services、Cloudflare / DNSPod 扩展 | 独立 DDNS shell 服务和服务定义；不复制进 CGI | 固定 packages feed 包为 2.8.2-58，包声明 `GPL-2.0`；仍须核对脚本/数据文件的具体声明 |
| curl / libcurl | DDNS、SmartDNS 订阅的独立 HTTPS 客户端及其库，不链接至 CGI | 固定 packages feed 包为 8.15.0-1，包声明 MIT；保留上游 `COPYING`，不能把包构建脚本的 GPLv2 注释误当作 curl 上游许可 |

可复核链接：

- 锁定树包定义：[JSON-C](https://github.com/coolsnowwolf/lede/blob/02072f4752abbdcea6276c79f284fc016b529fc6/package/libs/libjson-c/Makefile)、[UCI](https://github.com/coolsnowwolf/lede/blob/02072f4752abbdcea6276c79f284fc016b529fc6/package/system/uci/Makefile)、[uhttpd](https://github.com/coolsnowwolf/lede/blob/02072f4752abbdcea6276c79f284fc016b529fc6/package/network/services/uhttpd/Makefile)、[musl](https://github.com/coolsnowwolf/lede/blob/02072f4752abbdcea6276c79f284fc016b529fc6/toolchain/musl/common.mk)、[OpenSSL](https://github.com/coolsnowwolf/lede/blob/02072f4752abbdcea6276c79f284fc016b529fc6/package/libs/openssl/Makefile)。
- 上游许可核对：[JSON-C COPYING](https://github.com/json-c/json-c/blob/json-c-0.18-20240915/COPYING)、[UCI 库文件](https://github.com/openwrt/uci/blob/66127cd76c5d0bd46d5a90302cc6110f53a4e2f8/uci.h)、[UCI CLI 文件](https://github.com/openwrt/uci/blob/66127cd76c5d0bd46d5a90302cc6110f53a4e2f8/cli.c)、[musl COPYRIGHT](https://git.musl-libc.org/cgit/musl/tree/COPYRIGHT?h=v1.2.5)。
- 固定 packages feed `96f770111db45309b676bfb672a780ec95ef7091` 的包声明：[SmartDNS](https://github.com/coolsnowwolf/packages/blob/96f770111db45309b676bfb672a780ec95ef7091/net/smartdns/Makefile)、[ddns-scripts](https://github.com/coolsnowwolf/packages/blob/96f770111db45309b676bfb672a780ec95ef7091/net/ddns-scripts/Makefile)、[curl](https://github.com/coolsnowwolf/packages/blob/96f770111db45309b676bfb672a780ec95ef7091/net/curl/Makefile)。这些是源包元数据证据，不是固件 manifest 或完整许可证验收。
- SmartDNS 的固定 C 差异、少量本地修改和改编 init 见 [`package/r3g-ui/smartdns/`](package/r3g-ui/smartdns/README.md)；这些派生文件仍按 SmartDNS 的 GPL-3.0-or-later，不因放在管理包输入目录而改为 GPL-2.0-only，也不链接进 CGI。未复制 Piku 的 WebUI、插件或工作流。
- 离线校验夹具 [`tests/fixtures/odhcpd-pinned.Makefile`](tests/fixtures/odhcpd-pinned.Makefile) 是上述锁定 LEDE 提交的 [odhcpd 包定义](https://github.com/coolsnowwolf/lede/blob/02072f4752abbdcea6276c79f284fc016b529fc6/package/network/services/odhcpd/Makefile) 原样副本，保留 OpenWrt.org 版权与 GPLv2 声明。仅供测试精确配方哈希，不执行此 Makefile；该夹具不是 odhcpd 源码、目标库或固件构建结果。

第三方代码不因动态链接而失去许可证义务；独立进程与镜像聚合也不自动成为本项目的原创代码。尤其不能将 Apache-2.0 的 OpenSSL 代码直接并入或直接链接至没有相应例外的 GPL-2.0-only CGI；当前架构由独立 uhttpd 使用 TLS，CGI 直接链接项限于 libuci、JSON-C 和平台 crypt/libc。

## 4. 发布前清单

- 保存固件 `.config`、feeds 固定提交、全部补丁、目标工具链、包 manifest、镜像摘要与实际第三方源包版本，不以本文件替代逐包核对。
- 为随镜像分发的 MIT、ISC、Apache 等组件保留相应完整许可证、版权及适用 NOTICE；依照 GPL/LGPL 提供对应版本的源码、修改和构建/安装脚本，静态链接情形另查重链接等要求。
- 不能只给一个随时变化的上游首页就声称履行源码提供义务。固件内无线 firmware 等二进制还须核实可再分发许可。
- 若增加前端库、字体、图片或代码片段，先记录精确来源、版本、许可和修改；不因「只有几行」或「GitHub 可见」略过审查。
- 关于/帮助说明保留独立实现、版权、许可证和上游致谢。致谢不授予商标使用权，也不构成上游对本项目的质量或安全背书。

本文为工程合规记录，不替代对具体发行方式的法律审查。

## 5. 只用于行为核对的厂商文档

- [iKuai 路由页面 3.0：NAT规则](https://ikuai8.com/support/ymgn/lyym/wlsz/nat.html)仅作为用户截图中动作命名和厂商文档解释的事实参考；其中“过滤”描述为匹配 IP / 网段不进行 NAT 转发。本项目未复制其页面源码、图像或界面资产，也不据此声称锁定 firewall4 能完整复刻其地址组、接口选择或全部 NAT 作用阶段。
- [iKuai 路由页面 3.0：IP分组](https://ikuai8.com/support/ymgn/lyym/wlsz/cswq/ip.html)仅用于理解截图的“IP分组”指预先建立的地址集合；不表示本项目已经有兼容的地址组管理/API。
