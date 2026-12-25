# R3G Lite

面向**小米路由器 3G 第一代（MT7621 / 128 MiB NAND / 256 MiB RAM）**的精简 LEDE 固件工程，使用原创 Tomato 风格管理界面取代 LuCI。

> **当前为开发版本，不能当作已经实机验证的可刷固件。** 本仓库包含界面、C 后端、OpenWrt 包、固定源码配置及 GitHub Actions。完整固件需要在 Linux/Actions 构建，并按测试清单通过真机验收。**不支持 R3G v2**。

**当前保存合同为直接保存：**配置提交后直接执行受限 UCI 写入和有界 service apply/reload，**不创建设备侧 pending、90 秒确认窗口或自动回滚**。旧确认/恢复路径仅为 legacy，不能作为当前保存的保护承诺。当前 Windows Node/Python 回归与完整 MIPS 静态链接已重跑通过；Linux native/sanitizer/chroot、真实 procd、完整固件及真机门槛均未完成，见 [验证记录](docs/VALIDATION.md)。

## 技术选择

| 层级 | 实现 |
| --- | --- |
| 固件基础 | coolsnowwolf/lede，固定 MT7621 已发布构建对应 commit |
| 管理界面 | 原生 HTML / CSS / JavaScript，无前端框架、CDN、字体包或打包器 |
| 管理后端 | C99 + libuci + json-c，单一 CGI；不运行 Node/Python/PHP |
| HTTP 服务 | uhttpd，HTTPS-only，仅绑定管理 LAN IPv4 地址，CGI 并发上限 2 |
| 路由与防火墙 | netifd、dnsmasq、fw4/nftables、IPv6、PPPoE |
| 配置安全 | root 认证、私有会话、CSRF/同源检查、全局配置锁；直接 UCI/service apply，无设备侧确认回滚 |

界面参考 FreshTomato 的经典顶栏、左侧分组导航、紧凑状态表和表单，**不是 FreshTomato 固件移植或官方关联项目**；未复制其带额外限制的 GUI 文件、Logo 或图片。见 [THIRD_PARTY.md](THIRD_PARTY.md)。

### 为什么不是“LEDE 最新稳定分支”

核查日期：2026-12-23。LEDE 当前没有可直接等同于官方 OpenWrt stable 的稳定分支。本工程选择最近的 **MT7621 已发布构建**：

- 发布：`ramips-mt7621-2026.12.19-4.1`
- 主仓库：`02072f4752abbdcea6276c79f284fc016b529fc6`
- 使用的 feeds 同样锁定，详见 [`config/sources.lock.json`](config/sources.lock.json)。

固定源码提高可复现性，不代表本次自定义配置已经稳定。不要把浮动 `master` 或 GitHub 全平台 `/releases/latest` 当成 R3G 稳定版。

## 当前开发范围（不代表目标验收）

- 首次设密、登录/退出、管理员改密。
- 系统/WAN/LAN/内存/连接数、DHCP 租约、浏览器端即时带宽图。
- WAN DHCP / 静态 IPv4 / PPPoE，LAN 地址，WAN IPv6。
- 双频无线：SSID、国家码、频道、启停、WPA2 / WPA2-WPA3 混合。
- DHCP 地址池、静态租约，基本防火墙策略状态及 flow-offload 开关。
- 主机名、时区、系统日志、受控重启。
- `network`、`wifi`、`dhcp`、`vlan`、`ipv6`、`routes`、`dns`、`nat` 及其它可写配置 action 均按直接保存合同维护；watchdog 心跳不代表这些保存具有自动恢复保护。

不提供任意命令终端、Web 刷写、配置导入、VPN、QoS/SQM、USB/NAS 或插件商店。这些没有伪装为可用菜单。带宽历史仅保存在浏览器内存，不持续写 NAND。

主线按用户顺序持续验收：**1. MAC → 2. 每口 VLAN → 3. 独立 IPv6 → 4. 路由表 → 5. 静态路由 → 6. 多 DHCP → 7. IPv4/IPv6 DHCP 黑名单**。路由表/静态路由分开显示；DHCP服务父组包含 DHCP服务器、DHCP静态分配、`DHCP黑名单`、DHCP客户端。客户端按真实租约/静态配置显示 IP、MAC、剩余租期、可核实接口和静态/动态类别，不冒充在线探测；加入/移除静态分配及黑名单的快捷操作只改草稿，点击“保存”才提交。列式表格的表头和内容居中，窄屏保留横向滚动。上述追加 UI 与直接保存合同仍须完成整合复核。

现有 `routes` / `dhcp` / `vlan` / `ipv6` action 的字段边界保持不变：路由接口按 WAN → LAN 1 → 独立 LAN 2 排列，共享 LAN1/LAN2 VID 不产生独立 `r3g_lan2` 端点；租约 `dns:[]` 继承服务 DNS，非空值使用每主机 dnsmasq option 6 tag。黑名单两族均按 `{mac,disabled}` 表示并保留停用项；设备名称仅为遥测关联显示，不加入黑名单写入字段。IPv6 规则约定为 firewall4 DHCPv6 UDP source-MAC，不是 DUID denylist，也不承诺全流量封禁。

DNS 加速与 NAT/端口映射/DMZ 正在集成：已有后端不代表页面或服务已完整验收。dnsmasq 是默认 DNS 路径；SmartDNS 须核实固定包、UCI/init 契约与实际服务。miniupnpd 尚未打包，UPnP 必须显示 unsupported，写入返回 409。

**动态域名（DDNS）**使用独立页面及 `ddns` action 合同，显示 Cloudflare、3322、花生壳、DNSPod、阿里云、自定义六类服务商；显示选项不等于设备支持。固定 packages feed 的 ddns-scripts 2.8.2-58 提供 Cloudflare / 经典 DNSPod 扩展；3322 / 花生壳虽有定义，但使用旧 HTTP 端点，未核实安全传输前保持不可用。**阿里云没有固定包/服务证据，保持 unavailable，写入返回 409。** 所有服务商均须按实际安装的固定文件/服务 fail-closed 核验；凭据只写不读，保存不冒充更新成功。

**当前 Windows 收尾计数：**Node **160/160**、Python **126/126**，完整 MIPS 静态链接通过。静态/mock/source、Windows 主机测试、MIPS 目标链接、Linux/procd、完整固件构建和 R3G v1 硬件验收是不同证据；这些结果不代表设备可用或安全可刷。字段/API 合同见 [设计/API](docs/DESIGN.md)，历史结果与未验证范围见 [验证记录](docs/VALIDATION.md)。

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
2. 先查看 **Tests** 工作流的全部 Node/Python 回归、完整 native C 链接、核心 sanitizer 及固定 chroot 集成结果；也检查固件工作流的静态 checks job。
3. 在 Actions 中手动运行 **R3G v1 checks and manual firmware build** 工作流；push/PR 的静态检查不会编译固件。
4. 下载通过检查的固件和构建元数据；先阅读 [`docs/FLASHING.md`](docs/FLASHING.md)，**不要仅凭文件名就刷写**。

GitHub Actions 尚未在你的仓库执行，本地也没有伪造“编译成功”的固件。

### 生成开发源码包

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
- 普通页面编辑先留在草稿中，离开页面即丢弃；破坏性行删除须确认，点击“保存”直接提交并应用。表格“启用/停用”状态文字是例外：只提交已读取配置基线中的该条状态，不夹带其它草稿，不等待页面保存。
- 保存后**没有 90 秒确认或自动恢复**；超时、断网或失败响应也不能证明设备未写入，不自动重试写入，应重新读取配置与服务状态。改变 LAN IP 后，访问新地址、核验证书并**重新登录**；Cookie、密码、CSRF 不通过 URL 传递。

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
