# R3G v1 刷写前核验与恢复准备

<!-- SPDX-License-Identifier: GPL-2.0-only -->

> **R3G Lite 仍为开发版本；本文不能证明任何镜像可在实机上安全刷写。** 当前构建和测试结果见 [验证记录](VALIDATION.md)。以下是硬件核对和未来已验证镜像的操作边界，不是原厂首次刷入或 Breed 改分区教程。

## 1. 第一步：先保存资料，准备恢复

**如有 WAN2，恢复出厂、进入救援环境或不保留配置升级前，先物理拔掉 WAN2 外网线。** 默认两个 LAN 口在同一管理网，复位后上游设备可能直接接入内网。用剩余 LAN 口管理，核实 VLAN、端口角色和防火墙并重新完成 WAN2 配置后才接回；回滚、启动或改口结果不清楚时保持拔除。

在任何刷写、bootloader 改动或配置迁移之前：

1. 将设备标签、硬件修订、当前固件版本、分区记录、启动日志、bootloader 类型/版本和实际启动偏移保存到电脑。记录当前 LAN 地址、PPPoE 等必要配置；秘密资料离线保管，不贴到公开 issue。
2. 使用与这台设备实际 NAND/分区匹配的只读工具保存重要分区，尤其是 **factory / EEPROM、Bootloader、Config、Bdata**；有条件时保存完整 NAND。备份放到路由器之外，校验摘要并留多份。NAND 的坏块、ECC、OOB 和读出方式必须记录；一个普通文件或配置压缩包不等于可直接回灌的完整闪存备份。
3. 确认当前固件的 **failsafe** 进入方法、可用管理接口和恢复 IP；准备有线电脑、稳定电源及恢复资料。failsafe 依赖能够启动的内核，不能修复被破坏的 bootloader 或 EEPROM。
4. 提前确认串口焊盘与 **3.3 V TTL、115200 8N1** 等本机参数；不要接 RS-232 电平、5 V 或误接供电脚。串口能看到日志也不代表 bootloader 接受输入；不熟悉硬件操作应先停止。

本项目不提供未经设备信息验证的 `mtd write`、解锁分区、改 bootloader 环境或 `nvram` 写入命令。不能以「别人也是 R3G」为依据照搬偏移。

## 2. 分清 R3G v1 与 v2

| 项目 | 本项目目标：R3G v1 | 排除：R3G v2 |
| --- | --- | --- |
| 典型 SoC / 内存 | MT7621，256 MiB RAM | MT7621，128 MiB RAM |
| 闪存 | **128 MiB NAND / UBI** | **16 MiB SPI NOR** |
| USB | 通常有 USB 3.0 | 通常无 USB |
| 物理网口 | 1 WAN + 2 LAN | 1 WAN + 2 LAN |
| 新式 board name | `xiaomi,mi-router-3g` | `xiaomi,mi-router-3g-v2` |
| profile | `xiaomi_mi-router-3g` | `xiaomi_mi-router-3g-v2` |

旧固件可能使用 `mir3g` 等旧名字。名称、外壳、USB 有无都只能辅助判断；改版、改闪存或第三方固件的自报型号不能代替实机分区和启动日志。R3、R3P、R4A 及 NOR 改装 R3G 也不在本文范围，不能互刷。

**LAN4 是 LAN IPv4 管理，不是「网线插 LAN4」；该设备没有第四个 LAN 口。**

硬件依据：锁定树的 [R3G DTS](https://github.com/coolsnowwolf/lede/blob/02072f4752abbdcea6276c79f284fc016b529fc6/target/linux/ramips/dts/mt7621_xiaomi_mi-router-3g.dts)、[NAND 布局](https://github.com/coolsnowwolf/lede/blob/02072f4752abbdcea6276c79f284fc016b529fc6/target/linux/ramips/dts/mt7621_xiaomi_nand_128m.dtsi)、[镜像定义](https://github.com/coolsnowwolf/lede/blob/02072f4752abbdcea6276c79f284fc016b529fc6/target/linux/ramips/image/mt7621.mk)；v2 硬件参数另见 [OpenWrt 最初支持补丁](https://lists.openwrt.org/pipermail/openwrt-devel/2019-October/025261.html)。

## 3. 只读采集：没有这些信息先不要刷

以下命令在**已运行 OpenWrt 系统**的可信 SSH/串口中只读执行，输出保存到电脑；某个文件或命令不存在就记录，不用破坏性命令「修复」：

```sh
ubus call system board
cat /tmp/sysinfo/board_name
cat /proc/mtd
cat /proc/cmdline
cat /etc/openwrt_release
cat /etc/board.json
ubus call network.interface.lan status
uci -q get network.lan.ipaddr
df -h /overlay /tmp
free
dmesg
```

`/proc/mtd` 只有内核看到的名称、大小等信息，**不充分证明物理偏移与 bootloader 启动位置**，也不能据固定的 `mtdN` 号作判断。结合启动日志中的 MTD 范围、设备树和 bootloader 实际配置确认。日志可能包含 MAC、地址等隐私，分享前脱敏；不要公开 `/etc/shadow`、Wi-Fi 密钥或整份带凭据的配置。

## 4. 原厂 bootloader、Breed 与 4 MiB 内核

锁定基线为 `coolsnowwolf/lede` 的 **2026-12-19 release 提交 `02072f4752abbdcea6276c79f284fc016b529fc6`**，并非跟随主分支最新代码。其标准 R3G v1 NAND DTS 记录：

| 区域 | 上游标本偏移 / 大小 | 含义 |
| --- | --- | --- |
| `factory` | `0x100000` / `0x40000` | 无线校准 EEPROM 与设备 MAC 等唯一资料 |
| `kernel_stock` | `0x200000` / `0x400000` | 保留的一份原厂内核槽 |
| `kernel` | `0x600000` / `0x400000` | OpenWrt 内核槽，**4 MiB** |
| `ubi` | `0xa00000` 起 | 重组后的 rootfs / overlay 区域 |

**这张表仅用于比对源码，绝不是刷写地址指令。**

- 原厂 U-Boot 的双内核选择、失败标记和恢复行为与 Breed 不同。此 DTS 注释还说明原厂 TFTP 恢复可能同时写两个内核槽，不可假定另一个槽始终安全。
- Breed 是替换 bootloader，不是「必定刷不死」。它可能设置不同启动偏移，配合其他固件改变分区大小或布局。不能将 Breed 固件、整编程器镜像、原厂更新包、`kernel1.bin`、`rootfs0.bin` 和 sysupgrade 镜像视为可互换格式。
- 本项目不要求安装 Breed，也不提供通用 Breed 偏移。若已有 Breed 或自定义布局，必须先逐项核对其启动设置与当前内核分区；没有确认就不适用下节流程。
- 内核限制是 **4 MiB（4,194,304 字节）**，不是整张 NAND 的剩余空间。内核及镜像头/loader 的实际槽位占用必须通过对应构建检查，不能为腾空间越界覆盖邻区。
- **factory / EEPROM 绝不能覆盖、格式化或换用别人的文件。** 它包含本机校准和身份数据，丢失可能导致无线异常及 MAC 冲突。保护标志不是随意解锁的障碍。
- **保留 vendor kernel 不等于保留完整原厂系统。** UBI 已可能合并、重建原厂 rootfs0/rootfs1/overlay，环境变量也可能变化；仅有 `kernel_stock` 不能保证一键回原厂。回原厂需要设备专用、已经验证的完整恢复方案。

## 5. 仅限已有 OpenWrt、布局已确认的 v1 升级

以下步骤仅供**未来取得已通过构建及实机验证的匹配 sysupgrade 镜像后**使用。原型阶段不要为了验证 UI 而执行刷机。

### 所有前提必须成立

- 已完成第一节备份及 failsafe/串口准备；当前设备正常运行 OpenWrt，确认为 v1 NAND，profile、分区和 bootloader 启动位置均匹配。
- 已核验受信任发布方提供的 SHA-256 摘要；若提供签名，还应验证其可信公钥。自己给下载文件算一次摘要不能证明来源可信。
- 使用**该设备的完整 sysupgrade 文件**，不是首次安装分块、initramfs、原厂包、Breed 全闪存包或别的设备镜像。文件后缀和文件名不能证明兼容。
- 对比构建 manifest、目标架构、镜像元数据、内核槽大小和发行说明；留足 `/tmp` 内存，使用有线 LAN，保证供电，不同时做下载或其他维护。
- 已停止 UI 配置写入并核对当前配置与服务状态。直接保存没有 90 秒确认或自动回滚，也不提供刷机恢复保护。

### 检查与执行要分开

先通过可信 SSH 传输镜像至 `/tmp`。以下路径是占位符，必须替换；在同一 shell 中检查：

```sh
IMAGE='/tmp/替换为已核验的R3G-v1-sysupgrade镜像'
sha256sum "$IMAGE"
sysupgrade -T "$IMAGE"
```

手动比对可信摘要并逐字阅读检测输出。**`sysupgrade -T` 通过也不是刷写成功保证**：它不能充分验证 Breed 自定义偏移、全部 NAND 状态、供电、恢复可用性或镜像内驱动的实机行为。检测失败、型号不明或布局不一致立即停止；不要加 `-F` 强制。

**跨 swconfig / DSA、跨分支或大版本迁移，强烈建议不保留配置并重新初始化。** 本项目不提供自动迁移复杂网络拓扑；不要导入旧 `/etc/config/network`、`wireless`、`firewall`、`uhttpd` 或旧会话。备份用于人工参考，不是盲目恢复整包的理由。

只有全部前提成立，且明确接受清除现有配置后，才单独执行：

```sh
sysupgrade -n "$IMAGE"
```

`-n` 不保留配置，会丢失现有网络设置和管理员凭据；先确认新镜像的初始化与管理入口。执行后耐心等待，不拔电，不再发其他写请求；SSH 断开是可能现象，不是判断成功的依据。若不能正常启动，按预先准备的设备专用恢复方案处理，不现场猜测 MTD 地址。

## 6. 首次进入新系统与验收

1. 有线连接 LAN，按**实际构建默认值/串口信息**找到 LAN IPv4；本文不承诺固定管理 IP。
2. 独立可信串口或已验证 SSH 主机密钥的连接中运行 `r3g-cert-info`，与浏览器证书 SHA-256 指纹核对后访问 `https://<LAN-IPv4>/`。新系统生成新证书时应重新核验；不能沿用对旧证书的信任。
3. 若没有可信指纹通道，应先停止输入密码并建立身份核验。隔离的直连有线环境只能降低首次连接风险，不能自动证明没有中间人。
4. 无默认密码；root 密码为空时首次设密，已有密码则正常登录。根据后端规则使用 12–128 字节的新密码。不要将密码贴入 URL 或反馈日志。
5. 分别检查 WAN 接入、IPv6、两个 LAN、双频 Wi-Fi、DHCP、HTTPS 监听范围、防火墙策略及日志；offload 开关置为开启不等于厂商 HNAT 已工作。
6. 网络/Wi-Fi 设置提交后直接应用。管理 IP 改变后，在新地址核验证书并重新登录；失败或超时后先重新读取配置与服务状态，写入不自动重试。重启、断电及人工恢复须在可恢复的实验机上验收。

**新 UI 故意不提供 Web upgrade、备份导入或任意命令入口。** 本文的受限 SSH 升级流程不是计划补上一个未验证的网页刷机按钮。更多运行设计见 [DESIGN.md](DESIGN.md)。
