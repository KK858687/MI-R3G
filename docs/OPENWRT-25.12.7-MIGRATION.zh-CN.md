# OpenWrt 25.12.7 / 小米 R3G v1 迁移边界

## 基线与来源

仅适用于 **R3G v1：MT7621、128 MiB NAND、256 MiB RAM**，不支持 R3G v2。
本分支继承原工程改动，原 LEDE `main` 不更换基线。

| 输入 | 固定身份 |
| --- | --- |
| 官方基础 | OpenWrt `v25.12.7`，`9b2171e9c4934faed2e074f9075c26686b55b505` |
| annotated tag object | `518da4126f057300c676aa27d5f722af57475eab` |
| 内核 | `6.12.122` |
| 唯一额外 feed | coolsnowwolf/packages `96f770111db45309b676bfb672a780ec95ef7091` |
| 包管理器选择 | 显式 `USE_APK=n`／OPKG，实际 defconfig/rootfs 仍须验收 |

这是**混合来源自定义固件，不是 OpenWrt 官方发行镜像**。不启用其他官方
feeds，避免静默替换现有 SmartDNS 47.1/Piku 和 miniupnpd 2.3.11 实现。
保留版本不等于已证明跨基线兼容；依赖闭包和目标链接必须实际检查。

## DSA 与已知功能差距

官方设备拓扑为物理 port1=`wan`、port2=`lan2`、port3=`lan1`，默认
`br-lan` 包含 `lan1 lan2`。不再使用旧 swconfig／`eth0.3` 拓扑假设。

- 首轮优先保持官方默认 LAN/WAN。任意 VID 编辑没有完整移植，必须明确
  只读／不可用，不能把旧角色编号显示成实际 VID。
- WAN2 从桥中转用端口需要端口所有权、物理断线检查、独立运行回读、隔离
  与安全恢复证据。未证明时须拒绝写入；保留旧实现不代表可以操作。
- 不能仅凭 netifd reload 返回成功宣称改口成功，也不能把未知链路当作断线。
- 当前实现明确拒绝全部 WAN2 POST（包括停用／仅策略）：
  `409 dsa_wan2_unverified`；VID POST 为 `409 dsa_vlan_read_only`。
  自定义 MTU 为 `409 dsa_mtu_unverified`，仅保留自动 MTU。
- 旧 Demo、功能列表及旧 LEDE 测试结果不证明新基线的网络行为。

## 保留的四条工作线

1. **固定 53 SmartDNS**：保留 DNS23／8a3bfc1 材料；dnsmasq port0 DHCP-only
   与 SmartDNS 监听、首启和运行行为仍须分层验收。退役 DNS outlet 不恢复。
2. **WAN2 DNS**：保留 final02／delivery01／event01 材料和双向切换时序缺口；
   写入 netifd 配置不等于固定 53 已采用，更不是专用 DNS 出口证明。
3. **PPTP／L2TP／IKEv2**：保留 PPP13／IKE23／review 材料及全部运行缺口。
   此轮只允许机械核对包版本、依赖、构建校验；功能研发、实现审阅及采用
   待审实现继续暂停。官方 PPP 为 2.5.2-5，不据版本核对宣称 VPN 可用。
   WireGuard 继续禁用。
4. **单进程 UPnP**：保留 UPnP15／098716d＋tuple01 契约；真实目标链接、
   生命周期／锁与双 WAN 数据面仍须验收。退役的旧多引擎不恢复。

## 源码与产物门槛

官方已含 connlimit 支持，以完整原字节和依赖映射验证，不重复打旧补丁。
fortify 使用原 SHA 对应的 zst；官方默认已为 zst，显式源文件名只是固定格式。
libbpf 使用官方 1.6.2 原配方与原摘要；旧 1.7.0 归档作为历史材料保留，
不用于此基线。不得改摘要掩盖失败、略过依赖或声称未发生的编译成功。

静态检查、host 测试、Linux sandbox、目标链接、完整固件、硬件结果须分别
报告。完成前不能把迁移视为全功能交付，也不能声称镜像安全可刷。

## 编译与发布

Linux／Actions 使用 `scripts/build.sh build/openwrt-25.12.7`；Windows 上的
静态或 host 测试不能替代该构建。旧准备记录 schema1／`lede` 不复用，
新基线使用 schema2／`upstream`；更换输入应使用新构建目录，保留旧目录。

本轮按用户要求先启动一次全新目录构建。已知续建缺口：官方生成的
`feeds/base -> ../package` 仍会被现有额外 feed 守卫拒绝；不能把首次
构建通过当作目录复用已通过，也不能通过删除／放宽任意 feed 检查继续。
Linux sandbox 仍有旧 swconfig fixture，尚未迁移验收；完整 Node 集成亦须
单独报告，不能把构建工作流的 Python 检查冒充全功能回归。

工作流 `publish` 为必填 boolean，默认 **false**；本轮仅构建，不自动发
Release。即使显式授权发布，也必须满足原产物校验、摘要、允许列表及冲突
检查。Artifact 或 Pre-release 都不等于硬件验收或刷写许可。
