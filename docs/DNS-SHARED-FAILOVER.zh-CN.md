> **2027-01-01 恢复边界：** 下文的发布、Build 和“集中最小修复”均为同步前历史。Build195 失败后，维修、重跑及自动跟进已停止；本文不恢复这些待办。固定53共享解析目标保留，netifd 自动上游与双向断线切换仍缺目标运行证据，不恢复旧逐上游出口或 WAN2 专用解析器；全部 VPN 研发／审阅／采用继续暂停。

# 统一 DNS：一条 WAN 断线后仍可解析

> 当前采用 **dnsmasq DHCP-only＋SmartDNS 固定53**，不再以 dnsmasq53→SmartDNS6053 为前提。固定后台边界见 [SmartDNS 53 / DHCP-only](SMARTDNS-FIXED-SERVICE.zh-CN.md)；旧专用 DNS 任务已停止。

2027-01-01；仅 Xiaomi R3G **v1**。用户明确的当前需求，不是已实现或真机验收证明。

## 目标与最小范围

- 使用路由器 DNS 的 LAN 客户端及路由器本机，在一条 WAN 失效、另一条可联网且至少一个所选上游经它可达时，能够在短暂切换／查询超时后恢复解析。
- 按用户已定的 dnsmasq DHCP-only＋PikuZheng/smartdns 固定53架构，复用现有多 WAN 故障切换，不新增 WAN2 专用 DNS 进程、强锁 WAN2／禁止回退模式、私有 RPC 或另一套通用事务／生命周期框架。
- 优先检查当前共享上游是否实际采用、DNS 查询是否纳入可用线路策略；只修有证据的接线或切换缺口。已有机制满足而缺实测时，应报告缺运行证据，不为写新代码另造机制。
- 保留管理员 DNS 配置、缓存、本地域名及现有接管范围；不把每次断线清空缓存当作主要修复，不擅自删除 WAN 页 DNS 字段。
- 普通共享DNS查询复用可用线路策略，不再推进旧逐上游选线大改；既有显式固定线路配置不静默改写，必要迁移须具名处理。TLS／protected请求不得降为明文。

## 边界

- WAN 线路 ping 探测不等于 DNS 查询成功，UI 不凭线路“在线”宣称解析已核实。
- 两条 WAN 都断网时，新公网域名解析不能保证；仍有效的缓存和本地域名可按原配置工作。
- 不承诺瞬时无感切换、每个外部 DNS 恒可达，或改变客户端自填 DNS／独立 DoH 行为。
- 原 IPv4 `dns`／`peerdns` 接入 netifd 的修补保留；IPv6 旧状态不顺带改造，不把源码接线当作已发布。

## 当前工作与验收说明

`build/validation/20270101-wan2-shared-dns-final-02/` 已有限冻结，0个新的生产hunk。现有源码已将 WAN2 的显式 DNS／自动 DNS 写入原生 `network.wan2.dns`／`peerdns`；AUTO 与本机 IPv4 DNS 复用现有 mwan3 可用成员策略。关闭回退、显式固定线路或仅死线可达的上游仍受原配置限制，不擅自改值或补公共 DNS。
固定53下的本机 resolver、DHCP option6、独立 netifd 自动上游快照及普通接口触发归第一项 DNS 共同基础；DNS-only 23文件已通过PR3单一squash发布到main `8a3bfc120df4b0719b43eafc4af06a80068a873a`，未混入暂停的VPN或第三项UPnP。完整Build155/run53039738856已实际在dnsmasq.init before来源校验失败，未开始固件编译；后续诊断提交`4dc9e1d`的完整Build175/run53048996837同样被严格拒绝，实际expected/actual与保原hash边界见`build/validation/20270101-post-delivery-main-integration-01/BUILD-175.md`。不能把Static通过或源码提交当作运行验收。
可见网页对照远端 `aea059d`：`wan2_switch.inc` 与现有 `140-reconcile-interface-events.patch` 已和本地对应源码同字节；`multiwan.inc` 的差异只有另项密码清除／MAC 展示，未发现新的 DNS 差异。不重复上传既有代码凑第二项提交；最终 commit／Build 事实单独记录，不把本说明当运行验收。
第二项因此仍无新生产hunk、无独立commit/run；不把第一项Build重复计数或用文档改名制造第二次相同生产输入构建。准确记录见`build/validation/20270101-wan2-visible-main-delivery-01/DELIVERY-RESULT.md`；第三项UPnP已另随`098716d`独立交付，现阶段集中具名最小修复，运行缺口不冒通过。
准确 netifd 自动上游发布与通知的先后顺序尚未核实，DHCP／PPPoE／静态三协议的自动 DNS 变动和目标切线仍缺运行证据；不凭普通延迟触发声称所有竞态已消除，也不据猜测另加 watcher 或专用守护进程。
分别验证 WAN1 断／WAN2 断后，新发起的未缓存查询和路由器本机解析，并区分正常恢复与短暂超时；这属于后续运行证据，不新增本地测试／语法／编译阻塞或 CI 门禁。

旧专用 DNS 候选及 HELLO／私有 runner 后继只保留独立源码历史，不再合入本简化功能，也不作为其前置。保留 pins、原 hash、TLS 以及现有固件产物验证和 Release 条件。当前没有完整固件、verified Release 或硬件通过证明。
