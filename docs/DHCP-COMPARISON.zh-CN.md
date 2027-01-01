# DHCP 已选：dnsmasq DHCP-only＋PikuZheng/smartdns

2027-01-01；仅 Xiaomi R3G **v1**。三条路线的 DNS 均为同配置 SmartDNS，以下不重复计入它。
用户在比较与推荐后已明确敲定 **dnsmasq＋PikuZheng/smartdns**：dnsmasq保留DHCP、关闭DNS（port=0），SmartDNS固定后台独占53。选型已定，但尚未完成来源替换、集成或设备验证，不采用full odhcpd/udhcpd迁移。

## 可核的同口径体积数据

来源：[OpenWrt 25.12.7 / mipsel_24kc / base / Packages.manifest](https://downloads.openwrt.org/releases/25.12.7/packages/mipsel_24kc/base/Packages.manifest)，2027-01-01 可见浏览器读取。
`25.12.7/packages` 指向共享 `packages-25.12` 分支索引：这是读取时的官方包索引快照，不是本项目固定 LEDE 构建结果，也不是原版25.12.7发行日的原子快照。

| 包 | 索引版本 | Installed-Size（字节） |
|---|---|---:|
| dnsmasq（普通包） | 2.93-r6 | 275381 |
| dnsmasq-full（仅对照，不是当前选择） | 2.93-r6 | 370630 |
| odhcpd（full） | 2026.12.14~f2d9ebda-r1 | 111833 |
| odhcpd-ipv6only | 同上 | 95337 |
| busybox（整个多调用工具包，不是 udhcpd 增量） | 1.37.0-r8 | 334412 |

同一索引里 full odhcpd 相对 ipv6only 增加16496 B；普通 dnsmasq + ipv6only 合计370718 B，full为111833 B，包自身字段之差258885 B（约252.8 KiB）。
这不是含依赖的完整固件净差、SquashFS压缩差或常驻RAM。BusyBox已有，但未核其同构建启用udhcpd后的真实增量，不能用334412 B比较或称新增0 B。

依赖：dnsmasq 为 libc/libubus；两个 odhcpd 变体依赖相同的 libc/json-c/libnl-tiny/libubox/libubus/libuci；BusyBox为libc。库有共享，不能逐包重复相加。本项目已用这些多数库，仍需真正构建才能给最终镜像差值。

运行RAM、CPU、启动耗时、续租成功率、长期稳定性均**无R3Gv1同条件实测**。不能据一服务/两服务或包大小编造数据。

## 后续待合并的研究

- dnsmasq/full odhcpd 已正常研究交回：`build/validation/20270101-dnsmasq-thirdparty-assessment-01/REPORT.zh-CN.md`。
- BusyBox udhcpd 已正常交回，main已完整读98行报告：`build/validation/20270101-dhcp-busybox-assessment-01/REPORT.zh-CN.md`。
- 本项目现有每主机DNS/掩码tag、force选项、租约文件/API及reload/rollback耦合不能静默丢失。

## 推荐及维护数据

**推荐继续 dnsmasq，仅关闭 DNS（port=0），由 SmartDNS 接管53。** 这是针对本项目保留现有功能、减少迁移风险的建议，不是测得 dnsmasq 在所有设备上的故障率更低。用户随后正式选择dnsmasq＋PikuZheng/smartdns；已选不等于已经集成、构建或迁移验收。

| 项目 | dnsmasq DHCP-only | full odhcpd | BusyBox udhcpd |
|---|---|---|---|
| 近期实质维护样本 | OpenWrt安全回移2026-12-17；包历史另见12-22条目（后者未全读diff） | 2026-12-27 hostid，12-16 DHCPv4 DNS/router列表修复均已读diff | 2026-12-28 DHCPNAK relay广播修复，已读diff |
| 版本/更新口径 | 上游2.93于2026-06-04发布；OpenWrt持续回移，不仅按tar发版判断维护 | git snapshot维护，无GitHub正式release，不能用release数量排名 | 官网1.38.0于2026-05-13标unstable；最新明确stable为1.36.1/2023-05-19，不据标签推测R3G实际故障 |
| 现有按设备DNS/掩码/tag/force | 可保留既有体系 | 所读配置无等价tag/force表，须适配或经同意收敛 | 静态MAC/IP/hostname可用，但不是按设备任意option等价替代 |
| 租约列表接线 | 既有文本/CGI可复用 | 改ubus/字段与剩余秒数语义 | 二进制租约，需新解析或导出 |
| LAN DHCP/IPv6服务（不含SmartDNS） | dnsmasq＋odhcpd-ipv6only | full odhcpd | udhcpd＋odhcpd-ipv6only |
| 同目标RAM/CPU/长期故障率 | 未测 | 未测 | 未测 |

BusyBox pin1.38.0-2默认udhcpc=y而udhcpd=n；不能说系统已有就免费启用server。源码菜单的“udhcpd21kb/dumpleases5.3kb”未注明统一架构/压缩/增量，**不与上表Installed-Size混用**。其36B/槽、默认235槽共8460B仅租约数组载荷，不是进程总内存。

full odhcpd结构清晰，也能发IPv4地址；如果将来接受重做/收敛按设备选项与租约API，可再考虑。但同口径包自身差仅约252.8KiB、且没有RAM/稳定性实测，当前不值得仅为这个体积差更换整套DHCP引擎。BusyBox适合基础最简池，此项目没有已证足以抵消迁移成本的资源收益。

维护日期是具体样本，不是每月统计、平均响应或安全SLA。三条路线都保WANodhcp6c；不把无DNS解析与不能下发DNS地址混淆。

## Piku 订阅问题的实际答复依据

主会话经可见源码页 Raw 链接，读固定 `74ea4c730d5cf2849eed5502efec67bb96c254e3` 的 init：
[源文件](https://github.com/PikuZheng/smartdns/blob/74ea4c730d5cf2849eed5502efec67bb96c254e3/package/openwrt/files/etc/init.d/smartdns)。
已读1–75、497–555、1302–1385、1515–1552及定时更新相关片段。`download-file` 识别list/config/ip-set；`SUBSCRIPTION_CONVERT` 注释明确纯域名/hosts/AdGuard/SmartDNS address，`updatefiles` 调订阅更新及reload，定时入口由cron生成。
因此可答“Piku配套OpenWrt脚本支持规则订阅”，不等于C核心直接订阅任意格式，不据此确认二进制geosite.dat。尚未全审转换器或实现本固件接线。其dnsmasq DNS fallback与固定53目标冲突，不能整套照搬。

用户随后已明确：**现有UI的DNS黑名单正是需要订阅的入口**。必须保留此页/手工规则并加入订阅；隐藏锁定的是SmartDNS服务开关、监听端口和运行模式，不是删除所有DNS管理。原fixed53候选一概拒绝POST dns的做法不能直接合入；后继须允许受限黑名单/订阅写入，同时固定服务架构，下载失败保上次有效规则。未在本轮实施此功能。

仅资料/源码阅读；无本地测试、语法检查、编译、服务运行、固件构建、新门禁或pin/hash修改。
