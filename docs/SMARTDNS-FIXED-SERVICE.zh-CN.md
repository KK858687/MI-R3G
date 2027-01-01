> **2027-01-01 恢复边界：** 下文保留固定53架构决策原文，阶段性“仍须集成／未发布／CI继续”等不覆盖当前接线与停止状态。保留 main 的固定53／Piku／DHCP-only；Build195 失败后的维修、重跑及自动跟进均已停止，全部 VPN 研发／审阅／采用继续暂停。源码不等于监听、解析、固件或实机通过。

# 当前最高优先目标：固定后台 SmartDNS 53 / dnsmasq DHCP-only

2027-01-01；仅 Xiaomi R3G **v1**。这是用户最新架构指令，不是已实现证明。

用户原话：“把目前SMARTDNS的工作都停了删掉，改成让SMARTDNS接管53端口，dnsmasq关DNS只负责dhcp，后端固定，最高级别守护进程，不显示在UI，不可修改”。

- 已向原生能力审阅、原生最小接线、旧共享 DNS 复核三个活动 owner 下达立即停止令；旧逐上游双 WAN/900 大补丁/专用 DNS 方案不再续写或合并。
- 新架构是 SmartDNS 提供 53 端口 DNS，dnsmasq 关闭 DNS、保留 DHCP；不向 SmartDNS 开发 DHCP。
- 用户已正式敲定 **dnsmasq＋PikuZheng/smartdns**，不再等待DHCP三选或扩大SmartDNS候选。固定核心为 `74ea4c730d5cf2849eed5502efec67bb96c254e3`，通过原 Release47.1 归档及本地固定 C 差异构建，原下载 hash 不变；准确输入见[来源说明](../package/r3g-ui/smartdns/README.md)。源码采用不等于编译或运行通过；不照搬其6053、恢复dnsmasq DNS的fallback和守护脚本。
- 守护按系统级 procd 托管、开机自启及异常拉起理解；不擅自引入实时调度、无限忙重启或挤饿系统。
- 用户后来明确“我UI里的DNS黑名单正是需要支持订阅”：**保留现有DNS黑名单UI并支持订阅，不新建SmartDNS管理菜单**。隐藏锁定的是SmartDNS服务开关、53端口和运行模式；不能一概拒绝DNS黑名单/订阅的后端保存。全托管下保留已有合法上游或原 WAN 自动 DNS，不因未指定公共地址空等确认。订阅失败保留上一份有效规则，不清空黑名单。
- 旧 outlet engine/hotplug 已在源码中改为具名退役包装，避免升级残留旧可执行；原 ABI 合同不再安装。固定 init 由 SmartDNS recipe 单独安装，不由 r3g-ui 重复占同一路径。首启配置、页面及恢复 caller 仍须整体集成；不执行在线迁移或在开发机真实 `/etc` 启动服务，不声称设备残留已清理。
- 保 DHCP 租约、静态绑定、本地域名、DNS 覆盖、IPv6/RA 现有职责等的适配范围需随 UI 锁定范围明确，不以“只改端口”称已完成。
- 原 `SMARTDNS-DUALWAN-MINIMAL.zh-CN.md` 与 `DNS-SHARED-FAILOVER.zh-CN.md` 的53→6053实现方向由本指令覆盖；一条 WAN 断网另一条正常解析仍是使用目标，不再将旧模式设为架构前提。

DHCP引擎已选dnsmasq port0，不删除陌生或跨功能文件，不改旧hash接受不符实体。完成标记只存于 DHCP 主节，固定 init 同时核对该标记与 DHCP/SmartDNS 真实架构字段；标记不是监听或查询成功证明。本机 loopback resolver 与 netifd 自动上游文件严格分开，避免自循环。WAN2 DNS沿用统一解析＋现有多WAN故障切换，不复活专用DNS工程；UPnP继续单进程映射tuple选线方案。全部VPN研发/审阅/采用暂停，不自动明天恢复；DNS、UPnP、CI继续。LEDE/feeds pins、原hash/TLS、既有固件验证与Release条件保持，不新增CI门禁；未发布、未真机验证。
