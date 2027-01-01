# 双 WAN SmartDNS：优先原生能力，只补项目接线

> **已被用户最新指令覆盖，不再推进。** 当前目标改为固定后台 SmartDNS 53 + dnsmasq DHCP-only，见 [当前目标](SMARTDNS-FIXED-SERVICE.zh-CN.md)。本文仅作历史，旧活动 owner 已下达停止令；不是继续原生逐上游工程的授权。

2027-01-01；Xiaomi R3G **v1** only。用户质疑扩大改造范围后收敛的当前方向；不是已发布或硬件通过证明。

## 最初要解决的是什么

不是“SmartDNS 不支持双 WAN”。用户最初已经提供逐上游 `-interface`、默认组并发的参考，项目需求是让自有网页里的各上游能选 AUTO／WAN1／WAN2，并把选择真正接入设备配置。原项目主要采用统一 `0x10000000` 标记交给 `r3g_both` 策略，缺少逐上游逻辑 WAN 到实际出接口的完整接线。

## 已人工核对的现成能力

基于正常冻结19中的固定原源 `upstream-before/`，声明的 feed 为 `96f770111db45309b676bfb672a780ec95ef7091`、recipe `47.1-5`；这不是新下载归档等价或运行证明。

- `src/dns_conf/server.c`57／64、206–224 已解析 `-interface` 和 `-set-mark`。
- 原 UDP、TCP、TLS socket 创建已有 `SO_BINDTODEVICE` 与 `SO_MARK` 路径。已核这些实际路径，不将其扩大为每种可选传输／代理组合都已正确运行。
- 原 OpenWrt init 的 `load_server()`185–257 已输出 `set_mark` 和 `addition_arg`；不是必须改写 resolver 才能生成原生上游参数。

## 当前最小工作

1. 保留原 SmartDNS 解析、并发多上游、缓存和加密传输实现，优先用其既有能力。
2. 项目 UI／API 保存逐上游 AUTO／WAN1／WAN2，将逻辑 WAN 解析为 netifd 的真实 L3 设备；不能直接把 `wan2` 当作 Linux 网卡名，PPPoE 尤其如此。
3. 与现有 mwan3 标记／规则接线，接口变化后按既有服务机制更新必要配置。AUTO 参加正常故障切换；明确固定 WAN 的上游不静默换线。
4. 只有固定版本、实际所用路径出现具名缺口时才提最小源码修补；不得将通用查询寿命、全传输重构或 QUIC/H3 扩展捆成基本双 WAN 的前置。

此前 native 系列累计大补丁不作为这项功能的默认合入方案。native20 已通知停止扩展、正常有限封存当前草稿；历史不删除、不把未通过改称通过。根目录已有 `patches/smartdns/900-r3g-outlet.patch` 等接线仍须后续具名审阅取舍，**目前没有删除、替换或发布**。

双 WAN 普通断线后的解析目标另见 [统一 DNS 故障切换](DNS-SHARED-FAILOVER.zh-CN.md)。保 TLS／protected、pins、原 hash、既有产物验证与 Release 条件；不新增本地测试／语法／编译阻塞或 CI 门禁。
