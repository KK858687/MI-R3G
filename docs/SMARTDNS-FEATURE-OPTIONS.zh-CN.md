> **2027-01-01 资料恢复边界：** 下文“活动候选”“CI继续”等为当时记录，不表示当前活动 owner 或继续维修。Build195 失败后的维修、重跑和自动跟进已停止；只保现有 DNS 页面及已要求的横向日志范围，不借恢复新增控件。全部 VPN 研发／审阅／采用继续暂停。

# PikuZheng/smartdns：供用户选择的设置项

2027-01-01；仅Xiaomi R3G **v1**。用户已选dnsmasq DHCP-only＋PikuZheng/smartdns固定后台53；本文是功能资料，不是全部加入UI的授权或本固件运行证明。

**后续决定覆盖建议：用户要求“先不新增，把我现在DNS加速页面上有的先对接好”。** 以下清单仅留参考，不实施测速/应答策略/预取等新增控件；此前已明确要求的横向“日志”标签继续按原范围接线。

## 实际来源及读取边界

研究基线 `74ea4c730d5cf2849eed5502efec67bb96c254e3`，通过可见浏览器读取：

- [OpenWrt init](https://github.com/PikuZheng/smartdns/blob/74ea4c730d5cf2849eed5502efec67bb96c254e3/package/openwrt/files/etc/init.d/smartdns)：本轮实际DOM Raw分段499–760、790–1233、1381–1428，另1025–1061/1443–1457的关键词上下文；不是全1658行语义审阅。
- [样例配置](https://github.com/PikuZheng/smartdns/blob/74ea4c730d5cf2849eed5502efec67bb96c254e3/etc/smartdns/smartdns.conf)：471行中定向读取约47–179、238–296、319–447的具名功能注释上下文，并非逐行完整审计或执行。
- 本地现有 `package/r3g-ui/src/status.c:2205–2233` 的GET logs：固定 `/sbin/logread -l 150`、32KiB输出、最多150行，带truncated；接口经过main.c认证，不存在独立SmartDNS完整历史接口。

## 适合让用户选择的功能

大多是SmartDNS原生能力，Piku提供跟踪增强及OpenWrt接线，不全部称为Piku独创。

| 功能 | 已核配置/接线 | 页面建议与边界 |
|---|---|---|
| 多上游/上游分组 | server/server-tcp/server-tls/server-https，nameserver/group | 现有页面已有部分；加密上游需保TLS证书校验，不开放自建DNS服务监听 |
| IP测速 | speed-check-mode ping/tcp/tcp-syn/none | 适合；说明是候选解析IP连通性测速，不是WAN健康或全部业务测速 |
| 返回策略 | response-mode first-ping/fastest-ip/fastest-response | 适合；最快返回与IP优选取舍，不承诺哪项R3G实测最快 |
| 缓存上限 | cache-size/cache-mem-size | 适合；现有条目数控件，不编造RAM效果 |
| 预取/过期缓存 | prefetch-domain/serve-expired及TTL | 适合；预取多发查询、过期缓存可能返回旧地址 |
| 双栈/AAAA过滤 | dualstack-ip-selection/force-qtype-SOA 28 | 已有部分；过滤AAAA不等关IPv6网络 |
| 域名转发/覆盖 | nameserver/address/cname/hosts-file，dnsmasq-lease-file | 保现有入口；当前UI不等已支持所有CNAME/TXT/SRV/HTTPS记录 |
| 黑白名单与订阅 | init load_block_subscription/SUBSCRIPTION_CONVERT | 必须保留；下载/转换/定时由配套脚本，不是任意格式C核心订阅 |
| 按客户端分组 | client-rules/group-match，IP/CIDR/MAC | 可选高级项；需真实客户端识别接线，不能冒当前已能按所有设备分组 |
| TTL范围/回包TTL | rr-ttl/min/max/reply-max | 放高级；改动可能使动态地址缓存过久 |
| HTTPS记录过滤 | force-qtype-SOA 65 | 可选高级；是DNS HTTPS记录，不是禁HTTPS网站，可能影响ECH/服务发现 |
| ECS | edns-client-subnet | 可选高级；有客户端网段隐私影响，不默认发送 |
| DNS64/mDNS | dns64/mdns-lookup | 特定IPv6-only/局域网场景，不默认启用 |
| IP结果过滤/改写 | blacklist-ip/bogus-nxdomain/ignore-ip/ip-alias | 高级，规则不当会误伤 |
| ipset/nftset | ipset/nftset/domain-rules | 仅列能力，不开放或恢复暂停的路由政策 |
| DoQ/HTTP3上游 | server-quic/server-http3/server-h3 | 源码样例有接口，R3G目标编译依赖/运行未验，暂不开放已可用选项 |
| 日志与查询审计 | log-level/file/syslog；audit-enable/file/syslog | 用户已要求“日志”横向标签；运行日志与逐域名查询审计分开，后者默认不开 |
| 缓存持久化 | cache-persist/cache-file | NAND写入和隐私成本，默认不写flash；不得静默接受Piku缓存0644权限放宽 |

## 已授权的日志UI任务

`20270101-dns-lists-ui-02/` owner在DNS设置/黑白名单同排加“日志”，复用真实GET logs，只筛SmartDNS程序tag及必要filter来源，手动刷新/进入时单次读取；明确最近150行系统环形日志的局限。不得伪造完整历史/健康结论或自动开启查询审计，不加新日志服务。当前仍是活动候选，不说已经合入/发布。

## AdGuard语法必须准确表述

转换器 `adguard()` 1393–1401、1409–1410支持`||域名^`和`@@||域名^`抽取域名；只接受`important/all`修饰符后再**剥去它们**。所以不能宣称保留AdGuard的完整优先级/冲突语义。其它修饰符直接跳过，`$dnsrewrite`、客户端限定、正则等不是完整兼容。例外被导出allow，后续按SmartDNS白名单语义加载。现本项目r3g-dns-filter仍是纯域名订阅，未因选择Piku自动获得该转换器，不把外部脚本能力冒成本固件已实现。

服务开关、53监听端口、后台模式仍锁定；其它设置仅供用户挑选后有界接线。VPN保持暂停；统一DNS多WAN故障切换、单进程UPnP映射tuple选线与CI继续。无测试/语法/编译/原生/服务运行/真实etc/设备/固件或新门禁。
