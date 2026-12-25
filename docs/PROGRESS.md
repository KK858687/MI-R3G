# 继续开发检查点

更新：2026-12-25。本文件用于会话压缩及后续接手；**不是发布验收证明**。

## 当前 Windows 收尾状态

- 当前源码合同已整合并完成最终 Windows 门禁：Node **160/160**、Python discovery **126/126**，两个 verifier self-test 通过；JavaScript 14/14、PowerShell AST 2/2、JSON 2/2 语法检查通过。
- 完整 8 源 C 后端 MIPS32r2/o32/soft-float 静态链接通过：516584 字节，SHA-256 `70ea489b6d7fef11a0c7d9139282777a91cd56806157ce86098a30a5c1424f81`，报告 `build/mips-link-check/20261224T224834218-ae6ed442/result.json`；二进制未运行。
- 源码 ZIP 已生成于 `dist/r3g-lite-v1-development-source.zip`，并附带 manifest/SHA-256 sidecar；只交付开发源码包，不上传 GitHub，不把它称为固件。
- Linux native/sanitizer/chroot、真实 procd/DDNS 服务、完整 LEDE 固件和 R3G v1 实机验收仍未执行；不能称镜像安全可刷。

## 固定决策

- 小米 R3G 第一代，MT7621 / 128 MiB NAND / 256 MiB RAM。
- 沿用已实现的 C99 + libuci + json-c CGI、uhttpd HTTPS、无框架静态页面。
- LEDE 与 feeds 基线见 `config/sources.lock.json`，不能把浮动 master 叫稳定版。
- 未执行完整 LEDE 固件构建，未连接真机，未上传 GitHub；不要提供“可以直接刷写”的结论。

## 最新续作：DHCP分组、客户端与表头（优先于下方历史记录）

- **当前保存合同（最新，更正旧记录）：** `network`、`wifi`、`dhcp`、`vlan`、`ipv6`、`routes`、`dns`、`nat` 及其它可写配置 action 均采用直接保存：页面草稿只在点击“保存”时提交，后端直接执行 UCI 写入和有界 service apply/reload；不创建设备侧 pending、90 秒确认窗口、`apply.confirm`/`apply.revert` 或自动回滚。破坏性表格行删除仍需 UI 确认；普通离开页面丢弃未保存草稿。该合同已通过当前 Windows source/mock 回归，但不证明 Linux、procd、目标服务或 R3G v1 硬件行为，更不能推出安全刷写结论。
- **验证记录边界：** `docs/VALIDATION.md` 顶部当前计数对应 direct-save 合同整合后的完整入口重跑；旧 **96/96**、118/118 等历史快照不能覆盖或冒充当前结果。静态/mock、目标链接、Linux、固件和硬件证据仍分别记录。
- 用户最新要求：新建导航父组 **DHCP服务**，包含 `DHCP服务器`、`DHCP静态分配`、`DHCP黑名单`、新增 `DHCP客户端`；客户端表显示 IP、MAC、剩余租期、接口、静态/动态，每行提供加入/移除静态分配、加入黑名单两个快捷操作。另要求所有表头文字相对单元格居中。
- 用户最新截图追加：凡“上方列标题、下方多行数据”的表格，**表头和内容都居中**，表格铺满面板可用宽度、列向两侧展开；窄屏保留横向滚动。这取代早先“只居中表头、数据不变”的限制，已通知前端与测试代理；普通设置表单/键值详情不改成列数据表。
- 用户最新 UI 规则：DHCP黑名单表的“设备名称”与“MAC地址”列互换；实际表格状态下拉（静态路由、DHCP静态分配、DHCP黑名单等）改为可点击“启用/停用”文字，停用文字为蓝色、启用保持默认色。点击只提交该条状态的完整现有配置并立即生效，不依赖右下角“保存”；普通协议/地址族等下拉不变。
- 用户最新追加：所有“删除”“删除服务”等操作统一为与启用/停用文字按钮相同的按钮形状，保持红字和已有删除确认；前端代理负责全部入口，不能改为即时删除写入。
- 用户再追加：DHCP黑名单表增加“设备名称”列；名称仅从真实 `status.clients` 按 MAC 关联显示，不扩展后端黑名单 `{mac,disabled}` 字段，未知时显示 `—`。DHCP客户端“加入黑名单”按有效草稿状态切换为“加入黑名单/移除黑名单”，移除须确认且仍只改草稿；“加入静态分配”后操作列固定，不因按钮文案或排序横移。
- 动态域名已加入主线：计划按截图提供独立列式页面和配置编辑，内置 Cloudflare、3322、花生壳、DNSPod、阿里云、自定义六个服务商。固定 packages feed 的 ddns-scripts 2.8.2-58 证据显示 `3322.org`、`oray.com` provider JSON 使用 HTTP，不能在 HTTPS-only 管理产品中默认视为安全可用；Cloudflare/DNSPod 是独立扩展包；当前未找到 Aliyun 固定包/服务证据，因此必须以目标包能力标记 unavailable 并拒绝写入，不能伪造更新成功。DDNS secrets 只写不读，更新结果必须来自真实服务状态或明确 unavailable/error。
- 最新追加：只读 IPv4 路由表把 `目标 / 掩码` 拆成 `目标地址`、`子网掩码`，IPv6 把 `目标 / 前缀` 拆成 `目标地址`、`前缀长度`；保持 API target/mask 不变，每行及空状态 colspan 改为 7。
- 快捷操作采用页面草稿：不在行按钮点击时立即写设备；破坏性表格行删除仍需 UI 确认，确认/取消只影响草稿，普通离开页面丢弃未保存草稿；点击“保存”直接提交并执行 UCI/service apply，不进入设备侧 pending 或 90 秒确认/回滚。既定客户端移除静态分配的快捷操作规则保持不变；IPv4 客户端加入 IPv4 MAC DHCP 黑名单，不宣称全流量封禁。保留完整 DHCP 其他字段。
- 截图表头错乱已定位：JS 曾生成真实 6/3 个 `th`，旧 CSS 仍生成 `::before/::after` 并按旧列序排版。现已在静态 `app.css` 添加最终真实单元格布局，无动态样式注入；初始 HTML 也已同步为静态租约 6 列、黑名单 4 列；浏览器复核过标准 table-row/table-cell、无伪表头。最新要求又将列标题式表格的 tbody 数据整体居中、铺满并固定操作列；真实浏览器窄屏复核仍属于未执行的独立证据。
- 独立内页大标题已为 `端口VLAN`、`IPv6设置`、`IPv4/IPv6路由表`、`DHCP静态分配`、`DHCP黑名单`；新 DHCP服务器标题也需一致无空格。规则行状态最左、删除最右；删除确认取消不标脏、不发送请求。
- NAT 后端 `nat` 已分发 GET/POST；按最新文档合同，保存应直接执行 UCI/service apply，不再归入 firewall 快照或 90 秒 guarded path。GET 为 `rules[]`、`dmz:{enabled,host}`、`upnp`。当前 UPnP 真实未打包，返回 unsupported，POST `upnp` 返回 409；NAT UI 尚未完成，不能宣称 NAT/UPnP 全部可用，也未声称 direct-save 已由目标验证。
- DNS `dns` 后端与独立页面正在集成；按最新文档合同，DNS 保存不进入 pending，而应直接执行受限 UCI/service apply。dnsmasq 原生路径及 SmartDNS 可用性/固定包依赖必须实际核实，不从菜单推出已生效。固定 LEDE/feeds 不变。
- 最终 Node 入口已覆盖前端、行为、配置、DDNS、状态切换、原子写入和 watchdog 合同；当前总计 **160/160**，无 skip。C 提取函数中的 UCI、文件、锁、时钟和服务仍使用 double；不代表真实 UCI、POSIX、procd 或硬件。
- NAT 代理最近报告完整 MIPS 真实库静态链接 481076 字节通过（未运行）；后续源码仍在修改，最终必须重跑并记录新的报告/输入哈希。Python discovery 的较早续作记录为 118/118，但不是当前改动的重跑。Linux native/chroot/procd、完整 LEDE 固件、R3G v1 硬件均未执行；无 GitHub 授权，未推送/发布。
- 只读审计发现的待复核后端项：停用/共享 LAN2 遗留 DHCP 服务；提交新子网时租约预检仍用旧子网；LAN1/LAN2 ambiguity 复用；服务端路由 canonical/unicast 校验；`route_interface_active()` 重复读取 VLAN/错误掩盖；外来 WAN6 relay master 冲突；租约 DNS 单播边界；不带 servers 的 blacklist POST 丢 LAN2 enforcement。代理曾基于中间源码报编译警告，NAT/DNS 已有后续修复，勿机械重复旧行号。
- 压缩后新增整合决策：DDNS 统一为后端 `available/providers[]` 能力对象、`interfaces[]/services[]`，最多八条；前端已同步该契约。固定 ddns-scripts 2.8.2-58 的 Cloudflare/经典 DNSPod 使用 `host@zone` + `lookup_host`；custom 省略 `service_name` 并使用六种受限原生占位符；固定 `ip_source=network/ip_network=wan|wan6`，MAC只读。3322/oray JSON 使用 HTTP，安全 HTTPS 端点未证实前 unavailable；Aliyun 无固定实现。禁止自造 `r3g_last_*` 遥测和回读凭据。
- 构建依赖代理已完成五文件元数据/共享禁止包策略；最终两个 verifier self-test 和 Python discovery **126/126** 已通过。固定源未变，添加 netifd/dnsmasq/firewall4/odhcpd/procd 依赖和精确 DDNS/curl 包；真实 Kconfig 闭包/固件未跑。
- 主代理新增 `scripts/package-source.py` 与 `tests/test_package_source.py`，独立离线测试 **7/7** 通过；源码白名单、点文件、哈希/CRC、禁止覆盖/路径/私钥和编辑中止检测。最终包已生成并独立核对，生产源码已停止编辑。

### 历史代理与所有权记录（当前无运行中代理）

- DHCP客户端前端/导航/路由分列/数据表整体居中铺满：`ses_d566ff7b0ffej80FfK15ObP6ng`，仅 `index.html`、`assets/app.js`、`assets/app.css` 的 DHCP/表格区域；不改测试。DNS 代理只改自己的 DNS 区域，禁止覆盖整文件。真实 static 行若未暴露于可编辑 DHCP 合同，须保持静态分类并诚实禁用移除按钮/说明外部配置，不能假移除或暗中转动态。
- 该前端代理继续负责最新黑名单设备名称列、客户端黑名单状态切换及固定操作列；禁止把设备名称伪造为 UCI 黑名单字段或让快捷操作即时 POST。
- 同一前端代理还负责状态文字即时切换与 DDNS 页面；状态切换不得把其它未保存表单字段一并提交，必须从已读取配置基线定位稳定 ID/MAC+IP/路由 ID 后只改目标状态。
- 核心 C 审计：`ses_d56597952ffeTBqbnB5yKMBS6w`，仅 `package/r3g-ui/src/config.c`；按旧审计清单核对 LAN2/候选子网/路由/IPv6 relay/DNS/blacklist 边界，不能覆盖 DNS/NAT 或其他文件。
- 本地验证：`ses_d56594f64ffekcMM9eitSgxmMq`，只运行 Windows Node/Python/JS/MIPS 检查并写 build 证据，不改源码/测试/文档；若与 C 审计同时编辑造成输入变化，报告并放弃对应中间证据。
- 用户要求主线完成后不停止：若无新指令，继续全仓 Bug/安全/边界审计与代码优化；可做多WAN未来兼容设计，但不能提前增加假菜单、假 API 或宣称 R3G v1 已支持多WAN。
- 只读全仓审计代理：`ses_d5655f9c8ffeTG0T8zmZXWmkF7`（总览）、`ses_d56548839ffe7eN1ZFK2LTvLFa`（前端/事务）、`ses_d56546c2afferdVUSVLh231t71`（构建/包/依赖），均不改文件；多WAN未来设计/审计队列由 `ses_d5654a621ffeV1abND9edNyyIb` 仅改文档。
- DHCP客户端遥测 `ses_d567155cdffeLrbbpDDe22aRGd` 已完成，仅改 `status.c`：每行 `interface`、`status=static|dynamic`；真实 runtime expiry 保留，配置独有项为 `expires:null`；MAC+IP 去重，总数 256。每个配置文件限 256KiB，持全局锁拍固定文件快照，解锁后用真实 libuci 导入；歧义/未知接口为空，损坏配置退回动态运行租约。报告 `build/mips-link-check/20261224T194752784-a9fe4191/result.json`，494516 字节，未运行；DNS 后续仍在改，不当作最终源码报告。
- DNS：`ses_d568d44bfffet8gu5czRVa7UH0`，拥有 DNS 后端/构建与 DNS UI 区域；已告知保留 DHCP 修复/新增分组，不整体覆盖共享文件。
- 旧测试代理 `ses_d56900584ffemDMvK91EXbLElN` 空闲，续发失败，改由 `ses_d56661a75ffe6RyiwWkmUqpcM2` 接手，仅 `test_frontend_behavior.mjs`、`test_feature_contract.mjs`、`test_config_contract.mjs`；修正真实 DNS/NAT inventory，并按实际客户端/路由分列实现补测试。
- 当前所有权补充：`ses_d56661a75ffe6RyiwWkmUqpcM2` 独占五个现有 Node 前端/静态/feature/config 测试；`ses_d5647fb9cffeU011h8fHmHTMDX` 仅新增 `test_ddns_contract.mjs` / `test_toggle_contract.mjs`；`ses_d562fa4e2ffe0OdVHOyVKtEkCz` 独占 `test_cgi.py` / `test_sandbox.py` / `tests/README.md`，迁移 Linux 集成的旧 pending 假设，不能执行主机真实 `/etc`。包元数据代理 `ses_d56367ca0ffeXHzvlWUu4LeDDt` 已完成交还；`main.c` ddns 分发已由 `ses_d564831e3ffejT50qeKsuASsqQ` 完成交还。主代理拥有文档与打包工具。
- 遥测回归代理 `ses_d5665986cffeWRoLOTWAdzMDrM` 仅拥有 `tests/test_backend_contract.mjs` 和可选新 `tests/test_clients_contract.mjs`：补提取函数依赖和客户端元数据/去重/容量测试。主代理仅在 `test_cgi.py` 补真实隔离用例的状态/到期断言，Linux 尚未执行。
- DNS 代理已修正 `verify-artifacts.py` 合成 SmartDNS fixture 的 `Repository: packages` 与 `libopenssl` 归属；Python discovery 当前 **118/118 通过**，错误归属仍拒绝。此结果是 Windows/mock 自测，不是 SmartDNS 目标包或服务运行证据。
- 表头修复代理 `ses_d56ed1145ffexZbVcCmCchPf3z` 已完成，无需重启。NAT C 代理 `ses_d568d9bd0fferzJXcJ7a4Fu0sQ`、只读审计 `ses_d568fbcf0ffeHTB72cqCDJErwN` 已完成。当前主代理负责文档与整合。

### 下一步

1. 收齐 DHCP客户端前后端和 DNS 结果，检查字段/导航/草稿变更/直接保存与 service apply 结果、删除确认、普通离开丢弃草稿及路由目标/掩码分列；不得以占位状态充当设备数据。
2. 新测试覆盖静态/动态、未知接口、剩余租期、双快捷操作、重复/容量、删除确认、普通离开丢弃草稿、直接保存/service apply、保留 DNS/服务/黑名单、会话/导航竞态与无写入重试；所有表头居中用浏览器 computed style 复核。
3. 更新 API/验证记录，跑 Node 全套、Python discovery、MIPS 全量静态链接；源文件仍被代理编辑时不要把中间测试当最终结果。
4. 继续原七项主线的上述真实后端问题及 NAT/UPnP/DNS 依赖闭环，不宣称固件可刷。Linux/固件/硬件门槛仍需后续环境。

### 当前主线后的整仓审查队列（规划，不代表已执行）

当前仍以主线整合结果和本文件顶部的最新证据为准；以下是主线稳定后仍要继续的全仓 bug hunt/优化顺序，不是已完成清单，也不改变任何既有测试计数。多 WAN 在此之前仅按 [DESIGN.md](DESIGN.md) 的未实现规划准备，不能借审查队列暗示已有菜单、API 或设备支持。

1. **源码审计：** 逐 action 核对 C99/libuci/json-c 的字段、类型、边界、错误码、固定 argv/路径、锁与副作用；复查网络/VLAN/IPv6/路由/DHCP/NAT/DNS/firewall、会话、watchdog 和恢复清单，优先关闭真实配置冲突、服务重载和权限问题。
2. **前端与浏览器：** 以真实 API 契约逐页核对导航、空/错/超时/乱序响应、草稿/直接保存/删除确认流程、普通离开丢弃草稿、窄屏和键盘可用性；浏览器复核 computed layout、敏感字段清空、demo 与真实请求隔离，并删除任何会暗示未实现能力的入口。
3. **配置事务：** 逐项映射所有可写包到直接 UCI/service apply、锁、错误报告、重启/掉电和 watchdog 边界；在固定 Linux sandbox 及后续目标上查竞争、只读/满盘、部分写入和无副作用错误路径，旧 90 秒 pending/confirm/revert 用例标为 legacy/not applicable，不能用 Windows/mock 结果替代。
4. **目标构建：** 使用锁定的 LEDE/feeds 和真实依赖重跑完整交叉编译、链接、包/镜像 manifest、尺寸/权限/init 检查；分别记录静态检查、目标链接、固件构建和运行结果，不把其中一种证据冒充另一种。
5. **R3G v1 真机：** 仅针对 MT7621、128 MiB NAND、256 MiB RAM 的 v1 核对板型/分区/交换机映射，验收网络、Wi-Fi、DHCP、IPv6、路由、NAT/firewall、恢复、资源和长稳；完成前不称镜像安全可刷，也不把其它板型或模拟环境结果外推。

## 前一轮续作记录（旧源码快照）

> 以下内容记录的是旧源码/旧 guarded-save 快照；其中关于 90 秒 pending、确认/撤销、持久回滚、recover-only 或待确认事务的表述均为 **历史 legacy**，不是当前直接保存合同、当前实现状态或当前测试结果。当前状态只看本文件顶部的直接保存规则及最终重跑后的验证记录。

- 当前七项主线合同保持为 MAC → R3G v1 每口 VLAN → 独立 IPv6 → IPv4/IPv6 路由表与静态路由 → 多 DHCP → IPv4/IPv6 DHCP 黑名单；字段、范围、表格行行为和测试矩阵已补到 `docs/DESIGN.md`、`docs/TESTING.md`。本续作又补齐了路由接口顺序、共享 VID 的 LAN2 省略、独立 LAN2 防火墙/活动 DHCP 安全条件、主机 DNS option 6 tag、固定 dnsmasq 源码证据，以及状态左置/删除右置/删除确认。合同不是目标设备验收声明。
- 黑名单更正：IPv4 与 IPv6 条目都为 `{mac,disabled}`；IPv6 通过 firewall4 DHCPv6 UDP source-MAC 规则执行。**不采用 DUID denylist**。该解释已同步文档和 Node 合同断言。
- 当前工作区已维护七项主线的 UI/API/C handler 与回归合同；路由、DHCP、VLAN、IPv6、黑名单的子页面、横向标签、行列顺序和直接保存草稿语义均按 `docs/DESIGN.md` 记录。DNS 加速现已加入独立的 `dns` action/page：dnsmasq 是默认路径，SmartDNS 47.1 仅在已安装且固定 UCI/init 契约通过时启用；其目标构建、真实服务和硬件仍未验证。miniupnpd NAT/UPnP 仍是独立范围。
- **最新合同更正（替代旧 guarded-save 记录）：** `network`/`wifi`/`dhcp`/`vlan`/`ipv6`/`routes`/`dns`/`nat` 保存均直接提交并执行有界 UCI/service apply；不建立 pending、90 秒确认、`apply.confirm`/`apply.revert` 或自动回滚。破坏性行删除仍需 UI 确认，普通离开页面丢弃草稿。该文档更正不表示 mock harness、demo/device fixtures 或生产代码已经同步；实际结果须重跑并单独记录。
- 最近观察到的工作树实现状态：`main.c` / `config.c` 已列出并分派主线与 `dns` 配置 action，网络 MAC clone、独立 IPv6、v1 VLAN、routes、多个 DHCP server、两族 MAC blacklist 和 DNS 加速页已有相应代码/UI。DNS 的 SmartDNS availability、固定 UCI contract、dnsmasq 优先路径和规则文件边界已有源码/静态检查；旧 90 秒 DHCP/SmartDNS 快照属于历史 guarded-save 记录，不是当前合同证据。目标构建、真实服务和硬件仍未验证。
- **历史旧快照（早于 direct-save 合同更正）：** 2026-12-25 主会话实跑 `tests/run.mjs`：Node 全集 **96/96，通过，无 skip**。提取源码 C 断言：事务 **168**、`config_set` 编排 **730**、后端 **289**、watchdog **873**。新增路由接口、共享 VID、独立 LAN2 安全、DHCP blacklist 和 dnsmasq 源码合同均在该全集内通过。相关文件、UCI、锁、时钟和服务边界仍是 mock；未运行 Python discovery、Linux native/chroot、真实 procd、完整固件构建或硬件测试；不得作为当前直接保存总数或通过证据。
- 全量 Node 回归已包含设计字段、WAN/LAN MAC clone、v1 VLAN 三端口序列、路由/DHCP 子页面、两族 MAC blacklist 和 DNS 源码合同；状态左置、删除右置与确认删除的当前 UI 行为另按可见渲染逻辑记录，结果只代表静态/mock/source 检查。
- **历史旧快照（需在 direct-save 合同落地后重跑）：** 本轮 DNS/构建收尾：`scripts/verify-artifacts.py --self-test`、`scripts/verify-config.py --self-test` 通过；Python discovery **118/118 通过**；DNS transaction contract **7/7 通过**；完整八源 MIPS 静态链接通过，产物 **494628 字节**，未执行。artifact 合成 `.packageinfo` 现在明确标记 `smartdns` 为 pinned packages feed，并额外验证 base/缺失 feed ownership 会拒绝；没有弱化真实 ownership 检查。完整 Node **109/111**，剩余 2 项是并发 DHCP/client 表头合同与其共享 `configAction` 提取器，不归因于 DNS；这些计数不是当前 direct-save 合同的最终结果。
- 压缩后三个非重叠代理的结果均已由主代理审查整合；当前无运行中代理。七项主线与 smartdns/miniupnpd 的并行工作边界以本文件和 `docs/DESIGN.md` 的当前状态为准。
- **历史 guarded-save 实现记录（legacy）：** init 已改：`--recover` 失败时在 `boot()` 内 recover-only 同步重试，成功后才注册 runtime watchdog，防止 runtime reload 与 boot recovery 并发。`START=18` 仅作排序；固定 procd `60fdbf00e924fff0a510c4ec31c520d35e69bfe1` 的 `rcS.c` 串行启动且 boot 无 task timeout 已只读核对。仅证明设计依据，真实 procd 未跑；不证明当前直接保存会自动恢复。
- 心跳已实现待验收：`/tmp/r3g-ui/watchdog.json` version/pid/instance/sequence/updated_ms；0600、严格 JSON、有界读取；独立 POSIX `fcntl` lease 验证拥有者 PID；3 秒 freshness、2.5 秒最大 sequence 推进探测。watchdog 只描述自身进程健康，不为直接保存提供 pending/90 秒回滚门槛；旧 pending/恢复不推进 ready 心跳的描述属于历史 guarded-save 语义。`config_set` 的直接 UCI/service apply、失败副作用和目标健康仍需按新合同实际复核，不以旧 mock 结果宣称通过。
- 已修复集成发现的 lock 泄漏/匿名 flock 身份漏洞/unused status helper；新增 `<time.h>` 暴露的旧 timezone 局部名遮蔽已更名，实际完整链接重新通过。
- 只读网络超时默认/CI pinned fetch/download 已统一 attempts=0，可取消持续退避；单次尝试超时及 workflow/build 总时限仍作为取消边界；认证、校验、编译、未知错误不重试。构建代理改 `prepare.sh`、`build.sh`、`host.sh`、build workflow 和 `test_build.py`，未改固定源。
- 较早的 2026-12-23 主代理快照曾运行 Node/Python 和 Windows 核心检查；旧快照计数与当前源码不一致，当前权威 Node 结果只看上面的 2026-12-25 结果。此前日志仍按各自快照解释，均不是 Linux/固件证据。
- 主代理新增 config_set 源码编排故障测试，覆盖解锁探测、重取锁失败/竞争、新配置重新 prepare、终检拒绝的无快照/提交/服务副作用；补单调毫秒边界，拒绝溢出；最终健康复核移至令牌生成后、紧邻快照前。
- 隔离驱动的 idle-only pending/expiry 竞态修复及 21 个心跳故障场景属于旧 guarded-save 快照；在当前直接保存合同下不作为配置保存通过证据。心跳文件/权限/FIFO/PID/实例/序列边界仍需独立 Linux 验收；Linux 真实执行仍未完成。
- 当前 MIPS 完整八源真实库静态链接通过：**384432 字节**，SHA-256 `a1c143e195bfac0de89ac11055ad75cbac5ea0ac1afadc11c142e052f9d273ac`；报告 `build/mips-link-check/20261223T133708075-afc40979/result.json`。未执行，非 firmware/SDK/真机证据。
- 全量语法/编码完成：**59** 文本、**6** Python、**11** 嵌入 Python、**10** JS、**7** Shell（另 **3** Dash）、**2** JSON、**2** workflow/**8** run、**6** fixture Shell、**2** PowerShell AST；**11** Markdown/**27** 本地链接路径通过。仅解析、未执行部署/工作流；记录 `build/validation/20261223T-final-gates/syntax.json`。最终 MIPS 产物及其所有输入哈希仍匹配。
- 现有 WSL 命令只提示未安装；Docker/Podman/VM 工具未找到。无 Linux runner、无仓库授权、无硬件，后续 Linux native/sanitizer/chroot/procd/full LEDE 阻断依然存在。

### 紧接着处理

1. 本轮可在当前 Windows 完成的收尾已完成；全部代理停止，源码、驱动、文档已审查整合，不需重复实现。
2. 下一项需要用户提供/授权 GitHub 仓库或现成 Linux 执行环境；无此输入不能伪造 Linux native/sanitizer/chroot/procd/完整 LEDE 结果。待确认环境后按真实门槛继续，不以 mock 计数替代。
3. 使用固定 Linux wrapper 执行 CGI/recover/watchdog；21 个新故障用例仍未真实执行。完整 LEDE 构建后还须 R3G v1 设备验收，不宣称镜像安全可刷。
4. 不为 SmartDNS/miniupnpd 臆造运行状态或硬件支持；DNS 源码/mock 合同已随可见集成补齐，并在目标构建与 R3G v1 硬件验收前保持未验证声明。当前无仓库授权、无发布/提交/推送、无完整固件、无设备命令。
5. 每约80轮实际 compact；上次实际 POST 已接受且已收到压缩检查点。CLI `C:\Users\Administrator\AppData\Roaming\rune-opencode.stable\cli\2.6.4-x64-05c1634b320d\opencode-cli.exe`；当前 session ID 从 `OPENCODE_SESSION_ID` 取，API `POST /api/session/<ID>/compact` JSON `{}`。再次管理 OpenCode 前须加载 opencode skill，别用 prose 冒充执行。

## 上轮已完成与实跑证据（旧源码快照）

- 多代理结果已收齐，均已停止编辑；主代理已整合，未提交/推送。
- 旧源码快照曾运行 Node、Python discovery 和 Windows 纯核心检查；这些历史计数不再作为当前结果，当前权威 Node 结果只看本文件上方的最新记录。
- 这些旧检查不执行生产 CGI/Git/make/设备命令；Windows 核心使用真实 json-c，仍不能推出 Linux/sanitizer 结论。
- 两个 verifier 的 `--self-test` 均通过，使用合成镜像，不是固件构建。
- `tests/mips.ps1`：完整八源文件与已有真实 libuci/json-c 静态链接通过，核对 ELF32 little-endian / MIPS32r2 / o32 / soft-float / 无动态解释器；**379136 字节**，SHA-256 `7dfe6568fa65a9f32917c96d60834bd7c698c6379374fef404105794c876ec4a`，目标程序未执行。
- 链接报告：`build/mips-link-check/20261223T094450099-954e4289/result.json`。输入/编译器/头文件哈希编译前后比对，防止并行编辑混淆证据；哈希不代替库来源核验。
- **历史旧快照（legacy，不是当前直接保存合同证据）：** 浏览器 Chrome 158、本地 `8089/?demo=1`：DHCP 添加保存、LAN pending 人工保留/撤销、改密、模拟重启、重新登录及首次设密成功；演示操作明确只作用于本页内存，无设备 fetch，密码输入清空，无横向溢出。此前非 demo 根页的预期 session 404 仍保留在同 tab 日志，不算 demo 错误。
- Node/Python discovery 已接入 `.github/workflows/test.yml`；固定 chroot 集成独立列出。`tests/host.sh` 固定 fetch 改用共享瞬态重试助手。
- 压缩后最终检查通过：57 个源码文本为无 BOM/NUL 的 UTF-8/LF；7 个 Shell、其中 3 个另过 Dash、2 个 PowerShell AST、6 个 Python、12 段嵌入 Python、8 个 JavaScript、2 个 JSON、2 个工作流及其 8 段 run、6 段夹具 Shell。只解析，不执行部署/CGI；工作流解析不是 Actions 通过。

## 历史主要修改（早于当前续作）

- **历史旧实现（legacy，不适用当前直接保存合同）：** 配置：持久 confirmed 标记防止清理中断误回滚，校验快照/事务对应、提交落盘与 fsync、静态租约可用性，网络变更重载 dnsmasq；boot 恢复与手动 restart 分离，首次启动限制继承监听及开放 Wi-Fi。
- 构建：固定 LEDE/feeds 不变；旧快照本地持续重试、CI 有限，当前已统一默认 attempts=0；不重试校验/认证/编译错误；加强 uImage/fwtool CRC/板型/版本核对并禁用无关 OPKG 公共源，保留 OPKG/签名校验。
- **历史旧实现（legacy，不适用当前直接保存合同）：** 前端：修正所有 demo 误称设备操作的提示；会话/事务乱序保护、轮换 CSRF、pending 阶段、UTF-8 字节提示及输入约束；未改变 IPv6 时不提交可选字段。
- 后端：固定 argv 子进程超时/错误/输出上限、真实提交 UCI 来源策略、租约 FIFO/字节/条数限制；补合法中文/emoji ubus 严格预扫描（修复已复现 json-c STRICT 非 ASCII 误拒）。
- 主代理：完整目标链接脚本、测试入口/CI、`test_sandbox.py`、CGI 隔离用例和全部文档。
- **历史旧测试计划（legacy，不适用当前直接保存合同）：** `tests/test_cgi.py` 扩展 Host/Origin/CSRF、非法帧、pending 全部写入冲突、FIFO、过期注入、丢失 runtime 恢复、新 LAN 认证/旧 token 拒绝、持久确认后 runtime 丢失、租约冲突及 dnsmasq 调用。**这些真实 Linux 集成用例尚未执行**；注入不是真实等 90 秒/掉电。

## 交付与后续

- 当前本地收尾状态与结果以本文件顶部及 `docs/VALIDATION.md` 为准；历史计数不沿用。
- 用户提供 GitHub 仓库/执行 Actions 后才可得到 Linux native/sanitizer/chroot 与完整 LEDE make 证据；没有授权不发布。
- 旧快照的 boot 只记日志/无健康门槛两项实现缺口已经补齐，但仍是未通过 Linux/procd 故障验收的发布阻断，不能因 mock 测试通过而关闭。
- 当前浏览器在演示概览，tab `tab_12accbe7-be1e-445e-ac28-1beb64b27cf0`；后台预览 `PORT=8089`。本轮没有生成固件、发布 GitHub 或执行设备命令，不能称安全可刷。

## 本机工具说明

Node 不在 PATH；本机现有 Node/Python/Zig 在 `C:\Users\Administrator\AppData\Local\Temp\opencode\r3g-tools`。正式 Linux/Actions 入口不依赖该路径。

压缩前已通过现有 OpenCode CLI 实际 POST `/api/session/<ID>/compact`，返回 `type=compaction`、`delivery=steer`，表明请求已接受；没有把 prose 中的 `/compact` 当作实际压缩。当前会话已经收到压缩检查点。

已完成代理：配置 `ses_d5df0ac88ffemzt38mglcnc4dZ`；构建 `ses_d5df0ab4bffe6p4uA0bL3dj1BE`；前端接续 `ses_d5dd58df1ffeWxMTFQidkB13Oc`（旧代理也最终交还，均停止）；后端 `ses_d5df0ab42ffeMHT4TnNkAspJGh`。无需轮询或重启任务。

本轮代理均完成：心跳 C `ses_d5ced32c6ffeZNHvuhKSDpzMnB`；文档 `ses_d5ced3178ffebymc2fmVXVmeA8`；隔离驱动 `ses_d5ced3274ffeTWUZG9cAJ1nXqz`。不需轮询、重启或继续委派同一工作。
