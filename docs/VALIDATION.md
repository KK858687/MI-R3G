# 验证记录

## 2026-12-31：界面与维护整合（源码回归冻结）

本节优先于下方旧快照。交付为开发源码增量，不是固件；目标仅为 R3G v1，不支持 v2。改动及基线见 [本轮修改报告](CHANGE-REPORT-20261231.zh-CN.md)，合同与明确限制见 [维护和账号说明](MAINTENANCE-ACCOUNTS.zh-CN.md)。

| 验证层级 | 最终结果与证据 |
| --- | --- |
| Windows / Node | `node tests/run.mjs` 共 **824 项，823 通过、0 失败、1 跳过**。入口包含根 `tests/` 和 `package/r3g-ui/tests/`。日志 `build/continuation-node-final-20261231-062222.log`；唯一跳过为本机缺少宿主原生 libuci 的维护内存导入检查。包含静态合同、DOM/内存行为和源码派生 C/ucode 夹具，不执行生产 CGI。 |
| Windows / Python | `python -B -m unittest discover -s tests -p 'test*.py' -v` 共 **322 项，215 通过、107 跳过、0 失败**。日志 `build/continuation-python-final-20261231-054639.log`；平台、shell、原生服务条件不满足的项目仍跳过，不是全部服务验收通过。 |
| Windows / 纯 C 核心 | `tests/windows.ps1` 以已有 Zig/真实 Windows json-c 和 WinSock 转换适配执行 **435 项断言通过**；`build/continuation-core-final-20261231-060807.log`。不等于 Linux/POSIX 或 sanitizer 验证。 |
| MIPS / 仅目标链接 | `tests/mips.ps1` 对全部 **11 个 C 单元**使用已有真实 libuci/json-c 静态库链接。ELF32 little-endian MIPS32r2 / o32 / soft-float，**932516 字节**，SHA-256 `a0cb6f992477661aad41859b615ce3a2b73ed6642dbcadf636a9ab106dbfb2ab`。报告 `build/mips-link-check/20261230T220807820-560dc0e7/result.json`（UTC 文件名）；链接后再核对 **67 项输入摘要全部一致**，见 `build/validation/20261231-delivery/final-inputs.json`。目标程序未执行，既不是 SDK/LEDE 构建，也不证明库来源或硬件行为。 |
| 构建校验器 | `verify-config.py --self-test`、`verify-artifacts.py --self-test` 均再次通过，使用合成配置/镜像，不是实际固件。固定 `config/sources.lock.json`、`config/r3g.config`、mwan3 配方与三包基线逐字节相同。 |
| Edge / 静态 Demo | 现有真实 Edge 159 四视口为 **1920×1080、1366×768、390×844、320×700**。`build/validation/20261231-browser-percent-4view/final-freeze-results.json` 记录连接限制、MAC 限制及 NAT 的20个最终布局快照：页面不横向溢出，原行编辑仅一组表头，分组/时间“新建…”弹窗可打开，源地址不缩放，TCP/UDP 为 numeric 文本框；无 JS 异常或 CGI 请求。截图的 HTML/CSS/admin-pages 与本轮源码一致，但其中 `app.js` 为最后3行 Demo MAC 分组引用保护之前的版本，不能把截图报告中的旧脚本摘要当最终脚本。最后脚本的补充重载记录与归档摘要须另行核对，结果见归档后独立清单；没有重拍或替换 README 的五张旧图。 |
| 本地静态解析 | 当前 209 项源码白名单中，204 份文本通过 UTF-8/无 BOM/NUL/冲突检查；69 个 JS/MJS、24 个 Python AST、21 个 sh、2 个 JSON、2 个 YAML、2 个 PowerShell AST 通过；114 个 Markdown 本地文件链接有效，5 张旧 PNG 块结构/CRC 正确。`build/validation/20261231-delivery/syntax-final.json` 未排除任何活动测试。现有精简 Git 没有 GNU Bash，**4 个 Bash 文件及10段工作流 run 本轮跳过 Bash 解析**，未下载或用 sh 冒充；YAML 结构已解析。解析不是工作流执行，Git sh 也不是目标 BusyBox。 |

整合过程中的 37、59 或最终首轮 2 项失败均已分类修正后重跑；只有上表最终结果作为本次 Node 证据。最后两项是安全编辑行去掉重复可见“出口”标题后的旧夹具：改为验证 `aria-label`、说明关联、原行列对齐及三个出口选项，没有删除生产保护。另保留 MAC 分组被启用/停用访问限制引用时禁止删除或清空、拒绝后内存不变的真实缺陷回归。

### 归档证据与冻结约定

源码与文档冻结后才生成本轮 ZIP；最终 UTF-8 差异计划及209项源码摘要保留在 `build/validation/20261231-delivery/`。归档后的独立 ZIP CRC、逐文件新旧摘要、模式、三基线叠加及最终浏览器脚本重载的核对结果写入 `dist/r3g-lite-v1-ui-maintenance-delta-20261231.verification.json`，不回写已归档源码。该清单须有实际通过记录才算交付完整，不能仅凭文件名或本节的流程说明推断核验已完成。若冻结源码还需更正，必须用新包名重做，不能覆盖旧包。

`test-inputs-before-final.json` 名称沿用早期计划，实际在最终 Node 结束后采集122项代码/测试摘要；之后核对均一致，属于运行后冻结清单，不是运行前后双快照。上表日志和后续完整源码快照应分开理解。`build/` 中开发日志、浏览器截图与核验工具不进入增量 ZIP，交付摘要及归档完整性以同名 sidecar 为准。

### 未完成的验证及功能

- 当前修订没有 Linux 固定沙箱 CGI/真实服务、固定 LEDE 固件构建或 R3G v1 实机验收。不能宣称安全可刷；没有上传、发布或刷写。
- 维护上传、校验、恢复、升级、排队重启、账号库和锁内并发仍需在固定 Linux wrapper 及目标服务验证。配置恢复为逐文件替换/尽力回滚，不是断电事务。
- 独立账号库仍为 `integrated:false`，没有接入 VPN 协议认证；开始/到期时间也不限制 VPN 登录。Demo 禁用真实维护与账号库，不把模拟操作当设备结果。
- 按用户要求，本轮不扩展双 WAN 策略，保留已有基础功能。按实际出站线路开放 UPnP 及 VPN 截图扩展仍未完成。

## 历史：2026-12-30 VenCI 双 WAN 开发源码（小米 R3G v1）

**历史交付范围：2026-12-30 开发源码。** 本节只对应当时的修订，不是当前整合结果；当时没有生成该版固件，不能据此判断可刷写性。见[功能与共存边界](MULTIWAN-AUDIT.zh-CN.md)、[软件包中文清单及默认状态](PACKAGES.zh-CN.md)和[WAN2 DNS 保存范围](WAN2-DNS.zh-CN.md)。

| 验证层级 | 结果与证据 |
|---|---|
| Windows / Node 22.24.0 | `node tests/run.mjs` 586 通过，0 失败，0 跳过。包括界面模拟、源码合同和抽取函数夹具；覆盖联合保存、读回失败、导航锁、草稿、三类限额、时间分组、首启中断及故障恢复。日志 `build/node-1230-freeze.log`。 |
| Windows / Python | `python -B -m unittest discover -s tests -p 'test*.py'` 共 302 项，184 通过、118 跳过、0 失败。隔离驱动单测不执行生产 CGI。`verify-config.py`、`verify-artifacts.py` 的 `--self-test` 均通过，使用合成输入。 |
| Windows / C | `tests/windows.ps1` 核心 435 项断言通过。`tests/mips.ps1` 使用 Zig 0.14.1、已有真实 libuci 和 json-c 静态库，九个后端编译单元链接成 ELF32 little-endian MIPS32r2 / o32 / soft-float，864392 字节，SHA-256 `f27da0530ef892afdc8d89c6a26a892c489b7f33d5973ceaea998480355e7e75`。核对链接报告的 63 项输入，未执行目标程序。报告 `build/mips-link-check/20261230T140141723-f62f67af/result.json`。 |
| 防火墙模板 | 本地缓存解包，顺序应用七个 LEDE 补丁和项目 900、901。ucode WASM 渲染 NAT 59、VPN/IPv6 37、连接限制 30、DHCP 13、MAC 41、时段 13，共 193 通过、2 项原生 nft 跳过。复核 27 项输入摘要。未使用校验失败的镜像站下载文件；缓存渲染不能证明固件构建使用了相同归档。 |
| 补丁与首启 | mwan3 六个补丁顺序应用并通过 24 项专项检查。首启脚本中断重入、监听禁用及三个启动/停止链接使用夹具核对。未验证目标设备实际引导。 |

### 复查方法

按源码打包范围清点 178 个文件。对 173 份文本进行三轮全量程序逐行检查；5 张 PNG 单独解析文件块和 CRC。第一轮检查 UTF-8、控制字符、冲突标记和私钥头等；第二轮核对补丁段行数、文档链接、HTML 标识与引用、CGI 动作及选包表；第三轮检查源码与归档内容、脚本语法、目标链接和渲染输入是否一致。47 个 JS/MJS、21 个 sh 脚本、4 个 Bash 脚本及 2 个 PowerShell 脚本经过语法或解析检查。另直接复读改动及相关控制流，覆盖范围见[分项复查](MULTIWAN-AUDIT.zh-CN.md#4-三轮复查与功能取舍)。未完成同一冻结版本全部文本的三次独立人工通读。

### 仍须验收

- 本机没有可用的 Linux 隔离环境。新加的 WAN2 DNS、双 IPv6、DHCP 分区、DNS 接管撤销失败和时段候选等 `tests/test_cgi.py` 场景尚未由固定 wrapper 执行。服务替身不证明实际 UCI、内核转发、租约、重拨或 PPPoE 重连结果。
- 主备、均衡、端口迁移、四包恢复、管理可达性、双 IPv6 前缀与出口、实际 DNS 路径、TCP/UDP 计数和卸载互斥需要原生环境及实机验证。DNS 关闭时删除片段不代表已加载的规则已经消失；重载失败后下次明确保存 DNS 会按运行时标记再次请求重载，仍要核查实际规则。
- 固定 LEDE 与 feeds 尚未完整构建。依赖闭包、IPK 版本、内核 ABI、镜像内容和大小应取自同次构建。单包在线升级可能恢复上游启动脚本；未验证逐包升级。旧固件、旧 CI、Demo 及以下历史记录均不能替代本版结果。

## 历史：2026-12-28 VenCI 集成版

适用机型为小米 R3G v1。以下按运行环境区分，任何主机测试都不能作为刷写或硬件验收依据。改动范围见[中文修改报告](CHANGE-REPORT.zh-CN.md)，历史 CI 修复见 [PROGRESS.md](PROGRESS.md)。

| 层级 | 结果及范围 |
| --- | --- |
| Windows / Node 22.17.0 | `node --check` 检查 `app.js` 通过；`node tests/run.mjs` 410 项，397 通过、0 失败、13 跳过。跳过项依赖本地 shell 或 Windows Zig 等工具；含静态与模拟测试。 |
| Edge Demo | 1920×1080、1366×768、390×844、320×700 四档通过：IPv6 长目标与网关单行、窄屏仅表内滚动；三种 DHCP 快捷操作的加入/移除尺寸及焦点、ARP 无障碍名称、移动导航、品牌对齐、取消添加与 PPPoE 时间确认。800px 视口可见演示 IPv6 路由。五张 1280px README 图从 Demo 截取，截图流程无横向溢出、JS 异常或 CGI 请求。 |
| Ubuntu 集成版运行源码 | 普通及 ASan/UBSan 核心测试各通过 419 项断言，使用真实 libuci/json-c 完成原生链接。固定 sandbox 459 次隔离 CGI 通过，使用真实 libuci 和 shadow 认证，服务启停由夹具模拟。启用隔离服务夹具的 Python 全套 196/196 通过。`verify-config.py` 和 `verify-artifacts.py` 的合成夹具自测均通过。 |
| Ubuntu / Node | Node 18.19.1 全量入口因前端行为测试长时间占用 CPU 而终止；未通过全套。与 CI 同主版本的 Node 22.17.0 复测在源码打包时尚无通过结论。 |
| 独立服务夹具（早期集成快照） | 真实 UCI、SmartDNS 47.1、BusyBox cron 及独立 nft 环境的 DNS 专项 46/46。dnsmasq 2.93 在两个隔离子网中返回 6 次 DHCP ACK，验证每池四个 DNS、静态租约留空时的网关 DNS、手填两个 DNS、显式掩码。隔离防火墙/DNS 数据包 66/66、SmartDNS 转发 8/8；目标 nftables 版本及 R3G v1 真机仍需测试。 |
| MIPS / 目标库 | 本次 Windows 目标链接缺少 MIPS/musl 的 `libuci.a`、`libjson-c.a` 及 `uci.h`，现有 Zig 执行 `version` 退出 `0xC0000005`。下方旧链接仅对应旧快照。 |
| 本次固定 LEDE 构建 | 源码打包时尚无完整构建结果；未核验本次目标固件产物。 |
| 旧基线完整固件 | 用户提供的 Actions 构建 `52212970481-1` 成功，重算 `SHA256SUMS` 的 18 项均匹配。该固件早于本次 SmartDNS、WAN 和 UI 更新，未刷写或在真机启动。 |

仍须分别验证目标 nftables 1.1.6、真实 uhttpd/TLS、procd 启动和重载、PPPoE 链路定时重拨、整机重启与 R3G v1 硬件。直接保存没有设备侧 90 秒确认或自动回滚；失败时可能已有部分写入，请重新读取配置和服务状态。完整设备验收见 [TESTING.md](TESTING.md)。

---

## 历史资料：2026-12-26 及更早的源码快照

以下是早期阶段记录。章节中的“当前”“本轮”均指当时的源码，已由本页首节的集成版记录更新。早期描述的待完成检查也不适用于本次已补测的项目。

## 上一轮完整重跑结果（2026-12-25，Windows 开发主机；旧源码快照）

- `node tests/run.mjs`：**191/191 通过，无 skip**。这是静态、source-derived 和 mock 合同测试；虚拟文件/UCI/服务调用不代表目标运行。
- `python3 -m unittest discover -s tests -p 'test_*.py' -v`：**126/126 通过**。包括 build-policy、sandbox-driver 和源码归档工具的离线测试；Linux chroot 集成没有在 Windows 执行。
- `scripts/verify-config.py --self-test`：通过；`scripts/verify-artifacts.py --self-test`：通过。两者使用 synthetic fixtures，不是 LEDE 构建或镜像验收。
- JavaScript module 语法：**16 个文件通过**；PowerShell AST：**2 个文件通过**；JSON 语法：**2 个文件通过**。
- `tests/mips.ps1`：完整 9 个后端 C 源文件以现有真实静态 libuci/json-c 链接成功，MIPS32r2/o32/soft-float ELF **562108 字节**，SHA-256 `ea2ca65ee6f8785cda3e2451367b8211481b37d28490b035826406358ef7c944`；报告为 `build/mips-link-check/20261225T021125592-b0a89034/result.json`。二进制未运行，这不是 SDK/LEDE 固件构建。
- `scripts/package-source.py` 的归档单元测试：**7/7 通过**；最终 ZIP 在本文和源码停止编辑后生成并单独核验。ZIP 是开发源码包，不是固件。
- 前一快照的新功能专项合同：设备实时流量 **4/4**、NTP/WOL/ARP **18/18**；前端行为 **79/79**。本地演示浏览器复核了导航切换回顶（`scrollY=0`）和 NTP 自定义输入可见性；演示不连接真实设备。当前新主线仍待最终合并全套重跑。

## 2026-12-26 配置合同与验证边界（历史）

### 2026-12-26 当前 Windows 证据（不代表目标运行、固件或硬件验收）

- Node Windows 本轮完整入口：`tests/run.mjs` **317/317 passed, 0 skipped**；前端行为 **96/96**；配置、hardening/security、DHCP mask、static/feature、device traffic 合并专项入口 **99/99**。这些 source/mock 合同不能代替真实服务或固件测试。
- 统一入口早期诊断为 **314 tests / 296 pass / 18 fail**；测试 owners 更新 backend extraction、demo/DNS/Wi-Fi、WOL 表格和即时删除合同（专项分别 **6/6**、**34/34**、**50/50**），随后主会话最终复跑通过 **317/317**。
- Python Windows `python -B -m unittest discover -s tests -p 'test_*.py' -v` **137/137**；包含构建策略、synthetic 产物、odhcpd provenance、源码归档 fixtures 和 sandbox-driver 单元。Windows 没有运行 sandbox driver/真实 CGI 到开发机 `/etc`，也不证明 Linux integration、固件或真机。
- `tests/windows.ps1` 用已有 Zig 与真实 Windows json-c 构建并运行 core tests：**419 assertions passed**；`app.js` Node syntax passed；两份 PowerShell 脚本 AST parse passed；`config/sources.lock.json` 与 package `headers.json` JSON parse passed。这些不替代目标 Linux 构建。
- 主会话于 2026-12-26 再次运行 `verify-config.py --self-test` 与 `verify-artifacts.py --self-test`，两者均通过；`verify-artifacts` 使用 synthetic image fixtures，绝不等价于真实固件构建。
- C owner 报告 `config.c` 包含 DHCP mask 后的 MIPS32r2/o32 静态链接为 **631312 bytes**，SHA-256 `595e7ca5f4c6a8c1a15da6df2a1eb2894578a46ed651e7d4c73ed928f2584421`，见 `build/mips-link-check/20261225T204342098-7199f022/result.json`；目标二进制未运行。这不是 LEDE 完整固件构建或设备验收。工作区持续编辑时，该报告不涵盖其后变更。
- 主会话最新重跑 `tests/mips.ps1`：当前 C 输入以 MIPS32r2/o32/soft-float 静态链接为 **637264 bytes**，SHA-256 `10d03c255a5c14750c2c37b1137fd34713f40b387e25ce423af7a528b7dcd949`，见 `build/mips-link-check/20261225T221354971-baf20caf/result.json`；目标二进制未运行。该结果不是 LEDE 完整固件构建或设备证据。
- 主会话复算该链接报告中仍存在的 C/header 文件哈希 **49/49匹配**；这仅核对静态链接输入，没有执行链接产物。
- 用户批准将未实现的 static-PD 正式延期，保持 UI/API unavailable；构建门禁仅继续核验 pinned odhcpd recipe/source provenance，不要求未实现 patch/helper。按此合同的完整 Node 回归 **317/317**、Python discovery **137/137** 均通过。
- 主会话 Python discovery：`python -B -m unittest discover -s tests -p 'test_*.py' -v` **137/137**通过。Sandbox 集成驱动仅做 Windows 单元合同，没有调用开发机生产 CGI/recovery/watchdog，也没有在 Linux/chroot 运行。
- 当前包 `dist/r3g-lite-v1-development-source-20261226.zip` 有 **75** 个源码文件；SHA-256 记录于同名 `.sha256` sidecar 和 manifest，manifest、checksum、ZIP CRC 与 entry count 已核对。旧 `dist/r3g-lite-v1-development-source.zip` 保留不覆盖。源码包只表示开发源码，不是固件，也不代表设备已验证。

- `network`、`wifi`、`dhcp`、`vlan`、`ipv6`、`routes`、`dns`、`nat` 及其它可写配置 action 均采用直接保存：后端校验后直接执行受限 UCI 写入和有界 service apply/reload；**不创建设备侧 pending、90 秒确认窗口、持久回滚快照或自动恢复**。旧 `apply.status` / `apply.confirm` / `apply.revert` 为 legacy / not applicable，新页面不得调用。
- 普通编辑/新增行保留草稿，由底部“保存”提交。配置启停按钮和已保存行删除即时提交（删除先二次确认）；从最近读取基线只修改目标行，不夹带其它草稿。新建未保存行删除仅本地移除；加入类客户端快捷操作仍遵循草稿保存合同。当前完整 Node/source/mock 合同 **317/317 passed**；这不代表目标设备服务执行。
- 保存超时、断网、服务失败、重启或掉电不触发自动回滚，失败响应不保证没有部分写入；不得自动重试配置写入。改变 LAN IP 后在新地址重新认证并读取配置/服务状态，不再进行旧式人工确认。
- 当前合同不等于 Linux、procd、真实目标服务或硬件行为已验证。Node/Python 回归和 MIPS 链接结果只对应上方列出的源码快照；输入哈希不代替库来源核验。
- 静态/mock/source 检查只证明所检查的合同；Windows 主机执行不证明 Linux/POSIX；真实库 MIPS 静态链接不代表目标程序已执行；完整 LEDE 固件构建与 R3G v1 硬件验收还须各自提供独立证据。目前未构建完整固件，也不能称镜像安全可刷。

### DDNS 页面与服务商能力

- 独立 DDNS 页面与 `ddns` action 按 [DESIGN.md](DESIGN.md) 合同整合，显示 Cloudflare、3322、花生壳、DNSPod、阿里云、自定义六类服务商；页面或选项存在不证明目标运行可用。
- 固定 packages feed 的 ddns-scripts 2.8.2-58 源码证据包含 base `3322.org` 和 `oray.com`，但两者 provider JSON 使用 HTTP；在 HTTPS 传输兼容性独立核实前，生产能力应标为 unavailable。Cloudflare 与 DNSPod 分别需要 `ddns-scripts-cloudflare`、`ddns-scripts-dnspod` 扩展包；各服务商仍须按固定 provider JSON、脚本、curl/CA 与 init 契约 fail-closed 核验。
- **阿里云当前缺少固定 feed 的包/服务证据，在目标包能力证明前必须保持 unavailable 并拒绝写入（409）。** 不得从服务商名称、相近脚本或 UI 推断支持，也不得伪造更新成功。
- 凭据只写不读；更新结果只能来自真实 DDNS 服务状态或明确 unavailable/error。目前没有 DDNS 目标服务执行、真实服务商更新或 R3G v1 硬件结果。

## 此前 UI 中间快照（非当前最终重跑）

- 浏览器 `127.0.0.1:8089/?demo=1`、800px 视口复现并修正 DHCP静态分配错列：6 个真实表头与 6 个动态单元格一一对应，均为标准 table-row/table-cell，列宽为 76/112/140/112/145/70px；`::before/::after` 不再生成表头。该检查是浏览器演示布局，不是 DHCP 设备行为验证。
- 中间动态样式注入方案已移除，改为静态 `app.css`；该快照的分项 Node 为前端 20/20、行为 34/34、配置提取 7/7，无 skip。当时 DNS 新 action 使旧功能 inventory 需更新；这些结果不表示当前 inventory 或直接保存合同通过。
- DHCP服务分组、客户端元数据/快捷操作、路由目标/掩码分列、表格表头与数据整体居中已有工作区实现；黑名单设备名称列、客户端黑名单切换/固定操作列、状态即时切换及 DDNS 仍须随最终合并一起复核，不列作最终通过。原七项主线以及 NAT/UPnP/DNS/DDNS 的服务、Linux、完整固件、硬件均未因这些 UI 检查得到验收。

## 此前辅助重跑（2026-12-25，中间源码快照）

- Windows Python discovery：**118/118 通过**。此前 SmartDNS synthetic artifact fixture 的 pinned `packages` feed ownership 已补齐；真实依赖归属检查仍 fail-closed。该结果不代表 Linux/固件/SmartDNS 服务运行。
- `tests/test_backend_contract.mjs`：**6/6 通过**，内存 C harness **1131** 断言，客户端元数据 **762** 断言，边界解析 **72** 断言。真实 json-c/Zig 编译，文件/UCI/系统调用为 double；不代表 libuci/POSIX/CGI/目标运行。
- DHCP telemetry 代理的 MIPS 静态链接报告：`build/mips-link-check/20261224T194752784-a9fe4191/result.json`，494516 字节；DNS 后端代理随后重跑报告为 **494628 字节**，目标二进制未运行。当前前端/配置源码仍有后续编辑，最终必须重新链接并记录新报告，不能复用这两个中间快照。

## 2026-12-25 历史网络功能合同快照（旧 guarded-save，非当前结果）

- **历史旧快照：**使用现有 Node.js 22.24.0 执行 `tests/run.mjs`：**96/96 通过，无 skip**。包括当时的新 C action handler/字段合同、DHCP reversible `config_set` 编排、MAC clone、R3G v1 VLAN 端口、独立 IPv6、路由 GET/POST、WAN → LAN1 → LAN2 路由接口选择、共享 VID 的 LAN2 省略、独立 LAN2 防火墙/活动 DHCP 安全条件、DHCP server/blacklist 前端回归，以及固定 dnsmasq 2.93 源码机制证据。C 提取函数中的 UCI、文件、锁、时钟和服务均使用测试 double；这不是当前直接保存结果，也不是目标 UCI、swconfig、fw4、Linux route table、真实 DHCP 客户端、procd 或硬件结果。
- 新文档/API 合同检查通过；路由 `interface` 字段未改名，接口选择顺序固定为 WAN、LAN 1、独立 LAN 2；共享 LAN1/LAN2 VID 不暴露独立 `r3g_lan2` 端点。租约空 `dns` 继承服务 DNS，非空值使用每主机 dnsmasq option 6 tag；黑名单两族均为 `{mac,disabled}`，停用项保留 firewall 规则但关闭 enforcement，**不提供 DUID denylist**。这些是 JS/静态 mock/source checks，不是 libuci、swconfig、fw4、Linux route table、真实客户端或硬件结果。
- 该次全量回归也覆盖设计字段、WAN/LAN MAC clone、R3G v1 VLAN、路由/DHCP 子页面、两族 MAC blacklist 和 DNS 源码合同；状态左置、删除右置与确认删除按当时可见 UI 渲染逻辑记录。上述结果只代表静态/mock/source 检查。
- 当时 SmartDNS DNS 加速与 NAT/UPnP 尚在并行集成；该快照不能用于判断后续字段或包状态。后续 DNS/NAT 已有后端及 DNS 页面代码，仍须目标构建、服务检查和 R3G v1 硬件验收。miniupnpd 目前未打包，UPnP 返回 unsupported，写入返回 409；不能由菜单或本地 Node 结果推断运行时可用。
- 当时已更正两族黑名单按 MAC 表示，当前完整条目合同为 `{mac,disabled}`；IPv6 机制为 firewall4 DHCPv6 UDP source-MAC，不声称 DUID denylist。当时 DHCP 可回滚确认及 demo pending 处理为 **legacy / not applicable**，不是当前保存流程。
- 该次只运行 Windows 主机 Node 测试，未运行 Python、Linux native/chroot、真实 procd、完整固件或设备测试；其它历史 Python 结果另列，不补作本次直接保存证据。

## 较早的辅助证据（不作为当前测试总数）

- 较早日志、Python discovery 和 Windows 纯核心检查均按各自源码快照解释；它们不更新当前 Node 总数，也不执行生产 CGI、Linux native/chroot 或设备命令。
- 这些辅助检查使用 mock 或真实 Windows json-c 的受限边界；不能推出 Linux/POSIX/CGI/真实 procd 或真实 libuci 运行证据。
- 两个 verifier 的 `--self-test` 曾实际通过；使用合成产物，不代表真实 LEDE 依赖或镜像构建。
- 完整 MIPS 静态链接：`tests/mips.ps1` 实际通过，产物 **384432 字节**，SHA-256 `a1c143e195bfac0de89ac11055ad75cbac5ea0ac1afadc11c142e052f9d273ac`；已核对 ELF32 little-endian / MIPS32r2 / o32 / soft-float / 无动态解释器，目标程序未执行。输入库为现有真实静态 libuci/json-c；这不是 LEDE SDK、完整固件或运行结果。报告在 `build/mips-link-check/20261223T133708075-afc40979/result.json`，含编译前后核对的源码/库/头/编译器哈希；哈希不代替来源核验。
- 该旧快照最终 **59** 个源码/文档文本通过严格 UTF-8/LF/无 BOM、NUL；**6** 个 Python、**11** 段嵌入 Python、**10** 个 JS、**7** 个 Shell（**3** 个另过 Dash）、**2** 个 JSON、**2** 个工作流及其 **8** 段 run、**6** 段 Shell 夹具均解析通过。两个 PowerShell runner 另通过 AST parse；**11** 份 Markdown 的围栏及 **27** 个本地链接路径有效。工作流使用已有 PyYAML 6.0.2 并拒绝重复键；stdin 传精确 LF 字节避免 Windows CRLF 干扰。报告：`build/validation/20261223T-final-gates/syntax.json`。只解析，不执行部署或工作流，**不是 Actions 通过**。

### 此前浏览器演示记录（旧 guarded-save，本轮未重做）

- Chrome 158、本地显式 `?demo=1`：DHCP 添加保存、旧网络 LAN 人工确认/撤销、改密、模拟重启、登录和首次设密保持“本页内存、非设备”提示，密码输入清空，无横向溢出；演示交互无设备 fetch。此前非 demo 根页一次预期 CGI 404 仍留在该 tab 日志。人工确认/撤销属于 legacy；此记录不是当前直接保存、设备、TLS 或当前后端的验证。

各项仅对应其运行时源码；后续相关源码更改必须重跑，不沿用旧二进制或断言数。

## 旧快照当时尚未执行的验收（历史）

- Ubuntu `tests/host.sh` 的 native Linux 完整后端链接及 ASan/UBSan/泄漏检测（本地 Windows 未执行）。
- 固定 Linux sandbox/chroot 的 shadow 认证、实际 libuci 直接写入、服务 apply/reload 成功/失败/响应丢失、并发锁及无副作用拒绝路径（含 FIFO、Host/Origin）；不得在开发主机真实 `/etc` 执行生产 CGI/recovery/watchdog。
- Linux `fcntl` lease、SIGSTOP/CONT、全局锁屏障及真实 rc.common/procd 服务编排。旧 pending/expiry/confirm/revert 用例须标记 legacy / not applicable；旧 **21** 个心跳故障场景也未执行，须按新合同辨明适用范围，不能直接沿用。
- LEDE 完整 `make defconfig`、依赖闭包、固件构建、最终 manifest/镜像大小检查。
- 实际 uhttpd TLS 握手、Cookie/自定义头转发、LAN 跨 IP 重新认证。
- R3G v1 引导、交换机端口、双频 Wi-Fi、PPPoE、IPv6、卸载性能及连续运行。
- 网络变更各阶段的真实断电/闪存故障及实际配置状态；直接保存不承诺自动恢复。
- DDNS 实际目标包/provider capability、secret 脱敏、服务更新结果及 unavailable/error 路径；DNS/SmartDNS、NAT/firewall 与其它服务的真实目标行为。

## 旧恢复与心跳证据的适用范围

- **历史 guarded-save 实现：**init `boot()` 恢复失败时同步停留在每秒 recover-only 重试，成功后才注册 runtime watchdog。固定 procd `60fdbf00e924fff0a510c4ec31c520d35e69bfe1/rcS.c` 的串行 boot 队列、boot task 无 timeout 曾只读核对；夹具编排测试也曾通过。**真实 rc.common/procd 尚未执行**，该静态依据仅针对后续串行启动脚本，不阻止任意异步配置读者，也不证明当前保存会自动恢复。
- **历史 guarded-save 实现：**`network`/`wifi` 曾以五键严格心跳、独立 POSIX `fcntl` lease PID、3 秒新鲜度及 2.5 秒推进探测作为保存前门槛，并测试令牌/快照前的健康复核及拒绝路径。令牌、快照、pending 优先级和恢复编排属于 legacy；不能作为当前直接保存的通过证据。watchdog 心跳本身仅描述进程健康；**真实 Linux 文件、record lock、调度及暂停/恢复故障尚未验收**。

七项主线实现存在不等于发布阻断已经关闭；仍需 Linux/procd 故障验收、完整固定 LEDE 构建与 R3G v1 真机结果。DNS 加速、NAT/UPnP 与 DDNS 是追加集成范围，未完成目标构建/服务/硬件验收前不能宣称运行可用。

## 历史源码修正（各自快照，不代表当前验收）

- LEDE 默认 APK 与用户要求 OPKG 不同，配置显式切换；fw4 使用 nft-offload，不能用 ipt-offload 冒充。
- FreshTomato 部分 GUI 文件有额外使用限制，改为原创实现。
- 原始 json-c 宽松数字、重复字段、NUL 和 Unicode 边界不能直接交给默认 parser：请求先经有界语法/Unicode/重复键扫描，再构造 JSON 对象。
- json-c 0.18 的 STRICT 在本地 signed-char 平台对有效非 ASCII 文本发生拒绝；由先行严格扫描负责校验，避免把有效中文 SSID 当作非法 JSON。
- 跨 LAN IP 不能继承 host-only Cookie，须在新地址重新登录，不在 URL 携带凭据；当前直接保存不再追加人工确认。
- 系统空口令初始化与 Wi-Fi 密钥长度必须分别校验，不能共用“8 字符密码”提示。
- 同样复现并修正 ubus 合法中文/emoji 被 json-c STRICT 误拒，保持 64 KiB/32 层预算和严格先行校验。
- **legacy：**旧配置确认决定先持久标记，避免清理中断、丢失 runtime 后误回滚；曾加入虚拟故障断言，真实文件系统集成未跑，不适用于当前直接保存。
- 构建只重试已识别瞬态网络错误，本地和 CI 的固定 fetch/download 默认 `attempts=0` 可取消持续重试，保留单次及总 job/build 时限；不自动重编译，禁用无关运行时 OPKG 公共源，新增产物 CRC/元数据检查（CRC 不是签名认证）。
- 历史心跳 C 故障/`config_set` 编排回归覆盖时钟毫秒溢出；**legacy：**令牌生成之后的最终健康检查和持久快照门槛不再作为当前保存合同。
- **legacy：**隔离驱动曾修复 pending 时暂停/恢复误等 ready 心跳、expiry 恢复启动无条件等 idle 的竞态。暂停使用全局配置锁屏障后释放锁再做单次 POST，避免冻结锁持有者导致误报 busy；不触碰 watchdog 的独立 POSIX lease。曾新增严格协议适配与 21 个单次 POST 故障场景，动态发布器先停止/join 再恢复夹具；上述真实 Linux 场景未跑，须按当前合同重新判定适用范围。

完整验收计划见 [TESTING.md](TESTING.md)。在完整构建与真机验收完成前，本项目定位为**可继续构建验证的开发工程，不是可直接刷写的稳定成品**。
