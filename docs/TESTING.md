# 测试计划、执行入口与验收矩阵

## 1. 证据边界

本文主要是验收计划；实际执行记录见 [VALIDATION.md](VALIDATION.md)，二者不能混同。当前工作环境为 **Windows，无可用 WSL**。已执行的核心测试和浏览器演示不能代替完整固件或真机测试；无记录的用例统一标为“未验证”，失败与跳过不得计入通过。

| 层级 | 能证明 | 不能证明 |
| --- | --- | --- |
| Windows Node 静态/隔离行为检查 | JS 语法、静态契约、stub 条件下的前端/提取 C 函数和改写 shell 编排行为 | 完整 Linux 后端、真实 rc.common/procd、认证、TLS、设备配置已生效 |
| 固定 procd 只读源码核对 | 指定提交中串行 boot 队列与无 boot task timeout 的设计依据 | 实际 boot 调度、脚本生命周期、任意异步配置读取者隔离 |
| Python 测试驱动单测 | mock 条件下的夹具边界、请求解析与清理逻辑 | 真实 CGI、libuci、chroot 集成已执行 |
| Windows C 核心测试 | 同份校验/JSON 源码，WinSock 地址转换适配 | Linux 系统调用、完整 CGI、MIPS ABI |
| 浏览器 `?demo=1` | 页面交互、模拟错误与直接保存结果提示 | root 认证、真实 Cookie、设备看门狗、持久化服务应用 |
| Zig 完整静态 MIPS 链接检查 | 全部后端与所供真实库可链接，产物 ELF/ABI 标记符合检查项 | OpenWrt SDK/LEDE 工具链兼容、动态依赖、真实运行 |
| Ubuntu host + 真实库 | request/validate 单测、native backend 编译链接 | MIPS、uhttpd/procd、无线/交换机及掉电行为 |
| Linux 固定 chroot 夹具 | 应用层认证、真实 libuci 写入、stub 服务下的直接 UCI/service apply | TLS、真实服务/网络、procd、目标行为及掉电 |
| OpenWrt SDK/完整固件 | 对应配置的包/镜像构建、尺寸与依赖 | 实机网络隔离、性能和恢复 |
| 隔离实验室真机 | 指定板型/固件/拓扑下的行为 | 其它板型、版本或所有安全属性 |

`tests/host.sh` 和 `.github/workflows/test.yml` 提供真实 OpenWrt 库构建、完整后端链接和 sanitizer 测试。CI 日志按各步骤及对应源码版本核对；历史结果不可沿用到当前目录。

**实现与验收分开**：watchdog 心跳边界仍需单独验收；旧 recover-only 同步 boot 重试和 pending 恢复属于 legacy guarded-save 路径，不是当前直接保存合同。分别记录 Linux native/sanitizer/chroot、真实 rc.common/procd、完整 LEDE 构建及硬件故障验收。实际结果见 [VALIDATION.md](VALIDATION.md) 和 [PROGRESS.md](PROGRESS.md)，以对应源码版本为准。

## 2. 本地与 host 检查

### 2.1 Windows：Node 与 Zig

在仓库根目录 PowerShell 执行；先安装并记录实际 Node/Zig 版本，命令不在 PATH 时停止，不写“通过”。

```powershell
node --version
node tests/run.mjs
python -m unittest discover -s tests -p 'test_*.py' -v
zig version
```

已有可信的真实 MIPS/musl libuci/json-c 静态开发库时，执行完整链接与 ELF/ABI 检查：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tests/mips.ps1 `
  -ZigPath 'C:\path\to\zig.exe' -TargetPrefix 'C:\path\to\mips-prefix'
```

仅在开发 Windows 上生成、不执行目标程序；独立运行目录与 JSON 输入/产物哈希在 `build/mips-link-check`。路径参数、现有工具约定及证据限制见 `tests/README.md`。哈希用于标识输入，不代替库来源核验。

若只有匹配目标的真实 OpenWrt sysroot，也可单独作交叉语法检查，但必须与完整链接分开记录：

```powershell
if (-not $env:OPENWRT_SYSROOT) { throw '先指定真实 OpenWrt target sysroot' }
if (-not (Test-Path "$env:OPENWRT_SYSROOT/usr/include/uci.h")) { throw '缺少目标 libuci 头文件' }
$sources = (Get-ChildItem -Path 'package/r3g-ui/src/*.c').FullName
zig cc -target mipsel-linux-musleabi -mcpu=mips32r2 --sysroot "$env:OPENWRT_SYSROOT" -Wall -Wextra -fsyntax-only @sources
if ($LASTEXITCODE -ne 0) { throw 'Zig 检查失败' }
```

- 按 Zig 版本核对 MT7621 CPU、大小端、o32/浮点 ABI 等选项；通用 `mipsel-linux-musl` 不是 SDK 等价证明。
- `-fsyntax-only` 不链接。若使用桩头文件/替代库，只能记录“桩条件下的语法检查”；不能记录“真实 OpenWrt 后端编译通过”。
- Node 全部回归入口：`node tests/run.mjs`，自动发现全部 `tests/test*.mjs`。Python 单测采用 `python -m unittest discover -s tests -p 'test_*.py' -v`，需 Python 3.11+；只做 mock 的用例不冒充真实进程行为。纯 C Windows 测试见 `tests/windows.ps1`，需要现有 Zig 与真实 Windows json-c；不自动下载安装。正则搜索本身不能证明行为安全。

### 2.2 浏览器演示计划

1. 用本地静态服务器/IDE 预览，仅绑定 `127.0.0.1`，根目录为 `package/r3g-ui/files/www`；不要使用 `file://` 或对外开放开发服务。
2. 显式打开 `http://127.0.0.1:<端口>/?demo=1`，使用虚构口令、SSID、地址；抓包确认 demo 没有设备 API 请求，页面持续标注演示。
3. 覆盖窄屏/键盘、登录/首次设密、错误输入、保存按钮直接提交、未保存草稿、普通离开页面丢弃草稿、破坏性行删除确认、断网、隐藏标签页、超时及重复点击。
4. 去掉 `demo=1` 后 API 失败必须显示真实错误，不得自动替换演示数据；HTTP 预览不能进行真实登录/写入。
5. 展开默认收起的「DHCP服务」并检查四个子页。从其他页面重新进入黑名单应重读规则；客户端和黑名单状态约每 5 秒轮询。运行概览和实时流量约每 3 秒轮询，并保留页面和表格的滚动位置。检查过期提示；无需寻找页面通用刷新按钮或状态时间戳。
6. 在「应用服务 → DNS 加速」检查「DNS 设置」与「DNS黑白名单」两个标签页：转发规则和覆盖的新行先「加入列表」，再保存 DNS 设置；手填名单单独保存。已保存规则/覆盖确认删除后立即提交，并保留无关草稿。订阅新增、编辑及启停立即保存，订阅删除先确认。单条刷新在演示中不可用；设备验收按已保存的启用状态和 SmartDNS 模式判断，刷新只更新该订阅的规则数和时间，并保留无关草稿。
7. 演示中的保存结果和错误提示只由浏览器模拟，不计入设备 UCI/service apply 通过。记录浏览器版本、控制台、截图及未实现路径，不以页面可打开代替功能验收。

### 2.3 Ubuntu：真实库 host 测试与完整后端链接

使用独立 Ubuntu VM/CI runner；不要求 Windows 安装 WSL。在仓库根目录执行：

```sh
sudo apt-get update
sudo apt-get install -y build-essential cmake git pkg-config ca-certificates libjson-c-dev libcrypt-dev
# 还需 Node.js 22+ 和 Python 3；请以 .github/workflows/test.yml 的安装清单为准。
bash tests/host.sh
```

**不假定 Ubuntu apt 提供 `libuci-dev`/OpenWrt `libubox-dev`。** `tests/host.sh` 的验收契约：

1. 从 `https://github.com/openwrt/libubox.git`、`https://github.com/openwrt/uci.git` 获取源码，分别 checkout 脚本中固定的完整 40 位提交 SHA，并记录版本；不跟随移动分支/`latest`，下载失败不降级成桩库。固定 fetch 使用 `attempts=0` 对瞬态只读网络错误持续退避，每次 300 秒，受取消或 CI job 总期限约束，非网络错误直接失败。
2. 按 libubox → UCI 顺序，用 CMake 构建真实 C 库；关闭不需要的 Lua/示例等可选组件，将头文件/库安装至项目私有构建 prefix，不使用 `sudo make install`、不污染系统 `/usr`。
3. 通过正确的 include、library、pkg-config/RPATH 路径使用该 prefix，确认运行时实际加载了该版本；不能只拿真实头文件却链接另一套系统/替代库。
4. 编译并运行 request/validate 单测；核心测试链接真实 json-c，下一项完整后端链接使用已构建的 OpenWrt 库，不通过 mock 掩盖解析/ABI 问题。增加 ASan/UBSan 运行；不支持或跳过 sanitizer 要单列。
5. **另行编译链接全部 C 后端源码**，包含 main/auth/config/status 等，而不只是 request/validate 测试程序；解析真实依赖并链接平台 crypt 库。若启用 libubus，同样固定并构建匹配依赖。
6. 任一下载、构建、测试、完整链接失败均非零退出；输出依赖 SHA、工具版本、完整命令和脱敏日志。缺源码或缺库不得静默跳过。

在 GitHub Actions 中手动运行 **Tests**（`.github/workflows/test.yml`）。`host` job 依次运行 Node、Python、`Native C build, syntax, and sanitizer tests`（`tests/host.sh`，含完整后端链接）及隔离 CGI 步骤；单独确认每步结果。完整固件在 `.github/workflows/build.yml` 中手动触发；该工作流的推送和 PR 触发只运行静态检查。

host 单测只对内存/临时夹具操作。不要在开发机以 root 运行 CGI、`--recover`、`--watchdog` 或让测试修改真实 `/etc/shadow`、`/etc/config`；认证/事务集成使用可销毁隔离环境和测试根目录。

### 2.4 Ubuntu：固定 chroot 应用层集成

普通用户成功执行 `bash tests/host.sh` 后，**只通过固定包装入口**运行：

```sh
sudo bash tests/cgi-sandbox.sh
```

- 仅限可销毁 Ubuntu 开发 checkout，拒绝 OpenWrt/路由器；不接受自定义路径或任意参数。
- 包装器创建 root 属主 `0700` 的 `build/cgi-sandbox`，检查本地 ELF 与真实 staged 库，只复制所需依赖和合成夹具；不导入宿主 `/etc`、网络服务、挂载点或真实 `/proc`/`/sys`。
- `test_cgi.py` 的每次 CGI、watchdog、recover 调用都带固定 `chroot` 前缀。禁止绕过包装器直接运行生产程序。
- 驱动用例覆盖认证/CSRF、真实 libuci 读写、配置冲突、直接 UCI/service apply、apply 失败/响应丢失、watchdog 进程边界及 dnsmasq 调用、静态租约与 LAN 修改冲突、会话撤销和限流；另有心跳格式/文件/PID/实例/序列故障场景，每个单次 POST。动态夹具发布器先停止/join 再恢复原文件。Linux 隔离结果按 [PROGRESS.md](PROGRESS.md) 中记录的源码版本核对。
- 旧 `WAIT_CONFIRM`、deadline、`apply.confirm`/`apply.revert`、持久 confirmed 清理及 90 秒计时用例属于 legacy / not applicable；不得把旧夹具结果记为当前直接保存通过。CGI 环境变量注入也不是实际 HTTPS/跨 IP 浏览器测试；服务及遥测是固定 stub，不证明 procd、驱动、NAND 或真实断电恢复。
- 夹具与日志保留作诊断；再次运行拒绝旧根目录，不自动删除。需要重跑时用新的独立 checkout。
- `test_sandbox.py` 可在无 root 的 Windows/Linux 跑，所有进程和文件写入均 mock；其通过不能代替本节集成。

### 2.5 启动与 watchdog 验收（不参与保存确认）

以下是必须补齐的故障证据，不因测试入口存在就视为已经运行：

- **boot 编排与真实 procd 分开**：`tests/test_boot_gate.mjs` 只运行经过命令白名单核验、所有生产命令均替换为夹具函数的 shell 片段，不执行部署脚本或真实 rc.common/procd。需要覆盖立即成功、重复失败、延迟成功以及 runtime watchdog 注册顺序。固定 procd `60fdbf00e924fff0a510c4ec31c520d35e69bfe1` 的 `rcS.c` 已只读核对为串行 boot、无 boot task timeout；真实环境仍须记录启动完成和后续 network 首次读配置的顺序；旧 recover-only 顺序仅作为 legacy 审计，不是直接保存验收。屏障不保证阻挡任意异步配置读取者。
- **心跳格式和文件边界**：`/tmp/r3g-ui/watchdog.json` version 1 恰有 `version`、`pid`、`instance`、`sequence`、`updated_ms` 五个键；instance 为 64 个小写十六进制字符，时间为单调毫秒。覆盖缺/多/重复键、错类型、坏版本/JSON、FIFO/符号链接、错误属主/权限/链接数、空文件及 1,024 字节边界；坏文件应有界拒绝，不读宿主真实路径。
- **存活不等于健康**：先要求不在未来且至多 3 秒旧，再在最长 2.5 秒内观察同一 PID/instance 的序列和时间均推进。独立 POSIX `fcntl` lease 须通过 `F_GETLK` 匹配拥有者 PID；覆盖无 lease、他人 lease、PID/instance 改变、序列/时间倒退、冻结/退出和探测超时。提取 C 函数的虚拟系统调用断言不能替代真实 Linux lease/时钟/调度验收。
- **直接保存边界**：保存请求先完成字段/冲突校验；非法请求不得产生副作用。合法请求直接执行 UCI 写入和有界 service apply/reload，必须记录成功、失败、响应丢失和部分应用的实际结果；watchdog 健康不能被静态/mock 检查冒充为目标服务健康，也不能产生 90 秒 pending 或自动回滚。
- **watchdog 与保存解耦**：直接保存不等待旧 pending、确认令牌或倒计时；watchdog 只验证自身进程/lease/心跳边界，不为配置保存提供设备侧回滚保护。旧 pending/恢复/confirm/revert 故障注入仅可作为 legacy 兼容审计，当前测试标为 not applicable，不计入当前直接保存结果；生产程序只通过固定 Linux sandbox 包装器执行。

### 2.6 只读网络重试边界

`prepare.sh`、`build.sh` 的固定 fetch/download 本地默认及 CI 均为 `attempts=0`，`host.sh` 的固定 fetch 也如此；含义是仅对已分类的瞬态只读错误持续重试，可 Ctrl+C/TERM 取消，不是重试所有失败。fetch 单次 300 秒、download 单次 1,200 秒，退避从 5 秒倍增至最多 120 秒，进程停止另有有限宽限。构建 CI 脚本总期限 240 分钟，step/job 仍有外层期限；Tests host job 也有总期限。

验证取消、单次超时与总工作流边界彼此独立；校验/证书/认证/配置/未知错误、编译失败必须停止，配置写入与认证提交绝不自动重试。`make download` 可能构建 host 前置工具，其编译错误不能被误判成可重试网络问题。单测仅使用 mock 网络和安全本地子进程，不用真实业务写入检验重试。

## 3. 核心安全矩阵

以下均为待执行验收项；完成后逐项补证据，不整表批量勾选。错误请求除规定的认证/限流记账外，不得产生配置副作用。

| 编号 | 场景与边界 | 通过标准 / 层级 |
| --- | --- | --- |
| J01 | 16,383/16,384/16,385 字节；空 body、短读、非法长度/类型、非对象顶层、尾随 JSON | 上限内合法请求可解析；超限/不完整/歧义均拒绝；host + uhttpd |
| J02 | 同层/嵌套重复键、转义后同名键、原始 NUL、键/值 `\u0000` | 全部拒绝，无 C 字符串前缀截断；host |
| J03 | 深度 8/9、字段数量边界、非法 UTF-8、错类型、整数溢出、未知字段 | 超过协议边界即拒绝；无越界、泄漏、崩溃；host/sanitizer |
| V01 | IP/掩码、网关、DHCP 池/重复租约、DNS、MAC、接口标识、SSID 字节上限、无线能力 | 合法受理；跨字段错误拒绝，未知硬件能力不盲写；host + 真机 |
| N01 | `network.wan.macaddr` / `network.lan.macaddr` clone 值、非法/组播 MAC、WAN/LAN clone 相同、静态 WAN/LAN IPv4 子网重叠 | 字段按 unicast MAC 校验；WAN/LAN clone 冲突及网段重叠在写入前拒绝，无配置或服务副作用；host + 固定 chroot |
| N02 | R3G v1 swconfig VLAN 物理端口 `lan1` / `lan2` / `wan`，未知端口、误标/untagged 与重载后映射 | 只接受 v1 已核验端口；错误配置拒绝，逐物理端口隔离与重启持久性需真机；静态/host + R3G v1 |
| N03 | 独立 IPv6 WAN 与 LAN 字段；仅修改一侧、无 IPv6/无 PD、前缀更新及字段缺失；静态 per-client prefix delegation | 一侧直接保存不能暗改另一侧；服务端验证各字段并记录 service apply 结果；静态委派按已批准范围保持 unavailable，POST 返回 409 且不写入；不要求未经验证的 odhcpd patch；静态/host + IPv6 真机 |
| N04 | IPv4/IPv6 route GET 数组字段与 POST 静态路由字段；非法 family/掩码/网关/接口/metric、重复目标 | GET 各自返回 `ipv4` / `ipv6` route rows；POST 接受 `{family,target,mask,gateway,metric,interface,enabled}`，编辑已有路由可附稳定 `id`，不可写 `protocol` / `distance`；host + 路由真机 |
| N05 | DHCP 多服务器 `servers[]` 的 id/name/interface/ipaddr/netmask/gateway/dns/start/limit/leasetime/disabled；静态 `leases[]` 的 id/name/mac/ip/netmask/disabled/dns；IPv4/IPv6 MAC blacklist | 服务器互相独立；改显示名不改变稳定 ID，每池最多四个 IPv4 DNS。静态租约 `netmask=""` 继承 LAN 掩码；显式掩码经独立 dnsmasq host tag 下发 option 1，只允许连续 /1–/30、不宽于服务掩码，且服务端、网关、租约地址须在显式子网内；外部 option 1/tag 冲突时拒绝保存。两类 blacklist 都是 `{mac,disabled}`；IPv6 由 firewall4 按 DHCPv6 UDP 源 MAC 匹配。POST 直接应用，无待确认或撤销；host/chroot + 真实 fw4/客户端 |
| N06 | DHCP客户端的动态租约、匹配/不匹配/停用静态保留项、无运行租约的静态项、LAN1/LAN2 接口、损坏/超长租约与不可读配置 | `status=static|dynamic` 不是在线状态；有运行租约保留真实到期值，配置独有项为 `expires:null`；未知或有歧义的接口显示 `—`，不虚构 LAN；有界读取无卡住/越界；提取/host + 固定 chroot |
| N07 | 客户端逐行加入/移除静态分配、IPv4 黑名单或 ARP 绑定；重复 MAC/IP、条目上限、移除取消、已有 DNS 覆盖与多 DHCP 服务 | 加入立即提交；移除经确认后立即只删除唯一匹配项；取消不发送写入请求。三类操作均无需页底保存；验证保留其他 DHCP/ARP 字段与 IPv6 黑名单；前端 mock + 固定 chroot |
| A01 | 已有 root 正误口令、锁定/损坏/缺失 shadow、平台支持的现有口令格式 | 正常库验证；失败不放行、不转 setup、不记录秘密；隔离集成 + 真机 |
| A02 | 空 root setup，11/12/128/129 UTF-8 字节、多字节口令、控制符/冒号；并发/重复 setup | 前后端按 12–128 字节一致，不误称 Unicode 字符下限；不截断；仅一次成功，已有密码不可重新 setup |
| A03 | 持续单来源/多来源认证失败、限流状态损坏、正确登录 | 来源/全局限额生效且有界恢复；无永久锁死、无限 CPU/存储增长 |
| S01 | 登录轮换、4/5 会话、899/900 秒空闲、8 小时绝对上限、时钟变更 | LRU 淘汰、准确过期；持续轮询不突破绝对上限；可控时钟测试，不靠等待 8 小时 |
| S02 | 退出/改密/外部改密/锁 root/淘汰/重启后重放旧 Cookie 与 CSRF | 旧凭据被拒；有效期内被盗 Cookie 的 bearer 风险仍须说明，不宣称完全防重放 |
| O01 | HTTP、伪造 forwarded/TLS 头、错误 Host/端口、跨源/`null` Origin、缺 Origin、简单表单 | HTTPS/Host/Origin/自定义头/CSRF 各自生效；缺 Origin 不形成豁免；集成 + 浏览器 |
| O02 | 缺/错/其它会话 CSRF，跨源 fetch/preflight，GET 请求写动作 | 无状态变更、无 CORS 凭据放行；认证前接口也不可被简单跨站调用 |
| X01 | 日志/SSID/主机名含 HTML；响应头、iframe 嵌入；导出日志 | 仅文本显示；静态页实际响应头禁嵌入，meta 不能替代；无秘密泄漏 |
| C01 | shell 元字符、前导 `-`、任意 UCI/ubus/路径、符号链接、错误属主权限 | 固定动作/argv/路径白名单，不执行任意命令、不越权读写；代码审查 + 隔离测试 |
| R01 | 第 3 个 CGI、慢 body、连接/握手压力、日志满、子进程卡住、超长输出 | CGI 最多 2、连接/队列有界；超时回收，无永久锁/僵尸进程/OOM；真机 |
| U01 | 登录/状态请求乱序、旧响应、断网/超时、直接保存/重启、demo 切换 | 不误报直接保存成功、不自动重发业务写入、不暗中 demo；浏览器 + 集成 |
| U02 | DHCP服务父组及四个子页面；列数据表的表头/内容均居中、铺满可用宽度；两族只读路由目标/掩码分列；黑名单设备名称列；800px/窄屏及动态新增/空表 | 四个子页可用；真实列标题 th 与下方 td 的 computed text-align 为 center，表格宽度占满容器，控件/操作组居中；窄屏横向滚动限于表格容器。两族路由表和静态租约表均为 7 列，两族黑名单各为 3 列（设备名称、MAC 地址、操作），启停控件位于操作列；表头、数据及空行跨列一致；静态合同 + 浏览器 |
| U03 | DHCP 客户端三种快捷操作的加入/移除状态、尺寸及键盘焦点 | IPv4 黑名单缺失或停用时显示“加入黑名单”，已启用时显示“移除黑名单”；取消移除不发请求，确认后即时提交。三种按钮切换时位置及宽度保持稳定，ARP 无障碍名称与当前动作一致；前端 mock + 浏览器 |
| U04 | 状态文字切换与单条立即保存；静态路由、静态租约、两族黑名单分别启停；其它未保存输入共存 | 启用/停用文字颜色与 `aria-pressed` 正确；点击只从成功读取基线改变目标行并立即单次 POST，完整 payload 保留其它字段；无右下角保存依赖、无二次保存确认、无 pending；键盘 Enter/Space 等效；普通协议/地址族下拉仍是 select |
| D01 | DDNS provider capability、六类服务商、secret 读写、接口/MAC、缺包/更新结果 | GET 不泄露账户/secret/URL；仅固定文件、provider JSON、扩展、curl/CA 全部可核实且传输安全时可写；固定 HTTP 3322/花生壳默认 unavailable；Aliyun/不安全 custom 明确 unavailable/409；最多 8 条、`ip_source=network` 与 `ip_network=wan|wan6`、host@zone/lookup_host、模板字段有界；保存直接 apply，不生成更新成功；source/mock + 固定 chroot/目标包 |

### 3.1 多 WAN 设备验收

多 WAN 已进入源码。以下是目标环境和 R3G v1 验收清单；Demo、主机夹具和目标链接结果分别列于 [VALIDATION.md](VALIDATION.md)。

| 编号 | 场景与边界 | 必须取得的证据 |
| --- | --- | --- |
| M01 | 原 `network.wan` GET/POST、独立 `multiwan` GET/POST、旧托管双线策略迁移、PPPoE 密码省略保留 | 默认共享 LAN、无预选 WAN2，旧配置语义不变；密码不回显，歧义/未知字段拒绝；host/chroot + 目标 |
| M02 | R3G v1 真实第二上联拓扑、VLAN/交换机物理映射；成员 DHCP、PPPoE、static 及重复/冲突接口 | 匹配的 LEDE 包、依赖、完整链接和镜像；逐物理口、重载、重启后仍与记录一致；目标 + 真机 |
| M03 | 有界健康目标/间隔/超时/连续成功失败阈值；链路亮而上游不可达、误报、恢复和探测目标越界 | 只读状态与配置分离；无任意 URL/命令、无管理面探测、无 flash 高频写；目标 + 真机 |
| M04 | 故障切换的优先级、新旧 TCP/UDP 连接和入站回程；加权均衡；DHCP 换地址、PPPoE 重拨、跟踪进程退出 | 按新连接选线，旧连接中断可检测，入站回包保留原入口；目标 + 真机 |
| M05 | 每成员默认/策略路由表，静态路由冲突；NAT 出口、端口映射、DMZ、连接跟踪与显式入站成员 | 规则与选定成员一致；WAN input/forward 仍受 fw4 边界控制，不自动引入 UPnP 或扩大暴露；目标 + 真机 |
| M06 | 成员 DNS 上游、故障切换、LAN 下发、IPv4/IPv6 解析；WAN 侧访问管理端口和递归解析器 | 不开放 DNS/管理面；不可达上游不报成功；策略切换不泄漏或混淆状态；目标 + 真机 |
| M07 | 直接配置保存、并发写、重启/断电后的实际状态；成员/规则/探测状态上限、2 个 CGI 并发和 256 MiB RAM 压力 | 所有受管理配置包直接 UCI/service apply，成功/失败/部分应用均如实记录；无无界进程/日志/flash 写；固定 sandbox + 目标 + 真机长稳 |

## 4. 直接保存与持久化故障矩阵

普通直接保存没有设备侧 pending、90 秒确认或自动回滚。多 WAN 的四包提交另存持久恢复记录，应注入交换机回读、mwan3 和读回进程等失败场景，检查恢复到哪一套配置。先备份并脱敏保存基线，使用有线管理和可恢复实验机；准备串口/failsafe。进程终止测试只能证明进程故障处理，**不能替代真实掉电**。

| 故障注入点 | 必测内容 |
| --- | --- |
| 草稿/校验 | 非法修改、外部 UCI 并发写、双浏览器；非法请求不写正式配置，明确冲突返回且不触发服务 |
| 直接 UCI 写入 | 每个受管理包的部分写、文件同步、rename、父目录同步前后逐点断电；记录实际落盘结果，不假定存在回滚副本 |
| service apply/reload | 网络/无线/DHCP/firewall/路由/管理监听的应用前后、失败、超时及响应丢失；不能把 UCI 已写入伪报为服务已生效 |
| 页面生命周期 | 规则启停、既有行确认删除和已定义的快捷操作即时提交；DHCP 服务器启停随页底保存，Wi-Fi 删除须先处理草稿。未保存新行移除仅本地，普通跨页丢弃草稿。即时写入仅修改目标配置，失败/超时不自动重发 |
| 重启/掉电 | 直接保存完成前后重启、CGI 被杀、看门狗/procd 变化和设备断电；记录旧、新或部分应用状态，不能声称自动回滚 |
| 存储异常 | overlay/tmpfs 满、只读、写入/同步失败、配置权限错误及外部 root 写者；错误必须可见且不能伪报成功 |

共同验收：

- 合法保存的响应必须明确区分 UCI 写入与 service apply/reload 的实际结果；没有 pending token、倒计时或 `confirm/revert` 步骤。
- 写入失败或响应丢失后浏览器不得自动重发。普通直接保存读取并核对实际状态；多 WAN 以持久记录决定清理或恢复，后续读取核对端口和服务状态。
- 固定 procd、Linux、目标服务和 R3G v1 真机的启动/应用顺序必须分别记录；静态源码、mock 或 host 链接不能替代这些证据。
- 改 LAN IP 后，在新 IP 核验证书并重新 root 登录；新会话只能读取当前配置/服务状态，不能接管旧 pending（当前合同不存在该事务）。
- CGI 保留旧 `apply.status`、`apply.confirm`、`apply.revert` 兼容路径。既存旧版待确认资料可能阻止新的写入，返回 `409 apply_pending`，应按旧状态兼容用例单独验收。当前保存不得创建旧资料；旧用例不计入当前直接保存结果。

## 5. 固件与真机功能矩阵

每组记录 OpenWrt/LEDE 版本、板型/修订、SDK/libc ABI、内核、驱动、包版本及拓扑。fw3、fw4、swconfig、DSA 不能互相代替验收。

| 功能 | 具体用例与通过要求 |
| --- | --- |
| OPKG 交付 | `opkg print-architecture` 核对架构；安装/重装/升级/卸载本包，验证真实依赖、TLS 后端、文件权限、init 生命周期和幂等；保留用户 root 密码、密钥及非管理配置，核验安全初始化禁用继承 uhttpd 监听、仅启用专用 LAN IPv4 HTTPS 实例的行为。包源/签名校验不允许关闭；没有 Web 包管理实现时明确不提供此 API |
| HTTPS/管理面 | 实际监听只有 LAN IPv4:443、无 80/IPv6/通配；证书丢失失败关闭；LAN、WAN、访客网分别发起连接，包括 WAN 路由到 LAN IP；直接保存后的重载/重启后重复 |
| PPPoE | 正确/错误凭据、拨号重连、链路抖动、MTU/MSS、DNS 获取、IPv6 联动；WAN 清空自定义 MTU 后核对 PPPoE 1492、DHCP/静态 1500；用路由器本地时间验收到点后只重拨一次、同日重启不重复、关闭后不触发、错过不补跑；密码不回填，失败不误报已联网 |
| DHCPv4 | WAN 租约获取/续租/换网段；LAN 分配/续租/静态租约、地址池边界、冲突、禁用/恢复；客户端重获地址后可管理 |
| IPv6 RA/PD | 上联有/无 PD、前缀更新/丢失、重连、RA 生命周期、默认路由及 DNS 通告；必要 DHCPv6/ICMPv6 正常，不以关闭 IPv6 防火墙换连通 |
| 独立 IPv6 配置 | 分别编辑 WAN 与 LAN 标签页，核对只改一侧时另一侧设置保留。受管 WAN6 随 PPPoE 使用 `@wan`，切回 DHCP/静态后恢复 WAN VLAN；外部绑定与禁用状态应保留。测 service apply、RA/PD/DHCPv6 与防火墙 |
| DHCP 多实例/黑名单 | 每个 server 在正确接口独立发放地址、网关、掩码、DNS 和租期；测试多个 server 的冲突边界。IPv4 MAC 黑名单与 IPv6 DHCPv6 UDP source-MAC firewall4 规则分别用真实客户端验证 |
| DHCP客户端 | 对照真实 dnsmasq 租约及静态配置核验 IP/MAC/剩余租期/接口/静态动态分类；无租约静态项不称在线或永久。加入静态分配、IPv4 黑名单和 ARP 绑定的快捷操作立即保存；移除前确认，确认后仅删除目标。静态租约有手填 DNS 时按所填下发，留空时下发对应 LAN 的路由器地址；无关配置保持不变 |
| IPv4/IPv6 路由 | 只读 route table 两个 family 的内容与字段核对；静态 route 添加、禁用、删除/恢复（按 API enabled 语义）、metric、网关不可达、重启持久性与 LAN/WAN 路由互通 |
| DNS | WAN DNS 接受 IPv4/IPv6，IPv6 WAN 与 LAN 通告只接受 IPv6，DHCP 池只接受 IPv4；各验收四项上限。在「DNS 加速」验收普通 UDP / SmartDNS 切换、AAAA 过滤优先于双栈优选、白名单覆盖子域并优先于黑名单、刷新失败保留旧规则。关闭强制接管时验证实际配置的 DNS；开启后验证受管 LAN 经路由器的 TCP/UDP 53 按规则接管，静态租约无例外。从 WAN 验证未开放递归解析 |
| Wi-Fi | mt7603/mt76x2 两频段分别验证启停、SSID、密钥保留/清除、国家码/信道/带宽及支持的认证模式；不支持项拒绝或禁用；验证 `removable` 能力只为严格受支持 AP 开启，standalone removal 只删除目标 ID，combined removal 原子删除精确两频 AP，普通草稿不夹带删除；直接保存后验证断连、重连与 service apply 结果 |
| swconfig | 仅 R3G v1：对照板型核验 `lan1` / `lan2` / `wan` 与物理口、CPU port/tagged VLAN 映射，逐个端口测试；WAN/LAN/访客隔离，重载及重启后仍正确，不套用 DSA 或 R3G v2 假设 |
| fw4/nftables | 在支持固件执行 `fw4 check`、检查 `fw4 print` 与实际 `nft list ruleset`；WAN input/forward 默认策略、允许规则及计数一致，不仅检查 UCI 值。旧 LEDE/fw3 无适配时明确不支持并拒绝相关写入 |
| WAN ingress6 | 从 WAN 对设备全局/链路本地 IPv6、转发目标及各非管理区域验证边界；管理端口无 IPv6 监听，必要 ICMPv6/DHCPv6 正常，无宽泛 WAN 入站放行 |
| flow offload/HNAT | 默认硬件/HNAT 关闭；分别测试软件卸载、支持的显式硬件选项、IPv4/IPv6、NAT/PPPoE、QoS/统计及规则变更后的旧连接；不支持不误报成功，不混同厂商 HNAT 与上游硬件卸载 |
| system/logs/reboot | 主机名/时区持久、日志字节及行数双限、日志纯文本显示、重启授权与排队。响应丢失后不自动重发，重连后核对是否重启；直接保存失败不显示已完成 |

## 6. 内存、闪存与发布门槛

- 在 256 MiB 真机上测空闲、2 CGI、TLS 登录压力、最大状态/日志、转发负载及 24–72 小时连续运行；记录峰值 PSS、MemAvailable、CPU、延迟、进程/FD 数和 OOM 日志。
- 管理组件（uhttpd/TLS、看门狗、两份 CGI 及子进程）总 PSS 可先以 **32 MiB** 为预算，必须实测确认/调整；这是预算，不是已取得结果。共享库 RSS 不能直接相加冒充实际总占用。
- 最大合法 JSON、日志与服务输出均有界；高负载下基本路由和直接 service apply 超时/失败仍可见，无持续泄漏、僵尸进程或无限队列。
- 对照 DTS、启动器及实际 MTD/UBI 布局记录 kernel/rootfs/overlay 空间。**4 MiB kernel 分区为 4,194,304 字节**，应计入镜像头/对齐并满足板级镜像规则；不能只测原始内核文件或把 RAM 当 flash。
- 记录 factory/sysupgrade 镜像、IPK 压缩/安装后及 TLS/库依赖占用，预留升级、直接保存临时文件、UBI/坏块及 overlay 余量；空间不足必须在写正式配置前拒绝。未构建完整镜像就不能宣称尺寸达标。
- 刷机/断电只在确认板型、备份及恢复路径的实验设备进行；host backend compile 和 OPKG 安装不代表 bootloader/内核分区兼容。

每次测试记录至少包含：

```text
提交/日期：
层级、命令、工具及依赖固定版本：
板型/固件/SDK/驱动/分区/拓扑（如适用）：
用例编号、预期、实际、退出码：
结果：通过 / 失败 / 跳过 / 未验证
脱敏日志或截图位置、缺口与复测条件：
```

没有 SDK/真机、缺依赖或缺脚本都应明确保留为未完成项。公开材料仅用虚构数据；不得上传真实 shadow、TLS 私钥、会话/CSRF、SSID/无线密钥、PPPoE 凭据或完整未脱敏配置/日志。
