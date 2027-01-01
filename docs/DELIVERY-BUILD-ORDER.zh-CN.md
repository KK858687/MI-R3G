> **2027-01-01 当前停止边界（覆盖下文全部历史“最高／最新／下一”）：** Build195（run53070784965，maincdf1d4d）已失败；Build 维修、重跑及自动跟进均已停止，automation 保持 paused。下文逐项构建、维修授权和活动 owner 只记录当时经过，不授权再次执行。当前仅恢复整仓同步误覆盖的非 Build 最新资料；全部 VPN 研发／审阅／采用继续暂停，没有完整固件或安全可刷证明。

# 三项功能分开提交、逐项编译

2027-01-01；用户最新明确要求：“这三大任务，每做完一个就帮我放到github编译一次吧，这样出问题了容易找”。仅 Xiaomi R3G **v1**。

**最高覆盖补充：用户随后明确“先一项一项提交，等三项都提交完还是报错再专注修复”。** 中途Build若仍报旧错，先记录，不阻塞下一项提交；不要求先单独修完fw4或上一项Build成功。main已公开确认此执行顺序。

用户随后表示要睡觉并授权“全托管，别有问题就傻傻等我回答”：普通实现取舍在既定范围内自行保守处理并记录，优先保留已有合法配置/原WAN自动DNS，不因未指定公共上游等普通选择空等澄清。不扩大到新增功能或恢复VPN，不把缺源码、校验失败、缺权限或未验证行为编造为成功；真实缺口先记录并继续其它可独立推进部分。

用户最新追加：**“后面不用等我允许了，凡是维修需要的都允许”**。必要范围内修复直接自主处理，不逐项再等许可；不因此取消仍明确保留的原hash/pins/TLS/校验/Release、VPN暂停、可见浏览器远端操作及不重复失败输入等约束。Build180下载失败后的两个yafut作者/独立兼容owner已启动，准确`build/validation/20270101-post-delivery-main-integration-01/YAFUT-REPAIR-STATE.md`。

## 提交顺序与边界

1. **DNS加速页面对接**：dnsmasq DHCP-only＋PikuZheng/smartdns固定后台53，接好现有设置、黑白名单订阅和手工域名；保留此前明确要求的横向“日志”标签，不增加后续功能清单里的新控件。
2. **WAN2 DNS**：统一DNS复用现有多WAN故障切换，一条断网另一条可解析、允许短暂等待；不恢复专用WAN2 DNS进程或旧大工程。
3. **UPnP新方案**：单miniupnpd，只有映射对应应用tuple指定WAN，其余连接负载均衡；默认WAN1，例外在映射策略，不恢复旧真实出口观测。

每项达到相应源码集成条件后，单独向用户仓库 `KK858687/MI-R3G` 的main提交，通过可见网页启动一次完整固件构建，保留原产物验证及自动Release条件。记录该项commit/run/已知结果；即使中途仍报旧错也继续下一项，不把上一项构建成功作为前置。不能把三项混在同次变更或同个Build中，不能把构建失败/未验证写成已通过。

本地不重叠候选可继续并行开发，**不等于允许未完成的PARTIAL逐片上传构建**。共享基础接线若为第一项所必需，归入第一项并具名记录；第二项单独收尾和验证其故障切换差异，不为凑提交重复同一改动。

## 当前基线阻断

**用户最新终止条件**：“好，如果这次还是报错的话，就先停下来，我让你哥哥gpt6.3来看看”。仅完成当前Build-only回退后的一次新完整Build；若报错，记录准确提交/run/失败日志并停止修改、重跑和automation，交接给用户自行安排GPT-6.3。此最新条款覆盖旧“成功Release前持续跟进”条件，不自动创建新模型代理。

**当前最高范围已被用户再次收窄**：“只回退为了维修build出错而修改，增加，删除的文件即可重新构建”。仅撤有明确Build错误维修目的的增／改／删；保任务、全部Web字体／样式／布局等，以及仅为独立Tests修过的无关代码／测试，不把“全部CI维修”继续扩大解释。原Tests-only的wan2_switch/test_wan2_switch不采用反向候选；maintenance.c/compile guard亦须按历史归因筛选。原自动Release保留。最终合包后新输入只Build一次，不原样rerun旧run或追加新维修。下方“全部非任务维修”是此前较宽授权历史，以本条为准。

**用户最新明确补充的保留边界**：“关于字体，样式，布局等web界面的不要回退的”。全部Web视觉／界面改动保留，包括现有HTML/CSS/前端JS、字体及图片等；不以撤维修为由整页覆盖旧版。其它非任务维修仍按下述直接回滚，DNS/WAN2/UPnP及用户自动Release保留，VPN继续暂停。

**最高覆盖：用户已明确要求直接撤销所有非项目任务维修，不再等187是否失败**：**“保留项目任务的改动，其余所有维修的改动都回滚吧”**。保DNS/WAN2/UPnP三任务，VPN继续全暂停；停止新yafut quote或其它追加维修。从真实维修前基线撤回其它维修，按hunk保任务，原pins/原归档hash不改以迎合错误，原项目固有验证/Release与后来维修gate须据证区分。两个非重叠owner已改做真实before→after回滚包，正常交回前不读/轮询；主下一组合核对后单一网页main提交，再仅新回滚输入Build一次。准确`main-integration-01/ROLLBACK-ALL-REPAIRS-STATE.md`，下方条件回退和新修复方向均仅历史。

**用户追加条件回退已落实为两处非重叠历史清单，不是整仓reset**：“昨天第一次编译出错以后好像还有好几个文件修改过，如果还不行你最好也回滚”。187新日志3742–3747已报yafut canonical target shell引号EOF，整体summary gen776仍In progress/Static47s/174KB诊断非固件。主按新错误优先恢复既有实现契约，同时两owner分别核构建驱动与下载相关文件的准确前后版本/可回退项，不撤销三功能、不改原pins/hash/TLS/校验Release、不本地执行/新增gate、不回到已知失败的相同输入rerun。正常交回前不读/轮询；准确`main-integration-01/BUILD-187.md`。

**维修唯一新完整Build已启动：#187/run53065359698，绑定main8cfddb0/workflow_dispatch/jobs2**。原summary gen762真实In progress/无artifact，Static初始job164319991193；不把push186/PR185当完整构建，不重复Run/rerun180187。下一仅本187有界实际结果、必要新日志与后续verified/Release，原hash/pins/TLS/门槛不变。下方“尚未Build”为启动前历史。

**最高覆盖：四文件维修已PR6单一squash为main `8cfddb0f5506b191d358fbd4d0c2667ffd3a9218`**，唯一parent6d03，准确4file/+75-17。当前尚未手动Build，下一既有main/jobs2一次新完整构建，不rerun180；保原hash/pins/TLS/验证及Release门槛。下方暂存/未PR只为此前阶段，动态`main-integration-01/DOWNLOAD-REPAIR-PUBLISH-STATE.md`。

**最新维修输入已主收并临时分支暂存齐，下一直接PR/squash/新Build**：两个新owner均正常释放，组合仅4文件202571B；`repair-fw4-yafut-20270101` HEAD2aa5abc3…，compare gen741真实Able to merge/4commits/4files/75+17-，固定HEAD四Raw实体全等冻结清单。已填标题/说明，尚未Create PR/合main/手动Build；不再等review或重新上传，不rerun180。完整来源、唯一清单与原生提交表在`main-integration-01/DOWNLOAD-REPAIR-PUBLISH-STATE.md`。原790c生成、canonical host实际链及完整编译/Release仍未证，不以源身份核冒成功。

**具名dnsmasq来源纠错已发布，唯一完整Build180现已真实失败于下载校验。** main**6d03a7e8665fffb7acaed84a1991915093c45fa2**／#180/run53059054470；原summary gen674 **Failure6m30s／Static成功39s／LEDE失败5m43s／Publish skipped**，唯一427KB artifact为诊断非固件。DNS来源及配置prepare已越过；LEDE job164299536171/gen678日志4523实际fw4 expected790c…／got7d4c…，4559 wrapper拒绝表面exit0且NOT retrying，4560还报yafut原9cc6不符（此段无got）。不rerun175180，不改原归档hash/pins/TLS/比较/Release，不放行fw4，不重复旧fw4来源搜索。可独立据现存CI12/13的原hash真实匹配yafut ZST证据核最小源码采纳，不整采旧partial或承诺消除fw4。准确动态`build/validation/20270101-post-delivery-main-integration-01/BUILD-180.md`。下方阶段记录不覆盖此最终结果。

**用户后到“试昨天未改版”的有限对照与下一真实代码任务**：原yafut source-fix01/compat01均已正常主收，主25payload及4payload＋33固定输入0差；昨日原下载任务结束并无rawgit expected校验，不能当790c/9cc6通过，也未证明本地改动是唯一成因。全套回原会丢TLS/校验/DNS不采用。当前只两新非重叠scope：准确yafut canonical三路径的有限非作者after review；完整fw4 tuple恢复原recipe的git.openwrt origin（保FIFO/原790c硬校验/预算/其它表项，同步既有测试同项expected且不删弱断言）。这是新源码备选，不是原origin已消错或原版已试跑；正常冻结后主再整合，不单发yafut重跑已知fw4输入。主已补当前真实145239B/113cba4f…既有测试及新469B fixture absent身份，研究页均关、Demo未动，无新main/Build，准确`main-integration-01/YAFUT-SOURCE-MAIN-REVIEW.md`。

**两处最终有界接线核查已正常交回并主收束**：WAN2自动上游事件与UPnP跨组件tuple均未发现所审范围可确证的新增缺陷，均0生产hunk/无候选，两个owner已释放；主独立核交付与具名源身份全0差，准确记录见`build/validation/20270101-post-delivery-main-integration-01/FUNCTIONAL-FOLLOWUP-STATE.md`。剩余netifd切线、单进程/协议/双WAN映射数据面是运行证据缺口，不是通过结论或制造新代码的依据。不再套同类审查，不造无关commit/新Build；来源硬阻断仍如下，automation保留、VPN全停。

**Build175最终结果：已取得真实actual，来源绑定限制成为明确阻断**。run53048996837/main4dc9e1d实际Failure1m36s，Static成功41s/LEDE失败47s/Publish skipped；prepare11s原日志报dnsmasq.init expected **abdbf7c…**、actual **0a5b5719…**。这与旧textarea少唯一末尾LF、固定LEDE真实Raw的既有实体对照吻合；只证明本175的日志actual，不回溯补造旧run。详main-integration01/BUILD-175.md。保原expected/真实源字节/严格比较三条件下当前无获准生产修复；不改hash/增allowlist、不normalize/预改源、不skip/删验证、不rerun。诊断已完成目的，固件尚未编译、未到旧fw4，无verified Release；automation未停止，只有真正获准的新输入/新材料才推进下一动作。

## 已完成的诊断与历史构建记录

以下保留各阶段发生时的原记录；其中“运行中”“下一”“最新”等只指当时，不覆盖上方Build175最终失败及两owner已释放的当前状态。重复定时提示不构成新修复输入，不据此重复提交、Run或同类核查。

**诊断最小修已独立main提交并启动唯一新完整Build175**：真实 **4dc9e1dfe9280870a67a7541fcd1a79082ad8937**，唯一parent42516f4，1file/+1-1，只原错误消息追加已有expected/actual，原hash/条件/pins/TLS/源字节/验证/Release不动。完整 **#175 / https://github.com/KK858687/MI-R3G/actions/runs/53048996837** summary初读In progress，尚无固件/Release结果；不rerun173。仅补未来错误诊断，不表示来源校验已修复。准确动态main-integration01/HASH-DIAGNOSTIC-PUBLISH-STATE.md。

**Build173最新实际结果覆盖**：Failure2m10s，整个Static成功44s；LEDE失败1m5s，在准备阶段再次报dnsmasq.init before_sha256 mismatch，未开始固件编译、未到旧fw4，Publish skipped。准确main42516f4/run53047246925/job164261152613及完整失败栈见main-integration01/BUILD-173.md。原expected/hash/pins/校验不改，不原样rerun173；下一只补现有错误的expected/actual诊断，不新增tests/gate。

下载fixture最小修已独立main提交 **42516f4f9d3662751c716310e456234d816d5ff4**（唯一parent900bb90，1file/+2-1，仅补既有受管900+925输入，保全部断言/反例/生产验证）。新输入唯一完整 **#173 / https://github.com/KK858687/MI-R3G/actions/runs/53047246925** 已真实requested；summary初读In progress、Static运行中，LEDE/Release未有结果。无本地执行或新tests/gate；不rerun171。准确动态见main-integration01/DOWNLOAD-FIXTURE-PUBLISH-STATE.md。

最新完整Build **#171（53045296805，main900bb90）**现已实际失败59s：两个修复测试及test_build共99项通过2.893s，但后续既有test_download*.py共104项出现5个DownloadTreeTests packages fixture错误，Static失败49s，LEDE和Publish skipped、无artifact。下一只人工追准确既有下载fixture的受管patch输入，不删mode／visibility／反例或改生产验证；详main-integration01/BUILD-171.md。不重跑171相同输入。

Build169所报两个既有fixture输入最小修已真实独立main提交 **900bb904011eb9b964072a30c0c299b21a76bd05**（唯一parent19caec1，1file/+15-4，只`tests/test_build.py`），保原反例和生产验证，不新增tests/gate。该新输入唯一完整Build **#171 / https://github.com/KK858687/MI-R3G/actions/runs/53045296805**已启动，初读In progress／Static运行中；push170不计完整Build。未称编译或Release通过，最新动态见`20270101-post-delivery-main-integration-01/FIXTURES-PUBLISH-STATE.md`。

DNS来源调查已正常交回：固定LEDE的dnsmasq.init真实Raw比旧textarea采集表示多唯一末尾LF，已证历史来源绑定失真；prepare先校验后apply并无顺序错误。Build155当时actual仍未取得，不冒称事件实物已唯一归因。当前没有生产候选，不回填观察hash、strip/normalize迎合或删除校验，详`20270101-post-delivery-main-integration-01/DNS-SOURCE-RESULT.md`。不阻止下述独立fixture最小修，VPN仍全停。

集中最小修现已实际提交main **19caec1f32baa678206f862ea0a90bf8246d03ea**（只给既有verifier fixture目录初始化增加exist_ok，保全部断言及生产验证）。该新输入唯一完整Build **#169（53043202088）**失败13s，已越过重复mkdir，但两个既有tests fixture未准备新增925 patch／miniupnpd25 overlay文件；Static8s失败，LEDE和Publish仍skipped，详`20270101-post-delivery-main-integration-01/BUILD-169.md`。下一补准确既有fixture输入，不删测试／校验、不新增gate或原样rerun。

第三项UPnP已通过PR4单一squash为main `098716ddca9261b638c0b7da2703964ac733a228`，唯一手动完整Build **#167（53042341702）**实际失败于既有Static：verifier self_test第1071行重复创建`project/package/r3g-ui`目录，LEDE和Publish均skipped；详UPnP integration01/BUILD-167.md。三项源码交付情况现已据实收束（WAN2无新生产hunk，不能虚构独立commit/run），**现开始集中最小修**，不重跑相同输入、不删除既有检查或改hash放行。

DNS已通过PR3原生squash为main `8a3bfc120df4b0719b43eafc4af06a80068a873a`，该项唯一完整Build为#155（`53039738856`），实际失败在准备阶段的 `download-fix before_sha256 mismatch: package/network/services/dnsmasq/files/dnsmasq.init`，尚未进入固件编译。详`build/validation/20270101-dns-main-publish-integration-01/BUILD-155.md`。WAN2准确对照为0新生产hunk，不造无关commit或重复Build，真实缺口留`20270101-wan2-visible-main-delivery-01/DELIVERY-RESULT.md`；该失败没有阻止第三项如上独立提交／Build，现按集中最小修处理。

此前Build#138（`52957018440`）的旧fw4来源阻断仍保留：原归档要求SHA256 `790c846317645e2325ca41c9e1d8bec6f1a4af2959cd33ac710de30b2b86f8cd`，当时生成`7d4c1aaea074825390d0f90ba2fb55c6642c41c921d4c2b75ba2956aa9adb1e1`。原实体或准确绑定的生成来源仍缺证；不能说#155已经到此阶段。

这个旧阻断**不再作为三项功能提交的前置**：每项完成的新commit按用户要求Build一次，先保留日志/结果，三项提交完仍失败再集中排错。新功能提交可能改变实际构建输入，但不能保证会修好源归档问题；以新日志为准，不作成功承诺。不换hash、不设skip、不削弱TLS，不原样重跑相同输入，也不把某项尚未通过说成可刷固件。所有远端操作仅可见浏览器页面/表单/上传/点击，禁SSH/git/API隐藏通道和整分支下载。

全部VPN研发/审阅/采用已按用户要求暂停，保留候选，不自动明日恢复；不纳入这三项提交。完整verified Release尚未完成，原持续跟进automation继续；只有确认完整成功或用户取消任务后才停止。
