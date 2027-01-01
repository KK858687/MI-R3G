# 继续开发检查点

## 2027-01-01 当前新任务：仅修最新 Tests #68 / Build #212（本节优先）

- **第三轮全部作者释放，主独立整合验收完成，准备完整9路径冻结**：Build最终5文件与44根审计已正常交回，主读完整diff/报告；精确仅`+strongswan→strongswan`，47包/seed/全部运行映射不变，verify-config除四ordinary常量外整个可执行AST不变，artifact verifier仅selftest一行；14/14保护身份准确，旧PPP/206负例保留并增212回路负例。主独立Python124项119pass/5环境skip（77/74/3、22/21/1、25/24/1），双verifier自测过；最终实文件metadata harness4/4、351场景4正347原断言负+16守卫，VPN读取0，Node语法及真实MSYS Bash5.2.37 `sh.exe -n`语法过（非Linux执行）。完整主审`main-owner/ROUND3-REVIEW.md`/`round3-integration.json`；准确9路径8修改+1新增0删、4父目录、259当前源文件，9路径含docs、Makefile、build.sh、两verify、test_build、新test_build_diagnostics、test_config_contract、test_kconfig_cycles。44根仅19known/24missing/1unknown、完整闭包0/44；不冒全图通过。下一最终冻结完整9→可见网页核身份暂存/单次合main/合后树同一→Tests及Build jobs2各一次，未新上传/Run。fixed53运行、WAN2双向netifd、单进程UPnP native/锁/双WAN缺口保留，PPTP/L2TP/IKEv2研发/实现审阅/采用暂停，退役引擎不恢复；无固件/硬件/可刷结论。
- **诊断取证owner已释放，主独立审阅/复测通过**：主读完整175行REPORT、完整collector/test及259行diff，独立25项24pass/1Windows FIFO skip，真实symlink负例全部实际通过；`main-owner/round3-diagnostics-complete.log`。首次PowerShell因unittest正常stderr被`ErrorActionPreference=Stop`中止且空日志，非测试断言失败；改独立Python subprocess捕获后完整运行，未改断言。主另逐字节核collector前缀、GITHUB_OUTPUT至EOF完全不变，inline Python/新测试AST通过，原exit保留，证据`round3-diagnostics-review.json`。仅16项96MiB固定named metadata取证、非全图验收；Linux descriptor/FIFO/Bash未执行。当前仅Build owner及其44根审计尚未交回，不读其活动材料；Tests已释放、内存过而live待；无新冻结/上传/Run，四冻结线/缺口/VPN暂停不变。
- **本轮定时可见网页复核未出现新运行**：Tests列表tabeb58 gen24仍最新68/run53102195631失败2m42s；Build列表tab64df gen13仍最新手动212/run53102195708失败2m15s，211只是push静态。Build及诊断取证owner未正常释放，未读其活动文件/轮询审计；Tests独立内存结果已接但live仍待。无重复上传/提交/dispatch，不重诊旧失败、不合半套。继续等正常交回后主独立整合回归、完整冻结再单次同步运行；四冻结线/缺口/VPN暂停不变。
- **Build作者阶段性报告，尚未释放勿读活动文件**：作者报告5处最小修改、99项95pass/4环境skip、双verifier自测通过、14保护身份不变；均为作者阶段结果，主未独立复测，不当native全图通过。Build仍等待其44选择根来源审计子agent ses_d2ff777c3ffeBPSp8KXoeQY70W正常交回，原Build源码所有权保持；诊断取证owner亦未最终交回。主不轮询/重复审计、不新增冻结上传或Run，继续待全部释放后完整review/live回归。四冻结线/缺口/VPN暂停不变。
- **Tests第三轮已释放，主独立内存回归通过但live未跑**：Tests owner已正常交回`latest68-test-diagnosis/fix/SUMMARY.md`，主读完整95行报告/253行harness及完整3行源码diff，仅标题/四ordinary精确名单/说明，47数组和其余断言/区块外字节不变。主在独立证据副本`main-owner/round3-metadata/`复跑4/4、351场景（4正/347原断言负）及16守卫全拒绝、VPN读取0；仍仅保存round2元数据加单token内存候选，不读Build活动文件，无live/全CI/native结论。Build和诊断取证两源码owner仍在途，等正常释放后主整合实文件复跑/审查再冻结；无远端写/Run。四冻结线及原缺口/VPN暂停不变。
- **第三轮三路非重叠有界修复在途**：Build212完整181行报告已主读，固定上游recipe与真实日志支持仅`+strongswan→strongswan`切最新返回边，绝不当全图通过。Build owner ses_d2ffe48c8ffeps9Dpp4sPSopbt唯一Makefile/verify-config/必要verify-artifacts selftest/test_build/test_kconfig_cycles及`latest212-build-diagnosis/fix/`；保旧PPP/Build206及增Build212负例、44根真实来源审计账，unknown不补假叶宣称完成。Tests owner ses_d2ffe716dffekqLnx4YqrN9qxd已获最终四ordinary精确合同（ppp,pptpd,miniupnpd-nftables,strongswan），只改自身case/证据；不读Build活动文件，用已存metadata内存候选，主待释放后实文件复跑。第三owner ses_d2ff8e061ffe4E8UaYODF5mq40仅`scripts/build.sh`+新`tests/test_build_diagnostics.py`/`round3-diagnostics-owner/`，补固定白名单metadata/hash/missing取证，拒符号链接逃逸，不改exit/VERIFIED/gates，不复制rootfs/密钥/全树。主确认本机Python3.12.10/Node22.24.0现有可用，bash/tee/perl缺失、WSL未安装，无本地完整Linux验证；未下载替代工具。无新冻结/远端写/Run。四冻结线/全部验收缺口/VPN暂停及退役引擎状态保持。
- **本次跟进已fresh核远端，仍最新68/212失败；Tests审核已接并授有界修复**：可见workflow列表Tests tabeb58 gen21最新68/run53102195631失败2m42s；Build tab64df gen10最新手动212/run53102195708失败2m15s，211为push静态不当固件；无新Run/在途远端写。已读Tests完整报告，确认唯一过期方向断言、47包/seed完整；同agent ses_d2ffe716dffekqLnx4YqrN9qxd现唯一源码owner `tests/test_config_contract.mjs`依赖metadata小区块，证据`latest68-test-diagnosis/fix/`，按已审三ordinary修最小合同并隔离非VPN严格负例，Build若后续有已审方向变更再同步，当前不预猜。Build只读诊断owner仍在途，勿读活动文件。主新增本地发布准备工具`main-owner/prepare_round3.py`，基线叠加不可变首/二轮至20b0934，尚未执行/冻结/上传。四冻结线/缺口及VPN暂停保持。
- **实际compact后已续接，第三轮仍只读诊断阶段**：已收到`msg_2d0027ae0001qNgZtwpQ2dR5XU`检查点并首读本进度/发布账；两位诊断owner等待正常交回，不轮询活动报告，无新增源码owner/远端写/Run。主独立核13/13保护身份及第二轮不可变manifest与7/7payload，证据`main-owner/round3-pre-repair-protected.json`，不是构建成功。四冻结线逐项保留：fixed-53 SmartDNS运行未验；WAN2 DNS双向netifd未验；PPTP/L2TP/IKEv2研发/审阅/采用仍暂停、原材料和缺口保留；单进程UPnP原生链接/锁/双WAN未验，退役DNS outlet/旧UPnP不恢复。下一接两份报告审核，再授非重叠源码修复；当前main20b0934的68/212失败不盲重跑。
- **用户报错已实查，新68/212均失败，已派两路只读审核**：同main20b09347e8f5259f66d086d1235f517295def7af；Tests68完整972/960pass/1fail/11skip，唯一test_config_contract.mjs1361仍预期+miniupnpd-nftables旧依赖方向，不是重现旧DNS失败；Build212首次defconfig新九边环经strongswan-mod-updown/strongswan替代上轮UPnP分支，Static成功13s/LEDE失败1m54s/Release跳过，无固件。完整可见Raw本地tests68-visible.log443240B/SHAab7a2fb1...65763ff、build212-visible.log352827B/SHAd69c2745...9982831（完整摘要和jobID在PUBLISH-STATE），浏览器可见DOM导出下载并精确hash核，无隐藏fetch。只读Tests owner ses_d2ffe716dffekqLnx4YqrN9qxd→latest68-test-diagnosis/REPORT.md；只读Build owner ses_d2ffe48c8ffeps9Dpp4sPSopbt→latest212-build-diagnosis/REPORT.md。无源码owner/改动/重跑/上传，等正常交回不轮询活动报告；审核后有界修复、独立回归、完整冻结同步再新Run。四冻结线/全部缺口及VPN研发审阅采用暂停不变，仅构建元数据诊断不恢复VPN实现。轮数接近60/不明，已存账，下一实际compact再继续。
- **第二轮已实际手动启动Tests#68和Build#212，不要再Run**：固定90e7efe..20b0934双点direct compare gen66明确tree identical。各Run只点击一次（toast等待未出现但fresh列表已证明受理，未重试）。两项准确workflow_dispatch同main **20b09347e8f5259f66d086d1235f517295def7af**；Tests68/run53102195631/host164437455243 tab4084 gen16正在运行；Build212/run53102195708/jobs2 tab554f gen19正在运行，Static164437455177成功13s，实际LEDE164437536364已启动，Release未成功。push211仅Static不当固件。无活动owner/本地测试/在途写，PR10已合，7Raw全核准不重传。下一仅追新68/212完整日志；失败按审核修复回归完整同步后新Run，不盲跑旧67/206。既有10min跟进保持，全部成功才记录产物和硬件未验边界后暂停；四冻结线/缺口/VPN暂停原样，无固件/实机/可刷结论。
- **第二轮PR#10已单次squash合main，尚未手动Run**：全部7份固定HEAD90e7efe可见Raw URL/长度/SHA全等manifest，compare准确7修改+201/-31，无额外/新增/删除路径；证据round2-publication/RAW-VERIFICATION.md。两只读独立agent已正常交回：冻结manifest3104B/7payload552860B全部身份准确，workflow/门槛及接受边界保留。合前fresh main18291b4与暂存90e7efe均未变，PR10实际Merged，fresh main **20b09347e8f5259f66d086d1235f517295def7af**、293commits。无活动owner/测试/在途写，不重复上传/合并。下一双点90e7efe..20b0934核tree identical→fresh workflow列表避重复→Tests及Build jobs2各单次，成功后Release副作用已授权。四冻结线/未验缺口、VPN暂停/退役引擎不变；不当固件成功。
- **第二轮完整7文件已全部成功暂存，下一不要重传**：用户question实际选“核对后重提一次”，fresh branch0897c65+可见Raw5341B/SHA0c648276...4c219f确认旧Makefile后，只消耗一次重提成功fe3fde9fca3983a0df41d6e0ae15cd7c102ae66a。scripts两份一次上传commit01800e8da684c15a93e8ca0bb0adc60d9fbdb2a9；tests三份一次上传commit固定HEAD **90e7efebeaac9cab01cd9c03c9d51a7ec5ca87f8**。fresh临时分支repair-latest-ci-round2-20270101 tab_a08a42f8-5036-4b7a-9d5d-79e1a6d87c20 gen57明确4ahead/296commits/3branches，无在途写/owner。仅上传immutable round2-publication/publish-source完整7，manifest e07230ba...49fdb未变。尚无PR/merge/手动dispatch；下一核compare准确7路径、固定HEAD全部7Raw长度SHA、fresh main18291b4→单一PR/squash→双点tree identical→Tests+Build jobs2各一次。push Static不当固件；四冻结线/缺口/VPN暂停和严格校验不变。轮数不明，先实际compact再后续远端写。
- **后一次定时跟进：浏览器旧tab已不可用，发布需明确恢复决策**：实际tabs.list只剩新ID，原pending6d未由agent关闭/导航；新branch tab_a08a42f8-5036-4b7a-9d5d-79e1a6d87c20 gen10 fresh仍docs0897c65967a7268cca2d8e667556ae25ac30ee02/1ahead/293commits、push14分钟前，未知提交未获完成证明。新Tests tab4084b717-0d18-43c8-9016-80395122c929 gen6仍67/run53088996569fail；新Build tab554f2491-de4a-4cfe-95c6-1ee9abf52990 gen6最新手动仍206/run53089043364fail。无活动owner、无重传/PR/merge/Run，scripts/tests仍未传。不自动重试未知写；向用户说明长期GitHub阻塞，求确认“再次fresh核分支/文件仍缺候选后，只重提Makefile一次”；若已出现则核hash继续余组，未确认前只读跟进。冻结manifest/payload不改；fixed53运行、WAN2双向netifd、UPnP native/锁/双WAN缺口不变，VPN研发/审阅/采用暂停，退役引擎不恢复。
- **本次定时跟进实查仍阻塞，未重复写**：pending tab6d gen314仍Processing；独立fresh round2分支tabbf gen51仍docs0897c65/1ahead/293commits；fresh Makefile页面gen55仍+miniupnpd-nftables、文件最后提交18291b4，候选尚未出现但在途提交结局仍未知。可见新workflow列表Tests tabb0dd gen7仍67/run53088996569失败2m30s、Build tab6036 gen7最新手动仍206/run53089043364失败2m5s，无新Run。无活动owner/测试，不重复旧诊断、上传/点击、并发后续commit/PR/merge/dispatch；保持10min跟进等GitHub明确完成，不以重试写绕过未知状态。四冻结线、VPN暂停和原生/实机未验缺口原样保留。
- **第二轮发布遇GitHub后台提交处理中，不能重复写**：实际compact后fresh核main完整18291b4，冻结manifest+7payload全hash复核一致；可见UI新建repair-latest-ci-round2-20270101（3branches）。冻结docs一次提交0897c65967a7268cca2d8e667556ae25ac30ee02，固定Raw151394B/SHA8b5e3266de04d348061868f386026ac403b8720b41b818185832ceb4561a78a8核准。package/r3g-ui Makefile已上传且Commit只点一次，POST200后主tab6d仍/upload Processing your files gen314，网页自身job519236993查询404；截至实际05:01UTC独立fresh分支tabbf gen48仍0897c65/1ahead/293commits，package提交结果未知，不当失败/成功。scripts/tests未上传，无PR/merge/dispatch。不得刷新/离开在途页、重提/并发下一commit或合半套；下一跟进先读本账并查在途页+fresh分支历史/文件，不自动重试写。既有10min任务aut_2cf8dc2b20016q88fIzJKRoZ1D实核active，next13:01:43+08，不建重复。四冻结线/全部未验边界与VPN暂停不变；本地动态docs不替换冻结payload。
- **第二轮完整7路径已实际冻结，尚未远端写；下一不能重冻/替换docs**：scope round2-publication/PUBLISH-MANIFEST.json SHA **e07230ba4f31f2d5afae1b8a86bf258259ade66f84ef0e1f1e7ad5a355a49fdb**，552860B、7修改/0新增/0删除/4父目录，baseline main18291b4/258files=current258；冻结源仅round2-publication/publish-source/。7路径为docs/PROGRESS、package Makefile、scripts两个verify、tests build/feature_contract/kconfig_cycles，非证据脚本。主审/独立95项91pass4环境skip+双verifier自测、Tests1+11全过已完成；无活动owner/测试。下一fresh核main18291b4后可见UI新建round2分支，4父目录各单次commit上传完整7文件，核固定HEAD全部Raw长度/SHA与compare准确7，单次squashmain再各Run Tests/Build jobs2。无新远端分支/commit/Run；Testsbf列表gen32仍67fail、Build6d列表gen286仍206fail。不改冻结docs以追动态状态。本周期轮数不明，先保存并实际compact后远端写；四冻结线/缺口/VPN暂停/严格校验全部保留。
- **第二轮两路全部正常释放、主独立整合已完成，准备完整同步**：Build5文件完整diff主已审，独立Python95total/91pass/4环境skip/0fail（Build77/74/3、cycles18/17/1），两verifier自测各通过；test新非VPN1+内存11此前主独立全过。main-owner/round2-integration.json证明Makefile准确单+移除、verify-config可执行AST除精确ordinary常量外不变、整个运行依赖映射不变、artifact verifier仅selftest一行、保护13/13未变；完整主审ROUND2-REVIEW.md。当前无活动源码owner/后台测试，下一仅完整7路径（docs+6源码）独立冻结→可见UI核身份同步main→Tests+Build jobs2。四冻结线材料/验收缺口完整保留，VPN研发/审阅/采用仍暂停；固定53运行、WAN2双向netifd、UPnP原生链接/锁/双WAN未验；退役DNS outlet和旧UPnP不复活。无native完整图/Provides/固件/硬件/安全可刷结论，不改变pins/seed/workflows/严格defconfig gate。
- **定时跟进已实际核可见workflow列表**：Tests gen32最新仍67/run53088996569失败2m30s；Build gen286最新仍206/run53089043364失败2m5s，无新run/在途远端构建，不重诊旧错误、不重跑未修main。Tests修复主独立1+11通过，Build源码owner仍在途等正常交回；未轮询活动报告、未新上传/提交/dispatch。
- **Tests修复已释放且主独立审阅复跑通过**：唯一test_feature_contract.mjs原1378区块拆分+精确dns writer/early goto/preparer模型，原mixed advertised/VPN前缀与区块外全字节保留，生产不改。主读完整diff/guard/变异代码后独立新非VPN1/1、内存变异及保留性11/11全过零skip，vpn.inc读取尝试0；日志main-owner/round2-nonvpn-dispatch.log、round2-dispatch-mutations.log。不当完整CI或VPN通过；Tests owner释放，目前仅Build修复owner在途，不读其活动源码/报告。未新冻结/上传/Run。
- **Build诊断也正常交回，现两路非重叠有界修复**：`latest206-build-diagnosis/REPORT.md`建议仅UI的+miniupnpd-nftables转ordinary切最新已知九边环，固定上游生成器已核原件身份，原缩减模型缺递归导入/完整闭包；非全图native证明。Build同代理现唯一owner Makefile、verify-config.py、test_kconfig_cycles.py、test_build.py、必要verify-artifacts.py自测fixture，证据`latest206-build-diagnosis/fix/`；不改包名集合/seed/pins/workflows/prepare gate，不批量PPP/VPN依赖方向。Tests owner仍仅test_feature_contract。主已独立13/13保护身份未变，fresh可见main gen282仍18291b4/292commits/2branches。两路正常交回后主review复测再冻结；未新上传/分支/commit/Run。
- **Tests只读审核正常交回并分配有界修复**：诊断`latest67-test-diagnosis/REPORT.md`纠正：1404是独立**POST writer**清单漏dns，非GET（GET已有dns_page_get）；仅加dns后还会暴露set_dns_lists命名与被提前goto遮蔽prepare_dns文本的两项本地模型差异，不能称远端三失败。同代理`ses_d3072e034ffeyAfY6SZwnwNNpv`现唯一源码owner `tests/test_feature_contract.mjs`，证据`latest67-test-diagnosis/fix/`；保全部原精确断言，拆出非VPN可独立静态用例，原VPN/混合断言保留且不运行，三项最小模型修复加内存负例；不改生产。Build只读诊断仍在途无源码owner。无新远端写/重跑。
- **真实compact后续接并已保存新完整日志**：实际compact排队`msg_2cf8e73e0001AhDnPdrw5ScbmG`；已首读本进度，四冻结线/缺口/VPN暂停不变。新Tests67与Build206完整原始日志落盘scope `tests67-raw.log`438287B、`build206-raw.log`351936B，均UTF8 BOM；除BOM后与fresh可见Raw的长度及SHA完全相同（准确摘要见PUBLISH-STATE最新块）。两路只读诊断仍等正常返回，不轮询活动报告，尚无新源码修改/远端写/重跑。
- **最新67/206均失败，用户已授权持续“审核→修复→重跑”**：Tests67完整可见Raw438284B，971total/959pass/**1fail**/11skip，唯一`test_feature_contract.mjs1378`完整分派清单断言1404预期漏dns；Python/native/sandbox未执行。Build206完整可见Raw351933B，Static8s成功/LEDE1m52s失败/Release跳过，defconfig余环经r3g-ui depends kmod-ppp、QCA NSS、iptables和miniupnpd两变体；严格检查正确拒绝，不能盲重跑或称Provides已验。已派只读两路审核：Tests`ses_d3072e034ffeyAfY6SZwnwNNpv`仅写scope latest67-test-diagnosis/；Build`ses_d3072b3f5ffeuwU1HewyIAy0fU`仅写latest206-build-diagnosis/，正常返回前不读活动报告/重复工作，尚无源码写owner。用户“你一直守候远端吧，每次错了重新审核，修复，再重跑”，已实际创建同会话每10min跟进`aut_2cf8dc2b20016q88fIzJKRoZ1D` active，不能恢复历史paused或重复建；两项最新全成功后停并告知。准确新日志/Rawtab/计数/依赖链在scope PUBLISH-STATE最新块，日志尚未本地落盘。main18291b4不变，无新修复上传/重跑。四冻结线缺口、VPN暂停、pins校验保护全部不变。本周期轮数接近60，先保存后实际compact，继续正常接两路审核并有界修复。
- **已单次squash合main并实际手动启动两项流程，不要再上传或Run**：PR#9 Merged，main **18291b4e8d7b9ed17c820ad58fb5edc95741ff10**，合前fresh仍1b44da1；固定e9319d3→18291b4双点direct compare gen248明确identical；29/29可见Raw bytes/SHA/URL全等未改冻结manifest（`RAW-VERIFICATION.md`）。**Tests#67/run53088996569/host164395917938**正在运行，tab_bf213d79-302a-441f-bf95-1929a201f2d8；**Build#206/run53089043364/jobs2**正在运行，Static164396069646成功8s、实际LEDE164396119217已启动非skip，主tab6d仍该summary gen266。两者准确相同main SHA且workflow_dispatch，现有成功Build自动devRelease获授权但未成功。push205仅Static不当固件。Windows frozen Build已读尾76total/73pass3skip0fail；frontend337/337及其它193/193不当完整远端结果。下一只追新67/206准确日志，不重传/merge/dispatch/改pins/跳校验，无固件/硬件/可刷结论。四冻结线及原验收缺口、VPN暂停不变。
- **完整修复已实际上传临时分支，未合main/未手动Run，下一别重传**：按用户“先传一份去仓库让仓库跑起来”“同时本地跑，同步进行”，冻结29路径manifest `0b9395345f750b9ee3b115032ce9111acc04b505a7e6da33c862f6b2c654471b`、2367789B，8父目录各单次commit已全部到`repair-latest-ci-20270101`，固定HEAD **e9319d398c36dbdc91b09655fbc8be4e4123f993**。主tab gen111明确8commits ahead/299commits/2branches。main上次fresh完整1b44da1不变；无PR/merge/dispatch，push自然Static不当固件。准确动态账`build/validation/20270101-current-ci-repair/PUBLISH-STATE.md`，下一核29固定Raw身份/compare范围→单一squashmain→立刻可见UI手动Tests+Build jobs2。主frontend独立337/337、并行其它17套193/193全部通过；Build/cycle frozen链exit0（cycle12pass1skip；build日志需PowerShell读UTF16再报数），全部后台任务均已正常通知结束，无活动owner。冻结docs是当时在跑状态，后写本地进度不替换已冻payload。四冻结线及验收缺口/VPN暂停不变。
- **用户最新要求优先开始远端运行**：“先传一份去仓库让仓库跑起来”。所有作者已完整释放，生产6处delta复核/13项保护身份/29候选文本语法/23非VPN getter通过；作者frontend337/337，但主独立337回归仍在后台等正常通知。按新指示不以等待该本地结果阻塞上传：现在冻结完整29路径、浏览器临时分支暂存并核身份后同步main和手动现有Tests/Build；不得传半套到main、改pins/workflow/校验或把在跑说已过。Release成功自动发布副作用已获用户确认。完整delta准确27改+2新增、0删除、8父目录，当前258源码路径。冻结后docs本地动态续写不替换已冻payload。四冻结线原材料/缺口与VPN暂停不变，无新firmware/hardware/可刷结论。
- **前端已正常交回，当前无活动源码owner**：`ses_d309e7481ffex0R9KokWitYEMl`释放全部5路径；作者非VPN337/337、23非VPN GET分派单独通过。主已审5份完整delta，不删旧负例，真实fixed53/typed delta及当前UPnP line tuple等合同取代退役架构；主独立非VPN5套回归正在后台`sh_2cf77e867001ZzAFw2viiyJp1E`运行，不能重复/轮询，等正常通知。主独立29候选文本/冲突标记/PythonAST/JS语法及23getter核全部通过（`main-owner/preflight.json`）。纯本地prepare已首次执行：准确29paths=27modified+2added/0deleted，258当前源文件，**8父目录**（取代先前预计9），2365945B为当时docs候选，`publish-candidate.json`与`repair.diff`已生成并待最终docs后重生/显式freeze；尚未freeze/上传/branch/commit/Run。fresh可见仓库根gen11准确仍main完整1b44da1f78a7bea836aeed56811b7cf23e0a56b5、1Branch、291Commits。四冻结线原材料/验收缺口不变，VPN暂停，远端全Tests/Build不是本地337的结论。
- **最新续接（已实际收到compact检查点`msg_2cf718a4c0010tUxHyBkHnS2O2`）**：生产只读peer已正常交回`main-owner/peer-review/REPORT.md`，6处有界生产delta无确认回退/fail-open/校验绕过，protected identities13/13准确；serializer项为其作者自审，主另已审parser/serializer不变量与6307断言夹具。未新增执行测试/网络/生产调用。唯一未交回源码owner仍frontend5，继续不读其活动文件/输出、不轮询，待正常交回后主独立回归。`main-owner/REPAIR-ACCOUNTING.md`从Tests66 raw实数列18套共86failure locations，44已整合、42属该frontend5待接；不是声称远端已通过。发布准备脚本仍未执行、无冻结/上传/commit/Run，仓库tab仍main1b44da1/1branch/291commits（gen6旧文档快照，不冒fresh导航）。四冻结线与缺口完整保下，VPN继续暂停。
- **最新接手状态（第三次实际compact后，准备下一次提前compact）**：已实际compact `msg_2cf6b546f0017puV7De9iYnuHT`后续接；仅frontend5测试作者`ses_d309e7481ffex0R9KokWitYEMl`仍有源码写所有权，已正常告知整合事实但不轮询。Build/DNS/reboot/remaining均正常交回。只读peer作者`ses_d309e378dffeXwTCtVUWMLOrXR`新增任务仅审6处生产有界delta与pins/seed/workflows身份，不读frontend活动文件、不跑测试、不联网，唯一写`main-owner/peer-review/`，待其正常报告。
- **主独立Build整合完成**：`main-owner/test-build-with-git-integrated.log`76total/73pass/3skip/0fail；`test-kconfig-integrated.log`13total/12pass/1skip/0fail；两个verifier selftest均通过。首跑未加git/cmd有额外3skip，随后显式既有PATH补齐重测，真实最终仅缺tee、Linux symlink、字面bash、nativeKconfig等4skip；不下载/不伪造。Build作者followup6路径全释放，`build-owner/followup/SUMMARY.md`说明LuCI/PON scanner在该阶段非致命，勿加LuCI/改pins/抑制扫描。
- **主DNS整合108/108通过零skip**：DNS作者交回107total/106pass/1fail，保留的原casefold回归暴露主app.js继承name按domain精确大小写导致清名；主核后端strcasecmp并改为字符串域名toLowerCase匹配，继续保留显式空name/新域名/重排/typed上游身份，新增5种畸形override不落盘负例。日志`main-owner/dns-integrated.log`。DNS6文件现全部释放；作者旧失败报告保留，以上主整合结果取代失败状态，不改原断言。
- 主额外4套未改安全回归`main-owner/unchanged-safe-regression.log`：runner发现、security_inline、security_outlets、DHCP host mask共25/25。未运行全runner（包含暂停VPN），未把Windows内存/对象检查当CI/固件。
- **完整发布尚未冻结、更未远端写**：准备了纯本地身份脚本`main-owner/prepare_publish.py`，目前尚未运行。它以当前main源身份（incoming227 + 上轮已核合main54快照 =256路径）作字节基线，不用旧run维修方案；预计29差异（含docs动态进度）和9父目录，任何额外差异/删除即停。必须等frontend正常释放及主复测/审diff后才可运行/冻结。scope无`PUBLISH-MANIFEST.json`或`publish-source`（尚未创建），不能声称已上传。
- **浏览器当前实际可用新tab**：`tab_6d5eb07e-d739-438b-bb9e-ca3198a5b9b9`仓库根gen6；真实仍main`1b44da1`、1Branch、291Commits。已加载browser skill/发现open/snapshot/evaluate/navigation/upload/drop/click/fill签名。只可见网页流程，无git/SSH/API/隐藏fetch同步；上传工具每次最多8文件、共5MiB。未新建branch/commit/PR/Run。用户允许完成修复同步后手动Tests+Build及成功自动devRelease，不必重复询问。
- **四冻结线逐项不变**：fixed53 SmartDNS/Piku/dnsmasq DHCP-only（DNS23/8a3bfc1）运行未验；WAN2统一DNS/原多WAN（final02/delivery01/event01）netifd双向切线未验；PPTP/L2TP/IKEv2（PPP13/IKE23/review）研发/审阅/采用全暂停；单进程应用tuple UPnP（UPnP15/098716d+tuple01）native链接/锁协议/双WAN数据面未验。退役DNS outlet/旧UPnP不可复活。没有新target链接/固件/硬件/可刷结论。
- 用户新授权：仓库 `https://github.com/KK858687/MI-R3G`，本工作区是源码；下载错误文件并修复 **最后一个 Tests 和最后一个 Build，前面全部忽略**；不能损害固件现有功能。旧“禁止 Build 维修/本地检查”仅就本轮有界维修被新要求取代；没有授权发布、手动触发 workflows、恢复 automation、刷机或 VPN/路由扩展。本地非 Git 工作区，必须保留用户原稿，patch 编辑。
- **最新授权补充（实际compact后）**：用户“修复完帮我同步到仓库编译”。因此修复/回归整合完成后允许同步 `KK858687/MI-R3G` 并触发新编译；此前本节“没有授权发布、手动触发workflows”仅就本次同步/编译已被取代。不能提前上传半套，不能恢复旧automation/刷机/VPN路由研发。现有手动Build成功后会自动运行Release，启动前需明确这一副作用。
- **Release副作用已实际确认**：question工具告知既有Build成功后自动发布开发Release，用户选择“按现有流程运行”。因此修复同步后可运行既有Tests/Build，并允许其成功校验后自动Release；不改workflow，也不跳过任何门槛。现两个workflow均`workflow_dispatch`才跑全Tests/固件（Build push仅Static）。
- **本轮接手约50交换、准备提前真实compact**：远端只读main仍`1b44da1`、1branch、291commits；主tab`tab_9dbdac8a-8e7e-413d-86e2-d4f4e88806b1`。本轮未上传/建branch/commit/触发workflow。最终上传前须接齐作者并核固定文件清单，不能把活动owner的半套上传；用既有登录浏览器可见网页同步。
- **主整合实测**：`main-owner/reboot-boot-integrated.log`27/27通过（boot9+reboot/keep/integration18）；首次integration发现当前main引用`upnp25_command`缺夹具符号，主仅在`tests/fixtures/reboot_schedule_integration_dispatch.c`补与相邻一致的CHECK(false)边界替身，再全过，不能把这说目标链接通过。`main-owner/remaining-integrated.log`33/33通过（remaining作者4套）。此60项均本地WindowsNode/真实json-c内存夹具，不是远端Tests/固件结果。
- Reboot作者第二轮只读额外回归正常交回：6套维护/重启UI/Demo/schedule共152 tests，151pass/0fail/1skip（Windows无真实host libuci）；证据`reboot-owner/integrated-extra/REPORT.md`，14输入字节不变。未重复主27套、无生产/etc/VPN/退役引擎执行。
- Remaining作者`ses_d30a0a7a8ffeChqWA5aQysWp2Q`4套正常交回释放，主已审关键段并独立重测33全过。其`remaining-owner/RELEASE.md`详细记录新增负例（配置不确定提交不立即重试、fixed53 journal拒绝、WAN2静态UPnP精确范围与重叠拒绝等）；无生产修改。
- **当前仍活动**：DNS tests `ses_d309e9694ffeIB4oW1crwN2QEP`（原5文件和helper，已告知主name保留修复并请求强回归）；frontend tests `ses_d309e7481ffex0R9KokWitYEMl`（原5文件）；Build第二轮 `ses_d30a0c472ffeHz1xdajhzuHpjQ`（scripts/verify-artifacts.py、tests/test_kconfig_cycles.py及必要原4文件）。无其它活动作者；不轮询其输出。
- **续接实际状态**：已真实compact排队成功`msg_2cf632655001msBeKSZSA83SmS`，本段不是仅写/compact。已补下载最新Build197完整原始日志`build/validation/20270101-current-ci-repair/build197-raw.log`355483B；其首要致命错误与原诊断一致，另有未选中PON/LuCI扫描错误交Build作者核归因。不查旧run。
- 主现已修改`app.js`仅Demo DNS override按domain保留省略name；`test_boot_gate.mjs`明确丢弃resolver整个不执行边界后仅运行白名单替身，新增漏出/重复/缺失/参数拒绝与启动顺序断言，**9/9本地通过**。无真实/etc操作。before和日志`.../main-owner/`。
- 只读分类作者已释放，现重新给`ses_d30a0a7a8ffeChqWA5aQysWp2Q`唯一写4份剩余tests：`test_wan2_dns_mode.mjs`、`test_watchdog_health.mjs`、`test_config_contract.mjs`、`test_upnp_scheduling.mjs`，主不碰这些；证据`.../remaining-owner/`。
- Reboot作者已正常交回释放：`src/reboot_schedule.c`、`tests/test_reboot_schedule.mjs`、`tests/test_reboot_schedule_keep.mjs`、新增`tests/fixtures/reboot_schedule_serialization.c`。其12/12通过（serializer6307内存断言），MIPS生产对象和Linux/glibc夹具对象检查通过；不是UbuntuGCC/目标链接/固件/实机成功，待主整合重测。
- Build作者已第一轮交回4路径30pass/3skip后接第二轮：现唯一额外写`script/verify-artifacts.py`（实际路径`scripts/verify-artifacts.py`）和`tests/test_kconfig_cycles.py`，前者仅synthetic packageinfo前缀不改installed status；后者旧全ordinary/不存在API合同需忠实修正。之前4路径仅必要修补可再开；正常交回前不并发改。
- 唯一远端诊断：main `1b44da1f78a7bea836aeed56811b7cf23e0a56b5`。Tests **#66 / run53078871245 / host job164363592615**：962 tests、865pass、86fail、11skip，Node 步骤失败，后续 Python/CGI未通过。Build **#197 / run53078904387 / LEDE job164363752928**：Static成功7s，LEDE失败2m4s，Release跳过；不是固件成功。只看这两次，不查更早 run 或旧维修方案。
- 已通过登录浏览器“View raw logs”读取并用可见原始地址下载 Tests 完整原始日志到 `build/validation/20270101-current-ci-repair/test66-raw.log`（1291073B）。浏览器日志tab `tab_8d7dae0a-3f91-4690-a30a-6f3c5413b26f` 是短期 signed blob；不要传播签名。Tests job tab `tab_de6faf43-0146-4ea5-876b-90db437e560f`；Build job tab `tab_4946d572-2363-40ad-b720-5529c717df7c`；Build summary `tab_77398dab-ce92-4dec-8813-13ab159d7f39`。Build artifact18376888582（98.7KB、摘要 d23a16cdbe2d035afb732d8751e1a856880e0b9acac69d853cad0dea7b5b0652）两次网页下载无文件，直开artifact导航超时；没有声称已下载它。可用 job Show options→View raw logs 下载 Build 全文，不能猜 `/runs/.../logs`（Tests该猜测404，无副作用）。标签hibernate可用tabs.open准确原URL复活，不盲反复操作 stale refs。
- Build当前真实错误：r3g-ui对ppp依赖/选择形成Kconfig环；ip-full与miniupnpd-nftables生成元数据Provides校验拒绝自身`@包名-any`前缀。只读作者从当前固定上游核准：ppp/pptpd改普通依赖，显式选包不动；校验严格允许自身生成前缀与准确provider；两次defconfig须拒绝zero-exit递归诊断。不可改pins/hash、移除选包或绕过检查。
- **在途写owner，正常交回前主不改/读其活动输出、不轮询**：
  - Build `ses_d30a0c472ffeHz1xdajhzuHpjQ`：唯一写 `package/r3g-ui/Makefile`、`scripts/verify-config.py`、`scripts/prepare.sh`、`tests/test_build.py`、必要现有`tests/test_kconfig_cycles.py`；修上述有界build问题，证据`.../build-owner/`。
  - DNS tests `ses_d309e9694ffeIB4oW1crwN2QEP`：唯一写package UI的`test_table_names_ui.mjs`和根tests `test_dns_multiwan.mjs`、`test_dns_subscriptions_15.mjs`、`test_dns_upstreams_contract.mjs`、`test_toggle_contract.mjs`；可新增`tests/dns_fixed53_fixture.mjs`。只忠实更新fixed53/typed-upstream响应、抽取依赖、标准DOM夹具，真生产缺陷报主，不能恢复旧架构。证据`.../dns-owner/`。
  - 前端 tests `ses_d309e7481ffex0R9KokWitYEMl`：唯一写 `test_frontend.mjs`、`test_frontend_behavior.mjs`、`test_static.mjs`、`test_feature_contract.mjs`、`test_demo_contract.mjs`。现DNS fixture错shape引发多项失败；UPnP原WAN-only旧合同与当前tuple冲突，必须以当前功能准而不弱化负例；混合套件不运行VPN案例。证据`.../frontend-owner/`。
  - Reboot `ses_d309e378dffeXwTCtVUWMLOrXR`：唯一写 `src/reboot_schedule.c`、`tests/test_reboot_schedule.mjs`、`tests/test_reboot_schedule_keep.mjs`。GCC snprintf int范围截断Werror是真编译问题；Linux clock fixture struct timex重复定义；keep列表旧合同。保精确合法格式，invalid edge回归，不关Werror。证据`.../reboot-owner/`。
  - 只读测试分类 `ses_d30a0a7a8ffeChqWA5aQysWp2Q`：检查本机可用toolchain/runner安全性、可运行非VPN非退役套件baseline，仅证据`.../tests-baseline*.log`，无源码权。
- 主尚未编辑生产功能。主待接：`tests/test_boot_gate.mjs`解析器不认识init中新增fixed53_local_resolver子shell，不能直接放开shell执行真实/etc；需严格抽取该函数作边界替换并测试不泄漏。`test_config_contract.mjs` C抽取缺DNS_FILTER_CONF/DNS_LISTS_KIND/DNS_PAGE_KIND/DNS_FILTER_SNAPSHOT_INDEX、set_dns_lists；依赖期待全ordinary与当前混合+/普通需核准；`test_wan2_dns_mode.mjs` DOM缺`.form-row`/帮助节点；`test_watchdog_health.mjs`旧断言apply_watchdog现在在watchdog_cycle；`test_upnp_scheduling.mjs`三旧合同/缺upnp_wan28_hosts抽取。以上未分配写owner。主仍拥有app.js/index/CSS/main/maintenance等，先等真缺陷报告再最小修，不重复作者工作。
- 四条冻结线原稿和验收缺口必须保留：**fixed53 SmartDNS/Piku/dnsmasq DHCP-only**保留（DNS23/8a3bfc1，运行未验）；**WAN2统一DNS/原多WAN**保留（final02/delivery01/event01，netifd双向切线未验）；**PPTP/L2TP/IKEv2**（PPP13/IKE23/review）研发/审阅/新采用仍全暂停；**单进程应用tuple UPnP**（UPnP15/098716d+tuple01）native链接/单进程锁协议/双WAN数据面未验。退役DNS outlet和旧UPnP不能复活。没有新firmware/native target/hardware成功结论。
- 用户再次强调供应商**每会话100轮限制**，约60轮必须保存并实际请求OpenCode compact。本会话ID `ses_d30c5f426ffdW1VfhurmnIm7oA`。已加载opencode skill、读V2 API docs/OpenAPI，内建tools无compact；真实接口POST `/api/session/{sessionID}/compact` JSON `{}`，排队steer下次模型前压缩。已找到现有CLI `C:/Users/Administrator/AppData/Local/Programs/ai.opencode.desktop/opencode-cli.exe`，下一用`api post ... --data '{}'`验证请求，不能只写/compact。尚未实际调用/成功。

## 2027-01-01 当前有效状态（以下2026-12-31内容均为历史）

- **最终完成：恢复版已单次合main，GitHub实际只剩main。** PR **#8**已Merged，main **`1b44da1f78a7bea836aeed56811b7cf23e0a56b5`**，唯一parent cdf1d4dbfe44e1b5009e5582d7ff849cf590dd86；父→新提交完整54paths等冻结清单，暂存c113338→新main双点direct compare明确identical。合入前54/54可见Raw UTF-8 bytes/完整SHA/URL全部一致。临时branch及两旧维修branch准确删除后，fresh `/branches/all`gen173只main，main根gen1465明确**1 Branch／291 Commits**且HEAD不变。**不再上传、Commit、建PR、merge或删分支**，本地本文件动态交接不回写已冻payload。准确结案scope `MERGE-CLEANUP-RESULT.md`，动态账`PUBLISH-STATE.md`，Raw明细`RAW-VERIFICATION.md`。
- **既有自动静态检查不等于固件成功。** main push自然触发#196/run53078129970（无手动Run workflow）：summary gen1473 Success总11s，Static成功9s；LEDE job164361277826及Release job164361277946都明确skipped0s，Artifacts无。Build195依旧Failure，未维修/重跑、automation未恢复；checkout Node弃用警告不在本次维修。未本地运行项目/测试/语法/AST/apply/编译或加gate；没有固件、verified Release或硬件通过/可刷结论。
- **四线原材料和未验缺口全部保留：** 固定53 SmartDNS/Piku/dnsmasq DHCP-only（DNS23/8a3bfc1）运行未验；WAN2统一DNS/原多WAN（final02/delivery01/event01）netifd双向切线未验；PPTP/L2TP/IKEv2（PPP13/IKE23/review）研发/审阅/新采用全暂停；单进程应用tuple UPnP（UPnP15/098716d+tuple01）native链接/单进程锁协议/双WAN数据面未验。暂停/退役原材料有before-source/local-only/完整ZIP存档，不借恢复激活旧DNS outlet或UPnP引擎。用户原Demo09保持原样，未代刷新/保存或操作设备；演示对应已合源码，不是设备验收。

- **实际compact后，54份固定暂存HEAD的可见Raw身份核已全部完成且相符。** 固定`c113338a813953b9545dbaf4448bd611a298dda9`，辅助8etab gen1222–1434，全部54文件bytes/完整SHA/完整URL等唯一manifest，3179462B；本地冻结manifest和publish-source也再次全部相符。方法为读取可见Raw单一pre、UTF-8重编码长度/SHA，不是执行项目或HTTP独立响应捕获。明细scope `RAW-VERIFICATION.md`。未重传、未PR、未合main；下一fresh核main/compare→创建一次PR→单一squash→清3非main，不能重新上传。四线缺口和VPN/Build195/automation暂停不变。

- **本周期约55轮、实际compact前：54文件已全部暂存到临时分支，下一只做固定HEAD可见Raw核，不能重传。** `restore-non-build-latest-20270101`准确HEAD`c113338a813953b9545dbaf4448bd611a298dda9`，13父目录各一次commit，完整compare gen162已见54个data-path准确对应唯一发布白名单，13commit真实链接全核。主新上传tab`tab_649e0fee-cd51-4086-9220-4ec4b95a67f4`当前compare(main...branch)?expand=1，尚无PR／main merge／新Build；旧8etab在main根只读辅助，原Demo09未动。**不要重复上传、创建branch或Commit**，后续先在固定HEAD逐文件可见Raw核54份bytes/SHA，再fresh main确认cdf未漂移，CreatePR→单一main squash→删剩余2旧分支与临时分支，最终仅main；不Run workflow、不修不重跑Build195、不恢复automation。
- **唯一冻结输入已生成：** scope `RESTORE-PUBLISH-MANIFEST.json`66053B／`21d1bc76b8962917c26eff1ce92c8ca6a264b83292d178c2ffb2ab7fa6934a32`，`publish-source/`54份3179462B（29新增/25修改/0删除，13父目录）；256活动源码其余202不动。最终152路径账`RESTORE-PATH-ACCOUNTING-FINAL.json`84335B／`39703ce0de771de92cb900ee30dd72318a818b29ddaa5fae99a919d92c3263d6`。本地本文件在冻结后仅补实时交接，不用其后写字节替换已冻payload；54 Raw核只比manifest和publish-source，功能代码未再改。完整13commit／上传64文件限制／docs分批ready前未暂存两份的补齐事实全记scope `PUBLISH-STATE.md`；无未知Commit，不盲重传。已全正常接收所有作者，无活动owner或待review。

- **最后原测试资料作者已正常交回，全部恢复作者均释放；下一冻结54文件并网页同步。** `ses_d31022724ffeSrz2o7ZJMplPJd`交回28路径后，主已做固定bytes/SHA核与人工文本diff；主补正calendar单行恢复遗漏及`test_feature_contract.mjs`独立原UI selector hunk，二者最终完整等before。21路径恢复（15个extra＋6共享原测试）均完整等before；另7份DNS旧outlet／UPnP混合WAN1-only合同冲突保main，原B完整保备份，不造兼容断言。所有恢复原测试仅作为原有材料，**未执行、无测试通过或新gate证明**。当前活动源码256文件，对main拟上传54路径＝29新增＋25修改、零删除，13父目录；6main新增与167相同文件、Build回退其余10修改／13删除不变，Makefile仅原5行退役墓碑安装例外。唯一完整发布快照／逐路径身份及最终恢复账将写本scope，归档VPN／退役DNS-UPnP／cache不自动发布。只可见网页临时分支暂存完整集合后单一main合入、删除其余分支；不手动Build／rerun／恢复automation，现有自动静态检查不当固件通过。当前尚无新上传或远端commit，main最后确认cdf1d4d。

- **实际compact `msg_2cf0acbf6001hdJvyVk4TNYxTj` 后已续接：** 已读本节和scope STATE，原测试资料28路径作者 `ses_d31022724ffeSrz2o7ZJMplPJd` 正常交回前仍不读/轮询其活动输出、不冻结或上传半套。四条冻结线逐项保留：固定53 SmartDNS／Piku／dnsmasq DHCP-only（DNS23/8a3bfc1，运行未验）；WAN2统一DNS与原多WAN（final02/delivery01/event01，netifd双向切线未验）；PPTP/L2TP/IKEv2（PPP13/IKE23及review，研发／审阅／采用全暂停）；单进程应用tuple UPnP（UPnP15/098716d＋tuple01，native链接／单进程锁协议／双WAN数据面未验）。退役DNS outlet和旧UPnP引擎不复活。Build195维修／重跑和automation保持停止，下一只接收完整原资料、固定字节核和人工diff后再网页同步、最终仅main；未执行项目／测试／解析／编译或新gate。

- **本周期约50轮、实际compact前接手：不要提前发布，唯一在途为原功能测试材料owner。** `ses_d31022724ffeSrz2o7ZJMplPJd`仅原28路径（27测试/重启夹具＋旧timeout日志），已收到生产正常交回及“不设计新断言/冲突保main+原稿存档”的最新边界；主没有读/轮询其活动输出。其正常交回后主做固定文件身份核/人工diff→冻结完整恢复发布集合→可见网页暂存完整集合、单一main合入→删除剩余两旧分支及临时分支，最终只main；绝不手动Build/rerun/恢复automation，不新增tests/gate或本地项目执行。其它作者全部释放，无需重新派review。
- **152条非Build逐路径账已完整落盘并核原稿字节：** 本scope `RESTORE-PATH-ACCOUNTING.json`，83061B／SHA-256 `f672821077e2c8de4a4547f3f6c9f2d2590fdf87529c847e8661af4715d7fa8d`。分类：17功能hunk、12文档/规则/元数据、27原功能测试材料、1旧日志、2墓碑、2保main新UPnP、1保main正确LF；45暂停VPN/32退役DNS-UPnP测试/5退役实现/8cache原稿仅归档不激活不自动发布，共152无漏项。所有对应before原稿bytes/SHA准确，未读VPN实现或执行代码。完整原PROGRESS额外以独立docs存档保留，见下条。`sources.lock`和`package-inventory.py`当前完整等before，sources相对main仅reason，pins/hashes不变；7份恢复docs原正文完整保留，只部分加历史/停止前言。
- **远端最新只读取证：** 主GitHub `tab_8e65263d-8110-4f38-9299-180ccaf4922b`已从branches回根，gen1203真实仍`cdf1d4dbfe44e1b5009e5582d7ff849cf590dd86`／290commits／3branches（main＋2旧openPR头）。没有新上传/分支/commit/Build。独立Demoa5当前DNS gen9，原Demo09仍DNS gen124未动；DNS保存按钮颜色亦实际白色。后续只用可见网页/表单/上传/点击远端，不走git/SSH/API/隐藏fetch。Build195Failure、automationpaused/runCount218和四线验收缺口不变。

- **完整本地开发历史已接回为独立文档，不丢失也不覆盖当前停止规则：** [同步前原始PROGRESS存档](PROGRESS-BEFORE-MAIN-SYNC-20270101.md) 与before-source原文件逐字节一致，649271B／SHA-256 `d80875ea5c85141fe5301a3801f11fe4c97aaa5c2d5a0dcaad84660c7c473ba2`。它只保存历史；其中“最新／继续／活动owner／重跑／automation运行”不能覆盖本节当前指令。该存档不含任何新执行或通过证明。
- **恢复后的独立Demo已人工查看，仍未上传：** 定时重启/备份恢复/VENCI/保存白字/WAN2DNS/SmartDNS固定53与UPnP的WAN2静态例外均在新tab_a5d5a111-42f1-4ca5-8b9e-f72e55905766所见；用户原Demo09未动，没有模拟保存或任何设备提交，CGI资源记录为空。准确事实与截图边界见本scope `DEMO-RESTORE-NOTES.md`，不冒固件或数据面验收。文档owner已正常交回释放，主只补README大写品牌。唯一活动作者仍原功能测试材料28路径ses_d31022724ffeSrz2o7ZJMplPJd，正常交回前不读其输出/不冻结上传。主另补Makefile原有5行退役DNSoutlet墓碑安装hunk，依赖/Provides继续保持Build-only回退后的main，不能把此必要nonBuild接线误算维修回流。6main新增与167相同路径全部原字节等main，dnsmasqfixture完整LF保留；其余10个Build修改路径均等冻结after、13删除仍不存在。

- **实际compact `msg_2cefc3687001lsd6ytiyDbT38g` 后：JS/backend已正常完成并释放，主已核接回的独立文件。** 定时重启C/.h、maintenance.c/.h、wan_mac.inc、multiwan.inc、keep.d与before逐字节一致；reboot-schedule.js再次核23925B/7ef1a7b8…原字节。config.c仅MAC三处增量；main/r3g.h保main的upnp25_command；multiwan_apply保restore_snapshot()现有ABI。app.js保主的schedule/VENCI/备份恢复，接回WAN密码/运行MAC/WiFi/DDNS非Build增量并补UPnPDemo两线路广告、静态范围与交叠校验，尚未浏览Demo或执行测试。主另已恢复package-inventory固定53说明（含原基础服务表/链接）及两个原DNSoutlet退役墓碑，无旧engine/capabilities激活；AGENTS恢复原60轮压缩/四线冻结保护边界。**当前活动作者仅文档10路径 `ses_d31022873ffe7FlSWj95bFqoLJ` 与原功能tests/fixture/log28路径 `ses_d31022724ffeSrz2o7ZJMplPJd`**；主不写/读其活动输出，正常交回后再完整核对，不新增断言/gate、不运行测试。原本地完整历史PROGRESS（main同步覆盖的前876行含历次开发/暂停/维修历史）仍准确保存在本scope `before-source/docs/PROGRESS.md` 和已核ZIP；此处当前前言优先，不能将其旧“继续维修/automation运行”当新授权。

- **compact执行前最后补齐inventory：** 只读ses_d310fb7b4ffeACg5my8DJDhJKf已正常交回释放，无须等待或重复审查：341→227的54changed中10Build/44非Build，120extra中12Build/108非Build，共**152条非Build差异**须逐目的处理；Build24其余为build.sh相同、yafutfixture两版均无。原报告分类与关键恢复规则见本scope`NON-BUILD-RESTORE-DECISIONS.md`。**backend唯一所有权已扩到r3g.h、wan_mac.inc、multiwan.inc、multiwan_apply.inc**，恢复配套原WAN1/WAN2MAC和PPPoEpassword_clear但不带旧DNS outlet ABI/hold/suspend回来；主不碰这些。CSS/module均已释放，模块已主读完整before316行且作者核bytesSHA。当前仅两个活动写owner：backend ses_d310c2977ffex0SqsAErxmwW4V、app.js ses_d31082048ffeuOjhwK3YGdzSMz。主index恢复WAN/WAN2节点/security/UPnP脚注位置已完成，尚未浏览Demo、未核最终diff/上传。原24Build撤销不能被恢复资料回流，dnsmasqfixture必须保main正确LF，6main新增UPnP文件保，167相同文件不动。暂停/退役VPN及DNSoutlet/oldUPnP材料保备份，不借恢复激活或增加旧tests自动gate。

- **主动compact前准确接手：正在纠正main整份同步误覆盖，不要上传/Build或继续删剩余分支。** 用户最高“只把目的是维修build而修改新增删除的文件回退，其余保持最新”仍绝对有效。before341/incoming227/local-only120/源ZIP/备份身份均原样，主已从固定diff按hunk恢复index的完整重启与schedule DOM、WAN/WAN2帮助/密码状态/MAC观察节点、DNS补充说明、安全规则行内布局、UPnP三个滑块/取消固定默认线路下拉并保main新双WAN策略/状态合同，以及VENCI大写和“备份恢复”标题；没有整页旧版覆盖。preview白名单已补reboot-schedule.js。app.js主只先补schedule生命周期及品牌/维护标题，**现在该文件交唯一作者ses_d31082048ffeuOjhwK3YGdzSMz，主不得写或读活动输出**；其将恢复其它非Build/nonVPN网络/WiFi/DDNS/宏hunks并补Demo UPnP新contract、有效范围/重叠校验及删除default-line四处DOM访问。**CSS owner ses_d310c6ca6ffe4oKGDJK9CWFUIt已正常交回释放**：app.css逐hunk保before视觉、末尾main Fixed53 scoped CSS原样；reboot-schedule.js316行/23925B/**7ef1a7b87a0f8925987bda5b750c295a61cef188f34a84bbe5ad37132e69f068**准确等before，主尚未单独核实体。
- **其余两活动owner正常交回前不轮询/读输出。** Backend `ses_d310c2977ffex0SqsAErxmwW4V`仍仅reboot_schedule.c/.h、maintenance.c/.h、main.c、config.c、Makefile/keep.d必需feature接线，恢复原非Build定时重启/备份并保DNS/UPnP，禁止VPN/Build维修；只读inventory `ses_d310fb7b4ffeACg5my8DJDhJKf`在查SYNC-PLAN/Build24清单，给全部非Build docs/tests/WANMAC/multiwan等应恢复路径，不写文件。此前WAN2DNS/SmartDNS及最新Web副本只读`ses_d310fb8c9ffeXMzckzVIKhVSry`已正常交回：main/before都保fixed53核心，before有未接通旧DNS_OUTLETS/fixed_outlets/upstream_outlets残留，绝不能借恢复激活该paused出口策略；两版WAN2DNS不同仅说明布局，要配HTML/JS共同恢复。搜索36HTML+11ZIP未找到VENCI品牌/备份恢复标题历史副本（不能否定用户）；用户明确要求，主已改当前显示标题而不改内部接口值。无须再派同类review。
- **下一具体动作**：正常收JS/backend/inventory→主核固定实体/人工diff→按用户目的恢复其余所有非Build本地文件/文档/原tests（不要只做列举4项，也不把pausedVPN当新采用发布）→用独立新browser tab只读/明确Demo交互查看，避免影响用户当前Demo09（用户正在操作），不执行本地项目/tests/语法/AST/apply/编译/新gate→只完整保留后的新白名单可见网页同步GitHub且最终只main。主GitHub8e仍branches/all gen1199，5merged分支已删，2openPR头保留、dialog已Cancel；maincdf1d4d不变。尚无新上传/commit/Run；Build195Failure及automationpaused/runCount218都不变。ALL FOUR：固定53DNS23/8a3bfc1运行未验，WAN2final02/delivery01/event01双向netifd切线未验，PPP13/IKE23/review全暂停，UPnP15/098716d+tuple01native/锁/数据面未验。当前主周期交换保守约55，先保存下一实际OpenCodecompact，不以此文字充数。

- **用户最高纠正：只撤目的为维修Build的增/改/删，其余保持最新；不能以main全量覆盖丢本地未发布功能。** 用户发现刚才同步后Demo丢定时重启、备份恢复、英文名称大写、保存白字等。主已承认同步方式错误：before341文件及全部Web均完整备份，现必须从before按目的/hunk恢复非Build最新代码，同时保main新DNS/WAN2/UPnP；不整份旧页覆盖、不携带Build维修回流。上传和剩余分支删除已暂停，主尚未重新上传或Build。用户还明确要求修WAN2DNS/SmartDNS/UPnP Demo缺口后再同步GitHub；这只恢复该功能/UI工作，不授权继续Build195依赖维修/重跑，automation保持paused。
- **分支清理实际中途状态：已删5个merged分支，另2个open PR头未删，main未动。** `/branches/all`gen1199已逐条显示Deleted/Restore：rollback-build-only-20270101、repair-fw4-yafut-20270101、dnsmasq-final-lf-20270101、delivery-upnp-single-20270101、delivery-dns-fixed53-20270101。fix/packageinfo-description-utf8(#2)仅打开删除确认，用户纠正后已实际Cancel；fix/r3g-packageinfo-utf8(#1)未操作。不要声称仅剩main，不要恢复已删branch或重复不确定写。main仍cdf1d4d。
- **当前所有权：** main只写app.js/index.html/reboot-schedule.js/preview及恢复清单/交接；CSS agent `ses_d310c6ca6ffe4oKGDJK9CWFUIt`仅app.css；backend agent `ses_d310c2977ffex0SqsAErxmwW4V`仅reboot_schedule.c/.h、maintenance.c/.h、main.c、config.c、Makefile中必需feature接线、keep.d持久化条目。WAN2DNS/SmartDNS只读agent `ses_d310fb8c9ffeXMzckzVIKhVSry`尚正常活动；UPnP只读`ses_d310fb7b4ffeACg5my8DJDhJKf`已正常交回两次，保留报告，不需再审。正常交回前不读/轮询活动写owner输出；主不覆盖其文件。
- **可恢复的准确实体：** `build/validation/20270101-main-local-sync-branch-cleanup-01/before-source/`已从before-source.zip核341文件bytes/SHA后完整展开，只读原本地；`incoming/`准确main227文件；`local-only/`120转存；`inspection/`固定main→before Web/C/preview文本diff（不是项目检查）。下一按最新目的建立恢复清单，不仅恢复用户列举4项；不得把paused VPN旧材料当新研发/采用，也不得扩DNS固定出口/路由政策。全部本地项目执行/tests/语法/AST/apply/编译/新tests gate仍禁止；可用既有浏览器Demo作明确模拟UI查看，用户最新已授权修Demo。

- **本地源码已同步当前GitHub main `cdf1d4dbfe44e1b5009e5582d7ff849cf590dd86`。** 用户明确允许本次网页Code→Download ZIP。原生下载源ZIP2463986B，SHA-256 `e07cbaf370d0cb395a104034534845e3138fbca0d5f9ca83105adcb11dcfe3c5`，其Git archive comment准确等完整main提交。227文件拷贝后文件集合/字节/SHA全等；随后仅本文件增加本地当前状态。原main227文件不变副本保留于`build/validation/20270101-main-local-sync-branch-cleanup-01/incoming/`，完整数据账`SYNC-PLAN.json`、`SYNC-RESULT.json`；不是运行、测试或编译证明。
- **本地改动已完整保留。** 同步前15源码根341文件备份`build/validation/20270101-main-local-sync-branch-cleanup-01/before-source.zip`（3629993B／a555b8d20dcab4bccc2508f161457e800fa053b801d5bdb62d816bcef703043d）；120个仅本地文件转存该scope `local-only/`，未直接删除。原有build、dist、MI-R3G-main目录不动；原最新PROGRESS在备份ZIP中，部分本地未发布文档现见local-only/docs。活动源码6新增/54不同/167相同，完全来自main，没有采用额外VPN研发或新维修。
- **用户当前任务：同步完成后，GitHub只保留main、删除全部其它分支。** 已完成本地同步；远端仍只可见网页，当前branches页gen1198默认main，尚未删除分支。下一切All完整列出并逐条准确删除非main、核最终仅main且HEAD不变。不要再下载、重复同步、发布或启动Build。动态账`build/validation/20270101-main-local-sync-branch-cleanup-01/STATE.md`。
- **Build195已失败，全部维修/重跑/自动跟进停止。** run53070784965／LEDEjob164337599751，main同cdf1d4d；原summarygen1186为Failure总2m12s、Static成功8s、LEDE失败1m56s、Publish跳过0s。原jobgen1182 log3197–3199及3224–3226为r3g-ui/ppp递归依赖，3233 `ip-full must provide ip for strongswan`、3234 `miniupnpd-nftables metadata Provides must be miniupnpd`、3236 exit1。100977B诊断artifact18374126411不是固件、未下载。automation `aut_2cb04a64e001PnOwPgH6zqomWj`已实际paused/runCount218；不要恢复或另建模型代理。用户自行安排GPT-6.3；准确交接`build/validation/20270101-build-only-rollback-integration-01/BUILD-195-STOP-HANDOFF.md`。
- 四线冻结，无活动owner或代码任务：DNS23/8a3bfc1固定53/Piku/DHCP-only保留、固定53运行未验；WAN2final02/delivery01/event01零独立hunk、netifd双向切线未验；PPP13/IKE23/review研发/审阅/采用全部暂停；UPnP15/098716d+tuple01保留、native链接/单进程锁协议/双WAN数据面未验。只进行固定文件备份/复制/字节比较，无本地项目执行/测试/语法/AST/apply/编译或新增gate，无完整固件/verifiedRelease/硬件通过；未操作Demo。

更新：2026-12-31。本文件用于会话压缩及后续接手；**不是发布验收证明**。

## 2026-12-31：跨会话续接与界面整合（源码回归冻结，归档待核验）

原会话 `ses_d5df29c0cffdtqnFfak4Mi8kV3`（“小米r3g 轻量系统与 FreshTomato 界面”）已触及提供商 100 轮上限，手动压缩也返回同一错误。用户授权新会话 `ses_d376bd4aaffd9Wjq59lcz6Zkff` 接手并行推进；以下按发生顺序保留整合历史，最新冻结状态见本节末及 `docs/VALIDATION.md` 首节，不能沿用下方旧包或旧测试总数。**用户最新指示：今天忽略双 WAN 策略扩展，不再研究或添加这些模式；保留已有双 WAN 基础功能。** 双 WAN UPnP、VPN 截图缺项仍不得宣称完成。

- 已读回原会话最近用户要求与代理交付。待整合包含：维护与账号页、WAN2 DNS 获取方式、VPN 草稿滑块依赖右下保存、DNS 黑白各 15 个订阅、限制页原行编辑和每地址族 20 条、全站记录表序号及中文名称、合理百分比列宽。新名称不得覆盖 DHCP ASCII 主机名、DNS 原生域名或账号登录标识。
- 首次续接 Node 基线：759 项，721 通过、37 失败、1 跳过；日志 `build/continuation-node-baseline-20261231-042046.log`。这是整合前静态/主机/内存夹具结果，包含旧合同和未接线缺陷，不是验收结论。未运行生产 CGI 或设备操作。
- 原后端代理 `ses_d377a1b46ffe7mx3fJBUUp5Msk` 已通过跨会话通知明确完成并释放 `config.c`、`wol.c`、`test_table_names_backend.mjs`。其报告：新测试 10/10，真实 json-c 与固定 UCI 内存 import/update/export；两 C 单元严格 MIPS 对象编译通过，未链接或执行。字段为 `dhcp.leases[].display_name`（不替换 ASCII `name`）、`routes[].name`、两族黑名单 `[].name`；0–64 UTF-8 字节，禁控制字符；省略按稳定身份保留，黑名单副本一致性和隐式重建保留。WOL 仅允许 `r3g_name` 元数据，返回 `name` 仍是主机名。DHCP `servers[].name` 原 ASCII 池标识未改。此前等待 API 曾超时，最终完成以这次明确交接为依据。
- 当前所有权：`ses_d3764c3fdffeazSlMvc5RR4ZpP` 独占 `app.js`、`admin-pages.js`、`index.html` 及两个新界面测试；`ses_d3764c547ffeDf8UQ4Hu0BoO5Q` 独占 `app.css` 与百分比布局新测试；`ses_d37633ee9ffeFVslVnBahIN35V` 独占 `vpn_accounts.c/.h`、账号原测试及名称新测试。禁止嵌套代理和越界覆盖。
- 测试所有权：`ses_d3764c3fcffe0yXJWyLHGMus6T` 负责 DNS 上游、过滤 Python、toggle、CGI Python、multiwan profiles、config contract；`ses_d375e45b6ffedWjFQSis72Ja82` 负责 frontend behavior、feature、static、demo、frontend、security control；`ses_d375e45b5ffeWxDZEuVlGMmHB0` 负责 connection limits IPv6/outlet、MAC schedule、status WAN2、VPN profiles。各自只编辑指定测试，真实缺陷回交生产文件 owner，不能放宽断言掩盖问题。
- 后续 DNS owner `ses_d37588444ffedtm18Ph1mUIaAz` 现独占整个 `config.c` 和新 `test_dns_names_backend.mjs`：实现 DNS 覆盖/转发规则的独立 `name`，保留原生域名与运行指令；同时补 `config_set`、`dns_refresh`、`ntp_sync` 的维护锁内复查。主会话不得同时编辑 `config.c`。账号 owner 已交还四个文件，报告两套账号测试 21/21，含名称与取得锁期间维护排队的回归，仍须主会话复核。
- 主会话已为 `auth_setup`、`auth_change_password` 加独立维护锁内复查；`main.c` 仅在 `apply_watchdog()==0` 时调用维护 watchdog，避免非租约持有者继续维护。新增 `tests/test_maintenance_integration.mjs`，包含源码接线合同与抽取 reboot queue 的真实 json-c/纯内存并发边界；全套须待上述 config guard 到位后跑。原维护独立套件本机实际 6 通过、1 项真实宿主 libuci 导入跳过；Windows 核心 435 断言通过。这些都不是生产 CGI、Linux 服务、升级/恢复或硬件证据。
- 主会话继续负责维护接线、最终整合复测、文档与交付；暂不生成新交付包。只使用已有批准工具；不碰 `MI-R3G-main/`，不下载工具、不发布、不刷写。
- 压缩后主会话独立复跑账号两套及表格名称套件，合计 31/31。派生夹具 owner 已释放五套测试，报告两个真实缺口：连接限制新建单地址+分组仍被放行；Demo VPN 离线 WAN2 保存停用配置被拒绝。主会话已修 `connection_limits.inc` 并调整 `test_security_inline_backend.mjs` 为 group-only 新规则正例、增加三族组合旧例兼容/新建拒绝；15 项连接/MAC/WAN2 专项实际通过。VPN 缺口已交给 UI owner 修复，不放宽测试。
- 主会话补静态预览白名单的 `admin-pages.js` 路由，新增 `test_preview_assets.mjs` 2/2；预览进程 PID 2408、端口 8092，仅绑定回环，无 CGI。浏览器 tab `tab_58de4118-1bbc-42c3-a474-7771825b8b94` 当前为该 Demo，已验证模块加载、维护操作禁用、1445px 页面不溢出；不是最终全页复核。
- 新增 `docs/MAINTENANCE-ACCOUNTS.zh-CN.md`；`VALIDATION.md` 首节已明确整合中证据。派生夹具 owner `ses_d375e45b5ffeWxDZEuVlGMmHB0` 现仅独占 README 和 WAN2-DNS 两文档，更新旧功能描述，不扩展策略。主会话另修 `upnp.inc`、`schedule_tick.inc` 锁内维护 guard，防止排队后定时任务重启服务/重载防火墙；未启用任何双 WAN UPnP 功能。新增时段 tick 内存并发回归。
- DNS owner 已完成释放 `config.c` 与新 DNS 测试：覆盖名保存在 `domain.r3g_name`，转发规则名在 SmartDNS `r3g_rule_names` 的 canonical-domain JSON map，不进入运行指令；继承名固定缓冲区复制，无删节悬垂引用。三个 config guard 已完成。主会话独立跑 config/DNS名称/维护整合/%布局共 38/38，时段/UPnP定时 5/5。
- 主会话完整 MIPS 链接实际通过：11 个 C 单元、真实 libuci/json-c、932516 字节，SHA-256 `a0cb6f992477661aad41859b615ce3a2b73ed6642dbcadf636a9ab106dbfb2ab`；`build/mips-link-check/20261230T210523321-287cdf92/result.json`（UTC），未执行。Python discovery 实际共 322 项、215 通过、107 跳过；`build/continuation-python-20261231-050307.log`。此前一条 PowerShell 原生 stderr 重定向因 ErrorActionPreference 中止，以上完整结果来自随后独立 Start-Process 捕获，不把中止当测试失败/通过。
- 中间完整 Node 新结果 794 项、734 通过、59 失败、1 跳过；`build/continuation-node-integration-20261231-050735.log`。这次已加入新表格装饰，仍有大量旧列位置、旧名称响应形状、固定宽度和提取 helper 依赖未同步，**不是最终冻结**。现 `ses_d3764c3fcffe0yXJWyLHGMus6T` 只独占 device_traffic、ntp_wol、security_outlets、toggle_contract 四测试；六套前端测试仍归 `ses_d375e45b6ffedWjFQSis72Ja82`；UI owner 修 admin 页测试及 Demo VPN。主会话拟接 security_inline 和 vpn_toggle_ui，已向 UI owner 发所有权协调，未动这两测试。
- README 与 WAN2-DNS 文档 owner 已完成释放两文件，报告 37 条本地链接有效。CSS owner 已完成释放 app.css 与百分比测试，报告 CSS/tabs/字体 41/41；新委托 `ses_d3764c547ffeDf8UQ4Hu0BoO5Q` 仅可写 `build/validation/20261231-browser-*`，用现有系统浏览器实际核对四视口，不再改 CSS。主会话 in-app 的 iframe 窄屏尝试被现有 `frame-ancestors 'none'` 挡住，已移除临时 iframe，未削弱安全策略；不能计作窄屏通过。
- 四套表格派生测试 owner 已再次完成释放：device_traffic、ntp_wol、security_outlets、toggle_contract 共 92/92 报告通过，未改生产。`ses_d375e45b5ffeWxDZEuVlGMmHB0` 新窗口仅独占 `docs/DESIGN.md`，更新旧 API/列表/维护说明；主会话一次 DESIGN patch 因整行上下文不匹配未应用，未覆盖其文档。前端六套、UI 文件仍在各自 owner 修改中。
- 下一步：接收上述 owners 的完成/释放，明确 `test_security_inline.mjs`、`test_vpn_toggle_ui.mjs` 是否交主会话（已经协调，未编辑），修旧序号列与“新建…”选项合同。中间 log 可能含 NUL 使 read 工具当二进制，必要时 Node/Python/PowerShell 精确提取失败附近文字而不大段输出。然后重跑完整 Node、核心与输入哈希，更新 VALIDATION 的“整合中”，再确定增量基线（已有 20261230 源码 ZIP + 两个 1231 CI/Release 增量），只打修改文件并保留相对路径。
- 再次压缩后：主会话已明确接管 `test_security_inline.mjs`、`test_vpn_toggle_ui.mjs`，更新为 9/8 列及显式“新建…”选项；旧 `allow_wan:false` 用直接种入历史存储状态验证，不能用新 POST 伪造（现存规范化会改为 true）。两套实际 38/38。
- 四套 92 项独立复跑曾有 8 项因新 `saveConfiguration` 调用 `isSecurityPage` 的抽取依赖缺失而失败；主会话仅为已释放 `test_toggle_contract.mjs` 补抽真实常量，58/58 通过，没有删生产 guard。该套加前两套和新 runner 回归合计 98/98；日志 `build/continuation-main-ui-20261231-054103.log`。
- 发现 UI owner 的新增测试在 `package/r3g-ui/tests/`，原公共 Node runner 只发现根 `tests/`，CI 会漏跑；主会话已补两个明确目录的发现入口及 `test_runner_discovery.mjs`，以纯内存文件/进程边界核对唯一发现、排序和失败退出，不启动递归 runner 或生产程序。UI owner 继续独占两套 package UI 测试和 admin 原测试。
- 已逐包核对候选增量基线：源码 `20261230`（178 文件，SHA-256 `34ed0590de3d148b065da88b51de21d51f706c2877aac8066033edd51bb7ff31`）、ci-fix（7 文件，`1eb86266a40c44fc36d156b150452c79376927daa0ae865c437aa8bd19730fd1`）、build-releases（4 文件，`591bc6757cef7d8849155f61efe250ec8720ad9a307741a06c54eaa4174a87e7`），按该顺序叠加。当前无删除项；冻结前只读差异清点，不提前生成交付包。
- UI owner 已冻结释放生产 `app.js`、`admin-pages.js`、`index.html` 和 `tests/test_admin_pages.mjs`、`package/r3g-ui/tests/test_table_names_ui.mjs`、`test_admin_integration.mjs`。包括安全页专用保存接线、全局维护保护、分组弹窗保存/回读、离线 WAN2 停用配置保存；最后移除安全编辑行重复可见标题、保留无障碍中文标签。主会话独立七套 99/99，日志 `build/continuation-ui-frozen-20261231-055226.log`；两份生产 JS 语法通过。已通知 browser owner 按最终 HTML 重拍安全编辑页。
- 文档 owner 已释放 `docs/DESIGN.md`，报告 12 条本地链接有效。主会话另新增 `docs/CHANGE-REPORT-20261231.zh-CN.md`，明确三包叠加基线、本轮范围及未完成 UPnP/VPN 边界；整仓 Markdown 本地文件链接检查 111 条通过（README 新加链接后须再复查）。
- 最终 Python 再跑共 322 项、215 通过、107 跳过、0 失败；`build/continuation-python-final-20261231-054639.log`。核心再次 435 断言通过；MIPS 报告全部 67 项当前输入 SHA-256 核对一致，仍只是原链接结果未执行。当前活动 owners 只剩六套前端测试及四视口浏览器证据；主会话持有其余所有文件。最终公共 Node 全量仍未跑。
- 主会话补本地离线增量工具 `build/validation/20261231-delivery/package_delta.py`（不随源码交付），默认只输出差异计划，只有显式 `--output <新ZIP文件名>` 才创建 dist ZIP/manifest/SHA-256；严格核对上述三基线摘要、路径、CRC、大小、模式和冻结源哈希，拒绝覆盖/删除计划。最终打包前须重生成只读计划并确认未变化。新增报告、runner 等使当前源码白名单为 209 文件，非最终增量数。
- 静态预检 `build/validation/20261231-delivery/preflight.json`：先排除仍由 owner 编辑的六个测试，198 份文本 UTF-8/无 NUL/无冲突、5 张旧 PNG 结构/CRC、24 个 Python AST 通过；不是完整人工审阅，也不是最终源码冻结证据。README 已加入本轮修改报告链接。
- 主会话 in-app 最终 HTML 实际检查：1445×886 Demo，连接限制新增行9格/只一组表头、序号1、名称/源地址输入、分组和时间均含“新建…”，textarea `resize:none`，页面无横溢；截图由工具保存到 `C:\Users\Administrator\.cache\opencode\browser-exports\75caa04c4f930e495b8facd6b4cd497050ea1b08397c5a7d86d4a50626a7f59c\6dc610fe-886d-4f36-9be9-d1ba1cfabedd\0\screenshot.png`。本次 navigation timeOrigin `1798668013022.9`，资源为app.css/admin-pages.js/app.js，CGI请求0。console只有此前 iframe 被现有CSP挡住的旧错误（时间`1798665345699.72`，早于本次导航），不能说已绕过或削弱安全。四视口最终独立浏览器证据仍等 owner，未访问设备。
- 压缩后下一步：先接收 `ses_d375e45b6ffedWjFQSis72Ja82` 六套测试和 `ses_d3764c547ffeDf8UQ4Hu0BoO5Q` 四视口结果（不能轮询或重复其工作）。一旦测试释放，运行含 package tests 的 `node tests/run.mjs` 最终全量，发现真实bug再修再测；冻结所有输入、更新本节/VALIDATION/README交付段、最后创建并独立复核增量 ZIP。当前还没有本轮 ZIP，不要把未完成UPnP/VPN扩展说成已完成。
- 再次压缩已实际请求成功后，六套测试 owner 报告一个 Demo 真缺陷：`mac.groups` 保存只保留了连接限制的引用，漏了 `mac.access`（含停用规则）。主会话已在 `app.js` 补缺失/空 MAC 分组的 409 拒绝，后端 `mac_access_mac_refs()` 本来已有保护，保留失败回归不放宽；已通知测试 owner 最后复跑并冻结释放、browser owner 记录最终脚本摘要。HTML/CSS/admin-pages 未变，不需要把此前截图误作过期布局。
- 主会话冻结 C 再次运行真实库完整 MIPS 链接，11 个单元仍为 932516 字节、SHA-256 `a0cb6f992477661aad41859b615ce3a2b73ed6642dbcadf636a9ab106dbfb2ab`，新报告 `build/mips-link-check/20261230T220807820-560dc0e7/result.json`，未执行；`build/continuation-mips-final-20261231-060807.log`。Windows core 再次 435 断言；`build/continuation-core-final-20261231-060807.log`。两 verifier 合成自测再次通过。首次直接执行 ps1 被 Windows ExecutionPolicy 阻止、未启动编译，随后以进程级 `-ExecutionPolicy Bypass` 显式运行，不修改系统策略。
- 新独立交付审查 owner `ses_d3701d4aaffepdrpS0pLo4xjic` 只读复核工具与基线，只能写 `build/validation/20261231-delivery-audit-*`。其发现本地工具的摘要/解析二次打开窗口、`orig_filename` 漏检和字节码禁用过晚；主会话已改为同一 bytes 做摘要和 ZIP 解析、检查原始名称、导入前禁字节码，待其独立复查。该工具不随源码交付；旧 candidate 计划废弃，最后必须 UTF-8 重新生成。瞬时差异新增31/修改51/删除0，不是最终打包声明。
- 新增本地 `build/validation/20261231-delivery/check_syntax.py`，当前仍排除六个 owner 活动测试；198 文本、63 JS/MJS、24 Python AST、21 sh、2 JSON、2 YAML、112 本地链接、5 PNG CRC通过，另2份PowerShell AST通过。环境现有 Git 为无 Bash 的精简版，未下载或用 sh 冒充 Bash；4 个 Bash 文件及10段 workflow run 未作本轮 GNU Bash 解析，明确记为 skip（工作流YAML结构已解析）。早期默认依赖 PYTHONPATH 的 stdin 运行找不到 yaml、默认Bash路径不存在均是本地验证脚本环境问题；现脚本显式加载已有 PyYAML 6.0.2并报告跳过，非生产缺陷。
- 六套前端 owner 已冻结释放全部文件，最终专项 356/356。主会话统一 runner 首轮824项823有效执行中2项旧visible label断言失败（821pass/2fail/1skip）；`test_security_outlets.mjs` 改验真实 `aria-label="出口"`、help关联、三出口和列对齐并禁止重复可见标题。先4项专项再公共入口，最终 **824项、823pass、0fail、1skip**，`build/continuation-node-final-20261231-062222.log`。唯一skip为Windows无宿主原生libuci的维护import测试。所有测试/生产文件现归主会话，不再有活动源码owner。
- 最终静态解析已不排除任何测试：204文本、69JS/MJS、24Python AST、21sh、2JSON、2YAML、112本地链接和5PNG CRC通过；`build/validation/20261231-delivery/syntax-final.json`。另2份PowerShell AST通过，4Bash+10run仍显式skip。`final-inputs.json` 复核67项MIPS输入/二进制摘要相符，LEDE/feeds锁、r3g.config和mwan3配方与基线逐字节不变。`test-inputs-before-final.json` 保存122项代码/测试摘要；经命令时间顺序复核，它实际在最终统一runner结束后采集，文件名沿用before-final，不是运行前快照，不能据此宣称运行前后双快照一致。之后反复核对均未变化，交付前须再核对。
- 交付工具三问题经独立owner再次20项定向验证关闭，无新阻断；其已释放本阶段只读审查。剩余：接收browser最后脚本hash报告、把四视口实际边界写入VALIDATION、冻结文档，生成新UTF-8计划再显式创建 `dist/r3g-lite-v1-ui-maintenance-delta-20261231.zip`（尚未创建），交给同一独立审查owner逐字节/CRC/基线叠加复核。打包后的证据只能写build或dist sidecar，不能再修改已归档源码；如需改源必须换新包名重做，不能覆盖。
- 压缩前最终状态：统一runner后122项代码/测试输入摘要再次核对全无变化。主会话已更新VALIDATION首节为824项最终结果和分层边界、修改报告写明拟交付ZIP及82文件（新增31/修改51/删除0）；最新只读计划 `candidate-post-tests-utf8.json`，仍不是文档冻结计划。README交付段仍须更新；browser owner `ses_d3764c547ffeDf8UQ4Hu0BoO5Q` 正在按3行Demo校验修订后的app.js重载、核对最终hash（最终布局HTML/CSS没变，已有四视口截图）。不能主动轮询或重复其工作。新compaction使用已确认V2 API `POST /api/session/{sessionID}/compact`，暂无内建compact工具。
- 实际压缩请求返回 compaction 消息后已读回本文件续接。README 交付段已更新82文件、应用基线及sidecar约定；最终 `.verification.json` 必须由ZIP创建后的独立审查给出，不能提前创建成功记录。源码/测试未再修改；仍只等既有browser owner的最终脚本补充证据再冻结文档。以后归档后的结果只写 `build/` 或dist sidecar，确保压缩包与工作区源码保持一致。
- 归档前文档收尾：README/修改报告说明82文件、三包基线及 `.manifest.json`/`.sha256`/`.verification.json`；本轮新旧链接合计114条，本地静态检查通过。VALIDATION 分开记录四视口20个最终布局快照与最后3行Demo保护之后的脚本重载，禁止沿用旧app.js摘要；最后重载证据由browser owner另交，不要求为了这3行重拍未变的HTML/CSS。
- 独立交付owner `ses_d3701d4aaffepdrpS0pLo4xjic` 已再次受托核对当前文档与日志/摘要的对应关系，只能写 `build/validation/20261231-delivery-audit-evidence-*`；不生成ZIP，不改源码/文档，不重复全量测试。browser owner仍只写 `build/validation/20261231-browser-*`。两者均不得嵌套代理。
- **归档前冻结约定（本条之后的实际生成状态以sidecar为准）**：全部生产/测试文件保持已回归版本；文档停止编辑后重跑最终静态，保存新UTF-8 `build/validation/20261231-delivery/final-plan-utf8.json` 及 `frozen-source.json`（209项），不可沿用任何candidate。核对122项运行后冻结摘要、67项MIPS输入和三项锁定配置后，显式创建 `dist/r3g-lite-v1-ui-maintenance-delta-20261231.zip`。最后只读审查须独立确认82项ZIP、CRC/模式/路径/逐文件摘要、manifest旧摘要、三包基线叠加后的209项与冻结源码完全一致，并把实际结果写同名 `.verification.json`；最终browser重载hash也须与归档脚本匹配。没有通过记录就不交付。归档后不再改本文件或任何已打包源码；如果有必须修的源码/文档错误，换新包名重做，不能让旧包与工作区漂移。
- 已核实当前 OpenCode 提供 `POST /api/session/{sessionID}/compact`（通过现有 CLI `api` 调用），新会话应在约 60–70 轮前保存本文件并实际请求压缩，留出提供商上限余量；不能把文字 `/compact` 或写检查点当作压缩完成。

## 2026-12-31：Build 成功后自动发布 Releases

以 20261230 开发源码加 `r3g-lite-v1-ci-fix-20261231.zip` 为增量基线。本次仅修改 `.github/workflows/build.yml`、`tests/test_build.py`、`README.md` 和本文件；`dist/r3g-lite-v1-build-releases-20261231.zip` 保留这四个仓库相对路径。未更改固件内容或固定版本，也未操作陌生的 `MI-R3G-main/` 副本。

- 保留手动 Build、push/PR 静态检查及原 Artifacts。构建、校验和固件上传都成功后，独立 `release` job 通过 artifact ID 下载已验证文件；只有此 job 获得 `contents: write`，不 checkout 或执行项目脚本。失败诊断不发布到 Releases。
- 发布前验证 R3G v1 profile、严格布尔成功标志、平面普通文件精确集合、报告 SHA-256 和完整 `SHA256SUMS`。拒绝多余文件、路径穿越、目录、符号链接、重复 JSON 键及摘要不符。该步骤核对受信任构建任务的 staging，不替代原固件校验，也不是对自签报告的独立认证。
- `gh release create` 使用 `r3g-v1-dev-运行编号-发布尝试次数`、项目 `GITHUB_SHA`、`--prerelease --latest=false`。创建前只读确认同名 tag 不存在；查询错误立即失败，不覆盖、删除、移动标签或重试写入。说明含 R3G v1/v2 边界、NAND/校准备份、initramfs 用途及未经实机验收提醒。部分重跑可使用之前 attempt 的 artifact ID，说明和 summary 记录发布 attempt、artifact ID 和项目 SHA。artifact 保留 30 天。
- 本地验证：已有 PyYAML 6.0.2 解析 YAML，全部五段 Bash 语法、工作流内 Python 和权限/条件合同通过。Python 全量 309 项中 188 通过、121 跳过；其中发布预检以真实 `stage()` 生成的合成文件验证正反例，Windows 夹具仅将校验清单换行为 Linux LF。七个 `gh` shell 替身场景另用现有 GNU Bash 运行通过，不发起网络请求。两项构建校验器自测通过。此修订未改变 UI/C 代码，未重新运行固件或硬件测试。
- 下一步：上传修改到仓库（建议先合入默认分支），手动运行 Build，在真实 Actions 核对 artifact ID、发布标签/源码、资产摘要和下载结果。组织/标签规则及非默认分支工作流提交的权限可能阻止发布；不自动升级令牌。发布非原子操作，失败可能留下草稿或部分资产；检查现有 summary 后人工处理。同名 tag 查询与创建仍有外部并发窗口。不以预发布代表安全可刷。

## 2026-12-31：Tests / Build 修复增量（R3G v1）

以 20261230 开发源码 ZIP 为基线，`dist/r3g-lite-v1-ci-fix-20261231.zip` 仅收录变更文件，按仓库相对路径覆盖。选包、LEDE 和 feeds 锁定、双 WAN 及双 IPv6 功能保持原样。下方验证记录属于旧版。

- Tests `142770541591`（检出 `d192479e8fbbdfdc7170cd8bf627aace7af22301`）：GCC 将 VLAN 3 冲突提示的截断警告视为错误。临时缓冲区改用 API 错误字段的容量，补 100、101 字节节名回归，保留 `-Werror`。
- Build `52788383549-1`：固定 LEDE 的 `include/package.mk` 在 `Provides` 前添加 `@包名-any`。校验 `ip-full` 和 `miniupnpd-nftables` 时允许各自的自动前缀，继续检查精确提供项。`r3g-ui` 对 `ppp`、`pptpd` 改用普通依赖，两包仍显式选中，避免 PPP 插件带来的递归。两轮 `defconfig` 均检查递归诊断，即使 make 返回 0 也会中止。未选 LuCI 包的 `luci.mk` 扫描错误与这次退出原因分开处理。
- 本地复核：附件种子和版本锁与基线逐字节一致，`build.config` 通过配置策略检查，214 个选包符号与报告一致。原校验器在按固定配方生成的测试数据上复现两条错误，修订后通过。原日志的两处循环均能触发新检查。附件缺少 `.packageinfo` 和项目提交号，未独立复核原扫描的 540 条依赖或确认 Build 对应的完整源码。
- Windows：Node 586 通过；Python 305 项中 186 通过、119 跳过；核心 435 项断言、两项校验器自测通过。真实库 MIPS 链接 864392 字节，SHA-256 `e4411c3a374af75898ca3e6874fd44ec85588581b0773035e3f16301724579f8`，未执行。下一步须在新提交运行 Tests 和手动 Build，复验 Ubuntu GCC、固定沙箱、真实 Kconfig、依赖及固件。未上传、发布或刷写。

## 2026-12-30：VenCI 双 WAN 开发源码交付检查点

本节和 [验证记录](VALIDATION.md) 首节优先。下方的“进行中”、旧包、旧测试及操作记录均为历史。源码包路径为 `dist/r3g-lite-v1-development-source-20261230.zip`，同目录有逐文件清单和 SHA-256；保留已有包。未上传、刷写或发布。

- R3G v1：原有 LEDE/feeds 锁定不变。上网设置共用保存；仅改口弹出端口确认。分线保存故障切换偏好，默认出口互斥。联合保存先写 `multiwan`，匹配后再写 `network`，两次回读期间锁定编辑和导航。第二步未核实时保留输入，不能把两步当成一次原子提交。
- WAN2 DHCP、PPPoE、静态 IPv4 的手填 DNS 默认两行、最多四行。两种地址族的手填值只保存在对应接口的 `r3g_dns`。双 IPv6 只为主 LAN 指定一路；切换 IPv4 不切换 IPv6。连接限制分 IPv4、IPv6、MAC，共八条，直接选择最多一项；旧多项规则仅兼容未改选择器。见[全菜单与取舍](MULTIWAN-AUDIT.zh-CN.md)及[默认功能与 121 个选包](PACKAGES.zh-CN.md)。行为管理只讨论。
- 收尾修复 DHCP 稳定 ID、黑名单分区和省略字段、主池保护、DNS 接管撤销失败后的重载记录、周计划下个维护周期恢复、默认 WAN6 的 AAAA 更新校验、首启中断及 `swconfig` 依赖。SmartDNS 用户规则纳入升级保留；下载缓存未纳入。
- Windows：Node 586/586，Python 184 通过、118 跳过，核心 435 项断言，两项构建校验器自测通过。九个 C 编译单元与真实库静态链接为 864392 字节，未执行。六套 WASM 渲染 193 项通过、两项原生 nft 跳过。最终复核包含三轮全量程序逐行检查及重点代码复读，未将其计为三遍全文人工审阅。
- 下一阶段须用固定 Linux wrapper 运行最新 CGI、恢复与 watchdog，实测 fw4/nft、procd、netifd、DNS、限额和双线流量，再做固定 LEDE 构建、包依赖与镜像核验及 R3G v1 实机验收。此 Windows 环境没有可用 WSL 发行版或合适 Linux 来宾。改口、回退或复位结果未知时保持 WAN2 外线断开。

### 2026-12-30：R3G v1 时间分组保存前检查

- 需要防火墙重载的编辑先保留 NAT、DHCP 黑名单、MAC 访问、连接限制和 UPnP 的已保存引用，再把待保存的 JSON 暂存为 `/tmp/r3g-ui/time-groups.candidate`（0600）。`R3G_TIME_GROUP_CANDIDATE=1` 下，`fw4 check` 的共享模板只加载一次候选文件。暂存、检查或删除失败时终止保存；普通渲染继续使用持久文件，缺失或损坏时按原逻辑处理。
- Windows：固定 firewall4 依次应用 900、901；时间组 WASM 13 项通过，含同一完整规则集中 NAT、DHCP、MAC 和连接限制四类规则同步更换窗口、缺失及非法候选失败。另通过 NAT 52、DHCP 13、MAC 41、连接限制 27（2 项原生 nft 跳过）、时间标记 8 项；Node 全量 538 项通过。替身 shell 确认现有 `pipefail` 会传递渲染失败，即使 nft 接受输入。完整 CGI 使用已有真实 libuci/json-c 静态库链接为 MIPS32r2 ELF，未执行。未运行生产 CGI、原生 fw4/nft、完整 LEDE 固件构建或 R3G v1 实机；未发布。

## 2026-12-30：VenCI 双线接入和交叉审查（进行中）

- 用户已选原生 nftables 的 `dl12345/mwan3` 3.6.12-1。保留 LEDE/feeds 固定版本；本地包 `package/r3g-mwan3` 单独锁定第三方源码，移除 rpcd。默认停用、无预选口，LAN1/2 共享 VLAN 1；启用时用户任选一个口作为 WAN2（VLAN 3），其余口和 Wi-Fi 留在管理桥。不允许直接换口。只做 IPv4 故障切换或加权均衡。用户要求覆盖所有相适用的功能，完成后复查至少三轮，列中文选包、默认状态、互斥和取舍。行为管理只讨论，不部署。
- `config.c` 引入 `wan2_switch.inc`、`multiwan.inc`、`multiwan_apply.inc`；`multiwan` 独立应用，持久恢复标记 v4 同时保护 network、firewall、dhcp、mwan3，向后读取 v1–3。配置锁下检查引用、服务状态和交换机回读。WAN2 接入静态路由、状态/流量、端口映射、NAT 策略、IPv4 DDNS、FRP/PPTP/L2TP/WireGuard 服务端入口、PPPoE 独立重拨和访问限制。默认主线入站；两种 IPsec 保留在原 WAN。VPN 有六页、十二个角色，默认关闭，凭据不回显。连接限制已改 TCP/UDP 分开；时间组、弹窗、圆形加减按钮已接入。
- [全菜单审查](MULTIWAN-AUDIT.zh-CN.md) 是开发中静态快照；[软件包及默认状态](PACKAGES.zh-CN.md) 来自配置；[行为管理讨论](BEHAVIOR-OPTIONS.zh-CN.md) 只调研。第一轮发现并处理：LAN1 改口后的逻辑 LAN、旧 VLAN 编码、DDNS 更新器安装、两个方向的默认路由与静态网段冲突、原 WAN 断线时的端口映射管理。继续核实：DNS 加速的 0x10000000 标记和 mwan3 规则对接、DDNS 安装与脚本、并发端口冲突、加速状态、交换机回读和失败恢复测试、全量回归和文档。
- 固定 fw4 的 900→901 联合渲染已通过 136 个夹具。多 WAN 开发中 MIPS 静态链接 798392 字节，未执行。Windows 开发工具在 `%LOCALAPPDATA%\Temp\opencode\r3g-tools`。Linux 隔离 CGI、原生 nft/procd、完整 LEDE 构建和 R3G v1 实机均未完成；不要把旧 `dist`、旧 CI 或 Demo 当作新镜像。未提交、发布、刷写。
- 上网设置：多WAN 开关、LAN1/LAN2 选择和草稿／设备状态独立显示；下方同一行依序为 WAN、WAN2、LAN，关闭草稿时隐藏 WAN2，焦点必要时回到 WAN。WAN2 对齐 WAN 的 IPv4 连接字段；MTU/MAC 根据 `multiwan` 回读字段显示，未改省略、清空传空串，策略页保存仍省略这两项。客户端 MAC 克隆沿用 `mac.clone`；WAN2 PPPoE 重拨仍走 `network`。单独 WAN2 DNS 暂缓，IPv6 出口在 IPv6 设置中选择。Edge 本地演示通过 1366/390/320 像素布局、键盘和实际表单提交；MultiWAN/重拨/静态专项 15 项通过。未连接路由器或验证固件。
- 双 IPv6 防火墙：WAN1 保留 `wan6`，WAN2 使用 `wan2v6`；两个接口的本机及入站规则沿用 WAN 分区。`network.lan.r3g_ipv6_uplink` 仅选择主 LAN 的 IPv6 出口，旧配置默认 WAN1。自动模式在 `established` 前校验出口及 netifd 当前分配给主 LAN 的前缀，等待前缀期间关闭公网转发。WAN1/WAN2 静态 LAN 均要求配置地址与运行时地址、前缀长度精确一致，且不与另一路的 PD 重叠；仅接受配置接口允许的 /60、/62、/64。WAN1/WAN2 relay 在 LAN `ip6class` 缺席时保留所选出口限制；检查选定上游是启用的 `dhcpv6` relay binding、单一匿名 managed odhcpd master、LAN slave 三种 relay mode 与排他 DHCP section；WAN1 兼容未带保存标记的旧 relay。relay reply 只在所选 L3 设备、发往本机且 UDP 547→547 的报文上额外放行。直接 Ethernet WAN2 的 IPv6-only zone 匹配在 WAN1/WAN2 IPv4 均未建立设备时仍由已验证 `wan2v6` 产生；PPPoE 等待父会话。WAN2 初始 DHCPv6/邻居发现只在验证的设备上放行，PPPoE 的原始 VLAN 继续关闭 IPv6。pinned fw4 900→901 应用干净；ucode WASM：VPN/IPv6 37、连接限制 21、DHCP 13、NAT 52、MAC 41 项通过，两个 hotplug/fw4 shell 脚本 `sh -n` 通过。未执行生产服务、原生 nft 检查、固件构建或 R3G v1 实机测试；这些仍是后续验证。

### UPnP 按实际出站流量选线：守护进程准备（未启用）

- Windows 复核：重新解包并依序应用 010、020、900 后，11 个翻译单元使用真实库头文件交叉编译通过。`tests/test_upnp_daemon_wan.py` 抽取补丁内 C 函数，覆盖两设备同端口 TCP/UDP、按设备枚举和删除、续租保留创建时间、重复或不匹配的规则对及提交失败。夹具在规则构建和提交边界记录参数，未调用内核。扩充夹具前全量 Python 回归共 295 项，186 通过、108 跳过、1 项 VPN 夹具报错；扩充后复跑守护进程 4 项和 UPnP 构建门禁 5 项。

- 固定 miniupnpd 2.3.11 补丁 `900-r3g-control.patch` 将 IPv4 映射按 Linux 设备名、协议、外部端口查找；DNAT 和转发允许规则均匹配入口设备，成对新增、更新或删除使用 nftables 事务。转发允许还检查 conntrack 原方向、DNAT 状态和转换前的外部端口。过期时间随规则保存；`R3G2` 租约带设备名，旧记录归原 WAN，找不到原设备的记录不改绑到其他设备。现有本机 `LIST`、`DEL`、SOAP、PCP/NAT-PMP 调用仍走原 WAN。
- 目前服务仍只恢复原 WAN 的租约；新接口只是守护进程内部的准备工作。上线仍需将实际流量选择、WAN2 防火墙入口与回程、选线后的客户端协议与状态、重连及租约恢复联动。不得宣称双 WAN UPnP 已可用。
- 固定发布源码 SHA-256 与 recipe 一致；010、020、900 顺序应用、Windows 守护进程专项 4 项和 UPnP 构建门禁 5 项通过；守护进程及相关代码用 Zig 编译为 MIPS32r2 对象。未运行 daemon、未链接完整目标包、未验证真实 Linux nftables、转发或 R3G v1 真机。全量 `test_build.py` 另有一项 VPN fixture 找不到 `/etc/init.d/r3g-vpn`，与本项未发现直接关联。

## 2026-12-29：R3G v1 连接数限制后端与渲染

- `connection.limits` 使用 `/etc/r3g-ui/connection-limits.json`。最多 8 条规则，每条最多 16 个直接地址并可合并同类型非空分组；未指定 `source_type` 按 IPv4 处理。禁用的规则也保留 IP、MAC 和时间分组引用。保存前以 `/usr/sbin/nft -c` 检查两种动态集合的 `ct count` 支持，再用 `fw4 check` 检查候选文件。保存后重载失败返回 `reload_failed_committed`，需核对实际规则。
- `r3g-connection-limit.uc` 在 `flush table inet fw4` 后、主表定义前加载。每条规则使用独立集合，容量为 1024 个 IPv4 源或 32 个 MAC 源。仅检查 `lan`/`r3g_lan2` 至 `wan`/`wan6` 的原方向 `ct state new`。以太网入口可见的同一源 MAC 共用一个 IPv4/IPv6 计数；经过下级路由器时只能看到下一跳的 MAC。未超限时返回继续检查后续规则，超限或集合新增键失败则丢弃。重载替换旧集合并重新计数，不清除已建立的连接。时间窗口由共享 `fw4.r3g_schedule` 计算，周计划依赖定时刷新。
- 本轮 Windows 临时测试：用真实 json-c 运行抽取的 C 校验逻辑，44 个用例通过；ucode WASM 联合渲染覆盖选择器、候选分组、时段、缺少接口和错误输入，另有 `tests/schedule_renderer.mjs` 10 项通过。Zig 0.14.1 用 `mipsel-linux-musleabi` / `mips32r2` 和已有 libuci、json-c 静态库链接全部 CGI 源码通过。未运行生产 CGI、Linux 隔离集成、真实 nft 检查、LEDE 构建或 R3G v1 真机转发；待验证跨协议计数、重复发包、重叠限制、集合回收、满集合、新旧连接及重载结果。

## 2026-12-29：R3G v1 DHCP 黑名单时间分组

- IPv4/IPv6 黑名单的 `time_group` 分别按地址族和 MAC 保存到各防火墙分区的 `r3g_time_group`。省略字段保留相同 MAC 的原分组，空串清除；停用时仍校验引用。分区副本的分组或启用状态不一致时，读取和黑名单保存都返回 409。
- `901-r3g-dhcp.patch` 在 `900-r3g-nat.patch` 之后应用，仅修改 `fw4.uc` 和 `rule.uc`，按共享 `r3g-schedule.uc` 的时间窗口渲染原分区内 UDP 67/547 拒绝规则。准备、复用及产物校验分别记录 `firewall4_patch` 和 `firewall4_dhcp_patch` 的路径及 SHA-256。已准备的旧目录须保留并另建构建目录。
- Windows：两个 verifier 自测、带 Git 的构建回归 56 项、源码打包 9 项、odhcpd 5 项、沙箱驱动单测 86 项、配置及 DHCP 掩码专项 15 项通过。固定 firewall4 打完 LEDE 补丁后，900、901 依序应用通过；`tests/dhcp_renderer.mjs` 使用 ucode WASM、共享时间模板和固定 UTC 时钟，13 个规则用例通过。中间源码的 MIPS32r2 静态链接 740356 字节（`build/mips-link-check/20261229T132918910-b1e51b3e/result.json`），未执行。新增的 Linux 隔离 CGI 用例尚未在本机执行；nft 语法、实际报文、时间窗口续期、固件与真机仍待验证。

## 2026-12-29：R3G v1 的 UPnP 软件包与两页核验

- 构建配置只选择固定 packages feed 中的 `miniupnpd-nftables` 2.3.11-1；`miniupnpd` 是虚拟提供项。LEDE 和 packages feed 版本未改。构建门禁核对 recipe、补丁文件名和顺序、补丁 SHA-256、软件包索引 SHA-256、feed 链接及五项直接依赖：`flock`、`libcap-ng`、`libmnl`、`libnftnl`、`libuuid`。准备复用时校验已有索引；添加补丁不改变 recipe。产物校验另查 OPKG 状态、竞争提供项及 rootfs 的 `/etc/config/upnpd`，要求与固定 feed 的 `enabled=0` 配置一致。开机 init 链接可能存在，是否启动由 UCI 控制。
- **UPNP设置（源码）**：固定包的 `miniupnpd.init` 会将 UCI `perm_rule` 顺序写入守护进程配置。守护进程按第一条匹配规则决定，未匹配默认允许；项目先拒绝外部端口排除项，再允许主 LAN IPv4 范围内的地址（外部端口限 1024–65535），最后拒绝其余请求。策略的直接地址和 NAT IP 分组合并后与允许范围求交集，再转成 CIDR；名称、备注保存在项目 UCI 元数据。默认外线及每条策略均只接受逻辑接口 `wan`；服务仅绑定主 `lan`，启用 secure mode，托管配置关闭 NAT-PMP 和 IPv6。设置保存有意停止旧实例并清掉 IPv4 租约，新设置启用时再启动。
- **当前限制（源码）**：策略可引用已有且非空的 NAT IP 分组；UPnP 启用时，项目拒绝修改被引用分组的地址。断线检测读取 `wan.up`，不检查外网连通性。每周重启要求命中配置分钟且 WAN 可用；错过该分钟或 WAN 不可用时没有补跑机制。
- **UPNP状态（源码）**：页面分别报告软件包可用性、procd 运行状态和本地控制接口读取结果；列表含协议、端口、目标地址、描述和可用的创建时间，最多返回 128 条。单条删除发送完整映射标识；批量清理只采用一次完整的主 LAN IPv4 邻居表中的 `NUD_FAILED`，缺项、缓存过期项及不完整快照均保留为未知。固定包的 lease 文件用于恢复；已过期记录被跳过，恢复仍经过当前 ACL。状态结果还须与实际 nftables 规则和转发流量交叉验证。
- **生命周期（源码及待验证）**：线路断线检测开启后，项目定时进程固定每 5 分钟读取 netifd `wan.up`，忽略旧配置的 `line_interval`，新提交不接受该字段。在观测到断开后停服务、恢复后尝试重启；周计划按路由器本地时间在匹配分钟尝试一次。固定包另有 `ifup`、部分 `ifupdate` 和 firewall4 重载触发器，需复测两套机制的先后顺序、链路抖动、时钟调整及无 WAN 时的状态。固定 LEDE 的 `rc.common` 先执行 `stop_service` 再请求 procd 停进程；固定包逐条 flush 三条 `upnp_*` 链，nftables 后端退出只关闭连接。保存或禁用后须验证三条链没有旧规则、删除应答与内核状态一致，并分别验证新连接和已建立的 conntrack 流。
- **firewall4（源码）**：固定包会安装 `/usr/share/nftables.d` 片段，固定 firewall4 发现 `table-post` 和 `chain-post` 片段后可创建三条 `upnp_*` 链及对应跳转。UPnP 停用时仍可能看到空链及跳转；验收须检查守护进程、控制套接字和实际映射规则。已打项目 NAT 补丁的 `forward` 模板在 UPnP 跳转前会接受 `established`/`related`，因此从状态页删除映射、保存 ACL 或禁用服务后，不能仅凭规则消失判断已建立连接也被撤销。
- **R3G v1 验收清单**：先检查首次开机时无进程、无控制套接字、无动态映射；启用后从主 LAN 创建允许的 TCP/UDP 映射，验证排除端口、范围外地址和对其他主机代为申请均被拒绝。对照状态页、租约文件、nftables 和实际转发，验证同一端口已改绑时旧页面发出的删除不会误删，邻居状态未知时不会被批量清理。最后复测防火墙重载、WAN 断开和恢复、每周重启、服务异常退出，以及停用、删除或收紧 ACL 后的旧连接和新连接。
- **验证边界**：Windows 上两个 verifier 自测、51 项 `test_build.py` 回归与 `prepare.sh` 语法检查通过。最近一次完整 Python discovery 共 204 项，153 通过、50 跳过、1 项因 `patches/miniupnpd/900-r3g-control.patch` 尚缺而失败。补丁到位后须复验固定补丁序列和准备/复用；真实包索引、两轮 `defconfig`、实际依赖闭包、目标编译、固件构建及 R3G v1 真机服务均待验。本轮未刷写设备。

## 2026-12-29：R3G v1 NAT 的 firewall4 接入

- `patches/firewall4/900-r3g-nat.patch` 接在固定 LEDE firewall4 的七个常规补丁之后。模板存在时启用 `table`、`input`、`forward-guard`、分区 `forward`、`dstnat`、`srcnat`；转发链把使用 `0x80000000` 标记的连接排除在 flow offload 之外。`fw4 start/reload` 在 nft 管道失败时返回错误，现有 LEDE init 会传递该状态。
- 已有 `/etc/r3g-ui/nat-policies.json` 且启用防火墙时，`lan`、`r3g_lan2`、`wan` 的 `ifdown` 和设备发生变化的 `ifupdate` 经 fw4 常规锁重载。固定 netifd 未提供独立的设备变更标记，因此把事件的 `DEVICE` 与 `/var/run/fw4.state` 中该接口的设备比较。准备与产物校验均核对补丁副本及哈希；已将 `patches/firewall4/` 加入构建工作流的路径过滤器。源码 ZIP 白名单仍需包含这份补丁。
- 已在 Windows 验证固定补丁顺序、全部补丁应用、hook 顺序、被修改 shell 脚本语法、140 个模拟 hotplug 场景、4 个模拟 nft 返回场景及两个 verifier 自测。在临时 Git 树验证补丁安装、复用及拒绝漂移和额外补丁文件。Python 全量 196 项，146 通过、50 跳过。本轮未运行 ucode/nft 实际渲染或应用、LEDE 固件构建、R3G v1 真机测试。

> 当前版本以紧接下方的 VenCI 集成版小节及 [验证记录](VALIDATION.md) 为准。旧源码小节保留了当时的工作状态和计划。

## 2026-12-28：VenCI 集成版收尾

- 集成源码在独立的 `r3g-lite-v1-ui-update-20261228`；原开发目录、三轮 CI 修复后的 75 文件干净基线和旧交付包保持原样。仅支持 R3G v1，没有提交、推送或刷写。
- CI Tests 改为手动触发；保留固定 LEDE 和 feeds。完成功能范围内的 SmartDNS、WAN/IPv6、PPPoE、DHCP 和 VenCI UI。快捷加入即时保存，移除先确认；DNS 强制接管开启时，静态租约无例外。细节见[中文修改报告](CHANGE-REPORT.zh-CN.md)。
- 五张最终 Demo 图已同步至 `docs/screenshots/` 并由 README 引用。Edge 四视口检查通过。Windows Node 22.17.0 全量 410 项，397 通过、0 失败、13 跳过；`app.js` 语法通过。Ubuntu 普通及 sanitizer 核心测试各通过 419 项断言，完整原生链接、459 次隔离 CGI 和 196 项 Python 均通过；专项服务结果见 [VALIDATION.md](VALIDATION.md)。
- 用户提供的旧 CI 完整固件 `52212970481-1` 构建成功，18 个哈希匹配；仅适用于此前源码。当前目标构建与硬件验收应单列。无 R3G v1 真机、真实 PPPoE 定时触发、真实 uhttpd/TLS 或 procd 结果。
- 源码交付收录 92 个文件，相对 75 文件基线新增 17、修改 37、删除 0。交付目录为本集成根的 `dist/`，包含 `r3g-lite-v1-venci-source-20261229.zip`、同名逐文件 manifest、SHA-256 校验文件和独立中文修改报告。源码打包不等待尚未完成的目标构建。

## 历史：2026-12-28 早期 SmartDNS 与界面快照

- SmartDNS 后端：CGI 初始 30 秒，认证后 DNS 保存 50 秒、单订阅刷新 85 秒（助手 75 秒），uhttpd 脚本 120 秒。固定 uhttpd 源码在请求头完整时取消 15 秒网络计时器。`r3g-ui` release 2 安装 `97-r3g-ui-cgi-timeout-v1`，只迁移带本项目标记且仍为旧 30 秒设置的已提交监听配置；运行中的 uhttpd 若重载报错会记日志，需重启方能生效。已配置项目监听的安装跳过 `95-r3g-ui` 通用默认值。
- SmartDNS 停用或切回 UDP 后，修改过滤名单时离线整理已有缓存，保留仍被其他名单或停用订阅引用的缓存。新增回归覆盖原子替换、停用状态删除、超时后恢复规则及缓存元数据、04:00 定时条目与迁移范围。12 项 SmartDNS 源码检查通过；Windows 配置与 DNS 上游定向 Node 校验 15 通过、5 跳过、1 失败（下述 `renderDns` 旧断言）。本地 Zig 在 `version` 命令已异常退出，未完成 C 检查。新 Linux 测试待共用 VM 协调，尚无真实 uhttpd/TLS、procd、固件或 R3G v1 实机结果。
- DNS 前端：订阅增删改及启停即时保存，删除前确认；逐条刷新根据已保存的模式判断可用性，只更新该订阅的规则数和时间。DNS 设置与手填名单分别保存，刷新及已保存规则/覆盖的删除保留无关草稿。浏览器所有 `POST dns` 为 90 秒，`POST dns.refresh` 为 130 秒；GET 保留原时限。
- DNS 转发与覆盖新增行提供“加入列表 / 取消”，加入后随设置保存，已保存行仍需确认后即时删除。DNS 前端与行为专项 17 项、完整上游契约 11 项通过。独立 `test_toggle_contract.mjs` 提取的函数缺少 `immediateDraftClear`，DNS 两条删除契约待该测试负责人同步；实际页面脚本的两种确认删除已在前端专项验证。本次未运行生产脚本、未连接 Ubuntu VM、未验证真实设备或构建固件。
- 概览和实时流量每 3 秒轮询；DHCP 客户端和黑名单页面的状态仍每 5 秒轮询。概览和实时流量在轮询更新时保留页面和表格滚动位置。移除了页面通用刷新按钮和状态时间戳，保留过期提示及日志等页面专用操作。DHCP 菜单默认收起；从其他页面重新进入黑名单时会重读规则。曲线最多保留 101 个采样点，覆盖 5 分钟。
- DNS 设置和黑白名单使用横向标签页。固定端口 `6053` 只出现在读取接口，默认缓存为 `1500`。AAAA 过滤优先，保存时保留双栈优选设置；强制接管只在 SmartDNS 模式启用。早期静态分配 DNS 例外已移除。每类名单最多 4 个订阅 URL 和 64 个手填域名。旧 DNS 规则中的不受支持目标继续显示，便于修正或删除。删除已保存规则时，保留其余已保存设置和名单。
- 静态设备行中的“立即唤醒”只提交该行的 MAC，保留手动输入及选择状态；手动表单仍校验 MAC。请求继续使用 HTTPS 和 CSRF 检查；发送失败或结果不明确时不会自动重试。
- Edge 159 本地演示：1920×1080 下，IPv4/IPv6 流量、DHCP 客户端、IPv4/IPv6 状态路由、静态路由、DHCP 静态分配及 DNS 覆盖均无横向滚动。1366×768、390×844 和 320×700 下，需要滚动的表格在各自容器内滚动，页面没有横向溢出。使用演示和插入的测试数据检查了 39 字符及含嵌入 IPv4 的 45 字符 IPv6 地址显示；静态路由与静态租约 DNS 编辑字段的原有 39 字符输入限制保持不变。
- Windows 完整 Node 复跑（`node tests/run.mjs`）：329 项，316 通过、0 失败、13 跳过。4 个新滚动回归均通过，覆盖概览、IPv4 和 IPv6 流量刷新以及 IPv4 流量读取失败；跳过项需要本地 shell 或已准备的 Windows Zig/json-c 工具。本轮浏览器演示和 Node 测试未连接真实路由器，未验证实机 DNS 劫持、实际唤醒或新固件构建。

## 2026-12-28：第三轮 Tests 修复

- `logs_141179919056.zip`：Node 317/317 通过。Python 中 4 个 watchdog 用例报 `AttributeError: 'Harness' object has no attribute 'watchdog_runs'`，后续原生构建与隔离步骤尚未执行。第二轮记录的 141 项 Python 通过发生在最后一次修改测试驱动之前，不能代表第二轮交付包。
- `tests/test_sandbox.py` 的测试替身绕过 `Harness.__init__`，本轮为它补齐 `watchdog_runs = 0`，并新增连续两次启动的回归，检查无 CGI 请求时也会独占创建、分别关闭两个日志。未更改生产代码、工作流或固件配置。
- Ubuntu 24.04 在独立目录按原始源码及前两轮包复现相同的 4 个错误，修复后按 `test.yml` 的 Python 命令通过 142/142；Windows 同样通过 142/142。第三轮增量 `r3g-lite-v1-ci-fixes-round3-20261228.zip` 覆盖到已应用前两轮的源码根目录。GitHub 新提交的 Tests 和完整固件构建结果待确认。

## 2026-12-28：第二轮 CI 日志修复

- `logs_141155633477.zip`：前端、Python 和原生 C 构建步骤通过；首个失败位于隔离 CGI 步骤，`GET action=ipv6` 返回 `400 ACTION`。Ubuntu 隔离环境复现同一错误。CGI 查询解析原先只允许小写字母和点，导致已注册的 `ipv6` 被拒绝；现在允许 ASCII 数字，现有路由、登录与 CSRF 校验保持不变。已有集成测试覆盖登录后的 IPv6 GET/POST，另补未登录和无效查询回归。
- 补发的 `r3g-diagnostics-52204723942-1.zip` 已越过 UTF-8 错误，准备阶段在 `build.log:3152` 遇到 `ERROR: duplicate package metadata: ath11k-firmware-ipq5018`；Ubuntu 用固定版本生成的真实包索引也复现此错误。此前发的 `52200765315-1` 是旧日志。
- 固定索引只有 4 个重复包名：`ath11k-firmware-ipq5018`、`ath11k-firmware-ipq8074`、`ath11k-firmware-qcn9074` 和 `kmod-dsa-rtl837x`。只接受已核对的来源配对，丢弃这些包的歧义元数据，继续禁止选入镜像；其它重复项仍报错。Ubuntu 用固定源码归档生成真实索引，`--initialize`、两轮 `defconfig`、`--prune` 和最终验证均通过；151 个选中软件包符号，365 条依赖检查，无错误。未运行完整固件编译或验证完整 Git 溯源流程。
- 第二轮改动后的 Python 回归 141/141、两个校验脚本自测通过。GCC 普通和 sanitizer 核心各 419 个断言通过，完整原生 CGI 链接通过。隔离测试继续执行时发现 VLAN 写入后旧 LAN 地址的 UCI 字符串不再有效，可能漏更新 HTTPS 监听；保存旧值后原有断言通过。同步了不再匹配接口的测试数据，修复测试驱动在连续启动 watchdog 时重复使用日志文件名的问题，保留各次日志。
- Ubuntu 固定隔离 wrapper 完整通过 178 次 CGI 请求（`~/cgi-fixed-contract10.log`）。只验证了应用层、真实 libuci/shadow 认证和服务替身；未验证真实 uhttpd/TLS、MIPS 二进制、整机固件或 R3G v1 硬件。第二轮 `r3g-lite-v1-ci-fixes-round2-20261228.zip` 只含相对首轮增量包的 6 个变更文件；覆盖到已应用首轮包的源码根目录。

## 2026-12-28：第一轮 CI 日志修复

- `build.yml`：用户的 `r3g-diagnostics-52200765315-1.zip` 显示，磁盘有 84.6 GiB；准备阶段读取包索引时在偏移 4220997 遇到无效 UTF-8 字节 `0xa1`，退出 1，未进入下载或编译。固定 feed 的 `python3-libpass` 描述含此类字节。项目按字节读取索引，跳过描述和 Kconfig 正文，并严格读取包名、依赖、提供项和来源。另按固定源码处理两份未选用的 RTL837x 驱动定义，以及扫描阶段省略的隐式 `kernel` 包；固件产物仍须包含 `kernel`。LEDE 和 feeds 的锁定版本未改。
- `test.yml`：用户的 `logs_141144811412.zip` 显示，两轮各 419 项 core 断言通过；完整后端链接时，GCC 13.3.0 在 `auth.c`、`config.c`、`status.c` 共报 6 条 `-Werror`。已修正 cookie 扫描、DDNS 域名与 DHCP 黑名单 ID 格式化，以及状态地址字段复制，保留编译选项和接口。
- Python 回归 140/140，两个 verifier 自测通过。Ubuntu 24.04 的 GCC 13.3.0 完成完整后端链接，普通和 sanitizer 核心测试各通过 419 个断言。按用户要求，增量 ZIP 保留仓库内相对路径。没有发布到 GitHub，没有完整固件、MIPS 链接或 R3G v1 真机验证。

## 2026-12-26 Windows 收尾状态（历史）

- **已生成当前源码包**：`dist/r3g-lite-v1-development-source-20261226.zip`，75 个源码文件；SHA-256 见同名 `.sha256` sidecar 和 manifest。旧 ZIP `dist/r3g-lite-v1-development-source.zip` 保留未覆盖。本包按用户批准的范围将 static-PD 标为 deferred/unavailable，保留 odhcpd pinned recipe provenance，不含虚构 patch/helper。
- **最新验证**：本轮完整 `tests/run.mjs` **317/317 passed, 0 skipped**；Python unittest discovery **137/137**；两个 verifier synthetic self-test 通过。前端行为 **96/96**；配置/hardening/security/DHCP mask/static-feature/device-traffic 专项 **99/99**；Windows core **419 assertions**；MIPS32r2/o32/soft-float 静态链接 **637264 bytes**, SHA-256 `10d03c255a5c14750c2c37b1137fd34713f40b387e25ce423af7a528b7dcd949`，目标二进制未执行。
- **验证边界**：未执行 Linux/chroot、真实服务、完整 LEDE 固件构建或 R3G v1 硬件测试；不得宣称镜像可安全刷写。连接数限制与已正式延期的 IPv6 静态委派仍不可用；NAT能力遵循下方受限合同。
- 已修复构建流程：`.github/workflows/build.yml` Python heredoc 缩进；`verify-artifacts.py` 对 prose 用 UTF-8 replacement 读取，同时严格核验包名和版本字段。当前 `verify-config.py --self-test` 与 `verify-artifacts.py --self-test` 均通过；后者使用 synthetic fixtures，不是固件构建。
- 新功能：ARP 接口按 LAN VLAN/子网绑定且启停放操作列；NTP 单一下拉为阿里云、腾讯、国家授时中心、自定义，最多四台服务器。WOL 只列 DHCP 静态主机，当前五列为设备名/MAC/接口/在线状态/操作，无 IP 列；在线未知保留 null。流量只展示后端真实在线证据。
- 最新用户要求：点击导航页面都从顶部显示，不沿用上一页滚动位置；当前 `navigate()` 已加 feature-checked `window.scrollTo(0, 0)`，行为合同与本地演示浏览器复核均已通过。
- 旧快照 9 源 C MIPS32r2/o32/soft-float 静态链接为 562108 字节，SHA-256 `ea2ca65ee6f8785cda3e2451367b8211481b37d28490b035826406358ef7c944`；本轮后端代理另报告包含 DNS/Wi-Fi 修改的中间链接 583644 字节（`build/mips-link-check/20261225T145856602-a6c9d31f/result.json`），再包含 DDNS DNSPod别名/能力修改的中间链接 584556 字节（`build/mips-link-check/20261225T151807137-17b5d9cf/result.json`）。这些是各自源码时点的静态链接，不是整合后最终报告；二进制均未运行。
- 上一轮源码包 SHA-256 为 `a91903f34c400a4907f11a1e27be71823bf554eb6f182fff42c78708b2fef6bf`；它仍在 `dist/`，只对应旧源码快照，必须保留且不得作为当前交付包。
- Linux native/sanitizer/chroot、真实 procd/DDNS 服务、完整 LEDE 固件和 R3G v1 实机验收仍未执行；不能称镜像安全可刷。

### 较早并行所有权与功能记录（历史；当前状态见上方）

- `ses_d526f7549ffeXC6hrtNKhNDt2g`：仅 `status.c`；已修正 IPv6远端误报、完整 tuple、来源状态、IPv4身份、扫描复杂度、inactive lease object leak，并限制 IPv6 odhcpd leases 到核验的 LAN1/独立 LAN2 runtime interface（排除 WAN/未知接口）；目标 C99编译/针对性 source tests 报告通过。
- `ses_d526f73ddffem4KOHyHiZavrGL`：已完成并交还 `config.c` DNS overrides/Wi-Fi、ARP per-interface、NAT UPnP hardening；中间 MIPS link 583644 字节，不是最终整合证据。后续 `ses_d52175bc6ffeL8IBDhU4WLF7EW` 仅 `config.c` 又完成 audit hardening + DNS upstreams[]，报告 MIPS静态链接 598668 字节（仍不是最终整合输入）。
- `ses_d526f7057ffeDxLwn3pwq6p5Pq`：仅 `app.js`，IPv4/IPv6 流量页、DNS 模式/覆盖、Wi-Fi、DDNS、NAT子菜单、ARP 编辑器显示和导航名恢复。
- 同一 `ses_d526f7057ffeDxLwn3pwq6p5Pq` 的原 HTML/CSS 所有权：仅 `index.html` 与 `app.css`，新增 IPv6/覆盖结构、DDNS/NAT/ARP 视觉及导航标记；保持与 JS 同一代理接续，避免共享文件并发写入。
- `ses_d526f7055ffeRT3fqZ557uQ3HO`：仅 `test_device_traffic_contract.mjs`、`test_frontend_behavior.mjs`、`test_build.py`，覆盖新流量、DNS/UI、ARP、IPv6 WAN/LAN 标签、WOL列和构建字节解码回归。
- `ses_d525bc53bffeApXKAOlhevqIlc`：仅 `test_feature_contract.mjs`、`test_static.mjs`，覆盖 NAT 两级菜单/UPnP unavailable、流量导航命名和 ARP 隐藏表单等静态合同。
- `ses_d522c518effepFONWuLk92Fpnh`：仅 `test_ddns_contract.mjs`；按真实本地 import/export handlers、DNSPod token flags 与 record family 更新合同测试，**19/19 通过**。
- `ses_d522c5146ffeKhI7V6RD0yY7sa`：仅 `test_config_contract.mjs`，已同步 DNS parent/child domain overlap 与不重启 uhttpd 的服务合同；通过 **10/10**。
- `ses_d522a3214ffeBQQFVtpo3QhE7D` 的只读审计已完成：提出 Wi-Fi malformed UCI 可被默认化成开放网络、combined 标记类型绕过、DNS parent/child overlap、ARP VLAN 设备绑定缺乏验证、子网 overlap、外部 neighbor 类型、6 GHz writes 及 Wi-Fi 不必要重启 uhttpd 等问题，详见对话交还；需由 config owner逐项复核/修复。
- `ses_d52175bc6ffeL8IBDhU4WLF7EW`：仅 `config.c`，IPv6 prefix assignment 已由用户 defer；仅做已确认安全修复与 DNS四上游。
- `ses_d521759cfffeEVCYbLGE0HJ6tK`：IPv6 prefix feature 已 defer，不创建额外测试文件。
- `ses_d5222eb5affeqz2TweNTewXaF3`：只读审计 `status.c` IPv6/IPv4 traffic。发现 IPv6 conntrack 任意远端 endpoint 被误标为 online device、部分 tuple 可被计数、空/不可用源混淆、IP identity 扫描复杂度偏高等问题；已交回 status owner 修复。
- `ses_d520aac30ffe8KfWXtTnd65gX2`：仅 `tests/test_dns_upstreams_contract.mjs`；已针对当前前端四上游/UDP或proxy隐藏槽位重跑 **8/8通过**。
- `ses_d520a1a4effeVxDcaatCyJoO5W`：只新增 `tests/test_config_hardening_contract.mjs`，覆盖 Wi-Fi类型安全、combined ID、DNS overlap、ARP VLAN/子网/neighbor、6GHz和uhttpd重启；**7/7通过**。
- `ses_d52115445ffeOXIoDdNbwXlIvd`：只读核验固定 odhcpd static host/prefix schema，不编辑文件。
- `ses_d51f615a2ffelYqeXN7sbSYGAo`：只读审计 DDNS/NAT 前端结构、能力提示、导入导出和空状态；不编辑。
- `ses_d51cc7529ffelji15lafyB31rT`：前端代理上一轮 502 后接续，独占 `index.html`/`app.js`/`app.css` 最终整合，含最新 DHCP加入/移除按钮等规格统一。
- `ses_d51c5fad4ffeMRi1x72lRLilaM`：仅 `test_static.mjs`、`test_feature_contract.mjs`；补最终 UI contracts，**35/37中间通过**，2项捕获 DNS slot 3/4 stale values 渗入 UDP/proxy payload，等待 UI 修复后重跑。
- 当前前端代理额外接续 demo-mode 工作：所有已实现配置页的演示 GET/POST 只操作本地内存，不得从 `?demo=1` 调用真实 fetch；未支持能力仍显示 unavailable，不伪装成功。
- `ses_d51a41e22ffeOd1LjeQ346H5yA`：仅新增 `tests/test_demo_contract.mjs`，覆盖 demo action local-only、页面读写、WOL/NTP/traffic与 unavailable 行为。
- 主会话已修 `scripts/verify-artifacts.py`：替换解码仍容忍 Description/Maintainer prose，但 installed `Version`/`ABIVersion` 中 U+FFFD 一律 fail-closed，避免坏 byte 解码后与 manifest 字面 replacement 字符相等。新增回归的两项定向测试 **2/2通过**；完整 Python discovery 待最终合并后重跑。
- `python -m unittest discover -s tests -p test_build.py -v`：当前 **40/40通过**（仅该套件；不是最终全套）。workflow heredoc/版本 UTF‑8测试均已覆盖。
- `ses_d51695460ffeSSd2aHV5HRRgkR`：只读审计当前全部 UI 页面控件/溢出/动态表格问题，等待报告，不编辑。
- 上述全页UI审计已交还：发现 Wi-Fi双频合一开关 `claimed` 作用域导致 ReferenceError；NAT/DNS操作列裁剪删除按钮；手机端双频标题挤压；DDNS输入重绘丢选择；IPv4在线时长列过窄。均已交给前端代理修复及测试。
- 用户补充 NAT 规则 row 截图异常；前端 agent 已收到可能原因：`.nat-rule-table input` 泛匹配 checkbox，宽度100%挤压“启用回环/删除”列，需修正 checkbox selector 与固定列溢出并加回归。
- **最新 NAT 语义纠正：** 用户提供三张“添加NAT规则”截图，明确反对 `NAT规则` 与 `端口映射` 仅换标题、共用同一 DNAT 表。截图真实字段：名称；动作 `过滤` / `源地址NAT` / `目的地址NAT`；进接口与出接口（目的地址NAT截图仅进接口）；源/目的 IP列表、批量/添加、反向匹配、IP分组。截图未显示转换地址/端口字段，不能补猜；`过滤` 不能未经证据认定为 DROP 或免NAT。现有 `nat.rules[]` 是端口映射，必须保留其数据/含义，后续通用NAT规则另建真实合同，不只换标题。
- `ses_d515dd17effeT2DMMGtiNg9u25`：只读研究固定 firewall4 通用 NAT/过滤字段、顺序及冲突；前端唯一 owner `ses_d51cc7529ffelji15lafyB31rT`、后端 owner `ses_d52175bc6ffeL8IBDhU4WLF7EW`、UI测试 owner `ses_d51c5fad4ffeMRi1x72lRLilaM` 均已收到纠正，等待核实合同再实现。三张原图已从当前会话只读导出到批准临时目录 `r3g-nat-reference/msg_2aea08fb9001GqMgs1cr6j6GWU/reference-{1,2,3}.png`。
- 历史所有权记录：当时计划 `ses_d517f9bceffe5O2la6shgNwEVS` 编写 odhcpd patch/helper；后续安全审计未能证明前缀避让，本轮按用户决定正式延期，相关空缺不再阻塞当前功能范围源码包。
- `tests/test_security_control_contract.mjs`：在 MAC后端补齐硬件交换、ARP、伪造与已建/卸载流局限说明后，主会话重跑 **4/4通过**。connection-limit仍明确 unavailable/POST409；无 ct-count 支持伪称。
- 构建/config owner确认 pinned `include/netfilter.mk` 无 `NFT_CONNLIMIT` / `NF_CONNCOUNT` Kconfig mapping，故阻止 `kmod-nft-connlimit` 与 `kmod-nf-conncount`，不宣称并发连接数限制可用。其自测 `verify-config --self-test`、锁定 odhcpd recipe Git blob 哈希正例及 3 个漂移/仅 revision 负例通过；未运行目标构建。
- `prepare.sh` 现在维护精确 `PROJECT_INPUTS` 集合、拒绝缺失/符号链接输入，并在 reuse 时要求旧 `prepared.json` key set 完全匹配；5段嵌入 Python AST、lock/config/blocked包及 UTF‑8/LF 检查通过。当前 Windows 找不到受批准的 Bash；没有拿 Dash 语法冒充 Bash 语法检查。
- 主会话已更新 `scripts/verify-artifacts.py`：`INPUT_NAMES`纳入 odhcpd apply helper/补丁；publication provenance 核对 `prepared.json` 中 revision、recipe SHA、mirror hash、项目/安装路径与补丁 SHA，并通过 `verify_odhcpd_source()` 重核实际 odhcpd Makefile、比较安装补丁哈希。合成全出版门禁使用独立合成补丁/临时夹具（不声称真实补丁构建通过）。新增 `tests/test_odhcpd_provenance.py` **7/7**、`test_build.py` **40/40**、源码包测试 **8/8**；独立 Python/source/mock 检查，不是 LEDE 固件或目标编译。
- `scripts/package-source.py` 的归档合同曾要求 `patches/`；本轮按已批准的 static-PD defer 移除此未实现功能的必要输入，保留来源锁定与当前源码归档保护。
- 最新 ARP UI要求：ARP绑定不单列“状态”列；每条的启用/停用配置操作放入“操作”单元格，与编辑/删除并排，不将其解释成在线状态。前端唯一 owner `ses_d51cc7529ffelji15lafyB31rT` 与两个 UI test owners 已接收；尚未整合验收。
- **再更新：** 用户要求全站凡“状态”列本质为配置启停按钮的表格，删除状态列、把启停按钮移至操作列；只读设备在线/运行状态列不改。前端与两个测试 owner 已接收并按实际数据表盘点，避免把普通 runtime 状态伪装成 config toggle。
- 初步盘点的配置启停表格包括 ARP绑定、静态路由、DHCP静态租约、IPv4/IPv6 DHCP黑名单、端口映射；DHCP客户端状态分类、DDNS 更新结果、WOL在线状态等运行/观测数据保持不动，前端 owner 仍需复查动态生成表头。
- 最新 DHCP静态分配列调整：原“DNS覆盖”改“首选DNS”，新增“备选DNS”。核实当前 per-lease API `dns[]` 可存最多3个有序且不重复的有效IPv4/IPv6 unicast 地址，并统一写入 DHCP option 6；前端暂定首项映射首选，后两项逗号分隔映射备选，保持老的第3项地址，不触碰 C schema。前端及行为测试 owners 已接收，待实施。
- 最新 DNS文案：DNS加速 `multi` 模式标成“上游DNS1/2”，`doh` 标成“上游DoH1/2/3/4”；其他页面/模式通用主/备用 DNS 文案改“首选DNS/备用DNS”。必须动态随模式切换更新标签，保持 API IDs、值、顺序/payload 原样。前端与静态测试 owner 已接收。
- 最新 Wi-Fi 合并模式要求：选中“启用双频合一网络”后，隐藏独立 2.4 GHz / 5 GHz tabs 和设置面板，仅显示双频配对 SSID 列表；允许最多4个双频配对 SSID，超过上限添加按钮禁用并后端仍复核。取消后恢复各自频段设置，切换不得丢失密码草稿或未相关 AP 配置。前端与两位测试 owner 已接收。
- C 后端 owner 完成 ARP enabled round-trip：启用为 netifd `neighbor`；停用为项目管理的 `r3g_arp` section，保留 MAC 在 `r3g_mac` 且没有 native `mac`，因此 pinned netifd 不建立永久邻居；API 返回 `enabled:false`。PINNED netifd source review、配置/安全 focused contracts **21/21**、额外 ARP source assertions **21**、MIPS 静态链接 **619344字节**报告通过（未执行）。该状态仍待前端交互合同和主会话独立复审；不等于目标服务/固件/硬件验证。
- C owner 对 NAT 的只读受限结论：最多可讨论单个正向源/目的前缀的 SNAT exemption (`config nat target ACCEPT`) 且明确出口 zone；不能表示 DROP/跳过所有 NAT。SNAT缺显式转换地址/端口，DNAT缺转换目标，地址组/反向多列表/入接口字段均不在已核验 native `config nat` 范围内。前端产品须保持未知/不可用，不把截图 UI 当成原生 fw4 已支持。
- 当前 Wi-Fi removal owners已交付：C owner `ses_d52175bc6ffeL8IBDhU4WLF7EW` 的 removal-only API 与严格既有 AP allowlist；UI owner `ses_d510020bdffe4cUOwswQJemxi8` 的 capability-aware saved remove、基线/dirty guards 和未保存行本地删除；静态 owner `ses_d50fef5daffelo08uAh3JzgZH6` 的 source/UI suites **62/62**；Behavior owner `ses_d51c5fad4ffeMRi1x72lRLilaM` 的完整行为 **96/96**。主会话也已独立重跑 `test_frontend_behavior.mjs` **96/96**。
- 主会话初次统一 Node 入口曾为 **314 tests，296 pass / 18 fail**；分别修正测试提取上下文、demo/DNS/Wi-Fi schema、WOL表格与即时删除语义旧合同后，最新完整 `tests/run.mjs` **317/317 passed, 0 skipped**。本轮 owner专项复跑包括 backend **6/6**、demo/DNS/frontend **34/34**、WOL/toggle **50/50**；主会话已最后重跑全入口确认。
- 主会话再次执行 `verify-config.py --self-test`、`verify-artifacts.py --self-test`，均通过（后者是合成镜像/产物门禁）；重新执行 `test_dhcp_host_mask_contract.mjs` **5/5**。这些检查与 Node suite 一起核验源码合同，但 verifier synthetic self-test 不构成固件构建。
- 之前 `test_odhcpd_provenance.py` 检查 prepare input 集合与补丁 hash；本轮合同改为核对 pinned odhcpd recipe provenance 与 `static_pd: deferred`，不再要求不存在的 patch/helper。最终测试与新源码包结果见本节顶部和验证记录。
- 主会话当前 Python discovery `python -B -m unittest discover -s tests -p 'test_*.py' -v` **137/137**通过；涵盖构建策略、synthetic 产物、odhcpd provenance 和 sandbox driver 单元，但 Windows 上没有运行 sandbox 驱动/真实 CGI 到 Linux `/etc`，也不代表 Linux integration、固件或真机。
- 主会话在合并 ARP backend edit 后重跑 `test_config_contract.mjs` **10/10**（含 source-derived C **332** + direct config_set mock **2954** assertions，随后另有 defaults 行为）；`test_config_hardening_contract.mjs` + `test_security_control_contract.mjs` **11/11**。这些是 Node/source/mock 合同，不是 netifd service execution。
- 测试 owner 后续补充断言，显式核对 disabled ARP 记录使用 `r3g_arp`、保留 `r3g_mac`、删除 native `mac`、GET 回传 enabled 状态；主会话再次重跑 updated `test_config_contract.mjs` **10/10**（无 skip）。
- 全局操作合同已落地并由完整 Node suite 覆盖：配置启停按钮立即 POST/apply；已保存行删除二次确认后立即 POST/apply，只从最近读取基线改变目标 stable ID；普通编辑仍由页面“保存”提交；未保存行删除只改本地草稿。DHCP/ARP客户端加入路径仍按既有草稿保存合同。
- DHCP static-lease netmask 合同已落地：`leases[].netmask` 空串继承，显式值通过独立强制 DHCP option-1 host tag 发放；连续 IPv4 /1–/30，不宽于 LAN1 DHCP server mask，lease/server/gateway 必须在显式子网内；external/shared option-1 tag 冲突 fail-closed。前端字段/schema 和 focused source tests 已同步；dnsmasq/runtime/客户端行为未验证。
- 前端已加入 `leases[].netmask`、首选DNS/备选DNS表格和收集逻辑；配置响应校验要求 `netmask` 必须是字符串（空串继承，非空掩码须为连续 /1–/30），不再默许缺字段。静态租约 DNS 输入保留完整 IPv6 长度并与后端一样拒绝 IPv6 loopback、link-local、multicast 与 IPv4-mapped 地址。页面/源码合同不等于 dnsmasq 目标运行或客户端验收。
- C owner has added the `leases[].netmask` backend path: GET verifies/returns the independent managed mask tag; POST accepts empty inheritance or validates explicit contiguous /1–/30 mask against LAN1 server IP/mask/gateway and lease IP, creates/removes only owned `r3g_mask_tag` + forced DHCP option 1 tag, preserves DNS option-6 tag, rejects external/shared mask tags. The config contract passed **10/10**, feature/static suites include additional source assertions, and a separate focused source contract passed **5/5**.
- 当前 mask 实现关联 MIPS32r2/o32 静态链接报告为 **631312 bytes**, SHA-256 `595e7ca5f4c6a8c1a15da6df2a1eb2894578a46ed651e7d4c73ed928f2584421`，报告 `build/mips-link-check/20261225T204342098-7199f022/result.json`；代理报告该链接包含 mask 代码，二进制未执行。尚未验证 dnsmasq/netifd 运行或客户端实际收到 option 1。
- 前端静态合同在最新 dirty-guard/确认文案 app.js 和 DESIGN 文档变更后，主会话独立复跑 `test_static.mjs + test_feature_contract.mjs` **62/62**；行为套件 **96/96**。配置、hardening/security、DHCP mask、static/feature 与 device traffic 定向入口 **99/99**，Python discovery **137/137**；完整统一 Node 入口另已通过 **317/317**。
- 上述 631312 字节链接只是目标对象架构/静态链接检查，不是 LEDE firmware build、dnsmasq runtime 或客户端验收；后续 C/依赖输入变化后必须重链。
- 对全部删除路径的再次审计已闭合保存 Wi-Fi SSID 的源码/UI合同：GET 暴露严格布尔 `removable`；`{remove_interfaces:[id]}` 定点删除 standalone AP，pair 成员拒绝走此路径；`{remove_combined:[pairId]}` 定点删除精确验证过的 2.4/5 GHz AP pair（不是仅解除配对），每种删除单独提交，拒绝其它同步编辑并 fail-closed 检查 native fields/类型/接口/目标。已有未标记 standalone AP 只有在严格支持字段检查通过时才可标记可移除；不安全/未知项保持禁用。
- 主会话最新重跑 `tests/mips.ps1`：MIPS32r2/o32/soft-float 静态链接 **637264 bytes**，SHA-256 `10d03c255a5c14750c2c37b1137fd34713f40b387e25ce423af7a528b7dcd949`，见 `build/mips-link-check/20261225T221354971-baf20caf/result.json`；二进制未运行。这是架构/静态链接检查，不是 LEDE 固件、Wi-Fi service 或硬件检查。
- 主会话只读复核该报告所列现存 C/header 输入哈希 **49/49匹配**；该核对未运行 MIPS binary，也不扩展为 Linux/firmware/runtime 证据。
- 当前 `app.js` 最新 follow-up 后，主会话再次复核 `node --check package/r3g-ui/files/www/assets/app.js` 通过；保存双频删除确认明确列出两频 AP，语法检查不替代动态行为回归。
- `app.js` owner已更正 saved combined pair payload 为 `{remove_combined:[pairId]}`；实现新建未保存 pair 本地移除/序号压缩、保存删除 dirty guard、稳定 saved-row closure 与明确两频破坏范围确认。主会话最新完整 `test_frontend_behavior.mjs` 实跑 **96/96** 通过；此前 **94/96**、**90/93** 均是修复前诊断快照。
- 较早的 focused `test_frontend_behavior.mjs --test-name-pattern 'DHCP static'` **73/88**、**91/91** owner 报告和 **94/96** 都是历史诊断快照；当前完整行为套件 **96/96** 已由 owner 与主会话分别运行通过。
- 用户新加 Wi-Fi SSID 删除：每条网络 1–4 后有“移除”；删除序号压缩重排但保留其它 SSID 原名/凭据/配置，只改变 UI slot label；已保存 SSID 确认后即时删除，未保存新增 AP/配对确认后仅本地移除。ARP 设备名称列限宽/换行并重平衡其它列；Wi-Fi removal 的 C/UI/static 与 behavior 合同已合并并通过 96/96 动态测试。
- IPv6 静态委派仍明确未实现：此前审计未能证明 LAN/动态 IA_PD 前缀碰撞与动态分配避让安全；本轮用户批准正式延期，不创建 patch/helper，不以 UCI/模型猜测冒充功能。连接数限制同样因 pinned module mappings 缺失而不实现。
- NAT 截图实际对标 iKuai 路由页面：官方 NAT 文档解释“过滤”为该 IP/网段不作 NAT 转发（SNAT 豁免，不是 DROP），但这不证明跳过所有 DNAT。固定 firewall4 有效 NAT 条件只支持单 IP/CIDR选项，`config nat.ipset` 不受支持，不能直接照抄 screenshot 中的多地址列表/地址组/任意接口 selector。`docs/DESIGN.md` 已纠正旧的共用 `rules[]` 描述，明确 NAT rule API 独立于现有端口映射、且字段未验证处不能假支持。
- 当前主会话独立执行 `node --test tests/test_device_traffic_contract.mjs`：**11/11通过**，涵盖完整 IPv4/IPv6 状态来源/本地身份及列宽合同；仍属于 source/static tests。
- 当前前端续作回归：`node --check package/r3g-ui/files/www/assets/app.js` 通过；`test_static.mjs` **30/30**；静态租约、DNS 覆盖、DHCP GET schema 定向行为回归 **5/5**。已修正桌面与手机静态租约表宽度、严格 `netmask` 类型验证及 DHCP 客户端新增租约的空掩码字段。
- 较早的 `test_frontend_behavior.mjs` **81/88**、`test_dns_upstreams_contract.mjs` **7/8**、错误的 `/25` mismatch fixture 均为旧快照。当前行为包含 Wi-Fi saved standalone/pair、dirty baseline、unsaved local pair removal，并已通过 **96/96**。
- 即时操作从已读取的配置基线构造目标 payload，确认/写入后重读权威配置；失败/不确定写入只发送一次并复读，不自动重发。Wi-Fi saved-SSID removal 额外要求 `baselineClean:true`，并在确认期间复核无未保存 Wi-Fi 草稿；新建行删除确认后只改本地草稿。DHCP client static/blacklist removal、ARP quick removal、route/port mapping/DDNS 删除均按各自稳定 ID 从已读基线移除目标，不提交同页普通编辑。
- Wi-Fi saved-pair removal 使用 **删除双频 SSID** 语义，POST 只发送 `{remove_combined:[stablePairId]}`；确认说明会删除两频 AP sections 及其凭据/安全/MAC 设置。Standalone saved AP 只发送 `{remove_interfaces:[stableIfaceId]}`；unpaired AP 和成对删除都不提交完整 `radios`/`combined` baseline。demo adapter 在内存中同步移除目标 pair 与两条 AP；静态合同通过，动态完整行为回归待本轮最终计数。

## 原开发快照的固定决策（历史）

- 小米 R3G 第一代，MT7621 / 128 MiB NAND / 256 MiB RAM。
- 沿用已实现的 C99 + libuci + json-c CGI、uhttpd HTTPS、无框架静态页面。
- LEDE 与 feeds 基线见 `config/sources.lock.json`，不能把浮动 master 叫稳定版。
- 未执行完整 LEDE 固件构建，未连接真机，未上传 GitHub；不要提供“可以直接刷写”的结论。

## DHCP 分组、客户端与表头的原开发记录（历史）

- **当前配置提交合同（覆盖旧续作记录）：** 普通表单编辑/添加仍由“保存”提交；所有配置启停按钮即时应用；已存在行删除二次确认后即时应用。即时动作只从已读取完整配置基线修改目标稳定项，不能捎带任何其它草稿；新建未保存行删除仅本地移除。成功前不显示已生效；超时不重试并要求重新读取核实。所有配置仍为直接 UCI/service apply，不创建设备侧 pending、90秒确认、`apply.confirm`/`apply.revert` 或自动回滚。Node/mock合同不证明 Linux、procd、目标服务或 R3G v1 实机行为，更不能推出安全刷写结论。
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
- 最终 Node 入口已覆盖前端、行为、配置、DDNS、状态切换、原子写入、NTP/WOL/ARP、实时流量和 watchdog 合同；当前总计 **191/191**，无 skip。C 提取函数中的 UCI、文件、锁、时钟和服务仍使用 double；不代表真实 UCI、POSIX、procd 或硬件。
- NAT 代理最近报告完整 MIPS 真实库静态链接 481076 字节通过（未运行）；后续源码仍在修改，最终必须重跑并记录新的报告/输入哈希。Python discovery 的较早续作记录为 118/118，但不是当前改动的重跑。Linux native/chroot/procd、完整 LEDE 固件、R3G v1 硬件均未执行；无 GitHub 授权，未推送/发布。
- 只读审计发现的待复核后端项：停用/共享 LAN2 遗留 DHCP 服务；提交新子网时租约预检仍用旧子网；LAN1/LAN2 ambiguity 复用；服务端路由 canonical/unicast 校验；`route_interface_active()` 重复读取 VLAN/错误掩盖；外来 WAN6 relay master 冲突；租约 DNS 单播边界；不带 servers 的 blacklist POST 丢 LAN2 enforcement。代理曾基于中间源码报编译警告，NAT/DNS 已有后续修复，勿机械重复旧行号。
- 压缩后新增整合决策：DDNS 统一为后端 `available/providers[]` 能力对象、`interfaces[]/services[]`，最多八条；前端已同步该契约。固定 ddns-scripts 2.8.2-58 的 Cloudflare/经典 DNSPod 使用 `host@zone` + `lookup_host`；custom 省略 `service_name` 并使用六种受限原生占位符；固定 `ip_source=network/ip_network=wan|wan6`，MAC只读。3322/oray JSON 使用 HTTP，安全 HTTPS 端点未证实前 unavailable；Aliyun 无固定实现。禁止自造 `r3g_last_*` 遥测和回读凭据。
- 构建依赖代理已完成五文件元数据/共享禁止包策略；最终两个 verifier self-test 和 Python discovery **126/126** 已通过。固定源未变，添加 netifd/dnsmasq/firewall4/odhcpd/procd 依赖和精确 DDNS/curl 包；真实 Kconfig 闭包/固件未跑。
- 主代理新增 `scripts/package-source.py` 与 `tests/test_package_source.py`，独立离线测试 **7/7** 通过；源码白名单、点文件、哈希/CRC、禁止覆盖/路径/私钥和编辑中止检测。最终包已生成并独立核对，生产源码已停止编辑。

### 前轮历史代理与所有权记录（非当前运行状态）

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

### 前一轮续作下一步（历史；当前执行项见本文件顶部）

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
- 前一轮压缩时三个非重叠代理的结果已由主代理审查整合；此处仅为历史记录，不描述 2026-12-26 当前运行代理状态。七项主线与 smartdns/miniupnpd 的边界以顶部最新状态及 `docs/DESIGN.md` 为准。
- **历史 guarded-save 实现记录（legacy）：** init 已改：`--recover` 失败时在 `boot()` 内 recover-only 同步重试，成功后才注册 runtime watchdog，防止 runtime reload 与 boot recovery 并发。`START=18` 仅作排序；固定 procd `60fdbf00e924fff0a510c4ec31c520d35e69bfe1` 的 `rcS.c` 串行启动且 boot 无 task timeout 已只读核对。仅证明设计依据，真实 procd 未跑；不证明当前直接保存会自动恢复。
- 心跳已实现待验收：`/tmp/r3g-ui/watchdog.json` version/pid/instance/sequence/updated_ms；0600、严格 JSON、有界读取；独立 POSIX `fcntl` lease 验证拥有者 PID；3 秒 freshness、2.5 秒最大 sequence 推进探测。watchdog 只描述自身进程健康，不为直接保存提供 pending/90 秒回滚门槛；旧 pending/恢复不推进 ready 心跳的描述属于历史 guarded-save 语义。`config_set` 的直接 UCI/service apply、失败副作用和目标健康仍需按新合同实际复核，不以旧 mock 结果宣称通过。
- 已修复集成发现的 lock 泄漏/匿名 flock 身份漏洞/unused status helper；新增 `<time.h>` 暴露的旧 timezone 局部名遮蔽已更名，实际完整链接重新通过。
- 只读网络超时默认/CI pinned fetch/download 已统一 attempts=0，可取消持续退避；单次尝试超时及 workflow/build 总时限仍作为取消边界；认证、校验、编译、未知错误不重试。构建代理改 `prepare.sh`、`build.sh`、`host.sh`、build workflow 和 `test_build.py`，未改固定源。
- 较早的 2026-12-23 主代理快照曾运行 Node/Python 和 Windows 核心检查；旧快照计数与当前源码不一致。2026-12-25 的完整 Node/Python 结果也已因后续改动过期，最终权威结果需等当前主线集成后重跑。此前日志仍按各自快照解释，均不是 Linux/固件证据。
- 主代理新增 config_set 源码编排故障测试，覆盖解锁探测、重取锁失败/竞争、新配置重新 prepare、终检拒绝的无快照/提交/服务副作用；补单调毫秒边界，拒绝溢出；最终健康复核移至令牌生成后、紧邻快照前。
- 隔离驱动的 idle-only pending/expiry 竞态修复及 21 个心跳故障场景属于旧 guarded-save 快照；在当前直接保存合同下不作为配置保存通过证据。心跳文件/权限/FIFO/PID/实例/序列边界仍需独立 Linux 验收；Linux 真实执行仍未完成。
- 当前 MIPS 完整八源真实库静态链接通过：**384432 字节**，SHA-256 `a1c143e195bfac0de89ac11055ad75cbac5ea0ac1afadc11c142e052f9d273ac`；报告 `build/mips-link-check/20261223T133708075-afc40979/result.json`。未执行，非 firmware/SDK/真机证据。
- 全量语法/编码完成：**59** 文本、**6** Python、**11** 嵌入 Python、**10** JS、**7** Shell（另 **3** Dash）、**2** JSON、**2** workflow/**8** run、**6** fixture Shell、**2** PowerShell AST；**11** Markdown/**27** 本地链接路径通过。仅解析、未执行部署/工作流；记录 `build/validation/20261223T-final-gates/syntax.json`。最终 MIPS 产物及其所有输入哈希仍匹配。
- 现有 WSL 命令只提示未安装；Docker/Podman/VM 工具未找到。无 Linux runner、无仓库授权、无硬件，后续 Linux native/sanitizer/chroot/procd/full LEDE 阻断依然存在。

### 当时的接续清单（历史）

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

## 旧快照的交付与后续（历史）

- 当前本地收尾状态与结果以本文件顶部及 `docs/VALIDATION.md` 为准；历史计数不沿用。
- 用户提供 GitHub 仓库/执行 Actions 后才可得到 Linux native/sanitizer/chroot 与完整 LEDE make 证据；没有授权不发布。
- 旧快照的 boot 只记日志/无健康门槛两项实现缺口已经补齐，但仍是未通过 Linux/procd 故障验收的发布阻断，不能因 mock 测试通过而关闭。
- 当前浏览器在演示概览，tab `tab_12accbe7-be1e-445e-ac28-1beb64b27cf0`；后台预览 `PORT=8089`。本轮没有生成固件、发布 GitHub 或执行设备命令，不能称安全可刷。

## 本机工具说明

Node 不在 PATH；本机现有 Node/Python/Zig 在 `C:\Users\Administrator\AppData\Local\Temp\opencode\r3g-tools`。正式 Linux/Actions 入口不依赖该路径。

压缩前已通过现有 OpenCode CLI 实际 POST `/api/session/<ID>/compact`，返回 `type=compaction`、`delivery=steer`，表明请求已接受；没有把 prose 中的 `/compact` 当作实际压缩。当前会话已经收到压缩检查点。

已完成代理：配置 `ses_d5df0ac88ffemzt38mglcnc4dZ`；构建 `ses_d5df0ab4bffe6p4uA0bL3dj1BE`；前端接续 `ses_d5dd58df1ffeWxMTFQidkB13Oc`（旧代理也最终交还，均停止）；后端 `ses_d5df0ab42ffeMHT4TnNkAspJGh`。无需轮询或重启任务。

本轮代理均完成：心跳 C `ses_d5ced32c6ffeZNHvuhKSDpzMnB`；文档 `ses_d5ced3178ffebymc2fmVXVmeA8`；隔离驱动 `ses_d5ced3274ffeTWUZG9cAJ1nXqz`。不需轮询、重启或继续委派同一工作。
