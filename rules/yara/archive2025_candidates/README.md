# 2025 静态特征候选

## R16 第二包代码特征复核

从 `Malware2025_2` 上轮完整检查未命中的文件中提取了 11 组代码特征，对应 9 条 PE 和 2 条脚本 YARA，以及 11 条静态 Sigma。本目录共 99 条 YARA。显式配置 `archive2025_candidates` 共加载 488 条 YARA 和 194 条静态 Sigma。默认配置和运行时规则保持不变。

每条规则都要求多项特征同时存在。例如，邮件键盘记录候选需要键盘钩子、按键事件、截屏、邮件凭据和附件等标记。普通浏览器数据库、系统管理命令、单个调试接口和文件名均不足以命中。元数据中的零基编号指向参与开发的原件，标签仍为 `unknown`。两种引擎使用相同的特征设计，配对命中只能用于复核，不能独立证明发生了信息窃取或进程注入。

维护时请运行 `python -m experiments.build_archive2025_sigma` 重新生成配套规则，并运行 `backend/tests/test_archive2025_r16.py`。实测 YARA-X 在合并配置中可能让共享字面量受到另一条规则的大小限制。保留 PE 规则在脚本之前的顺序，并保留与 `multiformat/scripts.yar` 写法不同的 `BCDEdit` 大小写不敏感匹配。测试覆盖 128 KiB 和 1 MiB 两侧、逐项移除必要特征及正常软件常见组合。

## R15 配置与计数

合并上游 `7e7774b` 后，`archive2025_candidates` 显式配置包含 477 条 YARA、183 条静态 Sigma、93 条 API、21 条 HTTP 和 81 条 Sysmon 规则。本目录有 88 条 YARA 候选。默认 public 配置不加载本目录。

R14b 和 R15 合计补充 12 对非哈希静态规则，覆盖 PDF 链接群、编码邮箱验证页、提单登录页、账户信息收集脚本、无线网络报告邮件模板，以及两类 PE 文件的组合特征。每对规则共用特征定义，静态 Sigma 独立执行。二者同时命中一份文件只计一次，不能当作两份独立的恶意性证据。

使用 `python -m experiments.build_archive2025_sigma` 从候选规则重建静态特征和清单。运行 `python -m pytest backend/tests/test_archive2025_r14.py backend/tests/test_archive2025_r15.py` 检查无害正例、关键字缺失、链接重复次数和格式边界。

两轮分别以 19 和 11 份开发原件核实规则条件。在隔离客体中只读扫描父文件和受限容器视图。统计时分别报告完整检查命中、完整检查未命中和处理缺口，过滤身份哈希及信息性规则。两包标签为 unknown，不能据此计算准确率、精确率或召回率。

## 历史记录

R13：新增三类 PDF 跳转/生成器/链接结构变体 YARA，并新增三条独立静态 Sigma。完整 opt-in 配置为452 YARA、171静态 Sigma，原有93 API、21 HTTP、74 Sysmon保持原验证状态。397项本地回归通过，94项指定原件配对命中（其中一项保留Flate比例上限缺口），56份有限良性对照无有效告警，72个教材文件检查完成。首批10000份合并复测完成：观察到的去重命中3981，完整检查去重命中3885，新增观察命中460，仍有132项检查缺口。结果见 artifacts/yara2025/r13-append-only-results.json。旧449/168规则证据仅在源码、配方和原件摘要不变且14项全配置对照相等后复用，新3/3规则重新扫描父文件及受支持有界视图；不作为452条全量重新计时。未达到80%目标，未进入下一批；匹配率不等于准确率，剩余未命中项仍需依据审阅。

R12 当前配置为 **449 YARA、168 静态 Sigma、93 API、21 HTTP、74 Sysmon**。本轮集中新增 **24 条非哈希 YARA、24 条独立静态 Sigma 和 9 条 HTTP 行为候选**；其中 18 条 YARA 组合由项目编写，6 条由公开标记改写并保留作者、来源和 GPL-2.0 声明。本目录共 73 条候选，含 64 条项目规则和 9 条公开派生规则。构建源为 `experiments/archive2025_r12_specs.json` 与相应构建器。

392 项相关回归通过；84 项指定原件 YARA/Sigma 配对和 56 份良性对照通过，后者未出现有效告警。72 项教材父文件回归完成，Lab19-03.pdf 的辅助 Flate 数据缺口仍明确保留。HTTP/API/Sysmon 候选尚无真实样本行为日志验证，不能将静态能力或合成日志当作已发生的行为。

R11 后剩余 6,514 项已完成一次有界结构补查，记录摘要 `dc8d0cda7fa57575d2a732a8f6258a8ec26406ac40d0bed689c82d1cfbf9bacb`。记录齐全不代表全部存在可靠恶意特征；普通论坛、WordPress、厂商登录模板、运行库或压缩器标识不直接写成通杀恶意规则。

本轮采用明确标记的追加规则测量：先验证 687 项旧资产及旧规则元数据、静态配方不变，再用 28 项输入比较完整配置与“旧规则＋新增规则”的各视图证据是否相同。随后对同一批 10,000 个输入新测 24 条 YARA 和 24 条 Sigma，并按摘要一致的原件复用旧 425/144 结果。旧检查缺口不会被清除。这不是一次新跑 449 条规则的性能测试；最终交并、增量与未解决清单以本地 `artifacts/yara2025/r12-append-only-results.json` 为准，不能提前声称达到 80% 或把匹配率称为准确率。

以下 R11 及更早内容保留为历史阶段记录。

R11 当前 opt-in 配置为 **425 YARA、144 静态 Sigma、93 API、12 HTTP、74 Sysmon**。本目录包含 49 条非哈希候选，其中 46 条由本项目编写，3 条基于公开标记改写并保留 GPL-2.0 来源；静态 Sigma 共 53 条（含旧四条 batch 配对）。本轮增加 11 组候选（8 组本项目规则、3 组有来源的公开派生规则），不是将公开规则冒充原创。349 项相关本地回归通过；完整版本、原件验收、良性对照及统一扫描以 `artifacts/yara2025/r11-test-plan.json` 和相应结果为准。

全部 7,910 份未命中项已有逐文件结构观测记录，并补查了 453 份 CLR/ELF 符号和公开规则参考。**完整审阅范围不等于每份均有可靠恶意检测规则**，仍无可靠特征的条目保留缺口。新增规则包含凭据收集、远程协议/持久化、Linux 协议标记，以及依据 AhnLab、Trend Micro 资料和本地原件布局编写的 PDF 跳转规则。单纯 CMS 路径、SQLite、常见 API、加壳标记或普通登录表单不作为恶意结论。

扫描辅助模块增加受限的 ZIP/GZIP 内存内视图及 PDF Flate 静态规范化；不渲染、不运行样本，不尝试未知密码。Sigma 采用必要字面量的逻辑短路，尚未计算的字段仍为未知。原始字节扫描、辅助解析缺口、单文件超时和整轮终止分别记录。教材 Lab19-03.pdf 的异常 Flate 数据保留为辅助解析缺口，不能据此伪造完整解码或行为证据。

上轮冻结版本 `4c10d89214738136` 在同一首批万份中，YARA 命中 2,090、静态 Sigma 命中 2,080、交集 2,080，合并为 **2,090（20.90%）**。新增版本尚须统一复测，不能将两者直接相加，也不能把匹配率当准确率。上轮 49 项指定原件配对、49 份良性对照（包括 19 份经微软签名验证的组件）以及 72 个教材文件静态检查属于历史验收；教材记录不等于逐文件独立 Sigma 或真实行为验收。

本轮在 R9 之后集中新增共享文件诱饵、记录文件与远程线程能力、3 组活动端点凭据表单等五类规则，并移除了两条规则对构建机路径/诊断文案的依赖。泛化检查扩展到 VB 报告协议变体、精简日志的网络客户端和九份隐藏投放脚本原件。扫描采用同一冻结版本处理首批万份，不在扫描中替换规则，也不为每几条规则重新做整批扫描。完整匹配率、丢失匹配和处理缺口以本次最终导出为准，目标 80% 不是已确认的准确率。

8,111 份未命中元数据的 788 组已做有界特征筛选，319 份有额外结构上下文。可据证据表达的规则改动已集中完成；**不能声称所有样本都有可靠检测规则或所有行为已经观测到**。共享库/普通表单/外链、未充分解析或不透明内容的缺口单列于 `artifacts/yara2025/consolidated-rule-review-ledger.json`。组内含有一个规则开发原件，不表示该组全部文件会命中。实际行为验证仍需要真实日志，不能伪造运行事件。

上下文补查的一份宿主报告副本曾被宿主防护拦截，已清理；原始报告留在客体，只导出白名单结构信息，未关闭防护、未放行报告、未运行样本。当前流程和检查证据分别位于本地 `WORK_STATE.json`、`consolidated-validation-verified.json`。本批结果完成后由只读取元数据的脚本汇总到 `consolidated-results.json`，未完成时不生成最终匹配率或准确率。

R9 本地集中整理：8,111 份未命中特征已全部导出并核验唯一索引、原件摘要、总数和导出摘要，分为 788 组，无记录的处理缺口。本轮新增九条非哈希 YARA 及九条独立静态 Sigma，另加两条 API、一条 HTTP 和一条 Sysmon 行为候选；对应源码为 `zzzz_bulk_features_r9.yar`。当前完整 opt-in 配置为 409 YARA、128 静态 Sigma、88 API、7 HTTP、73 Sysmon；当前候选目录分别为 33、37、15、7、5 条，其中静态 Sigma 包含旧四条 batch 的配对，不等于全部都是新增 YARA。

九类新增特征为 `ClientKeylogPasswords`（1707）、`PsiXCollectorArtifacts`（1742）、`User32BatchPolicyStage`（6491）、`TermServiceWinsArtifacts`（9303）、`OptimOleIframeArtifacts`（184）、`IotMultiEndpointBundle`（1510）、`PhpSpyCommandConsole`（3986）、`XiaodiAttachedTemplate`（489）、`SvchostDropPathScript`（1523），名称均带 `Archive_Feature_` 前缀。333 项相关回归检查通过，包括字面量/导入删去、PE 节守卫、相近良性片段、同进程 API 和实际日志字段条件。完整文字组合目前各只在一份开发元数据中观察到，泛化能力未证实。

R9 隔离验证现已通过：此前传输和启动操作曾被自动审批服务的额度错误拦截，恢复后重新确认离线隔离并核对源码包摘要，才启动验证，没有绕过审批。完整 opt-in 配置的客体摘要为 `88b78a6b364b28c3`；30 项指定原件配对检查（含本轮九类）全部由 YARA 和独立静态 Sigma 命中，30 份良性对照无有效告警，72 个教材文件静态检查完成。它们是开发原件与有限对照验证，不是独立确认的整包准确率，也没有证明九类规则的泛化能力。

R9 没有新的整批扫描结果或准确率，不能将元数据文字支持数冒充 YARA/Sigma 命中。验证源码已冻结，入口为本地 `artifacts/yara2025/r9-validation-launch.sh`；它只启动验证，不自动整批复扫。候选规则和最新状态已打包到 `AegisAV_R9_Candidate_Rules_Review.zip`，不含原始样本，也不是完整应用安装包。整批复扫仍暂停，剩余特征审阅和真实行为日志缺口单列保留。

最新流程调整（R8）：按用户要求集中补规则后再统一扫描，R7 复扫已在 926 份保存断点并停止，结果摘要已验证，未扫描下一批。当前只对首批未命中的全部 8,111 份建立可恢复的静态特征缓存：复用 344 份已核实原件身份的旧元数据，其余 7,767 份各读取一次，按能力、格式及结构归类。缓存和聚类不是检测规则或恶意标签；旧有有界元数据不能证明未记录的特征不存在。补写期间只做必要原件小范围检查，集中完成规则和良性/教材检查后，才冻结一版做同批完整复测。元数据任务不会自动启动全量复扫。

R8 仍共享单核 10% 配额，宿主不解包、不运行样本，介质只读且 noexec，网络和共享禁用。静态元数据缓存只保存有限文字、导入/节信息、PDF 标记和原件摘要，不保存原始样本。状态和流程凭据见本地 `artifacts/yara2025/bulk-review-controller-state.json`、`WORK_STATE.json` 和 `r8-bulk-workflow-receipt.json`。需要逐类解释无依据、加壳、格式限制和真实行为日志缺口；不能把匹配目标写成准确率或保证全部检测。

2026-12-22 最新进展：第一包前 10,000 份已完成统一 392 YARA / 111 静态 Sigma 扫描，YARA 命中 1,889、静态 Sigma 命中 1,879，去重合计 1,889（18.89%），无处理缺口。低于 80% 后已停在这一批，未开始下一批；结果摘要和导出 SHA-256 保存在本地 `artifacts/yara2025/r6-first-batch-completed-receipt.json`。

本轮根据当前批未命中队列增加八条非哈希 YARA 及八条独立静态 Sigma：`BlackshadesReportArtifacts`、`OnionCommandClient`、`BbcctNetworkCleanup`、`UserFormTempStage`、`DatopMacroCampaign`、`PirateInjectorArtifacts`、`WorkContextPowerShellStage`、`TelemetryFodhelperStage`（均带 `Archive_Feature_` 前缀）。对应开发原件索引分别为 8140、529、1873、1501、6917、2744、1223、6533。还增加三条 API 调用组合候选及一条 Sysmon 进程候选，均没有真实行为日志验证。新规则源码为 `zzz_missed_features_r7.yar`；当前候选 YARA 总数 24，完整 opt-in 配置为 400 YARA、119 静态 Sigma、86 API Sigma、6 HTTP Sigma 和 72 Sysmon Sigma。下面十六条表格及 R1–R6 数字保留为历史阶段记录。

R7 新增规则的无害对照包括每项必要字面量/导入的删去测试、OLE 文件头偏移检查、普通管理/浏览器/宏片段反例和同进程日志条件检查；309 项相关回归通过。隔离原件与良性/教材检查及同批完整复测独立记录，不能把编译或合成检查写成真实样本覆盖率，也不能把这 256 份新审阅开发文件当作独立验证集。

R7 隔离检查已通过：21 项指定原件配对（含本轮新增八类）均由 YARA 和独立静态 Sigma 命中，30 份良性对照无有效告警，72 个教材文件静态扫描完成。完整配置客体摘要 `81ebaeecff417031`，同一首批万份复测已启动，仍使用合计单核 10% 的扫描/特征审阅限额。验证与启动凭据保存在 `artifacts/yara2025/r7-admission-and-rescan-receipt.json`；整批新增命中及独立误报率仍待各自结果，不能提前声称达到 80%。

本目录按 `Malware2025_1` 的原件静态特征人工整理，yarGen 仅用于辅助筛选。规则不以输入文件名、整文件摘要、导入哈希或精确文件大小作为检测条件。PDB 字符串指文件内容中的调试路径，并非输入文件名。

验收同时要求 YARA 与 Sigma。本目录现有十六条非哈希候选 YARA。静态 Sigma 独立解析明文、PE 头、节表和命名或已知 Winsock 序号导入，不调用 YARA 产生事件。首轮三条与表单类规则的两包配对复扫已完成，比原基线新增 11,499 个匹配文件；这不是独立准确率。根据用户“先集中写更多规则再统一跑”的要求，R4 小批次已暂停并保存 624 项断点；最新十二条新规则与旧四条 batch 的独立 Sigma 配对合为 R5 一轮复扫，版本和结果分别记录。

行为 Sigma 依据已观察的导入能力提出待验证调用组合，要求真实的同进程 API 日志。它们没有真实运行日志验证；静态导入、YARA 命中和合成日志都不能证明样本确实执行了这些行为。完整逐文件清单分别列出两类规则、所需日志、验证状态和具体缺口。

| 规则 | 特征组合 | 开发原件索引 |
| --- | --- | --- |
| `Archive_Feature_ObfuscatedServiceDropper` | 至少两个反向 API 字符串片段，以及临时文件、写文件、进程和服务相关导入 | 8 |
| `Archive_Feature_LoaderRepacker` | 泛化的项目调试路径，以及 x64、令牌、会话和进程相关导入 | 14 |
| `Archive_Feature_VuwPackedPE` | Vuw 调试路径，以及固件、管道、位图和消息时间相关导入 | 2 |
| `Archive_Feature_FrontierFormLure` | 具体活动域名、品牌链接、密码标签绑定、表单字段和第三方 POST 接口 | 150 |
| `Archive_Feature_PowerShellKeylogMail` | PowerShell 互操作、键盘状态接口、记录文件和邮件附件命令 | 14400 |
| `Archive_Feature_SaintgangCollection` | 托管项目、凭据收集输出、暂存目录和两个活动端点 | 55798 |
| `Archive_Feature_ExternalMhtmlOleCampaign` | 外部 OLE 关系、MHTML 目标与具体活动主机 | 31992 |
| `Archive_Feature_AjaxCredentialPost` | 实际观察的 POST 目标、凭据字段绑定、错误文案和品牌图像路径 | 18008 |
| `Archive_Feature_NdswHttpClient` | 多个原件共有的 ndsw 门控、HttpClient 注入框架和请求对象 | 2025_1/29296、35329 |
| `Archive_Feature_DefenderDisableBatch` | 提权脚本、多项排除、关闭扫描和防火墙命令的组合 | 2025_1/57373 |
| `Archive_Feature_MacroStartupDllStage` | Word 启动目录、分段 DLL 暂存及声明的 Shell 接口 | 2025_1/53375 |
| `Archive_Feature_XllMediaStager` | XLL 项目、媒体暂存/对话框特征及下载和 Shell 导入 | 2025_1/7880、6848 |
| `Archive_Feature_MailUpgradeFields` | 邮箱升级表单端点、两项字段名、隐藏身份和密码布局 | 2025_1/14866、1700 |
| `Archive_Feature_IndoWebShell` | PHP 控制台品牌、输入、命令接口、配置凭据提取和通知端点 | 2025_2/27230 |
| `Archive_Feature_FarmtechCredentialPost` | 活动端点、凭据 POST 绑定、表单和跳转组合 | 2025_2/5697 |
| `Archive_Feature_ExternalOleDocCampaign` | 外部 OLE 文档关系及活动目标 | 2025_2/586 |

导入表说明程序引用了哪些接口，不代表观察到这些接口被调用；项目路径和特征匹配也不能独立确认恶意家族。原件标签暂为 unknown，ClamAV 告警仅作辅助证据。Vuw 规则尤其偏向窄范围特征识别，泛化能力尚未证实。

规则保留在候选区，默认 public 配置不加载。可在已有隔离 Ubuntu 实验机中显式设置 `AEGISAV_RULE_PROFILE=archive2025_candidates`。该配置整合 multiformat 的 372 条规则、此前基线使用的 4 条 batch 候选及本目录 16 条，共 392 条，避免丢失原基线的候选识别能力；旧反馈目录中已知误报的宽泛 PDF 规则仍不加载。不要复用其他配置的编译包；应按当前配置重新生成并核验摘要。规则数不是样本检出数。

首轮原件复核、良性对照及教材回归报告保存在本地忽略目录 `artifacts/yara2025/candidate-r1-validation.json`。全部已经分析过的首批 16 个文件均属于开发数据，不能用它们宣称独立准确率。全量基线保持原冻结版本，与本目录候选分别记录；独立确认与更有代表性的良性测试完成后再决定是否默认纳入。

yarGen 原始草稿中包含 CRT、Windows 资源和 PortableApps 标识，未直接采用。官方良性字符串库与本地已验证签名的良性文件可辅助过滤，但过滤不等于零误报证明。非 PE 漏检文件仍需分别检查脚本、文档和容器特征，不能套用这些 PE 规则。

Sigma 配置可用 `python -m aegisav.course_sigma_cli --profile archive2025_candidates validate` 校验，包含 111 条静态规则、83 条 API 规则、6 条 HTTP 请求规则和 71 条 Sysmon 规则。候选部分为 20 条静态、10 条 API、6 条 HTTP 和 3 条 Sysmon：其中包含对旧四条 batch YARA 的 Sigma 补齐，不能都算作新增 YARA。原件的 `static` 命令必须在已有隔离 Ubuntu 客体使用；`runtime` 命令只读取 JSON 日志。构建器为 `python -m experiments.build_archive2025_sigma`，原始文件不会作为测试数据提交仓库。

R5 先集中检查两包共 768 份未命中文件的有限特征，均为开发数据。两包分别完成原件及开发子集配对、30 份良性对照和 72 个教材文件检查；21 项指定原件检查均通过，报告为本地 `artifacts/yara2025/Malware2025_1-batch-r5-validation.json` 和第二包同名报告。行为候选仅通过合成日志检查，全部真实行为验证仍未完成。ndsw 候选暂缺与实际浏览器 DOM/网络调用绑定的行为规则，不能把网页里的字面量当作运行日志。

性能调整仅在文字条件已按三值逻辑确定排除匹配时跳过未测守卫；被跳过的守卫不记录成“已确认不存在”。顺序扫描器复用经过交替输入检查。小规模旧/新静态解析器计时未证明明显 CPU 改善，不能据此承诺整库加速倍数；本次主要通过集中规则后统一复扫减少重复遍历。

当前流程已按用户最新要求切换为万份批次：同时加载完整 392 条 YARA 与 111 条独立静态 Sigma，每包每批 10,000 个，末批为 5,536 个。旧 R5 在 13,244 项保存断点。历史不同冻结版本的已知匹配并集为 16,587，第一包前万份为 1,889；它们是尚未完成统一全规则复测的匹配下限。

每批分别报告所有 YARA、非哈希 YARA、静态 Sigma 和两者去重文件数。80% 门槛使用排除纯哈希和辅助/教学信息规则后的特征匹配文件数，分母是整批文件总数；处理缺口不会被排出分母或当成良性，而且会阻止推进。低于门槛时停在当前批，检查原件和未命中队列、补可靠规则、通过良性对照，再用新的冻结版本复测同批。没有真实标签时不能把这一门槛称为准确率，不能为凑门槛把普通网页或软件标成恶意。API、HTTP 和 Sysmon 行为规则仍需真实日志，不对文件字节伪造运行事件。

最新四类原件与三类旧 batch 原件配对通过，30 份良性对照和 72 个教材文件未新增匹配，见本地 `artifacts/yara2025/missed-r4-validation.json`。PokerDnsScreen 在两个 2025 基线没有原件命中，本轮仅完成无害特征对照，不能声称已完成其原件验证。键盘和托管调用行为候选仅根据静态接口或方法名提出；HTTP 规则仅根据实际观察的表单或关系目标提出。全部行为候选仍缺少真实日志验证，不代表攻击成功。

静态解析只为旧网络候选补入 connect、recv、send 三个已知 Winsock 序号名称，其他未知序号不推断；兼容性依据为 [YARA 的 PE 序号名称表](https://github.com/VirusTotal/yara/blob/master/libyara/modules/pe/pe_utils.c)。这项解析不调用 YARA 扫描器，也不加载目标程序。

Frontier 活动新增的静态 YARA/Sigma 在原件上命中，30 份良性对照及 72 个教材文件未新增匹配，报告为 `artifacts/yara2025/web-r3-validation.json`。这仅是活动特征识别，不证明账号数据已被提交或窃取。对应 HTTP Sigma 要求同一实际请求的目的主机、路径、来源主机和两个已观察表单字段名称同时成立，不能用静态页面代替行为日志；真实请求验证仍待提供。

`python -m aegisav.course_sigma_cli --profile archive2025_candidates web existing.har.json --output artifacts/web-result.json` 读取已有 HAR 1.2 的请求子集，不访问网址、不执行页面。适配器只输出方法、主机、路径、来源主机及字段名称，不输出 Cookie、认证头、查询参数值或表单字段值。缺少 Referer 或结构化 `postData.params` 时保留不完整状态，不把无法判定当作干净。实际日志来源真实性及提交是否成功不由此适配器证明。[HAR 1.2 参考规范](https://github.com/ahmadnassri/har-spec/blob/master/versions/1.2.md)。
