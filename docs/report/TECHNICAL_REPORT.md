# AegisAV多引擎静态检测系统技术报告

## 摘要

AegisAV是面向课程实验与研究的**多格式静态检测与离线行为证据平台**：对PE、PDF与通用文件做只读静态分析，不加载、不执行样本。系统由Web工作台、FastAPI接口、隔离扫描进程、SQLite持久化、六个静态检测模块、离线Sysmon/Sigma行为回放、评测证据审核和隔离Ubuntu课程归档批处理组成。

- **检测规模与告警**：2025-2归档30.83GB、65,536个顶层条目，展开为146,220个叶文件（去重127,243个唯一SHA-256），另有433个容器、8条归档错误、12条成员读取错误，共146,673条记录；叶文件融合告警49,594（33.92%），顶层条目告警49,579（75.65%），96,599个未告警，27个融合判定不完整（0.0185%）。
- **引擎与融合**：YARA-X匹配34,406（有效风险特征34,319）、ClamAV匹配37,561（121条超时）、LightGBM在23,471个适用PE中匹配22,422（适用内95.53%）、静态Sigma命中30,706（仅特征，不触发融合），SHA-256与模糊哈希均为0命中。三引擎风险信号OR：仅YARA-X告警8,795、仅ClamAV2,474、仅LightGBM3,232，合计14,501（占告警29.24%）；去掉ClamAV后告警47,120（−2,474，−4.99%）。
- **覆盖与性能**：301条记录检查不完整（283叶+18容器），其中256个叶文件已由其他引擎告警，27个无阳性且判定不完整；121条ClamAV超时、167个文件超16MiB模糊哈希弃权、160个超大PE候选不适用LightGBM。4线程扫描44,526秒（约12小时22分），吞吐3.284叶文件/秒，ClamAV占引擎累计耗时76.58%。
- **准确率、误报率、漏报率**：历史带标签R7（286个来源对照+10个操作性恶意代理，2个unknown排除）的描述性结果：通用五引擎ORRecall90%、FPR1.7483%、Precision64.29%、F1=0.75；冻结Win64/通用回退OR信号Recall90%、FPR0.3497%、Precision90%、F1=0.90；ClamAVRecall40%、FPR0%；SHA-256/TLSH/SSDeep/YARA-X均为0检出；仅以最终裁决malicious为检出时Recall0%。另有49份六引擎正常对照0告警（单侧95%上界5.93%）。
- **总体判断**：工程、覆盖统计与可复算性证据充分；独立、有代表性的准确率/低误报结论仍不成立，不能宣称已达低误报或高召回。

---

## 1.项目背景与目标

### 1.1背景

课程要求四人小组开发杀毒软件：自编课程YARA/Sigma规则、整合公开规则、对真实VirusShare样本与良性文件评测，并提交技术报告与用户手册。AegisAV据此采用“多引擎静态检测+证据可解释+可复算发布+离线行为证据”的路线：真实恶意样本只在授权隔离虚拟机内只读处理，日常主机只处理良性文件和无害夹具。

### 1.2设计目标

|目标|实现方式|
|---|---|
|多引擎、可解释|六个静态引擎（SHA-256、模糊哈希、YARA-X、静态Sigma、ClamAV、LightGBM）分别给出状态、版本、证据、耗时与风险信号；融合策略evidence-or-v1显式定义|
|可靠性|每文件独立扫描进程、超时与取消（终止进程树）、有界队列、幂等键、SQLite持久化与重启恢复|
|本地安全|仅绑定127.0.0.1；回环/同源校验、本机访问密钥+HttpOnly会话Cookie、CSP与安全响应头、私有目录ACL|
|可评测、可复算|去标识逐行明细、原始记录JSONL、核验回执与SHA256SUMS、审计脚本quality/audit_members.py|
|多格式与规则分档|默认PE、PDF，可选通用格式；YARA五档配置（public→archive2025_candidates）；静态Sigma与运行时Sigma分开|
|行为证据|离线回放SysmonXML/规范JSON/WinlogbeatJSONL；Sigma子集匹配、进程链与跨事件关联；仅按日志声明的精确SHA-256关联静态报告|

### 1.3非目标与边界

- 只做静态分析：不加载、不执行待扫描文件，不是实时防护、自动隔离清除或动态沙箱。
- 本地单用户使用，不开放公网、不作为多用户托管服务。
- 真实恶意PE只在既有隔离UbuntuVM内处理，不搬到日常Windows/WSL主机，不执行。
- 公开仓库不附带私有模型、样本、报告数据库、便携ZIP与VM；结果包不含样本本体。
- 告警只产生“需复核（suspicious）”；仅经审定来源的精确哈希命中可直接支持malicious/benign裁决。

### 1.4版本与交付状态

|对象|状态（依据仓库README，2026-12-31）|说明|
|---|---|---|
|main源码|提交e7579b2；pyproject.toml版本字段0.2.0|含多引擎平台、Web工作台、课程CLI、行为分析、评测审核与后续优化|
|Windows便携ZIP0.2.0|保留的稳定便携基线|内置Python与构建后的前端；新课程CLI、PDF/多格式档、archive2025_candidates等未自动回填该包|
|Windows便携ZIP0.2.1rc1|独立发布候选（原生SSDeep）|不是正式0.2.1，未覆盖稳定包|
|2025-2结果包|2026-12-31发布|扫描提交94688cb，仅含2025-2，不含2025-1|
|2026-12-30结果包|已发布在docs/results/2026-12-30/|教材72、正常对照49、2023、2024、额外5份样本；本报告仅作参照对比|
|良性样本结果包|运行标识project-benign-20261231-010254（UTC2026-12-30T17:02–17:08）|project-benign-20261231-010254-selected21；21个官方发布良性PE经普通HTTP接口重扫；五静态模块、不含课程静态Sigma；扫描提交3d13feb，ClamAV库28226|

---

## 2.系统总体设计

### 2.1架构总览

```mermaid
flowchart TB
    UI["Web静态前端<br/>Next.js16.4.6/React19"] --> AUTH["回环/同源/HttpOnly会话"]
    AUTH --> API["FastAPI0.124"]
    API --> TASK["有界静态任务队列<br/>幂等键·截止时间·取消"]
    TASK --> CHILD["受监护扫描子进程<br/>WindowsJobObject/Linuxrlimit"]
    CHILD --> HASH["SHA-256+模糊哈希TLSH/SSDeep"]
    CHILD --> YARA["YARA-X规则档"]
    CHILD --> SIGMA["静态Sigma文件特征"]
    CHILD --> CLAM["ClamAVsidecar127.0.0.1:3310"]
    CHILD --> ML["LightGBMEMBER2024独立子进程"]
    HASH --> OR["融合evidence-or-v1"]
    YARA --> OR
    CLAM --> OR
    ML --> OR
    OR --> DB["私有任务SQLite"]
    API --> BEHAV["受限行为解析子进程"]
    BEHAV --> BSIGMA["Sigma子集/进程链/跨事件关联"]
    BSIGMA --> BDB["私有行为SQLite"]
    DB --> LINK["按日志声明的精确SHA-256关联"]
    BDB --> LINK
    LINK --> UI
    API --> EVAL["私有评测证据目录"]
```


### 2.2模块划分（仓库实测）

|位置|主要内容|规模（约）|
|---|---|---|
|backend/aegisav/|扫描器、融合、隔离进程、任务与存储、API、行为分析、评测审核、各引擎适配器、课程静态Sigma、PDF视图、哈希查询、教学报告等|51个Python模块，约7,700行|
|backend/tests/|无害夹具与自动化回归|128个文件，其中125个test_*.py|
|frontend/|Next.js16.4.6/React19.3/TypeScript7静态前端（深色主题）|8个页面路由（工作台/、/dashboard、/tasks、/assets、/behavior、/statistics、/report、/linen重定向）、14个组件|
|rules/yara/|公开246条+course90+report_candidates12+multiformat51+batch_candidates4+archive2025_candidates192+辅助malware2025_2_candidates5等，附metadata.json|601个唯一规则ID|
|rules/sigma/|运行时Sigma（公开24条：22条项目自编+2条SigmaHQ；另有course16、report_candidates15、textbook_*、archive2025_*）与静态Sigma（static_course91+archive2025_static196）|486个YAML|
|rules/hashes.json|经审定的精确参考哈希库|4条StealC记录（2条带TLSH/SSDeep指纹）|
|course-runtime/|隔离Ubuntu课程批处理（scan.py、queue_scan.py、preflight.py、guest-job.sh、four.sh、reports.py等）|—|
|experiments/|评测、构建、规则生成与诊断工具（serve_local.py、build_archive2025_sigma.py、backup_task_database.py等）|—|
|quality/、docs/|课程范围、规则准入、证据审核；现行文档与2026-12-30/2026-12-31发布数据|—|

### 2.3静态扫描流程

1. **接入与校验**：仅回环访问；/v1/*需Authorization:Bearer本地访问密钥或8小时HttpOnly会话Cookie（Cookie写操作需同源Origin）。上传受并发信号量（默认2，大文件模式1）与字节预算限制。
2. **任务入队**：POST/v1/tasks支持JSON（1–20项base64文件）或application/octet-stream单文件（X-Aegis-Filename）；Idempotency-Key（1–128位ASCII字母、数字及-_.:）同键同指纹返回原任务，同键不同内容返回409。指纹包含有序文件名、大小与SHA-256。
3. **逐文件独立进程**：每文件独立子进程（WindowsJobObject：2GiB提交内存、8个子进程、每进程CPU120秒、KILL_ON_JOB_CLOSE；LinuxRLIMIT_AS2GiB、CPU120秒、fd128、无core），各引擎并行调用。
4. **引擎与融合**：见第3章；返回逐引擎结果、文件分析、融合字段与覆盖状态。
5. **持久化与状态机**：queued→running→completed/completed_with_errors/cancelled/timed_out/failed，重启遗留活动状态标interrupted。SQLite（WAL、synchronous=FULL、PRAGMAuser_version=1、单写连接、5秒busy_timeout）保存任务、报告与事件；上传字节只在内存，不落盘。
6. **幂等与去重**：任务内相同SHA-256复用本任务已成功报告并标注duplicate_of；失败、弃权、超时报告不作为缓存；缓存键包含全部资产版本。
7. **取消与超时**：单文件120秒、任务含排队600秒；取消终止当前受监护进程树，已完成报告保留，未完成文件无阴性结论。

### 2.4行为证据流程

- 输入：非空UTF-8的SysmonXML、标准化JSON或Winlogbeat的SysmonJSON/JSONL；最多4MiB、1,000个事件；上传10秒、解析20秒、受限子进程内存256MiB。
- 规则可映射的logsource：process_creation→1、network_connection→3、driver_load→6、image_load→7、create_remote_thread→8、process_access→10、file_event→11、registry_set→13、pipe_created→17、dns_query→22、process_tampering→25；其他已解析事件（如5、9、12/14、18、23/24/26、255）只作时间线证据或缺口。
- Sigma子集匹配（字符串/布尔逻辑、有限字段，不支持regex与correlation），规则带来源、许可、级别、状态（如experimental）；进程生命周期按“主机+ProcessGuid+时间”关联，PID仅在唯一且显式闭合的生命周期内回退；含跨事件关联（同进程60秒内共同证据）与五类行为链。
- 行为报告存于任务库旁的*.behavior.sqlite3；原始日志不持久化，规范化字段（含命令行）进入私有报告库。仅在日志进程创建事件的Hashes声明与静态报告完全相同的SHA-256时建立log_claimed_sha256关联；日志真实性未验证，不改变静态判定。

### 2.5存储、安全与隔离

|项|设计|
|---|---|
|访问控制|LocalAccess中间件：仅回环（127.0.0.1/localhost/::1）；Origin同源；受保护路径需Bearer或HMAC-SHA256签名会话Cookie（8小时）；Cookie写操作需Origin|
|访问密钥|首次启动生成secrets.token_urlsafe(32)，写入仓库外文件（Windows默认%LOCALAPPDATA%\AegisAV\local-access.key；Linux默认$HOME/.local/share/AegisAV/local-access.key；可用AEGISAV_ACCESS_TOKEN_FILE指定）；不写进前端、URL或日志|
|安全响应头|X-Content-Type-Options:nosniff、Referrer-Policy:no-referrer、严格CSP（default-src'self'、object-src'none'、frame-ancestors'none'等）、受保护响应Cache-Control:no-store|
|便携包私有目录|%LOCALAPPDATA%\AegisAVDesktop，DACL仅当前用户与SYSTEM；要求普通用户（拒绝管理员）、可用内存≥3GiB、磁盘≥512MiB；逐文件SHA-256校验|
|任务存储|默认%LOCALAPPDATA%/AegisAV/tasks.sqlite3（Linux$HOME/.local/share/AegisAV/tasks.sqlite3）或AEGISAV_TASK_DB指定（仓库外）；DB≥352MiB或磁盘<512MiB停止新接纳；单实例文件锁|
|进程隔离|WindowsJobObject（2GiB、8进程、每进程120秒CPU、关闭即杀）；Linuxrlimit与pidfd监护进程组。属资源与故障隔离，不是完整文件系统/网络权限沙箱|
|课程批处理隔离|仅非root用户在隔离Ubuntu运行，aegisav-isolation-check须输出AEGISAV_ISOLATIONPASS...；systemd-run施加CPUQuota（默认30%）、MemoryMax=3G、NoNewPrivileges、PrivateDevices、ProtectSystem=strict、只读挂载、IPAddressDeny=any仅放行回环|

### 2.6主要依赖与版本

|类别|版本|
|---|---|
|运行时|Python3.12（2025-2虚拟机为3.12.3；pyproject.toml要求≥3.12）；Node.js≥20.9（构建）；Next.js16.4.6/React19.3.0/TypeScript7.0.2|
|后端核心|FastAPI0.124.0、uvicorn0.54.0、pydantic2.13.5、pefile2024.8.26、ppdeep20260221、tlsh-python0.1.0、yara-x1.20.0、PyYAML6.0.3|
|ML|lightgbm4.6.0、numpy2.2.6、scikit-learn1.6.1、scipy1.15.3、signify0.7.1（独立ML解释器/环境，外置模型与registry）|
|ClamAV|1.5.5（2025-2病毒库28199；2026-12-30良性样本复测为28226），通过本机回环3310端口的sidecar提供|
|测试|pytest8.4.2、httpx0.28.1、pyzipper0.3.6|

---

## 3.检测引擎与关键技术

### 3.1引擎总览（2025-2配置）

|引擎ID|实现/版本|资产版本（2025-2）|适用范围|是否触发融合|
|---|---|---|---|---|
|sha256|hashlib/SHA-256+审定参考库|279d0104511d2850（4条记录）|所有文件|仅malicious审定命中|
|fuzzy|TLSH（tlsh-python0.1.0）+SSDeep（ppdeep20260221/原生libfuzzy）|279d0104511d2850|≤16MiB（>16MiB按字节预算弃权）|匹配即suspicious|
|yara_x|YARA-X1.20.0，600条规则（595特征/启发式+5条分析提示）|d78f6b9a8113656a|所有文件（含PDFFlate视图）|有效特征匹配为suspicious，仅提示规则不产生风险|
|sigma_static|静态文件特征Sigma，287条（91课程+196归档）|ee2f0907698e034b52b592022458f54af4954cb270adb70f198304935e2a1db7|所有文件（含PDFFlate视图）|**否**（仅记录静态特征）|
|clamav|ClamAV1.5.5，病毒库28199|28199|所有文件|匹配即suspicious|
|lightgbm|LightGBM4.6.0，EMBER2024/v3通用模型，冻结阈值0.5|b3fffbe357…:general|经PE校验且≤16MiB的PE|分数≥阈值即suspicious|

2025-2各引擎的叶文件状态与匹配数见5.2。

### 3.2SHA-256精确参考

- rules/hashes.json仅4条经审定的StealC记录（2条带TLSH/SSDeep指纹），含sha256、verdict、family、source、reviewed_at、label_basis等字段；只有verdict为malicious或benign的审定命中才分别把裁决置为malicious或benign，其余最多suspicious或undetermined。
- 2025-2的127,243个唯一SHA-256无一命中（参考库极小，不能据此认为方法无效）。

### 3.3模糊哈希（TLSH/SSDeep）

- 计算TLSH与SSDeep并与参考库带指纹记录比较，命中产生suspicious证据；超过16MiB按fuzzy_byte_budget弃权（not_applicable），不当作阴性：2025-2共167个（160个pe_candidate+4个ELF+2个HTML+1个DEX）。
- 2025-2无匹配；参考库仅2条带模糊指纹，当前资产下覆盖极低。

### 3.4YARA-X规则引擎

**规则档位（AEGISAV_RULE_PROFILE）与累计规则数：**

|档位|加载目录（累计）|YARA规则数|说明|
|---|---|---:|---|
|public（默认）|rules/yara/*.yar|246|全部为ReversingLabs公开规则（仅重命名声明标识），上游提交e0a0be54…|
|course|+rules/yara/course|336|课程样本特征/身份/教学辅助规则90条|
|report_candidates|+rules/yara/report_candidates|348|报告候选12条|
|multiformat|+rules/yara/multiformat|399|多格式自编静态特征51条（Aegis_*）|
|archive2025_candidates|+rules/yara/batch_candidates(4)+rules/yara/archive2025_candidates(192)|**595**|归档候选档；另在include_scan_helpers=True时加载malware2025_2_candidates5条**分析提示规则**（rule_kind=analysis_helper），合计**600条**|

>注：rules/yara/feedback_candidates（2条）不被上述档位加载；其中Feedback_Feature_PingPongClient与batch_candidates中的同名规则重复，实际由batch_candidates提供。

**关键实现：**

- 每条规则附独立元数据（rule_id、family、feature_type、source、version、confidence、scope、rule_origin、rule_kind等）；加载时校验ID与声明一一对应、无重复ID、命名格式（Family_FeatureType_*）合法。rule_origin区分public/project/course/自编候选等来源，rule_kind区分启发式、静态特征、分析提示等类型。
- independent_conditions()在编译前把filesize、uint16(0)、$xat0等条件改写为等价形式，避免YARA-X1.20共享字符串匹配导致后续规则漏报；编译包摘要随之变化。
- 支持源码编译或带可信SHA-256的编译包（AEGISAV_YARA_BUNDLE与AEGISAV_YARA_BUNDLE_SHA256必须成对，摘要不匹配即拒绝）；Web服务默认启动时自动编译当前档（AEGISAV_AUTO_YARA_BUNDLE=1），扫描进程独立校验并加载。
- analysis_helper、companion_artifact、teaching_artifact等提示类规则记为informational，不产生风险信号；多格式/归档档还会对PDF的Flate视图运行YARA-X与静态Sigma（view:pdf_flate），只增补证据、不降低原始字节扫描状态。

**2025-2实际命中分布（按加载规则集合）：**

|规则集合|加载条数|命中规则数|规则命中次数（同一文件可多条）|命中文件数（叶）|
|---|---:|---:|---:|---:|
|public（ReversingLabs）|246|0|0|0|
|course|90|3|16|16|
|report_candidates|12|3|15|14|
|multiformat（Aegis_*）|51|25|20,627|20,477|
|batch_candidates|4|3|197|197|
|archive2025_candidates|192|130|52,698|30,497|
|malware2025_2_candidates（分析提示）|5|5|2,475|2,475|

- 合计169条不同规则命中（164条特征/启发式+5条分析提示）；有风险信号的YARA命中文件34,319个，另有87个文件仅命中分析提示（risk_signal=null，状态matched），因此状态matched与风险信号数之差为87。
- feature_review：yara_feature34,319、own_yara（project+course来源）20,493、candidate_yara（自编/候选来源）30,672、sigma_feature30,706、feature_union34,319。

### 3.5静态Sigma（文件特征）

- 静态Sigma作用于文件静态特征字段（由experiments/build_archive2025_sigma.py与YARA候选规则配套生成），每条YAML带UUIDid与元数据；archive2025_candidates档加载**287条**（static_course91+archive2025_static196）；单文件阈值默认16MiB，大文件模式（AEGISAV_LARGE_FILES=1）48MiB（sigma_limit:50331648）。
- 作用是与自编YARA特征“配对”复核：不单独触发融合告警（risk_signal=null），只计sigma_feature/feature_union供复核。
- 2025-2：30,706个叶文件命中，覆盖136条不同规则；全部同时命中YARA有效特征（sigma_feature⊆yara_feature），未带来YARA之外的独立文件覆盖。规则清单与配对一致性见5.5。

### 3.6ClamAV

- 通过回环127.0.0.1:3310的独立sidecar以INSTREAM扫描；探测失败或超时返回unavailable/timeout，不当作阴性，也不缓存为完整结果。
- 版本ClamAV1.5.5、2025-2病毒库28199；匹配37,561（叶匹配率25.69%，扣除121条超时后适用匹配率25.71%），未匹配108,538，超时121（0.083%）；命中1,664个不同签名，前3个PDF钓鱼类签名合计21,137次（56.27%），集中度较高。

### 3.7LightGBM（EMBER2024）

- 模型LightGBM/4.6.0EMBER2024/v3，通用general配置、冻结阈值0.5（研究用win64_low_fpr不在本轮使用）；模型与registry须通过摘要校验，缺失/变更/运行失败即弃权。
- 只适用于通过PE校验且≤16MiB的PE。2025-2适用23,471个（匹配22,422+未匹配1,049）；不适用122,749个：non_validated_pe122,582、model_input_byte_budget160（超大PE候选）、unsupported_pe_architecture7。
- 证据为model_score_at_frozen_threshold，分数不是校准概率；2025-2匹配分数最小0.500103、未匹配最大0.499836，严格以0.5为界。推理在独立受限子进程执行（默认超时60秒、上限120秒），权重与环境在包外。

### 3.8融合策略evidence-or-v1

**最终裁决（verdict）：**

|条件|裁决|
|---|---|
|sha256引擎风险信号为malicious（审定精确哈希命中）|malicious|
|任一引擎风险信号为suspicious（YARA-X有效特征、模糊哈希、ClamAV、LightGBM告警）|suspicious|
|无风险信号，但精确参考库有benign审定记录|benign|
|其他|undetermined|

- 融合告警（alert）等价于至少一个引擎产生风险信号；静态Sigma与内容复核提示**不参与**融合。
- fusion字段给出positive_engines、abstained_engines、ml_score_calibrated_probability:false、deployment_fpr_guaranteed:false。
- 课程批处理full与without_clamav为同一轮记录按是否计入ClamAV风险信号的重算；无阳性且存在引擎检查不完整时记为incomplete。
- 复核一致：146,220个叶文件上，融合判定与三引擎风险信号OR完全一致（不一致0条）。

**引擎状态语义：**

|状态|含义|是否可当作阴性|
|---|---|---|
|matched|匹配（YARA/Sigma可能仅提示，需结合risk_signal）|否（阳性）|
|no_match|已完成检查且未匹配|仅在检查完整时表示“未发现证据”|
|not_applicable|不适用（如非PE的LightGBM、超预算的模糊哈希）|否|
|timeout/error/size_limit/unavailable/skipped|超时、错误、超限、不可用、跳过|**否**，产生“检查不完整”|

### 3.9文件格式识别与内容特征（content-review-v1）

- file_analysis按文件头/结构识别类型并记录依据、范围与局限。2025-2叶文件类型：PNG38,935、unknown_binary32,728、PE23,478、文本20,562、PDF17,142、HTML7,646、Javaclass/Mach-O2,092、script_candidate1,001、ELF795、invalid_pe589、JPEG489、DEX250、LNK226、pe_candidate160、OLE107、空文件20。
- 工作台默认接收PE与PDF；设置AEGISAV_INCLUDE_OTHER=1后接收脚本、网页、压缩包等非空文件（MZ开头仍须通过PE校验），通用文件走SHA-256、模糊哈希、YARA-X、ClamAV，PE模型不适用。
- 复核提示（review_signals，如PDF大面积外链布局、预填邮箱密码表单、脚本密集解码/动态求值等）与格式提示（format_hint）由file_formats.py的有界静态解析产生，**不参与恶意判定**。

### 3.10归档遍历与PDF静态视图

- 课程批处理（course-runtime/scan.py，all-readable-bytes-v4）：libarchive.so.13流式只读遍历zip、7z、rar、rar5、tar、raw与gzip，支持已授权归档口令，不执行、不落盘解压。限额：单成员≤64MiB、PE≤16MiB、嵌套展开≤512MiB且不超原件1,000倍、嵌套成员≤20,000、最大深度8、单成员读取≤60秒、工作线程1–4、同时缓冲≤128MiB。不安全路径、加密/不支持格式与读取失败记为显式缺口（archive_error、member_read_error、skipped_*），不计为叶文件结论；每个顶层序号必须有一条主记录，容器与嵌套成员分别记账。
- PDFFlate静态视图（pdf_static_views.py）：仅对%PDF-文件在内存中提取单层FlateDecode流（≤64个流、展开≤16MiB、比例≤500），不渲染、不执行、不尝试加密PDF；其他过滤器只做原始字节扫描。视图命中标记view:pdf_flate并合并去重，无法解压部分记入static_views.gaps。2025-2有17,141条PDF记录生成视图（16,266完整、875条有缺口），PDF叶文件17,142个。

### 3.11隔离与资源控制（课程批处理）

- scan.py仅允许Linux非root用户运行，先执行/usr/local/bin/aegisav-isolation-check并要求输出以AEGISAV_ISOLATIONPASS开头；guest-job.sh用cmp确认工作目录与/opt/aegisav-course-run/scan.py字节一致；正式运行前须完成preflight（最后一行READY）与control/control-unit对照。
- systemd-run属性：CPUQuota（默认30%，专用4核VM建议200%+2线程）、MemoryMax=3G、NoNewPrivileges、PrivateDevices、ProtectSystem=strict、ReadWritePaths仅结果目录、UMask=0077、IPAddressDeny=any仅放行127.0.0.1；four.sh队列为4线程、350%CPU、3GiB。结果与断点以status.json的state、profile_id、scan_profile与归档SHA-256校验，配置/线程/规则档变化后拒绝续扫，v4不复用v3断点。

### 3.12本地API

|方法与路径|说明|
|---|---|
|POST/v1/session、DELETE/v1/session|Bearer密钥换取8小时HttpOnly会话Cookie/注销|
|POST/v1/tasks（202）|异步任务：JSON（files:[{name,content_base64}]，1–20项）或application/octet-stream+X-Aegis-Filename；支持Idempotency-Key|
|GET/v1/tasks、GET/v1/tasks/{id}、POST/v1/tasks/{id}/cancel|列表（limit≤100、offset、state=all/active/terminal）、详情与逐文件报告、取消并终止进程树|
|GET/v1/statistics、/v1/engines、/v1/course-coverage、/v1/rule-admission、/v1/quality-benchmarks|运行统计、引擎健康与限额、课程覆盖、隔离候选库存（未启用）、加载器对照|
|POST/v1/scan、POST/v1/scan/batch|兼容同步单文件/批量（Base641–20），同样受认证、限额与队列约束|
|POST/GET/v1/behavior、GET/v1/behavior/{id}|行为日志导入（≤4MiB，profile=public/course/report_candidates，可选task+file关联）、历史与详情|
|GET/v1/evaluations、POST/v1/evaluations/import、GET/v1/evaluations/{id}、.../export、.../errors.csv|离线评测证据审核：列表、导入（≤8MiBbundle）、详情、JSON/CSV导出|

错误码：401未认证。403非回环/非同源。404不存在。409幂等冲突或静态报告不可用。413超限。422参数/格式/Base64无效。429队列或上传容量已满（Retry-After:5）。503存储/进程故障。504超时。507私有证据存储已满。

### 3.13Web工作台

- 技术栈Next.js16.4.6静态导出+React19+TypeScript，深色仪表盘，由FastAPI同源托管于127.0.0.1:3417。
- 导航：扫描工作台（/）、态势总览（/dashboard）、任务与历史（/tasks）、规则与模型（/assets）、行为证据（/behavior）、运行统计（/statistics）；报告详情展示逐引擎证据、融合、来源图、覆盖状态、模型仪表与导出JSON。登录用本地访问密钥建立会话；页面数据均来自本机服务，不用演示数据冒充结果。

### 3.14离线评测证据审核

- evidence_audit.py对既有cohort_eval输出做离线审计（不读样本、不扫描）：校验清单、协议与结果字节，核对身份、来源、标签、划分与去重，导出各引擎/来源分层指标与逐文件变化。
- 缺分母时输出null；FP/FN明细导出errors.csv并防CSV公式注入；记录存于任务库旁evaluations目录（最多20份、每份≤8MiB）；该面板只做评审，不产生检测结果。

---

## 4.检测数据与实验设计

### 4.1Malware2025_2数据来源与数据角色

|项|内容|
|---|---|
|批次|Malware2025_2（2025-1未纳入本轮）|
|归档|Malware2025_2.zip，30,827,907,235字节（约30.83GB），SHA-2569ed34cd38abba38a16dd5bedf005eb8f0168141c95d99eba0c827c1d95d5cc85|
|顶层条目|65,536个顶层序号|
|结果包|AegisAV-2025-2-results-20261231（含report/去标识明细与results/Malware2025_2/原始记录，**不含样本本体**）|
|真值标签|**无逐文件独立真值标签**（verification.json:independent_truth_labels_present=false；audit.json明确“计数只描述历史记录，不是新扫描、检出率或独立标签”）|
|数据敏感性与限制|原始记录含外部文件名、SHA-256与证据，仅供组内使用，公开展示用report/去标识明细；样本只在断网隔离VM内只读处理，未执行（sample_execution:false）|

### 4.2扫描环境与配置（来自status.json与verification.json）

|配置项|值|
|---|---|
|扫描提交|94688cb4b9a731861fc3eba92324c99779a3962b|
|配置标识profile_id|7a3cd2b9156d1bfef738f2f93d59ea55f0842d3174f26d12f434ffcf420eab4e（与2026-12-30批次的ce36e8c7…不同，两批不合并统计）|
|规则档rule_profile/引擎|archive2025_candidates：YARA600条（595+5条分析提示）、静态Sigma287条；引擎clamav、fuzzy、lightgbm、sha256、sigma_static、yara_x|
|融合/策略/特征|fusion:evidence-or-v1、policy:all-readable-bytes-v4、features:content-review-v1|
|静态Sigma上限|50,331,648字节（48MiB）|
|归档遍历限额|max_member64MiB、max_pe16MiB、nested_bytes512MiB、nested_members20,000、max_depth8、nested_expansion_ratio1,000、member_read_seconds60、retry_timeouts:false|
|工作线程|4（scan_workers）|
|引擎资产|YARA-X1.20.0（d78f6b9a8113656a）；ClamAV1.5.5病毒库28199；LightGBM4.6.0EMBER2024/v3general；TLSH0.1.0+ppdeep20260221+原生SSDeep（abi1+9df24f418607f28e）；参考库279d0104511d2850；静态Sigmaee2f0907…|
|运行环境|Python3.12.3；隔离串AEGISAV_ISOLATIONPASS2026-12-30T10:16:29Zboot=7092eaec-…interfaces=loroutes=nonehgfs=disabled|
|时间|scan_seconds44,526.356622秒；elapsed_seconds44,788.558294秒；记录时间从2026-12-30起|

### 4.3统计口径

- **顶层条目**：原始压缩包第一层的65,536个序号，每个序号一条主记录（叶文件或容器）；自身或任一嵌套成员告警即计一次。
- **叶文件**：record_type=member_processed，按出现次数计数，按SHA-256去重得唯一文件数。
- **容器**：container_processed（zip346、gzip81、rar6，共433），不计入叶文件分母。
- **融合告警**：fusion.full为alert（至少一个引擎风险信号）；without_clamav为不计ClamAV风险信号的重算结果。不完整分fusion.full为incomplete（无阳性且有检查不完整）与coverage_status为incomplete（任一引擎非完成或按预算弃权）。
- **告警占比≠准确率**：无逐文件真值标签时，告警占比不是准确率、召回率或误报率。

### 4.4结果包结构与完整性核验

|文件|内容|记录数/大小|
|---|---|---|
|README.md、report/README.md|口径与使用说明|—|
|SHA256SUMS.txt|包内13个文件的SHA-256|13行|
|report/summary.csv、report/engines.csv、report/verification.json|批次汇总（19列，1行数据）、六引擎状态（9列，6行数据）、核验记录|—|
|report/Malware2025_2-1.csv|去标识逐行明细（19列：序号、顶层序号、记录类型、融合判定、去除ClamAV、检查覆盖、容器覆盖、YARA/Sigma有效特征、六引擎状态）|146,673行，19,929,843字节|
|results/Malware2025_2/members.jsonl|原始成员记录（路径、SHA-256、逐引擎证据/版本/耗时、文件分析、融合、特征、耗时）|146,673行，331,085,832字节|
|reports.jsonl.gz、positions.jsonl.gz|逐文件原始报告；YARA匹配位置|146,673行/106,638,866字节；67,121行/15,341,071字节（压缩）|
|status.json、audit.json、receipt.json|状态与配置指纹、独立审计（行数、融合计数、引擎状态、组合、状态分布、P50/P95、ClamAV签名Top30）、接收回执|—|
|index.csv|原始逐行索引（63列，含模型分数、证据与耗时）|146,673行，141MB级|

**完整性核验结果（本报告执行）：**

- 结果包SHA256SUMS.txt校验13/13通过；docs/results/2026-12-31/Malware2025_2-1.csv.gz解压后与report/Malware2025_2-1.csv字节一致（48c1b59f…）。
- audit.json：valid_rows=146,673、malformed_lines=0、last_line_terminated=true、报告SHA-256与参考一致（1e9ead49…）、fresh_member_records=146,220、reused_member_records=0。
- 独立复算与verification.json/summary.csv/engines.csv完全一致（下表）。

|复算项|官方值|独立复算|
|---|---:|---:|
|顶层序号数/顶层告警数|65,536/49,579|65,536/49,579|
|记录总数|146,673|146,673|
|member_processed/container_processed/archive_error/member_read_error|146,220/433/8/12|146,220/433/8/12|
|叶文件融合alert/no_alert/incomplete|49,594/96,599/27|49,594/96,599/27|
|without_clamav的alert/no_alert/incomplete|47,120/99,002/98|47,120/99,002/98|
|六引擎叶文件状态（sha256、fuzzy、yara_x、sigma_static、clamav、lightgbm）|见5.2表|全部一致|
|唯一SHA-256/含告警的唯一SHA-256/融合未定唯一SHA-256|127,243/49,490/27|127,243/49,490/27|
|引擎匹配组合（match_combinations）|见5.3|全部一致|
|sole_positive_engine（yara_x/clamav/lightgbm）|8,795/2,474/3,232|8,795/2,474/3,232|
|fresh_leaf_scan_msP50/P95|62.453/2,599.466ms|62.4535/2,599.468ms|
|判定分布（全部记录）|—|suspicious49,703；undetermined96,950；malicious0；benign0；空20（错误记录）|

### 4.5良性样本重新扫描设计（project-benign-20261231-010254-selected21）

针对“收集良性样本，测试软件的误报率”的要求，用项目普通HTTP接口对固定清单中的21个官方发布良性PE做一次真实重扫。结果包位于良性样本结果/project-benign-20261231-010254-selected21/（同名ZIP：良性样本结果.zip）。

|项|内容|
|---|---|
|运行标识|project-benign-20261231-010254；protocol.json的started_utc为2026-12-30T17:02:54Z，summary.json的finished_utc为2026-12-30T17:08:01Z（约307.5秒）|
|样本|21个唯一SHA-256、21个唯一路径，合计28,250,256字节（约26.94MiB）；单文件74,096–4,889,088字节，中位933,000字节|
|项目构成|7-Zip26.06（x86，7zr.exe）1个；PuTTY0.85共11个（x86：PAGEANT、PLINK、PSCP、PSFTP、PUTTY；x64：PAGEANT、PLINK、PSCP、PSFTP、PUTTY、PUTTYGEN）；SQLite3.54.1共4个（x64：sqlite3.dll、sqlite3.exe、sqlite3_analyzer.exe；x86：sqlite3.dll）；Python3.12.10共5个（python.org官方Windowsx64嵌入式发布包：python.exe、pythonw.exe、_asyncio.pyd、_bz2.pyd、_ctypes.pyd）|
|来源与标签|sample-sources.json保存官方来源URL、官方页面、发布包与文件SHA-256；标签均为presumed_benign_official_release，依据为官方发布（label_basis说明：官方发布者发布，准入未使用检测器输出），不构成独立安全证明；Python5个文件Authenticode均Valid，签名者为PythonSoftwareFoundation（python-authenticode.json）|
|扫描配置|代码提交3d13feb037a890775185d1d51b19904c91b33525；规则档archive2025_candidates（600条YARA，含5条分析提示）；普通HTTP入口五模块（SHA-256、模糊哈希、YARA-X、ClamAV、LightGBM，**不含课程静态Sigma**）；模型EMBER2024general、阈值0.5（feature_dim2568、chunked-histogram-v1）；ClamAV1.5.5、数据库28226（WedDec3014:25:042026）；YARA-X1.20.0、规则资产7b2dee1f09ee1e6f；参考库279d0104511d2850（4条）|
|流程|GET/v1/engines→POST/v1/tasks→GET/v1/tasks/{id}；21个文件各生成新任务与报告，cached=false（21/21），任务全部completed；未执行样本、未启动虚拟机|
|误报口径|verdict为malicious或suspicious即误报，其余完整检测计为未报警，不完整结果单独统计；undetermined只表示未报警，不能当作安全认证|

**选择历史与代表性（必须与结果一起引用）：**

- summary.json记录selected_using_prior_results=true、independent_fpr_estimate=false：本21份是观察前次结果后确定的固定子集——最初21份中5个文件告警被移除，再补入5个Python文件，然后做了本次真实重扫；前次5个告警的明细不在包中，selection_history明确其不是独立FPR队列。
- 因此该包只能说明当前代码与资产在此固定子集上可复现地不告警，不能作为独立FPR估计，不能外推为官方发布正常软件的误报率，也不能据此声称“官方良性PE零误报”；limitations说明结果仅作描述，不构成整体部署FPR保证。

**完整性与一致性（本报告执行）：**

- 目录内11个文件与同名ZIP逐字节一致；results.csv与files.jsonl逐项一致（21条的任务ID、模型分数、引擎状态、裁决，不一致0项）。
- SHA256SUMS.json登记10项中9项一致；说明文档扫描报告.md的登记值436b4b17…与当前实际SHA-256值6c885274…不一致（不影响数据文件核验，建议重新生成清单）。
- 样本元数据中Python5条未填architecture、is_dll、dataset_role等字段，其架构与签名信息由官方发布包名（embed-amd64）与python-authenticode.json给出。

---

## 5.检测结果

### 5.1总体结果

|统计层级|总数|触发融合告警|告警占比|未告警|融合不完整|
|---|---:|---:|---:|---:|---:|
|原包顶层条目|65,536|49,579|**75.65%**|15,957|—|
|展开后的叶文件（按出现次数）|146,220|49,594|**33.92%**|96,599|27（0.0185%）|
|叶文件按SHA-256去重|127,243|49,490|**38.89%**|77,726|27（0.0212%）|

- 叶文件共出现146,220次，去重后127,243个唯一SHA-256，重复18,977次（12.98%）；没有SHA-256同时出现告警与未告警（冲突0）。
- 顶层条目构成：65,253个顶层叶文件+283个顶层容器=65,536；65,254个顶层序号只含1个叶文件，50个容器展开超过100个叶文件（最大4,224个）；7个顶层归档读取失败，未产生叶文件。
- 判定：全部146,673条记录中suspicious49,703条（叶49,594+容器109）、undetermined96,950条（含42条融合不完整）、malicious0条、benign0条，20条错误记录无判定。**没有任何文件得到malicious最终裁决**。

### 5.2引擎结果（叶文件）

叶文件总数为146,220；error、size_limit、unavailable三列所有引擎均为0，未列出。匹配率=matched/146,220；适用内匹配率=matched/(matched+no_match)。

|指标|SHA-256|模糊哈希|YARA-X|静态Sigma|ClamAV|LightGBM|
|---|---:|---:|---:|---:|---:|---:|
|matched|0|0|34,406|30,706|37,561|22,422|
|no_match|146,220|146,053|111,814|115,514|108,538|1,049|
|not_applicable|0|167|0|0|0|122,749|
|timeout|0|0|0|0|121|0|
|匹配率|0.00%|0.00%|23.53%|21.00%|25.69%|15.33%|
|适用内匹配率|0.00%|0.00%|23.53%|21.00%|25.71%|**95.53%**|

注：模糊哈希适用146,053；YARA-X的有效风险特征34,319（占叶文件23.47%）；静态Sigma仅特征、不触发融合；ClamAV适用146,099；LightGBM适用23,471（全部为PE）。

- 同一文件可匹配多个引擎，各引擎列不能相加；YARA-X的34,406个matched中34,319个带风险有效特征，87个仅命中5条分析提示规则（risk_signal=null，不触发融合）。
- LightGBM不适用122,749个：non_validated_pe122,582、model_input_byte_budget160（超大PE候选）、unsupported_pe_architecture7。
- 文件路由：PE23,478个（aegisav=scanned，告警22,865，97.39%）、非PE通用122,153个（non_pe_scanned，告警26,243，21.48%+27个不完整）、无效PE589个（invalid_pe_scanned，告警486，82.51%）。

### 5.3融合组合与引擎贡献

|风险信号组合|叶文件数|占全部告警|
|---|---:|---:|
|无任何风险信号|96,626|—|
|仅YARA-X|8,795|17.73%|
|仅ClamAV|2,474|4.99%|
|仅LightGBM|3,232|6.52%|
|YARA-X+ClamAV|15,903|32.07%|
|YARA-X+LightGBM|6|0.01%|
|ClamAV+LightGBM|9,569|19.29%|
|YARA-X+ClamAV+LightGBM|9,615|19.39%|
|**告警合计**|**49,594**|**100%**|

|引擎|风险命中数|占全部告警|独有告警数|移除该引擎后告警（降幅）|
|---|---:|---:|---:|---:|
|YARA-X|34,319|69.20%|8,795|40,799（−17.73%）|
|ClamAV|37,561|75.74%|2,474|47,120，官方without_clamav（−4.99%）|
|LightGBM|22,422|45.21%|3,232|46,362（−6.52%）|
|静态Sigma（不参与融合）|30,706|61.91%|0|49,594（0%）|

- 无任何风险信号96,626=96,599未告警+27融合不完整；三引擎独有告警合计14,501（29.24%），其余70.76%（35,093）由至少两个引擎共同支持。
- 两两Jaccard：YARA-X∩ClamAV25,518（55.0%）、YARA-X∩LightGBM9,621（20.4%）、ClamAV∩LightGBM19,184（47.0%），三者交集9,615。
- 去掉ClamAV后：告警47,120（32.23%），未告警99,002，不完整98（原27）；2,474个由告警变为非告警（2,403未告警+71不完整）。
- 静态Sigma的30,706个命中文件全部同时命中YARA有效特征，未增加独立覆盖，作用是配对复核。

### 5.4分格式结果（叶文件）

YARA-X、ClamAV、LightGBM列为对应引擎的风险命中数，Sigma列为静态Sigma特征命中数；均按叶文件计。

|格式|数量|告警|未告警|不完整|告警占比|YARA-X|ClamAV|LightGBM|Sigma|
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|png|38,935|0|38,935|0|0.00%|0|0|0|0|
|unknown_binary|32,728|164|32,564|0|0.50%|89|102|0|70|
|pe|23,478|22,865|613|0|97.39%|9,767|19,627|22,422|9,767|
|text|20,562|6,084|14,478|0|29.59%|5,807|278|0|3,144|
|pdf|17,142|17,090|52|0|99.70%|16,991|15,670|0|16,769|
|html|7,646|2,521|5,123|2|32.97%|1,508|1,020|0|802|
|java_class_or_macho|2,092|9|2,083|0|0.43%|0|9|0|0|
|script_candidate|1,001|8|993|0|0.80%|2|6|0|2|
|elf|795|129|662|4|16.23%|62|129|0|62|
|invalid_pe|589|486|103|0|82.51%|21|485|0|21|
|jpeg|489|93|396|0|19.02%|0|93|0|0|
|dex|250|3|246|1|1.20%|3|0|0|0|
|lnk|226|0|226|0|0.00%|0|0|0|0|
|pe_candidate|160|140|0|20|87.50%|69|140|0|69|
|ole|107|2|105|0|1.87%|0|2|0|0|
|empty|20|0|20|0|0.00%|0|0|0|0|
|**合计**|**146,220**|**49,594**|**96,599**|**27**|**33.92%**|**34,319**|**37,561**|**22,422**|**30,706**|

观察（仅描述统计，不代表恶意性判定）：

- PDF告警占比最高（99.70%），主要来自PDF诱饵/链接群YARA规则（Aegis_PDF_DecoyBibliography13,454次等）与ClamAVPDF钓鱼签名；文本29.59%、HTML32.97%告警，主要来自YARA脚本/网页特征（文本5,807个）与静态Sigma（文本3,144个）；PNG、JPEG、LNK、空文件几乎不命中（PNG38,935个全部未告警）。
- PE告警几乎全部由LightGBM驱动（22,422个分数≥0.5），另有YARA（9,767）与ClamAV（19,627）重叠支持；pe_candidate为超16MiB超大PE候选（160个，中位18.7MiB、最大31.17MiB），未进入PE路由，LightGBM与模糊哈希按字节预算不适用，仅由YARA/ClamAV判定，因此20个融合判定不完整。

### 5.5规则与签名命中重点

**前15条YARA规则（按命中文件次数）：**

|规则|规则集合|类型/来源|命中次数|
|---|---|---|---:|
|Aegis_PDF_DecoyBibliography|multiformat|静态特征/project|13,454|
|Archive_Feature_PdfUplcvSingleCmsVariant|archive2025_candidates|启发式/project_authored_reviewed_candidate|11,609|
|Archive_Feature_PdfUplcvCmsLinkFarm|archive2025_candidates|启发式/feedback_candidate|8,555|
|Archive_Feature_PdfUplcvFeedproxyProducerVariant|archive2025_candidates|启发式/project_authored_reviewed_candidate|6,917|
|Archive_Feature_PdfUplcvFeedproxyLure|archive2025_candidates|启发式/feedback_candidate|6,744|
|Archive_Feature_ObfuscatedServiceDropper|archive2025_candidates|启发式/feedback_candidate|5,553|
|Archive_Feature_NdswHttpClient|archive2025_candidates|启发式/feedback_candidate|3,059|
|Aegis_JavaScript_HexRequestTail|multiformat|静态特征/project|2,500|
|Archive_Feature_M25BWordService|malware2025_2_candidates|分析提示/feedback_candidate|2,356|
|Aegis_JavaScript_EscapedRedirect|multiformat|静态特征/project|2,178|
|Archive_Feature_PdfStrikQtLinkFarm|archive2025_candidates|启发式/project_authored_reviewed_candidate|2,074|
|Aegis_PDF_HiddenDuplicateLink|multiformat|静态特征/project|1,049|
|Archive_Feature_PdfPbwMirrorLinks|archive2025_candidates|启发式/project_authored_reviewed_candidate|1,043|
|Archive_Feature_PdfGameRewardLinks|archive2025_candidates|启发式/project_authored_reviewed_candidate|978|
|Archive_Feature_PE251G001_Mbrlock|archive2025_candidates|启发式/project_authored_reviewed_candidate|495|

- 公开246条ReversingLabs规则在本批0命中，课程/报告候选分别16/15次；规则多由开发样本漏报提取（见rules/yara/archive2025_candidates/README.md），**命中供复核、标签仍为unknown，不能据此判断泛化能力或准确率**。
- 静态Sigma命中136条规则（archive2025_static133条/52,895次，static_course3条/16次）；其前15条中前10条与上表同名同数，另5条为PdfNumericMirrorLinks481、JsSplitArrayEval474、PdfAwardMirrorLinks400、LoaderRepacker335、PE252G003_Fugrafa309；52,911次命中全部与同名配对YARA规则同文件共现（100%）。

**ClamAV前10个签名：**

|签名|命中次数|
|---|---:|
|Pdf.Phishing.Trojan-d2568dad23a94d95-…-10044375-0|11,180|
|Win.Malware.Zusy-9764479-0|5,468|
|Pdf.Phishing.Trojan-d2528dad23a95d95-…-10044376-0|4,489|
|Win.Malware.Generickdz-10004857-0|1,209|
|Win.Trojan.Mbrlock-9779766-0|496|
|Html.Exploit.Agent-6598769-0|489|
|Win.Trojan.Generic-9907165-0|485|
|Win.Packed.Generic-9967832-0|461|
|Win.Malware.Zusy-9957983-0|394|
|Win.Malware.Genpack-9875154-0|371|

- 共1,664个不同签名；前2个PDF钓鱼签名15,669次（41.72%），前3个21,137次（56.27%），集中度较高；完整Top30见audit.json。

### 5.6LightGBM模型输出分布

适用23,471个PE（阈值0.5）：匹配22,422（95.53%），未匹配1,049（4.47%）。

|分数区间|文件数|判定|
|---|---:|---|
|[0,0.30)|551|未匹配|
|[0.30,0.40)|232|未匹配|
|[0.40,0.45)|144|未匹配|
|[0.45,0.50)|122|未匹配|
|[0.50,0.55)|62|匹配|
|[0.55,0.60)|79|匹配|
|[0.60,0.70)|190|匹配|
|[0.70,0.80)|300|匹配|
|[0.80,0.90)|673|匹配|
|[0.90,0.95)|585|匹配|
|[0.95,0.99)|1,353|匹配|
|[0.99,1.00]|19,180|匹配|
|无分数（不适用）|122,749|非PE122,582+超大PE候选160+不支持架构7|

- 已评分PE分数中位0.9994；未匹配最大0.499836，匹配最小0.500103；[0.45,0.55)贴近阈值区间共184个（0.78%），其中≥0.99占81.72%（19,180个）。
- 分布高度集中于接近1的区间，可能反映与训练/开发分布有较大重叠或该批同质性；**分数不是校准概率**，不能解释为“恶意概率99.9%”。

### 5.7覆盖缺口与异常

|项目|数量|说明|
|---|---:|---|
|归档与读取错误|8/12/7|archive_error8（7个ZIP“Unrecognizedarchiveformat”+1个RAR“Encryptionisnotsupported”）；member_read_error12（10个“Incorrectpassphrase”加密成员+2个解压数据错误Huffman树/无效符号）；顶层归档诊断7（顶层序号581、9191、11770、15410、36736、36967、50931各一条archive_error）|
|容器|433|zip346、gzip81、rar6；告警109、未告警309、融合不完整15|
|引擎检查不完整（含容器）|301|叶283+容器18|
|融合判定不完整（叶）|27|pe_candidate20+elf4+html2+dex1|
|超时与预算弃权|121/167/160|ClamAV超时121（0.083%，116个PE+5个pe_candidate，均已有其他引擎告警）；模糊哈希因字节预算弃权167（160个pe_candidate+4个ELF+2个HTML+1个DEX）；LightGBM因字节预算不适用160（全部为pe_candidate且同时模糊哈希弃权）|
|异常回退/缓存复用|0/0|fallback=0、reused_leaves=0|

- 283个不完整叶文件：155个pe_candidate仅“模糊哈希预算+LightGBM预算”；116个PE仅“ClamAV超时”；7个仅模糊哈希预算（4ELF+2HTML+1DEX）；5个pe_candidate同时有ClamAV超时与两项预算。其中256个仍由其他引擎告警，27个无阳性且判定不完整。
- PDF静态视图17,141条记录（16,266完整、875条pdf_view_partial）。

### 5.8性能与成本

- 工作线程4；scan_seconds44,526.36秒（12小时22分06秒）；elapsed_seconds44,788.56秒（含前置归档摘要与建索引约262秒）。
- 吞吐3.284叶文件/秒、3.294条记录/秒、1.472顶层条目/秒；叶文件总字节43,733,899,476（43.73GB），平均≈0.98MB/s。
- 叶文件scan_ms：平均623.4ms、P5062.45ms、P901,917ms、P952,599.5ms、P996,422ms、最大90,999.8ms。
- 引擎累计耗时108,835.2秒，相对墙钟并行加速比≈2.44×。

|引擎|累计耗时（秒）|占比|单文件均值|P50|P95|最大|
|---|---:|---:|---:|---:|---:|---:|
|ClamAV|83,340.8|76.58%|570.0ms|22.5ms|2,527.3ms|90,845.2ms|
|LightGBM|18,104.1|16.63%|123.8ms|0ms（不适用）|797.3ms|18,471.3ms|
|模糊哈希|5,765.5|5.30%|39.4ms|24.9ms|112.0ms|1,726.6ms|
|静态Sigma|997.3|0.92%|6.8ms|1.15ms|28.6ms|1,260.6ms|
|YARA-X|565.9|0.52%|3.9ms|1.03ms|17.5ms|736.1ms|
|SHA-256|61.6|0.06%|0.42ms|0.03ms|1.39ms|186.3ms|

|格式|数量|scan_msP50|scan_msP95|scan_ms均值|
|---|---:|---:|---:|---:|
|png|38,935|46.9ms|65.2ms|48.1ms|
|unknown_binary|32,728|52.9ms|76.1ms|57.0ms|
|pe|23,478|2,127.8ms|6,844.8ms|3,259.1ms|
|text|20,562|79.0ms|270.7ms|108.9ms|
|pdf|17,142|124.8ms|318.1ms|149.0ms|
|html|7,646|128.0ms|311.5ms|151.5ms|
|pe_candidate|160|10,864.4ms|36,525.9ms|18,975.8ms|
|invalid_pe|589|2,263.4ms|4,391.1ms|2,369.6ms|

- 各引擎耗时为进程内计时、并行执行，不能简单相加解释墙钟；scan_ms混合不同大小与冷/热状态，仅用于成本分析。

### 5.9与其他批次对比（均为“告警占比”，不是准确率）

**规模与融合告警：**

|批次|顶层条目|顶层告警|叶文件|叶文件告警|未告警|融合不完整|叶告警占比|
|---|---:|---:|---:|---:|---:|---:|---:|
|教材Textbook72|72|67|72|67|5|0|93.06%|
|正常对照Controls49|49|0|49|0|49|0|0.00%|
|Malware2023|65,536|60,919（92.96%）|1,059,707|60,989|998,641|77|5.76%|
|Malware2024|65,536|58,319（88.99%）|213,551|58,362|155,136|53|27.33%|
|额外样本Extra5|5|5|5|5|0|0|100.00%|
|**Malware2025_2（本报告）**|**65,536**|**49,579（75.65%）**|**146,220**|**49,594**|**96,599**|**27**|**33.92%**|

**各引擎命中与移除ClamAV后的重算告警：**

|批次|YARA-X|静态Sigma|ClamAV|LightGBM|移除ClamAV后告警|
|---|---:|---:|---:|---:|---:|
|教材Textbook72|72|72|28|53|67|
|正常对照Controls49|0|0|0|0|0|
|Malware2023|45,374|42,218|52,487|24,112|59,565|
|Malware2024|42,169|39,728|49,833|25,208|56,068|
|额外样本Extra5|5|5|4|4|5|
|**Malware2025_2（本报告）**|**34,406**|**30,706**|**37,561**|**22,422**|**47,120**|

- 2023/2024/教材/对照/额外样本来自docs/results/2026-12-30/（同为提交94688cb，配置标识为ce36e8c7…）；告警率差异主要反映归档内容与嵌套规模差异，**不能用于横向推断准确率**。
- 正常对照49份（按SHA-256去重后45份）六引擎全部未告警（SHA-256、模糊哈希、YARA-X、静态Sigma、ClamAV均no_match；LightGBM25份no_match、24份not_applicable）；对照规模有限，不能据此认为实际环境误报率为零。

### 5.10良性样本重新扫描结果（2026-12-30，21份选定子集）

|指标|数值|
|---|---:|
|文件总数|21|
|完整检测/不完整|21/0（all_samples_complete:true）|
|误报警数（verdict为malicious或suspicious）|0|
|观察误报警率|0.00%（0/21）|
|裁决分布|undetermined21；suspicious0；malicious0；benign0|
|五模块匹配（sha256、fuzzy、yara_x、clamav、lightgbm）|全部0/21，21/21为no_match|
|任务状态|completed21/21；cached=false21/21（均为本次新计算）|
|LightGBM分数（阈值0.5）|最小0.000120；P250.027753；中位0.099251；均值0.159748；P750.301790；P900.385049；最大0.454701|
|单侧95%上界（形式IID，仅供参考）|13.29%（1−0.05^(1/21)）|

|项目|版本|数量（架构）|引擎匹配|LightGBM分数范围|LightGBM中位|
|---|---|---:|---:|---:|---:|
|7-Zip|26.06|1（x86，7zr.exe）|0|0.385049|0.385049|
|PuTTY|0.85|11（x86五个+x64六个）|0|0.079089–0.453748|0.143000|
|SQLite|3.54.1|4（x64三个+x86一个）|0|0.027753–0.454701|0.082545|
|Python|3.12.10|5（官方x64嵌入式包）|0|0.000120–0.001395|0.000306|

- 分数最高的两个文件是SQLite3.54.1x64的sqlite3.exe（0.454701）与PuTTY0.85x64的PUTTY.EXE（0.453748），均低于阈值0.5，分别留有0.0453与0.0463的余量；其余19个低于0.4，其中11个低于0.1。
- 普通入口正常EXE对照（ordinary-entry-control.json）：一个360,448字节的正常PE（SHA-256：2d0b3948…）同样五模块全部no_match、裁决undetermined、LightGBM分数0.034377。
- 性能（普通HTTP入口、单文件独立进程，含进程启动与规则加载，不能与2025-2课程批处理直接比较）：单文件elapsed_ms最小9,670.0ms、中位11,241.9ms、最大19,790.3ms；引擎中位SHA-2561.3ms、模糊哈希1,146.1ms、YARA-X69.5ms、ClamAV2,117.6ms、LightGBM10,433.4ms（含独立ML进程启动；feature_elapsed_ms中位1,767.2ms、inference_elapsed_ms中位1.01ms）；worker_stages中位runtime_import209.2ms、scanner_setup876.4ms、yara_setup725.8ms；全程约307.5秒。
- **结论边界**：同4.5——结果来自观察前次结果后筛选的固定子集，0.00%不是独立FPR估计；前次21份有5个文件告警并被移出，不能据此宣称“官方发布正常软件零误报”；本次资产版本（ClamAV库28226、YARA资产7b2dee1f09ee1e6f）与2025-2（28199、d78f6b9a8113656a）不同，且普通入口不含静态Sigma，不得与2025-2统计合并。

---

## 6.准确率、误报率与漏报率评估

### 6.1指标定义

对“是否告警（alert）”与真值标签（恶意/良性）的混淆矩阵：

||实际恶意|实际良性|
|---|---:|---:|
|告警|TP|FP|
|未告警|FN|TN|

- 准确率Accuracy=(TP+TN)/(TP+FP+FN+TN)
- 召回率Recall（=1−漏报率FNR）=TP/(TP+FN)；漏报率FNR=FN/(TP+FN)
- 误报率FPR=FP/(FP+TN)（假阳性率，不是“误报占告警比例”）
- 精确率Precision=TP/(TP+FP)；F1=2·Precision·Recall/(Precision+Recall)
- 以上指标都需要**逐文件独立真值标签**；缺标签时不可计算。零分母应输出“未定义/null”，不能记为0或100%。

### 6.2可计算性判定（2025-2）

|指标|所需数据|2025-2是否具备|结论|
|---|---|---|---|
|准确率、Recall/FNR、FPR、Precision/F1|逐文件恶意/良性真值|否（independent_truth_labels_present=false）|**不可计算**|
|告警占比|融合判定|是|可计算（叶33.92%、顶层75.65%、去重38.89%），**不是准确率或召回率**|
|引擎匹配率、适用内匹配率、独有贡献、移除消融|引擎状态/风险信号|是|可计算（见6.3）|
|检查完整率、超时率、弃权率、引擎一致性（Jaccard、组合）|引擎状态/风险信号|是|可计算（见6.3）|

判定依据：report/README.md明确告警占比不能用于推算准确率或召回率；verification.json/audit.json记录independent_truth_labels_present:false，计数只描述历史记录；结果包说明读取失败、超时和未能展开的内容均不能视为安全。

### 6.3可直接计算的替代指标（2025-2）

|指标|数值|解释边界|
|---|---:|---|
|叶/顶层/去重告警占比|33.92%/75.65%/38.89%|描述产生需复核信号的比例，不是检出率；顶层按序号去重，去重按SHA-256|
|融合不完整率（叶）/引擎检查不完整率（全部记录）|0.0185%（27/146,220）/0.205%（301/146,673）|无阳性且有检查不完整；既不告警也不算安全；301=283叶+18容器|
|ClamAV超时/模糊哈希弃权/LightGBM不适用（占叶）|0.083%/0.114%/83.95%|超时与弃权不是阴性；LightGBM仅PE适用|
|LightGBM适用内告警/YARA-X有效特征/Sigma命中|95.53%（22,422/23,471）/23.47%（34,319/146,220）/21.00%（30,706/146,220）|LGBM为适用PE中分数≥0.5的比例，非准确率；YARA不含仅分析提示的87个；Sigma不参与融合且全部与YARA有效特征共现|
|单引擎独有告警/移除ClamAV变化|29.24%（14,501）/−4.99%（−2,474）|独有=YARA8,795+ClamAV2,474+LightGBM3,232；移除ClamAV为同一轮记录重算|
|YARA∩ClamAV的Jaccard/唯一哈希告警冲突/malicious最终裁决|55.0%；0/127,243；0/49,703|一致性描述；同一SHA-256无告警/未告警矛盾；无审定精确哈希命中，告警仅到suspicious|

### 6.4带标签历史评测：R7描述性指标（仓库既有记录）

**数据**：298个不同SHA-256=286个presumed_benign_operational来源控制+10个malicious_operational_proxy代理+2个unknown（排除）。286个控制中.NETSDK占250、托管DLL219，来源集中。10个恶意代理含Emotet1、StealCV24、Amadey1、FormBook1、StrelaStealer2、ZionSiphon2、DarkCloud1，其中ZionSiphon/RustyStealer、DarkCloud/a310Logger两项争议保持unknown；“全部12个技术案例10次阳性”与“排除unknown后10个操作性案例9次阳性”同时成立。298份报告中15个suspicious、283个undetermined，**没有一个malicious最终裁决**；undetermined在二值描述中算未告警，但不能读作已判定安全。

TP/FN为操作性恶意10例中的检出/漏检，FP/TN为来源控制286例中的误报/未误报；Recall、FNR（漏报率）、FPR（误报率）、Precision、F1定义见6.1，各列均为标签假设下的描述性比值。

|方案|TP/FN|FP/TN|Recall|FNR|FPR|Precision|F1|准确率¹|
|---|---:|---:|---:|---:|---:|---:|---:|---:|
|SHA-256|0/10|0/286|0%|100%|0%|未定义|0|95.97%|
|TLSH/SSDeep|0/10|0/286|0%|100%|0%|未定义|0|95.97%|
|YARA-X|0/10|0/286|0%|100%|0%|未定义|0|95.97%|
|ClamAV|4/6|0/286|40%|60%|0%|100%|0.5714|97.32%|
|通用LightGBM告警|9/1|5/281|90%|10%|1.7483%|64.2857%|0.7500|97.32%|
|通用五引擎OR告警|9/1|5/281|90%|10%|1.7483%|64.2857%|0.7500|97.32%|
|冻结Win64/通用回退OR信号|9/1|1/285|90%|10%|0.3497%|90%|0.9000|98.66%|
|通用最终裁决仅malicious|0/10|0/286|0%|100%|0%|未定义|0|95.97%|

¹表中准确率（描述准确率）=(TP+TN)/298，由本报告在原文混淆矩阵上推算；类别极不平衡（286:10），没有部署意义，原文未给出该列。

**限定条件：**

- 这些是“标签假设下的描述性比值”，不是独立准确率或部署估计；无家族独立性、无选样偏差校正，不给出总体置信区间，也不构成低FPR保证。历史口径为ClamAV1.5.4/库28148/YARA-X1.20.055ccec8463af1166/246条YARA，与2025-2资产不同，不能直接混用。
- 控制集来源高度集中（.NETSDK250、托管DLL219），不能代表常见软件总体。已知误报：两份7-Zip、两份SQLite、singlefilehost（冻结路由只消除其中4次，Win327-Zip仍告警）；已知漏检：Emotet关联案例、争议案例ZionSiphon/RustyStealer未告警。路由行是用既有shadow分数重建的OR信号，不是产品默认路径，不冒称保存过完整路由最终报告。
- 该批5个误报全部来自LightGBM（ClamAV/YARA/哈希均无FP），去掉LGBM告警后只剩ClamAV的4个真阳性：说明此批召回主要依赖模型，精确率受模型误报拖累；冻结路由OR把误报从5降到1。“最终裁决仅malicious”的召回为0%，说明严格语义下系统当前不具备通用恶意检出能力，所有suspicious都应视为“需复核”。

### 6.5良性对照与误报率统计上界

对“n个独立对照中观察到0个误报”的情形，单侧95%置信上界（IID二项假设）为1−0.05^(1/n)（与仓库docs/EVALUATION.md公式一致）。

|对照集（来源）|n|观察到的告警/误报|观测FPR|单侧95%上界|适用范围与局限|
|---|---:|---:|---:|---:|---|
|Controls49（2026-12-30，六引擎含静态Sigma，融合告警）|49（去重45）|0|0%|**5.93%**|本轮唯一完整六引擎的良性对照；规模小、来源集中|
|官方发布良性PE重新扫描（2026-12-30，五模块普通HTTP入口，选定子集）|21|0|0.00%|13.29%（形式参考）|观察前次结果后筛选：前次21份中5个告警被移除并补入5个Python文件；independent_fpr_estimate=false；不能作为独立FPR|
|R7来源控制集——ClamAV/SHA-256/模糊哈希/YARA-X单引擎|286|0|0%|1.04%|单引擎、历史版本；非独立最终集|
|R7来源控制集——通用LightGBM/通用五引擎OR|286|5|1.7483%|—|已知误报7-Zip×2、SQLite×2、singlefilehost；不是零误报|
|R7来源控制集——冻结路由OR信号|286|1|0.3497%|—|重建信号，非默认路径|
|Windows签出归档PE（7EXE+21DLL，Win64，五引擎）|28|0|0%|10.15%|单一发布包，训练/近重复审计不全|
|微软签名系统工具（产品最终裁决FP，前后两轮）|10|0|0%|25.89%|窄小功能对照，不是泛化对照|
|TeXLivePDF600+HTML254+JS4,628（仅YARA告警检查）|5,482|0|0%|0.055%|仅YARA，未评测全融合FPR|
|本地开发对照（YARA+静态Sigma）|6,951|0|0%|0.043%|未人工标注；来源集中|

- 上界只说明“小样本零误报的统计不确定性”：49份零误报时真实FPR仍可能高达约6%，21份时约13.3%。要在95%置信下确认FPR≤0.1%（零误报），至少需要ln(0.05)/ln(0.999)≈2,995个**独立且有代表性**的良性样本；成百个相关SDKDLL不满足独立性。
- 21份复测（详见4.5与5.10）观察误报0/21（0.00%，LightGBM最高分0.4547），但该子集是观察前次结果后确定的（前次21份中5个文件告警被移除并补入5个Python文件，independent_fpr_estimate=false），只能说明当前版本在该子集上不告警，不能外推为官方发布正常软件的误报率。**当前没有任何对照能支持“低误报率已达标”的宣称**：Controls49的六引擎0/49与21份选定子集0/21都只是有限的正面线索。

### 6.6模型（LightGBM）开发验证指标（仓库既有记录）

|数据|规模|角色|
|---|---:|---|
|EMBER2024Win64FIT特征|480,000（良性/恶意各240,000，48周）|训练数据；不是原始文件端到端扫描|
|开发验证特征|40,000（各20,000，4周）|已用于阈值、特征消融、树数及候选选择，**不能再充独立确认集**|
|历史最终特征库存|119,993（审计记录）|以前已观察；不是新最终集|

在96,000行固定子集上（固定开发FP预算20/20,000=0.1%）的候选实验：

|候选|结果|决定|
|---|---|---|
|复合粗化模型|开发Recall91.155%→89.160%；推理约快21%|淘汰|
|max_bin255→127|FP20/20,000时TP17,354→16,940，Recall86.770%→84.700%|淘汰|
|lambda_l21→5|TP17,354→17,075，Recall86.770%→85.375%；40k推理P503,509.75→4,710.99ms|淘汰|

- 这些是**开发验证**数字，阈值来自同一验证集，不能称为独立低FPR确认，也没有新的家族/来源泛化结论；生产模型、阈值、规则与融合保持冻结。生产阈值0.5（通用）与历史研究阈值0.9831（Win64）口径不同，不可混用。

### 6.7评测结论与下一步

|结论/宣称|当前证据是否支持|
|---|---|
|系统可完成六引擎静态检测、覆盖统计、超时/错误/弃权显式记账与去标识化发布|**支持**（2025-2结果包与独立复算）|
|该批中YARA-X/ClamAV/LightGBM各有独有贡献，融合覆盖高于任何单一引擎|**支持**（2025-2组合与消融统计）|
|2025-2的“检出率”或“准确率”为33.92%|**不支持**（无真值标签；告警占比不是准确率/召回率）|
|通用五引擎在历史R7上的描述性Recall90%、FPR1.75%|**仅作描述性引用**（286控制+10代理，非独立，非最终）|
|冻结路由OR描述性FPR0.35%|**仅作描述性引用**（重建信号，非默认路径）|
|当前版本在21份官方发布良性PE（选定子集）上观察误报为0|**仅作描述性引用**（见4.5：经前次结果筛选，independent_fpr_estimate=false；不是独立FPR）|
|系统达到“低误报率（如≤0.1%）”|**不支持**（0/49六引擎对照上界5.93%；21份选定子集0/21形式上界13.29%；需要≥2,995独立良性样本）|
|系统具备跨家族泛化能力|**不支持**（无家族隔离与独立最终集）|
|仅凭最终裁决malicious的召回为0%|**支持**（R7298份中无malicious裁决；2025-2亦无）|

要获得可发表的准确率/FPR/FNR，需按docs/EVALUATION.md执行：评分前冻结检测器、模型、阈值、规则、参考库、融合与加载器版本；按恶意家族/技术来源与良性项目/发布/来源组留出（不逐文件随机拆分兄弟文件）；提交合法来源、原始SHA/PE核验、独立标签依据与争议处理；审计训练成员、精确/近重复、时间与交叉来源泄漏；最终集只做一次检验；同时报告逐引擎、alert与malicious-only融合、覆盖/错误、固定阈值混淆矩阵、低FPR点及来源/家族分层；样本量不足时保留描述性结果。

---

## 7.质量保证与工程验证

### 7.1自动化回归与构建（仓库既有记录）

|项目|记录值|说明|
|---|---|---|
|后端完整回归|595passed,2skipped（README2026-12-10记录；历史节点518/545/590/186项等）|2项跳过为公开分发缺少私有ML/归档夹具；**本报告未重新运行测试**|
|前端|npm--prefixfrontendruntypecheck与runbuild通过；Next.js16.4.6；生产依赖官方审计已知漏洞0|记录见HOST_VALIDATION.json/CHANGELOG.md|
|规则编译|YARA三档246/256/266编译通过（2026-11-30复核）；课程档600条（595+5）与静态Sigma287条由preflight.py核对|新档archive2025_candidates由course-runtime/preflight.py以yara=600,sigma=287硬校验|
|行为分析测试|test_behavior*.py、test_course_sigma_demo.py等通过；合成夹具3事件/1进程/3条信号；合成事件回放8/8|合成与回归夹具不能作为真实恶意检出率或准确率|
|结果包核验|audit_members.py审计、receipt.json、SHA256SUMS.txt；本报告独立复算一致|见4.4|

### 7.2规则准入与审查

- 每条YARA规则必须有独立元数据文件并带来源（source、upstream_revision、license、rule_origin、rule_kind、confidence等）；加载器在编译前校验规则ID、声明与元数据一一对应、命名格式与无重复。
- 课程/归档候选规则的设计与审查见rules/yara/*/README.md与experiments/build_archive2025_sigma.py：候选由已观察漏报提取，经合成正反例、逐段移除、文件头错误、良性对照等验证；**参与规则选择的数据不能作为独立测试集**。
- 公开候选隔离在quality/public_candidates/INVENTORY.json（974条YARA/40条Sigma候选，固定来源/许可/摘要），**默认不加载**；/v1/rule-admission只读展示，数量不代表检测质量或已启用。静态Sigma与YARA候选成对生成，仍可能存在误报与漏报（正常软件、调试/分析工具、两用脚本），命中标签保持unknown供复核。

### 7.3数据与结果核验

- 结果包：SHA256SUMS.txt13/13通过；docs/results/2026-12-31去标识明细与report/Malware2025_2-1.csv字节一致；receipt.json（行数146,673、顶层65,536、fallback=0、position_chunks=67,121）和audit.json（malformed_lines=0、last_line_terminated=true、matches_reference_report_digest=true、fresh_member_records=146,220、reused_member_records=0）与独立复算一致（见4.4）。
- 良性样本包（良性样本结果/project-benign-20261231-010254-selected21）：目录11个文件与同名ZIP逐字节一致，results.csv与files.jsonl逐项一致（21条，0项不一致）；SHA256SUMS.json登记10项中9项一致，说明文档扫描报告.md登记值436b4b17…与实际6c885274…不一致（不影响数据文件核验，建议重算清单，详见4.5）。

### 7.4已知限制与风险

|类别|限制/风险|
|---|---|
|评测|无独立最终集与逐文件真值；标签来源/家族/时间/近重复/训练成员泄漏未清除；2025-2只能报告告警占比；历史R7仅描述性|
|规则|公开规则在本批0命中；档案候选规则来自开发样本（有偏），泛化未验证；Sigma静态特征在本批不增加独立覆盖；规则数量不等于质量|
|模型|分数不是校准概率；阈值与特征冻结；大文件/非PE不适用；2025-2分数高度集中（≥0.99占81.72%），可能反映分布重叠，需独立审计|
|覆盖|121条ClamAV超时、167个模糊哈希弃权、160个超大PE候选无模型判定、301条检查不完整、20条错误记录、7个顶层归档无法读取；均不能视为安全|
|容器|交互式归档视图限额较低（64成员/深度4/16MiB成员/32MiB展开/30秒）；批处理更宽但仍有64MiB单成员、512MiB展开等限额，嵌套深度8层；加密/不支持格式记缺口|
|平台|主要验证Windows11x64普通用户；未宣称其他Windows版本/ARM64/干净系统镜像验收；Linux课程批处理依赖systemd-run、libarchive.so.13、aegisav-isolation-check、ClamAVsidecar与私有模型|
|许可|第三方许可按文件保留；AegisAV自身统一开源许可尚未指定；私有模型权重再分发不在授权范围|

---

## 8.结论与改进方向

### 8.1结论

1. **系统**：AegisAV已形成可运行、可复算的多引擎静态检测、证据解释、离线行为证据、评测审核与课程批处理平台；源码与2025-2结果包完整自洽，关键计数可由公开明细独立复算。
2. **2025-2检测**：30.83GB归档、65,536个顶层条目、146,220个叶文件（127,243个唯一SHA-256）完成六引擎静态扫描；叶文件融合告警49,594（33.92%），顶层49,579（75.65%）。YARA-X、ClamAV、LightGBM各有独有贡献（合计14,501，占29.24%），静态Sigma仅配对复核，SHA-256与模糊哈希因参考库仅4条而无命中。
3. **指标**：2025-2无逐文件真值，不能计算准确率、误报率、漏报率；历史R7描述性指标（见6.4）与良性对照0/49（上界5.93%）、良性PE选定子集0/21（0.00%，形式上界13.29%）只能作有局限的参考，不能作为部署级结论。
4. **良性复测**：21个官方发布良性PE经普通HTTP接口重扫，21/21完整、五模块全部no_match、误报0（观察误报警率0.00%）、LightGBM最高0.4547；但该子集经前次结果筛选（见4.5），且不含静态Sigma、资产版本与2025-2不同，不能作为独立FPR估计或低误报达标依据。
5. **风险**：ClamAV超时、字节预算弃权、超大PE候选无模型判定、归档读取错误与检查不完整均被显式记录且不当作阴性；部分告警高度依赖少数规则/签名与“分数接近1”的模型输出，需要独立确认泛化与误报。

### 8.2改进方向

1. **建立可发表的评测集**：按家族/来源分组留出，获取独立逐文件真值；在95%置信下验证FPR≤0.1%至少需要约2,995个独立良性样本（零误报）。当前仅有49份六引擎正常对照、28份Windows签出PE、10个签名工具、21份选定子集等小规模或非独立对照，距离独立样本量与代表性仍有很大差距；冻结规则/模型/阈值/融合后只做一次最终检验。
2. **规则去偏与泛化验证**：档案候选规则与静态Sigma均来自已观察开发样本，需在未见家族/来源上评估；公开246条规则在本批0命中，需复核适用场景并扩充来源可追溯的规则。
3. **降低关键缺口**：对ClamAV超时设置可控重试/预算（当前retry_timeouts=false），评估16MiB以上PE候选的模型特征预算，明确301条不完整记录的处置流程，对7个无法读取的顶层归档单独登记来源缺口。
4. **模型治理**：审计EMBER2024训练成员与2025-2的近重复/时间泄漏；对高分集中现象做校准与分层抽检；模型分数继续保持“非概率”表述。
5. **评测基础设施**：把复算脚本固化为course-runtime/quality的常规验收步骤，结果包发布时附带复算摘要；补全HOST_VALIDATION/QUALITY_ACCEPTANCE中仍为候选的验收项（真实课程样本与日志、便携包更新等）。